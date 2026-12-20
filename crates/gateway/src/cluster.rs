//! Several gateway nodes: ACME HTTP-01 challenges another node ordered.
//!
//! A CA may validate a challenge on any node behind a name, but only the
//! node that placed the order knows the answer. A node that gets a
//! challenge it does not know asks its `cluster.challenge_peers` in turn,
//! marking the request so the peer never asks further (no loops).

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Set on a challenge request a node forwards to a peer.
pub const FORWARDED: &str = "x-ployrix-challenge-forwarded";
/// Time for one peer: connect, ask and read the answer.
const PER_PEER: Duration = Duration::from_secs(2);
/// A key authorization is a token, a dot and a 43-byte thumbprint.
const MAX_ANSWER: usize = 1_024;

/// A node asks its peers about this many unknown challenges at once.
/// Tokens clients make up therefore hold at most this many outbound
/// connections, however many requests are sent.
pub const MAX_ASKING: usize = 32;
/// Of those, this many for one client address (an IPv6 /64): a further
/// one from it is answered as unknown without asking. One client that
/// makes tokens up cannot fill the node's bound and so make a CA's
/// validation request, which comes from elsewhere, fail.
pub const MAX_ASKING_PER_CLIENT: usize = 2;
/// A challenge waits this long for a free place among [`MAX_ASKING`]
/// before it is answered as unknown: a full bound delays a CA's request
/// instead of failing it.
const ASKING_WAIT: Duration = Duration::from_secs(2);
/// Time for all peers of one challenge together: a CA gives up on a
/// validation request after about as long.
const ALL_PEERS: Duration = Duration::from_secs(10);

static ASKING: Asking = Asking::new(MAX_ASKING, MAX_ASKING_PER_CLIENT, ASKING_WAIT);

/// The bounds on asking peers: places for the node, and of those per
/// client. The per-client count covers the requests that wait for a
/// place too, so it holds one entry per client with a request here.
struct Asking {
    places: tokio::sync::Semaphore,
    per_client: usize,
    wait: Duration,
    clients: std::sync::Mutex<std::collections::BTreeMap<IpAddr, usize>>,
}

/// A place in [`Asking`], given back on drop.
struct Place<'a> {
    // Dropped first: the node's place is free before the client's count
    // goes down.
    _permit: tokio::sync::SemaphorePermit<'a>,
    _client: ClientPlace<'a>,
}

struct ClientPlace<'a> {
    owner: &'a Asking,
    client: IpAddr,
}

impl Drop for ClientPlace<'_> {
    fn drop(&mut self) {
        let mut m = self.owner.locked();
        if let Some(n) = m.get_mut(&self.client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.client);
            }
        }
    }
}

impl Asking {
    const fn new(places: usize, per_client: usize, wait: Duration) -> Self {
        Self {
            places: tokio::sync::Semaphore::const_new(places),
            per_client,
            wait,
            clients: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<IpAddr, usize>> {
        self.clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A place for a request of `client`: `None` at once when the client
    /// has its share already, and after the wait when the node has none
    /// free.
    async fn enter(&self, client: IpAddr) -> Option<Place<'_>> {
        // An IPv6 client is its /64: it holds every address in it.
        let client = match client.to_canonical() {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            v4 => v4,
        };
        let place = {
            let mut m = self.locked();
            let n = m.entry(client).or_insert(0);
            if *n >= self.per_client {
                return None;
            }
            *n += 1;
            ClientPlace {
                owner: self,
                client,
            }
        };
        let permit = tokio::time::timeout(self.wait, self.places.acquire())
            .await
            .ok()?
            .ok()?;
        Some(Place {
            _permit: permit,
            _client: place,
        })
    }
}

/// Whether `token` can be an ACME token (base64url, bounded): anything else
/// is never sent to a peer.
pub fn plausible_token(token: &str) -> bool {
    (1..=256).contains(&token.len()) && token.bytes().all(base64url)
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Whether `answer` is the key authorization of `token`: the token, a
/// dot and an account key's SHA-256 thumbprint (43 base64url characters,
/// RFC 8555 section 8.1), nothing before, between or after.
pub fn answers_token(answer: &[u8], token: &str) -> bool {
    const THUMBPRINT: usize = 43;
    answer.len() == token.len() + 1 + THUMBPRINT
        && answer.starts_with(token.as_bytes())
        && answer[token.len()] == b'.'
        && answer[token.len() + 1..].iter().copied().all(base64url)
}

/// The first peer's answer to the challenge `token` for `host`, asked for
/// by `client`.
pub async fn ask_peers(
    client: IpAddr,
    peers: &[SocketAddr],
    host: &str,
    token: &str,
) -> Option<Bytes> {
    ask_peers_within(&ASKING, client, peers, host, token).await
}

/// [`ask_peers`] with a place in `asking`.
async fn ask_peers_within(
    asking: &Asking,
    client: IpAddr,
    peers: &[SocketAddr],
    host: &str,
    token: &str,
) -> Option<Bytes> {
    if !plausible_token(token) {
        return None;
    }
    let Some(_place) = asking.enter(client).await else {
        tracing::debug!(%client, "challenge peers not asked: too many unknown challenges at once");
        return None;
    };
    let all = async {
        for peer in peers {
            match tokio::time::timeout(PER_PEER, ask(*peer, host, token)).await {
                Ok(Ok(Some(answer))) => return Some(answer),
                Ok(Ok(None)) => {}
                Ok(Err(e)) => tracing::debug!(peer = %peer, error = %e, "challenge peer failed"),
                Err(_) => tracing::debug!(peer = %peer, "challenge peer timed out"),
            }
        }
        None
    };
    tokio::time::timeout(ALL_PEERS, all).await.ok().flatten()
}

async fn ask(peer: SocketAddr, host: &str, token: &str) -> Result<Option<Bytes>, String> {
    let tcp = tokio::net::TcpStream::connect(peer)
        .await
        .map_err(|e| e.to_string())?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| e.to_string())?;
    // Aborted however `ask` ends, including when the timeout drops it.
    let conn = AbortOnDrop(tokio::spawn(conn));
    let req = Request::get(format!("{}{token}", crate::acme::CHALLENGE_PREFIX))
        .header(header::HOST, host)
        .header(FORWARDED, "1")
        .body(Empty::<Bytes>::new())
        .map_err(|e| e.to_string())?;
    let resp = send.send_request(req).await.map_err(|e| e.to_string())?;
    let answer = if resp.status() == StatusCode::OK {
        let body = Limited::new(resp.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        answers_token(&body, token).then_some(body)
    } else {
        None
    };
    drop(conn);
    Ok(answer)
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_token_shaped_values_are_forwarded() {
        assert!(plausible_token(
            "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
        ));
        for bad in ["", "a/b", "../x", "a b", "a.b", "%2e", &"a".repeat(257)] {
            assert!(!plausible_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_answer_counts_only_as_the_tokens_own_key_authorization() {
        let token = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";
        let thumbprint = "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
        let good = format!("{token}.{thumbprint}");
        assert!(answers_token(good.as_bytes(), token));
        for bad in [
            // Another token's answer, or this one's with more around it.
            format!("other.{thumbprint}"),
            format!("{token}.{thumbprint}\n"),
            format!("{token}.{thumbprint}.more"),
            format!("{token}.{thumbprint}<script>"),
            format!(" {token}.{thumbprint}"),
            // Not a thumbprint.
            format!("{token}."),
            format!("{token}.short"),
            format!("{token}.{}", "a".repeat(44)),
            format!("{token}.{}", "!".repeat(43)),
            format!("{token}-{thumbprint}"),
            token.to_owned(),
            String::new(),
        ] {
            assert!(!answers_token(bad.as_bytes(), token), "{bad:?}");
        }
    }

    fn client(n: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, n])
    }

    /// Peers that accept and never answer: however many unknown tokens
    /// are asked for at once, only so many connections are held open; a
    /// client that has its share is answered as unknown at once, and the
    /// others after a bounded wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_challenges_hold_a_bounded_number_of_peer_connections() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let peer = silent.local_addr().expect("addr");
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(s);
            }
        });
        const LIMIT: usize = 4;
        let asking = std::sync::Arc::new(Asking::new(LIMIT, 2, Duration::from_millis(100)));
        let mut waiting = Vec::new();
        for i in 0..LIMIT {
            let asking = asking.clone();
            waiting.push(tokio::spawn(async move {
                let from = client(u8::try_from(i / 2).expect("small"));
                ask_peers_within(&asking, from, &[peer], "a.test", &format!("made-up-{i}")).await
            }));
        }
        // All of them are with the peer.
        for _ in 0..200 {
            if accepted.load(std::sync::atomic::Ordering::SeqCst) == LIMIT {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), LIMIT);
        // Further ones from the same clients return at once and reach no
        // peer.
        let started = std::time::Instant::now();
        for i in 0..50 {
            let more = format!("more-{i}");
            assert_eq!(
                ask_peers_within(&asking, client(i % 2), &[peer], "a.test", &more).await,
                None
            );
        }
        assert!(
            started.elapsed() < Duration::from_millis(90),
            "{:?}",
            started.elapsed()
        );
        // Another client waits for a place, gets none and reaches no peer.
        let started = std::time::Instant::now();
        assert_eq!(
            ask_peers_within(&asking, client(9), &[peer], "a.test", "other").await,
            None
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), LIMIT);
        // The held ones end at the per-peer limit and free their places.
        for w in waiting {
            assert_eq!(w.await.expect("join"), None);
        }
        assert_eq!(asking.places.available_permits(), LIMIT);
        assert!(asking.locked().is_empty(), "no client is remembered");
    }

    /// One client keeping made-up challenges in flight holds its own
    /// share of the places only, and when every place is taken a
    /// challenge from elsewhere waits for one: the CA's request for a
    /// challenge a peer holds is still answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn made_up_challenges_do_not_fail_a_real_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
        let answer = format!("{TOKEN}.{}", "t".repeat(43));
        // A peer that knows one token and takes its time over the others.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let peer = l.local_addr().expect("addr");
        let body = answer.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let known = String::from_utf8_lossy(&buf[..n]).contains(TOKEN);
                    let out = if known {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    let _ = s.write_all(out.as_bytes()).await;
                });
            }
        });
        // One client alone never takes more than its share.
        let asking = std::sync::Arc::new(Asking::new(3, 2, Duration::from_secs(2)));
        let mut made_up = Vec::new();
        for i in 0..10 {
            let asking = asking.clone();
            made_up.push(tokio::spawn(async move {
                ask_peers_within(&asking, client(1), &[peer], "a.test", &format!("x{i}")).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(asking.places.available_permits(), 1);
        let got = ask_peers_within(&asking, client(7), &[peer], "a.test", TOKEN).await;
        assert_eq!(got.as_deref(), Some(answer.as_bytes()));
        for m in made_up {
            assert_eq!(m.await.expect("join"), None);
        }
        // Every place taken (two clients): the real one waits its turn.
        let asking = std::sync::Arc::new(Asking::new(2, 1, Duration::from_secs(2)));
        let mut made_up = Vec::new();
        for i in 0..2u8 {
            let asking = asking.clone();
            made_up.push(tokio::spawn(async move {
                ask_peers_within(&asking, client(i), &[peer], "a.test", &format!("y{i}")).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(asking.places.available_permits(), 0);
        let got = ask_peers_within(&asking, client(7), &[peer], "a.test", TOKEN).await;
        assert_eq!(got.as_deref(), Some(answer.as_bytes()));
        for m in made_up {
            assert_eq!(m.await.expect("join"), None);
        }
        assert!(asking.locked().is_empty());
    }
}
