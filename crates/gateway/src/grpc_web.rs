//! gRPC-Web, the gRPC browsers can speak, for upstreams that speak gRPC.
//!
//! A script can neither ask for HTTP/2 nor read trailers. So it sends its
//! messages with a content type of their own, as they are or as base64
//! (`-text`), and takes what gRPC says at the end of a call as a last
//! message. On the way to an HTTP/2 upstream the gateway turns the one into
//! the other. gRPC needs HTTP/2, so an HTTP/1.1 upstream gets gRPC-Web as
//! it came. The messages themselves are never opened: they are passed on as
//! they arrive, in both directions, and nothing is collected.
//!
//! Protocol: `PROTOCOL-WEB.md` in the gRPC repository.

use crate::client::{Body, BoxError, InBody};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, header};
use http_body::Frame;
use std::pin::Pin;
use std::task::{Context, Poll};

const GRPC: &str = "application/grpc";
const WEB: &str = "application/grpc-web";
const WEB_TEXT: &str = "application/grpc-web-text";
/// The flag of the message that holds the trailers.
const TRAILERS: u8 = 0x80;
/// How a call ended: trailers, or headers where nothing else is sent.
const ENDING: [HeaderName; 3] = [
    HeaderName::from_static("grpc-status"),
    HeaderName::from_static("grpc-message"),
    HeaderName::from_static("grpc-status-details-bin"),
];

/// What the answer to a translated call looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Call {
    /// Its messages go out as base64.
    text: bool,
}

/// A media type that is `base` or one of its forms (`+proto`): what
/// follows `base`.
fn form<'a>(media_type: &'a str, base: &str) -> Option<&'a str> {
    let essence = media_type.split(';').next().unwrap_or("").trim();
    let head = essence.get(..base.len())?;
    let rest = &essence[base.len()..];
    (head.eq_ignore_ascii_case(base) && (rest.is_empty() || rest.starts_with('+'))).then_some(rest)
}

/// Whether a media type is gRPC-Web as text, or as it is; and its form.
fn web(media_type: &str) -> Option<(bool, &str)> {
    form(media_type, WEB_TEXT)
        .map(|f| (true, f))
        .or_else(|| form(media_type, WEB).map(|f| (false, f)))
}

fn content_type(h: &HeaderMap) -> Option<&str> {
    h.get(header::CONTENT_TYPE)?.to_str().ok()
}

/// Whether `req` is a gRPC-Web call.
pub(crate) fn asked<B>(req: &Request<B>) -> bool {
    req.method() == Method::POST && content_type(req.headers()).and_then(web).is_some()
}

/// Makes a gRPC-Web call the gRPC call it stands for; `None` leaves any
/// other request as it is.
pub(crate) fn call(req: &mut Request<InBody>) -> Option<Call> {
    if req.method() != Method::POST {
        return None;
    }
    let (text, form) = content_type(req.headers()).and_then(web)?;
    let as_grpc = HeaderValue::try_from(format!("{GRPC}{form}")).ok()?;
    let h = req.headers_mut();
    // What the client wants back; most do not say, or say the same.
    let wanted = h
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .find_map(web)
        .map(|(text, _)| text);
    h.insert(header::CONTENT_TYPE, as_grpc);
    h.insert(header::TE, HeaderValue::from_static("trailers"));
    h.remove(header::ACCEPT);
    if text {
        h.remove(header::CONTENT_LENGTH);
        let body = std::mem::take(req.body_mut());
        if !http_body::Body::is_end_stream(&body) {
            *req.body_mut() = Body::wrap(FromText {
                inner: body,
                held: BytesMut::new(),
            });
        }
    }
    Some(Call {
        text: wanted.unwrap_or(text),
    })
}

impl Call {
    /// Makes the gRPC answer the gRPC-Web one. An answer that is not gRPC
    /// (an error page on the way) stays what it is.
    pub(crate) fn answer(self, resp: Response<Body>) -> Response<Body> {
        let (base, sent) = (if self.text { WEB_TEXT } else { WEB }, resp.headers());
        let Some(as_web) = content_type(sent)
            .and_then(|c| form(c, GRPC))
            .and_then(|f| HeaderValue::try_from(format!("{base}{f}")).ok())
        else {
            return resp;
        };
        let (mut head, body) = resp.into_parts();
        head.headers.insert(header::CONTENT_TYPE, as_web);
        head.headers.remove(header::CONTENT_LENGTH);
        // A call that ends before its first message ends in the headers. A
        // script of another website reads only those its CORS rules name,
        // but always the messages, so it ends there like any other.
        let mut ending = HeaderMap::new();
        for name in ENDING {
            if let Some(v) = head.headers.remove(&name) {
                ending.insert(name, v);
            }
        }
        let body = Body::wrap(ToWeb {
            inner: body,
            text: self.text,
            ending: Some(ending),
        });
        Response::from_parts(head, body)
    }
}

/// A request's base64 as the bytes it stands for. Clients may encode it
/// piece by piece, so padding can come before the end.
struct FromText {
    inner: InBody,
    /// Characters of a group that is not complete yet.
    held: BytesMut,
}

fn from_text(held: &mut BytesMut, more: &[u8]) -> Result<Bytes, base64::DecodeError> {
    held.extend_from_slice(more);
    let whole = held.split_to(held.len() / 4 * 4);
    let mut rest = &whole[..];
    let mut out = Vec::with_capacity(whole.len() / 4 * 3);
    while !rest.is_empty() {
        let padded = rest.iter().position(|b| *b == b'=');
        let (piece, after) = rest.split_at(padded.map_or(rest.len(), |at| (at / 4 + 1) * 4));
        STANDARD.decode_vec(piece, &mut out)?;
        rest = after;
    }
    Ok(out.into())
}

/// [`from_text`] over a body that comes in `pieces`, for the fuzz target:
/// the bytes, or `None` for text that is no base64 or is cut off.
#[doc(hidden)]
pub fn decoded<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<u8>> {
    let mut held = BytesMut::new();
    let mut out = Vec::new();
    for piece in pieces {
        out.extend_from_slice(&from_text(&mut held, piece).ok()?);
    }
    held.is_empty().then_some(out)
}

impl http_body::Body for FromText {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let me = self.get_mut();
        loop {
            match std::task::ready!(Pin::new(&mut me.inner).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let data = match frame.into_data() {
                        Ok(data) => data,
                        // gRPC takes no trailers from a client.
                        Err(_) => continue,
                    };
                    let data = from_text(&mut me.held, &data)?;
                    if !data.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                }
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                None if me.held.is_empty() => return Poll::Ready(None),
                None => {
                    me.held.clear();
                    return Poll::Ready(Some(Err(
                        "the base64 of a gRPC-Web call is cut off".into()
                    )));
                }
            }
        }
    }
}

/// An answer's messages, and how the call ended as the last one.
struct ToWeb {
    inner: Body,
    text: bool,
    /// What the headers already said about the ending; `None` once the last
    /// message is out.
    ending: Option<HeaderMap>,
}

impl ToWeb {
    fn message(&self, data: Bytes) -> Bytes {
        if self.text {
            STANDARD.encode(data).into()
        } else {
            data
        }
    }
}

/// The last message: a flag, a length, and the trailers as HTTP/1.1 writes
/// headers.
#[doc(hidden)]
pub fn last_message(trailers: &HeaderMap) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + 48 * trailers.len());
    out.put_u8(TRAILERS);
    out.put_u32(0);
    for (name, value) in trailers {
        out.put_slice(name.as_str().as_bytes());
        out.put_slice(b": ");
        out.put_slice(value.as_bytes());
        out.put_slice(b"\r\n");
    }
    let length = u32::try_from(out.len() - 5).unwrap_or(u32::MAX);
    out[1..5].copy_from_slice(&length.to_be_bytes());
    out.freeze()
}

impl http_body::Body for ToWeb {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let me = self.get_mut();
        loop {
            if me.ending.is_none() {
                return Poll::Ready(None);
            }
            let trailers = match std::task::ready!(Pin::new(&mut me.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    // Nothing to say, and as text nothing to write.
                    Ok(data) if data.is_empty() => continue,
                    Ok(data) => return Poll::Ready(Some(Ok(Frame::data(me.message(data))))),
                    Err(frame) => frame.into_trailers().unwrap_or_default(),
                },
                Some(Err(e)) => {
                    me.ending = None;
                    return Poll::Ready(Some(Err(e)));
                }
                None => HeaderMap::new(),
            };
            let mut ending = me.ending.take().unwrap_or_default();
            for name in trailers.keys() {
                ending.remove(name);
            }
            ending.extend(trailers);
            // Cut off without a word: the client is to notice that.
            if ending.is_empty() {
                return Poll::Ready(None);
            }
            let last = me.message(last_message(&ending));
            return Poll::Ready(Some(Ok(Frame::data(last))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use std::collections::VecDeque;

    fn request(content_type: &str, body: &[u8]) -> Request<InBody> {
        Request::post("/pkg.Svc/Call")
            .header("content-type", content_type)
            .header("content-length", body.len())
            .header("accept", "*/*")
            .body(Body::wrap(
                Full::new(Bytes::copy_from_slice(body)).map_err(|n| match n {}),
            ))
            .expect("request")
    }

    struct Frames(VecDeque<Result<Frame<Bytes>, BoxError>>);

    impl http_body::Body for Frames {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(self.0.pop_front())
        }
    }

    fn frames(all: Vec<Result<Frame<Bytes>, BoxError>>) -> Body {
        Body::wrap(Frames(all.into()))
    }

    #[test]
    fn only_grpc_web_calls_are_taken() {
        for (ct, want, text) in [
            ("application/grpc-web", "application/grpc", false),
            (
                "application/grpc-web+proto",
                "application/grpc+proto",
                false,
            ),
            (
                "Application/gRPC-Web+json; charset=utf-8",
                "application/grpc+json",
                false,
            ),
            ("application/grpc-web-text", "application/grpc", true),
            (
                "application/grpc-web-text+proto",
                "application/grpc+proto",
                true,
            ),
        ] {
            let mut r = request(ct, b"");
            assert!(asked(&r), "{ct}");
            assert_eq!(call(&mut r), Some(Call { text }), "{ct}");
            assert_eq!(r.headers()["content-type"], want);
            assert_eq!(r.headers()["te"], "trailers");
            assert!(!r.headers().contains_key("accept"));
            assert_eq!(r.headers().contains_key("content-length"), !text);
        }
        for ct in [
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-webby",
            "application/grpc-web-texts",
            "application/grpc-we",
            "application/json",
            "",
        ] {
            let mut r = request(ct, b"");
            assert!(!asked(&r), "{ct}");
            assert_eq!(call(&mut r), None, "{ct}");
            assert_eq!(r.headers()["content-type"], ct);
        }
        let mut get = request("application/grpc-web", b"");
        *get.method_mut() = Method::GET;
        assert!(!asked(&get) && call(&mut get).is_none());
        // The answer's form can be asked for on its own.
        let mut r = request("application/grpc-web", b"");
        r.headers_mut().insert(
            "accept",
            HeaderValue::from_static("text/html, application/grpc-web-text"),
        );
        assert_eq!(call(&mut r), Some(Call { text: true }));
    }

    #[test]
    fn base64_is_read_however_it_is_cut_and_padded() {
        let data: Vec<u8> = (0..=255).collect();
        // One piece, and pieces of which each is padded.
        let whole = STANDARD.encode(&data);
        let pieces: String = data.chunks(7).map(|c| STANDARD.encode(c)).collect();
        assert!(pieces.matches("==").count() > 1);
        for text in [whole, pieces] {
            for step in [1, 2, 3, 4, 5, 61, 4096] {
                let mut held = BytesMut::new();
                let got: Vec<u8> = text
                    .as_bytes()
                    .chunks(step)
                    .flat_map(|c| from_text(&mut held, c).expect("base64"))
                    .collect();
                assert_eq!(got, data, "{step}");
                assert!(held.is_empty());
            }
        }
        for bad in ["AA=A", "=AAA", "A===", "AA\nA", "AA-_", "AAA\0"] {
            assert!(
                from_text(&mut BytesMut::new(), bad.as_bytes()).is_err(),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_cut_off_text_call_is_an_error_not_a_short_call() {
        let mut r = request("application/grpc-web-text", b"AAAAAAA");
        call(&mut r).expect("a call");
        assert!(r.into_body().collect().await.is_err());
        let mut r = request("application/grpc-web-text", b"AAAAAAA=");
        call(&mut r).expect("a call");
        let got = r.into_body().collect().await.expect("whole").to_bytes();
        assert_eq!(&got[..], [0; 5]);
    }

    fn answered(body: Body, headers: &[(&'static str, &'static str)]) -> Response<Body> {
        let mut r = Response::new(body);
        for (n, v) in headers {
            r.headers_mut().insert(*n, HeaderValue::from_static(v));
        }
        r
    }

    #[tokio::test]
    async fn trailers_become_the_last_message() {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        trailers.append("x-more", HeaderValue::from_static("a"));
        trailers.append("x-more", HeaderValue::from_static("b"));
        let end = b"grpc-status: 0\r\nx-more: a\r\nx-more: b\r\n";
        let end = [&[0x80, 0, 0, 0, end.len() as u8], &end[..]].concat();
        for text in [false, true] {
            let body = frames(vec![
                Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\x01x"))),
                Ok(Frame::data(Bytes::new())),
                Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\x01y"))),
                Ok(Frame::trailers(trailers.clone())),
            ]);
            let r = answered(
                body,
                &[
                    ("content-type", "application/grpc+proto"),
                    ("content-length", "12"),
                ],
            );
            let r = Call { text }.answer(r);
            let want = if text {
                "application/grpc-web-text+proto"
            } else {
                "application/grpc-web+proto"
            };
            assert_eq!(r.headers()["content-type"], want);
            assert!(!r.headers().contains_key("content-length"));
            let got = r.into_body().collect().await.expect("body");
            assert!(got.trailers().is_none());
            let mut got = got.to_bytes().to_vec();
            if text {
                got = from_text(&mut BytesMut::new(), &got)
                    .expect("base64")
                    .to_vec();
            }
            assert_eq!(got, [b"\0\0\0\0\x01x\0\0\0\0\x01y", &end[..]].concat());
        }
    }

    #[tokio::test]
    async fn an_ending_in_the_headers_moves_to_the_last_message() {
        let r = answered(
            Body::Empty,
            &[
                ("content-type", "application/grpc"),
                ("grpc-status", "5"),
                ("grpc-message", "no%20such"),
                ("x-own", "1"),
            ],
        );
        let r = Call { text: false }.answer(r);
        assert!(!r.headers().contains_key("grpc-status"));
        assert_eq!(r.headers()["x-own"], "1");
        let got = r.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(&got[..5], [0x80, 0, 0, 0, 41]);
        assert_eq!(&got[5..], b"grpc-status: 5\r\ngrpc-message: no%20such\r\n");
    }

    #[tokio::test]
    async fn what_is_cut_off_or_not_grpc_is_not_made_to_look_whole() {
        // No trailers came: no ending is made up.
        let grpc = [("content-type", "application/grpc")];
        let data = || Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\x01x")));
        let r = Call { text: false }.answer(answered(frames(vec![data()]), &grpc));
        let got = r.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(&got[..], b"\0\0\0\0\x01x");
        let broken = frames(vec![data(), Err("reset".into())]);
        let r = Call { text: false }.answer(answered(broken, &grpc));
        assert!(r.into_body().collect().await.is_err());
        // Someone else's page.
        let page = answered(
            Body::Empty,
            &[("content-type", "text/html"), ("grpc-status", "1")],
        );
        let r = Call { text: true }.answer(page);
        assert_eq!(r.headers()["content-type"], "text/html");
        assert_eq!(r.headers()["grpc-status"], "1");
    }
}
