//! Diagnostics of one public name, from the outside: DNS, reachability,
//! TLS, redirects and what the page's response says. Measurements are
//! labelled as such; conclusions read from the HTML are heuristics. No
//! browser runs, so nothing here is a Core Web Vitals or Lighthouse figure.

use crate::certs;
use crate::finding::{Finding, Severity};
use crate::html;
use crate::net::{Pinned, Refused, Resolve};
use crate::probe::{Client, Handshake, Response, TlsFacts, Url};
use http::HeaderMap;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Probes `host` and returns its findings. Never longer than the
/// client's domain deadline.
pub async fn check<R: Resolve>(
    client: &Client,
    dns: &Pinned<R>,
    host: &str,
    now: i64,
) -> Vec<Finding> {
    match tokio::time::timeout(client.limits.domain, run(client, dns, host, now)).await {
        Ok(f) => f,
        Err(_) => vec![
            Finding::new(
                "HTTP-003",
                Severity::Unknown,
                host,
                "the probe did not finish in time",
            )
            .evidence(format!(
                "stopped after {} s",
                client.limits.domain.as_secs()
            )),
        ],
    }
}

async fn run<R: Resolve>(client: &Client, dns: &Pinned<R>, host: &str, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let addrs = match dns.vet(host).await {
        Ok(a) => a,
        Err(Refused::Unresolved(e)) => {
            out.push(
                Finding::new(
                    "DNS-001",
                    Severity::Critical,
                    host,
                    "the name does not resolve",
                )
                .evidence(e)
                .expected("A and/or AAAA records pointing at the gateway")
                .explain("Nobody can reach the site by this name.")
                .fix("Publish A (and AAAA) records for the name at its DNS provider."),
            );
            return out;
        }
        Err(e @ Refused::Address(..)) => {
            out.push(Finding::new("DNS-003", Severity::Unknown, host, "not probed: the address is not allowed")
                .evidence(e.to_string())
                .expected("public addresses (or --allow-private for the gateway's own names)")
                .explain("Doctor never connects to link-local or metadata addresses, and to private ones only when allowed, so it cannot be turned against the internal network."));
            return out;
        }
    };
    let v4: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv4).collect();
    let v6: Vec<IpAddr> = addrs.iter().copied().filter(IpAddr::is_ipv6).collect();
    out.push(
        Finding::new("DNS-001", Severity::Passed, host, "the name resolves").evidence(
            addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ),
    );
    out.push(Finding::new(
        "DNS-003",
        Severity::Passed,
        host,
        "addresses allowed for probing",
    ));
    out.push(if v6.is_empty() {
        Finding::new("DNS-002", Severity::Recommendation, host, "no IPv6 address")
            .evidence("no AAAA record")
            .expected("an AAAA record when the host has IPv6")
            .explain("Clients on IPv6-only or IPv6-preferring networks go through NAT64 or cannot connect.")
            .fix("Publish an AAAA record if the gateway's host has a public IPv6 address.")
    } else {
        Finding::new("DNS-002", Severity::Passed, host, "IPv6 address published")
    });

    // Reachability, by family, on the HTTPS port (else the HTTP port).
    for (id, family, list) in [("NET-001", "IPv4", &v4), ("NET-002", "IPv6", &v6)] {
        let Some(ip) = list.first() else {
            continue;
        };
        let mut errors = Vec::new();
        let mut ok = false;
        for port in [client.ports.https, client.ports.http] {
            match client.connect(SocketAddr::new(*ip, port)).await {
                Ok(_) => {
                    ok = true;
                    break;
                }
                Err(e) => errors.push(e),
            }
        }
        out.push(if ok {
            Finding::new(id, Severity::Passed, host, format!("reachable over {family}"))
        } else {
            let unreachable_here = errors.iter().any(|e| e.contains("unreachable"));
            Finding::new(id, if unreachable_here { Severity::Unknown } else { Severity::Warning }, host,
                format!("not reachable over {family}"))
                .evidence(errors.join("; "))
                .expected(format!("ports {} and {} open on every published address", client.ports.https, client.ports.http))
                .explain(if unreachable_here {
                    "This host has no route for this family, so nothing can be concluded from here."
                } else {
                    "Clients that pick this address fail to connect (browsers retry the other family after a delay)."
                })
                .fix("Open the ports in the firewall for this family, or remove the record that points nowhere.")
        });
    }

    let https = tls(client, &addrs, host, now, &mut out).await;
    redirects(client, dns, host, &mut out).await;
    if https {
        page(client, dns, host, &mut out).await;
    }
    out
}

/// TLS checks; whether a verified HTTPS connection is possible.
async fn tls(
    client: &Client,
    addrs: &[IpAddr],
    host: &str,
    now: i64,
    out: &mut Vec<Finding>,
) -> bool {
    let addr = SocketAddr::new(addrs[0], client.ports.https);
    let verified = client.handshake(addr, host, Handshake::Verified).await;
    let facts: Option<TlsFacts> = match &verified {
        Ok((_, f)) => {
            out.push(
                Finding::new(
                    "TLS-101",
                    Severity::Passed,
                    host,
                    "HTTPS with a trusted certificate",
                )
                .evidence(format!(
                    "{} {}",
                    f.version.as_deref().unwrap_or("-"),
                    f.alpn.as_deref().unwrap_or("no ALPN")
                )),
            );
            Some(f.clone())
        }
        Err(e) => {
            out.push(Finding::new("TLS-101", Severity::Critical, host, "no HTTPS with a trusted certificate")
                .evidence(e)
                .expected("a TLS handshake that verifies against the public roots for this name")
                .explain("Browsers show a full-page warning or refuse to connect.")
                .fix("Serve a certificate from a public CA that covers the name, with its intermediates (ACME in the gateway does both)."));
            // Read what is presented anyway, for expiry and chain.
            client
                .handshake(addr, host, Handshake::Inspect)
                .await
                .ok()
                .map(|(_, f)| f)
        }
    };
    let Some(f) = facts else {
        return false;
    };
    if let Some(leaf) = f.chain.first().and_then(|c| certs::leaf(c)) {
        out.push(certs::expiry("TLS-102", host, leaf.not_after_unix, now));
        out.push(certs::chain("TLS-103", host, f.chain.len(), &leaf));
    }
    let v12 = client.handshake(addr, host, Handshake::Tls12).await.is_ok();
    let v13 = client.handshake(addr, host, Handshake::Tls13).await.is_ok();
    out.push(match (v12, v13) {
        (_, true) => Finding::new("TLS-104", Severity::Passed, host, if v12 { "TLS 1.2 and 1.3" } else { "TLS 1.3" })
            .evidence(format!("TLS 1.2 {}, TLS 1.3 yes", if v12 { "yes" } else { "no" })),
        (true, false) => Finding::new("TLS-104", Severity::Recommendation, host, "no TLS 1.3")
            .evidence("TLS 1.2 yes, TLS 1.3 no")
            .expected("TLS 1.3 offered")
            .explain("TLS 1.3 saves a round trip on every new connection and drops weak options.")
            .fix("Terminate TLS on a server that offers TLS 1.3 (the gateway does by default)."),
        (false, false) => Finding::new("TLS-104", Severity::Warning, host, "neither TLS 1.2 nor 1.3 negotiated")
            .evidence("both handshakes failed")
            .expected("TLS 1.2 and 1.3")
            .explain("Modern clients only speak TLS 1.2 and 1.3 (TLS 1.0 and 1.1 cannot be tested by Doctor and should be off anyway).")
            .fix("Check the TLS configuration of whatever answers on port 443."),
    });
    out.push(if f.alpn.as_deref() == Some("h2") {
        Finding::new("TLS-105", Severity::Passed, host, "HTTP/2 negotiated")
    } else {
        Finding::new("TLS-105", Severity::Recommendation, host, "no HTTP/2")
            .evidence(format!("ALPN chose {}", f.alpn.as_deref().unwrap_or("nothing")))
            .expected("h2 through ALPN")
            .explain("HTTP/2 multiplexes a page's requests on one connection; without it browsers open several and queue.")
            .fix("Serve HTTPS from the gateway (h2 by default) or enable HTTP/2 on whatever terminates TLS.")
    });
    verified.is_ok()
}

/// What answered for `url`, following redirects one vetted hop at a time.
struct Chain {
    hops: Vec<(Url, u16)>,
    last: Option<(Url, Response)>,
    problem: Option<(Severity, String)>,
    /// An address that leads to itself.
    to_itself: Option<Url>,
}

async fn follow<R: Resolve>(
    client: &Client,
    dns: &Pinned<R>,
    start: Url,
    read_body: bool,
) -> Chain {
    let mut url = start;
    let mut seen = HashSet::new();
    let mut c = Chain {
        hops: Vec::new(),
        last: None,
        problem: None,
        to_itself: None,
    };
    loop {
        if !seen.insert(url.clone()) {
            c.problem = Some((Severity::Critical, format!("redirect loop back to {url}")));
            c.to_itself = (c.hops.last().is_some_and(|(from, _)| *from == url)).then_some(url);
            return c;
        }
        let r = match client.get(dns, &url, false, read_body).await {
            Ok((r, _)) => r,
            Err(e) => {
                c.problem = Some((
                    if c.hops.is_empty() {
                        Severity::Warning
                    } else {
                        Severity::Unknown
                    },
                    format!("{url}: {e}"),
                ));
                return c;
            }
        };
        let location = (300..400)
            .contains(&r.status)
            .then(|| header(&r.headers, "location").map(str::to_owned))
            .flatten();
        let Some(loc) = location else {
            c.last = Some((url, r));
            return c;
        };
        c.hops.push((url.clone(), r.status));
        if c.hops.len() > client.limits.max_redirects {
            c.problem = Some((
                Severity::Critical,
                format!("more than {} redirects", client.limits.max_redirects),
            ));
            return c;
        }
        url = match url.join(&loc, client.ports) {
            Ok(u) => u,
            Err(e) => {
                c.problem = Some((
                    Severity::Warning,
                    format!("redirect to an unusable location: {e}"),
                ));
                return c;
            }
        };
        if let Err(e) = dns.vet(&url.host).await {
            c.problem = Some((
                Severity::Unknown,
                format!("redirect to {} not followed: {e}", url.host),
            ));
            return c;
        }
    }
}

async fn redirects<R: Resolve>(
    client: &Client,
    dns: &Pinned<R>,
    host: &str,
    out: &mut Vec<Finding>,
) {
    let start = Url::new(false, host, client.ports, "/");
    let chain = follow(client, dns, start, false).await;
    let first_to_https = chain.hops.first().is_some_and(|_| {
        chain
            .hops
            .get(1)
            .map(|h| h.0.https)
            .unwrap_or_else(|| chain.last.as_ref().is_some_and(|(u, _)| u.https))
    });
    let summary: Vec<String> = chain
        .hops
        .iter()
        .map(|(u, s)| format!("{u} -> {s}"))
        .chain(
            chain
                .last
                .as_ref()
                .map(|(u, r)| format!("{u} -> {}", r.status)),
        )
        .collect();
    let ends_https = chain.to_itself.as_ref().is_some_and(|u| u.https);
    match &chain.problem {
        // Who sends a visitor to the https:// address that was asked for
        // got the request by plain HTTP.
        Some((sev, why)) if ends_https => out.push(Finding::new("HTTP-002", *sev, host, "https:// redirects to itself")
            .evidence(format!("{why}; {}", summary.join(", ")))
            .expected("https:// answers with the site")
            .explain("Browsers stop with \"too many redirects\". Most likely a CDN or load balancer in front of this server ends HTTPS and asks the server by plain HTTP, and what comes by plain HTTP is sent to HTTPS.")
            .fix("Let the CDN or load balancer ask this server by HTTPS (Cloudflare: SSL/TLS encryption mode \"Full (strict)\"). If it can only speak plain HTTP, serve the site by plain HTTP here, without the redirect.")),
        Some((sev, why)) => out.push(Finding::new("HTTP-002", *sev, host, "the redirect chain from http:// is broken")
            .evidence(format!("{why}; {}", summary.join(", ")))
            .expected("http:// redirects once to https:// on the same name")
            .explain("Visitors who arrive over plain HTTP never reach the site (a loop or a dead end), or Doctor was not allowed to follow the hop.")
            .fix("Make the HTTP listener answer with one redirect to https://<same host><same path>.")),
        None if chain.hops.len() > 2 => out.push(Finding::new("HTTP-002", Severity::Recommendation, host, "several redirects")
            .evidence(summary.join(", "))
            .expected("one redirect")
            .explain("Each hop costs a round trip (and a TLS handshake when the host changes) before the first byte.")
            .fix("Redirect straight to the final URL.")),
        None => out.push(Finding::new("HTTP-002", Severity::Passed, host, format!("{} redirect(s)", chain.hops.len()))
            .evidence(summary.join(", "))),
    }
    out.push(if first_to_https {
        Finding::new("HTTP-001", Severity::Passed, host, "http:// redirects to https://")
    } else if chain.problem.is_some() && chain.hops.is_empty() && chain.last.is_none() {
        Finding::new("HTTP-001", Severity::Unknown, host, "plain HTTP not reachable")
            .evidence(summary.join(", "))
    } else {
        Finding::new("HTTP-001", Severity::Warning, host, "plain HTTP is served without a redirect to HTTPS")
            .evidence(summary.join(", "))
            .expected("http:// answering 301 or 308 to https://")
            .explain("Visitors and links that use http:// stay unencrypted; cookies and pages can be read and changed on the way.")
            .fix("Add a redirect_https route for the name on the HTTP listener.")
    });
}

fn max_age(cc: &str) -> Option<u64> {
    cc.split(',').find_map(|d| {
        let d = d.trim();
        d.strip_prefix("max-age=")
            .or_else(|| d.strip_prefix("s-maxage="))
            .and_then(|v| v.trim_matches('"').parse().ok())
    })
}

async fn page<R: Resolve>(client: &Client, dns: &Pinned<R>, host: &str, out: &mut Vec<Finding>) {
    let chain = follow(client, dns, Url::new(true, host, client.ports, "/"), true).await;
    let Some((url, r)) = chain.last else {
        out.push(
            Finding::new(
                "HTTP-003",
                Severity::Warning,
                host,
                "the HTTPS page could not be read",
            )
            .evidence(chain.problem.map(|p| p.1).unwrap_or_default())
            .expected("https://<name>/ answering with a page"),
        );
        return;
    };
    let ev = format!("{url} -> {}", r.status);
    out.push(match r.status {
        200..=299 => Finding::new("HTTP-003", Severity::Passed, host, format!("status {}", r.status)).evidence(ev),
        500..=599 => Finding::new("HTTP-003", Severity::Critical, host, format!("server error {}", r.status))
            .evidence(ev)
            .expected("2xx for the site's front page")
            .explain("The site answers with an error; 502/503/504 from the gateway mean its upstream is down or too slow.")
            .fix("See UPS-001 (doctor against the admin API) and the application's logs."),
        _ => Finding::new("HTTP-003", Severity::Warning, host, format!("status {}", r.status))
            .evidence(ev)
            .expected("2xx for the site's front page")
            .explain("The front page is refused or missing; sites behind authentication answer 401 or 403 here, which is expected for them.")
            .fix("Check the route's path and access rules (IP allow list, countries, networks, authentication) and the blocklist."),
    });
    let ms = r.ttfb.as_millis();
    out.push(match ms {
        0..=999 => Finding::new("HTTP-004", Severity::Passed, host, format!("first byte after {ms} ms")),
        1_000..=2_999 => Finding::new("HTTP-004", Severity::Recommendation, host, format!("first byte after {ms} ms"))
            .evidence(format!("{url}: {ms} ms from request to response head (one sample, from this host)"))
            .expected("under 1000 ms")
            .explain("A slow first byte delays everything else on the page; it is usually the application (or a cold cache), not the network.")
            .fix("Profile the application, or let the gateway's cache answer the page (middlewares.cache)."),
        _ => Finding::new("HTTP-004", Severity::Warning, host, format!("first byte after {ms} ms"))
            .evidence(format!("{url}: {ms} ms from request to response head (one sample, from this host)"))
            .expected("under 1000 ms")
            .explain("Visitors wait seconds before anything appears.")
            .fix("Profile the application, or let the gateway's cache answer the page (middlewares.cache)."),
    });
    security_headers(host, &r.headers, out);
    cookies(host, &r.headers, out);
    // Compression: asked for again with Accept-Encoding (the body above was
    // fetched as identity so it can be read).
    let html_type = header(&r.headers, "content-type").is_some_and(|c| c.contains("text/html"));
    match client.get(dns, &url, true, false).await {
        Ok((c, _)) => {
            let enc = header(&c.headers, "content-encoding").filter(|e| *e != "identity");
            out.push(match enc {
                Some(e) => Finding::new("PERF-001", Severity::Passed, host, format!("compressed ({e})")),
                None if r.body.len() < 1_024 => Finding::new("PERF-001", Severity::Passed, host, "small page, compression not needed"),
                None => Finding::new("PERF-001", Severity::Recommendation, host, "the page is sent uncompressed")
                    .evidence(format!("{} bytes, no Content-Encoding although gzip, br and zstd were accepted", r.body.len()))
                    .expected("gzip or Brotli for HTML, CSS and JavaScript")
                    .explain("Text compresses to a fraction of its size; uncompressed pages take longer on slow links.")
                    .fix("Turn on middlewares.compress for the route (keep it off for pages that mix secrets with reflected input: BREACH).")
                    .risk("Compression of responses that echo request input next to a secret can leak the secret (BREACH)."),
            });
        }
        Err(e) => out.push(
            Finding::new(
                "PERF-001",
                Severity::Unknown,
                host,
                "compression not measured",
            )
            .evidence(e),
        ),
    }
    let cc = header(&r.headers, "cache-control");
    out.push(match cc {
        Some(v) => Finding::new("PERF-002", Severity::Passed, host, "the page states a cache policy").evidence(format!("Cache-Control: {v}")),
        None => Finding::new("PERF-002", Severity::Recommendation, host, "the page states no cache policy")
            .evidence("no Cache-Control")
            .expected("Cache-Control on every response (no-cache for pages that change per visitor)")
            .explain("Without it browsers and shared caches guess from Last-Modified (heuristic freshness), which can serve stale pages or skip caching that would help.")
            .fix("Have the application send Cache-Control, or set middlewares.response_headers / browser_cache for static assets."),
    });
    let validators =
        header(&r.headers, "etag").is_some() || header(&r.headers, "last-modified").is_some();
    out.push(if validators {
        Finding::new(
            "PERF-003",
            Severity::Passed,
            host,
            "ETag or Last-Modified present",
        )
    } else {
        Finding::new(
            "PERF-003",
            Severity::Recommendation,
            host,
            "no ETag or Last-Modified",
        )
        .evidence("neither validator on the page")
        .expected("ETag or Last-Modified, so revalidation can answer 304")
        .explain(
            "A browser revalidating the page downloads it again in full instead of getting a 304.",
        )
        .fix("Let the application (or a static route) send ETag or Last-Modified.")
    });
    out.push(match header(&r.headers, "alt-svc") {
        Some(v) if v.contains("h3") => Finding::new("TLS-106", Severity::Passed, host, "HTTP/3 advertised")
            .evidence(format!("Alt-Svc: {v} (advertised; QUIC itself is not tested by Doctor)"))
            .heuristic(),
        _ => Finding::new("TLS-106", Severity::Recommendation, host, "HTTP/3 not advertised")
            .evidence("no h3 in Alt-Svc")
            .expected("Alt-Svc: h3=\":443\" when the gateway serves HTTP/3")
            .explain("HTTP/3 avoids head-of-line blocking on lossy mobile networks; browsers only try it after an Alt-Svc advertisement.")
            .fix("Set http3 on the HTTPS listener and open UDP port 443 (a gateway built from source needs the feature http3).")
            .heuristic(),
    });
    let size = r.body.len();
    out.push(if r.truncated {
        Finding::new("PERF-004", Severity::Warning, host, "the page is larger than Doctor reads")
            .evidence(format!("more than {} bytes", client.limits.max_body))
            .expected("an HTML document under 1 MiB")
            .explain("Large HTML delays the first render and costs mobile visitors data; it usually means inlined data or images.")
            .fix("Move inlined data, images and scripts out of the HTML; paginate long lists.")
    } else if size > 1024 * 1024 {
        Finding::new("PERF-004", Severity::Warning, host, format!("the page is {} KiB", size / 1024))
            .evidence(format!("{size} bytes of HTML"))
            .expected("an HTML document under 1 MiB")
            .explain("Large HTML delays the first render and costs mobile visitors data.")
            .fix("Move inlined data, images and scripts out of the HTML.")
    } else {
        Finding::new("PERF-004", Severity::Passed, host, format!("{} KiB of HTML", size / 1024))
    });
    if !html_type {
        return;
    }
    let text = String::from_utf8_lossy(&r.body);
    let tags = html::tags(&text);
    let blocking = html::blocking_scripts(&tags);
    let sheets = tags
        .iter()
        .filter(|t| t.in_head && html::is_stylesheet(t))
        .count();
    out.push(if blocking.is_empty() && sheets <= 4 {
        Finding::new("PERF-005", Severity::Passed, host, "no render-blocking scripts in the head").heuristic()
    } else {
        let srcs: Vec<&str> = blocking.iter().filter_map(|t| t.attr("src")).map(|s| s.split('?').next().unwrap_or(s)).collect();
        Finding::new("PERF-005", Severity::Recommendation, host, "render-blocking resources in the head")
            .evidence(format!("{} script(s) without async/defer: {}; {sheets} stylesheet(s)", blocking.len(), crate::config::list(&srcs)))
            .expected("scripts with defer or async; few stylesheets in the head")
            .explain("The browser stops rendering until each such script is downloaded and run (read from the HTML, not measured in a browser).")
            .fix("Add defer to scripts that do not need to run before the page shows; combine stylesheets.")
            .heuristic()
    });
    let mixed = html::mixed_content(&tags);
    out.push(if mixed.is_empty() {
        Finding::new("SEC-107", Severity::Passed, host, "no http:// resources on the HTTPS page").heuristic()
    } else {
        let hosts: Vec<String> = mixed.iter().filter_map(|u| Url::new(true, host, client.ports, "/").join(u, client.ports).ok()).map(|u| u.host).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let h: Vec<&str> = hosts.iter().map(String::as_str).collect();
        Finding::new("SEC-107", Severity::Warning, host, "the HTTPS page loads resources over http://")
            .evidence(format!("{} reference(s), from: {}", mixed.len(), crate::config::list(&h)))
            .expected("every resource over https://")
            .explain("Browsers block active mixed content (scripts, frames) and warn on passive content (images); a blocked script can break the page.")
            .fix("Change the references to https:// (or protocol-relative), e.g. the site URL setting of a CMS.")
            .heuristic()
    });
    resources(client, dns, host, &url, &tags, out).await;
}

fn security_headers(host: &str, h: &HeaderMap, out: &mut Vec<Finding>) {
    match header(h, "strict-transport-security") {
        None => out.push(Finding::new("SEC-101", Severity::Warning, host, "no Strict-Transport-Security")
            .expected("Strict-Transport-Security: max-age=31536000 (or more)")
            .explain("A visitor's first plain-HTTP request can be intercepted and kept on HTTP (SSL stripping).")
            .fix("Use the gateway's security_headers profile standard (CFG-004 proposes it).")),
        Some(v) => match max_age(v) {
            Some(a) if a < 15_552_000 => out.push(Finding::new("SEC-101", Severity::Recommendation, host, "a short HSTS max-age")
                .evidence(format!("Strict-Transport-Security: {v}"))
                .expected("max-age of at least 180 days (15552000)")
                .explain("Protection lapses between visits that are further apart than max-age.")
                .fix("Raise max-age once HTTPS works reliably for the name.")),
            _ => out.push(Finding::new("SEC-101", Severity::Passed, host, "HSTS present").evidence(v)),
        },
    }
    let simple = [
        (
            "SEC-102",
            "x-content-type-options",
            "X-Content-Type-Options: nosniff",
            "Browsers may guess a response's type and run an upload as a script.",
        ),
        (
            "SEC-104",
            "referrer-policy",
            "Referrer-Policy: strict-origin-when-cross-origin",
            "Full URLs (with tokens in query strings) are sent to other sites in the Referer header by older browsers.",
        ),
    ];
    for (id, name, want, why) in simple {
        out.push(match header(h, name) {
            Some(v) => {
                Finding::new(id, Severity::Passed, host, format!("{name} present")).evidence(v)
            }
            None => Finding::new(id, Severity::Recommendation, host, format!("no {want}"))
                .expected(want)
                .explain(why)
                .fix("Use the gateway's security_headers profile standard (CFG-004 proposes it)."),
        });
    }
    let csp_frame =
        header(h, "content-security-policy").is_some_and(|c| c.contains("frame-ancestors"));
    out.push(if header(h, "x-frame-options").is_some() || csp_frame {
        Finding::new("SEC-103", Severity::Passed, host, "framing policy present")
    } else {
        Finding::new(
            "SEC-103",
            Severity::Recommendation,
            host,
            "no framing policy",
        )
        .expected("X-Frame-Options: SAMEORIGIN or CSP frame-ancestors")
        .explain("Other sites can frame the page and trick visitors into clicks (clickjacking).")
        .fix("Use the gateway's security_headers profile standard (CFG-004 proposes it).")
    });
}

fn cookies(host: &str, h: &HeaderMap, out: &mut Vec<Finding>) {
    let mut insecure = Vec::new();
    let mut loose = Vec::new();
    let all: Vec<&str> = h
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    for c in &all {
        let mut parts = c.split(';');
        // Only the name: values are never shown.
        let name = parts
            .next()
            .and_then(|nv| nv.split('=').next())
            .unwrap_or("")
            .trim()
            .to_owned();
        let attrs: Vec<String> = parts.map(|a| a.trim().to_ascii_lowercase()).collect();
        if !attrs.iter().any(|a| a == "secure") {
            insecure.push(name.clone());
        }
        if !attrs.iter().any(|a| a == "httponly")
            || !attrs.iter().any(|a| a.starts_with("samesite="))
        {
            loose.push(name);
        }
    }
    if all.is_empty() {
        out.push(Finding::new(
            "SEC-105",
            Severity::Passed,
            host,
            "no cookies set on the page",
        ));
        return;
    }
    let names =
        |v: &[String]| crate::config::list(&v.iter().map(String::as_str).collect::<Vec<_>>());
    out.push(if insecure.is_empty() {
        Finding::new("SEC-105", Severity::Passed, host, "cookies are Secure")
    } else {
        Finding::new("SEC-105", Severity::Warning, host, "cookies without Secure on HTTPS")
            .evidence(format!("cookie names: {}", names(&insecure)))
            .expected("Secure on every cookie of an HTTPS site")
            .explain("The browser also sends these cookies over plain HTTP, where they can be read on the way.")
            .fix("Set the Secure attribute in the application (most frameworks have a setting for it).")
    });
    out.push(if loose.is_empty() {
        Finding::new("SEC-106", Severity::Passed, host, "cookies are HttpOnly with SameSite").heuristic()
    } else {
        Finding::new("SEC-106", Severity::Recommendation, host, "cookies without HttpOnly or SameSite")
            .evidence(format!("cookie names: {}", names(&loose)))
            .expected("HttpOnly on session cookies; an explicit SameSite")
            .explain("Scripts (an injected one included) can read cookies without HttpOnly; without SameSite the browser's default applies. Cookies meant for scripts need no HttpOnly, hence a recommendation.")
            .fix("Mark session cookies HttpOnly and set SameSite=Lax (or Strict) in the application.")
            .heuristic()
    });
}

async fn resources<R: Resolve>(
    client: &Client,
    dns: &Pinned<R>,
    host: &str,
    page: &Url,
    tags: &[html::Tag],
    out: &mut Vec<Finding>,
) {
    let mut urls = Vec::new();
    for t in tags {
        let r = if t.name == "script" {
            t.attr("src")
        } else if html::is_stylesheet(t) {
            t.attr("href")
        } else {
            None
        };
        let Some(r) = r else { continue };
        // Same host only: Doctor does not wander off to third parties.
        if let Ok(u) = page.join(r, client.ports)
            && u.host == page.host
            && u.https
            && !urls.contains(&u)
        {
            urls.push(u);
        }
        if urls.len() >= client.limits.max_resources {
            break;
        }
    }
    if urls.is_empty() {
        return;
    }
    let mut short = Vec::new();
    for u in &urls {
        let Ok((r, _)) = client.get(dns, u, false, false).await else {
            continue;
        };
        if !(200..300).contains(&r.status) {
            continue;
        }
        let cc = header(&r.headers, "cache-control").unwrap_or("");
        let long = cc.contains("immutable") || max_age(cc).is_some_and(|a| a >= 86_400);
        if !long {
            short.push(format!(
                "{} ({})",
                u.path.split('?').next().unwrap_or(&u.path),
                if cc.is_empty() {
                    "no Cache-Control"
                } else {
                    cc
                }
            ));
        }
    }
    out.push(if short.is_empty() {
        Finding::new("PERF-006", Severity::Passed, host, format!("{} static resource(s) cached for a day or more", urls.len()))
    } else {
        let s: Vec<&str> = short.iter().map(String::as_str).collect();
        Finding::new("PERF-006", Severity::Recommendation, host, "static resources with a short cache lifetime")
            .evidence(crate::config::list(&s))
            .expected("max-age of a day or more (a year with versioned file names)")
            .explain("Returning visitors download or revalidate scripts and stylesheets on every page.")
            .fix("Set middlewares.browser_cache on the route (a preset for common applications), or have the application send Cache-Control for its assets.")
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_age_is_read() {
        assert_eq!(max_age("public, max-age=600"), Some(600));
        assert_eq!(max_age("no-store"), None);
        assert_eq!(max_age("s-maxage=10"), Some(10));
    }
}
