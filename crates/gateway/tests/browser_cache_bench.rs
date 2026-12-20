//! Cost of browser cache policies, measured in process (ignored by
//! default; run in release):
//!
//! ```text
//! cargo test --release -p ployrix-gateway --test browser_cache_bench -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `policy_step_cost`: nanoseconds for the request look and the response
//! step of one asset, one bypassed page, and nothing (no policy).
//! `throughput_with_and_without_a_policy`: requests per second through
//! the gateway to a local upstream for a route without middlewares, the
//! same route with a policy answering a page it leaves alone, and an asset
//! it sets headers on; rounds interleaved so drift hits all alike.

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response};
use ployrix_gateway::Gateway;
use ployrix_gateway::browser_cache::Policy;
use ployrix_gateway::config::BrowserCache;
use serde_json::json;
use std::hint::black_box;
use std::time::Instant;

#[test]
#[ignore = "benchmark"]
fn policy_step_cost() {
    let b: BrowserCache = serde_json::from_value(json!({"preset": "static"})).expect("policy");
    let p = Policy::new(&b, false);
    let n = 2_000_000u32;
    let run = |path: &str, ct: &'static str| {
        let req = Request::get(path).body(()).expect("request");
        let start = Instant::now();
        for _ in 0..n {
            let mut r = Response::new(ployrix_gateway::client::empty());
            r.headers_mut()
                .insert("content-type", http::HeaderValue::from_static(ct));
            let a = p.ask(black_box(&req));
            p.apply(a, &mut r);
            black_box(&r);
        }
        start.elapsed().as_nanos() as f64 / f64::from(n)
    };
    // The same response built without any policy step: the baseline.
    let base = {
        let start = Instant::now();
        for _ in 0..n {
            let mut r = Response::new(ployrix_gateway::client::empty());
            r.headers_mut()
                .insert("content-type", http::HeaderValue::from_static("text/css"));
            black_box(&r);
        }
        start.elapsed().as_nanos() as f64 / f64::from(n)
    };
    let asset = run("/assets/site.css", "text/css");
    let versioned = run("/wp-includes/s.css?ver=6.4.2", "text/css");
    let page = run("/blog/post/", "text/html");
    println!(
        "policy step (ns/request, response build included): none {base:.0}, page bypassed {page:.0}, asset {asset:.0}, hashed/versioned asset {versioned:.0}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark"]
async fn throughput_with_and_without_a_policy() {
    let up = upstream("bench").await;
    let doc = |mw: Option<serde_json::Value>| {
        let mut route = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                               "action": {"type": "forward", "upstream": "u"}});
        if let Some(m) = mw {
            route["middlewares"] = m;
        }
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [route]
        })
    };
    let start = |cfg: serde_json::Value| async move {
        let gw = Gateway::new(None);
        gw.apply(config(cfg)).await.expect("valid");
        let addr = gw.listener_addr("web").await.expect("addr");
        (gw, HttpClient::new(addr))
    };
    let (_a, plain) = start(doc(None)).await;
    let (_b, with) = start(doc(Some(json!({"browser_cache": {"preset": "static"}})))).await;
    // The common upstream answers text/plain: the asset case is measured
    // with the step's own cost above; here the policy runs its request
    // look and response checks on every request.
    let cases: [(&str, &HttpClient, &str); 3] = [
        ("no policy", &plain, "/app.css"),
        ("policy, page", &with, "/page"),
        ("policy, asset path", &with, "/app.css"),
    ];
    let conns = 32;
    let per = 2_000;
    let mut totals = [0f64; 3];
    for _round in 0..5 {
        for (i, (_, c, path)) in cases.iter().enumerate() {
            let t = Instant::now();
            let mut tasks = Vec::new();
            for _ in 0..conns {
                let c = (*c).clone();
                let path = path.to_string();
                tasks.push(tokio::spawn(async move {
                    for _ in 0..per {
                        let r = c
                            .send("a.test", http::Method::GET, &path, Bytes::new(), &[])
                            .await;
                        black_box(r);
                    }
                }));
            }
            for t in tasks {
                t.await.expect("task");
            }
            totals[i] += f64::from(conns * per) / t.elapsed().as_secs_f64();
        }
    }
    for (i, (name, _, _)) in cases.iter().enumerate() {
        println!(
            "{name}: {:.0} requests/s (mean of 5 rounds)",
            totals[i] / 5.0
        );
    }
}
