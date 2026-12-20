//! Every check Doctor has, by id. DOCTOR.md documents each one; a test
//! keeps the two in step.

use crate::finding::{Area, Basis, Category};

/// What a check is.
#[derive(Debug, Clone, Copy)]
pub struct CheckInfo {
    pub id: &'static str,
    pub category: Category,
    pub area: Area,
    pub basis: Basis,
    /// What it looks at, in a few words.
    pub name: &'static str,
}

const fn c(
    id: &'static str,
    category: Category,
    area: Area,
    basis: Basis,
    name: &'static str,
) -> CheckInfo {
    CheckInfo {
        id,
        category,
        area,
        basis,
        name,
    }
}

use Area::{Performance as P, Reliability as R, Security as S};
use Basis::{Heuristic as H, Measured as M};
use Category as K;

pub const CHECKS: &[CheckInfo] = &[
    // The document (offline).
    c("CFG-001", K::Config, R, M, "document is valid"),
    c(
        "CFG-002",
        K::Config,
        S,
        M,
        "settings the gateway warns about",
    ),
    c(
        "CFG-003",
        K::Config,
        S,
        M,
        "overload protection on public listeners",
    ),
    c(
        "CFG-004",
        K::Config,
        S,
        M,
        "security headers on HTTPS routes",
    ),
    c(
        "CFG-005",
        K::Config,
        S,
        H,
        "HSTS includeSubDomains on an apex name",
    ),
    c(
        "CFG-006",
        K::Config,
        R,
        M,
        "per-client limit behind a shared address",
    ),
    c(
        "CFG-007",
        K::Config,
        S,
        M,
        "client-side timeouts switched off",
    ),
    c("CFG-008", K::Config, R, M, "upstream timeouts"),
    c(
        "CFG-009",
        K::Config,
        R,
        M,
        "health checking of multi-target upstreams",
    ),
    c(
        "CFG-010",
        K::Config,
        S,
        M,
        "HTTP routes for names served over HTTPS",
    ),
    c(
        "CFG-011",
        K::Performance,
        P,
        M,
        "browser caching for public static files",
    ),
    c(
        "CFG-012",
        K::Performance,
        P,
        M,
        "compression for public static files",
    ),
    c("CFG-013", K::Security, S, M, "paired HTTP and HTTPS routes"),
    // Certificate files (offline).
    c(
        "TLS-001",
        K::Tls,
        R,
        M,
        "certificate and key files readable",
    ),
    c("TLS-002", K::Tls, R, M, "certificate expiry"),
    c("TLS-003", K::Tls, R, M, "certificate chain in the file"),
    c("TLS-004", K::Tls, S, M, "private key file permissions"),
    c("TLS-005", K::Tls, R, M, "key matches certificate"),
    // The running gateway (admin API).
    c("LIVE-001", K::Gateway, R, M, "admin API reachable"),
    c("LIVE-002", K::Gateway, R, M, "last document refused"),
    c("LIVE-003", K::Gateway, R, M, "listeners bound"),
    c("ACME-001", K::Tls, R, M, "ACME certificate state"),
    c(
        "TLS-007",
        K::Tls,
        R,
        M,
        "certificate files refused by the gateway",
    ),
    c("UPS-001", K::Upstream, R, M, "upstream target health"),
    c("UPS-002", K::Upstream, R, M, "upstream names resolve"),
    c("UPS-003", K::Upstream, R, M, "upstream error rate"),
    c(
        "UPS-004",
        K::Upstream,
        R,
        M,
        "targets reachable from this host",
    ),
    c("PRV-001", K::Gateway, R, M, "Docker provider connected"),
    c(
        "PRV-002",
        K::Gateway,
        R,
        M,
        "containers refused by the provider",
    ),
    c(
        "CACHE-001",
        K::Performance,
        P,
        M,
        "response cache hit ratio",
    ),
    // The host.
    c(
        "RES-001",
        K::Resources,
        R,
        M,
        "open-files limit for the connection limit",
    ),
    c("RES-002", K::Resources, R, M, "memory limit for the cache"),
    c("RES-003", K::Resources, R, M, "free disk space"),
    c("RES-004", K::Resources, P, M, "CPU quota"),
    c("HOST-001", K::Host, R, M, "listener ports free"),
    c("HOST-002", K::Host, R, M, "clock synchronised"),
    // Public names (`--domain`).
    c("DNS-001", K::Dns, R, M, "name resolves"),
    c("DNS-002", K::Dns, R, M, "IPv6 address published"),
    c("DNS-003", K::Dns, S, M, "addresses allowed for probing"),
    c("NET-001", K::Dns, R, M, "IPv4 reachable"),
    c("NET-002", K::Dns, R, M, "IPv6 reachable"),
    c("HTTP-001", K::Http, S, M, "HTTP redirects to HTTPS"),
    c("HTTP-002", K::Http, R, M, "redirect chain"),
    c("HTTP-003", K::Http, R, M, "status of the page"),
    c("HTTP-004", K::Http, P, M, "time to first byte"),
    c("TLS-101", K::Tls, S, M, "HTTPS certificate valid"),
    c("TLS-102", K::Tls, R, M, "served certificate expiry"),
    c("TLS-103", K::Tls, R, M, "served certificate chain"),
    c("TLS-104", K::Tls, S, M, "TLS versions"),
    c("TLS-105", K::Tls, P, M, "HTTP/2 through ALPN"),
    c("TLS-106", K::Tls, P, H, "HTTP/3 advertised"),
    c("SEC-101", K::Security, S, M, "Strict-Transport-Security"),
    c("SEC-102", K::Security, S, M, "X-Content-Type-Options"),
    c("SEC-103", K::Security, S, M, "framing policy"),
    c("SEC-104", K::Security, S, M, "Referrer-Policy"),
    c("SEC-105", K::Security, S, M, "cookies marked Secure"),
    c(
        "SEC-106",
        K::Security,
        S,
        H,
        "cookies marked HttpOnly and SameSite",
    ),
    c("SEC-107", K::Security, S, H, "mixed content"),
    c("PERF-001", K::Performance, P, M, "compression"),
    c("PERF-002", K::Performance, P, M, "page cache policy"),
    c("PERF-003", K::Performance, P, M, "ETag or Last-Modified"),
    c("PERF-004", K::Performance, P, M, "page size"),
    c(
        "PERF-005",
        K::Performance,
        P,
        H,
        "render-blocking resources",
    ),
    c("PERF-006", K::Performance, P, M, "static resource lifetime"),
];

/// The catalogue entry of `id`. Every id a check emits is listed; an
/// unlisted one is a bug that tests catch, and gets a neutral entry here
/// rather than a panic.
pub fn info(id: &'static str) -> CheckInfo {
    CHECKS
        .iter()
        .find(|c| c.id == id)
        .copied()
        .unwrap_or(c(id, K::Gateway, R, M, "unlisted"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_documented() {
        let mut seen = std::collections::HashSet::new();
        let doc = include_str!("../../../docs/DOCTOR.md");
        for c in CHECKS {
            assert!(seen.insert(c.id), "{} listed twice", c.id);
            assert!(
                doc.contains(&format!("`{}`", c.id)),
                "{} is not documented in docs/DOCTOR.md",
                c.id
            );
        }
    }
}
