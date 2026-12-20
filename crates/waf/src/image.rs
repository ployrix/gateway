//! The pin of the WAF image: the OWASP CRS project's Coraza + Caddy image
//! with Ployrix's fixed engine settings, boot configuration and vendored
//! CRS application plugins, tagged `ployrix/waf:<crs>-r<REV>`.
//!
//! The build context (Dockerfile, `base.conf`, boot files, plugins) is built
//! by `deploy/waf/build-image.sh` (from `deploy/waf/image` in a standalone
//! Gateway checkout); the pins it is built from live here so every consumer
//! agrees on the image, the CRS version and the paths inside the container.

/// The image revision. Bump it with every change of the build context or
/// [`BASE`] (Ployrix's fingerprint test says so).
pub const REV: u32 = 1;

/// Repository of the locally built image: `ployrix/waf:<crs>-r<REV>`. It is
/// in Ployrix's reserved image namespace, so no app can name it.
pub const REPOSITORY: &str = "ployrix/waf";

/// Value of the `dev.ployrix.role` label on the image and the container.
pub const ROLE: &str = "waf";

/// The OWASP CRS version in [`BASE`] (`ver:'OWASP_CRS/…'` in its rules).
pub const CRS_VERSION: &str = "4.25.2";

/// `ghcr.io/coreruleset/coraza-crs:4.25-caddy-alpine-lts` (Caddy v2.11.9,
/// CRS 4.25.2) by its multi-arch index digest, checked 2026-12-06 with
/// `docker buildx imagetools inspect` and pulled for the spike.
pub const BASE: &str = "ghcr.io/coreruleset/coraza-crs@sha256:7c8e510f2300898951a4bb5fd714800a5b19c2b310204dc3eb771b6516083774";

/// Where the image keeps Ployrix's files.
pub const ETC_DIR: &str = "/etc/ployrix-waf";
/// The admin socket's directory in the container (a bind mount of the
/// host directory the controlling process reads).
pub const RUN_DIR: &str = "/run/ployrix-waf";
/// The admin socket in the container.
pub const ADMIN_SOCKET: &str = "/run/ployrix-waf/admin.sock";
/// The log directory in the container (a bind mount).
pub const LOG_DIR: &str = "/var/log/ployrix-waf";
/// The log file in the container.
pub const LOG_FILE: &str = "/var/log/ployrix-waf/waf.log";
/// The admin port inside the container in development mode
/// (`boot-tcp.json`).
pub const DEV_ADMIN_PORT: u16 = 2019;
/// The CRS rules in the base image.
pub const CRS_RULES: &str = "/opt/coraza/owasp-crs/rules";
/// The port requests to protected sites arrive on.
pub const SITES_PORT: u16 = 8080;
/// The port of the health listener the proxy in front checks.
pub const HEALTH_PORT: u16 = 8081;

/// `ployrix/waf:<CRS_VERSION>-r<REV>`.
pub fn tag() -> String {
    format!("{REPOSITORY}:{CRS_VERSION}-r{REV}")
}

/// The build arguments: exactly `BASE`.
pub fn build_args() -> [(&'static str, &'static str); 1] {
    [("BASE", BASE)]
}

/// Whether `reference` is a WAF image of another revision or CRS version
/// than this release's, which housekeeping may remove.
pub fn is_old_revision(reference: &str) -> bool {
    reference
        .strip_prefix(REPOSITORY)
        .and_then(|r| r.strip_prefix(':'))
        .is_some_and(|t| t != tag().trim_start_matches(REPOSITORY).trim_start_matches(':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_is_pinned_by_index_digest() {
        let (name, digest) = BASE.split_once('@').unwrap();
        assert_eq!(name, "ghcr.io/coreruleset/coraza-crs");
        let hex = digest.strip_prefix("sha256:").unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        );
    }

    #[test]
    fn tags() {
        assert_eq!(tag(), format!("ployrix/waf:{CRS_VERSION}-r{REV}"));
        assert!(!is_old_revision(&tag()));
        assert!(is_old_revision(&format!(
            "ployrix/waf:{CRS_VERSION}-r{}",
            REV + 1
        )));
        assert!(is_old_revision("ployrix/waf:4.24.0-r1"));
        assert!(!is_old_revision("ployrix/php:8.4-r1"));
        assert_eq!(build_args(), [("BASE", BASE)]);
        assert!(ADMIN_SOCKET.starts_with(RUN_DIR) && LOG_FILE.starts_with(LOG_DIR));
    }
}
