//! Minimal SMTP client for email notifications (re-exported from `ployrix_smtp`).

pub use ployrix_smtp::{Mail, Security, Server, default_roots, valid_address};

/// Sends one message using `ployrix-gateway` as the generated `Message-ID` domain.
pub fn send(
    server: &Server<'_>,
    mail: &Mail<'_>,
    roots: std::sync::Arc<rustls::RootCertStore>,
) -> Result<(), String> {
    ployrix_smtp::send_from_domain(server, mail, roots, "ployrix-gateway")
}
