//! The web application firewall's control code, shared by the Ployrix
//! platform and Ployrix Gateway's admin process (ADR G0009).
//!
//! The engine is not here: it is Coraza with the OWASP CRS inside Caddy, the
//! pinned image in [`image`]. This crate only builds and reads text and JSON
//! for it, and does no I/O:
//!
//! - [`WafSettings`] and the gateway's per-route [`policy::WafPolicy`]: typed
//!   settings and exclusions. Nobody writes SecLang; every value is a
//!   number, an enum or a string limited to characters that cannot leave the
//!   slot the renderer puts it in.
//! - [`render`]: the directives of one site and the whole Caddy
//!   configuration of the WAF.
//! - [`log`]: Caddy's JSON log into events, dropping matched data and query
//!   strings inside the parser.
//! - [`crs`]: the rule table of the pinned CRS.

pub mod crs;
pub mod image;
pub mod log;
mod path;
pub mod policy;
pub mod render;
mod settings;

pub use path::{MAX_PATH_LEN, canonical_path};
pub use settings::*;
