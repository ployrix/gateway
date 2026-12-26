//! Ployrix Gateway: a reverse proxy whose routing lives in immutable,
//! atomically swapped snapshots.
//!
//! - [`control::Gateway`] applies configurations (validate, load
//!   certificates, bind listeners, persist the last known good document,
//!   swap) and owns health checks.
//! - [`server`] accepts connections; [`proxy`] routes and forwards requests
//!   reading only the current snapshot. No database, file or control-plane
//!   call is on the request path.
//! - [`admin`] exposes health, readiness, metrics, status and configuration.

// The futures of a connection hold many others: whether they may move to
// another thread takes the compiler more steps than its default allows,
// which a coming version refuses.
#![recursion_limit = "256"]

pub mod access_log;
pub mod acme;
pub mod admin;
pub mod admin_tls;
#[cfg(feature = "ai-gateway")]
pub mod ai_gateway;
#[cfg(feature = "api-gateway")]
pub mod api_gateway;
pub mod balancer;
pub mod blocklist;
pub mod browser_cache;
#[cfg(feature = "cache")]
pub mod cache;
pub mod cert_store;
pub mod cert_watch;
pub mod client;
pub mod cluster;
#[cfg(feature = "compression")]
pub mod compress;
mod conn_watch;
mod park;
#[doc(hidden)]
pub use park::debug_parks;
pub mod client_cert;
mod clock;
pub mod connection_workers;
pub mod content;
pub mod control;
pub(crate) mod cors;
#[cfg(feature = "dns-check")]
pub mod dns_check;
#[cfg(feature = "acme")]
pub mod dns_provider;
#[cfg(feature = "docker")]
pub mod docker;
#[cfg(feature = "hosting")]
mod document_root;
pub mod endpoint;
pub mod error_page;
pub mod explain;
#[cfg(feature = "hosting")]
pub mod fastcgi;
pub mod file_body;
#[cfg(feature = "hosting")]
pub mod folders;
pub mod forward_auth;
pub mod geoip;
#[doc(hidden)]
pub mod grpc_web;
mod h2_room;
pub mod health;
pub mod host;
mod http1_flat;
pub mod http1_server;
pub mod http1_upstream;
#[cfg(feature = "http3")]
pub mod http3;
#[cfg(feature = "hosting")]
mod kept_files;
#[cfg(feature = "kubernetes")]
pub mod kubernetes;
pub mod limits;
mod log_queue;
pub mod login_guard;
pub mod malformed;
pub mod memory;
pub mod metrics;
pub mod middleware;
pub mod mirror;
mod mounts;
pub mod net;
#[cfg(feature = "otel")]
pub mod otel;
mod overload;
#[cfg(feature = "hosting")]
pub mod php;
pub mod process_log;
pub mod proxy;
pub mod proxy_protocol;
pub mod quick;
pub mod recent;
mod request_slots;
mod resets;
pub mod resolve;
pub mod retry;
pub mod router;
pub mod security_headers;
mod seldom;
pub mod server;
pub mod shared_usage;
pub mod snapshot;
#[cfg(feature = "hosting")]
pub mod static_files;
pub mod sticky;
#[cfg(feature = "hosting")]
mod storage;
pub mod subcommand;
pub mod tcp;
pub mod tls;
#[cfg(feature = "acme")]
mod tls_alpn;
mod tls_socket;
mod tunnel;
pub mod udp;
mod upstream_tls;
mod waiting;
#[cfg(feature = "cache")]
pub mod warm;
#[cfg(feature = "zstd")]
mod zstd_kept;

pub use control::{Applied, ApplyError, Gateway, Status};
pub use ployrix_gateway_config as config;
