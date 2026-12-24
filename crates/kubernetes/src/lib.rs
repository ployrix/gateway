//! Kubernetes Gateway API for Ployrix Gateway.
//!
//! [`translate`] turns Gateway API objects (GatewayClass, Gateway,
//! HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, ReferenceGrant,
//! BackendTLSPolicy) plus the Services, EndpointSlices, TLS Secrets and
//! authorities they name into one gateway configuration document and the status to write back. It is pure; the
//! controller that watches the cluster feeds it.

mod backend;
pub mod model;
pub mod translate;

#[cfg(feature = "controller")]
pub mod controller;

pub use backend::PolicyStatus;
pub use translate::{LeftOut, Options, Status, Translation, translate, translate_without};

#[cfg(test)]
mod tests;
