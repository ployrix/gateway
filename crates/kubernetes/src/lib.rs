//! Kubernetes Gateway API for Ployrix Gateway.
//!
//! [`translate`] turns Gateway API objects (GatewayClass, Gateway,
//! HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, ReferenceGrant) plus the
//! Services, EndpointSlices and TLS Secrets they name into one gateway
//! configuration document and the status to write back. It is pure; the
//! controller that watches the cluster feeds it.

pub mod model;
pub mod translate;

#[cfg(feature = "controller")]
pub mod controller;

pub use translate::{Options, Status, Translation, translate, translate_without};

#[cfg(test)]
mod tests;
