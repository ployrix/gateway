//! Kubernetes Gateway API for Ployrix Gateway.
//!
//! [`translate`] turns Gateway API objects (GatewayClass, Gateway,
//! HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, ReferenceGrant,
//! BackendTLSPolicy) plus the Services, EndpointSlices, TLS Secrets and
//! authorities they name into one gateway configuration document and the
//! status to write back. Ingresses of an IngressClass of the gateway's are
//! read as well. It is pure; the controller that watches the cluster feeds
//! it.

mod backend;
mod ingress;
pub mod model;
pub mod translate;

#[cfg(feature = "controller")]
pub mod controller;
#[cfg(feature = "controller")]
mod ingress_status;
#[cfg(feature = "controller")]
mod read;

pub use backend::PolicyStatus;
pub use translate::{LeftOut, Options, Status, Translation, translate, translate_without};

#[cfg(test)]
mod ingress_tests;
#[cfg(test)]
mod tests;
