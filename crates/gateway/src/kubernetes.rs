//! The gateway as the target of the Kubernetes Gateway API controller
//! (feature `kubernetes`).

use crate::tls::CertError;
use crate::{ApplyError, Gateway};
use ployrix_gateway_config::GatewayConfig;
use ployrix_gateway_kubernetes::controller::{self, Applier, ApplyFailure, Settings};
use ployrix_gateway_kubernetes::model::CertFiles;
use std::sync::Arc;

pub use ployrix_gateway_kubernetes::controller::kube::Client;
pub use ployrix_gateway_kubernetes::{
    controller::Settings as ControllerSettings, translate::Options,
};

struct Target(Arc<Gateway>, Arc<rustls::crypto::CryptoProvider>);

impl Applier for Target {
    async fn apply(&self, config: GatewayConfig) -> Result<(), ApplyFailure> {
        match self.0.apply(config).await {
            Ok(_) => Ok(()),
            Err(ApplyError::Certificate(
                CertError::Read { name, .. } | CertError::Invalid { name, .. },
            )) => Err(ApplyFailure::Certificate(name)),
            Err(e) => Err(ApplyFailure::Other(e.to_string())),
        }
    }

    fn certificate_ok(&self, files: &CertFiles) -> bool {
        let c = ployrix_gateway_config::Certificate {
            name: "kubernetes-check".into(),
            hosts: Vec::new(),
            cert_path: files.cert_path.clone(),
            key_path: files.key_path.clone(),
            default: false,
        };
        crate::tls::check(&c, &self.1).is_ok()
    }
}

/// Runs the controller against `gw` until the process ends; returns only
/// when the cluster cannot be served (no Gateway API, API unreachable at
/// start).
pub async fn run(client: Client, settings: Settings, gw: Arc<Gateway>) -> Result<(), String> {
    controller::run(client, settings, Target(gw, crate::tls::provider()))
        .await
        .map_err(|e| e.to_string())
}

/// A client from the in-cluster service account, else the kubeconfig.
pub async fn client() -> Result<Client, String> {
    controller::client().await.map_err(|e| e.to_string())
}

/// A client from a kubeconfig file.
pub async fn client_from(path: &std::path::Path) -> Result<Client, String> {
    controller::client_from(path)
        .await
        .map_err(|e| e.to_string())
}
