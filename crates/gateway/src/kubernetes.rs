//! The gateway as the target of the Kubernetes Gateway API controller
//! (feature `kubernetes`).

use crate::tls::CertError;
use crate::{ApplyError, Gateway};
use ployrix_gateway_config::GatewayConfig;
use ployrix_gateway_kubernetes::controller::{self, Applier, ApplyFailure, Held, Settings};
use ployrix_gateway_kubernetes::model::CertFiles;
use std::sync::Arc;

pub use ployrix_gateway_kubernetes::controller::kube::Client;
pub use ployrix_gateway_kubernetes::{
    controller::{LOOK_AGAIN, START_LIMIT, Settings as ControllerSettings},
    translate::Options,
};

struct Target(Arc<Gateway>, Arc<rustls::crypto::CryptoProvider>);

impl Applier for Target {
    async fn apply(&self, config: GatewayConfig) -> Result<(), ApplyFailure> {
        match self.0.apply(config).await {
            Ok(_) => Ok(()),
            Err(ApplyError::Certificate(
                CertError::Read { name, .. } | CertError::Invalid { name, .. },
            )) => Err(ApplyFailure::Certificate(name)),
            Err(e @ ApplyError::Bind { address, .. }) => {
                Err(ApplyFailure::Port(address.port(), e.to_string()))
            }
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

    fn not_valid_for(&self, files: &CertFiles, hosts: &[String]) -> Vec<String> {
        match crate::tls::read_pem_file(&files.cert_path, false) {
            Ok((pem, _)) => crate::tls::not_valid_for(&pem, hosts),
            Err(_) => hosts.to_vec(),
        }
    }

    fn authority_ok(&self, pem: &str) -> bool {
        crate::upstream_tls::authority_ok(pem, &self.1)
    }
}

/// Runs the controller against `gw` until the process ends; returns only
/// when the cluster cannot be served (no Gateway API, API unreachable at
/// start, or not fully listed within `start_limit`).
pub async fn run(client: Client, settings: Settings, gw: Arc<Gateway>) -> Result<(), String> {
    run_with(client, settings, gw, &mut Held::default()).await
}

async fn run_with(
    client: Client,
    settings: Settings,
    gw: Arc<Gateway>,
    held: &mut Held,
) -> Result<(), String> {
    controller::run(client, settings, Target(gw, crate::tls::provider()), held)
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

/// [`run`], started again `retry` after a start that failed, for as long as
/// the process lives. Ending the process would take the routes of a last
/// known good document down with the API server, and a supervisor that backs
/// off would come back later than this does. Until a configuration is
/// applied `/readyz` says so.
pub async fn serve(
    client: Client,
    settings: Settings,
    gw: Arc<Gateway>,
    retry: std::time::Duration,
) -> ! {
    // What this process knows of the cluster outlives a start that failed.
    let mut held = Held::default();
    loop {
        let run = run_with(client.clone(), settings.clone(), gw.clone(), &mut held);
        if let Err(e) = run.await {
            let live = if gw.snapshot().generation == 0 {
                "nothing is served yet"
            } else {
                "the last known good configuration stays live"
            };
            tracing::error!(error = %e, retry_seconds = retry.as_secs(), "Kubernetes controller could not start; {live}");
        }
        tokio::time::sleep(retry).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An API server without objects; until `answers` is set it accepts
    /// connections and says nothing.
    async fn api_server(answers: Arc<AtomicBool>) -> Client {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", l.local_addr().expect("addr"));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        match s.read_u8().await {
                            Ok(b) => head.push(b),
                            Err(_) => return,
                        }
                    }
                    let watch = String::from_utf8_lossy(&head).contains("watch=");
                    if watch || !answers.load(Ordering::SeqCst) {
                        // Held open until the client goes.
                        let _ = s.read_u8().await;
                        return;
                    }
                    let body = r#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"1"},"items":[]}"#;
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(answer.as_bytes()).await;
                });
            }
        });
        Client::try_from(controller::kube::Config::new(url.parse().expect("url"))).expect("client")
    }

    /// A cluster that does not answer at start changes nothing, with or
    /// without a last known good document, and is served once it answers.
    #[tokio::test]
    async fn a_cluster_that_answers_late_is_served_and_nothing_is_lost_before() {
        let one = || GatewayConfig::from_json(br#"{"version":1}"#).expect("document");
        for live in [false, true] {
            // First: it installs the process's TLS provider, as in the binary.
            let state = std::env::temp_dir().join(format!("pgw-k8s-{}-{live}", std::process::id()));
            let gw = Gateway::new(None);
            if live {
                gw.apply(one()).await.expect("apply");
            }
            let before = gw.snapshot().generation;
            let answers = Arc::new(AtomicBool::new(false));
            let settings = Settings {
                options: Options {
                    controller_name: "example.test/gateway".into(),
                    bind: std::net::IpAddr::from([127, 0, 0, 1]),
                    template: one(),
                    reserved_ports: Default::default(),
                    own_ips: Default::default(),
                    memory: 512 << 20,
                },
                state_dir: state.clone(),
                write_status: false,
                addresses: Vec::new(),
                start_limit: Duration::from_secs(3),
                look_again: ployrix_gateway_kubernetes::controller::LOOK_AGAIN,
            };
            let client = api_server(answers.clone()).await;
            let task = tokio::spawn(serve(
                client,
                settings,
                gw.clone(),
                Duration::from_millis(50),
            ));
            // Past the first start's limit.
            tokio::time::sleep(Duration::from_millis(3500)).await;
            assert!(!task.is_finished());
            assert_eq!(gw.snapshot().generation, before, "live: {live}");
            answers.store(true, Ordering::SeqCst);
            for _ in 0..400 {
                if gw.snapshot().generation > before {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(gw.snapshot().generation > before, "live: {live}");
            task.abort();
            let _ = std::fs::remove_dir_all(state);
        }
    }
}
