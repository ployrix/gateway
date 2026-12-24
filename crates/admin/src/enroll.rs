//! The node's side of remote-node enrollment (ADR-G0013), run on the
//! gateway node's host: `ployrix-gateway-admin node enroll` and
//! `node renew`. The node makes its own key (it never leaves the node),
//! sends a certificate request proved with the invite (or its renewal
//! secret), checks the panel's answer with the same secret, and writes the
//! files the gateway's `--admin-tls-*` flags and `--admin-token-file` read.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::nodes::{Granted, granted_parts, request_parts};

const KEY: &str = "admin-tls.key";
const CERT: &str = "admin-tls.crt";
const CLIENT_CA: &str = "client-ca.crt";
const TOKEN: &str = "admin-token";
const RENEW: &str = "renew.secret";
const META: &str = "node.json";

/// `node.json` in the node directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeMeta {
    pub name: String,
    pub panel: String,
    pub not_after: i64,
}

/// What the gateway on this node needs after an enrollment.
#[derive(Debug)]
pub struct Enrolled {
    pub dir: PathBuf,
    pub name: String,
    pub not_after: i64,
}

impl Enrolled {
    /// The gateway flags that use the written files.
    pub fn flags(&self) -> String {
        let p = |f: &str| self.dir.join(f).display().to_string();
        format!(
            "--admin-tls-cert {} --admin-tls-key {} --admin-client-ca {} --admin-token-file {}",
            p(CERT),
            p(KEY),
            p(CLIENT_CA),
            p(TOKEN)
        )
    }
}

fn nonce() -> Result<String, String> {
    use base64::Engine;
    let mut b = [0u8; 24];
    getrandom::fill(&mut b).map_err(|_| "no randomness available")?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

fn tls_for(panel_ca: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, String> {
    let Some(p) = panel_ca else {
        return Ok(Arc::new(crate::outbound::client_config()));
    };
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let bytes = std::fs::read(p).map_err(|e| format!("--panel-ca {}: {e}", p.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&bytes) {
        roots
            .add(c.map_err(|_| format!("--panel-ca {}: not PEM", p.display()))?)
            .map_err(|e| format!("--panel-ca {}: {e}", p.display()))?;
    }
    #[allow(deprecated)] // ring: the provider the rest of the panel uses
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
        .map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct Request<'a> {
    name: &'a str,
    nonce: &'a str,
    csr: &'a str,
    proof: String,
}

async fn ask(
    panel: &str,
    panel_ca: Option<&Path>,
    path: &str,
    req: &Request<'_>,
    secret: &[u8],
) -> Result<Granted, String> {
    let e = crate::outbound::parse(panel, "--panel")?;
    let tls = tls_for(panel_ca)?;
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let (status, answer) =
        crate::outbound::post_json(&e, &tls, path, body, 64 * 1024, Duration::from_secs(30))
            .await?;
    if status != 200 {
        let v: serde_json::Value = serde_json::from_slice(&answer).unwrap_or_default();
        return Err(format!(
            "the panel refused ({status}): {}",
            v["error"].as_str().unwrap_or("no reason given")
        ));
    }
    let g: Granted =
        serde_json::from_slice(&answer).map_err(|_| "the panel's answer is not understood")?;
    if g.name != req.name || !crate::pki::mac_ok(secret, &granted_parts(req.nonce, &g), &g.proof) {
        return Err(
            "the answer is not proved by the invite: it did not come from the panel that made the invite; nothing was written"
                .into(),
        );
    }
    if !crate::pki::names(&g.cert_pem).contains(&crate::pki::node_dns(&g.name)) {
        return Err("the certificate does not name this node; nothing was written".into());
    }
    Ok(g)
}

/// Creates the node directory (0700) or checks an existing one: a real
/// directory, not a link.
fn prepare(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("{}: is a symbolic link", dir.display()));
        }
        Ok(m) if !m.is_dir() => return Err(format!("{}: not a directory", dir.display())),
        Ok(_) => {}
        Err(_) => {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)
                .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
        }
    }
    Ok(())
}

/// Writes `name` in `dir` atomically with `mode`, never through a link.
/// Root gives the file to whoever owns the folder: the gateway runs under
/// an account of its own, and a renewed key it cannot read would end its
/// admin API.
fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let r = o
        .open(&tmp)
        .and_then(|mut f| {
            as_the_folder(&f, dir)?;
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, dir.join(name)));
    if let Err(err) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {err}", dir.join(name).display()));
    }
    Ok(())
}

/// Gives `f`, made by root in the folder `dir` of another account, to that
/// account and its group.
#[cfg(unix)]
fn as_the_folder(f: &std::fs::File, dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let (file, folder) = (f.metadata()?, std::fs::metadata(dir)?);
    if file.uid() == 0 && folder.uid() != 0 {
        std::os::unix::fs::fchown(f, Some(folder.uid()), Some(folder.gid()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn as_the_folder(_: &std::fs::File, _: &Path) -> std::io::Result<()> {
    Ok(())
}

/// `node enroll`: enrolls this host's gateway with the panel at `panel`.
pub async fn enroll(
    panel: &str,
    invite: &str,
    dir: &Path,
    panel_ca: Option<&Path>,
) -> Result<Enrolled, String> {
    let (name, secret) = crate::pki::parse_invite(invite)?;
    prepare(dir)?;
    let (key_pem, csr) = crate::pki::node_request(&name)?;
    let nonce = nonce()?;
    let proof = hex::encode(crate::pki::mac(
        &secret,
        &request_parts("enroll", &name, &nonce, &csr),
    ));
    let req = Request {
        name: &name,
        nonce: &nonce,
        csr: &csr,
        proof,
    };
    let g = ask(panel, panel_ca, "api/v1/nodes/enroll", &req, &secret).await?;
    let (token, renew) = crate::pki::derive(&secret, &nonce);
    write(dir, KEY, key_pem.as_bytes(), 0o600)?;
    write(dir, CERT, g.cert_pem.as_bytes(), 0o644)?;
    write(dir, CLIENT_CA, g.ca_pem.as_bytes(), 0o644)?;
    write(dir, TOKEN, token.as_bytes(), 0o600)?;
    write(dir, RENEW, hex::encode(renew).as_bytes(), 0o600)?;
    let meta = NodeMeta {
        name: name.clone(),
        panel: panel.to_owned(),
        not_after: g.not_after,
    };
    write(
        dir,
        META,
        &serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?,
        0o644,
    )?;
    Ok(Enrolled {
        dir: dir.to_owned(),
        name,
        not_after: g.not_after,
    })
}

/// `node renew`: a new key and certificate for this node; the gateway
/// picks them up at its next admin connection.
pub async fn renew(dir: &Path, panel_ca: Option<&Path>) -> Result<Enrolled, String> {
    let meta: NodeMeta = serde_json::from_slice(
        &std::fs::read(dir.join(META))
            .map_err(|e| format!("{}: {e} (enroll first)", dir.join(META).display()))?,
    )
    .map_err(|e| format!("{}: {e}", dir.join(META).display()))?;
    let secret = hex::decode(
        std::fs::read_to_string(dir.join(RENEW))
            .map_err(|e| format!("{}: {e}", dir.join(RENEW).display()))?
            .trim(),
    )
    .map_err(|_| format!("{}: damaged", dir.join(RENEW).display()))?;
    let (key_pem, csr) = crate::pki::node_request(&meta.name)?;
    let nonce = nonce()?;
    let proof = hex::encode(crate::pki::mac(
        &secret,
        &request_parts("renew", &meta.name, &nonce, &csr),
    ));
    let req = Request {
        name: &meta.name,
        nonce: &nonce,
        csr: &csr,
        proof,
    };
    let g = ask(&meta.panel, panel_ca, "api/v1/nodes/renew", &req, &secret).await?;
    // Key first: until the certificate follows, the gateway keeps the
    // pair it loaded (a key that does not match is refused, not used).
    write(dir, KEY, key_pem.as_bytes(), 0o600)?;
    write(dir, CERT, g.cert_pem.as_bytes(), 0o644)?;
    write(dir, CLIENT_CA, g.ca_pem.as_bytes(), 0o644)?;
    let meta = NodeMeta {
        not_after: g.not_after,
        ..meta
    };
    write(
        dir,
        META,
        &serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())?,
        0o644,
    )?;
    Ok(Enrolled {
        dir: dir.to_owned(),
        name: meta.name,
        not_after: g.not_after,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    /// A renewed key can be read by the account the folder belongs to, and
    /// by nobody else; what was there before is replaced whole.
    #[test]
    fn files_belong_to_whoever_owns_the_folder() {
        let dir = std::env::temp_dir().join(format!("pgw-enroll-own-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        // Only root can give a folder away; elsewhere this is the user's.
        let given = std::os::unix::fs::chown(&dir, Some(65_532), Some(65_532)).is_ok();
        write(&dir, "node.key", b"old", 0o600).expect("written");
        write(&dir, "node.key", b"new", 0o600).expect("replaced");
        let file = dir.join("node.key");
        let (m, d) = (
            std::fs::metadata(&file).expect("file"),
            std::fs::metadata(&dir).expect("dir"),
        );
        assert_eq!((m.uid(), m.permissions().mode() & 0o777), (d.uid(), 0o600));
        if given {
            assert_eq!((m.uid(), m.gid()), (65_532, 65_532));
        }
        assert_eq!(std::fs::read(&file).expect("read"), b"new");
        assert_eq!(
            std::fs::read_dir(&dir).expect("dir").count(),
            1,
            "nothing left behind"
        );
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}
