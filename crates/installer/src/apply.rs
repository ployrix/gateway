//! Installing, upgrading, repairing and removing, each as a transaction:
//! every change is journaled and undone in reverse order when a later step
//! fails, so a failed install leaves the system as it was.

use crate::checks::Place;
use crate::manage::table::utc;
use crate::panel_db::{DatabaseCopy, KeptDatabase, PanelFolder};
use crate::plan::{self, Answers, Manifest, Mode, Owned, Tls};
use crate::ports;
use crate::sys::{Host, RunLock, sha256_hex, write_file};
use ployrix_gateway_admin::accounts::Revoked;
use ployrix_gateway_admin::earlier;
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::rbac::Role;
use ployrix_gateway_admin::release;
use ployrix_gateway_admin::store::{Result as StoreResult, Store};
use ployrix_gateway_admin::web::mail;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Secrets typed in the installer; wiped from memory when dropped, never
/// written anywhere but the admin store (hashed or sealed).
#[derive(Default)]
pub struct Secrets {
    pub admin_password: Zeroizing<String>,
    /// The TOTP secret the administrator enrolled in the installer; `None`:
    /// the panel asks for enrollment at the first sign-in.
    pub totp_secret: Option<Zeroizing<Vec<u8>>>,
    pub recovery_codes: Vec<Zeroizing<String>>,
    pub smtp_password: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

/// Checks that the services answer; swapped out in tests.
pub trait Health: Send + Sync {
    /// The gateway's `/healthz` through its admin API.
    fn gateway(&self, api: &GatewayApi) -> impl Future<Output = Result<(), String>> + Send;
    /// The gateway serves a configuration (its `/readyz`), asked up to
    /// `tries` times.
    fn gateway_configured(
        &self,
        api: &GatewayApi,
        tries: u32,
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// What the gateway does not serve of its stored configuration
    /// because this build lacks a module for it (`left_out` of its
    /// `/status`).
    fn gateway_left_out(
        &self,
        api: &GatewayApi,
    ) -> impl Future<Output = Result<LeftOut, String>> + Send;
    /// The gateway routes to the panel: a target of the panel's upstream
    /// ([`plan::PANEL_ROUTE`]) passed the gateway's health check, so the
    /// panel's address answers through the gateway instead of 503.
    fn panel_route(&self, api: &GatewayApi) -> impl Future<Output = Result<(), String>> + Send;
    /// `GET path` on a loopback port answers 200.
    fn http(&self, port: u16, path: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// `GET path` on a Unix socket answers 200 (root's, in terminal mode:
    /// the installer runs as root, so this also proves root is admitted).
    fn socket(&self, socket: &str, path: &str) -> impl Future<Output = Result<(), String>> + Send;
}

/// Parts of the stored configuration a gateway leaves out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// How many there are.
    pub total: u64,
    /// The ones the gateway lists, as `path (what)`.
    pub parts: Vec<String>,
}

/// The management API's health, where the mode serves it. A panel with a
/// hostname is reached through the gateway: its loopback port answering is
/// not enough, the gateway must route to it too (until its health check
/// has passed the panel's address answers 503), so "Installed" or
/// "Upgraded" is said only once the panel answers where people open it.
async fn api_health<H: Health>(health: &H, host: &Host, a: &Answers) -> Result<(), String> {
    api_health_within(health, host, a, ROUTE_CAP).await
}

/// [`api_health`], waiting at most `cap` for the gateway's route.
async fn api_health_within<H: Health>(
    health: &H,
    host: &Host,
    a: &Answers,
    cap: Duration,
) -> Result<(), String> {
    match a.mode {
        Mode::Terminal => health.socket(plan::ROOT_SOCKET, "/api/v1/health").await,
        _ => {
            health.http(a.panel_port, "/api/v1/health").await?;
            if a.mode == Mode::Panel {
                // Root's socket too: `sudo ployrix-gateway manage` on this
                // server needs it in both modes.
                health.socket(plan::ROOT_SOCKET, "/api/v1/health").await?;
            }
            if a.mode == Mode::Panel && a.panel_host.is_some() {
                let api = gateway_api(host)?;
                // Capped here whatever the check does, so neither an
                // install, an upgrade nor its rollback waits longer.
                let routed = tokio::time::timeout(cap, health.panel_route(&api))
                    .await
                    .unwrap_or_else(|_| {
                        Err(format!(
                            "after {} s, the gateway has not answered whether it routes to the panel",
                            cap.as_secs()
                        ))
                    });
                routed.map_err(|e| {
                    format!(
                        "the admin panel answers on 127.0.0.1:{}, but the gateway does not route to it: {e}; {} answers 503 until it does (journalctl -u ployrix-gateway -u ployrix-gateway-admin says why)",
                        a.panel_port,
                        a.public_url()
                    )
                })?;
            }
            Ok(())
        }
    }
}

/// Whether the gateway's readback of an upstream (`GET /upstreams/<id>`)
/// has a target it routes to. The readback flattens the upstream, so its
/// `targets` are at the top. A target counts when the gateway routes to it
/// (`healthy`, false only when an active health check fails) and nothing
/// holds it out (`health` is not `unhealthy` or `failing`): `healthy` when
/// a health check passed, `unchecked` for an upstream without one.
fn upstream_ready(v: &serde_json::Value) -> bool {
    v["targets"].as_array().is_some_and(|t| {
        t.iter().any(|t| {
            t["healthy"] == true && !matches!(t["health"].as_str(), Some("unhealthy" | "failing"))
        })
    })
}

/// How long [`Health::panel_route`] waits for the gateway to route to the
/// panel, in all.
const ROUTE_WAIT: Duration = Duration::from_secs(30);

/// How long one question to the gateway may take while waiting for its
/// route to the panel.
const ROUTE_ASK: Duration = Duration::from_secs(2);

/// The hard cap [`api_health`] puts on any [`Health::panel_route`].
const ROUTE_CAP: Duration = Duration::from_secs(ROUTE_WAIT.as_secs() + ROUTE_ASK.as_secs());

/// Real checks with retries (services take a moment to start).
#[derive(Debug, Default)]
pub struct Live;

const TRIES: u32 = 30;

impl Health for Live {
    async fn gateway(&self, api: &GatewayApi) -> Result<(), String> {
        let mut last = String::new();
        for _ in 0..TRIES {
            match api.get("/healthz").await {
                Ok(a) if a.status.is_success() => return Ok(()),
                Ok(a) => last = format!("answered {}", a.status),
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err(format!("the gateway is not healthy: {last}"))
    }

    async fn gateway_configured(&self, api: &GatewayApi, tries: u32) -> Result<(), String> {
        let mut last = String::new();
        for n in 0..tries {
            if n > 0 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            match api.get("/readyz").await {
                Ok(a) if a.status.is_success() => return Ok(()),
                Ok(a) => last = format!("answered {}", a.status),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn gateway_left_out(&self, api: &GatewayApi) -> Result<LeftOut, String> {
        let a = api.get("/status").await?;
        if !a.status.is_success() {
            return Err(format!("GET /status answered {}", a.status));
        }
        let v = a.json();
        let parts: Vec<String> = v["left_out"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| {
                format!(
                    "{} ({})",
                    u["path"].as_str().unwrap_or("?"),
                    u["what"].as_str().unwrap_or("?")
                )
            })
            .collect();
        Ok(LeftOut {
            total: v["left_out_total"].as_u64().unwrap_or(parts.len() as u64),
            parts,
        })
    }

    async fn panel_route(&self, api: &GatewayApi) -> Result<(), String> {
        let path = format!("/upstreams/{}", plan::PANEL_ROUTE);
        let deadline = tokio::time::Instant::now() + ROUTE_WAIT;
        let mut last = String::from("the gateway did not answer");
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(left.min(ROUTE_ASK), api.get(&path)).await {
                Ok(Ok(a)) if a.status.is_success() && upstream_ready(&a.json()) => return Ok(()),
                // The configuration served has no route to the panel (one
                // an operator changed): nothing to wait for.
                Ok(Ok(a)) if a.status == http::StatusCode::NOT_FOUND => return Ok(()),
                Ok(Ok(a)) if a.status.is_success() => {
                    last = "it does not route to any target of the panel yet (its health check has not passed the panel)".into();
                }
                Ok(Ok(a)) => last = format!("GET {path} answered {}", a.status),
                Ok(Err(e)) => last = e,
                Err(_) => last = format!("GET {path} took longer than {} s", ROUTE_ASK.as_secs()),
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(left.min(Duration::from_millis(500))).await;
        }
        Err(format!("after {} s, {last}", ROUTE_WAIT.as_secs()))
    }

    async fn http(&self, port: u16, path: &str) -> Result<(), String> {
        let mut last = String::new();
        for _ in 0..TRIES {
            match get(port, path).await {
                Ok(s) if s.is_success() => return Ok(()),
                Ok(s) => last = format!("answered {s}"),
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err(format!("127.0.0.1:{port}{path} is not healthy: {last}"))
    }

    async fn socket(&self, socket: &str, path: &str) -> Result<(), String> {
        let mut last = String::new();
        for _ in 0..TRIES {
            match get_unix(socket, path).await {
                Ok(s) if s.is_success() => return Ok(()),
                Ok(s) => last = format!("answered {s}"),
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err(format!("{socket}{path} is not healthy: {last}"))
    }
}

/// How long one question to the panel may take, with the way to it.
const ASK: Duration = Duration::from_secs(5);

#[cfg(unix)]
async fn get_unix(socket: &str, path: &str) -> Result<http::StatusCode, String> {
    ask(
        tokio::net::UnixStream::connect(socket),
        "localhost",
        path,
        ASK,
    )
    .await
}

#[cfg(not(unix))]
async fn get_unix(_: &str, _: &str) -> Result<http::StatusCode, String> {
    Err("Unix sockets need a Unix system".into())
}

async fn get(port: u16, path: &str) -> Result<http::StatusCode, String> {
    let way = tokio::net::TcpStream::connect(("127.0.0.1", port));
    ask(way, &format!("127.0.0.1:{port}"), path, ASK).await
}

/// `GET path` over the connection that `way` makes.
async fn ask<S>(
    way: impl Future<Output = std::io::Result<S>>,
    host: &str,
    path: &str,
    within: Duration,
) -> Result<http::StatusCode, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use http_body_util::Empty;
    let answer = async {
        let io = hyper_util::rt::TokioIo::new(way.await.map_err(|e| e.to_string())?);
        let (mut send, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(conn);
        let req = http::Request::get(path)
            .header("host", host)
            .body(Empty::<bytes::Bytes>::new())
            .map_err(|e| e.to_string())?;
        let r = send.send_request(req).await.map_err(|e| e.to_string())?;
        Ok(r.status())
    };
    tokio::time::timeout(within, answer)
        .await
        .unwrap_or_else(|_| Err(format!("no answer in {} s", within.as_secs_f64())))
}

/// A step's progress, shown by the interface (never contains secrets).
pub type Progress<'a> = &'a mut (dyn FnMut(&str) + Send);

enum Undo {
    Remove(PathBuf),
    Restore(PathBuf, Vec<u8>, u32),
    RemoveTree(PathBuf),
    RemoveDir(PathBuf),
    /// A folder moved aside (`install --fresh`): moved back.
    Rename {
        now: PathBuf,
        back: PathBuf,
    },
    DeleteUser(String),
    Disable(String),
    DaemonReload,
    /// A kept folder given to root alone ([`Tx::lock_kept`]): its owner,
    /// group and mode put back.
    Top(PathBuf, crate::own::Top),
}

/// The journal of one operation.
pub struct Tx<'h> {
    host: &'h Host,
    undo: Vec<Undo>,
    owned: Vec<Owned>,
    users: Vec<String>,
    /// The user id of each account in `users`, read right after creating it.
    user_ids: std::collections::BTreeMap<String, u32>,
    /// Changes made that no rollback takes back, said with the failure.
    not_undone: Vec<String>,
    /// Kept folders given to root alone ([`Tx::lock_kept`]) and not yet
    /// given back ([`Tx::hand_back`]): nothing else changes their owner or
    /// mode while they are root's.
    locked: std::collections::BTreeSet<String>,
    /// The kept sessions and tokens were revoked during this attempt.
    revoked: bool,
}

impl std::fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tx({} steps)", self.undo.len())
    }
}

#[cfg(unix)]
fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map_or(0o644, |m| m.permissions().mode() & 0o7777)
}
#[cfg(not(unix))]
fn mode_of(_: &Path) -> u32 {
    0o644
}

/// The user id of the account `name`, if it exists.
fn user_id(host: &Host, name: &str) -> Option<u32> {
    let o = host.run("id", &["-u", "--", name]);
    if !o.ok {
        return None;
    }
    o.stdout.trim().parse().ok()
}

impl<'h> Tx<'h> {
    pub fn new(host: &'h Host) -> Self {
        Self {
            host,
            undo: Vec::new(),
            owned: Vec::new(),
            users: Vec::new(),
            user_ids: std::collections::BTreeMap::new(),
            not_undone: Vec::new(),
            locked: std::collections::BTreeSet::new(),
            revoked: false,
        }
    }

    /// Gives a kept folder (the folder itself) to root alone, root:root
    /// 0700, before it is checked: from then on its service account, or
    /// anything still running as it, cannot reach into it while root
    /// judges and opens what is there. [`Tx::hand_back`] gives it back
    /// right before its unit starts; a rollback puts back the owner, group
    /// and mode it had. The undo is journaled with what the folder had
    /// before anything is changed, so a change that fails half-way (the
    /// owner changed, the mode not) is put back too.
    pub(crate) fn lock_kept(&mut self, path: &str) -> Result<crate::own::Top, String> {
        let p = self.host.path(path);
        let mut had = None;
        let r = crate::own::set_top_noting(&p, Some(root_ids(self.host)), 0o700, |w| {
            had = Some(w);
        });
        if let Some(w) = had {
            self.undo.push(Undo::Top(p, w));
        }
        let was = r.map_err(|e| {
            not_reusable(
                path,
                &format!("it cannot be given to root alone first ({e})"),
            )
        })?;
        self.locked.insert(path.to_owned());
        Ok(was)
    }

    /// Gives a kept folder back exactly as a fresh install leaves it
    /// ([`fresh_top`]): everything in it to its account (and that
    /// account's group, [`Tx::chown`]), then the folder itself to that
    /// account, the group and the mode a fresh install gives it. The
    /// country databases get exactly what the panel's own download gives
    /// them ([`GEOIP_FILE`]).
    pub(crate) fn hand_back(&mut self, path: &str) -> Result<(), String> {
        let (owner, group, mode) =
            fresh_top(path).ok_or_else(|| format!("{path} is not a folder the installer keeps"))?;
        let given = if path == plan::GEOIP_DIR {
            let (file_owner, file_group, file_mode) = GEOIP_FILE;
            if self.host.live {
                let (uid, gid) = (self.ids(file_owner)?.0, self.ids(file_group)?.1);
                crate::own::give_files(&self.host.path(path), uid, gid, Some(file_mode))?
            } else {
                crate::own::Given::default()
            }
        } else {
            self.chown(path, owner)?
        };
        owned_whole(given.left_alone())?;
        let top = if self.host.live {
            Some((self.ids(owner)?.0, self.ids(group)?.1))
        } else {
            None
        };
        crate::own::set_top(&self.host.path(path), top, mode)?;
        self.locked.remove(path);
        Ok(())
    }

    /// Writes a file the installation owns, keeping what was there to put
    /// back on failure.
    pub fn write(&mut self, path: &str, data: &[u8], mode: u32) -> Result<(), String> {
        let p = self.host.path(path);
        self.parents(&p)?;
        match std::fs::read(&p) {
            Ok(old) => self.undo.push(Undo::Restore(p.clone(), old, mode_of(&p))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.undo.push(Undo::Remove(p.clone()));
            }
            // Something is there that cannot be kept for undoing (a
            // directory, an unreadable file): never replace it, and never
            // journal its removal.
            Err(e) => return Err(format!("{}: {e}; it was left as it is", p.display())),
        }
        write_file(&p, data, mode).map_err(|e| format!("{}: {e}", p.display()))?;
        self.owned.retain(|o| o.path != path);
        self.owned.push(Owned {
            path: path.into(),
            sha256: sha256_hex(data),
        });
        Ok(())
    }

    /// [`Tx::write`] for a file the operator may edit (a unit, the
    /// configuration file). When what is there now is neither what this
    /// writes nor what the installer last wrote there (as its record or a
    /// plain uninstall's record says), it is copied to `<path>.bak` first,
    /// with its mode, and the note returned says so: an operator's edit is
    /// never lost without a word. The copy is the operator's: no record
    /// names it, so uninstall and purge leave it.
    pub fn write_keeping(
        &mut self,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<Option<String>, String> {
        let p = self.host.path(path);
        let note = match std::fs::read(&p) {
            Ok(old) if old != data && !installer_wrote(self.host, path, &old) => {
                let bak_path = format!("{path}.bak");
                let bak = self.host.path(&bak_path);
                match std::fs::read(&bak) {
                    Ok(prev) => self
                        .undo
                        .push(Undo::Restore(bak.clone(), prev, mode_of(&bak))),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        self.undo.push(Undo::Remove(bak.clone()));
                    }
                    Err(e) => return Err(format!("{}: {e}; it was left as it is", bak.display())),
                }
                write_file(&bak, &old, mode_of(&p))
                    .map_err(|e| format!("{}: {e}", bak.display()))?;
                let dropped = dropped_flags(&old, data);
                Some(if dropped.is_empty() {
                    format!(
                        "{path} had changes the installer did not make; it is rewritten, and the earlier file is kept as {bak_path}"
                    )
                } else {
                    format!(
                        "{path} had changes the installer did not make; it is rewritten, and the earlier file is kept as {bak_path}. Options it had that the new one has not: {}. To keep options of your own, put them in a drop-in ({path}.d/*.conf, which the installer never rewrites) instead",
                        dropped.join(", ")
                    )
                })
            }
            _ => None,
        };
        self.write(path, data, mode)?;
        Ok(note)
    }

    /// Creates missing parent directories, removed again on failure.
    pub(crate) fn parents(&mut self, p: &Path) -> Result<(), String> {
        let mut missing = Vec::new();
        let mut d = p.parent();
        while let Some(dir) = d {
            if dir.exists() {
                break;
            }
            missing.push(dir.to_path_buf());
            d = dir.parent();
        }
        for dir in missing.into_iter().rev() {
            std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            // Not left to the caller's umask: under 077 the services'
            // accounts could not pass through to their own files. What
            // must be private is a file or a directory with its own mode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            self.undo.push(Undo::RemoveDir(dir));
        }
        Ok(())
    }

    /// A new directory tree (refused if it exists: never mixed with older
    /// data), removed entirely on failure.
    pub fn new_tree(&mut self, path: &str) -> Result<PathBuf, String> {
        let p = self.host.path(path);
        if std::fs::symlink_metadata(&p).is_ok() {
            return Err(not_reusable(path, "it is data of an earlier installation"));
        }
        self.parents(&p)?;
        std::fs::create_dir(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        self.undo.push(Undo::RemoveTree(p.clone()));
        Ok(p)
    }

    /// A system account (no login, no home), if it does not exist.
    pub fn user(&mut self, name: &str) -> Result<(), String> {
        self.user_as(name, None)
    }

    /// [`Tx::user`], made with the user id `uid` when one is given and no
    /// account has it: an account a plain uninstall kept and someone
    /// deleted since comes back with the id its kept files belong to.
    pub fn user_as(&mut self, name: &str, uid: Option<u32>) -> Result<(), String> {
        if !self.host.live {
            return Ok(());
        }
        if self.host.run("id", &["-u", name]).ok {
            return Ok(());
        }
        let uid = uid
            .filter(|u| *u != 0 && !self.host.run("getent", &["passwd", &u.to_string()]).ok)
            .map(|u| u.to_string());
        let mut args = vec![
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
        ];
        if let Some(u) = &uid {
            args.extend(["--uid", u.as_str()]);
        }
        args.push(name);
        self.host.must("useradd", &args)?;
        self.undo.push(Undo::DeleteUser(name.into()));
        self.users.push(name.into());
        let uid = user_id(self.host, name)
            .ok_or_else(|| format!("{name} was created but its user id cannot be read (id -u)"))?;
        self.user_ids.insert(name.into(), uid);
        Ok(())
    }

    /// Gives `path` to root and the group `group`.
    pub fn chgrp(&mut self, path: &str, group: &str) -> Result<(), String> {
        if !self.host.live {
            return Ok(());
        }
        self.host
            .must(
                "chown",
                &[
                    "--",
                    &format!("root:{group}"),
                    &self.host.path(path).to_string_lossy(),
                ],
            )
            .map(drop)
    }

    /// Gives `path` (a file, or a folder with everything in it) to the
    /// account `name`, in this process and through descriptors
    /// ([`crate::own::give`]): the tree may belong to an unprivileged
    /// account that plants links in it, so no link is followed, and a file
    /// of another owner with a second name is left alone. Answers what was
    /// left alone ([`crate::own::Given`]).
    pub fn chown(&mut self, path: &str, name: &str) -> Result<crate::own::Given, String> {
        if !self.host.live {
            return Ok(crate::own::Given::default());
        }
        let (uid, gid) = self.ids(name)?;
        crate::own::give(&self.host.path(path), uid, gid)
    }

    /// The user id and primary group id of the account `name`.
    fn ids(&self, name: &str) -> Result<(u32, u32), String> {
        let id = |flag: &str| -> Result<u32, String> {
            let o = self.host.must("id", &[flag, "--", name])?;
            o.stdout
                .trim()
                .parse()
                .map_err(|_| format!("id {flag} {name}: not a number: {:?}", o.stdout.trim()))
        };
        Ok((id("-u")?, id("-g")?))
    }

    /// Has systemd read the units that were written; on failure it reads the
    /// old ones again.
    pub fn daemon_reload(&mut self) -> Result<(), String> {
        if !self.host.live {
            return Ok(());
        }
        // Noted first: one that fails may have read some of them.
        self.undo.push(Undo::DaemonReload);
        self.host.must("systemctl", &["daemon-reload"]).map(drop)
    }

    /// Enables and starts a unit; on failure it is stopped and disabled.
    pub fn start(&mut self, unit: &str) -> Result<(), String> {
        if !self.host.live {
            return Ok(());
        }
        self.undo.push(Undo::Disable(unit.into()));
        self.host
            .must("systemctl", &["enable", "--now", unit])
            .map(drop)
    }

    /// Files written so far (for the installation record).
    pub fn owned(&self) -> &[Owned] {
        &self.owned
    }

    /// Undoes every journaled change, newest first; returns what could
    /// not be undone. systemd reads its units again when all of them are as
    /// they were: until then it goes on with the new ones.
    pub fn rollback(mut self) -> Vec<String> {
        let mut left = Vec::new();
        let mut reload = false;
        while let Some(u) = self.undo.pop() {
            let r = match u {
                Undo::Remove(p) => {
                    std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))
                }
                Undo::Restore(p, data, mode) => {
                    write_file(&p, &data, mode).map_err(|e| format!("{}: {e}", p.display()))
                }
                Undo::RemoveTree(p) => match std::fs::remove_dir_all(&p) {
                    // Made by someone else's step that never ran (systemd's
                    // state folder of a unit that did not start).
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    r => r.map_err(|e| format!("{}: {e}", p.display())),
                },
                Undo::RemoveDir(p) => {
                    std::fs::remove_dir(&p).map_err(|e| format!("{}: {e}", p.display()))
                }
                Undo::Rename { now, back } => std::fs::rename(&now, &back)
                    .map_err(|e| format!("{} back to {}: {e}", now.display(), back.display())),
                Undo::DeleteUser(n) => self.host.must("userdel", &[&n]).map(drop),
                Undo::Disable(unit) => self
                    .host
                    .must("systemctl", &["disable", "--now", &unit])
                    .map(drop),
                // At the end: the units were written before systemd read
                // them, so they are not back yet.
                Undo::DaemonReload => {
                    reload = true;
                    Ok(())
                }
                Undo::Top(p, was) => {
                    crate::own::set_top(&p, Some((was.uid, was.gid)), was.mode).map(drop)
                }
            };
            if let Err(e) = r {
                left.push(e);
            }
        }
        // systemd starts a service with the unit it read last, not with the
        // one on disk.
        if reload && let Err(e) = self.host.must("systemctl", &["daemon-reload"]) {
            left.push(e);
        }
        left
    }
}

/// A new admin token: readable by root and the gateway's group (the
/// gateway and, through `SupplementaryGroups=`, the panel).
fn write_token(tx: &mut Tx<'_>) -> Result<(), String> {
    let token = Zeroizing::new(ployrix_security::random_token().map_err(|e| e.to_string())?);
    tx.write(plan::GATEWAY_TOKEN, token.as_bytes(), 0o640)?;
    tx.chgrp(plan::GATEWAY_TOKEN, plan::USER_GATEWAY)
}

/// For trees the installer made itself a moment ago, and for kept trees
/// it checked before reusing them ([`crate::own::check_kept`]): nothing in
/// them can be a link, a special file or a file with a second name, so an
/// entry left alone for any of those reasons is an error, never a note.
fn owned_whole(left: Vec<String>) -> Result<(), String> {
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "not given to the service account, because it is a link, a special file or a file with more than one name (a hard link), which the installer never leaves there: {}. Look at how it got there; to start anew, run {}, which moves the kept data aside and deletes nothing",
            left.join(", "),
            fresh("--answers <file> …")
        ))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// How far a release folder is trusted. Decided once, before anything
/// from the folder is placed on the system.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    /// The Ed25519 key releases must be signed with. `None`: there is no
    /// key to verify with (an installer built without one).
    pub key: Option<[u8; 32]>,
    /// `--allow-unsigned`: install programs nothing can verify. Only for an
    /// installer without a key; one with a key never skips the check.
    pub allow_unsigned: bool,
    /// `--allow-downgrade`: `upgrade` may put an older release, or one
    /// whose version is unknown, over the installed one.
    pub allow_downgrade: bool,
    /// `--accept-left-out`: `upgrade` may install a release that lacks a
    /// module the stored configuration uses; those parts stop being
    /// served. Without it such an upgrade is rolled back.
    pub accept_left_out: bool,
}

impl Trust {
    /// This build's policy: the release key compiled into it
    /// ([`plan::release_key`]) and the operator's flags.
    pub fn of_this_build(allow_unsigned: bool, allow_downgrade: bool) -> Result<Self, String> {
        let key = plan::release_key()
            .map(|k| {
                release::parse_public(k).map_err(|e| {
                    format!("the release key built into this installer is not valid: {e}; it cannot verify a release, so nothing is installed")
                })
            })
            .transpose()?;
        Ok(Self {
            key,
            allow_unsigned,
            allow_downgrade,
            accept_left_out: false,
        })
    }

    /// Refuses, before any question is asked, what [`install`] and
    /// [`upgrade`] would refuse for this policy whatever the folder holds.
    pub fn usable(&self) -> Result<(), String> {
        match (self.key, self.allow_unsigned) {
            (Some(_), true) => Err(PINNED_NO_OVERRIDE.into()),
            (None, false) => Err(NO_KEY.into()),
            _ => Ok(()),
        }
    }
}

const NO_KEY: &str = "this installer was built without a release public key (a developer or self-built binary), so it cannot verify that the programs it would install are a genuine release. Nothing was installed. Use the installer of an official release, or pass --allow-unsigned to install the programs UNVERIFIED";
const PINNED_NO_OVERRIDE: &str = "--allow-unsigned is refused: this installer has a built-in release key and installs only releases signed with it";

const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_SIGNATURE: u64 = 1024;

/// The programs of a release folder, read once and checked as the
/// [`Trust`] demands; what is installed is exactly these bytes.
pub(crate) struct Release {
    gateway: Vec<u8>,
    admin: Option<Vec<u8>>,
    /// `None`: the folder has no installer program (unverified folders
    /// only; a signed release always has one).
    installer: Option<Vec<u8>>,
    /// The version the signed manifest names; for an unverified folder,
    /// what its manifest claims, if it has one.
    version: Option<String>,
}

/// A regular file of at most `max` bytes; `Ok(None)` if it is not there.
fn read_small(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    // A FIFO put in the file's place must not keep the installer waiting.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NONBLOCK);
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut data = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(Some(data))
}

/// The folder's manifest, once its signature holds for `key`.
fn signed_manifest(bundle: &Path, key: &[u8; 32]) -> Result<release::Manifest, String> {
    let need = |name: &str, max: u64| {
        read_small(&bundle.join(name), max)?.ok_or_else(|| {
            format!(
                "{} has no {name}: a release folder holds {} and {} beside the programs (download the whole release)",
                bundle.display(),
                release::MANIFEST,
                release::SIGNATURE
            )
        })
    };
    let bytes = need(release::MANIFEST, MAX_MANIFEST)?;
    let sig = need(release::SIGNATURE, MAX_SIGNATURE)?;
    release::verify_signature(&bytes, &sig, key).map_err(|e| {
        format!(
            "{}: {e} (the signature in {} does not hold for the release key this installer trusts)",
            bundle.display(),
            release::SIGNATURE
        )
    })?;
    let m = release::Manifest::parse(&bytes)?;
    canonical(&bytes, &m).map_err(|e| format!("{}: {e}", release::MANIFEST))?;
    Ok(m)
}

/// What a signed manifest must be beyond valid JSON, so that every reader
/// of it (this installer, the panel, `scripts/verify-release.sh`) sees the
/// same release: no name twice in any object (readers differ in which one
/// they take), the version in its one spelling (no leading zeros), hashes
/// in lower case. Release tooling writes nothing else.
fn canonical(bytes: &[u8], m: &release::Manifest) -> Result<(), String> {
    use serde::de::DeserializeSeed;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    UniqueNames
        .deserialize(&mut de)
        .and_then(|()| de.end())
        .map_err(|e| e.to_string())?;
    let core = m.version.split('-').next().unwrap_or_default();
    if core.split('.').any(|n| n.len() > 1 && n.starts_with('0')) {
        return Err(format!(
            "version {:?} is written with a leading zero; a release names its version in one way only",
            m.version
        ));
    }
    for (name, a) in &m.assets {
        if a.sha256.len() != 64
            || !a
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "{name}: the SHA-256 is not 64 lower-case hexadecimal digits"
            ));
        }
    }
    Ok(())
}

/// Reads any JSON value and fails on an object that names a member twice.
struct UniqueNames;

impl<'de> serde::de::DeserializeSeed<'de> for UniqueNames {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for UniqueNames {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(UniqueNames)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = std::collections::BTreeSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !seen.insert(name.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "{name:?} is given twice in one object"
                )));
            }
            map.next_value_seed(UniqueNames)?;
        }
        Ok(())
    }
}

/// A release signed this long ago is worth a second look.
const OLD_RELEASE_DAYS: u64 = 365;

/// Seconds since 1970 of `YYYY-MM-DDThh:mm:ssZ` (the manifest's `released`).
fn released_at(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let shape = b"0000-00-00T00:00:00Z";
    if b.len() != shape.len()
        || !b.iter().zip(shape).all(|(c, s)| {
            if *s == b'0' {
                c.is_ascii_digit()
            } else {
                c == s
            }
        })
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| text[r].parse::<u64>().ok();
    let (y, mo, d, h, mi, sec) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if y < 1970
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || sec > 60
    {
        return None;
    }
    // Days from the civil date (proleptic Gregorian), March-based years.
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + h * 3600 + mi * 60 + sec)
}

/// A note about the age of a signed release, if it deserves one. Never a
/// refusal: the newest release of a line can be old, a server's clock can
/// be wrong, and an installation without network access must still work.
/// What stops an old release from replacing a newer one is the version
/// order (`upgrade` refuses to go back), not the date.
fn age_note(released: Option<&str>, now: u64) -> Option<String> {
    let released = released?;
    let Some(at) = released_at(released) else {
        return Some(format!(
            "note: the release's date ({released:?}) is not a UTC time like 2026-01-31T12:00:00Z; it was not judged"
        ));
    };
    let days = now.saturating_sub(at) / 86_400;
    if days > OLD_RELEASE_DAYS {
        return Some(format!(
            "WARNING: this release was signed on {released}, {days} days ago. It is genuine, but check that no newer release exists before relying on it"
        ));
    }
    if at > now + 86_400 {
        return Some(format!(
            "note: the release is dated {released}, later than this server's clock; check the clock"
        ));
    }
    None
}

/// The version an unverified folder's manifest claims, if it has one.
fn claimed_version(bundle: &Path) -> Option<String> {
    let bytes = read_small(&bundle.join(release::MANIFEST), MAX_MANIFEST).ok()??;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v["version"].as_str().map(str::to_owned))
        .filter(|v| release::Version::parse(v).is_ok())
}

/// Reads the programs an installation needs (`panel`: also the panel and
/// the installer) and checks them, all before anything is placed. With a
/// key: the manifest's signature, then every program's SHA-256 against the
/// signed manifest. Without one nothing can be verified, which is refused
/// unless the operator said `--allow-unsigned`.
pub(crate) fn load(
    bundle: &Path,
    trust: &Trust,
    panel: bool,
    progress: Progress<'_>,
) -> Result<Release, String> {
    trust.usable()?;
    let signed = match &trust.key {
        Some(key) => {
            progress("Verifying the release signature");
            let m =
                signed_manifest(bundle, key).map_err(|e| format!("{e}\nNothing was installed."))?;
            if let Some(note) = age_note(m.released.as_deref(), now()) {
                progress(&note);
            }
            Some(m)
        }
        None => {
            progress(&format!(
                "WARNING: --allow-unsigned: this installer has no release key; the programs in {} are installed WITHOUT verification",
                bundle.display()
            ));
            None
        }
    };
    progress("Reading the release binaries");
    let gateway = read_binary(bundle, "ployrix-gateway")?;
    let admin = if panel {
        Some(read_binary(bundle, "ployrix-gateway-admin")?)
    } else {
        None
    };
    // The installer that serves the panel's requests. Only a missing file
    // is tolerated (and only unverified): one that is there and fails a
    // check fails the whole operation.
    let installer = if panel {
        read_optional(bundle, "ployrix-gateway-installer")?
    } else {
        None
    };
    let Some(m) = signed else {
        return Ok(Release {
            gateway,
            admin,
            installer,
            version: claimed_version(bundle),
        });
    };
    if panel && installer.is_none() {
        return Err(format!(
            "{} has no ployrix-gateway-installer program; a release has one (download the whole release)\nNothing was installed.",
            bundle.display()
        ));
    }
    let needed = m.needed(release::arch())?;
    for (name, data) in [
        ("ployrix-gateway", Some(&gateway)),
        ("ployrix-gateway-admin", admin.as_ref()),
        ("ployrix-gateway-installer", installer.as_ref()),
    ] {
        let Some(data) = data else { continue };
        let file = format!("{name}-linux-{}", release::arch());
        let want = needed
            .iter()
            .find(|n| n.file == file)
            .map(|n| n.sha256.as_str())
            .ok_or_else(|| format!("the signed manifest does not list {file}"))?;
        let got = ployrix_security::sha256_hex(data);
        if got != want {
            return Err(format!(
                "{file}: SHA-256 is {got}, the signed manifest says {want}; the program was changed after the release was signed\nNothing was installed."
            ));
        }
    }
    Ok(Release {
        gateway,
        admin,
        installer,
        version: Some(m.version),
    })
}

/// `upgrade` never goes back: an older release, or one whose order to the
/// installed one cannot be told, is refused unless `--allow-downgrade`.
fn refuse_downgrade(m: &Manifest, rel: &Release, trust: &Trust) -> Result<(), String> {
    const FLAG: &str = "pass --allow-downgrade to replace the installed programs anyway";
    if trust.allow_downgrade {
        return Ok(());
    }
    let installed = m.release_version.as_deref().unwrap_or(&m.installer_version);
    let Some(new) = &rel.version else {
        return Err(format!(
            "the folder names no version (it has no usable manifest.json), so it may be older than the installed {installed}; downgrades are refused ({FLAG})"
        ));
    };
    if m.release_version_unknown {
        return Err(format!(
            "the installed release's version is unknown (it was installed from a folder that names none), so release {new} may be older; downgrades are refused ({FLAG})"
        ));
    }
    let old = release::Version::parse(installed)
        .map_err(|e| format!("the installation record's release: {e} ({FLAG})"))?;
    if release::Version::parse(new)? < old {
        return Err(format!(
            "release {new} is older than the installed {installed}; downgrades are refused ({FLAG})"
        ));
    }
    Ok(())
}

/// This program's own file, for installing it as the host-request helper.
fn this_program() -> Result<Vec<u8>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("this program: {e}"))?;
    std::fs::read(&exe).map_err(|e| format!("{}: {e}", exe.display()))
}

/// A release program from the bundle: `<name>` or, as it is named in a
/// release folder, `<name>-linux-<arch>` for this machine. When the folder
/// has a `SHA256SUMS`, the file must be listed there with that hash.
pub(crate) fn read_binary(bundle: &Path, name: &str) -> Result<Vec<u8>, String> {
    read_optional(bundle, name)?.ok_or_else(|| {
        format!(
            "{} (or {name}-linux-{}): not found; the installer expects the release binaries next to it, or --bundle <dir>",
            bundle.join(name).display(),
            std::env::consts::ARCH
        )
    })
}

/// As [`read_binary`]; `Ok(None)` only when the folder has no such file.
/// A file that is there and fails a check is an error, never "absent".
fn read_optional(bundle: &Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    let released = format!("{name}-linux-{}", std::env::consts::ARCH);
    let Some((file, p)) = [name, released.as_str()]
        .into_iter()
        .map(|f| (f, bundle.join(f)))
        .find(|(_, p)| p.is_file())
    else {
        return Ok(None);
    };
    let data = read_small(&p, release::MAX_BINARY as u64)?
        .ok_or_else(|| format!("{} is not there any more", p.display()))?;
    if data.len() < 4 || &data[..4] != b"\x7fELF" {
        return Err(format!("{} is not a Linux executable", p.display()));
    }
    check_sum(bundle, file, &data)?;
    Ok(Some(data))
}

/// Checks `data` against the bundle's `SHA256SUMS` (`<hex>  <file>` lines),
/// if there is one: a damaged or swapped download is refused. The file is
/// not signed, so it proves nothing about where the programs come from:
/// that is the signed manifest's job ([`load`]).
fn check_sum(bundle: &Path, file: &str, data: &[u8]) -> Result<(), String> {
    let Some(sums) = read_small(&bundle.join("SHA256SUMS"), 1 << 20)? else {
        return Ok(());
    };
    let sums = String::from_utf8(sums).map_err(|_| "SHA256SUMS is not text".to_owned())?;
    let want = sums
        .lines()
        .filter_map(|l| l.split_once("  "))
        .find(|(_, f)| f.trim_start_matches('*') == file)
        .map(|(h, _)| h.trim().to_ascii_lowercase())
        .ok_or_else(|| format!("{file} is not listed in SHA256SUMS"))?;
    let got = ployrix_security::sha256_hex(data);
    if got != want {
        return Err(format!(
            "{file}: SHA-256 is {got}, SHA256SUMS says {want}; download the release again"
        ));
    }
    Ok(())
}

/// The installer program, the host-request units and root's state
/// directory (root:admin 0750, for the status file). `installer`: also
/// (re)install the installer program, with these bytes.
fn host_parts(tx: &mut Tx<'_>, installer: Option<&[u8]>) -> Result<(), String> {
    if let Some(bin) = installer {
        tx.write(plan::BIN_INSTALLER, bin, 0o755)?;
    }
    tx.write(
        plan::UNIT_HOST_SERVICE,
        plan::host_service_unit().as_bytes(),
        0o644,
    )?;
    tx.write(
        plan::UNIT_HOST_PATH,
        plan::host_path_unit().as_bytes(),
        0o644,
    )?;
    let dir = tx.host.path(plan::HOST_STATE_DIR);
    tx.parents(&dir.join("status.json"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    tx.chgrp(plan::HOST_STATE_DIR, plan::USER_ADMIN)?;
    geoip_dir(tx)
}

/// How a fresh install leaves each folder a plain uninstall keeps: the
/// account that owns it, the account whose group it has, and its mode. A
/// reuse hands each kept folder back exactly so ([`Tx::hand_back`]). The
/// gateway's and the panel's folders are their units' `StateDirectory=`
/// (`StateDirectoryMode=0700`, made by systemd); the country databases'
/// folder is made by [`geoip_dir`].
pub(crate) fn fresh_top(path: &str) -> Option<(&'static str, &'static str, u32)> {
    match path {
        plan::STATE_DIR => Some((plan::USER_GATEWAY, plan::USER_GATEWAY, 0o700)),
        plan::ADMIN_DATA_DIR => Some((plan::USER_ADMIN, plan::USER_ADMIN, 0o700)),
        plan::GEOIP_DIR => Some((plan::USER_ADMIN, plan::USER_GATEWAY, GEOIP_MODE)),
        _ => None,
    }
}

/// The country databases' folder: the gateway's group reads, nobody else.
const GEOIP_MODE: u32 = 0o750;

/// What the panel's own download leaves each country database in
/// [`plan::GEOIP_DIR`]: its account, that account's group (the panel's
/// unit runs with `Group=` it, and the folder has no setgid bit), and
/// [`ployrix_gateway_admin::geoip::DATABASE_MODE`]. A reuse hands kept
/// files back exactly so ([`Tx::hand_back`]), whatever group or mode they
/// had: a file of the gateway's group at 0640 would otherwise end as the
/// panel's group at 0640, which the gateway cannot read.
pub(crate) const GEOIP_FILE: (&str, &str, u32) = (
    plan::USER_ADMIN,
    plan::USER_ADMIN,
    ployrix_gateway_admin::geoip::DATABASE_MODE,
);

/// The panel's directory for country databases: owned by the panel's
/// account, group the gateway's, 0750 (the gateway reads, nobody else).
/// A kept folder a reuse gave to root alone ([`Tx::lock_kept`]) is left
/// as it is: it stays root's until [`Tx::hand_back`] gives it back right
/// before the panel starts.
fn geoip_dir(tx: &mut Tx<'_>) -> Result<(), String> {
    if tx.locked.contains(plan::GEOIP_DIR) {
        return Ok(());
    }
    let dir = tx.host.path(plan::GEOIP_DIR);
    if !dir.exists() {
        tx.parents(&dir)?;
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        tx.undo.push(Undo::RemoveTree(dir.clone()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(GEOIP_MODE))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if !tx.host.live {
        return Ok(());
    }
    // Only the directory: files in it keep the panel's own ownership.
    tx.host
        .must(
            "chown",
            &[
                "-h",
                "--",
                &format!("{}:{}", plan::USER_ADMIN, plan::USER_GATEWAY),
                &dir.to_string_lossy(),
            ],
        )
        .map(drop)
}

/// Whether `content` at `path` is what the installer wrote there, as the
/// installation record or a plain uninstall's record (with its hash) says.
/// Unreadable records count as no: the file is then kept as a copy.
/// The command-line options (`--name` with its value, if any) in `old`
/// that `new` has not: what an operator added to a unit by hand and a
/// rewrite drops. Only words of the unit are compared; nothing is run.
fn dropped_flags(old: &[u8], new: &[u8]) -> Vec<String> {
    fn flags(b: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(b);
        let words: Vec<&str> = text.split_whitespace().filter(|w| *w != "\\").collect();
        let mut out = Vec::new();
        for (i, w) in words.iter().enumerate() {
            if w.starts_with("--") && w.len() > 2 {
                match words.get(i + 1) {
                    Some(v) if !v.starts_with("--") && !v.contains('=') => {
                        out.push(format!("{w} {v}"));
                    }
                    _ => out.push((*w).to_owned()),
                }
            }
        }
        out
    }
    let new = flags(new);
    let mut out: Vec<String> = flags(old)
        .into_iter()
        .filter(|f| !new.contains(f))
        .collect();
    out.dedup();
    out
}

/// The lines of the unit `new` about a setting, or a variable of the
/// environment, that `old` does not have at all.
fn missing_settings(new: &[u8], old: &[u8]) -> Vec<String> {
    fn name(line: &str) -> &str {
        line.split_inclusive('=').next().unwrap_or(line)
    }
    let old = String::from_utf8_lossy(old);
    let has = |line: &str| match line.strip_prefix("Environment=") {
        // (Several variables can share a line.)
        Some(variable) => old
            .lines()
            .any(|l| l.starts_with("Environment=") && l.contains(name(variable))),
        None => old.lines().any(|l| l.starts_with(name(line))),
    };
    String::from_utf8_lossy(new)
        .lines()
        .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()) && !has(l))
        .map(|l| l.trim_end_matches([' ', '\\']).to_owned())
        .collect()
}

/// For a unit an upgrade must not touch because somebody changed it, what
/// to tell them: a site may need what they wrote, and a newer program still
/// knows it.
fn left_by_hand(host: &Host, path: &str, new: &[u8]) -> Option<String> {
    let old = host.read(path).ok()?;
    if old == new || installer_wrote(host, path, &old) {
        return None;
    }
    let mut missing = dropped_flags(new, &old);
    missing.extend(missing_settings(new, &old));
    let missing = if missing.is_empty() {
        String::new()
    } else {
        format!(
            " Settings of this release's that yours has not: {}.",
            missing.join(", ")
        )
    };
    Some(format!(
        "{path} was changed after installing, and a site may need what was changed, so it is left as it is.{missing} `ployrix-gateway-installer repair` writes this release's and keeps yours as {path}.bak; options of your own are safe in a drop-in ({path}.d/*.conf)"
    ))
}

fn installer_wrote(host: &Host, path: &str, content: &[u8]) -> bool {
    let sha = sha256_hex(content);
    let mine = |o: &Owned| o.path == path && o.sha256 == sha;
    read_manifest(host)
        .ok()
        .flatten()
        .is_some_and(|m| m.files.iter().any(mine))
        || read_leftovers(host).ok().flatten().is_some_and(|l| {
            l.files.iter().any(|f| match f {
                plan::LeftFile::Written(o) => mine(o),
                plan::LeftFile::Unhashed(_) => false,
            })
        })
}

/// What [`sites_dir`] did.
struct SitesDir {
    /// The folder was not there and the installer made it.
    made: bool,
    /// Something to tell the operator (an empty folder taken over).
    note: Option<String>,
}

/// Whether the folder `meta` belongs to the panel's account. Known on the
/// live system only (another root has no accounts to ask).
fn admin_owns(host: &Host, meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        host.live && user_id(host, plan::USER_ADMIN) == Some(meta.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = (host, meta);
        false
    }
}

/// Mode of [`plan::SITES_DIR`]: the panel writes, the gateway's group
/// reads, others nothing. No setgid bit: the panel gives everything it
/// makes inside the folder's group itself (it is a member), because its
/// sandbox (`RestrictSUIDSGID=yes`) refuses modes with that bit. A folder
/// an earlier installer left at 2750 is set to 0750.
const SITES_DIR_MODE: u32 = 0o750;

/// The folder for uploaded static sites ([`plan::SITES_DIR`]): owned by
/// the panel's account (it writes releases), group the gateway's (it
/// serves them), [`SITES_DIR_MODE`]. Only the folder itself is given; what is in it keeps
/// the panel's ownership. A folder that is already there is taken only if
/// it is empty or already the panel's: one with someone else's files is
/// refused, never given to the panel.
fn sites_dir(tx: &mut Tx<'_>) -> Result<SitesDir, String> {
    let dir = tx.host.path(plan::SITES_DIR);
    let mut note = None;
    let made = match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() => {
            let empty = std::fs::read_dir(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .next()
                .is_none();
            if !admin_owns(tx.host, &m) {
                if !empty {
                    return Err(format!(
                        "{} exists, is not empty and does not belong to {}: the installer does not take over someone else's files. Move the folder away (or leave site uploads off) and try again",
                        plan::SITES_DIR,
                        plan::USER_ADMIN
                    ));
                }
                note = Some(format!(
                    "{} was already there (empty): it is now the panel's folder for uploaded sites; `uninstall --purge` leaves it in place",
                    plan::SITES_DIR
                ));
            }
            false
        }
        Ok(_) => {
            return Err(format!(
                "{} exists and is not a folder (a link or a file); move it away to turn on site uploads",
                plan::SITES_DIR
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tx.parents(&dir)?;
            std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            tx.undo.push(Undo::RemoveTree(dir.clone()));
            true
        }
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    if tx.host.live {
        tx.host.must(
            "chown",
            &[
                "-h",
                "--",
                &format!("{}:{}", plan::USER_ADMIN, plan::USER_GATEWAY),
                &dir.to_string_lossy(),
            ],
        )?;
    }
    // After the change of owner: 0750, so only the gateway's group reads
    // what the panel makes inside (the panel sets that group itself).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(SITES_DIR_MODE))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(SitesDir { made, note })
}

pub fn read_manifest(host: &Host) -> Result<Option<Manifest>, String> {
    match host.read(plan::MANIFEST) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: {e}", plan::MANIFEST)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", plan::MANIFEST)),
    }
}

pub(crate) fn gateway_api(host: &Host) -> Result<GatewayApi, String> {
    GatewayApi::new(
        ployrix_gateway_admin::gateway::Endpoint::Unix(host.path(plan::GATEWAY_SOCKET)),
        host.path(plan::GATEWAY_TOKEN),
    )
}

/// What `install` does with the data an earlier installation left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Kept {
    /// Reuse what a plain uninstall kept, as its record
    /// ([`plan::LEFTOVERS`]) names it: the panel's accounts, settings and
    /// configuration history, and the gateway's state. Anything else in
    /// the way is refused.
    #[default]
    Reuse,
    /// `install --fresh`: the panel's data, the gateway's state and the
    /// country databases ([`plan::FRESH_ASIDE`]) are moved aside to
    /// `<folder>.old-<seconds since 1970>` (nothing is deleted) and the
    /// installation starts anew.
    Fresh,
}

/// `install --fresh` as it is run after a plain uninstall: from the
/// release folder, because the uninstall removed the installed copy of
/// the installer.
pub const FRESH_FROM_RELEASE: &str =
    "sudo ./ployrix-gateway-installer-linux-$(uname -m) install --fresh";

/// The one line that installs. It gives what follows `-s --` to the
/// installer it has downloaded and verified (`scripts/install.sh`), so it
/// works on a server that has neither a release folder nor a copy of the
/// installer.
pub const ONE_LINE: &str = "curl -fsSL https://get.ployrix.com/gateway | sudo sh";

/// `install --fresh` with `rest` as a person types it: with the one line,
/// which is how most servers were installed, and from a release folder.
fn fresh(rest: &str) -> String {
    format!(
        "`{ONE_LINE} -s -- install --fresh {rest}` (in a release folder: `{FRESH_FROM_RELEASE} {rest}`)"
    )
}

/// Why `path` stands in the way of a new installation, and what works.
fn not_reusable(path: &str, why: &str) -> String {
    format!(
        "{path} exists and is not reused: {why}. To start anew, run {}: it moves {} aside to <folder>.old-<time> and deletes nothing. Or move {path} away yourself",
        fresh("--answers <file> …"),
        plan::FRESH_ASIDE.join(", ")
    )
}

/// How `install` treats the data a plain uninstall kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reinstall {
    pub kept: Kept,
    /// The operator chose to keep the kept accounts although owner
    /// credentials were given (`--keep-accounts`; the terminal UI asks
    /// instead of asking for an owner). Without it, a reuse with an
    /// administrator password or second factor given is refused: they
    /// would not be used, and the operator would expect them to work.
    pub keep_accounts: bool,
    /// Ends every kept session, revokes every kept API token and withdraws
    /// every unused password-reset link and node enrollment invite before
    /// the panel starts. On by default (the CLI and the terminal UI);
    /// `--keep-sessions` turns it off. The accounts, passwords and second
    /// factors stay.
    pub revoke_sessions: bool,
}

impl Default for Reinstall {
    fn default() -> Self {
        Self {
            kept: Kept::default(),
            keep_accounts: false,
            revoke_sessions: true,
        }
    }
}

impl From<Kept> for Reinstall {
    fn from(kept: Kept) -> Self {
        Self {
            kept,
            ..Self::default()
        }
    }
}

/// What the kept panel data holds: shown before it is reused, so nobody
/// signs in to accounts they did not know were kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeptAccounts {
    /// The enabled owner accounts' emails (the terminal account aside).
    pub owners: Vec<String>,
    /// How many other accounts there are (the terminal account aside).
    pub others: usize,
    /// Terminal mode's account is among them.
    pub terminal: bool,
    /// API tokens neither revoked nor expired.
    pub tokens: usize,
    /// Sessions not expired.
    pub sessions: usize,
    /// What the operator should know before keeping them.
    pub warnings: Vec<String>,
    /// Remote gateway nodes enrolled in the kept panel: their management
    /// certificates stay valid after a reuse (remove a node in the panel,
    /// or with `ployrix-gateway-admin node remove`, to revoke them).
    pub nodes: usize,
    /// How the kept panel is reached (panel mode): a reuse serves it
    /// exactly so, whatever the answers' exposure keys would have been.
    pub exposure: Option<plan::Exposure>,
    /// Where the kept configuration listens: the exposure's ports are those
    /// of the installation, and it may have been moved since. Empty when
    /// the gateway never had one.
    pub listens: Vec<Place>,
}

impl KeptAccounts {
    /// One line: owners (or the terminal account), other accounts, live
    /// tokens and sessions.
    pub fn describe(&self) -> String {
        format!(
            "{}; {} other account(s); {} live API token(s) and {} session(s)",
            match (self.owners.is_empty(), self.terminal) {
                (false, _) => format!("owners {}", self.owners.join(", ")),
                (true, true) => "the terminal account".to_owned(),
                (true, false) => "no enabled owner account".to_owned(),
            },
            self.others,
            self.tokens,
            self.sessions
        )
    }
}

/// What [`install`] does with the folders an earlier installation left.
#[derive(Debug, Default)]
struct KeptPlan {
    /// The panel's data a plain uninstall kept is reused.
    admin: bool,
    /// The gateway's state a plain uninstall kept is given back to its
    /// account.
    state: bool,
    /// The panel's country databases a plain uninstall kept are given back
    /// to its account.
    geoip: bool,
    /// The panel's certificate files a plain uninstall kept, adopted as
    /// they are now (for the new installation record).
    panel_tls: Vec<Owned>,
    /// Moved aside first (`--fresh`).
    aside: Vec<&'static str>,
    /// What the reused panel data holds.
    accounts: Option<KeptAccounts>,
    /// How the panel whose data is reused was reached (panel mode), as the
    /// uninstall recorded it ([`plan::Leftovers::exposure`]).
    exposure: Option<plan::Exposure>,
    /// Where the kept configuration listens ([`KeptAccounts::listens`]);
    /// headless mode writes a new one.
    listens: Vec<Place>,
    /// Said before anything changes.
    notes: Vec<String>,
    /// What the install did to and with the kept folders, in the order it
    /// did it (given to root alone, checked, read), said as its first
    /// steps. Empty for the summary, which changes nothing.
    steps: Vec<String>,
}

impl KeptAccounts {
    /// Why an installation with `a` is refused: it asks for another way to
    /// the panel than the kept one was served by.
    pub fn refuses(&self, a: &Answers) -> Option<String> {
        let e = self.exposure.as_ref().filter(|e| !e.matches(a))?;
        Some(exposure_differs(e, a))
    }
}

/// Whether `install` (without `--fresh`) will try to reuse the panel's data
/// a plain uninstall kept: the record names it and it is there. Whether it
/// can be reused is decided by [`kept_accounts`] (and again by `install`).
/// A record that cannot be believed ([`read_leftovers`]) is an error that
/// names it.
pub fn reuses_kept_admin_data(host: &Host) -> Result<bool, String> {
    Ok(names_admin_data(host, read_leftovers(host)?.as_ref()))
}

/// The answers of an unattended install, from an answers file's JSON. When
/// kept panel data would be reused (`kept` is [`Kept::Reuse`], the record
/// names the data, it is there and both are panel mode), each exposure key
/// ([`plan::EXPOSURE_KEYS`]) the file leaves out takes the value the
/// uninstall recorded, so the panel is served as it was; keys the file
/// gives must match it ([`install_with`] refuses others).
pub fn answers_for(host: &Host, json: &[u8], kept: Kept) -> Result<Answers, String> {
    let mut v: serde_json::Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    if kept == Kept::Reuse {
        let earlier = read_leftovers(host)?;
        let panel = v["mode"] == serde_json::json!("panel");
        if panel
            && names_admin_data(host, earlier.as_ref())
            && let Some(e) = earlier.as_ref().and_then(|l| l.exposure.as_ref())
        {
            e.fill(&mut v);
        }
    }
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// The accounts, tokens and sessions an `install` with `a` would keep, after
/// the same checks the install makes (an error says why the kept data is
/// not reused and how to start anew); `None` when no panel data is reused.
pub async fn kept_accounts(host: &Host, a: &Answers) -> Result<Option<KeptAccounts>, String> {
    let earlier = read_leftovers(host)?;
    let p = plan_kept(host, a, Kept::Reuse, earlier.as_ref(), None).await?;
    Ok(p.accounts.map(|mut acc| {
        acc.warnings.extend(p.notes);
        acc
    }))
}

/// A loud warning when the answers name an administrator who is not one of
/// the kept owners: after a reuse that address signs in nowhere, and the
/// operator may expect it to. `None` when it is one of them.
pub fn not_a_kept_owner(kept: &KeptAccounts, email: &str) -> Option<String> {
    let email = email.trim();
    if email.is_empty() || kept.owners.iter().any(|o| o.eq_ignore_ascii_case(email)) {
        return None;
    }
    Some(format!(
        "WARNING: the answers name the administrator {email}, which is NOT an owner of the kept accounts ({}). No account is made for it: after this reuse it cannot sign in. Sign in with a kept owner, or start anew with that owner: {}",
        kept.describe(),
        fresh("--answers <file> --admin-password-file <file>")
    ))
}

/// The refusal of a reuse that was given an owner's credentials.
fn owner_given(accounts: Option<&KeptAccounts>) -> String {
    format!(
        "{} holds the accounts of an earlier installation ({}), so the administrator password (and second factor) given would not be used. Either keep those accounts: run the same command with --keep-accounts and sign in with a kept owner (their sessions and API tokens are ended unless you add --keep-sessions); or start anew with the owner given: {}, which moves {} aside to <folder>.old-<time> and deletes nothing",
        plan::ADMIN_DATA_DIR,
        accounts.map_or_else(|| "accounts".to_owned(), KeptAccounts::describe),
        fresh("--answers <file> --admin-password-file <file>"),
        plan::FRESH_ASIDE.join(", ")
    )
}

/// The configuration sequence the kept gateway state last ran
/// ([`plan::GATEWAY_PUSHED`]), if it has one. Read without following a
/// link and within a size limit: the folder may not be the installer's.
fn pushed_sequence(host: &Host) -> Result<Option<u64>, String> {
    match read_no_links(host, plan::STATE_DIR, "pushed.json", 64 * 1024) {
        Ok(b) => serde_json::from_slice::<serde_json::Value>(&b)
            .map(|v| v["sequence"].as_u64())
            .map_err(|e| {
                not_reusable(
                    plan::STATE_DIR,
                    &format!("{} cannot be read ({e})", plan::GATEWAY_PUSHED),
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(not_reusable(
            plan::STATE_DIR,
            &format!("{} cannot be read ({e})", plan::GATEWAY_PUSHED),
        )),
    }
}

/// Larger than any record a plain uninstall writes.
const MAX_LEFTOVERS: u64 = 1024 * 1024;

/// The user id that counts as root: root on the system itself; under
/// another root folder (tests, packaging), the user running the installer.
fn root_uid(host: &Host) -> u32 {
    root_ids(host).0
}

/// [`root_uid`] with root's group (the running user's group under another
/// root folder).
fn root_ids(host: &Host) -> (u32, u32) {
    if host.root == Path::new("/") {
        (0, 0)
    } else {
        running_ids()
    }
}

/// `dir/name` as [`read_no_links`] reads it, and only while both belong to
/// root ([`root_uid`]) and neither can be changed by a group or others: a
/// file root decides by. An error says what is wrong.
#[cfg(unix)]
fn root_file(host: &Host, dir: &str, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let root = root_uid(host);
    let judge = |what: &str, m: &std::fs::Metadata| {
        if m.uid() != root {
            return Err(std::io::Error::other(format!(
                "{what} belongs to user id {}, not to root; the installer only reads such a record when root wrote it",
                m.uid()
            )));
        }
        if m.mode() & 0o022 != 0 {
            return Err(std::io::Error::other(format!(
                "{what} can be changed by other accounts (it is group- or world-writable)"
            )));
        }
        Ok(())
    };
    let d = std::fs::symlink_metadata(host.path(dir))?;
    if !d.file_type().is_dir() {
        return Err(std::io::Error::other(format!(
            "{dir} is not a folder (a link?)"
        )));
    }
    judge(dir, &d)?;
    let bytes = read_no_links(host, dir, name, max)?;
    // Judged after reading, on what the name is now: the folder is root's
    // alone, so nobody else can have swapped it in between.
    let f = std::fs::symlink_metadata(host.path(dir).join(name))?;
    judge(&format!("{dir}/{name}"), &f)?;
    if f.nlink() != 1 {
        return Err(std::io::Error::other(format!(
            "{dir}/{name} has more than one name (a hard link)"
        )));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn root_file(host: &Host, dir: &str, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
    read_no_links(host, dir, name, max)
}

/// `dir/name` as a regular file of at most `max` bytes, reached without
/// following a link in either place.
#[cfg(unix)]
fn read_no_links(host: &Host, dir: &str, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read;
    let base = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let d = rustix::fs::open(host.path(dir), base | OFlags::DIRECTORY, Mode::empty())?;
    let f = rustix::fs::openat(
        &d,
        name,
        base | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    let st = rustix::fs::fstat(&f)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut out = Vec::new();
    std::fs::File::from(f).take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(std::io::Error::other("larger than any the gateway writes"));
    }
    Ok(out)
}

#[cfg(not(unix))]
fn read_no_links(host: &Host, dir: &str, name: &str, _max: u64) -> std::io::Result<Vec<u8>> {
    std::fs::read(host.path(dir).join(name))
}

/// The name holding `id` in the system's `db` (`passwd` or `group`), if
/// any.
fn id_holder(host: &Host, db: &str, id: u32) -> Option<String> {
    let o = host.run("getent", &[db, &id.to_string()]);
    if !o.ok {
        return None;
    }
    Some(
        o.stdout
            .lines()
            .next()
            .and_then(|l| l.split(':').next())
            .unwrap_or_default()
            .to_owned(),
    )
}

/// A service account's user id, group id and group name now, if it
/// exists (for the record of a plain uninstall).
fn account_ids(host: &Host, name: &str) -> Option<plan::AccountIds> {
    let field = |flag: &str| {
        let o = host.run("id", &[flag, "--", name]);
        o.ok.then(|| o.stdout.trim().to_owned())
    };
    let group = field("-gn")?;
    let ids = plan::AccountIds {
        uid: field("-u")?.parse().ok()?,
        gid: field("-g")?.parse().ok()?,
        group,
    };
    (ids.uid != 0 && ids.gid != 0 && plan::valid_account_name(&ids.group)).then_some(ids)
}

/// The user and group ids `account` had at the uninstall, once it is sure
/// they still mean that account: the ids are free or still held by the same
/// names (a recycled id would hand `dir` to another account). On a test
/// root (`Host::live` false) no account is looked up: the user running the
/// installer. Notes for the operator go to `notes`.
fn kept_ids(
    host: &Host,
    earlier: Option<&plan::Leftovers>,
    dir: &str,
    account: &str,
    notes: &mut Vec<String>,
) -> Result<(u32, u32), String> {
    if !host.live {
        return Ok(running_ids());
    }
    let Some(ids) = earlier.and_then(|l| l.owners.get(account)) else {
        return Err(not_reusable(
            dir,
            &format!(
                "the uninstall's record ({}) does not say which user and group ids {account} had (an earlier installer wrote it), so it cannot be told whether {dir} still belongs to it",
                plan::LEFTOVERS
            ),
        ));
    };
    match id_holder(host, "passwd", ids.uid) {
        Some(holder) if holder != account => {
            return Err(not_reusable(
                dir,
                &format!(
                    "its files belong to user id {}, which {account} had at the uninstall; that id now belongs to the account {holder:?}, which could have changed them",
                    ids.uid
                ),
            ));
        }
        Some(_) => {}
        None if user_id(host, account).is_none() => {
            let note = format!(
                "note: the account {account} was deleted after the uninstall and is made again with its earlier user id {}, which no account has now. If another account had that id in between, it could have changed what it owned; if unsure, start anew with {}",
                ids.uid,
                fresh("--answers <file> …")
            );
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        None => {}
    }
    if let Some(holder) = id_holder(host, "group", ids.gid)
        && holder != ids.group
    {
        return Err(not_reusable(
            dir,
            &format!(
                "its files belong to group id {}, which the group {} had at the uninstall; that id now belongs to the group {holder:?}, whose members could have changed them",
                ids.gid, ids.group
            ),
        ));
    }
    Ok((ids.uid, ids.gid))
}

/// Decides whether a kept folder can be trusted before root opens anything
/// in it: the ids that owned it at the uninstall still mean the same
/// accounts ([`kept_ids`]), and every entry belongs to `account` or root
/// (its group: `account`'s, `also_group`'s or root's) and is as the
/// installer leaves it ([`crate::own::check_kept_groups`]). Answers notes
/// for the operator.
fn trust_kept(
    host: &Host,
    earlier: Option<&plan::Leftovers>,
    dir: &str,
    account: &str,
    also_group: Option<&str>,
    was: Option<crate::own::Top>,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let (uid, gid) = kept_ids(host, earlier, dir, account, &mut notes)?;
    let mut gids = vec![gid];
    if let Some(other) = also_group {
        gids.push(kept_ids(host, earlier, dir, other, &mut notes)?.1);
    }
    let path = host.path(dir);
    // A folder given to root alone first ([`Tx::lock_kept`]): what it had
    // is judged as its top.
    was.map_or(Ok(()), |w| crate::own::judge_top(&path, &w, uid, &gids))
        .and_then(|()| crate::own::check_kept_groups(&path, uid, &gids))
        .map_err(|u| {
            not_reusable(
                dir,
                &format!(
                    "{u}, which the installer never leaves there, so root does not open or adopt it"
                ),
            )
        })?;
    Ok(notes)
}

/// The user and group the installer runs as.
#[cfg(unix)]
fn running_ids() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}
#[cfg(not(unix))]
fn running_ids() -> (u32, u32) {
    (0, 0)
}

/// Decides, before anything changes, what happens to the folders an
/// earlier installation left. Kept data is reused only when a plain
/// uninstall's record names it, it can be trusted ([`trust_kept`]), it was
/// made in the same mode, the panel has an owner to sign in with, its
/// database holds nothing the panel's migrations do not make, and its
/// versions reach the sequence the kept gateway state ran (so the next
/// push is newer). A kept folder the record does not name is refused too.
/// Anything else is refused with the command that starts anew. Nothing in
/// a kept folder is opened before it is judged, and nothing is written: the
/// panel's database is read only ([`Store::open_read_only`]).
async fn plan_kept(
    host: &Host,
    a: &Answers,
    kept: Kept,
    earlier: Option<&plan::Leftovers>,
    mut lock: Option<&mut Tx<'_>>,
) -> Result<KeptPlan, String> {
    let there = |p: &str| std::fs::symlink_metadata(host.path(p)).ok();
    let mut out = KeptPlan::default();
    if kept == Kept::Fresh {
        out.aside = plan::FRESH_ASIDE
            .into_iter()
            .filter(|d| there(d).is_some())
            .collect();
        fresh_tls_note(host, a, &mut out);
        return Ok(out);
    }
    // The install gives each kept folder to root alone before judging it
    // (the summary only looks, and changes nothing).
    // What each folder had is judged as its top would have been.
    let mut lock_kept = |d: &str| match lock.as_deref_mut() {
        Some(tx) => tx.lock_kept(d).map(Some),
        None => Ok(None),
    };
    let listed = |d: &str| earlier.is_some_and(|l| l.dirs.iter().any(|x| x == d));
    let unlisted = |d: &str| {
        not_reusable(
            d,
            &format!(
                "no record of a plain uninstall ({}) names it, so it is not known to be an earlier installation's data",
                plan::LEFTOVERS
            ),
        )
    };
    if let Some(md) = there(plan::STATE_DIR) {
        if !listed(plan::STATE_DIR) {
            return Err(unlisted(plan::STATE_DIR));
        }
        if !md.file_type().is_dir() {
            return Err(not_reusable(
                plan::STATE_DIR,
                "it is not a folder (a link or a file)",
            ));
        }
        let was = lock_kept(plan::STATE_DIR)?;
        let locked = was.is_some();
        step(&mut out, locked, locked_step(plan::STATE_DIR));
        out.notes.extend(trust_kept(
            host,
            earlier,
            plan::STATE_DIR,
            plan::USER_GATEWAY,
            None,
            was,
        )?);
        step(&mut out, locked, checked_step(plan::STATE_DIR));
        out.state = true;
    }
    if !a.mode.has_api() {
        panel_tls(host, a, earlier, false, &mut out)?;
        return Ok(out);
    }
    // The panel's country databases: its account's files in a folder of the
    // gateway's group.
    if let Some(md) = there(plan::GEOIP_DIR) {
        if !listed(plan::GEOIP_DIR) {
            return Err(unlisted(plan::GEOIP_DIR));
        }
        if !md.file_type().is_dir() {
            return Err(not_reusable(
                plan::GEOIP_DIR,
                "it is not a folder (a link or a file)",
            ));
        }
        let was = lock_kept(plan::GEOIP_DIR)?;
        let locked = was.is_some();
        step(&mut out, locked, locked_step(plan::GEOIP_DIR));
        out.notes.extend(trust_kept(
            host,
            earlier,
            plan::GEOIP_DIR,
            plan::USER_ADMIN,
            Some(plan::USER_GATEWAY),
            was,
        )?);
        step(&mut out, locked, checked_step(plan::GEOIP_DIR));
        out.geoip = true;
    }
    // What the gateway serves when it starts on the kept state.
    let starts_with = if out.state {
        last_known_good(host)?
    } else {
        None
    };
    let mut names_tls = starts_with.as_ref().is_some_and(names_panel_tls);
    out.listens = starts_with
        .as_ref()
        .map(ports::listeners)
        .unwrap_or_default();
    let pushed = pushed_sequence(host)?;
    let Some(md) = there(plan::ADMIN_DATA_DIR) else {
        if let Some(seq) = pushed {
            return Err(not_reusable(
                plan::STATE_DIR,
                &format!(
                    "the gateway's state there last ran configuration version {seq} of a panel whose data ({}) is gone; a new panel starts again at version 1, which the gateway refuses as older",
                    plan::ADMIN_DATA_DIR
                ),
            ));
        }
        panel_tls(host, a, earlier, names_tls, &mut out)?;
        return Ok(out);
    };
    if !listed(plan::ADMIN_DATA_DIR) {
        return Err(unlisted(plan::ADMIN_DATA_DIR));
    }
    if !md.file_type().is_dir() {
        return Err(not_reusable(
            plan::ADMIN_DATA_DIR,
            "it is not a folder (a link or a file)",
        ));
    }
    if let Some(m) = earlier.and_then(|l| l.mode)
        && m != a.mode
    {
        return Err(not_reusable(
            plan::ADMIN_DATA_DIR,
            &format!(
                "it holds the data of a {} installation, and this one is {}",
                mode_name(m),
                mode_name(a.mode)
            ),
        ));
    }
    // The panel's data is reused only as the record says it was served.
    if a.mode == Mode::Panel {
        out.exposure = Some(earlier.and_then(|l| l.exposure.clone()).ok_or_else(|| {
            not_reusable(
                plan::ADMIN_DATA_DIR,
                &format!(
                    "the uninstall's record ({}) does not say how the panel was reached (an earlier installer wrote it), so its address, certificate and session cookie cannot be served as they were",
                    plan::LEFTOVERS
                ),
            )
        })?);
    }
    let was = lock_kept(plan::ADMIN_DATA_DIR)?;
    let locked = was.is_some();
    step(&mut out, locked, locked_step(plan::ADMIN_DATA_DIR));
    out.notes.extend(trust_kept(
        host,
        earlier,
        plan::ADMIN_DATA_DIR,
        plan::USER_ADMIN,
        None,
        was,
    )?);
    step(&mut out, locked, checked_step(plan::ADMIN_DATA_DIR));
    // Checked again right before SQLite opens them by name: the walk above
    // saw no link, and none has come since.
    for f in [
        ployrix_gateway_admin::store::DB_FILE,
        ployrix_gateway_admin::store::KEY_FILE,
    ] {
        if let Ok(m) = std::fs::symlink_metadata(host.path(plan::ADMIN_DATA_DIR).join(f))
            && !m.file_type().is_file()
        {
            return Err(not_reusable(
                plan::ADMIN_DATA_DIR,
                &format!("its {f} is not a regular file (a link?), so root does not open it"),
            ));
        }
    }
    let dir = host.path(plan::ADMIN_DATA_DIR);
    let (acc, current) =
        if std::fs::symlink_metadata(dir.join(ployrix_gateway_admin::store::DB_FILE)).is_err() {
            // The panel never ran on it: the install makes the database.
            let acc = KeptAccounts::default();
            judge_sent(a.mode, &acc, 1, pushed)?;
            (acc, None)
        } else {
            step(&mut out, locked, read_step());
            refuse_foreign_schema(host, &dir).await?;
            let s = read_kept_store(host, &dir).await?;
            let judged = judge_kept_store(&s, a.mode, pushed).await;
            s.pool.close().await;
            judged?
        };
    // What is sent to it then: the same, as a rule.
    let current = current.and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok());
    if let Some(doc) = &current {
        names_tls |= names_panel_tls(doc);
        for place in ports::listeners(doc) {
            if !out.listens.contains(&place) {
                out.listens.push(place);
            }
        }
    }
    panel_tls(host, a, earlier, names_tls, &mut out)?;
    out.accounts = Some(KeptAccounts {
        exposure: out.exposure.clone(),
        listens: out.listens.clone(),
        ..acc
    });
    out.admin = true;
    Ok(out)
}

/// Notes `what` in [`KeptPlan::steps`] when the folder was given to root
/// alone (an install; the summary changes nothing and says no steps).
fn step(out: &mut KeptPlan, locked: bool, what: String) {
    if locked {
        out.steps.push(what);
    }
}

/// [`KeptPlan::steps`]: a kept folder given to root alone.
fn locked_step(dir: &str) -> String {
    format!("Giving {dir} to root alone (root:root 0700) before checking it")
}

/// [`KeptPlan::steps`]: a kept folder judged.
fn checked_step(dir: &str) -> String {
    format!("Checked {dir}: as the installer leaves it")
}

/// [`KeptPlan::steps`]: the kept panel database read.
fn read_step() -> String {
    format!(
        "Reading the kept panel database ({}) from a private copy, without writing to it",
        plan::ADMIN_DATA_DIR
    )
}

/// [`steps`]: a kept folder given back right before the unit that reads
/// it starts.
fn hand_back_step(dir: &str) -> String {
    let owner = fresh_top(dir).map_or("its account", |(o, _, _)| o);
    format!("Giving {dir} back to {owner}")
}

/// This run's folder in [`plan::INSTALLER_RUN_DIR`] (root's alone, 0700),
/// where a kept panel database with a write-ahead log is copied to be read
/// ([`Store::open_read_only_in`]): never a folder others can reach, such as
/// `/tmp`. Folders of earlier runs whose process is gone (a crash, `kill
/// -9`, Ctrl-C) are removed first, with the copies of password hashes in
/// them.
pub(crate) fn scratch(host: &Host) -> Result<PathBuf, String> {
    let top = host.path(plan::INSTALLER_RUN_DIR);
    let at = |p: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    if let Some(parent) = top.parent() {
        std::fs::create_dir_all(parent).map_err(|e| at(parent, &e))?;
    }
    private_dir(&top)?;
    match std::fs::symlink_metadata(&top) {
        Ok(m) if m.file_type().is_dir() && owner_uid(&m) == root_uid(host) => {}
        Ok(_) => {
            return Err(at(
                &top,
                &"is not a folder of root's alone (a link, a file or another owner's); remove it and run the installer again",
            ));
        }
        Err(e) => return Err(at(&top, &e)),
    }
    crate::own::set_top(&top, None, 0o700)?;
    let own = std::process::id();
    for e in std::fs::read_dir(&top).map_err(|e| at(&top, &e))? {
        let e = e.map_err(|e| at(&top, &e))?;
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid != own && !process_alive(pid) {
            std::fs::remove_dir_all(e.path()).map_err(|err| at(&e.path(), &err))?;
        }
    }
    let mine = top.join(own.to_string());
    private_dir(&mine)?;
    Ok(mine)
}

/// Removes this run's [`scratch`] folder, if there is one: called when the
/// installer is done, whether it succeeded or refused. The copies in it
/// went with their stores already; anything a crashed reader left goes
/// too. Not its parent: another run may be using it. Only a folder (never
/// a link) is removed.
pub fn remove_scratch(host: &Host) {
    remove_run_dir(&this_run_dir(host));
}

/// This run's [`scratch`] folder (whether it was made or not).
pub fn this_run_dir(host: &Host) -> PathBuf {
    host.path(plan::INSTALLER_RUN_DIR)
        .join(std::process::id().to_string())
}

/// [`remove_scratch`] of the folder [`this_run_dir`] named.
pub fn remove_run_dir(mine: &Path) {
    if std::fs::symlink_metadata(mine).is_ok_and(|m| m.file_type().is_dir()) {
        let _ = std::fs::remove_dir_all(mine);
    }
}

/// Makes the folder `p` (0700) unless it is there.
fn private_dir(p: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    match b.create(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

#[cfg(unix)]
fn owner_uid(m: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::uid(m)
}
#[cfg(not(unix))]
fn owner_uid(_: &std::fs::Metadata) -> u32 {
    0
}

/// Whether a process with the id `pid` runs (one this process may not
/// signal counts as running).
#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Some(p) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    !matches!(
        rustix::process::test_kill_process(p),
        Err(rustix::io::Errno::SRCH)
    )
}
#[cfg(not(unix))]
fn process_alive(_: u32) -> bool {
    true
}

/// The kept panel data in `dir`, opened to read only, a copy of it made in
/// this run's [`scratch`] folder. Its key, database and log must belong to
/// [`kept_panel_owners`].
async fn read_kept_store(host: &Host, dir: &Path) -> Result<Store, String> {
    let scratch = scratch(host)?;
    Store::open_read_only_in(dir, &scratch, &kept_panel_owners(host))
        .await
        .map_err(|e| format!("{}: {e}", plan::ADMIN_DATA_DIR))
}

/// The user ids the kept panel's key, database and log may belong to: the
/// panel's account; when it does not exist (yet), the user id a plain
/// uninstall recorded for it; and root. Under another root folder (tests,
/// packaging) the user running the installer, as [`kept_ids`] judges the
/// folder.
fn kept_panel_owners(host: &Host) -> Vec<u32> {
    let root = root_uid(host);
    let panel = if host.live {
        user_id(host, plan::USER_ADMIN).or_else(|| {
            read_leftovers(host).ok().flatten().and_then(|l| {
                l.owners
                    .get(plan::USER_ADMIN)
                    .map(|ids| ids.uid)
                    .or_else(|| l.user_ids.get(plan::USER_ADMIN).copied())
            })
        })
    } else {
        Some(running_ids().0)
    };
    let mut owners = vec![root];
    owners.extend(panel.filter(|u| *u != root));
    owners
}

/// Refuses a kept panel database with a trigger, view or virtual table the
/// panel's own migrations do not make ([`Store::foreign_schema`]), read
/// without writing anything.
async fn refuse_foreign_schema(host: &Host, dir: &Path) -> Result<(), String> {
    let s = read_kept_store(host, dir).await?;
    let foreign = s.foreign_schema().await;
    s.pool.close().await;
    let foreign = foreign.map_err(|e| format!("{}: {e}", plan::ADMIN_DATA_DIR))?;
    if foreign.is_empty() {
        return Ok(());
    }
    Err(not_reusable(
        plan::ADMIN_DATA_DIR,
        &format!(
            "its database holds {}, which the panel's own migrations never make: code someone else put there would run as root when the installer opens it, so it is not opened for writing. If the server may have been broken into, start anew with --fresh (revoking sessions is not enough) and look at how it got there",
            foreign.join(", ")
        ),
    ))
}

/// Larger than any configuration the gateway stores.
const MAX_DOCUMENT: u64 = 32 * 1024 * 1024;

/// The configuration the kept gateway state serves when the gateway starts
/// ([`plan::GATEWAY_LAST_KNOWN_GOOD`]), read without following a link.
fn last_known_good(host: &Host) -> Result<Option<serde_json::Value>, String> {
    let cannot = |e: &dyn std::fmt::Display| {
        not_reusable(
            plan::STATE_DIR,
            &format!("{} cannot be read ({e})", plan::GATEWAY_LAST_KNOWN_GOOD),
        )
    };
    match read_no_links(host, plan::STATE_DIR, "last-known-good.json", MAX_DOCUMENT) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| cannot(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(cannot(&e)),
    }
}

/// Whether a configuration names the panel's certificate files
/// ([`plan::PANEL_CERT`], [`plan::PANEL_KEY`]) anywhere.
fn names_panel_tls(doc: &serde_json::Value) -> bool {
    match doc {
        serde_json::Value::String(s) => s == plan::PANEL_CERT || s == plan::PANEL_KEY,
        serde_json::Value::Array(a) => a.iter().any(names_panel_tls),
        serde_json::Value::Object(o) => o.values().any(names_panel_tls),
        _ => false,
    }
}

/// Whether `path` is one of the panel's certificate files.
fn panel_tls_file(path: &str) -> bool {
    path == plan::PANEL_CERT || path == plan::PANEL_KEY
}

/// Whether the answers give certificate files to copy in: files the
/// answers name, other than the installation's own copies (a reuse names
/// those when it takes the kept exposure, [`plan::Exposure::apply_to`]).
fn gives_cert_files(a: &Answers) -> bool {
    matches!(&a.tls, Some(Tls::Files { cert, key }) if !(cert == plan::PANEL_CERT && key == plan::PANEL_KEY))
}

/// Longest certificate or key file the answers may name.
const MAX_GIVEN_PEM: u64 = 1024 * 1024;

/// The panel's certificate and key from the files the answers name. Root
/// reads them, wherever they are, and the copy of the certificate may be
/// read by everybody: so nothing is copied that is not what it is said to
/// be (a link to another file of root's, or a file that holds the key too).
fn given_certificate(cert: &str, key: &str) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let mut c = given_file(cert)?;
    if !has_text(&c, "-----BEGIN CERTIFICATE-----") {
        return Err(format!("{cert} holds no certificate in PEM form"));
    }
    if has_text(&c, PRIVATE_KEY) {
        return Err(format!(
            "{cert} holds a private key too; its copy can be read by every user of this server: give a file with the certificates alone"
        ));
    }
    let k = given_file(key)?;
    if !has_text(&k, PRIVATE_KEY) {
        return Err(format!("{key} holds no private key in PEM form"));
    }
    Ok((std::mem::take(&mut *c), k))
}

/// A regular file of at most [`MAX_GIVEN_PEM`] bytes. Links are followed
/// (Let's Encrypt's own `live` folder is made of them); a pipe or a device
/// is not waited for.
fn given_file(path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Read as _;
    let at = |e: std::io::Error| format!("{path}: {e}");
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let f = o.open(path).map_err(at)?;
    if !f.metadata().map_err(at)?.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(16 * 1024));
    f.take(MAX_GIVEN_PEM + 1)
        .read_to_end(&mut out)
        .map_err(at)?;
    if out.len() as u64 > MAX_GIVEN_PEM {
        return Err(format!("{path} is larger than {MAX_GIVEN_PEM} bytes"));
    }
    Ok(out)
}

/// `--fresh` adopts nothing a plain uninstall kept: the panel's certificate
/// files there are left as they are and unused (answers that give files
/// replace them), and the operator is told so.
fn fresh_tls_note(host: &Host, a: &Answers, out: &mut KeptPlan) {
    let present = [plan::PANEL_CERT, plan::PANEL_KEY]
        .iter()
        .any(|p| std::fs::symlink_metadata(host.path(p)).is_ok());
    if !present {
        return;
    }
    out.notes.push(if gives_cert_files(a) {
        format!(
            "note: --fresh does not reuse the panel's certificate files kept by the uninstall ({}, {}); the answers' certificate files replace them",
            plan::PANEL_CERT,
            plan::PANEL_KEY
        )
    } else {
        format!(
            "note: --fresh does not reuse the panel's certificate files kept by the uninstall ({}, {}): they are left as they are, unused, and no record names them (remove them if nothing needs them)",
            plan::PANEL_CERT,
            plan::PANEL_KEY
        )
    });
}

/// What happens to the panel's certificate files a plain uninstall kept
/// ([`plan::PANEL_CERT`], [`plan::PANEL_KEY`]). Answers that give files
/// replace them unchecked, and a note says so. Otherwise they are adopted when the record names them and
/// they are as the installer leaves them ([`check_panel_tls`]). When the
/// kept configuration names them (`needed`) and they cannot be adopted,
/// the install is refused before anything changes: the gateway would not
/// start on it.
fn panel_tls(
    host: &Host,
    a: &Answers,
    earlier: Option<&plan::Leftovers>,
    needed: bool,
    out: &mut KeptPlan,
) -> Result<(), String> {
    let present = [plan::PANEL_CERT, plan::PANEL_KEY]
        .iter()
        .any(|p| std::fs::symlink_metadata(host.path(p)).is_ok());
    if gives_cert_files(a) {
        // Replaced, so not judged: whatever is there is not adopted.
        if present {
            out.notes.push(format!(
                "note: the panel's certificate files kept by the uninstall ({}, {}) are not checked or reused: the answers' certificate files replace them",
                plan::PANEL_CERT,
                plan::PANEL_KEY
            ));
        }
        return Ok(());
    }
    let listed = |p: &str| {
        earlier.is_some_and(|l| {
            l.files.iter().any(|f| f.path() == p) || l.changed.iter().any(|c| c == p)
        })
    };
    let judged = if !present {
        Err("they are not there".to_owned())
    } else if !(listed(plan::PANEL_CERT) && listed(plan::PANEL_KEY)) {
        Err(format!(
            "no record of a plain uninstall ({}) names both",
            plan::LEFTOVERS
        ))
    } else {
        check_panel_tls(host, earlier, &mut out.notes)
    };
    match judged {
        Ok(files) => out.panel_tls = files,
        Err(why) if needed => {
            return Err(format!(
                "the kept configuration serves the panel with the certificate {} and key {}, and they cannot be reused: {why}. Give the panel's certificate in the answers (\"tls\": {{\"type\": \"files\", \"cert\": \"/path/cert.pem\", \"key\": \"/path/key.pem\"}}), or start anew with {}, which moves {} aside and deletes nothing",
                plan::PANEL_CERT,
                plan::PANEL_KEY,
                fresh("--answers <file> …"),
                plan::FRESH_ASIDE.join(", ")
            ));
        }
        Err(why) if present => out.notes.push(format!(
            "note: the panel's certificate files in {} are left as they are and not adopted: {why}",
            plan::TLS_DIR
        )),
        Err(_) => {}
    }
    Ok(())
}

/// Judges the kept panel certificate files as the installer leaves them,
/// without following a link: [`plan::TLS_DIR`] and the certificate belong to
/// root and nobody else can change them, the key belongs to root or the
/// gateway's account (its ids still that account's, [`kept_ids`]) and only
/// its owner can read it, each is a regular file with one name, and each
/// holds exactly what the uninstall recorded (its SHA-256 in
/// [`plan::LeftFile::Written`]). Answers them, for the new installation
/// record.
#[cfg(unix)]
fn check_panel_tls(
    host: &Host,
    earlier: Option<&plan::Leftovers>,
    notes: &mut Vec<String>,
) -> Result<Vec<Owned>, String> {
    use std::os::unix::fs::MetadataExt;
    let root = root_uid(host);
    for dir in [plan::CONFIG_DIR, plan::TLS_DIR] {
        let m = std::fs::symlink_metadata(host.path(dir)).map_err(|e| format!("{dir}: {e}"))?;
        if !m.file_type().is_dir() {
            return Err(format!("{dir} is not a folder (a link?)"));
        }
        if m.uid() != root || m.mode() & 0o022 != 0 {
            return Err(format!(
                "{dir} belongs to another account than root or can be changed by others"
            ));
        }
    }
    let gateway = kept_ids(host, earlier, plan::TLS_DIR, plan::USER_GATEWAY, notes)?.0;
    let mut files = Vec::new();
    for (path, private) in [(plan::PANEL_CERT, false), (plan::PANEL_KEY, true)] {
        let name = path
            .strip_prefix(plan::TLS_DIR)
            .map_or(path, |n| n.trim_start_matches('/'));
        let data = Zeroizing::new(
            read_no_links(host, plan::TLS_DIR, name, 1024 * 1024)
                .map_err(|e| format!("{path}: {e}"))?,
        );
        let m = std::fs::symlink_metadata(host.path(path)).map_err(|e| format!("{path}: {e}"))?;
        let owner_ok = m.uid() == root || (private && m.uid() == gateway);
        let mode_ok = if private {
            m.mode() & 0o077 == 0
        } else {
            m.mode() & 0o022 == 0
        };
        if !m.file_type().is_file() || m.nlink() != 1 {
            return Err(format!(
                "{path} is not a regular file with one name (a link?)"
            ));
        }
        if !owner_ok {
            return Err(format!(
                "{path} belongs to user id {}, which the installer never gives it",
                m.uid()
            ));
        }
        if !mode_ok {
            return Err(format!(
                "{path} has mode {:o}; the installer writes {}",
                m.mode() & 0o7777,
                if private { "0600" } else { "0644" }
            ));
        }
        let sha256 = sha256_hex(&data);
        let recorded = earlier.and_then(|l| {
            l.files.iter().find_map(|f| match f {
                plan::LeftFile::Written(o) if o.path == path => Some(o.sha256.as_str()),
                _ => None,
            })
        });
        match recorded {
            Some(h) if h == sha256 => {}
            Some(_) => {
                return Err(format!(
                    "{path} is not the file the installation left: its SHA-256 differs from the one the uninstall recorded"
                ));
            }
            None => {
                return Err(format!(
                    "the uninstall's record has no SHA-256 of {path} (it was changed after installing), so it is not known to be the installation's"
                ));
            }
        }
        files.push(Owned {
            path: path.into(),
            sha256,
        });
    }
    Ok(files)
}

#[cfg(not(unix))]
fn check_panel_tls(
    _: &Host,
    _: Option<&plan::Leftovers>,
    _: &mut Vec<String>,
) -> Result<Vec<Owned>, String> {
    Err("they cannot be checked on this system (Linux only)".into())
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Panel => "panel-mode",
        Mode::Terminal => "terminal-mode",
        Mode::Headless => "headless",
        Mode::Platform => "platform-managed",
    }
}

/// [`plan_kept`]'s checks of the kept panel data; answers what it holds and
/// the configuration it serves (the current version's document), if any.
async fn judge_kept_store(
    s: &Store,
    mode: Mode,
    pushed: Option<u64>,
) -> Result<(KeptAccounts, Option<String>), String> {
    let err =
        |e: ployrix_gateway_admin::store::StoreError| format!("{}: {e}", plan::ADMIN_DATA_DIR);
    let t = ployrix_gateway_admin::store::now();
    let mut acc = KeptAccounts::default();
    for u in s.users().await.map_err(err)? {
        if ployrix_gateway_admin::accounts::is_terminal_account(&u.email) {
            acc.terminal = true;
        } else if u.role == Role::Owner && !u.disabled {
            acc.owners.push(u.email.clone());
        } else {
            acc.others += 1;
        }
        acc.sessions += s
            .sessions_of(u.id)
            .await
            .map_err(err)?
            .iter()
            .filter(|x| x.expires_at > t)
            .count();
    }
    acc.tokens = s
        .api_tokens_of(None)
        .await
        .map_err(err)?
        .iter()
        .filter(|x| x["revoked_at"].is_null() && x["expires_at"].as_i64().is_none_or(|e| e > t))
        .count();
    acc.nodes = s
        .nodes()
        .await
        .map_err(err)?
        .iter()
        .filter(|n| n.remote())
        .count();
    // The version the reinstall sends: the running one again, or (none
    // ran) a new one after the newest.
    let current = s.current_version().await.map_err(err)?;
    let sent = match current {
        Some(cur) => cur,
        None => {
            s.versions(1)
                .await
                .map_err(err)?
                .first()
                .map_or(0, |v| v.id)
                + 1
        }
    };
    judge_sent(mode, &acc, u64::try_from(sent).unwrap_or(0), pushed)?;
    let doc = match current {
        Some(cur) => s.version_document(cur).await.map_err(err)?,
        None => None,
    };
    Ok((acc, doc))
}

/// Refuses kept panel data with no owner to sign in with (panel mode), or
/// whose next configuration (`sent`) is older than the one the kept gateway
/// state ran (`pushed`).
fn judge_sent(
    mode: Mode,
    acc: &KeptAccounts,
    sent: u64,
    pushed: Option<u64>,
) -> Result<(), String> {
    if mode == Mode::Panel && acc.owners.is_empty() {
        return Err(not_reusable(
            plan::ADMIN_DATA_DIR,
            "it has no enabled owner account to sign in to the panel with",
        ));
    }
    if let Some(seq) = pushed
        && seq > sent
    {
        return Err(not_reusable(
            plan::ADMIN_DATA_DIR,
            &format!(
                "it would send configuration version {sent}, older than version {seq} the kept gateway state ({}) last ran, which the gateway refuses",
                plan::STATE_DIR
            ),
        ));
    }
    Ok(())
}

/// What [`revoke_kept`] ended, in words.
fn describe_revoked(r: &Revoked) -> String {
    format!(
        "Ended {} session(s), revoked {} API token(s), withdrew {} password-reset link(s) and {} node enrollment invite(s) of the kept data",
        r.sessions, r.tokens, r.resets, r.invites
    )
}

/// Ends every session, revokes every API token and withdraws every unused
/// password-reset link of the kept accounts, and every node enrollment
/// invite, in one store transaction ([`Store::revoke_every_way_in`]): a
/// failure revoked nothing. Answers how many of each.
async fn revoke_kept(s: &Store) -> Result<Revoked, String> {
    s.revoke_every_way_in().await.map_err(|e| e.to_string())
}

/// `<path>.old-<seconds since 1970>` (with `-<n>` when that is taken).
fn aside_name(host: &Host, path: &str) -> String {
    let base = format!("{path}.old-{}", now());
    let mut name = base.clone();
    let mut n = 1;
    while std::fs::symlink_metadata(host.path(&name)).is_ok() {
        n += 1;
        name = format!("{base}-{n}");
    }
    name
}

/// A new installation. Fails without changing anything if one exists;
/// undoes everything if a step fails. Data a plain uninstall kept is
/// reused ([`Kept::Reuse`]); [`install_with`] can start anew instead.
pub async fn install<H: Health>(
    host: &Host,
    a: &Answers,
    secrets: &Secrets,
    bundle: &Path,
    trust: &Trust,
    health: &H,
    progress: Progress<'_>,
) -> Result<Manifest, String> {
    install_with(
        host,
        a,
        secrets,
        bundle,
        trust,
        health,
        progress,
        Reinstall::default(),
    )
    .await
}

/// [`install`], with what to do about kept data.
#[allow(clippy::too_many_arguments)]
pub async fn install_with<H: Health>(
    host: &Host,
    a: &Answers,
    secrets: &Secrets,
    bundle: &Path,
    trust: &Trust,
    health: &H,
    progress: Progress<'_>,
    re: Reinstall,
) -> Result<Manifest, String> {
    if a.mode == Mode::Platform {
        return Err("a gateway managed by Ployrix is installed by the Ployrix agent: add the server in the Ployrix dashboard (Servers → Add) and run the command it shows".into());
    }
    let _one = host.lock("install")?;
    if read_manifest(host)?.is_some() {
        return Err(
            "Ployrix Gateway is installed already; use upgrade, repair or uninstall".into(),
        );
    }
    let earlier = read_leftovers(host)?;
    // A reuse compares the exposure first: answers that ask for another
    // one than the kept panel was served with (`"tls": null` for a kept
    // hostname, say) are refused with the kept values and `--fresh`, not
    // with a general complaint about the answers.
    if re.kept == Kept::Reuse
        && a.mode == Mode::Panel
        && names_admin_data(host, earlier.as_ref())
        && let Some(l) = earlier.as_ref()
        && l.mode.is_none_or(|m| m == Mode::Panel)
        && let Some(e) = &l.exposure
        && !e.matches(a)
    {
        return Err(format!(
            "{}\nNothing was changed.{NOTHING_REVOKED}",
            exposure_differs(e, a)
        ));
    }
    let problems = a.problems();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    // Kept panel data would be reused: a failure says whether its sessions
    // and tokens were revoked.
    let reuse =
        re.kept == Kept::Reuse && a.mode.has_api() && names_admin_data(host, earlier.as_ref());
    let mut tx = Tx::new(host);
    let (kept, release) = match prepare(
        &mut tx,
        a,
        secrets,
        bundle,
        trust,
        &mut *progress,
        re,
        earlier.as_ref(),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            // What was changed before the decision (kept folders given to
            // root alone) is put back.
            let left = tx.rollback();
            let mut msg = if left.is_empty() {
                format!("{e}\nNothing was changed.")
            } else {
                format!("{e}\nUndoing failed for: {}", left.join("; "))
            };
            if reuse {
                msg.push_str(NOTHING_REVOKED);
            }
            return Err(msg);
        }
    };
    match steps(&mut tx, a, secrets, &release, &kept, re, health, progress).await {
        Ok(m) => Ok(m),
        Err(e) => {
            let kept_changes = std::mem::take(&mut tx.not_undone);
            let revoked = tx.revoked;
            let left = tx.rollback();
            let mut msg = if left.is_empty() && kept_changes.is_empty() {
                format!("{e}\nEverything the installer changed was undone.")
            } else if left.is_empty() {
                format!("{e}\nEverything else the installer changed was undone.")
            } else {
                format!("{e}\nUndoing failed for: {}", left.join("; "))
            };
            for c in kept_changes {
                msg.push_str("\nNot undone: ");
                msg.push_str(&c);
            }
            if reuse && !revoked {
                msg.push_str(NOTHING_REVOKED);
            }
            Err(msg)
        }
    }
}

/// Said when a reuse of kept panel data fails before its sessions and
/// tokens were revoked.
pub const NOTHING_REVOKED: &str = "\nNo sessions or tokens were revoked.";

/// Whether the record names the panel's data and it is there.
fn names_admin_data(host: &Host, earlier: Option<&plan::Leftovers>) -> bool {
    earlier.is_some_and(|l| l.dirs.iter().any(|d| d == plan::ADMIN_DATA_DIR))
        && std::fs::symlink_metadata(host.path(plan::ADMIN_DATA_DIR)).is_ok()
}

/// The refusal of answers that ask for another exposure than the one the
/// kept panel data was served with.
fn exposure_differs(kept: &plan::Exposure, a: &Answers) -> String {
    format!(
        "{} holds the panel data of an installation reached at {}, and the answers ask for {}. The kept data belongs with how its panel was reached (the address, the gateway's route to the panel's socket, the certificate and the session cookie), so it is served only that way. Either reinstall with matching answers: give these keys as they are, or leave them out of the answers file to take the kept values: {}; or start anew with the new answers: {}, which moves {} aside to <folder>.old-<time> and deletes nothing. The installer has no command that changes how an installed panel is reached",
        plan::ADMIN_DATA_DIR,
        kept.describe(),
        plan::Exposure::of(a).describe(),
        serde_json::to_string(&kept.json()).unwrap_or_default(),
        fresh("--answers <file> --admin-password-file <file>"),
        plan::FRESH_ASIDE.join(", ")
    )
}

/// What [`install_with`] decides before its first lasting change: what
/// happens to kept data (kept folders are given to root alone first,
/// [`Tx::lock_kept`]), whether the answers and secrets fit it, and the
/// verified release.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    tx: &mut Tx<'_>,
    a: &Answers,
    secrets: &Secrets,
    bundle: &Path,
    trust: &Trust,
    progress: Progress<'_>,
    re: Reinstall,
    earlier: Option<&plan::Leftovers>,
) -> Result<(KeptPlan, Release), String> {
    let host = tx.host;
    let kept = plan_kept(host, a, re.kept, earlier, Some(&mut *tx)).await?;
    if kept.admin
        && let Some(e) = &kept.exposure
        && !e.matches(a)
    {
        return Err(exposure_differs(e, a));
    }
    // An owner's credentials given for kept accounts would be dropped
    // without a word: refused unless the operator chose to keep them.
    if kept.admin
        && a.mode == Mode::Panel
        && !re.keep_accounts
        && (!secrets.admin_password.is_empty() || secrets.totp_secret.is_some())
    {
        return Err(owner_given(kept.accounts.as_ref()));
    }
    // The gateway starts with the kept configuration: without a port of it
    // it would not, and everything would have to be undone.
    if !kept.listens.is_empty() {
        let anew = format!(
            "start anew: {}, which moves {} aside to <folder>.old-<time> and deletes nothing",
            fresh("--answers <file> …"),
            plan::FRESH_ASIDE.join(", ")
        );
        ports::free_for_the_kept(host, &ports::in_use(a, &kept.listens), &anew)?;
    }
    for s in &kept.steps {
        progress(s);
    }
    for n in &kept.notes {
        progress(n);
    }
    // Kept accounts stay as they are: no new password is set, so none is
    // judged.
    let new_owner = a.mode == Mode::Panel && !kept.admin;
    if new_owner
        && let Some(p) = ployrix_gateway_admin::accounts::password_problem(
            &secrets.admin_password,
            &a.admin_email,
        )
    {
        return Err(format!("administrator password refused: {p}"));
    }
    if new_owner {
        use ployrix_gateway_admin::breached::{Breach, Verdict};
        match Breach::new(&a.breached_passwords)?
            .check(&secrets.admin_password)
            .await
        {
            Verdict::Seen(n) => {
                return Err(format!(
                    "administrator password refused: it appears {n} times in known data breaches; choose another"
                ));
            }
            Verdict::Unavailable(why) => progress(&format!(
                "WARNING: the breached-password check is unavailable ({why}); the password was judged on the local rules"
            )),
            Verdict::Clean | Verdict::Off => {}
        }
    }
    // Verified in full before the first change to the system.
    let release = load(bundle, trust, a.mode.has_api(), &mut *progress)?;
    Ok((kept, release))
}

#[allow(clippy::too_many_arguments)]
async fn steps<H: Health>(
    tx: &mut Tx<'_>,
    a: &Answers,
    secrets: &Secrets,
    release: &Release,
    kept: &KeptPlan,
    re: Reinstall,
    health: &H,
    progress: Progress<'_>,
) -> Result<Manifest, String> {
    let host = tx.host;
    let panel = a.mode.has_api();
    // What a plain uninstall of an earlier installation kept.
    let earlier = read_leftovers(host)?;

    for d in &kept.aside {
        let to = aside_name(host, d);
        progress(&format!(
            "Moving {d} aside to {to} (--fresh; nothing is deleted, the folder is yours to remove)"
        ));
        let (from, now_at) = (host.path(d), host.path(&to));
        std::fs::rename(&from, &now_at).map_err(|e| format!("{d} to {to}: {e}"))?;
        tx.undo.push(Undo::Rename {
            now: now_at,
            back: from,
        });
    }

    progress("Creating service accounts");
    // An account the uninstall kept and someone deleted since comes back
    // with the user id its kept files belong to, if that id is free.
    let kept_uid = |u: &str| earlier.as_ref().and_then(|l| l.user_ids.get(u).copied());
    tx.user_as(plan::USER_GATEWAY, kept_uid(plan::USER_GATEWAY))?;
    if panel {
        tx.user_as(plan::USER_ADMIN, kept_uid(plan::USER_ADMIN))?;
    }
    if kept.state {
        // Given back to the gateway's account right before its unit starts.
        progress(&format!(
            "Reusing the gateway's state kept by the uninstall ({})",
            plan::STATE_DIR
        ));
    }

    progress("Installing binaries");
    tx.write(plan::BIN_GATEWAY, &release.gateway, 0o755)?;
    if let Some(b) = &release.admin {
        tx.write(plan::BIN_ADMIN, b, 0o755)?;
    }

    progress("Writing the gateway's admin token (root and the services' group only)");
    write_token(tx)?;

    if !panel {
        progress("Writing the configuration file");
        let doc =
            serde_json::to_vec_pretty(&plan::gateway_document(a)).map_err(|e| e.to_string())?;
        if let Some(n) = tx.write_keeping(plan::GATEWAY_CONFIG, &doc, 0o644)? {
            progress(&n);
        }
    }
    if let Some(Tls::Files { cert, key }) = &a.tls
        // The installation's own copies, adopted below, are not copied.
        && (gives_cert_files(a) || kept.panel_tls.is_empty())
    {
        progress("Copying the panel's certificate");
        let (c, k) = given_certificate(cert, key)?;
        tx.write(&format!("{}/admin-panel.crt", plan::TLS_DIR), &c, 0o644)?;
        tx.write(&format!("{}/admin-panel.key", plan::TLS_DIR), &k, 0o600)?;
        owned_whole(
            tx.chown(
                &format!("{}/admin-panel.key", plan::TLS_DIR),
                plan::USER_GATEWAY,
            )?
            .left_alone(),
        )?;
    } else if !kept.panel_tls.is_empty() {
        // Checked by `plan_kept`; the kept configuration names them.
        progress(&format!(
            "Reusing the panel's certificate kept by the uninstall ({})",
            plan::PANEL_CERT
        ));
        for o in &kept.panel_tls {
            tx.owned.retain(|x| x.path != o.path);
            tx.owned.push(o.clone());
        }
        owned_whole(tx.chown(plan::PANEL_KEY, plan::USER_GATEWAY)?.left_alone())?;
    }

    let mut store = None;
    if panel {
        progress(if kept.admin {
            "Reusing the panel's data kept by the uninstall (accounts, settings, configuration history)"
        } else if a.mode == Mode::Terminal {
            "Creating the terminal-management account (no password, no token)"
        } else {
            "Creating the administrator account"
        });
        let dir = if kept.admin {
            // Judged again right before root opens it for writing.
            let dir = host.path(plan::ADMIN_DATA_DIR);
            if dir.join(ployrix_gateway_admin::store::DB_FILE).exists() {
                refuse_foreign_schema(host, &dir).await?;
            }
            dir
        } else {
            tx.new_tree(plan::ADMIN_DATA_DIR)?
        };
        let s = Store::open(&dir).await.map_err(|e| e.to_string())?;
        if kept.admin {
            tx.not_undone.push(format!(
                "the kept panel data ({}) is brought up to this release's database schema and its audit log records this attempt",
                plan::ADMIN_DATA_DIR
            ));
        }
        match &secrets.totp_secret {
            _ if kept.admin && a.mode == Mode::Terminal => {
                // As repair does: the terminal account put right, and no
                // API token of it left (root's socket needs none).
                let n = revoke_terminal_tokens(&s).await?;
                if n > 0 {
                    progress(&format!("Revoked {n} API token(s) of the terminal account"));
                }
            }
            _ if kept.admin => {
                // Root's socket is on in panel mode too: no API token of
                // the terminal account belongs here either (the panel makes
                // the account when it starts, so none is made here).
                let has = s
                    .user_by_email(TERMINAL_ACCOUNT)
                    .await
                    .map_err(|e| e.to_string())?
                    .is_some();
                let n = if has {
                    revoke_terminal_tokens(&s).await?
                } else {
                    0
                };
                if n > 0 {
                    progress(&format!("Revoked {n} API token(s) of the terminal account"));
                }
                // The kept accounts, passwords and second factors stay:
                // credentials are never reset without being asked.
                if let Some(acc) = &kept.accounts {
                    progress(&format!("Kept existing accounts: {}", acc.describe()));
                }
                if !secrets.admin_password.is_empty() || secrets.totp_secret.is_some() {
                    progress(
                        "note: the administrator password given was not used (--keep-accounts): the kept accounts stay as they were; sign in with one of them (if a password is lost: `sudo ployrix-gateway-admin user reset-password <email> --data-dir /var/lib/ployrix-gateway-admin`)",
                    );
                }
            }
            _ if a.mode == Mode::Terminal => {
                s.ensure_terminal_account()
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Some(secret) => {
                let codes: Vec<String> = secrets
                    .recovery_codes
                    .iter()
                    .map(|c| c.to_string())
                    .collect();
                s.create_enrolled_user(
                    &a.admin_email,
                    &secrets.admin_password,
                    Role::Owner,
                    secret,
                    &codes,
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            None => {
                s.create_user(&a.admin_email, &secrets.admin_password, Role::Owner)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        if kept.admin {
            // The kept settings are the operator's; the answers do not
            // overwrite them (the panel changes them).
            let url = s.setting("public_url").await.map_err(|e| e.to_string())?;
            if a.mode == Mode::Panel && url.as_deref() != Some(a.public_url().as_str()) {
                progress(&format!(
                    "note: the kept panel address ({}) is kept; the answers name {} (change it in the panel's settings)",
                    url.as_deref().unwrap_or("none"),
                    a.public_url()
                ));
            }
            if a.smtp.is_some() {
                progress(
                    "note: the kept mail settings are kept; the answers' SMTP settings were not applied (change them in the panel's settings)",
                );
            }
        } else {
            s.set_setting("public_url", &a.public_url())
                .await
                .map_err(|e| e.to_string())?;
            if let Some(smtp) = &a.smtp {
                let mut smtp = smtp.clone();
                smtp.password = secrets.smtp_password.as_ref().map(|p| p.to_string());
                mail::save(&s, &smtp).await.map_err(|e| e.to_string())?;
            }
        }
        let (who, mode) = if a.mode == Mode::Terminal {
            (TERMINAL_ACCOUNT, "terminal")
        } else if kept.admin {
            ("kept accounts", "panel")
        } else {
            (a.admin_email.as_str(), "panel")
        };
        s.audit(
            "installer",
            "install",
            who,
            serde_json::json!({"mode": mode, "reused_data": kept.admin}),
            "",
        )
        .await
        .map_err(|e| e.to_string())?;
        store = Some(s);
    }

    if kept.geoip {
        // Given back to the panel's account right before the gateway, the
        // first unit that reads it, starts.
        progress(&format!(
            "Reusing the country databases kept by the uninstall ({})",
            plan::GEOIP_DIR
        ));
    }
    if panel {
        progress("Installing the host-request service (panel updates and settings)");
        // An unverified folder may come without the installer: then this
        // program, the one the operator is running, is installed.
        let own;
        let installer = match &release.installer {
            Some(b) => b.as_slice(),
            None => {
                own = this_program()?;
                own.as_slice()
            }
        };
        host_parts(tx, Some(installer))?;
    }
    // The sites folder that installation made stays the installer's to
    // remove, as long as it is still the panel's.
    let earlier_sites = earlier
        .as_ref()
        .is_some_and(|l| l.dirs.iter().any(|d| d == plan::SITES_DIR))
        && match std::fs::symlink_metadata(host.path(plan::SITES_DIR)) {
            Ok(md) if md.file_type().is_dir() => !host.live || admin_owns(host, &md),
            _ => false,
        };
    let mut sites_dir_created = earlier_sites;
    if a.site_uploads {
        progress("Creating the folder for uploaded static sites");
        let d = sites_dir(tx)?;
        if let Some(n) = d.note.as_deref().filter(|_| !earlier_sites) {
            progress(n);
        }
        sites_dir_created |= d.made;
    }
    progress("Writing systemd units");
    if let Some(n) =
        tx.write_keeping(plan::UNIT_GATEWAY, plan::gateway_unit(a).as_bytes(), 0o644)?
    {
        progress(&n);
    }
    if panel
        && let Some(n) =
            tx.write_keeping(plan::UNIT_ADMIN, plan::admin_unit(a).as_bytes(), 0o644)?
    {
        progress(&n);
    }
    tx.daemon_reload()?;

    // Every kept folder the gateway reads is handed back before it
    // starts: its state, and the country databases (the panel's files,
    // read by the gateway's group); until then they are root's alone.
    for (kept_dir, d) in [(kept.state, plan::STATE_DIR), (kept.geoip, plan::GEOIP_DIR)] {
        if kept_dir {
            progress(&hand_back_step(d));
            tx.hand_back(d)?;
        }
    }
    progress("Starting the gateway");
    // systemd makes the gateway's state folder (`StateDirectory=`) and its
    // log's when it starts the unit: what this install made goes again on
    // failure, or a retry would find a state folder no record names.
    for dir in [plan::STATE_DIR, plan::LOG_DIR] {
        let dir = host.path(dir);
        if std::fs::symlink_metadata(&dir).is_err() {
            tx.undo.push(Undo::RemoveTree(dir));
        }
    }
    tx.start("ployrix-gateway.service")?;
    let api = gateway_api(host)?;
    if host.live {
        progress("Checking the gateway's health");
        health.gateway(&api).await?;
    }

    if let Some(s) = store.take() {
        if host.live {
            let current = s.current_version().await.map_err(|e| e.to_string())?;
            let (doc, note) = match current.filter(|_| kept.admin) {
                // The kept configuration, sent again under its own
                // version: the gateway serves it whether its state was
                // kept or not, and the panel's history continues from it.
                Some(cur) => {
                    progress(&format!(
                        "Serving the kept configuration (version {cur}) through the gateway's admin API"
                    ));
                    let doc = s
                        .version_document(cur)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            format!("configuration version {cur} is missing from the kept data")
                        })?;
                    (doc, "reinstall: the kept configuration")
                }
                None => {
                    progress("Applying the first configuration through the gateway's admin API");
                    let doc = serde_json::to_string_pretty(&plan::gateway_document(a))
                        .map_err(|e| e.to_string())?;
                    (doc, "initial configuration")
                }
            };
            ployrix_gateway_admin::versions::apply(&s, &api, &doc, current, "installer", note)
                .await
                .map_err(|e| e.to_string())?;
        }
        // Last before the panel starts, so a failure before it leaves the
        // kept credentials as they were, and the panel never serves one.
        if kept.admin && re.revoke_sessions {
            let r = revoke_kept(&s).await?;
            tx.revoked = true;
            tx.not_undone.push(format!(
                "sessions and tokens revoked during this attempt stay revoked ({} session(s), {} API token(s), {} password-reset link(s), {} node enrollment invite(s))",
                r.sessions, r.tokens, r.resets, r.invites
            ));
            progress(&describe_revoked(&r));
            s.audit(
                "installer",
                "sessions.revoke_all",
                "kept accounts",
                serde_json::json!({
                    "sessions": r.sessions,
                    "tokens": r.tokens,
                    "reset_links": r.resets,
                    "node_invites": r.invites
                }),
                "",
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        s.pool.close().await;
        if kept.admin {
            progress(&hand_back_step(plan::ADMIN_DATA_DIR));
        }
        tx.hand_back(plan::ADMIN_DATA_DIR)?;
        progress("Starting the admin panel");
        tx.start("ployrix-gateway-admin.service")?;
        if host.live {
            progress("Checking the admin panel's health");
            api_health(health, host, a).await?;
        }
        tx.start(plan::HOST_PATH_UNIT)?;
    }

    let manifest = Manifest {
        format: 1,
        installer_version: env!("CARGO_PKG_VERSION").into(),
        installed_at: now(),
        answers: a.clone(),
        files: tx.owned.clone(),
        units: if panel {
            vec![
                "ployrix-gateway.service".into(),
                "ployrix-gateway-admin.service".into(),
            ]
        } else {
            vec!["ployrix-gateway.service".into()]
        },
        users_created: tx.users.clone(),
        user_ids: tx.user_ids.clone(),
        // A folder that names no version leaves it unknown: nothing
        // vouches for the installer's own number, and a panel update is
        // not measured against it.
        release_version: release.version.clone(),
        release_version_unknown: release.version.is_none(),
        sites_dir_created,
        extra_units: if panel {
            vec![plan::HOST_PATH_UNIT.into()]
        } else {
            Vec::new()
        },
        kept_database: (kept.admin)
            .then(|| kept_of_another(host, release.version.as_deref()))
            .flatten(),
    };
    // Accounts an earlier installation created and a plain uninstall
    // kept stay this installation's to remove.
    let mut manifest = manifest;
    if let Some(l) = &earlier {
        for u in &l.users {
            if !manifest.users_created.contains(u) {
                manifest.users_created.push(u.clone());
                if let Some(uid) = l.user_ids.get(u) {
                    manifest.user_ids.insert(u.clone(), *uid);
                }
            }
        }
    }
    progress("Recording the installation");
    let text = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    tx.write(plan::MANIFEST, &text, 0o644)?;
    if earlier.is_some() {
        // The new record speaks for what is left now.
        let _ = std::fs::remove_file(host.path(plan::LEFTOVERS));
    }
    Ok(manifest)
}

/// The record a plain uninstall left ([`plan::LEFTOVERS`]), checked to name
/// only what the installer creates.
///
/// The record decides what root reuses, gives away and deletes, so it is
/// read only as root left it: reached without following a link, a regular
/// file of at most [`MAX_LEFTOVERS`] bytes, it and [`plan::CONFIG_DIR`]
/// owned by root and writable by nobody else ([`root_file`]).
pub fn read_leftovers(host: &Host) -> Result<Option<plan::Leftovers>, String> {
    let name = plan::LEFTOVERS
        .strip_prefix(plan::CONFIG_DIR)
        .map_or(plan::LEFTOVERS, |n| n.trim_start_matches('/'));
    match root_file(host, plan::CONFIG_DIR, name, MAX_LEFTOVERS) {
        Ok(b) => {
            let l: plan::Leftovers =
                serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", plan::LEFTOVERS))?;
            l.check()?;
            Ok(Some(l))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", plan::LEFTOVERS)),
    }
}

/// Terminal mode's account. Nobody signs in with it: the panel refuses
/// its password (random, never shown) and it has no API token. Requests
/// on root's socket ([`plan::ROOT_SOCKET`]) act as it, so `sudo
/// ployrix-gateway manage` and the CLI get the same authorization, history
/// and audit as a person, with no credential stored on disk.
pub use ployrix_gateway_admin::accounts::TERMINAL_ACCOUNT;

/// Revokes every live API token of the terminal account (an earlier
/// installation's, or one someone added): root's socket needs none, so
/// any is a credential that should not exist. Answers how many.
async fn revoke_terminal_tokens(s: &Store) -> Result<usize, String> {
    let err = |e: ployrix_gateway_admin::store::StoreError| e.to_string();
    // Counted before the account is put right, which deletes them.
    let mut n = 0;
    if let Some(user) = s.user_by_email(TERMINAL_ACCOUNT).await.map_err(err)? {
        for t in s.api_tokens_of(Some(user.id)).await.map_err(err)? {
            if t["revoked_at"].is_null()
                && let Some(id) = t["id"].as_i64()
            {
                s.api_token_revoke(id, Some(user.id)).await.map_err(err)?;
                n += 1;
            }
        }
    }
    s.ensure_terminal_account().await.map_err(err)?;
    Ok(n)
}

/// Replaces the binaries with a newer bundle's; restarts and checks the
/// services, and puts the old binaries and the panel's database back if they
/// do not come up. The bundle is verified as `trust` demands, and refused if
/// it is older than what is installed, before any file is replaced.
pub async fn upgrade<H: Health>(
    host: &Host,
    bundle: &Path,
    trust: &Trust,
    health: &H,
    progress: Progress<'_>,
) -> Result<(), String> {
    upgrade_noting(host, bundle, trust, health, progress)
        .await
        .map(drop)
}

/// [`upgrade`], answering what the operator should know afterwards (an
/// admin unit with changes of theirs rewritten: where the earlier file is
/// kept and which of its options the new one has not; the panel's database
/// kept for going back).
pub async fn upgrade_noting<H: Health>(
    host: &Host,
    bundle: &Path,
    trust: &Trust,
    health: &H,
    progress: Progress<'_>,
) -> Result<Vec<String>, String> {
    let _one = lock_installed(host, "upgrade")?;
    upgrade_locked(host, bundle, trust, health, progress).await
}

/// [`upgrade_noting`] for a run that has the lock ([`Host::lock`]).
pub(crate) async fn upgrade_locked<H: Health>(
    host: &Host,
    bundle: &Path,
    trust: &Trust,
    health: &H,
    progress: Progress<'_>,
) -> Result<Vec<String>, String> {
    let mut notes = Vec::new();
    let mut m = read_manifest(host)?.ok_or_else(|| not_installed(host))?;
    let a = m.answers.clone();
    let release = load(bundle, trust, a.mode.has_api(), &mut *progress)?;
    let mut way = database_way(host, &m, &release, trust, &mut *progress)
        .await
        .map_err(|e| format!("{e}\nNothing was installed."))?;
    // Not undone with the upgrade, so said also when that fails.
    let key_moved = key_out_of_certificate(host, &mut m, &mut *progress);
    notes.extend(key_moved.clone());
    // A gateway that serves its stored configuration now must serve one
    // after the upgrade too: its `/healthz` also answers when the new
    // program could not load that document and started with nothing.
    // Asked a few times: one missed answer (a gateway busy for a moment)
    // must not switch the check after the upgrade off.
    let has_stored = host.live && host.exists(plan::GATEWAY_LAST_KNOWN_GOOD);
    let served_stored = has_stored
        && health
            .gateway_configured(&gateway_api(host)?, PRECHECK_TRIES)
            .await
            .is_ok();
    // What the running gateway already leaves out: an upgrade that changes
    // nothing about it is not refused for it. Not known (the gateway is
    // stopped or does not answer): none, so every part the new one leaves
    // out counts.
    let left_out_before = if has_stored {
        health
            .gateway_left_out(&gateway_api(host)?)
            .await
            .map_or(0, |l| l.total)
    } else {
        0
    };
    if host.live {
        goes_to_its_end(&mut *progress);
    }
    // Before any new program is in place: a newer panel changes its
    // database as soon as it starts, and the older one refuses it from then
    // on.
    let panel = host.live && a.mode.has_api();
    let database = if panel {
        match copy_database(host, &way, &mut *progress) {
            Ok(copy) => copy,
            Err(e) => {
                let mut said = format!("{e}\nNothing was installed.");
                for down in
                    start_again(host, &m, &[UNIT_ADMIN_NAME], false, health, &mut *progress).await
                {
                    said.push_str(&format!("\n{down}"));
                }
                if let Some(n) = key_moved {
                    said.push_str(&format!("\n{n}"));
                }
                return Err(said);
            }
        }
    } else {
        None
    };
    let mut tx = Tx::new(host);
    let mut panel_ran = false;
    let r = async {
        if way.kept_first {
            way.exchange(host, database.as_ref(), &mut *progress).await?;
        }
        progress("Installing the new binaries");
        tx.write(plan::BIN_GATEWAY, &release.gateway, 0o755)?;
        if let Some(b) = &release.admin {
            tx.write(plan::BIN_ADMIN, b, 0o755)?;
        }
        // The installer that serves the panel's requests (a running copy
        // keeps its old file until it exits). A folder without one (only
        // unverified folders) must not leave an older helper behind: it
        // would carry out requests by its own, older rules and may not
        // know what this upgrade records (a release of unknown version,
        // for one). The installer doing this upgrade takes its place.
        let own;
        let helper = match &release.installer {
            Some(b) => Some(b.as_slice()),
            None if a.mode.has_api() => {
                own = this_program()?;
                let same = host
                    .read(plan::BIN_INSTALLER)
                    .is_ok_and(|installed| installed == own);
                if same {
                    None
                } else {
                    progress("The folder has no installer program: installing this one for the panel's requests");
                    Some(own.as_slice())
                }
            }
            None => None,
        };
        if let Some(b) = helper {
            tx.write(plan::BIN_INSTALLER, b, 0o755)?;
        }
        // The gateway's service as this release writes it. Put back with
        // the binaries if the upgrade fails.
        progress("Rewriting the gateway's service");
        let unit = plan::gateway_unit(&a);
        if let Some(n) = left_by_hand(host, plan::UNIT_GATEWAY, unit.as_bytes()) {
            progress(&n);
            notes.push(n);
        } else {
            tx.write(plan::UNIT_GATEWAY, unit.as_bytes(), 0o644)?;
        }
        // The admin service as this release writes it: an earlier panel
        // installation gains root's socket (`sudo ployrix-gateway manage`
        // without a token).
        if a.mode.has_api() {
            progress("Rewriting the admin panel's service");
            let mut units = vec![(plan::UNIT_ADMIN, plan::admin_unit(&a))];
            // The panel's updates run in this one: how it ends matters to
            // the panel. (`repair` makes one that is missing.)
            if host.exists(plan::UNIT_HOST_SERVICE) {
                units.push((plan::UNIT_HOST_SERVICE, plan::host_service_unit()));
            }
            for (path, unit) in units {
                if let Some(n) = tx.write_keeping(path, unit.as_bytes(), 0o644)? {
                    progress(&n);
                    notes.push(n);
                }
            }
        }
        tx.daemon_reload()?;
        if !way.kept_first {
            way.exchange(host, database.as_ref(), &mut *progress).await?;
        }
        // The gateway with all its checks first: an upgrade refused here
        // never starts the new panel.
        if host.live {
            for unit in m.units.iter().filter(|u| *u != UNIT_ADMIN_NAME) {
                progress(&format!("Restarting {unit}"));
                restart(host, unit)?;
            }
            progress("Checking the gateway's health");
            health.gateway(&gateway_api(host)?).await?;
        }
        if served_stored {
            health
                .gateway_configured(&gateway_api(host)?, TRIES)
                .await
                .map_err(|e| {
                    format!(
                        "the new gateway started without a configuration ({e}) although it served the stored one ({}) before the upgrade: this release cannot load that document (journalctl -u ployrix-gateway names the reason)",
                        plan::GATEWAY_LAST_KNOWN_GOOD
                    )
                })?;
        }
        // It may serve the stored document, but maybe not all of it: a
        // release without a module that document uses leaves those parts
        // out, and their routes answer 503. Asked also when the old
        // gateway was not serving before the upgrade.
        if has_stored {
            let left = left_out_after_restart(health, &gateway_api(host)?)
                .await
                .map_err(|e| {
                    format!("the new gateway's status could not be read ({e}), so it is not known whether it serves all of the stored configuration")
                })?;
            if left.total > left_out_before {
                if !trust.accept_left_out {
                    return Err(left_out_refusal(&left));
                }
                progress(&format!(
                    "--accept-left-out: {} part(s) of the stored configuration are not served by this release; remove them with `{REMOVE_UNAVAILABLE}`",
                    left.total
                ));
            }
        }
        if panel {
            progress(&format!("Restarting {UNIT_ADMIN_NAME}"));
            panel_ran = true;
            host.must("systemctl", &["restart", UNIT_ADMIN_NAME])?;
            progress("Checking the admin panel's health");
            api_health(health, host, &a).await?;
            way.still_has_the_kept_one(host).await?;
        }
        Ok::<(), String>(())
    }
    .await;
    match r {
        Ok(()) => {
            if panel {
                m.kept_database = way.to_record(database.as_ref(), m.kept_database.take());
            }
            for o in &tx.owned {
                m.files.retain(|f| f.path != o.path);
                m.files.push(o.clone());
            }
            m.installer_version = env!("CARGO_PKG_VERSION").into();
            // No version: the record must not keep naming the release
            // that was just replaced.
            m.release_version_unknown = release.version.is_none();
            m.release_version = release.version.clone();
            // Before the copies get their names: the record says what a copy
            // is for, whichever name it has.
            write_manifest(host, &m)?;
            if database.is_some() || way.put_in {
                progress("Putting the copies of the admin panel's database in order");
                notes.extend(way.stands(database.as_ref(), m.kept_database.as_deref()));
            }
            Ok(notes)
        }
        Err(e) => {
            progress("The upgrade failed: everything is put back as it was before");
            // In the order [`DatabaseWay::kept_first`] says.
            let changed = database.is_some() || way.put_in;
            let mut database_back = (changed && !way.kept_first)
                .then(|| way.undo(host, database.as_ref(), &mut *progress));
            progress("Putting the previous programs and services back");
            let left = tx.rollback();
            for _ in 0..UNDOS {
                let done = database_back.as_ref();
                if !changed || !way.undo_again(host, database.as_ref(), done).await {
                    break;
                }
                database_back = Some(way.undo(host, database.as_ref(), &mut *progress));
            }
            let mut said = format!(
                "{e}\nThe previous binaries were restored{}.",
                if left.is_empty() {
                    String::new()
                } else {
                    format!(" except: {}", left.join("; "))
                }
            );
            match &database_back {
                Some(Err(e)) => said.push_str(&format!("\n{e}")),
                _ if panel && database.is_none() => {
                    said.push_str(&format!("\n{}", no_database()));
                }
                Some(Ok(())) if panel_ran => said.push_str("\nWhat was changed in the admin panel while the new release was checked is gone from it with the database; the gateway keeps what was applied to it. If the panel's next change is refused (\"a second controller\"), apply it again."),
                _ => {}
            }
            if let Some(n) = key_moved {
                said.push_str(&format!("\n{n}"));
            }
            if host.live {
                let mut units: Vec<&str> = m.units.iter().map(String::as_str).collect();
                // Stopped above, so started whatever the record names.
                if a.mode.has_api() && !units.contains(&UNIT_ADMIN_NAME) {
                    units.push(UNIT_ADMIN_NAME);
                }
                for down in
                    start_again(host, &m, &units, served_stored, health, &mut *progress).await
                {
                    said.push_str(&format!("\n{down}"));
                }
            }
            if let Some(copy) = &database
                && let Some(n) = way.undone(host, &m, copy, database_back.as_ref()).await
            {
                said.push_str(&format!("\n{n}"));
            }
            Err(said)
        }
    }
}

/// The admin panel's service.
const UNIT_ADMIN_NAME: &str = "ployrix-gateway-admin.service";

/// How a release is installed by its own installer, in its folder.
const UPGRADE_FROM_RELEASE: &str = "sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade";

/// Makes this the one run that changes the installation ([`Host::lock`]).
/// `None`: there is no folder of records, so none that could be changed.
pub fn lock_installed(host: &Host, run: &str) -> Result<Option<RunLock>, String> {
    host.exists(plan::CONFIG_DIR)
        .then(|| host.lock(run))
        .transpose()
}

/// From here on no signal ends the run ([`crate::sys::outlive_signals`]),
/// and it says so: half-way, the server may have a program or a service that
/// does not start.
pub(crate) fn goes_to_its_end(progress: Progress<'_>) {
    progress(match crate::sys::outlive_signals() {
        Ok(()) => {
            "From here on Ctrl-C does not stop this run: it ends by itself, or puts everything back"
        }
        Err(_) => "Do not stop this run from here on: it ends by itself, or puts everything back",
    });
}

/// Writes the installation record.
fn write_manifest(host: &Host, m: &Manifest) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    write_file(&host.path(plan::MANIFEST), &text, 0o644).map_err(|e| e.to_string())
}

/// What an upgrade does with the panel's database, decided before anything
/// is changed.
#[derive(Default)]
struct DatabaseWay {
    /// The panel's data folder, if there is one.
    folder: Option<PanelFolder>,
    /// The release installed now, if the record names it.
    from: Option<String>,
    /// The release on its way in, if its folder names it.
    to: Option<String>,
    /// The database kept of that release, to put in the place of the one in
    /// use.
    kept: Option<KeptDatabase>,
    /// This run put that one in.
    put_in: bool,
    /// The kept one goes in before the programs, and out after them: the
    /// installed panel is the newer one, which opens it too. A database
    /// changes places only while the newer of the two panels is installed,
    /// so every state a cut can leave is one that starts. The older panel
    /// with the newer database would not.
    kept_first: bool,
    /// The panel's program is not the one the record names: a run that was
    /// cut off replaced it, and it may have changed the database.
    replaced: bool,
    /// The database in use is the one to go back to the installed release
    /// with: that one's panel left it as it is.
    its_own: bool,
    /// The release that the name of its copy says. `None`: it is not that
    /// one's, or an earlier copy has the name.
    copy_of: Option<String>,
    /// A copy that an earlier run left has nothing that the database in use
    /// lacks. It has the name of one nobody can name, and goes when the
    /// upgrade stands.
    spare: bool,
    /// The panel's program in place before the upgrade (its SHA-256), and
    /// the steps of the database in use then, if they could be read.
    panel: String,
    steps: Option<Vec<earlier::Step>>,
}

/// How the panel's database gets to the release `release`, and whether it
/// can. A refusal comes before anything is changed, not after a minute as
/// a panel that does not start.
async fn database_way(
    host: &Host,
    m: &Manifest,
    release: &Release,
    trust: &Trust,
    progress: Progress<'_>,
) -> Result<DatabaseWay, String> {
    let folder = if host.live && m.answers.mode.has_api() {
        PanelFolder::open(&host.path(plan::ADMIN_DATA_DIR))?
    } else {
        None
    };
    let to = known_version(release.version.as_deref()).map(str::to_owned);
    refuse_downgrade(m, release, trust).map_err(|e| {
        let kept = |f: &PanelFolder| f.last_of(to.as_deref()?);
        match folder.as_ref().and_then(kept) {
            Some(k) => format!("{e}\n{}", offer(&k)),
            None => e,
        }
    })?;
    let installed = host.read(plan::BIN_ADMIN).unwrap_or_default();
    let mut way = DatabaseWay {
        replaced: panel_replaced(host, m),
        panel: sha256_hex(&installed),
        from: known_version(recorded_release(m)).map(str::to_owned),
        to,
        ..DatabaseWay::default()
    };
    let Some(f) = folder else {
        return Ok(way);
    };
    if f.recover(way.from.as_deref())? {
        progress(PUT_BACK_AFTER_A_CUT);
    }
    f.tidy()?;
    way.steps = steps_in_use(host, &f).await;
    let left = way
        .look_at_what_was_left(host, &f, &installed, progress)
        .await?;
    f.make_way(way.copy_of.as_deref())?;
    let to = way.to.clone();
    let program = release.admin.as_deref().unwrap_or_default();
    let named = to.as_deref().unwrap_or("in this folder");
    // What cannot be told is not refused: the panel's start shows it.
    let fits = way
        .steps
        .as_ref()
        .is_none_or(|s| earlier::opens(program, s));
    let cause = format!(
        "the admin panel of release {named} does not open the database in use: a newer release changed it"
    );
    // Of the installed release only one that a run left is asked about.
    // Another one is older than the database in use, which was that one's
    // too: nobody was cut off then.
    let same = way.same_release();
    let kept = match &left {
        _ if !same => to.as_deref().and_then(|v| f.last_of(v)),
        Some((k, _)) => Some(k.clone()),
        None => None,
    };
    match kept {
        Some(k) if trust.allow_downgrade => {
            let version =
                |v: &Option<String>| v.as_deref().and_then(|v| release::Version::parse(v).ok());
            // Cut off after this was done: the kept one is in use already,
            // with what was changed since then.
            let done = fits
                && (is_put_back(host, &f, &k).await
                    || installed == program
                        && if same {
                            matches!(left, Some((_, Ok(true))))
                        } else {
                            way.replaced && version(&to) < version(&way.from)
                        });
            if !done {
                let steps = steps_in(host, &f, [&k.db, &k.log], true)
                    .await
                    .map_err(|e| {
                        let own = release::Version::parse(env!("CARGO_PKG_VERSION")).ok();
                        format!(
                            "the admin panel's database kept of release {named} cannot be used: {e}{}",
                            if version(&to) > own {
                                format!("\nRun this in the folder of release {named}: `{UPGRADE_FROM_RELEASE} --allow-downgrade`")
                            } else {
                                String::new()
                            }
                        )
                    })?;
                if !earlier::opens(program, &steps) {
                    return Err(format!(
                        "the admin panel of release {named} does not open the database kept of it ({}): a newer release changed it",
                        k.db.display()
                    ));
                }
                progress(&format!(
                    "The admin panel's database kept of release {named} is put in {}. {}",
                    if f.has_database()? {
                        "the place of the one in use, which is kept in turn"
                    } else {
                        "its place, where none is now"
                    },
                    as_it_was(&k)
                ));
                way.kept_first = earlier::opens(&installed, &steps);
                way.kept = Some(k);
            }
        }
        Some(k) if !fits => return Err(format!("{cause}.\n{}", offer(&k))),
        Some(k) if same => {
            if !left.map_or(Ok(true), |(_, all_of_it)| all_of_it)? {
                return Err(which_counts(&k, &offer(&k)));
            }
        }
        Some(k) => progress(&format!(
            "The admin panel goes on with the database in use. The one kept of release {named}, as it was on {} UTC, goes when this upgrade stands; --allow-downgrade puts it back instead",
            utc(k.made)
        )),
        None if !fits => {
            let mut said = format!(
                "{cause}, and no copy is kept of the one that release had. Stay on the installed release, or begin with a backup made before: \"Going back without a kept database\" in docs/admin/INSTALLER.md"
            );
            for line in kept_databases(host, m, true) {
                said.push_str(&format!("\n{line}"));
            }
            return Err(said);
        }
        // After an upgrade that was cut off the panel went on with the same
        // database, so nothing is only in the copy. After going back it may
        // be another one.
        None => {
            if let Some((k, all_of_it)) = left
                && !all_of_it?
            {
                let back = way_to(host, m, k.release.as_deref().unwrap_or_default());
                return Err(which_counts(
                    &k,
                    &format!("{back} puts it back. {}", as_it_was(&k)),
                ));
            }
        }
    }
    way.folder = Some(f);
    Ok(way)
}

/// Whether the panel's program is another one than the record names.
fn panel_replaced(host: &Host, m: &Manifest) -> bool {
    m.files
        .iter()
        .find(|f| f.path == plan::BIN_ADMIN)
        .is_some_and(|f| host.read(&f.path).is_ok_and(|b| sha256_hex(&b) != f.sha256))
}

/// The release the record names as installed (older records: the version of
/// the installer); `None`: it says that nobody knows it.
fn recorded_release(m: &Manifest) -> Option<&str> {
    (!m.release_version_unknown)
        .then(|| m.release_version.as_deref().unwrap_or(&m.installer_version))
}

/// `v`, if it is a release's version: only those are in the names of copies.
fn known_version(v: Option<&str>) -> Option<&str> {
    v.filter(|v| release::Version::parse(v).is_ok())
}

/// Said when a run ends what an earlier one was cut off in.
const PUT_BACK_AFTER_A_CUT: &str = "An earlier run was cut off while it changed the admin panel's database: the one of before is in its place again";

/// What a copy that has the name an upgrade gave it says about that one.
const NOT_ENDED: &str = "An earlier upgrade was cut off, or could not put everything back";

/// Said when an upgrade that did not end well left the database `k` and the
/// one in use lacks something that is in it: which of the two counts is not
/// for this program to say. `back`: how that one is put back.
fn which_counts(k: &KeptDatabase, back: &str) -> String {
    format!(
        "{NOT_ENDED}. It left a copy of the admin panel's database, and the one in use does not have all that is in it. {back}\nTo go on with the database in use instead, {}",
        elsewhere(k)
    )
}

/// How a run goes on without the database `k`, which nobody loses.
fn elsewhere(k: &KeptDatabase) -> String {
    format!(
        "keep that copy elsewhere (sudo mv {} {} /root/) and run this again",
        k.db.display(),
        k.log.display()
    )
}

/// The command that brings the release `v` in, with the database kept of
/// it. A newer release's own installer has to: an older one does not know
/// the form of that database.
fn way_to(host: &Host, m: &Manifest, v: &str) -> String {
    let newer = |v: &str| {
        let installed = recorded_release(m).and_then(|i| release::Version::parse(i).ok());
        installed.is_some_and(|i| release::Version::parse(v).is_ok_and(|v| v > i))
    };
    if newer(v) {
        format!("in the folder of release {v}, `{UPGRADE_FROM_RELEASE} --allow-downgrade`")
    } else {
        format!(
            "`sudo {} upgrade --bundle <folder of release {v}> --allow-downgrade`",
            installer_name(host)
        )
    }
}

/// That going back is possible, and what it costs.
fn offer(k: &KeptDatabase) -> String {
    format!(
        "The admin panel's database of that release is kept: with --allow-downgrade it is put back. {}",
        as_it_was(k)
    )
}

/// What a kept database lacks.
fn as_it_was(k: &KeptDatabase) -> String {
    format!(
        "It is as it was on {} UTC: what was changed in the panel since then (accounts, passwords, second factors, API tokens, settings, history) is not in it, and everybody signs in again. An account or API token removed since then is valid again. The gateway keeps the configuration it serves",
        utc(k.made)
    )
}

/// Said when there is no database where the installation has it.
fn no_database() -> String {
    format!(
        "The admin panel has no database in {}. If it has another folder (by a drop-in), its database there is not copied and not put back: after an upgrade that is undone, the previous panel may refuse it.",
        plan::ADMIN_DATA_DIR
    )
}

/// The steps that brought a database of the panel's folder to its form
/// ([`earlier::opens`] says which panel opens it); of one that is to be
/// used again (`again`) only when it can be.
async fn steps_in(
    host: &Host,
    folder: &PanelFolder,
    [db, log]: [&Path; 2],
    again: bool,
) -> Result<Vec<earlier::Step>, String> {
    let work = Work::new(host)?;
    let owners = folder.owners()?;
    let files = files(db, log, &owners);
    let steps = if again {
        earlier::usable(&files, &work.0).await
    } else {
        earlier::steps(&files, &work.0).await
    };
    steps.map_err(|e| e.to_string())
}

/// The steps of the database in use; `None`: there is none, or they could
/// not be read.
async fn steps_in_use(host: &Host, folder: &PanelFolder) -> Option<Vec<earlier::Step>> {
    let [db, log] = folder.in_use();
    if !folder.has_database().unwrap_or_default() {
        return None;
    }
    steps_in(host, folder, [&db, &log], false).await.ok()
}

fn files<'a>(db: &'a Path, log: &'a Path, owners: &'a [u32]) -> earlier::Files<'a> {
    earlier::Files { db, log, owners }
}

/// What `by` says about the kept database `k` and the one in use.
async fn compare<T>(
    host: &Host,
    folder: &PanelFolder,
    k: &KeptDatabase,
    by: impl AsyncFnOnce(&earlier::Files<'_>, &earlier::Files<'_>, &Path) -> StoreResult<T>,
) -> Result<T, String> {
    let work = Work::new(host)?;
    let owners = folder.owners()?;
    let [db, log] = folder.in_use();
    let (then, now) = (files(&k.db, &k.log, &owners), files(&db, &log, &owners));
    by(&then, &now, &work.0).await.map_err(|e| e.to_string())
}

/// Whether the database in use is the kept one `k`, put back by this run or
/// by one that was cut off after that. No also when it cannot be told.
async fn is_put_back(host: &Host, folder: &PanelFolder, k: &KeptDatabase) -> bool {
    compare(host, folder, k, earlier::put_back).await == Ok(true)
}

/// Whether the database in use has all that is in `k`, which an earlier run
/// left. When that cannot be told, neither is given up for the other: the
/// reason is said, and nothing is done.
async fn has_all_of(host: &Host, folder: &PanelFolder, k: &KeptDatabase) -> Result<bool, String> {
    if !folder.has_database()? {
        return Ok(false);
    }
    let compared = compare(host, folder, k, earlier::went_on).await;
    compared.map(|told| told == Some(true)).map_err(|e| {
        format!(
            "{NOT_ENDED}. It left a copy of the admin panel's database, and that and the one in use could not be compared: {e}. Put that right (when the disk is full, make room) and run this again.\nTo go on with the database in use without that, {}",
            elsewhere(k)
        )
    })
}

/// How often an undo puts the panel's database back when another program
/// leaves another one in its place each time.
const UNDOS: u32 = 5;

/// How often the database of a panel that runs is looked at before it is
/// said to be another one: what is read while the panel writes may not be
/// whole.
const LOOKS: u32 = 4;
const LOOK_AGAIN: Duration = Duration::from_millis(500);

/// How long a program that has the panel's database open gets to end.
const OTHERS: u32 = 12;
const OTHERS_AGAIN: Duration = Duration::from_millis(250);

/// Waits for a command of root's that has the panel's database open
/// (`ployrix-gateway-admin backup create`, maybe from a timer), but not for
/// long: when it ends while the database is replaced, it may take the log
/// of the other one with it. That would be noticed, and the database put in
/// its place once more.
fn let_others_end(folder: &PanelFolder, progress: Progress<'_>) {
    for n in 0..OTHERS {
        let Some(who) = folder.open_in() else { return };
        if n == 0 {
            progress(&format!(
                "Waiting for {who}, which has the admin panel's database open"
            ));
        }
        std::thread::sleep(OTHERS_AGAIN);
    }
}

/// A folder of root's alone for a copy of the panel's database; it goes
/// with this. On the disk that has the database, not in memory as
/// [`scratch`]: it can be large.
struct Work(PathBuf);

impl Work {
    fn new(host: &Host) -> Result<Self, String> {
        crate::requests::fresh_dir(host.path(plan::HOST_STATE_DIR).join("database")).map(Self)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A copy that a run left of the installed release's database, and whether
/// the one in use has all that is in it.
type LeftCopy = (KeptDatabase, Result<bool, String>);

impl DatabaseWay {
    /// Whether the release on its way in is the installed one.
    fn same_release(&self) -> bool {
        self.from.is_some() && self.from == self.to
    }

    /// Finds out what the database in use is, and what is to be done about
    /// the copies that earlier runs left. Answers the one of the installed
    /// release's database, if that is still needed. No copy is given up
    /// before an upgrade stands.
    async fn look_at_what_was_left(
        &mut self,
        host: &Host,
        folder: &PanelFolder,
        installed: &[u8],
        progress: Progress<'_>,
    ) -> Result<Option<LeftCopy>, String> {
        let mut say = |k: Option<KeptDatabase>| {
            if let Some(k) = k {
                progress(&format!(
                    "{NOT_ENDED}: the copy it made of the admin panel's database is kept as {}",
                    k.db.display()
                ));
            }
        };
        // One more, of a second run that was cut off: nobody can say which
        // release opens it. This run may need its place.
        if let Some(k) = folder.left_of(None) {
            if !has_all_of(host, folder, &k).await? {
                return Err(which_counts(
                    &k,
                    "It is not known which release opens that copy, so no command puts it back.",
                ));
            }
            if folder.kept(None).is_some() {
                return Err(format!(
                    "several runs that were cut off each left a copy of the admin panel's database, and this one would need the place of the last: {}",
                    elsewhere(&k)
                ));
            }
            folder.keep(&k, None)?;
            self.spare = true;
            say(folder.kept(None));
        }
        let left = match self.from.as_deref().and_then(|v| folder.left_of(Some(v))) {
            Some(k) => {
                let all_of_it = has_all_of(host, folder, &k).await;
                Some((k, all_of_it))
            }
            None => None,
        };
        // Another one: a backup of an older release that was restored, or
        // what a newer program made of it before a cut. One that cannot be
        // read is taken for the installed panel's.
        let of_installed = !self.replaced
            && self
                .steps
                .as_ref()
                .is_none_or(|s| earlier::leaves(installed, s));
        self.its_own = of_installed && matches!(left, None | Some((_, Ok(true))));
        if !self.its_own {
            say(left.as_ref().map(|(k, _)| k.clone()));
            return Ok(left);
        }
        // The panel went on with the database after an early cut: that one is
        // the later, with all that is in the copy.
        if let Some((k, _)) = &left {
            if folder.kept(None).is_none() {
                folder.keep(k, None)?;
                self.spare = true;
                say(folder.kept(None));
            } else {
                say(Some(k.clone()));
                return Ok(None);
            }
        }
        self.copy_of = self.from.clone();
        Ok(None)
    }

    /// Puts the database kept of the release in the place of the one in use,
    /// of which `copy` was made (`None`: there is none); nothing to do when
    /// none is taken.
    async fn exchange(
        &mut self,
        host: &Host,
        copy: Option<&DatabaseCopy>,
        progress: Progress<'_>,
    ) -> Result<(), String> {
        let (Some(k), Some(folder)) = (&self.kept, &self.folder) else {
            return Ok(());
        };
        progress("Putting the admin panel's kept database in place");
        let work = Work::new(host)?;
        let owners = folder.owners()?;
        let ready = earlier::ready_again(
            &files(&k.db, &k.log, &owners),
            &work.0,
            // Not known: the panel's next changes may be refused as older
            // until its numbers have passed the gateway's.
            pushed_sequence(host).unwrap_or_default(),
            self.to.as_deref().unwrap_or_default(),
            &serde_json::json!({ "from": self.from, "database_of": utc(k.made) }),
        )
        .await
        .map_err(|e| e.to_string())?;
        // Stopped for the copy already; something may have started it since.
        host.must("systemctl", &["stop", UNIT_ADMIN_NAME])?;
        let_others_end(folder, progress);
        folder.exchange(&ready.path, copy)?;
        self.put_in = true;
        Ok(())
    }

    /// An error when the panel that runs now does not have the kept database
    /// that was put in its place: the kept one goes when the upgrade stands.
    async fn still_has_the_kept_one(&self, host: &Host) -> Result<(), String> {
        let (Some(k), Some(folder), true) = (&self.kept, &self.folder, self.put_in) else {
            return Ok(());
        };
        let mut r = Ok(false);
        for n in 0..LOOKS {
            if n > 0 {
                tokio::time::sleep(LOOK_AGAIN).await;
            }
            r = compare(host, folder, k, earlier::put_back).await;
            if r == Ok(true) {
                return Ok(());
            }
        }
        Err(match r {
            Ok(_) => "the admin panel does not have the kept database that was put in its place: another program had that open meanwhile, a `ployrix-gateway-admin backup …` command for example, maybe from a timer. Let it end and run this again".to_owned(),
            Err(e) => format!("whether the admin panel has the kept database that was put in its place could not be seen: {e}"),
        })
    }

    /// Puts the panel's database back as it was before an upgrade that is
    /// undone; `copy` is `None` when there was none. An error says where the
    /// copy is and how to put it back.
    fn undo(
        &self,
        host: &Host,
        copy: Option<&DatabaseCopy>,
        progress: Progress<'_>,
    ) -> Result<(), String> {
        let Some(folder) = &self.folder else {
            return Ok(());
        };
        progress("Putting the admin panel's database back");
        // A database is never replaced under a panel that has it open.
        let stopped = host.must("systemctl", &["stop", UNIT_ADMIN_NAME]);
        let_others_end(folder, progress);
        let Some(copy) = copy else {
            return stopped.and_then(|_| folder.take_out()).map_err(|e| {
                format!("The kept database that was put in the admin panel's folder was NOT taken out again ({e}).")
            });
        };
        stopped
            .and_then(|_| folder.put_back(copy))
            .map_err(|e| {
                let left = folder.left(copy);
                let mut s = format!("The admin panel's database was NOT put back ({e}), so the previous panel may refuse to start.");
                if !left.is_empty() {
                    s.push_str(&format!(
                        " Its copy from before the upgrade is kept: {}. To put it back, stop the panel (systemctl stop {UNIT_ADMIN_NAME}), remove admin.db, admin.db-wal and admin.db-shm beside it, give each copy its name without .{}, and start the panel.",
                        left.join(", "),
                        copy.ending()
                    ));
                }
                s
            })
    }

    /// Whether the database of before is to be put in its place now that
    /// the programs are back: for the first time, or once more (`done` says
    /// how that went), when a command of root's came in between and it is
    /// another one now. Not under a program that does not open it: then the
    /// previous one could not be put back.
    async fn undo_again(
        &self,
        host: &Host,
        copy: Option<&DatabaseCopy>,
        done: Option<&Result<(), String>>,
    ) -> bool {
        let Some(folder) = &self.folder else {
            return false;
        };
        let panel = host.read(plan::BIN_ADMIN).unwrap_or_default();
        let opens = |steps: Option<Vec<earlier::Step>>| {
            steps.is_none_or(|steps| earlier::opens(&panel, &steps))
        };
        match (done, copy) {
            _ if !opens(self.steps.clone()) => false,
            (None, _) => true,
            (Some(Err(_)), _) => false,
            (Some(Ok(())), Some(copy)) => {
                folder.made(copy).is_some() && self.is_back(host, folder, copy).await != Ok(true)
            }
            (Some(Ok(())), None) => !opens(steps_in_use(host, folder).await),
        }
    }

    /// Whether the panel has its database of before again: its program opens
    /// the one in use, and all that is in `copy` is in that.
    async fn is_back(
        &self,
        host: &Host,
        folder: &PanelFolder,
        copy: &DatabaseCopy,
    ) -> Result<bool, String> {
        if !folder.has_database()? {
            return Ok(false);
        }
        let panel = host.read(plan::BIN_ADMIN).unwrap_or_default();
        let [db, log] = folder.in_use();
        let steps = steps_in(host, folder, [&db, &log], false).await?;
        if !earlier::opens(&panel, &steps) {
            return Ok(false);
        }
        // Without room for a second one the copy itself was put in place.
        let Some(k) = folder.made(copy) else {
            return Ok(true);
        };
        // Nothing can be missing of one that nobody ever used.
        let told = compare(host, folder, &k, earlier::went_on).await?;
        Ok(told != Some(false))
    }

    /// The end of an undo: the copy goes when the previous program is in its
    /// place and has the database of before again (`back` says how putting
    /// that back went). Otherwise it stays, and where it is and what to do is
    /// answered. That the panel does not come up for another reason (its port
    /// is taken) does not keep it: every try would leave one more.
    async fn undone(
        &self,
        host: &Host,
        m: &Manifest,
        copy: &DatabaseCopy,
        back: Option<&Result<(), String>>,
    ) -> Option<String> {
        let folder = self.folder.as_ref()?;
        if matches!(back, Some(Err(_))) {
            // Said with the reason.
            return None;
        }
        let panel = host.read(plan::BIN_ADMIN).unwrap_or_default();
        let previous = sha256_hex(&panel) == self.panel;
        let looks = if previous { LOOKS } else { 0 };
        let mut why = String::new();
        for n in 0..looks {
            if n > 0 {
                tokio::time::sleep(LOOK_AGAIN).await;
            }
            why = match self.is_back(host, folder, copy).await {
                Ok(true) => {
                    return folder.discard(copy).err().map(|e| {
                        format!("The copy of the admin panel's database could not be removed: {e}")
                    });
                }
                Ok(false) => String::new(),
                Err(e) => format!(" ({e})"),
            };
        }
        let left = folder.left(copy).join(", ");
        if left.is_empty() {
            return None;
        }
        Some(format!(
            "{} The admin panel's database from before the upgrade is kept: {left}. {}",
            match back {
                _ if previous => format!(
                    "It is not sure that the previous admin panel has all that was in its database{why}."
                ),
                Some(_) =>
                    "The admin panel's previous program is not in its place, and the one that is changes the database when it starts.".to_owned(),
                None =>
                    "The admin panel's previous program is not in its place, and the one that is does not open that one's database, so it was not put back.".to_owned(),
            },
            match copy.release.as_deref() {
                Some(v) => format!("{} puts it back.", way_to(host, m, v)),
                None => "Run the upgrade again.".to_owned(),
            }
        ))
    }

    /// The copy to go back to the release before with, when the upgrade
    /// stands: `copy` of this run, or the one an earlier run left when the
    /// panel may have changed the database since then.
    fn to_go_back(&self, copy: Option<&DatabaseCopy>) -> Option<KeptDatabase> {
        let (folder, from) = (self.folder.as_ref()?, self.from.as_deref()?);
        if self.same_release() {
            return None;
        }
        if self.its_own {
            return folder.left_of(copy?.release.as_deref());
        }
        // One that has its name already is the last of that release's too
        // when the panel's program was replaced since.
        let kept = || self.replaced.then(|| folder.kept(Some(from))).flatten();
        folder.left_of(Some(from)).or_else(kept)
    }

    /// The release that the record names as the one to go back to, when the
    /// upgrade stands; `now`: the one it names until then.
    fn to_record(&self, copy: Option<&DatabaseCopy>, now: Option<String>) -> Option<String> {
        if self.same_release() {
            return now;
        }
        self.to_go_back(copy).and(self.from.clone())
    }

    /// The upgrade stands: puts the copies in order and answers what to say
    /// about them. `copy` is the database as it was before, `recorded` the
    /// release that the record names as the one to go back to.
    fn stands(&self, copy: Option<&DatabaseCopy>, recorded: Option<&str>) -> Vec<String> {
        let Some(folder) = &self.folder else {
            return Vec::new();
        };
        let mut notes = Vec::new();
        match self.put_in_order(folder, copy, recorded) {
            Ok(kept) => notes.extend(kept.iter().map(|k| {
                format!(
                    "the admin panel's database {} is kept as {} ({}); the next upgrade {} it",
                    match &k.release {
                        Some(v) => format!("of release {v}, for going back to it,"),
                        None => "that was in use until now".to_owned(),
                    },
                    k.db.display(),
                    room(k.size),
                    if k.release.is_some() {
                        "replaces"
                    } else {
                        "removes"
                    },
                )
            })),
            Err(e) => notes.push(format!(
                "the copies of the admin panel's database could not be put in order ({e}); `ployrix-gateway-installer status` names them"
            )),
        }
        if copy.is_some() && recorded.is_none() && !self.same_release() {
            notes.push(match self.from.as_deref() {
                Some(v) if !self.replaced => format!(
                    "no database of the admin panel is kept for going back to release {v}: the one in use was not that release's"
                ),
                _ => "no database of the admin panel is kept for going back: it is not known which release used it last".to_owned(),
            });
        }
        notes
    }

    /// Gives the copy to go back with the name it is kept by, and removes
    /// every one that nobody needs any more. Answers those this run keeps.
    fn put_in_order(
        &self,
        folder: &PanelFolder,
        copy: Option<&DatabaseCopy>,
        recorded: Option<&str>,
    ) -> Result<Vec<KeptDatabase>, String> {
        let same = self.same_release();
        let mut kept = Vec::new();
        let mine = copy.and_then(|c| folder.left_of(c.release.as_deref()));
        // The same release once more: the one of before stays, and gets its
        // name if the run that made it did not come to that.
        let back = if same {
            recorded.and_then(|v| folder.last_of(v))
        } else {
            self.to_go_back(copy)
        };
        let of = if same { recorded } else { self.from.as_deref() };
        if let Some(k) = &back {
            folder.keep(k, of)?;
            kept.extend(folder.kept(of).filter(|_| !same));
        }
        // Whatever it is, one that was taken out of use does not go without
        // a word.
        let unnamed = self.kept.is_some() && !(self.its_own && !same);
        if let Some(k) = mine.filter(|_| unnamed) {
            folder.keep(&k, None)?;
            kept.extend(folder.kept(None));
        }
        for k in folder.copies()? {
            // The same release once more is no reason to give up what is
            // kept of another, or what was in use before.
            let needless = match k.release.as_deref() {
                _ if !same => true,
                None => k.left || self.spare,
                of => of == self.from.as_deref(),
            };
            if needless && kept.iter().all(|kept| kept.db != k.db) {
                folder.remove(&k)?;
            }
        }
        Ok(kept)
    }
}

/// `bytes` as the disk they need.
fn room(bytes: u64) -> String {
    match bytes {
        b if b < 1 << 20 => format!("{} KiB", b.div_ceil(1 << 10)),
        b => format!("{} MiB", b.div_ceil(1 << 20)),
    }
}

/// Stops the panel and copies its database aside: only while nothing has
/// it open is the copy whole. `None`: there is no database, which is said.
fn copy_database(
    host: &Host,
    way: &DatabaseWay,
    progress: Progress<'_>,
) -> Result<Option<DatabaseCopy>, String> {
    progress("Stopping the admin panel and keeping a copy of its database");
    let copy = |f: &PanelFolder| f.copy(way.copy_of.as_deref());
    let made = host
        .must("systemctl", &["stop", UNIT_ADMIN_NAME])
        .and_then(|_| way.folder.as_ref().map_or(Ok(None), copy))
        .map_err(|e| {
            let mut s =
                format!("the admin panel's database could not be copied before the upgrade: {e}");
            if !host.exists(plan::UNIT_ADMIN) {
                s.push_str(&format!(
                    "\nIts service is missing ({}): `sudo {} repair` writes it again; then upgrade",
                    plan::UNIT_ADMIN,
                    installer_name(host)
                ));
            }
            s
        })?;
    if made.is_none() {
        progress(&no_database());
    }
    Ok(made)
}

/// What `status` says about the panel's databases that are kept.
pub fn database_status(host: &Host, m: &Manifest) -> Vec<String> {
    match host.changed_by() {
        // Its copy is not one that was left.
        Some(who) => vec![format!(
            "Another run of the installer is changing this server now ({who})."
        )],
        None => kept_databases(host, m, true),
    }
}

/// What the panel's databases that earlier runs kept are for, a line each.
/// `all`: also the one of the release before, which is there as it should
/// be.
fn kept_databases(host: &Host, m: &Manifest, all: bool) -> Vec<String> {
    let back = |v: &str| way_to(host, m, v);
    let of_before = |k: Option<&KeptDatabase>, v: &str| {
        format!(
            "The admin panel's database of release {v} is kept for going back to it{}: {}",
            k.map_or_else(String::new, |k| format!(
                " (as it was on {} UTC, {}, {})",
                utc(k.made),
                room(k.size),
                k.db.display()
            )),
            back(v)
        )
    };
    if !m.answers.mode.has_api() {
        return Vec::new();
    }
    let folder = PanelFolder::open(&host.path(plan::ADMIN_DATA_DIR));
    let (Ok(Some(f)), before) = (folder, m.kept_database.as_deref()) else {
        // Only root sees what is in the folder.
        return m
            .kept_database
            .iter()
            .filter(|_| all)
            .map(|v| of_before(None, v))
            .collect();
    };
    let installed = recorded_release(m);
    let missing = if f.has_database().unwrap_or(true) {
        None
    } else {
        f.to_recover(installed)
    };
    let to_go_back = before.and_then(|v| f.last_of(v));
    let mut said = Vec::new();
    for k in f.copies().unwrap_or_default() {
        let at = k.db.display();
        said.push(match k.release.as_deref() {
            _ if missing.as_ref() == Some(&k) => format!(
                "An upgrade was cut off while it was undone, and the admin panel has no database. `sudo {} repair` puts {at} in its place",
                installer_name(host)
            ),
            Some(v) if to_go_back.as_ref() == Some(&k) => {
                if !all {
                    continue;
                }
                of_before(Some(&k), v)
            }
            // A run that comes to its end leaves none as it made it.
            Some(v) if k.left && installed == Some(v) => format!(
                "{NOT_ENDED}. The admin panel's database of release {v} from before it is kept as {at}. Run the upgrade again; to go back instead: {}",
                back(v)
            ),
            None if k.left => format!(
                "{NOT_ENDED}. The admin panel's database from before it is kept as {at}. Run the upgrade again"
            ),
            v => format!(
                "A database of the admin panel ({}) is kept as {at} (as it was on {} UTC); the next upgrade that stands removes it",
                v.map_or_else(|| "of a release nobody recorded".to_owned(), |v| format!("of release {v}")),
                utc(k.made)
            ),
        });
    }
    said
}

/// The release whose database is kept in the folder that a reuse goes on
/// with, beside that of `installed`: the record that named it went with the
/// installation before.
fn kept_of_another(host: &Host, installed: Option<&str>) -> Option<String> {
    let folder = PanelFolder::open(&host.path(plan::ADMIN_DATA_DIR)).ok()??;
    let of_another = |k: &KeptDatabase| k.release.is_some() && k.release.as_deref() != installed;
    let copies = folder.copies().ok()?.into_iter().filter(of_another);
    copies.max_by_key(|k| k.made)?.release
}

/// The installed copy of the installer, as a command.
fn installer_name(host: &Host) -> &'static str {
    if host.exists(plan::BIN_INSTALLER) {
        "ployrix-gateway-installer"
    } else {
        "./ployrix-gateway-installer-linux-$(uname -m)"
    }
}

/// What `status` says about a key in the panel's certificate file: an
/// update that an earlier release carried out leaves it there. Only to
/// root, who can read the key's own file too.
pub fn key_status(host: &Host) -> Option<String> {
    let (held, has_key) = key_in_certificate(host)?;
    has_key.then(|| match without_the_key(&held) {
        Ok(_) => format!(
            "WARNING: {} holds the panel's private key too, where every account of this server can read it. `sudo {} repair` takes it out",
            plan::PANEL_CERT,
            installer_name(host)
        ),
        Err(e) => key_left(&e),
    })
}

/// The panel's certificate file, if it holds a private key, and whether
/// the key's own file has one.
fn key_in_certificate(host: &Host) -> Option<(Zeroizing<Vec<u8>>, bool)> {
    let with_key = |path: &str| {
        let (dir, name) = path.rsplit_once('/').unwrap_or((plan::TLS_DIR, path));
        let pem = read_no_links(host, dir, name, MAX_GIVEN_PEM).ok()?;
        Some(Zeroizing::new(pem)).filter(|p| has_text(p, PRIVATE_KEY))
    };
    // Without one none was given, or it is not as an installer writes it.
    Some((
        with_key(plan::PANEL_CERT)?,
        with_key(plan::PANEL_KEY).is_some(),
    ))
}

/// An earlier installer copied the file it was given as the panel's
/// certificate as it was. One that held the key as well gave it to every
/// account of the server: the copy is readable by all. Writes the
/// certificate alone and answers what is said about it, at once: the next
/// run finds nothing to say. What cannot be done is said too; it keeps
/// nothing else from being done.
fn key_out_of_certificate(host: &Host, m: &mut Manifest, progress: Progress<'_>) -> Option<String> {
    let path = plan::PANEL_CERT;
    let (held, has_key) = key_in_certificate(host)?;
    let written = without_the_key(&held).and_then(|certificate| {
        if !has_key {
            // Taken out, it would be nowhere.
            return Err(format!("{} holds no key", plan::PANEL_KEY));
        }
        std::fs::symlink_metadata(host.path(path))
            .and_then(|was| {
                let (mode, owner) = mode_and_owner(&was);
                crate::sys::write_owned(&host.path(path), &certificate, mode, owner)
            })
            .map_err(|e| e.to_string())?;
        Ok(certificate)
    });
    let said = match written {
        Ok(certificate) => {
            // Still the installer's own file, unless the operator changed
            // it; also when this run fails: an uninstall would keep it.
            let as_recorded = sha256_hex(&held);
            m.files
                .iter_mut()
                .filter(|o| o.path == path && o.sha256 == as_recorded)
                .for_each(|o| o.sha256 = sha256_hex(&certificate));
            let _ = write_manifest(host, m);
            format!(
                "{path} held the panel's private key too, where every account of this server could read it. It holds the certificate alone now; have the certificate issued anew, with a new key"
            )
        }
        Err(e) => key_left(&e),
    };
    progress(&said);
    Some(said)
}

/// What is said of a key that cannot be taken out, for the reason `why`.
fn key_left(why: &str) -> String {
    format!(
        "WARNING: {} holds a private key, which every account of this server can read. It was left as it is ({why}): leave the certificate alone in it, keep the key in {}, and have the certificate issued anew, with a new key",
        plan::PANEL_CERT,
        plan::PANEL_KEY
    )
}

const PRIVATE_KEY: &str = "PRIVATE KEY-----";

fn has_text(b: &[u8], what: &str) -> bool {
    b.windows(what.len()).any(|w| w == what.as_bytes())
}

/// The panel's certificate file as it is without the key in it, or why that
/// cannot be had. What it answers holds no key: that is looked at, not
/// taken for granted.
fn without_the_key(held: &[u8]) -> Result<Vec<u8>, String> {
    let certificate = certificates_alone(held);
    if certificate.is_empty() {
        return Err("it holds no certificate".into());
    }
    if has_text(&certificate, PRIVATE_KEY) {
        return Err("the key stands inside a certificate".into());
    }
    Ok(certificate)
}

/// The certificates of a PEM file, in their order, without anything else.
/// Their marks count wherever they stand: files joined without a line break
/// between them have two in one line.
fn certificates_alone(pem: &[u8]) -> Vec<u8> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let find = |b: &[u8], mark: &[u8]| b.windows(mark.len()).position(|w| w == mark);
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(from) = find(rest, BEGIN) {
        rest = &rest[from..];
        let Some(to) = find(rest, END) else { break };
        let (certificate, after) = rest.split_at(to + END.len());
        for line in certificate.split(|b| *b == b'\n') {
            out.extend_from_slice(line.trim_ascii());
            out.push(b'\n');
        }
        rest = after;
    }
    out
}

/// The mode of a file, and its user and group.
#[cfg(unix)]
fn mode_and_owner(m: &std::fs::Metadata) -> (u32, Option<(u32, u32)>) {
    use std::os::unix::fs::MetadataExt;
    (m.mode() & 0o7777, Some((m.uid(), m.gid())))
}
#[cfg(not(unix))]
fn mode_and_owner(_: &std::fs::Metadata) -> (u32, Option<(u32, u32)>) {
    (0o644, None)
}

/// Starts `units` again after an upgrade that failed and asks for their
/// health; `configured`: the gateway served its stored configuration before,
/// so it must do so again. Answers what did not come up, each with the
/// command that shows why: one that stays down does not keep the other from
/// being started.
async fn start_again<H: Health>(
    host: &Host,
    m: &Manifest,
    units: &[&str],
    configured: bool,
    health: &H,
    progress: Progress<'_>,
) -> Vec<String> {
    let restarted: Vec<_> = units
        .iter()
        .map(|unit| {
            progress(&format!("Starting {unit} again"));
            // A new program that crashed again and again has used up the
            // starts systemd allows in a row; the old one gets its own.
            let _ = host.run("systemctl", &["reset-failed", unit]);
            (*unit, host.must("systemctl", &["restart", unit]).map(drop))
        })
        .collect();
    let mut down = Vec::new();
    for (unit, restarted) in restarted {
        progress(&format!("Checking {unit}"));
        let (what, up) = if unit == UNIT_ADMIN_NAME {
            let up = match restarted {
                Ok(()) => api_health(health, host, &m.answers).await,
                e => e,
            };
            ("admin panel", up)
        } else {
            let up = async {
                restarted?;
                let api = gateway_api(host)?;
                health.gateway(&api).await?;
                if configured {
                    health.gateway_configured(&api, TRIES).await.map_err(|e| {
                        format!(
                            "it answers, but without the configuration it served before ({e}), so no site is served"
                        )
                    })?;
                }
                Ok(())
            };
            ("gateway", up.await)
        };
        if let Err(e) = up {
            down.push(format!(
                "The previous {what} did not come up again: {e}. Its log says why: journalctl -u {}",
                unit.trim_end_matches(".service")
            ));
        }
    }
    down
}

/// How often the gateway is asked before an upgrade whether it serves a
/// configuration (half a second apart).
const PRECHECK_TRIES: u32 = 4;

/// What the restarted gateway leaves out, asked up to [`PRECHECK_TRIES`]
/// times with the spacing of [`Health::gateway_configured`]'s questions:
/// one missed answer of a gateway busy loading must not roll back an
/// upgrade that serves everything.
async fn left_out_after_restart<H: Health>(
    health: &H,
    api: &GatewayApi,
) -> Result<LeftOut, String> {
    let mut last = String::new();
    for n in 0..PRECHECK_TRIES {
        if n > 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        match health.gateway_left_out(api).await {
            Ok(l) => return Ok(l),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The command that removes from the running configuration the parts a
/// build has no module for.
const REMOVE_UNAVAILABLE: &str = "ployrix-gateway config remove-unavailable";

/// Why an upgrade that would stop serving parts of the stored
/// configuration is not kept, and the two ways forward.
fn left_out_refusal(left: &LeftOut) -> String {
    let mut s = format!(
        "this release has no module for {} part(s) of the stored configuration, which would stop being served (their routes answer 503):\n",
        left.total
    );
    for p in &left.parts {
        s.push_str(&format!("  {p}\n"));
    }
    if left.total > left.parts.len() as u64 {
        s.push_str(&format!(
            "  and {} more\n",
            left.total - left.parts.len() as u64
        ));
    }
    s.push_str(&format!(
        "Either remove these parts first (`{REMOVE_UNAVAILABLE} --dry-run` lists them, `--yes` removes them) and upgrade again, or run the upgrade again with --accept-left-out to install this release anyway."
    ));
    s
}

/// Restarts `unit`. systemd starts a service five times in ten seconds and
/// then no more, whether it crashed or somebody asked for each start, and
/// one it refuses to start is down. So the count begins anew each time.
pub(crate) fn restart(host: &Host, unit: &str) -> Result<(), String> {
    let _ = host.run("systemctl", &["reset-failed", unit]);
    host.must("systemctl", &["restart", unit]).map(drop)
}

async fn restart_and_check<H: Health>(
    host: &Host,
    m: &Manifest,
    health: &H,
    progress: Progress<'_>,
) -> Result<(), String> {
    if !host.live {
        return Ok(());
    }
    for unit in &m.units {
        progress(&format!("Restarting {unit}"));
        restart(host, unit)?;
    }
    progress("Checking health");
    health.gateway(&gateway_api(host)?).await?;
    if m.answers.mode.has_api() {
        api_health(health, host, &m.answers).await?;
    }
    Ok(())
}

/// Puts the units, the token and the accounts back as installed, restarts
/// and checks. Changed binaries are reported (an upgrade replaces them).
pub async fn repair<H: Health>(
    host: &Host,
    health: &H,
    progress: Progress<'_>,
) -> Result<Vec<String>, String> {
    let _one = lock_installed(host, "repair")?;
    let m = read_manifest(host)?.ok_or_else(|| not_installed(host))?;
    only_its_own(host, &m)?;
    repair_record(host, m, health, progress).await
}

/// Turns static site uploads on or off ([`Answers::site_uploads`]) and
/// puts the installation in line with it as [`repair`] does: the folder
/// ([`plan::SITES_DIR`]) is made when turned on, and kept with its files
/// when turned off. The record changes only when that succeeds.
pub async fn set_site_uploads<H: Health>(
    host: &Host,
    on: bool,
    health: &H,
    progress: Progress<'_>,
) -> Result<Vec<String>, String> {
    let _one = lock_installed(host, "site-uploads")?;
    let mut m = read_manifest(host)?.ok_or_else(|| not_installed(host))?;
    only_its_own(host, &m)?;
    if !m.answers.mode.has_api() {
        return Err(
            "static site uploads are for installations with the management API (panel or terminal mode)".into(),
        );
    }
    m.answers.site_uploads = on;
    let mut notes = repair_record(host, m, health, progress).await.map_err(|e| {
        format!("{e}\nThe installation record was not changed; `ployrix-gateway-installer repair` puts the services back as it says")
    })?;
    if !on && host.exists(plan::SITES_DIR) {
        notes.push(format!(
            "kept {} and the sites in it; `uninstall --purge` removes it if the installer made it",
            plan::SITES_DIR
        ));
    }
    Ok(notes)
}

/// [`repair`] for the record `m` (written back when everything is in
/// place).
async fn repair_record<H: Health>(
    host: &Host,
    mut m: Manifest,
    health: &H,
    progress: Progress<'_>,
) -> Result<Vec<String>, String> {
    let a = m.answers.clone();
    if let Some(p) = a
        .problems()
        .into_iter()
        .find(|p| p.contains("site uploads"))
    {
        return Err(p);
    }
    let mut notes = Vec::new();
    notes.extend(key_out_of_certificate(host, &mut m, &mut *progress));
    let mut tx = Tx::new(host);
    progress("Checking service accounts");
    tx.user(plan::USER_GATEWAY)?;
    if a.mode.has_api() {
        tx.user(plan::USER_ADMIN)?;
    }
    if a.site_uploads {
        progress("Checking the folder for uploaded static sites");
        let d = sites_dir(&mut tx)?;
        notes.extend(d.note);
        if d.made {
            m.sites_dir_created = true;
        }
    }
    progress("Rewriting systemd units");
    notes.extend(tx.write_keeping(plan::UNIT_GATEWAY, plan::gateway_unit(&a).as_bytes(), 0o644)?);
    if a.mode.has_api() {
        notes.extend(tx.write_keeping(plan::UNIT_ADMIN, plan::admin_unit(&a).as_bytes(), 0o644)?);
    }
    if a.mode.has_api() {
        // No credential belongs on disk or in the store: an earlier
        // installation's token file goes, and every token of the terminal
        // account is revoked (root's socket, on in both modes, needs none).
        let legacy = host.exists(plan::LEGACY_TERMINAL_ACCESS);
        if host.live {
            // A run that ends here would leave the panel stopped.
            let _ = crate::sys::outlive_signals();
            // The store is the running process's; it is restarted below.
            host.must("systemctl", &["stop", UNIT_ADMIN_NAME])?;
        }
        let revoked = async {
            let data = host.path(plan::ADMIN_DATA_DIR);
            if let Some(f) = PanelFolder::open(&data)?
                && f.recover(known_version(recorded_release(&m)))?
            {
                notes.push(PUT_BACK_AFTER_A_CUT.into());
            }
            let s = Store::open(&data).await.map_err(|e| {
                // Which of the kept ones can be used, and how.
                let kept = kept_databases(host, &m, true);
                std::iter::once(e.to_string())
                    .chain(kept)
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
            let n = revoke_terminal_tokens(&s).await;
            s.pool.close().await;
            n
        }
        .await;
        let cleaned = revoked.and_then(|n| {
            if legacy {
                std::fs::remove_file(host.path(plan::LEGACY_TERMINAL_ACCESS))
                    .map_err(|e| format!("{}: {e}", plan::LEGACY_TERMINAL_ACCESS))?;
                m.files.retain(|f| f.path != plan::LEGACY_TERMINAL_ACCESS);
            }
            Ok(n)
        });
        match cleaned {
            Ok(n) => {
                if legacy {
                    notes.push(format!(
                        "removed {} (root's socket needs no stored token)",
                        plan::LEGACY_TERMINAL_ACCESS
                    ));
                }
                if n > 0 {
                    notes.push(format!("revoked {n} API token(s) of the terminal account"));
                }
            }
            Err(e) => {
                if host.live {
                    // Not left stopped: the panel's own state is unchanged.
                    let _ = host.run("systemctl", &["start", UNIT_ADMIN_NAME]);
                }
                return Err(e);
            }
        }
    }
    if a.mode.has_api() {
        progress("Rewriting the host-request service");
        let own = if host.exists(plan::BIN_INSTALLER) {
            None
        } else {
            Some(this_program()?)
        };
        host_parts(&mut tx, own.as_deref())?;
    }
    if !host.exists(plan::GATEWAY_TOKEN) {
        progress("The gateway's admin token was missing: writing a new one");
        write_token(&mut tx)?;
    }
    for f in &m.files {
        if f.path == plan::BIN_GATEWAY || f.path == plan::BIN_ADMIN {
            match host.read(&f.path) {
                Ok(b) if sha256_hex(&b) == f.sha256 => {}
                Ok(_) => notes.push(format!(
                    "{} differs from the installed one (run upgrade with a release bundle)",
                    f.path
                )),
                Err(e) => notes.push(format!(
                    "{}: {e} (run upgrade with a release bundle)",
                    f.path
                )),
            }
        }
    }
    if a.mode.has_api() && host.live {
        for f in tx.chown(plan::ADMIN_DATA_DIR, plan::USER_ADMIN)?.linked {
            notes.push(format!(
                "{f} was not given to {}: it belongs to someone else and has more than one name (a hard link). Look at how it got there before changing it by hand",
                plan::USER_ADMIN
            ));
        }
    }
    tx.daemon_reload()?;
    if host.live {
        for u in &m.units {
            host.must("systemctl", &["enable", u])?;
        }
        if a.mode.has_api() {
            host.must("systemctl", &["enable", "--now", plan::HOST_PATH_UNIT])?;
        }
    }
    if a.mode.has_api() && !m.extra_units.iter().any(|u| u == plan::HOST_PATH_UNIT) {
        m.extra_units.push(plan::HOST_PATH_UNIT.into());
    }
    restart_and_check(host, &m, health, progress).await?;
    for o in &tx.owned {
        m.files.retain(|f| f.path != o.path);
        m.files.push(o.clone());
    }
    write_manifest(host, &m)?;
    discard_needless(host, &m).await;
    notes.extend(kept_databases(host, &m, false));
    Ok(notes)
}

/// Removes the copies of the panel's database that runs which were cut off
/// left, when the installed panel has all that is in them: nobody goes back
/// to them then. What cannot be told, and what fails, leaves them there, and
/// the notes name them.
async fn discard_needless(host: &Host, m: &Manifest) {
    if !m.answers.mode.has_api() || panel_replaced(host, m) {
        return;
    }
    let Ok(Some(f)) = PanelFolder::open(&host.path(plan::ADMIN_DATA_DIR)) else {
        return;
    };
    let installed = known_version(recorded_release(m));
    for k in [f.left_of(None), f.left_of(installed)]
        .into_iter()
        .flatten()
    {
        if has_all_of(host, &f, &k).await == Ok(true) {
            let _ = f.remove(&k);
        }
    }
}

/// `repair` writes the services as its own release has them and opens the
/// panel's database with it, which brings that up to date: another release's
/// would leave a panel that does not start. So only the installed release's
/// own installer does it: the version the record names, or the program that
/// is installed (an upgrade that was cut off may have replaced it before
/// the record). Not even that one does while the panel in place is an older
/// one, as after going back was cut off.
fn only_its_own(host: &Host, m: &Manifest) -> Result<(), String> {
    let own = env!("CARGO_PKG_VERSION");
    let installer = || {
        host.read(plan::BIN_INSTALLER)
            .is_ok_and(|i| this_program().is_ok_and(|p| p == i))
    };
    let Some(installed) = recorded_release(m).filter(|v| *v != own && !installer()) else {
        return opens_what_this_leaves(host, m);
    };
    Err(format!(
        "release {installed} is installed, and this is the installer of release {own}: it would write that one's services and database in its own way. Run `sudo {}`{}, or `upgrade` to go to {own}.\nNothing was changed.",
        format_args!("{} repair", installer_name(host)),
        if host.exists(plan::BIN_INSTALLER) {
            String::new()
        } else {
            format!(" in the folder of release {installed}")
        }
    ))
}

/// Refuses when the panel's program in place does not open a database that
/// has the form of this release.
fn opens_what_this_leaves(host: &Host, m: &Manifest) -> Result<(), String> {
    // Without a program no panel is kept from starting.
    let Ok(panel) = host.read(plan::BIN_ADMIN) else {
        return Ok(());
    };
    if !m.answers.mode.has_api() || earlier::opens(&panel, &earlier::own_steps()) {
        return Ok(());
    }
    let own = env!("CARGO_PKG_VERSION");
    let installed = recorded_release(m).unwrap_or(own);
    Err(format!(
        "the admin panel's program in place is of a release before {own}: a run that went back was cut off. This would bring the panel's database to a form that program does not open. {}, or to stay on {installed} {}.\nNothing was changed.",
        match m.kept_database.as_deref() {
            Some(v) => format!("To end it run {}", way_to(host, m, v)),
            None => "To end it run the same command again".to_owned(),
        },
        way_to(host, m, installed)
    ))
}

/// Why a command that needs an installation refuses: there is no
/// installation record. When kept folders are still root's alone (root:root
/// 0700, as [`Tx::lock_kept`] leaves them while a reuse works on them) and
/// a plain uninstall's record names them, an install that reused them was
/// interrupted (killed, or the machine went down) before it finished: the
/// same `install` run again recovers, judging those folders as they are.
pub fn not_installed(host: &Host) -> String {
    let base = "Ployrix Gateway is not installed (no installation record)";
    let held = interrupted_reuse(host);
    if held.is_empty() {
        return base.into();
    }
    format!(
        "{base}: an install was interrupted; run the same `install` again (it reuses the kept data, and gives {} back to the services as a fresh install leaves them; they stay root's alone until then)",
        held.join(", ")
    )
}

/// What `status` says when there is no installation record: not just "Not
/// installed." when an earlier installation's data is kept (a plain
/// uninstall, or an install that was interrupted or failed after one), but
/// which data, and that `install` continues with it.
pub fn status_not_installed(host: &Host) -> String {
    let l = match read_leftovers(host) {
        Ok(Some(l)) => l,
        Ok(None) => return "Not installed.".into(),
        Err(e) => {
            return format!(
                "Not installed. A record of kept data from an earlier installation is there but cannot be believed: {e}"
            );
        }
    };
    let there: Vec<&str> = l
        .dirs
        .iter()
        .map(String::as_str)
        .filter(|d| std::fs::symlink_metadata(host.path(d)).is_ok())
        .collect();
    let held = interrupted_reuse(host);
    let mut s = String::from("Not installed.");
    if !held.is_empty() {
        s.push_str(&format!(
            " An install was interrupted: {} are still root's alone (root:root 0700).",
            held.join(", ")
        ));
    }
    if there.is_empty() {
        s.push_str(&format!(
            " A plain uninstall's record is there ({}), but none of the data it kept is left.",
            plan::LEFTOVERS
        ));
    } else {
        s.push_str(&format!(
            " Data kept from an earlier installation: {} (record: {}).",
            there.join(", "),
            plan::LEFTOVERS
        ));
    }
    s.push_str(&format!(
        " To continue, run `install` again (the wizard, or `install --answers <file>`): it reuses the kept data and gives it back to the services. To start anew instead: {}, which moves the kept data aside and deletes nothing.",
        fresh("--answers <file> …")
    ));
    s
}

/// The kept folders a plain uninstall's record names that are root's
/// alone (root's user and group, mode 0700): what an install that reused
/// them leaves when it is interrupted.
pub fn interrupted_reuse(host: &Host) -> Vec<&'static str> {
    let Ok(Some(l)) = read_leftovers(host) else {
        return Vec::new();
    };
    plan::FRESH_ASIDE
        .into_iter()
        .filter(|d| l.dirs.iter().any(|x| x == d))
        .filter(|d| {
            std::fs::symlink_metadata(host.path(d))
                .is_ok_and(|m| m.file_type().is_dir() && root_only(&m, root_ids(host)))
        })
        .collect()
}

#[cfg(unix)]
fn root_only(m: &std::fs::Metadata, root: (u32, u32)) -> bool {
    use std::os::unix::fs::MetadataExt;
    (m.uid(), m.gid()) == root && m.mode() & 0o7777 == 0o700
}
#[cfg(not(unix))]
fn root_only(_: &std::fs::Metadata, _: (u32, u32)) -> bool {
    false
}

/// Stops and removes the installation. Files changed since installing are
/// the operator's: kept and named in the notes, with or without `purge`,
/// and never put in the record for a later purge. Data directories and
/// service accounts only go with `purge`. A plain uninstall records what it kept ([`plan::LEFTOVERS`]),
/// so `purge` later, with no installation left, removes exactly that.
pub fn uninstall(host: &Host, purge: bool, progress: Progress<'_>) -> Result<Vec<String>, String> {
    let mut one = lock_installed(host, "uninstall")?;
    let Some(m) = read_manifest(host)? else {
        if purge {
            let notes = purge_leftovers(host, progress)?;
            one.iter_mut().for_each(RunLock::with_its_folder);
            return Ok(notes);
        }
        return Err(not_installed(host));
    };
    let mut notes = Vec::new();
    if host.live {
        for u in m.extra_units.iter().chain(m.units.iter().rev()) {
            progress(&format!("Stopping {u}"));
            let o = host.run("systemctl", &["disable", "--now", u]);
            if !o.ok {
                notes.push(format!("{u}: {}", o.stderr.trim()));
            }
        }
    }
    let mut kept = plan::Leftovers::default();
    for f in &m.files {
        if f.path == plan::MANIFEST {
            continue;
        }
        let p = host.path(&f.path);
        match std::fs::read(&p) {
            // The panel's certificate stays with the gateway's state: the
            // kept configuration names it, and a reinstall serves that.
            Ok(b) if sha256_hex(&b) == f.sha256 && !purge && panel_tls_file(&f.path) => {
                kept.files.push(plan::LeftFile::Written(f.clone()));
            }
            Ok(b) if sha256_hex(&b) == f.sha256 => {
                progress(&format!("Removing {}", f.path));
                if let Err(e) = std::fs::remove_file(&p) {
                    notes.push(format!("{}: {e}", f.path));
                    if plan::installer_file(&f.path) {
                        kept.files.push(plan::LeftFile::Written(f.clone()));
                    }
                }
            }
            Ok(_) => {
                notes.push(format!(
                    "{} was changed after installing; kept (uninstall --purge keeps it too)",
                    f.path
                ));
                if plan::installer_file(&f.path) {
                    kept.changed.push(f.path.clone());
                }
            }
            Err(_) => {}
        }
    }
    let _ = std::fs::remove_dir(host.path(plan::TLS_DIR));
    let mut dirs: Vec<&str> = plan::DATA_DIRS.to_vec();
    if m.sites_dir_created {
        dirs.push(plan::SITES_DIR);
    }
    if purge {
        dirs.push(plan::LOG_DIR);
        remove_dirs(host, &dirs, progress, &mut notes);
        if host.live {
            remove_users(host, &m.users_created, &m.user_ids, &mut notes);
        }
    } else {
        kept.log_dir = host.exists(plan::LOG_DIR);
        kept.dirs = dirs
            .iter()
            .filter(|d| host.exists(d))
            .map(|d| (*d).to_owned())
            .collect();
        kept.users = m.users_created.clone();
        // A reinstall reuses the panel's data only in the same mode.
        if kept.dirs.iter().any(|d| d == plan::ADMIN_DATA_DIR) {
            kept.mode = Some(m.answers.mode);
            // What the panel's unit and the kept data were made for: a
            // reinstall serves the panel exactly so again.
            if m.answers.mode == Mode::Panel {
                kept.exposure = Some(plan::Exposure::of(&m.answers));
            }
        }
        kept.user_ids = m
            .user_ids
            .iter()
            .filter(|(u, _)| kept.users.contains(u))
            .map(|(u, id)| (u.clone(), *id))
            .collect();
        // Who owns the kept folders: a reinstall trusts them only while
        // these ids are free or still these accounts'.
        if host.live && !kept.dirs.is_empty() {
            for u in [plan::USER_GATEWAY, plan::USER_ADMIN] {
                if let Some(ids) = account_ids(host, u) {
                    kept.owners.insert(u.to_owned(), ids);
                }
            }
        }
        notes.push(format!(
            "kept {} (accounts, history, certificates{}){}{}; a new install reuses them: `{ONE_LINE}`, or `install` from a release folder. {} starts anew instead. To remove them too: `{ONE_LINE} -s -- uninstall --purge`, or `{PURGE_FROM_RELEASE}` in a release folder (no copy of the installer is left on this server)",
            if kept.dirs.is_empty() {
                format!("{} and {}", plan::ADMIN_DATA_DIR, plan::STATE_DIR)
            } else {
                kept.dirs.join(", ")
            },
            if m.sites_dir_created {
                ", uploaded sites"
            } else {
                ""
            },
            if kept.log_dir {
                format!(", {} (the log of requests)", plan::LOG_DIR)
            } else {
                String::new()
            },
            if kept.users.is_empty() {
                String::new()
            } else {
                format!(" and the accounts {}", kept.users.join(", "))
            },
            fresh("--answers <file> …")
        ));
    }
    if host.live {
        let _ = host.run("systemctl", &["daemon-reload"]);
    }
    std::fs::remove_file(host.path(plan::MANIFEST))
        .map_err(|e| format!("{}: {e}", plan::MANIFEST))?;
    if !purge && kept != plan::Leftovers::default() {
        let text = serde_json::to_vec_pretty(&kept).map_err(|e| e.to_string())?;
        write_file(&host.path(plan::LEFTOVERS), &text, 0o644)
            .map_err(|e| format!("{}: {e}", plan::LEFTOVERS))?;
    } else {
        let _ = std::fs::remove_file(host.path(plan::LEFTOVERS));
        one.iter_mut().for_each(RunLock::with_its_folder);
    }
    Ok(notes)
}

/// How a purge after a plain uninstall is run from a release folder: the
/// installed copy ([`plan::BIN_INSTALLER`]) is gone by then.
pub const PURGE_FROM_RELEASE: &str =
    "sudo ./ployrix-gateway-installer-linux-$(uname -m) uninstall --purge";

/// `uninstall --purge` after a plain uninstall: removes what its record
/// ([`plan::LEFTOVERS`]) names, and nothing it does not. A file goes only
/// while it holds exactly what the installer wrote; an account only while
/// its name has the user id it was created with.
fn purge_leftovers(host: &Host, progress: Progress<'_>) -> Result<Vec<String>, String> {
    let Some(l) = read_leftovers(host)? else {
        return Err(format!(
            "Ployrix Gateway is not installed and nothing was left by an uninstall ({} is missing): nothing to purge",
            plan::LEFTOVERS
        ));
    };
    let mut notes = Vec::new();
    for f in &l.files {
        let p = host.path(f.path());
        match f {
            plan::LeftFile::Written(o) => match std::fs::read(&p) {
                Ok(b) if sha256_hex(&b) == o.sha256 => {
                    progress(&format!("Removing {}", o.path));
                    if let Err(e) = std::fs::remove_file(&p) {
                        notes.push(format!("{}: {e}", o.path));
                    }
                }
                Ok(_) => notes.push(format!(
                    "{} is not what the installer wrote (changed or put there after the uninstall); kept",
                    o.path
                )),
                Err(_) => {}
            },
            plan::LeftFile::Unhashed(path) => {
                if std::fs::symlink_metadata(&p).is_ok() {
                    notes.push(format!(
                        "{path} was changed after installing (recorded by an earlier installer without its hash); kept"
                    ));
                }
            }
        }
    }
    for path in &l.changed {
        if std::fs::symlink_metadata(host.path(path)).is_ok() {
            notes.push(format!("{path} was changed after installing; kept"));
        }
    }
    let _ = std::fs::remove_dir(host.path(plan::TLS_DIR));
    let mut dirs: Vec<&str> = l.dirs.iter().map(String::as_str).collect();
    if l.log_dir {
        dirs.push(plan::LOG_DIR);
    }
    remove_dirs(host, &dirs, progress, &mut notes);
    if host.live {
        remove_users(host, &l.users, &l.user_ids, &mut notes);
    }
    std::fs::remove_file(host.path(plan::LEFTOVERS))
        .map_err(|e| format!("{}: {e}", plan::LEFTOVERS))?;
    Ok(notes)
}

fn remove_dirs(host: &Host, dirs: &[&str], progress: Progress<'_>, notes: &mut Vec<String>) {
    for dir in dirs {
        let p = host.path(dir);
        // A link in the place of a data folder is removed, never followed.
        match std::fs::symlink_metadata(&p) {
            Ok(md) if md.file_type().is_dir() => {
                progress(&format!("Removing {dir}"));
                if let Err(e) = std::fs::remove_dir_all(&p) {
                    notes.push(format!("{dir}: {e}"));
                }
            }
            Ok(_) => notes.push(format!("{dir} is not a folder; left as it is")),
            Err(_) => {}
        }
    }
}

/// Deletes the accounts the installer created, each only while its name
/// still has the user id recorded at creation: an account made later under
/// the same name, or one no id was recorded for, is kept and named.
fn remove_users(
    host: &Host,
    users: &[String],
    ids: &std::collections::BTreeMap<String, u32>,
    notes: &mut Vec<String>,
) {
    for u in users {
        let Some(&created) = ids.get(u) else {
            notes.push(format!(
                "kept the account {u}: no user id was recorded when it was created (an earlier installer), so it cannot be told from an account made later under that name; `userdel {u}` removes it if nothing else uses it"
            ));
            continue;
        };
        match user_id(host, u) {
            None => notes.push(format!("the account {u} no longer exists")),
            Some(now) if now != created => notes.push(format!(
                "kept the account {u}: its user id is {now}, not {created} as when the installer created it (another account has that name now)"
            )),
            Some(_) => {
                let o = host.run("userdel", &["--", u]);
                if !o.ok {
                    notes.push(format!("userdel {u}: {}", o.stderr.trim()));
                }
            }
        }
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn check(text: &str) -> Result<(), String> {
        let m = release::Manifest::parse(text.as_bytes())?;
        canonical(text.as_bytes(), &m)
    }

    fn manifest(version: &str, sha: &str) -> String {
        format!(
            r#"{{"assets": {{"gateway-linux-x86_64": {{"sha256": "{sha}", "url": "https://r.test/ployrix-gateway-linux-x86_64"}}}}, "product": "ployrix-gateway", "version": "{version}"}}"#
        )
    }

    #[test]
    fn a_manifest_as_release_tooling_writes_it_is_accepted() {
        check(&manifest("1.2.3", SHA)).expect("plain");
        check(&manifest("10.0.20-rc.1", SHA)).expect("pre-release");
        check(&manifest("0.1.0", SHA)).expect("zero is not a leading zero");
        // Byte for byte what scripts/release.sh writes (indented, with the
        // time of signing), which scripts/verify-release.sh accepts too.
        let written = format!(
            "{{\n \"assets\": {{\n  \"gateway-linux-aarch64\": {{\n   \"sha256\": \"{SHA}\",\n   \"url\": \"https://r.test/rel/ployrix-gateway-linux-aarch64\"\n  }}\n }},\n \"product\": \"ployrix-gateway\",\n \"released\": \"2026-12-18T17:46:20Z\",\n \"version\": \"0.1.0\"\n}}\n"
        );
        check(&written).expect("the release script's layout");
        let m = release::Manifest::parse(written.as_bytes()).expect("parse");
        assert_eq!(m.released.as_deref(), Some("2026-12-18T17:46:20Z"));
    }

    #[test]
    fn a_name_given_twice_is_refused_at_any_depth() {
        // Two assets of one name: which hash counts depends on the reader.
        let twice = format!(
            r#"{{"assets": {{"gateway-linux-x86_64": {{"sha256": "{SHA}", "url": "https://r.test/ployrix-gateway-linux-x86_64"}}, "gateway-linux-x86_64": {{"sha256": "{}", "url": "https://r.test/ployrix-gateway-linux-x86_64"}}}}, "product": "ployrix-gateway", "version": "1.0.0"}}"#,
            "b".repeat(64)
        );
        let e = check(&twice).expect_err("duplicate asset");
        assert!(e.contains("twice"), "{e}");
        // Two hashes in one asset, and two versions at the top.
        let inner = manifest("1.0.0", SHA).replace(
            r#""url":"#,
            &format!(r#""sha256": "{}", "url":"#, "b".repeat(64)),
        );
        assert!(check(&inner).is_err(), "duplicate sha256");
        let top =
            manifest("1.0.0", SHA).replace(r#""version""#, r#""version": "9.0.0", "version""#);
        assert!(check(&top).is_err(), "duplicate version");
        // A field of a later format is fine once; twice it is not.
        let later = manifest("1.0.0", SHA).replace(
            r#""product""#,
            r#""later": {"a": [1, {"b": 2}]}, "product""#,
        );
        check(&later).expect("unknown field");
        let later = later.replace(r#"{"b": 2}"#, r#"{"b": 2, "b": 3}"#);
        assert!(check(&later).is_err(), "duplicate in an unknown field");
    }

    #[test]
    fn trailing_data_another_product_and_odd_spellings_are_refused() {
        assert!(
            check(&format!("{} {{}}", manifest("1.0.0", SHA))).is_err(),
            "trailing data"
        );
        assert!(check(&manifest("1.0.0", SHA).replace("ployrix-gateway\"", "ployrix\"")).is_err());
        for v in [
            "01.0.0",
            "1.00.0",
            "1.0.007",
            "1.0",
            "1.0.0.0",
            "v1.0.0",
            "1.0.0-",
            "1.0.0-rc.01",
        ] {
            assert!(check(&manifest(v, SHA)).is_err(), "{v}");
        }
        assert!(
            check(&manifest("1.0.0", &SHA.to_uppercase())).is_err(),
            "upper-case hash"
        );
        assert!(check(&manifest("1.0.0", &SHA[1..])).is_err(), "short hash");
    }

    #[test]
    fn a_release_date_is_read_as_utc_seconds() {
        assert_eq!(released_at("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(released_at("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(released_at("2026-12-18T12:34:56Z"), Some(1_797_597_296));
        for bad in [
            "2026-12-18",
            "2026-12-18T12:34:56+01:00",
            "2026-13-01T00:00:00Z",
            "yesterday",
            "",
        ] {
            assert_eq!(released_at(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_old_release_is_noted_never_refused() {
        let now = released_at("2026-12-18T00:00:00Z").expect("now");
        assert_eq!(age_note(None, now), None, "older releases carry no date");
        assert_eq!(age_note(Some("2026-06-01T00:00:00Z"), now), None);
        let old = age_note(Some("2024-01-01T00:00:00Z"), now).expect("old");
        assert!(
            old.starts_with("WARNING") && old.contains("days ago"),
            "{old}"
        );
        let ahead = age_note(Some("2027-06-01T00:00:00Z"), now).expect("future");
        assert!(ahead.contains("clock"), "{ahead}");
        let odd = age_note(Some("last week"), now).expect("unreadable");
        assert!(odd.contains("not judged"), "{odd}");
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pgw-bundle-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    #[test]
    fn release_names_and_checksums() {
        let d = dir("names");
        let elf = b"\x7fELF release program".to_vec();
        let released = format!("ployrix-gateway-linux-{}", std::env::consts::ARCH);
        std::fs::write(d.join(&released), &elf).expect("write");
        // Found under its release name, no SHA256SUMS: accepted.
        assert_eq!(read_binary(&d, "ployrix-gateway").expect("read"), elf);
        // Listed with the right hash: accepted.
        let line = format!("{}  {released}\n", ployrix_security::sha256_hex(&elf));
        std::fs::write(d.join("SHA256SUMS"), &line).expect("sums");
        assert!(read_binary(&d, "ployrix-gateway").is_ok());
        // Changed after the sums were made: refused.
        std::fs::write(d.join(&released), b"\x7fELF tampered").expect("write");
        assert!(
            read_binary(&d, "ployrix-gateway")
                .expect_err("tampered")
                .contains("SHA-256")
        );
        // Not listed: refused.
        std::fs::write(d.join("ployrix-gateway-admin"), &elf).expect("write");
        assert!(
            read_binary(&d, "ployrix-gateway-admin")
                .expect_err("unlisted")
                .contains("not listed")
        );
        // Missing: the error names both names.
        let _ = std::fs::remove_file(d.join("SHA256SUMS"));
        assert!(
            read_binary(&d, "ployrix-gateway-installer")
                .expect_err("missing")
                .contains("-linux-")
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod given_certificate_tests {
    use super::*;

    /// What the answers name as certificate and key is read as root, and
    /// the certificate's copy is for everybody to read: only a certificate
    /// becomes one.
    #[test]
    fn only_a_certificate_is_copied_as_one() {
        let dir = std::env::temp_dir().join(format!("pgw-given-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let put = |name: &str, what: &str| {
            let p = dir.join(name);
            std::fs::write(&p, what).expect("file");
            p.display().to_string()
        };
        let cert = put("cert.pem", "-----BEGIN CERTIFICATE-----\nAA\n");
        let key = put("key.pem", "-----BEGIN PRIVATE KEY-----\nAA\n");
        let both = put(
            "both.pem",
            "-----BEGIN CERTIFICATE-----\nAA\n-----BEGIN EC PRIVATE KEY-----\nBB\n",
        );
        let other = put("shadow", "root:secret:1:0:::::\n");
        let big = put("big.pem", &"-----BEGIN CERTIFICATE-----\n".repeat(40_000));
        let (c, k) = given_certificate(&cert, &key).expect("a pair");
        assert!(c.starts_with(b"-----BEGIN CERT") && k.starts_with(b"-----BEGIN PRIV"));
        for (c, k, why) in [
            (&other, &key, "no certificate"),
            (&both, &key, "a private key too"),
            (&cert, &other, "no private key"),
            (&big, &key, "larger than"),
            (&dir.display().to_string(), &key, "not a regular file"),
        ] {
            let e = given_certificate(c, k).expect_err(why);
            assert!(e.contains(why) && !e.contains("secret"), "{e}");
        }
        #[cfg(unix)]
        {
            let link = dir.join("live.pem");
            std::os::unix::fs::symlink(&other, &link).expect("link");
            let link = link.display().to_string();
            assert!(
                given_certificate(&link, &key).is_err(),
                "a link to another file"
            );
            std::fs::remove_file(&link).expect("rm");
            std::os::unix::fs::symlink(&cert, &link).expect("link");
            assert!(
                given_certificate(&link, &key).is_ok(),
                "a link to a certificate"
            );
        }
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;
    use crate::sys::{Output, Runner};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// Answers `id -u -- <name>` from `ids` (a missing name fails, as `id`
    /// does), `id -g`/`id -gn` and `getent group` from `groups` (an account
    /// without one has a group of its own name and id), `getent passwd`
    /// from `ids`, and records every command; everything else succeeds.
    #[derive(Clone, Default)]
    struct Accounts {
        ids: Arc<Mutex<BTreeMap<String, u32>>>,
        groups: Arc<Mutex<BTreeMap<String, u32>>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl Runner for Accounts {
        fn run(&self, program: &str, args: &[&str]) -> Output {
            let line = std::iter::once(program)
                .chain(args.iter().copied())
                .collect::<Vec<_>>()
                .join(" ");
            self.calls.lock().expect("calls").push(line);
            let mut ids = self.ids.lock().expect("ids");
            if program == "useradd"
                && let Some(name) = args.last()
            {
                // `--uid <n>` when given, else the next free system id.
                let uid = args
                    .iter()
                    .position(|a| *a == "--uid")
                    .and_then(|i| args.get(i + 1))
                    .and_then(|u| u.parse().ok())
                    .unwrap_or(999);
                ids.entry((*name).to_owned()).or_insert(uid);
            }
            let groups = self.groups.lock().expect("groups");
            let found = |name: Option<&String>| match name {
                Some(n) => Output {
                    ok: true,
                    stdout: format!("{n}:x:\n"),
                    stderr: String::new(),
                },
                None => Output::default(),
            };
            match (program, args) {
                ("getent", ["passwd", uid]) => found(
                    ids.iter()
                        .find(|(_, u)| u.to_string() == *uid)
                        .map(|(n, _)| n),
                ),
                ("getent", ["group", gid]) => found(
                    groups
                        .iter()
                        .find(|(_, g)| g.to_string() == *gid)
                        .map(|(n, _)| n)
                        .or_else(|| {
                            ids.iter()
                                .find(|(n, u)| u.to_string() == *gid && !groups.contains_key(*n))
                                .map(|(n, _)| n)
                        }),
                ),
                ("id", ["-g" | "-gn", "--", name]) => match ids.get(*name) {
                    Some(uid) => Output {
                        ok: true,
                        stdout: if args[0] == "-gn" {
                            format!("{name}\n")
                        } else {
                            format!("{}\n", groups.get(*name).unwrap_or(uid))
                        },
                        stderr: String::new(),
                    },
                    None => Output::default(),
                },
                ("id", ["-u", "--", name]) | ("id", ["-u", name]) => match ids.get(*name) {
                    Some(uid) => Output {
                        ok: true,
                        stdout: format!("{uid}\n"),
                        stderr: String::new(),
                    },
                    None => Output {
                        ok: false,
                        stdout: String::new(),
                        stderr: format!("id: '{name}': no such user"),
                    },
                },
                _ => Output {
                    ok: true,
                    ..Output::default()
                },
            }
        }
    }

    impl Accounts {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
    }

    fn live(root: &Path, runner: &Accounts) -> Host {
        Host {
            root: root.to_path_buf(),
            runner: Box::new(runner.clone()),
            live: true,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pgw-accounts-{tag}-{}-{}",
            std::process::id(),
            &ployrix_security::random_token().expect("rng")[..8]
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    #[test]
    fn an_account_the_installer_creates_is_recorded_with_its_user_id() {
        let root = tmp("create");
        let r = Accounts::default();
        let h = live(&root, &r);
        let mut tx = Tx::new(&h);
        // Already there: not created, not recorded.
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_GATEWAY.into(), 990);
        tx.user(plan::USER_GATEWAY).expect("existing");
        assert!(tx.users.is_empty() && tx.user_ids.is_empty());
        // Created now: `useradd` makes it (the fake gives it an id).
        let calls = r.clone();
        let ids = r.ids.clone();
        let h2 = Host {
            root: root.clone(),
            runner: Box::new(CreateOnUseradd { inner: calls, ids }),
            live: true,
        };
        let mut tx = Tx::new(&h2);
        tx.user(plan::USER_ADMIN).expect("created");
        assert_eq!(tx.users, vec![plan::USER_ADMIN.to_owned()]);
        assert_eq!(tx.user_ids.get(plan::USER_ADMIN), Some(&991));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The kept panel's key, database and log may belong to its account
    /// when it exists, else to the id the uninstall recorded, and always to
    /// root; with neither, root alone.
    #[test]
    fn the_kept_panel_files_may_belong_to_its_account_or_root() {
        let root = tmp("panel-owners");
        let r = Accounts::default();
        let h = live(&root, &r);
        let me = running_ids().0;
        assert_eq!(kept_panel_owners(&h), vec![me], "root alone");
        let other = me.wrapping_add(7);
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_ADMIN.into(), other);
        assert_eq!(kept_panel_owners(&h), vec![me, other]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_kept_account_deleted_since_comes_back_with_its_recorded_user_id_if_free() {
        let root = tmp("recreate");
        let r = Accounts::default();
        let h = live(&root, &r);
        let mut tx = Tx::new(&h);
        tx.user_as(plan::USER_GATEWAY, Some(990)).expect("free id");
        let made = |calls: &[String], name: &str| {
            calls
                .iter()
                .find(|c| c.starts_with("useradd") && c.ends_with(name))
                .cloned()
                .unwrap_or_default()
        };
        let line = made(&r.calls(), plan::USER_GATEWAY);
        assert!(line.contains("--uid 990"), "{line}");

        // The id belongs to someone else now: a new id, never theirs.
        let r = Accounts::default();
        r.ids.lock().expect("ids").insert("someone".into(), 991);
        let h = live(&root, &r);
        let mut tx = Tx::new(&h);
        tx.user_as(plan::USER_ADMIN, Some(991)).expect("taken id");
        let line = made(&r.calls(), plan::USER_ADMIN);
        assert!(
            line.starts_with("useradd") && !line.contains("--uid"),
            "{line}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn headless() -> Answers {
        Answers {
            mode: Mode::Headless,
            hostname: "gw1".into(),
            ..Answers::default()
        }
    }

    /// The gateway's state kept by a plain uninstall that recorded `owner`
    /// as the gateway account's ids.
    fn kept_state(root: &Path, owner: Option<plan::AccountIds>) -> plan::Leftovers {
        std::fs::create_dir_all(root.join(plan::STATE_DIR.trim_start_matches('/'))).expect("state");
        let mut l = plan::Leftovers {
            dirs: vec![plan::STATE_DIR.into()],
            ..plan::Leftovers::default()
        };
        if let Some(o) = owner {
            l.owners.insert(plan::USER_GATEWAY.into(), o);
        }
        l
    }

    fn mine(root: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(root).expect("meta");
        (m.uid(), m.gid())
    }

    fn ids(uid: u32, gid: u32) -> plan::AccountIds {
        plan::AccountIds {
            uid,
            gid,
            group: plan::USER_GATEWAY.into(),
        }
    }

    /// A kept folder is reused only while the ids that owned it at the
    /// uninstall are free or still held by the same names: an id another
    /// account got since (a later package's `useradd --system`) would hand
    /// the folder, and whatever that account planted in it, to the
    /// reinstalled service. A record without ids is not trusted either.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_folder_whose_ids_another_account_holds_now_is_refused() {
        let root = tmp("recycled");
        let (uid, gid) = mine(&root);
        let plan_for = |r: &Accounts, l: &plan::Leftovers| {
            let h = live(&root, r);
            let l = l.clone();
            async move { plan_kept(&h, &headless(), Kept::Reuse, Some(&l), None).await }
        };

        // Still the gateway's account and group: reused.
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_GATEWAY.into(), uid);
        r.groups
            .lock()
            .expect("g")
            .insert(plan::USER_GATEWAY.into(), gid);
        let l = kept_state(&root, Some(ids(uid, gid)));
        let p = plan_for(&r, &l).await.expect("the same account");
        assert!(p.state && p.notes.is_empty(), "{p:?}");

        // The user id is another account's now.
        let r = Accounts::default();
        r.ids.lock().expect("ids").insert("newpkg".into(), uid);
        let err = plan_for(&r, &l).await.expect_err("recycled uid");
        assert!(
            err.contains("\"newpkg\"") && err.contains(FRESH_FROM_RELEASE),
            "{err}"
        );

        // The group id is another group's now.
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_GATEWAY.into(), uid);
        r.groups
            .lock()
            .expect("g")
            .insert(plan::USER_GATEWAY.into(), gid.wrapping_add(7));
        r.groups.lock().expect("g").insert("newgrp".into(), gid);
        let err = plan_for(&r, &l).await.expect_err("recycled gid");
        assert!(
            err.contains("\"newgrp\"") && err.contains(FRESH_FROM_RELEASE),
            "{err}"
        );

        // No ids recorded (an earlier installer's record).
        let err = plan_for(&Accounts::default(), &kept_state(&root, None))
            .await
            .expect_err("no ids");
        assert!(
            err.contains("does not say which user and group ids")
                && err.contains(FRESH_FROM_RELEASE),
            "{err}"
        );

        // Both free and the account gone: reused, and the operator is told
        // the account comes back with its earlier id.
        let p = plan_for(&Accounts::default(), &l).await.expect("free ids");
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("made again with its earlier user id")
                    && n.contains(FRESH_FROM_RELEASE)),
            "{p:?}"
        );

        // The folder belongs to ids other than the recorded ones.
        if uid != 0 {
            let other = kept_state(&root, Some(ids(uid.wrapping_add(1), gid)));
            let err = plan_for(&Accounts::default(), &other)
                .await
                .expect_err("someone else's files");
            assert!(
                err.contains(&format!("belongs to user id {uid}"))
                    && err.contains(FRESH_FROM_RELEASE),
                "{err}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A plain uninstall records the user and group ids of the accounts
    /// that own the kept folders.
    #[test]
    fn a_plain_uninstall_records_who_owns_the_kept_folders() {
        let root = tmp("record-ids");
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_GATEWAY.into(), 990);
        r.groups
            .lock()
            .expect("g")
            .insert(plan::USER_GATEWAY.into(), 985);
        let h = live(&root, &r);
        std::fs::create_dir_all(h.path(plan::STATE_DIR)).expect("state");
        let m = Manifest {
            format: 1,
            installer_version: "0".into(),
            installed_at: 0,
            answers: headless(),
            files: Vec::new(),
            units: vec!["ployrix-gateway.service".into()],
            users_created: vec![plan::USER_GATEWAY.into()],
            release_version: None,
            extra_units: Vec::new(),
            release_version_unknown: false,
            sites_dir_created: false,
            user_ids: BTreeMap::from([(plan::USER_GATEWAY.into(), 990)]),
            kept_database: None,
        };
        write_file(
            &h.path(plan::MANIFEST),
            &serde_json::to_vec(&m).expect("json"),
            0o644,
        )
        .expect("record");
        uninstall(&h, false, &mut |_| {}).expect("uninstall");
        let l = read_leftovers(&h).expect("r").expect("record");
        assert_eq!(
            l.owners.get(plan::USER_GATEWAY),
            Some(&plan::AccountIds {
                uid: 990,
                gid: 985,
                group: plan::USER_GATEWAY.into()
            })
        );
        assert!(!l.owners.contains_key(plan::USER_ADMIN), "{l:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// In a kept tree, anything `own::give` leaves alone (a link or a
    /// special file as much as a file with a second name) stops the install.
    #[test]
    fn anything_left_alone_in_a_kept_tree_is_an_error() {
        let given = crate::own::Given {
            skipped: vec!["/var/lib/ployrix-gateway/planted".into()],
            ..crate::own::Given::default()
        };
        let err = owned_whole(given.left_alone()).expect_err("a skipped link");
        assert!(
            err.contains("/var/lib/ployrix-gateway/planted") && err.contains(FRESH_FROM_RELEASE),
            "{err}"
        );
        assert!(owned_whole(crate::own::Given::default().left_alone()).is_ok());
    }

    /// [`Accounts`] where `useradd` gives the new account the id 991.
    struct CreateOnUseradd {
        inner: Accounts,
        ids: Arc<Mutex<BTreeMap<String, u32>>>,
    }

    impl Runner for CreateOnUseradd {
        fn run(&self, program: &str, args: &[&str]) -> Output {
            if program == "useradd"
                && let Some(name) = args.last()
            {
                self.ids.lock().expect("ids").insert((*name).into(), 991);
            }
            self.inner.run(program, args)
        }
    }

    #[test]
    fn purge_deletes_an_account_only_while_its_name_has_the_recorded_user_id() {
        let root = tmp("purge");
        let r = Accounts::default();
        let h = live(&root, &r);
        {
            let mut ids = r.ids.lock().expect("ids");
            // Still the account the installer made.
            ids.insert(plan::USER_GATEWAY.into(), 990);
            // Deleted and made again by someone else under the same name.
            ids.insert(plan::USER_ADMIN.into(), 1500);
        }
        let users = vec![plan::USER_GATEWAY.to_owned(), plan::USER_ADMIN.to_owned()];
        let recorded = BTreeMap::from([
            (plan::USER_GATEWAY.to_owned(), 990),
            (plan::USER_ADMIN.to_owned(), 991),
        ]);
        let mut notes = Vec::new();
        remove_users(&h, &users, &recorded, &mut notes);
        let calls = r.calls();
        assert!(
            calls.contains(&format!("userdel -- {}", plan::USER_GATEWAY)),
            "{calls:#?}"
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("userdel") && c.contains(plan::USER_ADMIN)),
            "{calls:#?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains(plan::USER_ADMIN) && n.contains("1500") && n.contains("991")),
            "{notes:?}"
        );

        // No id recorded (an older installer's record): kept, and said why.
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_GATEWAY.into(), 990);
        let h = live(&root, &r);
        let mut notes = Vec::new();
        remove_users(&h, &users[..1], &BTreeMap::new(), &mut notes);
        assert!(!r.calls().iter().any(|c| c.starts_with("userdel")));
        assert!(
            notes.iter().any(|n| n.contains("no user id was recorded")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_full_sites_folder_is_taken_only_when_it_already_belongs_to_the_panel() {
        use std::os::unix::fs::MetadataExt;
        let root = tmp("sites");
        let dir = root.join(plan::SITES_DIR.trim_start_matches('/'));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("index.html"), b"a site").expect("file");
        let mine = std::fs::metadata(&dir).expect("meta").uid();

        // The panel's account owns it (an earlier installation's sites).
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_ADMIN.into(), mine);
        let h = live(&root, &r);
        let mut tx = Tx::new(&h);
        let d = sites_dir(&mut tx).expect("the panel's own folder");
        assert!(!d.made && d.note.is_none());
        assert!(r.calls().iter().any(|c| c.starts_with("chown")));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dir).expect("meta").permissions().mode() & 0o7777,
            0o750,
            "the gateway's group reads, others nothing, no setgid bit"
        );

        // Someone else owns it: refused before anything is given away.
        let r = Accounts::default();
        r.ids
            .lock()
            .expect("ids")
            .insert(plan::USER_ADMIN.into(), mine.wrapping_add(1));
        let h = live(&root, &r);
        let mut tx = Tx::new(&h);
        let err = sites_dir(&mut tx).err().expect("refused");
        assert!(err.contains("not empty"), "{err}");
        assert!(
            !r.calls().iter().any(|c| c.starts_with("chown")),
            "never chowned"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The groups this process is in (`id -G`).
    fn my_groups() -> Vec<u32> {
        let o = std::process::Command::new("id")
            .arg("-G")
            .output()
            .expect("id -G");
        String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .filter_map(|g| g.parse().ok())
            .collect()
    }

    /// A reuse hands each kept folder back exactly as a fresh install
    /// leaves it ([`fresh_top`]): the country databases' folder to the
    /// panel's account and the gateway's group, 0750, its files to the
    /// panel's account and group; never the panel's group on the folder
    /// (the gateway could not read the databases) nor the mode it had.
    #[cfg(unix)]
    #[test]
    fn a_kept_folder_is_handed_back_as_a_fresh_install_leaves_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (uid, gid) = running_ids();
        let Some(other) = my_groups().into_iter().find(|g| *g != gid) else {
            eprintln!("skipped: this account is in one group only");
            return;
        };
        let root = tmp("hand-back");
        let r = Accounts::default();
        for name in [plan::USER_ADMIN, plan::USER_GATEWAY] {
            r.ids.lock().expect("ids").insert(name.into(), uid);
        }
        r.groups
            .lock()
            .expect("groups")
            .insert(plan::USER_ADMIN.into(), gid);
        r.groups
            .lock()
            .expect("groups")
            .insert(plan::USER_GATEWAY.into(), other);
        let h = live(&root, &r);
        let top = |d: &str| {
            let m = std::fs::metadata(h.path(d)).expect("meta");
            (m.uid(), m.gid(), m.mode() & 0o7777)
        };
        // What a fresh install gives each kept folder, in ids.
        let fresh = |d: &str| {
            let (owner, group, mode) = fresh_top(d).expect("a kept folder");
            let gid_of = |n: &str| r.groups.lock().expect("groups").get(n).copied();
            (
                r.ids.lock().expect("ids")[owner],
                gid_of(group).expect("group"),
                mode,
            )
        };
        // A country database as an operator may have left it: the
        // gateway's group, 0640.
        let mmdb = "dbip-country-lite-2026-12.mmdb";
        for d in plan::FRESH_ASIDE {
            let p = h.path(d);
            std::fs::create_dir_all(&p).expect("dir");
            std::fs::write(p.join("kept"), b"x").expect("file");
            if d == plan::GEOIP_DIR {
                std::fs::write(p.join(mmdb), b"db").expect("file");
                std::os::unix::fs::chown(p.join(mmdb), Some(uid), Some(other)).expect("chgrp");
                std::fs::set_permissions(p.join(mmdb), std::fs::Permissions::from_mode(0o640))
                    .expect("chmod");
            }
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            let mut tx = Tx::new(&h);
            tx.lock_kept(d).expect("locked");
            assert_eq!(top(d).2, 0o700, "{d}: root's alone");
            // The country databases' folder stays root's while the host
            // parts are written (they set it up for a fresh install).
            if d == plan::GEOIP_DIR {
                geoip_dir(&mut tx).expect("host parts");
                assert_eq!(top(d).2, 0o700, "{d}: still root's alone");
            }
            tx.hand_back(d).expect("handed back");
            assert_eq!(top(d), fresh(d), "{d}: as a fresh install leaves it");
            let f = std::fs::metadata(p.join("kept")).expect("meta");
            let (owner, _, _) = fresh_top(d).expect("kept");
            let want_gid = r.groups.lock().expect("groups").get(owner).copied();
            assert_eq!(
                (f.uid(), Some(f.gid())),
                (r.ids.lock().expect("ids")[owner], want_gid),
                "{d}: its files are its account's"
            );
            if d == plan::GEOIP_DIR {
                // Exactly what the panel's own download leaves: its
                // account, its group, the mode it writes.
                let (o, g, mode) = GEOIP_FILE;
                let want = (
                    r.ids.lock().expect("ids")[o],
                    r.groups.lock().expect("groups").get(g).copied(),
                    mode,
                );
                assert_eq!(want, (uid, Some(gid), 0o644));
                for name in ["kept", mmdb] {
                    let f = std::fs::metadata(p.join(name)).expect("meta");
                    assert_eq!(
                        (f.uid(), Some(f.gid()), f.mode() & 0o7777),
                        want,
                        "{d}/{name}: as the panel's download leaves it"
                    );
                }
            }
        }
        // A fresh install's country folder: the same owner, group and mode.
        assert_eq!(fresh(plan::GEOIP_DIR), (uid, other, 0o750));
        std::fs::remove_dir_all(h.path(plan::GEOIP_DIR)).expect("rm");
        geoip_dir(&mut Tx::new(&h)).expect("a fresh folder");
        assert_eq!(top(plan::GEOIP_DIR).2, 0o750);
        assert!(
            r.calls().iter().any(|c| c
                == &format!(
                    "chown -h -- {}:{} {}",
                    plan::USER_ADMIN,
                    plan::USER_GATEWAY,
                    h.path(plan::GEOIP_DIR).display()
                )),
            "geoip_dir gives a fresh folder the same owner and group: {:?}",
            r.calls()
        );
        // The services' folders are their units' StateDirectory=, which
        // systemd makes with this mode on a fresh install.
        let a = plan::Answers {
            mode: Mode::Panel,
            ..plan::Answers::default()
        };
        assert!(plan::gateway_unit(&a).contains("StateDirectoryMode=0700"));
        assert!(plan::admin_unit(&a).contains("StateDirectoryMode=0700"));
        assert_eq!(fresh_top(plan::STATE_DIR).map(|t| t.2), Some(0o700));
        assert_eq!(fresh_top(plan::ADMIN_DATA_DIR).map(|t| t.2), Some(0o700));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The undo of a lock is journaled before the folder is changed: a
    /// change that fails half-way is still put back by a rollback.
    #[cfg(unix)]
    #[test]
    fn a_lock_that_fails_half_way_is_still_journaled() {
        if running_ids().0 == 0 {
            eprintln!("skipped: root can change any folder");
            return;
        }
        // Root's own folder: this process cannot change its mode.
        let h = Host {
            root: PathBuf::from("/"),
            runner: Box::new(Accounts::default()),
            live: false,
        };
        let mut tx = Tx::new(&h);
        let e = tx.lock_kept("/").expect_err("not this process's");
        assert!(e.contains("cannot be given to root alone"), "{e}");
        assert!(
            matches!(tx.undo.as_slice(), [Undo::Top(p, _)] if p == Path::new("/")),
            "the undo is journaled"
        );
        assert!(tx.locked.is_empty());
    }

    /// Stands in for the services: every check passes but the gateway's
    /// route to the panel, which fails when `route` says so; records what
    /// was asked.
    #[derive(Default)]
    struct Checks {
        route: Option<String>,
        asked: Mutex<Vec<&'static str>>,
    }

    impl Health for Checks {
        async fn gateway(&self, _: &GatewayApi) -> Result<(), String> {
            Ok(())
        }
        async fn gateway_configured(&self, _: &GatewayApi, _: u32) -> Result<(), String> {
            Ok(())
        }
        async fn gateway_left_out(&self, _: &GatewayApi) -> Result<LeftOut, String> {
            Ok(LeftOut::default())
        }
        async fn panel_route(&self, _: &GatewayApi) -> Result<(), String> {
            self.asked.lock().expect("asked").push("route");
            self.route.clone().map_or(Ok(()), Err)
        }
        async fn http(&self, _: u16, _: &str) -> Result<(), String> {
            self.asked.lock().expect("asked").push("http");
            Ok(())
        }
        async fn socket(&self, _: &str, _: &str) -> Result<(), String> {
            self.asked.lock().expect("asked").push("socket");
            Ok(())
        }
    }

    /// A panel with a hostname counts as up only once the gateway routes to
    /// it (its health check passed): before that its address answers 503.
    #[tokio::test]
    async fn the_panel_counts_as_up_once_the_gateway_routes_to_it() {
        let root = tmp("route");
        let h = Host {
            root: root.clone(),
            runner: Box::new(Accounts::default()),
            live: false,
        };
        let mut a = plan::Answers {
            mode: Mode::Panel,
            panel_host: Some("gw.example.com".into()),
            ..plan::Answers::default()
        };
        let c = Checks::default();
        api_health(&c, &h, &a).await.expect("up");
        assert_eq!(*c.asked.lock().expect("asked"), ["http", "socket", "route"]);
        let c = Checks {
            route: Some("after 30 s, its health check has not passed the panel yet".into()),
            ..Checks::default()
        };
        let e = api_health(&c, &h, &a).await.expect_err("not routed");
        assert!(
            e.contains("the gateway does not route to it")
                && e.contains("https://gw.example.com answers 503")
                && e.contains("after 30 s"),
            "{e}"
        );
        // Without a hostname the panel is reached on its loopback port.
        a.panel_host = None;
        let c = Checks::default();
        api_health(&c, &h, &a).await.expect("up");
        assert_eq!(*c.asked.lock().expect("asked"), ["http", "socket"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `GET /upstreams/<id>` as the gateway answers it: serialized from the
    /// gateway's own readback type, which the gateway's test
    /// `the_installers_captured_readback_is_what_the_gateway_sends` holds
    /// this file to (the upstream is flattened: `targets` is at the top).
    fn captured_readback() -> serde_json::Value {
        serde_json::from_str(include_str!("testdata/panel_upstream_readback.json")).expect("json")
    }

    /// The captured readback with only the targets whose `health` is one
    /// of `kinds`.
    fn readback_of(kinds: &[&str]) -> serde_json::Value {
        let mut v = captured_readback();
        v["targets"]
            .as_array_mut()
            .expect("targets")
            .retain(|t| kinds.iter().any(|k| t["health"] == *k));
        assert_eq!(v["targets"].as_array().expect("targets").len(), kinds.len());
        v
    }

    /// Routed: a target the gateway sends requests to, whether its health
    /// check passed (`healthy`) or the upstream has none (`unchecked`).
    /// Not routed: one whose check fails or that the passive breaker holds
    /// out.
    #[test]
    fn the_panel_is_routed_when_the_gateways_readback_has_a_target_it_uses() {
        assert!(upstream_ready(&captured_readback()));
        assert!(upstream_ready(&readback_of(&["healthy"])));
        assert!(upstream_ready(&readback_of(&["unchecked"])));
        assert!(upstream_ready(&readback_of(&["failing", "unchecked"])));
        assert!(!upstream_ready(&readback_of(&["failing"])));
        assert!(!upstream_ready(&readback_of(&["unhealthy"])));
        assert!(!upstream_ready(&readback_of(&["failing", "unhealthy"])));
        assert!(!upstream_ready(&readback_of(&[])));
    }

    /// The real check against a gateway that answers with the captured
    /// readback: it passes at once instead of waiting out its 30 s.
    #[tokio::test]
    async fn the_live_route_check_reads_the_gateways_real_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = tmp("route-live");
        let token = root.join("token");
        std::fs::write(&token, "a-test-token-of-at-least-32-characters").expect("token");
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let body = serde_json::to_vec(&captured_readback()).expect("json");
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(head.as_bytes()).await;
                    let _ = c.write_all(&body).await;
                });
            }
        });
        let api = GatewayApi::new(addr, token).expect("api");
        let started = std::time::Instant::now();
        Live.panel_route(&api).await.expect("routed");
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A route check that never ends is cut off at the cap, so an install,
    /// an upgrade or its rollback never waits longer than that.
    #[tokio::test]
    async fn waiting_for_the_route_is_capped() {
        struct Stuck;
        impl Health for Stuck {
            async fn gateway(&self, _: &GatewayApi) -> Result<(), String> {
                Ok(())
            }
            async fn gateway_configured(&self, _: &GatewayApi, _: u32) -> Result<(), String> {
                Ok(())
            }
            async fn gateway_left_out(&self, _: &GatewayApi) -> Result<LeftOut, String> {
                Ok(LeftOut::default())
            }
            async fn panel_route(&self, _: &GatewayApi) -> Result<(), String> {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(())
            }
            async fn http(&self, _: u16, _: &str) -> Result<(), String> {
                Ok(())
            }
            async fn socket(&self, _: &str, _: &str) -> Result<(), String> {
                Ok(())
            }
        }
        let root = tmp("route-cap");
        let h = Host {
            root: root.clone(),
            runner: Box::new(Accounts::default()),
            live: false,
        };
        let a = plan::Answers {
            mode: Mode::Panel,
            panel_host: Some("gw.example.com".into()),
            ..plan::Answers::default()
        };
        let started = std::time::Instant::now();
        let e = api_health_within(&Stuck, &h, &a, Duration::from_millis(200))
            .await
            .expect_err("cut off");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(e.contains("does not route to it"), "{e}");
        assert!(ROUTE_CAP <= Duration::from_secs(35), "{ROUTE_CAP:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The way to a program that has the panel's port but takes nobody in
    /// ends after minutes only, once enough others wait there. A question
    /// about the panel's health ends in its time all the same.
    #[tokio::test]
    async fn a_port_that_takes_nobody_in_does_not_hold_a_question() {
        let way = std::future::pending::<std::io::Result<tokio::net::TcpStream>>();
        let asked = ask(way, "localhost", "/", Duration::from_millis(50));
        let e = tokio::time::timeout(Duration::from_secs(5), asked)
            .await
            .expect("it ends in its time")
            .expect_err("nobody answers");
        assert_eq!(e, "no answer in 0.05 s");
    }

    /// Copies of a kept database are made in root's folder of this run;
    /// folders of runs whose process is gone are removed, a running one's
    /// is kept.
    #[cfg(unix)]
    #[test]
    fn stale_copies_of_a_kept_database_are_removed_by_the_next_run() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp("scratch");
        let h = Host {
            root: root.clone(),
            runner: Box::new(Accounts::default()),
            live: false,
        };
        let top = h.path(plan::INSTALLER_RUN_DIR);
        // A run that crashed (no such process), and one still running.
        let gone = top.join(i32::MAX.to_string());
        let running = top.join("1");
        for d in [&gone, &running] {
            std::fs::create_dir_all(d.join("pgw-admin-read-x")).expect("dir");
            std::fs::write(d.join("pgw-admin-read-x").join("admin.db"), b"hashes").expect("db");
        }
        let mine = scratch(&h).expect("scratch");
        assert_eq!(mine, top.join(std::process::id().to_string()));
        assert!(!gone.exists(), "a crashed run's copies are removed");
        assert!(running.exists(), "a running one's are kept");
        for d in [&top, &mine] {
            assert_eq!(
                std::fs::metadata(d).expect("meta").permissions().mode() & 0o7777,
                0o700,
                "{}",
                d.display()
            );
        }
        // The end of a run removes its own folder, and no other.
        remove_scratch(&h);
        assert!(!mine.exists(), "this run's folder is removed");
        assert!(running.exists() && top.exists(), "others are left");
        remove_scratch(&h);
        // Not root's alone: refused.
        let _ = std::fs::remove_dir_all(&top);
        std::os::unix::fs::symlink(&root, &top).expect("link");
        assert!(scratch(&h).is_err(), "a link is not used");
        let _ = std::fs::remove_dir_all(&root);
    }
}
