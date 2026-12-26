//! What the gateway finds at the folders of sites, for whoever sets one up. A
//! folder that is not there, or that the gateway's account may not enter,
//! looks to visitors like a page that does not exist, and only the log says
//! why. (It has to be the gateway that looks: a panel can have another
//! account, and be in another container or on another machine.)

use crate::document_root::{self, NoFolder, Root};
use crate::storage::PATIENCE;
use cap_std::fs::Dir;
use ployrix_gateway_config::GatewayConfig;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What `/` of a site is answered with: of one made of files, and of one
/// that runs PHP.
const START: [&str; 2] = ["index.html", "index.php"];

/// How long `GET /status` waits for folders that are looked at again.
const A_MOMENT: Duration = Duration::from_millis(250);

/// What is at the path a site is to be served from.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Look {
    pub state: State,
    /// Why it cannot be opened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Which of `index.html` and `index.php` are in it.
    pub start: Vec<&'static str>,
    /// Those of them that cannot be read.
    pub unreadable: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    /// It is not there.
    Missing,
    /// It may not be opened, or is not a folder.
    Refused,
    /// The storage it is on does not answer.
    Silent,
}

/// A folder of the running configuration that cannot be opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FolderProblem {
    pub root: PathBuf,
    /// The routes that serve files from it.
    pub routes: Vec<String>,
    pub error: String,
}

impl Look {
    fn without(state: State, error: Option<String>) -> Self {
        Self {
            state,
            error,
            start: Vec::new(),
            unreadable: Vec::new(),
        }
    }
}

/// Looks at `path` as for a visitor. This may take as long as storage is
/// waited for, and holds nobody else.
pub async fn look(path: &Path) -> Look {
    let root = Root::of(path);
    let folder = match root.ask().await {
        Ok(folder) => folder,
        Err(NoFolder::Silent) => return Look::without(State::Silent, None),
        Err(NoFolder::Refused) => {
            let why = root.problem();
            let state = match why.as_ref().map(std::io::Error::kind) {
                Some(ErrorKind::NotFound) => State::Missing,
                _ => State::Refused,
            };
            return Look::without(state, why.map(|e| e.to_string()));
        }
    };
    // (A file in it can be on other storage than the folder.)
    let share = match &folder.far {
        Some(far) => root.share(far.clone()),
        None => root.below(),
    };
    let dir = folder.dir.clone();
    match share.ask(PATIENCE, move || (start_files(&dir), ())).await {
        Some((start, unreadable)) => Look {
            state: State::Open,
            error: None,
            start,
            unreadable,
        },
        None => Look::without(State::Silent, None),
    }
}

/// Those of [`START`] that are in `dir`: files that can be read, and others.
fn start_files(dir: &Dir) -> (Vec<&'static str>, Vec<&'static str>) {
    let (mut start, mut unreadable) = (Vec::new(), Vec::new());
    for name in START {
        match crate::static_files::open_raw(dir, name, 0) {
            Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => start.push(name),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => unreadable.push(name),
            _ => {}
        }
    }
    (start, unreadable)
}

/// The folders of `cfg` that cannot be opened, by their paths.
pub async fn problems(cfg: &GatewayConfig) -> Vec<FolderProblem> {
    let roots = document_root::with_problems(A_MOMENT).await;
    let mut all: BTreeMap<&Path, FolderProblem> = (roots.iter())
        .filter_map(|root| {
            let problem = FolderProblem {
                root: root.path().to_owned(),
                routes: Vec::new(),
                error: root.problem()?.to_string(),
            };
            Some((root.path(), problem))
        })
        .collect();
    if all.is_empty() {
        return Vec::new();
    }
    for route in &cfg.routes {
        let root = document_root::of_route(route);
        if let Some(problem) = root.and_then(|root| all.get_mut(root)) {
            problem.routes.push(route.id.clone());
        }
    }
    // (Others belong to a configuration that is being replaced, or somebody
    // is just asking for them.)
    all.into_values().filter(|p| !p.routes.is_empty()).collect()
}
