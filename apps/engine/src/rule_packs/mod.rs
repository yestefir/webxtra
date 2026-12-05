//! Framework rule packs and the automatic choice between them.
//!
//! A site that names no packs is watched: its upstream responses decide
//! whether the Next.js pack stays on. The pack is on while that is open.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

pub mod nextjs;
mod observe;

pub use observe::{Observer, observed};

/// Responses with a Next.js trace needed to settle on Next.js.
pub const SIGNALS_REQUIRED: u32 = 3;
/// HTML pages without any trace needed to turn the pack off.
pub const CLEAN_REQUIRED: u32 = 500;
/// How many of those pages one client address can contribute.
const CLEAN_PER_CLIENT: u32 = 25;
/// Progress is saved this often while nothing else changes.
const SAVE_EVERY: u32 = 25;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Pack {
    Nextjs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Learning,
    Nextjs,
    General,
}

/// What has been learned about one site; kept across restarts.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Learned {
    upstream: String,
    signals: u32,
    clean: u32,
    evidence: Option<String>,
    /// When the state last changed, in Unix seconds.
    since: u64,
}

impl Learned {
    fn new(upstream: &str) -> Self {
        Self {
            upstream: upstream.to_owned(),
            since: now(),
            ..Self::default()
        }
    }

    fn state(&self) -> State {
        if self.signals >= SIGNALS_REQUIRED {
            State::Nextjs
        } else if self.signals == 0 && self.clean >= CLEAN_REQUIRED {
            State::General
        } else {
            State::Learning
        }
    }
}

struct Entry {
    learned: Learned,
    /// The explicit choice of the site settings; `None` means automatic.
    configured: Option<Vec<Pack>>,
    active: bool,
    clients: HashMap<IpAddr, u32>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub site: String,
    /// `auto`, `nextjs` or `general`, as configured.
    pub mode: &'static str,
    pub state: State,
    pub signals: u32,
    pub signals_required: u32,
    pub clean: u32,
    pub clean_required: u32,
    pub evidence: Option<String>,
    pub since: u64,
}

#[derive(Default)]
pub struct Registry {
    file: Option<PathBuf>,
    sites: Mutex<BTreeMap<String, Entry>>,
}

impl Registry {
    /// Reads what was learned before; an unreadable file starts over.
    pub fn open(file: Option<PathBuf>) -> Arc<Self> {
        let saved: BTreeMap<String, Learned> = file
            .as_ref()
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|error| tracing::warn!(%error, "framework detection state ignored"))
                    .ok()
            })
            .unwrap_or_default();
        let sites = saved
            .into_iter()
            .map(|(name, learned)| {
                let entry = Entry {
                    learned,
                    configured: None,
                    active: false,
                    clients: HashMap::new(),
                };
                (name, entry)
            })
            .collect();
        Arc::new(Self {
            file,
            sites: Mutex::new(sites),
        })
    }

    /// Announces a configured site. A new upstream address starts over.
    pub fn register(&self, site: &str, upstream: &str, configured: Option<&[Pack]>) {
        let mut sites = self.lock();
        let entry = sites.entry(site.to_owned()).or_insert_with(|| Entry {
            learned: Learned::new(upstream),
            configured: None,
            active: false,
            clients: HashMap::new(),
        });
        if entry.learned.upstream != upstream {
            entry.learned = Learned::new(upstream);
            entry.clients.clear();
        }
        entry.configured = configured.map(<[Pack]>::to_vec);
        entry.active = true;
    }

    /// Hides sites that left the settings from the status list.
    pub fn retain(&self, names: &[&str]) {
        for (name, entry) in self.lock().iter_mut() {
            entry.active = names.contains(&name.as_str());
        }
    }

    /// The packs that apply to a request of this site.
    pub fn packs(&self, site: &str, configured: Option<&[Pack]>) -> Vec<Pack> {
        if let Some(configured) = configured {
            return configured.to_vec();
        }
        match self.lock().get(site).map(|entry| entry.learned.state()) {
            Some(State::General) => Vec::new(),
            _ => vec![Pack::Nextjs],
        }
    }

    /// Whether a response of this site can still teach something.
    fn wants(&self, site: &str, upstream: &str) -> bool {
        self.lock().get(site).is_some_and(|entry| {
            entry.learned.upstream == upstream && entry.learned.state() != State::Nextjs
        })
    }

    fn signal(&self, site: &str, upstream: &str, evidence: &str) {
        self.update(site, upstream, |entry| {
            if entry.learned.state() == State::Nextjs {
                return false;
            }
            entry.learned.signals += 1;
            entry.learned.evidence = Some(evidence.to_owned());
            entry.clients.clear();
            true
        });
    }

    fn clean(&self, site: &str, upstream: &str, client: IpAddr) {
        self.update(site, upstream, |entry| {
            if entry.learned.signals > 0 || entry.learned.clean >= CLEAN_REQUIRED {
                return false;
            }
            let seen = entry.clients.entry(client).or_default();
            if *seen >= CLEAN_PER_CLIENT {
                return false;
            }
            *seen += 1;
            entry.learned.clean += 1;
            if entry.learned.clean >= CLEAN_REQUIRED {
                entry.clients.clear();
                return true;
            }
            entry.learned.clean % SAVE_EVERY == 0
        });
    }

    /// Applies a change to a site and saves when it says so.
    fn update(&self, site: &str, upstream: &str, change: impl FnOnce(&mut Entry) -> bool) {
        let mut sites = self.lock();
        let Some(entry) = sites.get_mut(site) else {
            return;
        };
        if entry.learned.upstream != upstream {
            return;
        }
        let before = entry.learned.state();
        if !change(entry) {
            return;
        }
        let after = entry.learned.state();
        if before != after {
            entry.learned.since = now();
            tracing::info!(site, state = ?after, "framework detection changed");
        }
        self.save(&sites);
    }

    /// Forgets what was learned; `false` for an unknown site.
    pub fn reset(&self, site: &str) -> bool {
        let mut sites = self.lock();
        let Some(entry) = sites.get_mut(site).filter(|entry| entry.active) else {
            return false;
        };
        entry.learned = Learned::new(&entry.learned.upstream);
        entry.clients.clear();
        self.save(&sites);
        true
    }

    pub fn status(&self) -> Vec<Status> {
        self.lock()
            .iter()
            .filter(|(_, entry)| entry.active)
            .map(|(name, entry)| {
                let (mode, state) = match &entry.configured {
                    None => ("auto", entry.learned.state()),
                    Some(packs) if packs.contains(&Pack::Nextjs) => ("nextjs", State::Nextjs),
                    Some(_) => ("general", State::General),
                };
                Status {
                    site: name.clone(),
                    mode,
                    state,
                    signals: entry.learned.signals,
                    signals_required: SIGNALS_REQUIRED,
                    clean: entry.learned.clean,
                    clean_required: CLEAN_REQUIRED,
                    evidence: entry.learned.evidence.clone(),
                    since: entry.learned.since,
                }
            })
            .collect()
    }

    /// Written under the lock so an older state never replaces a newer one.
    fn save(&self, sites: &BTreeMap<String, Entry>) {
        let Some(path) = &self.file else {
            return;
        };
        let saved: BTreeMap<&String, &Learned> = sites
            .iter()
            .map(|(name, entry)| (name, &entry.learned))
            .collect();
        let write = || -> std::io::Result<()> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let temporary = path.with_extension("json.tmp");
            std::fs::write(&temporary, serde_json::to_vec_pretty(&saved)?)?;
            std::fs::rename(&temporary, path)
        };
        if let Err(error) = write() {
            tracing::warn!(%error, "framework detection state not saved");
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Entry>> {
        self.sites.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
