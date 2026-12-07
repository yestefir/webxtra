//! Which framework a site runs, and which version, learned from its traffic.
//!
//! The rules repository describes each framework in `<name>/info/info.yml`
//! (how to recognise it, where its version shows) and `<name>/advisories.json`
//! (which versions each flaw affects), next to `<name>/playbooks/<CVE>/*.wxs`.
//! The engine reads those files and learns, per site, from the requests it
//! sees and the responses its upstream sends:
//!
//! - a framework is **detected** when enough of its signals have fired, and
//!   **absent** after a run of HTML pages without one;
//! - a **version** is read from the sources the framework names.
//!
//! A framework playbook then runs on a site unless the framework is absent
//! there or the site's version is outside the advisory the playbook answers.
//! What is not known is never a reason to leave a playbook out.

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use arc_swap::ArcSwap;
use http::HeaderMap;
use regex::Regex;
use serde::Deserialize;

use crate::playbook::{Playbook, RequestInfo};

/// HTML pages without any signal before a site counts as not running the framework.
const CLEAN_PAGES_BEFORE_ABSENT: u32 = 500;
const MAX_VALUE_BYTES: usize = 512;

// ---------------------------------------------------------------- versions

/// A version as far as ranges care: three numbers and whether it is a pre-release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    numbers: [u64; 3],
    pre: bool,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches('v');
        let end = text
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(text.len());
        let (core, rest) = text.split_at(end);
        let mut numbers = [0; 3];
        let mut parts = core.split('.');
        for slot in &mut numbers {
            match parts.next() {
                Some(part) if !part.is_empty() => *slot = part.parse().ok()?,
                _ => break,
            }
        }
        if core.is_empty() || !core.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            numbers,
            pre: rest.starts_with('-'),
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers
            .cmp(&other.numbers)
            // 1.0.0-rc comes before 1.0.0.
            .then(other.pre.cmp(&self.pre))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c] = self.numbers;
        write!(f, "{a}.{b}.{c}{}", if self.pre { "-pre" } else { "" })
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

/// One range of an advisory: every bound must hold, as in `>= 16.0.0, <= 16.4.4`.
#[derive(Clone, Debug)]
struct Range(Vec<(Op, Version)>);

impl Range {
    fn parse(text: &str) -> Option<Self> {
        let mut bounds = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            let (op, rest) = if let Some(rest) = part.strip_prefix("<=") {
                (Op::Le, rest)
            } else if let Some(rest) = part.strip_prefix(">=") {
                (Op::Ge, rest)
            } else if let Some(rest) = part.strip_prefix('<') {
                (Op::Lt, rest)
            } else if let Some(rest) = part.strip_prefix('>') {
                (Op::Gt, rest)
            } else if let Some(rest) = part.strip_prefix('=') {
                (Op::Eq, rest)
            } else {
                return None;
            };
            bounds.push((op, Version::parse(rest)?));
        }
        (!bounds.is_empty()).then_some(Self(bounds))
    }

    fn contains(&self, version: &Version) -> bool {
        self.0.iter().all(|(op, bound)| {
            let order = version.cmp(bound);
            match op {
                Op::Lt => order == Ordering::Less,
                Op::Le => order != Ordering::Greater,
                Op::Gt => order == Ordering::Greater,
                Op::Ge => order != Ordering::Less,
                Op::Eq => order == Ordering::Equal,
            }
        })
    }
}

// ----------------------------------------------------------------- catalog

#[derive(Deserialize)]
struct InfoFile {
    name: String,
    #[serde(default)]
    package: PackageFile,
    #[serde(default)]
    detect: DetectFile,
    #[serde(default)]
    version: VersionFile,
}

#[derive(Default, Deserialize)]
struct PackageFile {
    name: Option<String>,
}

#[derive(Default, Deserialize)]
struct DetectFile {
    #[serde(default = "one")]
    threshold: usize,
    #[serde(default)]
    signals: Vec<SignalFile>,
}

fn one() -> usize {
    1
}

#[derive(Deserialize)]
struct SignalFile {
    #[serde(rename = "in")]
    place: String,
    name: Option<String>,
    prefix: Option<String>,
    equals: Option<String>,
    exists: Option<bool>,
    #[serde(rename = "match")]
    pattern: Option<String>,
    /// For `response_body`: only responses to requests under this path.
    path_prefix: Option<String>,
}

#[derive(Default, Deserialize)]
struct VersionFile {
    #[serde(default)]
    sources: Vec<SignalFile>,
}

#[derive(Deserialize)]
struct AdvisoriesFile {
    #[serde(default)]
    advisories: Vec<AdvisoryFile>,
}

#[derive(Deserialize)]
struct AdvisoryFile {
    id: String,
    cve: Option<String>,
    #[serde(default)]
    affected: Vec<AffectedFile>,
}

#[derive(Deserialize)]
struct AffectedFile {
    range: String,
    /// Set for a package other than the framework's own.
    package: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    RequestPath,
    RequestHeader,
    ResponseHeader,
    /// The first `BODY_BYTES` of an HTML or JavaScript response.
    ResponseBody,
}

#[derive(Debug)]
enum Test {
    Prefix(String),
    Equals(String),
    Exists,
    Pattern(Regex),
}

#[derive(Debug)]
struct Signal {
    place: Place,
    /// Lowercase header name; empty for a path.
    name: String,
    test: Test,
    /// Stable across reloads, so what a site has learned survives them.
    key: String,
    /// A body signal's request path prefix; empty means HTML pages only.
    path_prefix: String,
}

impl Signal {
    fn compile(file: &SignalFile) -> Result<Self, String> {
        let place = match file.place.as_str() {
            "request_path" => Place::RequestPath,
            "request_header" => Place::RequestHeader,
            "response_header" => Place::ResponseHeader,
            "response_body" => Place::ResponseBody,
            other => return Err(format!("unknown signal place `{other}`")),
        };
        let name = file.name.clone().unwrap_or_default().to_ascii_lowercase();
        let header = matches!(place, Place::RequestHeader | Place::ResponseHeader);
        if header && name.is_empty() {
            return Err(format!("a {} signal needs a name", file.place));
        }
        let (test, text) = match (&file.prefix, &file.equals, file.exists, &file.pattern) {
            (Some(prefix), None, None, None) => (Test::Prefix(prefix.clone()), prefix.clone()),
            (None, Some(equals), None, None) => (Test::Equals(equals.clone()), equals.clone()),
            (None, None, Some(true), None) => (Test::Exists, String::new()),
            (None, None, None, Some(pattern)) => (
                Test::Pattern(
                    Regex::new(pattern)
                        .map_err(|error| format!("bad pattern `{pattern}`: {error}"))?,
                ),
                pattern.clone(),
            ),
            _ => {
                return Err("a signal needs exactly one of prefix, equals, exists or match".into());
            }
        };
        let kind = match &test {
            Test::Prefix(_) => "prefix",
            Test::Equals(_) => "equals",
            Test::Exists => "exists",
            Test::Pattern(_) => "match",
        };
        Ok(Self {
            place,
            key: format!("{}:{name}:{kind}:{text}", file.place),
            name,
            test,
            path_prefix: file.path_prefix.clone().unwrap_or_default(),
        })
    }

    fn fires(&self, value: Option<&str>) -> bool {
        let Some(value) = value else { return false };
        match &self.test {
            Test::Exists => true,
            Test::Prefix(prefix) => value.starts_with(prefix.as_str()),
            Test::Equals(equals) => value == equals,
            Test::Pattern(pattern) => pattern.is_match(value),
        }
    }

    /// Whether a response to `path` is one this body signal reads.
    fn reads_body_of(&self, path: &str, html: bool) -> bool {
        self.place == Place::ResponseBody
            && if self.path_prefix.is_empty() {
                html
            } else {
                path.starts_with(&self.path_prefix)
            }
    }

    /// The first capture group, for a version source.
    fn capture(&self, value: &str) -> Option<String> {
        match &self.test {
            Test::Pattern(pattern) => pattern
                .captures(value)?
                .get(1)
                .map(|m| m.as_str().to_owned()),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Advisory {
    ids: Vec<String>,
    /// `None` when a range could not be read: then every version counts as affected.
    ranges: Option<Vec<Range>>,
}

#[derive(Debug)]
pub struct Framework {
    pub name: String,
    threshold: usize,
    signals: Vec<Signal>,
    sources: Vec<Signal>,
    advisories: Vec<Advisory>,
    playbooks: PathBuf,
}

impl Framework {
    fn load(directory: &Path) -> Result<Option<Self>, String> {
        let info_path = directory.join("info").join("info.yml");
        let text = match fs::read_to_string(&info_path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", info_path.display())),
        };
        let fail = |error: String| format!("{}: {error}", info_path.display());
        let info: InfoFile =
            serde_yaml::from_str(&text).map_err(|error| fail(error.to_string()))?;
        let folder = directory
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if info.name != folder {
            return Err(fail(format!(
                "name `{}` does not match its folder `{folder}`",
                info.name
            )));
        }
        let signals = info
            .detect
            .signals
            .iter()
            .map(Signal::compile)
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        if info.detect.threshold == 0
            || (!signals.is_empty() && info.detect.threshold > signals.len())
        {
            return Err(fail(
                "detect.threshold is outside the number of signals".into(),
            ));
        }
        let sources = info
            .version
            .sources
            .iter()
            .map(Signal::compile)
            .collect::<Result<Vec<_>, _>>()
            .map_err(fail)?;
        let advisories = Self::load_advisories(directory, info.package.name.as_deref())?;
        Ok(Some(Self {
            name: info.name,
            threshold: info.detect.threshold,
            signals,
            sources,
            advisories,
            playbooks: directory.join("playbooks"),
        }))
    }

    fn load_advisories(directory: &Path, package: Option<&str>) -> Result<Vec<Advisory>, String> {
        let path = directory.join("advisories.json");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let file: AdvisoriesFile =
            serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(file
            .advisories
            .into_iter()
            .map(|advisory| {
                let own: Vec<&AffectedFile> = advisory
                    .affected
                    .iter()
                    .filter(|entry| {
                        entry
                            .package
                            .as_deref()
                            .is_none_or(|name| Some(name) == package)
                    })
                    .collect();
                let ranges = own
                    .iter()
                    .map(|entry| Range::parse(&entry.range))
                    .collect::<Option<Vec<_>>>()
                    .filter(|ranges| !ranges.is_empty());
                Advisory {
                    ids: std::iter::once(advisory.id).chain(advisory.cve).collect(),
                    ranges,
                }
            })
            .collect())
    }

    /// Whether the playbook of advisory `id` is worth running on `version`.
    fn affected(&self, id: &str, version: &Version) -> bool {
        self.advisories
            .iter()
            .find(|advisory| advisory.ids.iter().any(|known| known == id))
            .and_then(|advisory| advisory.ranges.as_ref())
            .is_none_or(|ranges| ranges.iter().any(|range| range.contains(version)))
    }
}

/// Every framework found below the frameworks directory.
#[derive(Debug, Default)]
pub struct Catalog {
    frameworks: Vec<Framework>,
}

impl Catalog {
    /// Reads `<dir>/<name>/info/info.yml` and `advisories.json` for each
    /// framework. A missing directory is an empty catalog; a folder without
    /// `info/info.yml` is skipped.
    pub fn load(directory: &Path) -> Result<Self, String> {
        let mut folders = match fs::read_dir(directory) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path())
                .collect::<Vec<_>>(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("cannot read {}: {error}", directory.display())),
        };
        folders.sort();
        let mut frameworks = Vec::new();
        for folder in folders {
            frameworks.extend(Framework::load(&folder)?);
        }
        Ok(Self { frameworks })
    }

    /// `(framework, playbooks directory)` for `playbook::load_sources`.
    pub fn playbook_dirs(&self) -> Vec<(String, PathBuf)> {
        self.frameworks
            .iter()
            .map(|framework| (framework.name.clone(), framework.playbooks.clone()))
            .collect()
    }

    pub fn names(&self) -> Vec<&str> {
        self.frameworks
            .iter()
            .map(|framework| framework.name.as_str())
            .collect()
    }

    fn framework(&self, name: &str) -> Option<&Framework> {
        self.frameworks
            .iter()
            .find(|framework| framework.name == name)
    }
}

// ---------------------------------------------------------------- learning

#[derive(Clone, Debug, Default)]
struct Learned {
    hits: HashSet<String>,
    clean_pages: u32,
    absent: bool,
    version: Option<Version>,
}

type SiteState = HashMap<String, Learned>;

/// What the registry knows about one site when a request starts.
pub struct View {
    catalog: Arc<Catalog>,
    learned: SiteState,
}

impl View {
    /// Whether the site should run `playbook`.
    pub fn allows(&self, playbook: &Playbook) -> bool {
        let Some(name) = playbook.framework.as_deref() else {
            return true;
        };
        let Some(learned) = self.learned.get(name) else {
            return true;
        };
        if learned.absent {
            return false;
        }
        match (
            &playbook.advisory,
            &learned.version,
            self.catalog.framework(name),
        ) {
            (Some(id), Some(version), Some(framework)) => framework.affected(id, version),
            _ => true,
        }
    }
}

/// The catalog and what each site has shown so far.
pub struct Registry {
    catalog: ArcSwap<Catalog>,
    sites: Mutex<HashMap<String, SiteState>>,
}

/// How much of a response body is read for body signals.
pub const BODY_BYTES: usize = 64 * 1024;

/// Collects the start of a response body as it streams to the client.
pub struct BodyTap {
    registry: Arc<Registry>,
    site: String,
    path: String,
    html: bool,
    buffer: Vec<u8>,
    done: bool,
}

impl BodyTap {
    /// `None` unless the body of this response is worth reading.
    pub fn new(registry: &Arc<Registry>, site: &str, path: &str, html: bool) -> Option<Self> {
        registry.wants_body(site, path, html).then(|| Self {
            registry: registry.clone(),
            site: site.to_owned(),
            path: path.to_owned(),
            html,
            buffer: Vec::new(),
            done: false,
        })
    }

    /// Adds a chunk; reads the text once it is enough or has settled the
    /// question.
    pub fn feed(&mut self, chunk: &[u8]) {
        if self.done {
            return;
        }
        let room = BODY_BYTES - self.buffer.len();
        self.buffer
            .extend_from_slice(&chunk[..chunk.len().min(room)]);
        let text = String::from_utf8_lossy(&self.buffer);
        self.registry
            .observe_body(&self.site, &self.path, self.html, &text);
        self.done = self.buffer.len() >= BODY_BYTES
            || !self.registry.wants_body(&self.site, &self.path, self.html);
    }
}

/// One site's learned state, as the admin API shows it.
#[derive(Debug, serde::Serialize)]
pub struct SiteReport {
    pub site: String,
    pub frameworks: Vec<FrameworkReport>,
}

/// `status` is `detected`, `absent` or `unknown` (not enough seen yet).
#[derive(Debug, serde::Serialize)]
pub struct FrameworkReport {
    pub name: String,
    pub status: &'static str,
    pub signals: usize,
    pub threshold: usize,
    pub version: Option<String>,
    pub clean_pages: u32,
}

/// A framework's name, and the facts one request or response gave about it.
struct Finding {
    framework: String,
    hits: Vec<String>,
    version: Option<Version>,
}

impl Registry {
    pub fn new(catalog: Catalog) -> Arc<Self> {
        Arc::new(Self {
            catalog: ArcSwap::from_pointee(catalog),
            sites: Mutex::new(HashMap::new()),
        })
    }

    pub fn replace(&self, catalog: Catalog) {
        self.catalog.store(Arc::new(catalog));
    }

    /// What each site has shown so far, for the admin API. Sites and
    /// frameworks are sorted so the answer is stable.
    pub fn snapshot(&self) -> Vec<SiteReport> {
        let catalog = self.catalog.load();
        let sites = self.lock();
        let mut report: Vec<SiteReport> = sites
            .iter()
            .map(|(site, state)| {
                let mut frameworks: Vec<FrameworkReport> = state
                    .iter()
                    .map(|(name, learned)| {
                        let threshold = catalog.framework(name).map_or(1, |f| f.threshold);
                        let status = if learned.absent {
                            "absent"
                        } else if learned.hits.len() >= threshold {
                            "detected"
                        } else {
                            "unknown"
                        };
                        FrameworkReport {
                            name: name.clone(),
                            status,
                            signals: learned.hits.len(),
                            threshold,
                            version: learned.version.as_ref().map(ToString::to_string),
                            clean_pages: learned.clean_pages,
                        }
                    })
                    .collect();
                frameworks.sort_by(|a, b| a.name.cmp(&b.name));
                SiteReport {
                    site: site.clone(),
                    frameworks,
                }
            })
            .collect();
        report.sort_by(|a, b| a.site.cmp(&b.site));
        report
    }

    /// Names of the frameworks the catalog knows.
    pub fn framework_names(&self) -> Vec<String> {
        self.catalog
            .load()
            .names()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, SiteState>> {
        self.sites.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn view(&self, site: &str) -> View {
        View {
            catalog: self.catalog.load_full(),
            learned: self.lock().get(site).cloned().unwrap_or_default(),
        }
    }

    /// Reads the request's path and headers for signals and versions.
    pub fn observe_request(&self, site: &str, info: &RequestInfo) {
        let catalog = self.catalog.load();
        let findings: Vec<Finding> = catalog
            .frameworks
            .iter()
            .filter_map(|framework| {
                let value = |signal: &Signal| match signal.place {
                    Place::RequestPath => Some(info.path.as_str()),
                    Place::RequestHeader => info.headers.get(&signal.name).map(String::as_str),
                    _ => None,
                };
                finding(framework, value)
            })
            .collect();
        self.record(site, findings, false);
    }

    /// Whether the body of a response to `path` can still teach something:
    /// some framework has a body signal for it and has not been settled.
    pub fn wants_body(&self, site: &str, path: &str, html: bool) -> bool {
        let catalog = self.catalog.load();
        let sites = self.lock();
        catalog.frameworks.iter().any(|framework| {
            let learned = sites.get(site).and_then(|state| state.get(&framework.name));
            let detected = learned.is_some_and(|l| l.hits.len() >= framework.threshold);
            let versioned = learned.is_some_and(|l| l.version.is_some());
            let signal = !detected
                && framework
                    .signals
                    .iter()
                    .any(|signal| signal.reads_body_of(path, html));
            let source = !versioned
                && framework
                    .sources
                    .iter()
                    .any(|source| source.reads_body_of(path, html));
            signal || source
        })
    }

    /// Reads the start of a response body (`html` as for `wants_body`).
    pub fn observe_body(&self, site: &str, path: &str, html: bool, text: &str) {
        let catalog = self.catalog.load();
        let findings: Vec<Finding> = catalog
            .frameworks
            .iter()
            .filter_map(|framework| {
                let value = |signal: &Signal| signal.reads_body_of(path, html).then_some(text);
                finding(framework, value)
            })
            .collect();
        self.record(site, findings, false);
    }

    /// Reads the upstream response's headers. `html` tells whether it is a page.
    pub fn observe_response(&self, site: &str, headers: &HeaderMap, html: bool) {
        let catalog = self.catalog.load();
        let findings: Vec<Finding> = catalog
            .frameworks
            .iter()
            .map(|framework| {
                let value = |signal: &Signal| match signal.place {
                    Place::ResponseHeader => header_text(headers, &signal.name),
                    _ => None,
                };
                finding(framework, value).unwrap_or_else(|| Finding {
                    framework: framework.name.clone(),
                    hits: Vec::new(),
                    version: None,
                })
            })
            .collect();
        self.record(site, findings, html);
    }

    fn record(&self, site: &str, findings: Vec<Finding>, html: bool) {
        if findings
            .iter()
            .all(|f| f.hits.is_empty() && f.version.is_none() && !html)
        {
            return;
        }
        let catalog = self.catalog.load();
        let mut sites = self.lock();
        for finding in findings {
            let Some(framework) = catalog.framework(&finding.framework) else {
                continue;
            };
            let learned = sites
                .entry(site.to_owned())
                .or_default()
                .entry(finding.framework.clone())
                .or_default();
            let was_detected = learned.hits.len() >= framework.threshold;
            if finding.hits.is_empty() {
                if html && !was_detected && !learned.absent {
                    learned.clean_pages += 1;
                    if learned.clean_pages >= CLEAN_PAGES_BEFORE_ABSENT {
                        learned.absent = true;
                        tracing::info!(site, framework = %framework.name, "framework not seen on this site; its playbooks are off");
                    }
                }
            } else {
                learned.hits.extend(finding.hits);
                learned.clean_pages = 0;
                learned.absent = false;
                if !was_detected && learned.hits.len() >= framework.threshold {
                    tracing::info!(site, framework = %framework.name, "framework detected");
                }
            }
            if let Some(version) = finding.version
                && learned.version != Some(version)
            {
                tracing::info!(site, framework = %framework.name, %version, "framework version read");
                learned.version = Some(version);
            }
        }
    }
}

fn header_text<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    let value = headers.get(name)?.to_str().ok()?;
    let end = (0..=value.len().min(MAX_VALUE_BYTES))
        .rev()
        .find(|&at| value.is_char_boundary(at))
        .unwrap_or(0);
    Some(&value[..end])
}

/// Applies a framework's signals and version sources to the values `value`
/// returns for them; `None` when nothing fired.
fn finding<'v>(
    framework: &Framework,
    value: impl Fn(&Signal) -> Option<&'v str>,
) -> Option<Finding> {
    let hits: Vec<String> = framework
        .signals
        .iter()
        .filter(|signal| signal.fires(value(signal)))
        .map(|signal| signal.key.clone())
        .collect();
    let version = framework
        .sources
        .iter()
        .find_map(|source| source.capture(value(source)?))
        .and_then(|text| Version::parse(&text));
    (!hits.is_empty() || version.is_some()).then(|| Finding {
        framework: framework.name.clone(),
        hits,
        version,
    })
}

#[cfg(test)]
mod tests;
