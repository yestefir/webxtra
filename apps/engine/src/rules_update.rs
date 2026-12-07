//! Signed rule bundles: `waf --update-rules` and the `rule_updates` check.
//! Bundles go into a directory owned here, and the running engine picks the
//! files up through its normal rule reload.

use std::{
    collections::BTreeMap, collections::HashMap, error::Error, fmt, fs, num::NonZeroU64,
    path::Path, path::PathBuf, str::FromStr, time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};
use waf::rules::{Files, RuleSet};

const RELEASES: &str = "https://github.com/yestefir/webxtra-rules/releases";
const RELEASE_API: &str = "https://api.github.com/repos/yestefir/webxtra-rules/releases";
/// Public half of the key that signs releases of the rule repository.
const PUBLIC_KEY: &str = "l1YYX2yy58tjJ0n7EwVMu49FdJ19nPRRZQXKrMZavZA=";
const BUNDLE: &str = "bundle.json";
const SIGNATURE: &str = "bundle.json.sig";
/// Marks a directory as managed here and records what is installed.
const VERSION_FILE: &str = "bundle.version";
const MAX_BUNDLE_BYTES: usize = 4 << 20;
const STABLE_FORMAT: u32 = 1;
const HOT_FORMAT: u32 = 2;
/// Framework rules (`frameworks_dir` should point here) live in this folder of
/// the rules directory.
const FRAMEWORKS: &str = "frameworks";

type Failure = Box<dyn Error + Send + Sync>;

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    /// Log that a newer release exists.
    Notify,
    /// Install it into `rules_dir`.
    Auto,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub mode: Mode,
    pub interval_hours: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            interval_hours: 24,
        }
    }
}

#[derive(Deserialize)]
struct Bundle {
    format: u32,
    version: u64,
    #[serde(default)]
    revision: Option<NonZeroU64>,
    files: BTreeMap<String, String>,
    /// Framework folders by relative path, e.g. `nextjs/info/info.yml`. An
    /// engine that predates the field ignores it and keeps the general rules.
    #[serde(default)]
    frameworks: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BundleVersion {
    major: u64,
    revision: Option<NonZeroU64>,
}

impl fmt::Display for BundleVersion {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.major)?;
        if let Some(revision) = self.revision {
            write!(out, ".{revision}")?;
        }
        Ok(())
    }
}

impl FromStr for BundleVersion {
    type Err = Failure;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (major, revision) = value
            .split_once('.')
            .map_or((value, None), |(major, revision)| (major, Some(revision)));
        let version = Self {
            major: major.parse()?,
            revision: revision.map(str::parse).transpose()?,
        };
        if version.to_string() != value || (version.major == 0 && version.revision.is_some()) {
            return Err("invalid rule bundle version".into());
        }
        Ok(version)
    }
}

impl Bundle {
    fn version(&self) -> BundleVersion {
        BundleVersion {
            major: self.version,
            revision: self.revision,
        }
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

impl Release {
    fn version(&self) -> Option<BundleVersion> {
        let version: BundleVersion = self.tag_name.strip_prefix('v')?.parse().ok()?;
        (!self.draft && version.major > 0 && self.prerelease == version.revision.is_some())
            .then_some(version)
    }
}

fn hot_rules_enabled() -> bool {
    std::env::var("WAF_HOT_RULES_SET_ENABLED")
        .is_ok_and(|value| value.trim().eq_ignore_ascii_case("true") || value.trim() == "1")
}

pub async fn run(target: &Path, from: Option<&Path>) -> Result<(), Failure> {
    let key = STANDARD.decode(PUBLIC_KEY)?;
    let bundle = match from {
        Some(dir) => verify(
            &fs::read(dir.join(BUNDLE))?,
            &fs::read(dir.join(SIGNATURE))?,
            &key,
        )?,
        None => fetch(&key, hot_rules_enabled()).await?,
    };
    // Turning off the hot channel must not replace an installed hot patch
    // with an older stable bundle.
    if from.is_none() && installed_version(target)?.is_some_and(|v| v > bundle.version()) {
        println!("installed rules are newer than the selected channel");
        return Ok(());
    }
    match install_bundle(target, bundle)? {
        Some(version) => println!("rules version {version} installed in {}", target.display()),
        None => println!("rules are up to date"),
    }
    Ok(())
}

/// Checks at startup and then every interval. A failure only logs: the rules
/// already loaded stay in use.
pub async fn watch(settings: Settings, target: PathBuf) {
    let mut timer = tokio::time::interval(Duration::from_secs(settings.interval_hours * 3600));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        timer.tick().await;
        if let Err(error) = check(settings.mode, &target).await {
            warn!(%error, "rule update check failed");
        }
    }
}

async fn check(mode: Mode, target: &Path) -> Result<(), Failure> {
    let bundle = fetch(&STANDARD.decode(PUBLIC_KEY)?, hot_rules_enabled()).await?;
    let available = bundle.version();
    let installed = installed_version(target)?;
    if installed.is_some_and(|current| available <= current) {
        return Ok(());
    }
    if mode == Mode::Auto {
        if let Some(version) = install_bundle(target, bundle)? {
            info!(%version, "rule update installed");
        }
    } else {
        info!(%available, ?installed, "a rule update is available");
    }
    Ok(())
}

async fn fetch(key: &[u8], hot: bool) -> Result<Bundle, Failure> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .user_agent("webxtra-waf")
        .build()?;
    let (base, expected) = if hot {
        let version = latest_hot_channel_version(&client).await?;
        (format!("{RELEASES}/download/v{version}"), Some(version))
    } else {
        (format!("{RELEASES}/latest/download"), None)
    };
    let data = download(&client, &format!("{base}/{BUNDLE}")).await?;
    let signature = download(&client, &format!("{base}/{SIGNATURE}")).await?;
    verify_download(&data, &signature, key, expected)
}

async fn latest_hot_channel_version(client: &reqwest::Client) -> Result<BundleVersion, Failure> {
    let latest: Release =
        serde_json::from_slice(&download(client, &format!("{RELEASE_API}/latest")).await?)?;
    let stable = latest
        .version()
        .filter(|version| version.revision.is_none())
        .ok_or("latest stable rule release has an invalid tag")?;
    let mut newest = stable;
    for page in 1.. {
        let url = format!("{RELEASE_API}?per_page=100&page={page}");
        let releases: Vec<Release> = serde_json::from_slice(&download(client, &url).await?)?;
        newest = newest.max(newest_hot_revision(stable, &releases));
        if releases.len() < 100 {
            break;
        }
    }
    Ok(newest)
}

fn newest_hot_revision(stable: BundleVersion, releases: &[Release]) -> BundleVersion {
    releases
        .iter()
        .filter_map(Release::version)
        .filter(|version| version.major == stable.major && version.revision.is_some())
        .max()
        .unwrap_or(stable)
}

fn verify_download(
    data: &[u8],
    signature: &[u8],
    key: &[u8],
    expected: Option<BundleVersion>,
) -> Result<Bundle, Failure> {
    let bundle = verify(data, signature, key)?;
    let version = bundle.version();
    if let Some(expected) = expected {
        if version != expected {
            return Err(format!("release v{expected} contains signed rules {version}").into());
        }
    } else if version.revision.is_some() {
        return Err("stable rule channel returned a hot bundle".into());
    }
    Ok(bundle)
}

async fn download(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, Failure> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BUNDLE_BYTES {
            return Err("rule release download is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn verify(data: &[u8], signature: &[u8], key: &[u8]) -> Result<Bundle, Failure> {
    if data.len() > MAX_BUNDLE_BYTES {
        return Err("bundle is too large".into());
    }
    UnparsedPublicKey::new(&ED25519, key)
        .verify(data, signature)
        .map_err(|_| "bundle signature is not valid")?;
    let bundle: Bundle = serde_json::from_slice(data)?;
    match (bundle.format, bundle.revision) {
        (STABLE_FORMAT, None) => {}
        (HOT_FORMAT, Some(_)) if bundle.version > 0 => {}
        (STABLE_FORMAT | HOT_FORMAT, _) => return Err("invalid rule bundle revision".into()),
        _ => return Err(format!("bundle format {} needs a newer engine", bundle.format).into()),
    }
    Ok(bundle)
}

fn installed_version(target: &Path) -> Result<Option<BundleVersion>, Failure> {
    match fs::read_to_string(target.join(VERSION_FILE)) {
        Ok(text) => Ok(Some(text.trim().parse()?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Returns the version written, or `None` when it is already installed.
/// Nothing changes on disk unless every check passes.
fn install_bundle(target: &Path, bundle: Bundle) -> Result<Option<BundleVersion>, Failure> {
    let version = bundle.version();
    let installed = installed_version(target)?;
    match installed {
        Some(current) if version == current => return Ok(None),
        Some(current) if version < current => {
            return Err(
                format!("bundle version {version} is older than the installed {current}").into(),
            );
        }
        // Never take over a directory that holds somebody's own rules.
        None if !yaml_files(target)?.is_empty() => {
            return Err(format!(
                "{} already holds rule files; choose an empty directory",
                target.display()
            )
            .into());
        }
        _ => {}
    }
    let mut files = Files::new();
    for (name, content) in &bundle.files {
        let plain = name.strip_suffix(".yaml").is_some_and(|stem| {
            !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        });
        if !plain {
            return Err(format!("bundle holds an unexpected file name {name:?}").into());
        }
        files.push((target.join(name), content.clone().into_bytes()));
    }
    if files.is_empty() {
        return Err("bundle holds no rule files".into());
    }
    let mut rule_set = RuleSet::default();
    rule_set.extend(&files, &mut HashMap::new(), false)?;
    let staged = stage_frameworks(target, &bundle.frameworks, &rule_set)?;

    fs::create_dir_all(target)?;
    match staged {
        Some(staged) => swap_frameworks(target, &staged)?,
        // The bundle is the whole set: framework rules it no longer carries go.
        None => {
            let _ = fs::remove_dir_all(target.join(FRAMEWORKS));
        }
    }
    for (path, content) in &files {
        fs::write(path.with_extension("yaml.new"), content)?;
    }
    for (path, _) in &files {
        fs::rename(path.with_extension("yaml.new"), path)?;
    }
    for name in yaml_files(target)? {
        if !bundle.files.contains_key(&name) {
            fs::remove_file(target.join(name))?;
        }
    }
    fs::write(target.join(VERSION_FILE), format!("{version}\n"))?;
    Ok(Some(version))
}

#[cfg(test)]
fn install(
    target: &Path,
    data: &[u8],
    signature: &[u8],
    key: &[u8],
) -> Result<Option<BundleVersion>, Failure> {
    install_bundle(target, verify(data, signature, key)?)
}

/// A framework file the bundle may carry: `<name>/info/info.yml`,
/// `<name>/advisories.json` or `<name>/playbooks/<id>/<file>.wxs`, with plain
/// names only, so nothing can leave the folder.
fn framework_path_ok(path: &str) -> bool {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let parts: Vec<&str> = path.split('/').collect();
    if !parts.iter().all(|part| plain(part)) {
        return false;
    }
    match parts.as_slice() {
        [_, "info", "info.yml"] | [_, "advisories.json"] => true,
        [_, "playbooks", _, file] => file.ends_with(".wxs"),
        _ => false,
    }
}

/// Writes the bundle's framework files to a staging folder and loads them as
/// the engine would. `None` when the bundle carries none.
fn stage_frameworks(
    target: &Path,
    files: &BTreeMap<String, String>,
    rules: &RuleSet,
) -> Result<Option<PathBuf>, Failure> {
    if files.is_empty() {
        return Ok(None);
    }
    if let Some(path) = files.keys().find(|path| !framework_path_ok(path)) {
        return Err(format!("bundle holds an unexpected framework file {path:?}").into());
    }
    let staged = target.join(format!("{FRAMEWORKS}.new"));
    let _ = fs::remove_dir_all(&staged);
    let result = (|| -> Result<(), Failure> {
        for (path, content) in files {
            let file = staged.join(path);
            fs::create_dir_all(file.parent().ok_or("framework file has no folder")?)?;
            fs::write(file, content)?;
        }
        let catalog = waf::frameworks::Catalog::load(&staged)?;
        let known: std::collections::HashSet<String> =
            rules.request_rule_names().map(str::to_owned).collect();
        waf::playbook::load_sources(None, &catalog.playbook_dirs(), Some(&known))?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(Some(staged)),
        Err(error) => {
            let _ = fs::remove_dir_all(&staged);
            Err(format!("framework rules: {error}").into())
        }
    }
}

/// Puts the staged folder in place of the installed one.
fn swap_frameworks(target: &Path, staged: &Path) -> std::io::Result<()> {
    let live = target.join(FRAMEWORKS);
    let old = target.join(format!("{FRAMEWORKS}.old"));
    let _ = fs::remove_dir_all(&old);
    if live.exists() {
        fs::rename(&live, &old)?;
    }
    if let Err(error) = fs::rename(staged, &live) {
        if old.exists() {
            let _ = fs::rename(&old, &live);
        }
        return Err(error);
    }
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

fn yaml_files(dir: &Path) -> std::io::Result<Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".yaml") || lower.ends_with(".yml") {
            names.push(name);
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    use super::*;

    fn key() -> Ed25519KeyPair {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap()
    }

    fn bundle(version: u64, file: &str, pattern: &str) -> Vec<u8> {
        let rules = format!(
            "version: 1\nkind: request\npatterns:\n  - {{name: a, category: xss, pattern: '{pattern}'}}\n"
        );
        serde_json::to_vec(&serde_json::json!({
            "format": 1, "version": version, "files": {file: rules}
        }))
        .unwrap()
    }

    fn version(value: &str) -> BundleVersion {
        value.parse().unwrap()
    }

    #[test]
    fn selects_hot_updates_for_the_current_stable_release_in_numeric_order() {
        let stable = version("4");
        let release = |tag_name: &str, prerelease, draft| Release {
            tag_name: tag_name.to_owned(),
            draft,
            prerelease,
        };
        let entries = [
            release("v4.9", true, false),
            release("v4.103", true, false),
            release("v4.1000", true, true),
            release("v4.1001", false, false),
            release("v3.999", true, false),
            release("v5.999", true, false),
            release("v4.00", true, false),
            release("v4.100.1", true, false),
            release("v04.2000", true, false),
        ];
        assert_eq!(newest_hot_revision(stable, &entries), version("4.103"));
        assert_eq!(newest_hot_revision(stable, &[]), stable);
        assert!(version("4.103") > stable);
        assert!(version("5") > version("4.103"));
    }

    #[test]
    fn verifies_the_signed_hot_version_and_prevents_downgrades() {
        let root = std::env::temp_dir().join(format!("waf-hot-rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let key = key();
        let mut hot: serde_json::Value =
            serde_json::from_slice(&bundle(4, "request.yaml", "hot")).unwrap();
        hot["format"] = 2.into();
        hot["revision"] = 103.into();
        let data = serde_json::to_vec(&hot).unwrap();
        let signature = key.sign(&data);
        let public = key.public_key().as_ref();
        assert!(verify_download(&data, signature.as_ref(), public, None).is_err());
        assert!(
            verify_download(&data, signature.as_ref(), public, Some(version("4.102"))).is_err()
        );
        let verified =
            verify_download(&data, signature.as_ref(), public, Some(version("4.103"))).unwrap();
        assert_eq!(
            install_bundle(&root, verified).unwrap(),
            Some(version("4.103"))
        );
        assert_eq!(installed_version(&root).unwrap(), Some(version("4.103")));

        let stable = bundle(4, "request.yaml", "old");
        assert!(install(&root, &stable, key.sign(&stable).as_ref(), public).is_err());
        let stable = bundle(5, "request.yaml", "new");
        assert_eq!(
            install(&root, &stable, key.sign(&stable).as_ref(), public).unwrap(),
            Some(version("5"))
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_signed_newer_and_valid_bundles_are_installed() {
        let root = std::env::temp_dir().join(format!("waf-rules-update-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let key = key();
        let apply = |data: &[u8]| {
            install(
                &root,
                data,
                key.sign(data).as_ref(),
                key.public_key().as_ref(),
            )
        };

        let second = bundle(2, "request.yaml", "one");
        let forged = self::key().sign(&second);
        assert!(install(&root, &second, forged.as_ref(), key.public_key().as_ref()).is_err());
        assert!(!root.exists());

        assert_eq!(apply(&second).unwrap(), Some(version("2")));
        assert_eq!(apply(&second).unwrap(), None);
        assert!(apply(&bundle(1, "request.yaml", "old")).is_err());
        assert!(apply(&bundle(3, "request.yaml", "(")).is_err());
        assert!(apply(&bundle(3, "../escape.yaml", "x")).is_err());
        let installed = fs::read_to_string(root.join("request.yaml")).unwrap();
        assert!(installed.contains("'one'"));

        assert_eq!(
            apply(&bundle(3, "other.yaml", "two")).unwrap(),
            Some(version("3"))
        );
        assert!(!root.join("request.yaml").exists());

        fs::remove_file(root.join(VERSION_FILE)).unwrap();
        assert!(apply(&bundle(4, "request.yaml", "x")).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    fn with_frameworks(version: u64, files: &[(&str, &str)]) -> Vec<u8> {
        let frameworks: BTreeMap<&str, &str> = files.iter().copied().collect();
        serde_json::to_vec(&serde_json::json!({
            "format": 1, "version": version,
            "files": {"request.yaml": "version: 1
kind: request
patterns:
  - {name: a, category: xss, pattern: 'one'}
"},
            "frameworks": frameworks,
        }))
        .unwrap()
    }

    const INFO: &str = "name: demo
package: {ecosystem: npm, name: demo}
detect:
  signals:
    - {in: request_path, prefix: /_demo/}
";
    const WXS: &str = "playbook demo_attack { mode block key ip
  stage hit { when path == \"/attack\" do deny } }";

    #[test]
    fn framework_rules_are_checked_and_replace_the_installed_set() {
        let root = std::env::temp_dir().join(format!("waf-rules-fw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let key = key();
        let apply = |data: &[u8]| {
            install(
                &root,
                data,
                key.sign(data).as_ref(),
                key.public_key().as_ref(),
            )
        };
        let good = [
            ("demo/info/info.yml", INFO),
            ("demo/playbooks/CVE-2026-1/attack.wxs", WXS),
        ];
        assert_eq!(
            apply(&with_frameworks(1, &good)).unwrap(),
            Some(version("1"))
        );
        assert!(
            root.join("frameworks/demo/playbooks/CVE-2026-1/attack.wxs")
                .exists()
        );
        assert!(!root.join("frameworks.new").exists());

        // Bad names and broken playbooks change nothing.
        for bad in [
            [("../escape/info/info.yml", INFO)],
            [("demo/playbooks/x/a.sh", WXS)],
            [("demo/playbooks/x/.hidden.wxs", WXS)],
            [("demo/info/info.yml", "name: [")],
        ] {
            assert!(apply(&with_frameworks(2, &bad)).is_err(), "{bad:?}");
        }
        assert!(
            apply(&with_frameworks(
                2,
                &[
                    ("demo/info/info.yml", INFO),
                    ("demo/playbooks/x/a.wxs", "playbook {")
                ]
            ))
            .is_err()
        );
        assert!(
            root.join("frameworks/demo/playbooks/CVE-2026-1/attack.wxs")
                .exists()
        );
        assert!(!root.join("frameworks.new").exists());
        assert_eq!(installed_version(&root).unwrap(), Some(version("1")));

        // A newer bundle replaces the set; one without frameworks removes it.
        let moved = [
            ("demo/info/info.yml", INFO),
            ("demo/playbooks/CVE-2026-2/attack.wxs", WXS),
        ];
        assert_eq!(
            apply(&with_frameworks(3, &moved)).unwrap(),
            Some(version("3"))
        );
        assert!(!root.join("frameworks/demo/playbooks/CVE-2026-1").exists());
        assert!(
            root.join("frameworks/demo/playbooks/CVE-2026-2/attack.wxs")
                .exists()
        );
        assert_eq!(
            apply(&bundle(4, "request.yaml", "one")).unwrap(),
            Some(version("4"))
        );
        assert!(!root.join("frameworks").exists());
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod real_bundle {
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    /// With WXS_BUNDLE (a bundle.json) and WXS_INSTALL_DIR set, signs the
    /// bundle with a throwaway key and installs it like a release.
    #[test]
    fn installs_a_real_bundle() {
        let (Ok(bundle), Ok(dir)) = (
            std::env::var("WXS_BUNDLE"),
            std::env::var("WXS_INSTALL_DIR"),
        ) else {
            return;
        };
        let data = std::fs::read(bundle).unwrap();
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let version = super::install(
            std::path::Path::new(&dir),
            &data,
            key.sign(&data).as_ref(),
            key.public_key().as_ref(),
        )
        .unwrap();
        let published: super::Bundle = serde_json::from_slice(&data).unwrap();
        assert_eq!(version, Some(published.version()));
    }
}
