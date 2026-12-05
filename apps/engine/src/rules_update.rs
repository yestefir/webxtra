//! Signed rule bundles: `waf --update-rules` and the `rule_updates` check.
//! Bundles go into a directory owned here, and the running engine picks the
//! files up through its normal rule reload.

use std::{
    collections::BTreeMap, collections::HashMap, error::Error, fs, path::Path, path::PathBuf,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};
use waf::rules::{Files, RuleSet};

const RELEASE: &str = "https://github.com/yestefir/webxtra-rules/releases/latest/download";
/// Public half of the key that signs releases of the rule repository.
const PUBLIC_KEY: &str = "l1YYX2yy58tjJ0n7EwVMu49FdJ19nPRRZQXKrMZavZA=";
const BUNDLE: &str = "bundle.json";
const SIGNATURE: &str = "bundle.json.sig";
/// Marks a directory as managed here and records what is installed.
const VERSION_FILE: &str = "bundle.version";
const MAX_BUNDLE_BYTES: usize = 4 << 20;
const FORMAT: u32 = 1;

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
    files: BTreeMap<String, String>,
}

pub async fn run(target: &Path, from: Option<&Path>) -> Result<(), Failure> {
    let (bundle, signature) = match from {
        Some(dir) => (fs::read(dir.join(BUNDLE))?, fs::read(dir.join(SIGNATURE))?),
        None => fetch().await?,
    };
    match install(target, &bundle, &signature, &STANDARD.decode(PUBLIC_KEY)?)? {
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
    let (data, signature) = fetch().await?;
    let key = STANDARD.decode(PUBLIC_KEY)?;
    if mode == Mode::Auto {
        if let Some(version) = install(target, &data, &signature, &key)? {
            info!(version, "rule update installed");
        }
        return Ok(());
    }
    let available = verify(&data, &signature, &key)?.version;
    let installed = installed_version(target)?;
    if installed.is_none_or(|current| available > current) {
        info!(available, ?installed, "a rule update is available");
    }
    Ok(())
}

async fn fetch() -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .user_agent("webxtra-waf")
        .build()?;
    Ok((
        download(&client, BUNDLE).await?,
        download(&client, SIGNATURE).await?,
    ))
}

async fn download(client: &reqwest::Client, name: &str) -> Result<Vec<u8>, Failure> {
    let mut response = client
        .get(format!("{RELEASE}/{name}"))
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BUNDLE_BYTES {
            return Err(format!("{name} is too large").into());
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
    if bundle.format != FORMAT {
        return Err(format!("bundle format {} needs a newer engine", bundle.format).into());
    }
    Ok(bundle)
}

fn installed_version(target: &Path) -> Result<Option<u64>, Failure> {
    match fs::read_to_string(target.join(VERSION_FILE)) {
        Ok(text) => Ok(Some(text.trim().parse()?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Returns the version written, or `None` when it is already installed.
/// Nothing changes on disk unless every check passes.
fn install(
    target: &Path,
    data: &[u8],
    signature: &[u8],
    key: &[u8],
) -> Result<Option<u64>, Failure> {
    let bundle = verify(data, signature, key)?;
    let installed = installed_version(target)?;
    match installed {
        Some(current) if bundle.version == current => return Ok(None),
        Some(current) if bundle.version < current => {
            return Err(format!(
                "bundle version {} is older than the installed {current}",
                bundle.version
            )
            .into());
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
    RuleSet::default().extend(&files, &mut HashMap::new(), false)?;

    fs::create_dir_all(target)?;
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
    fs::write(target.join(VERSION_FILE), format!("{}\n", bundle.version))?;
    Ok(Some(bundle.version))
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

        assert_eq!(apply(&second).unwrap(), Some(2));
        assert_eq!(apply(&second).unwrap(), None);
        assert!(apply(&bundle(1, "request.yaml", "old")).is_err());
        assert!(apply(&bundle(3, "request.yaml", "(")).is_err());
        assert!(apply(&bundle(3, "../escape.yaml", "x")).is_err());
        let installed = fs::read_to_string(root.join("request.yaml")).unwrap();
        assert!(installed.contains("'one'"));

        assert_eq!(apply(&bundle(3, "other.yaml", "two")).unwrap(), Some(3));
        assert!(!root.join("request.yaml").exists());

        fs::remove_file(root.join(VERSION_FILE)).unwrap();
        assert!(apply(&bundle(4, "request.yaml", "x")).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
