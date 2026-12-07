use std::{net::IpAddr, path::PathBuf};

use http::{HeaderMap, HeaderValue};

use super::*;
use crate::playbook::{self, Limits, Runtime};

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("webxtra-frameworks-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const INFO: &str = r#"
name: demo
package: {ecosystem: npm, name: demo}
detect:
  threshold: 1
  signals:
    - {in: response_header, name: x-powered-by, match: "Demo"}
    - {in: request_path, prefix: /_demo/}
version:
  sources:
    - {in: response_header, name: x-powered-by, match: 'Demo ([0-9][0-9.]*)'}
    - {in: response_body, path_prefix: /_demo/, match: 'window\.demo=\{version:"([0-9][0-9.]*)"'}
"#;

const ADVISORIES: &str = r#"{"package":"demo","advisories":[
  {"id":"GHSA-aaaa-bbbb-cccc","cve":"CVE-2026-1","affected":[{"range":">= 2.0.0, < 2.4.0","fixed":"2.4.0"},{"range":"< 1.9.0","fixed":"1.9.0"}]},
  {"id":"GHSA-dddd-eeee-ffff","cve":null,"affected":[{"range":"< 3.0.0","fixed":"3.0.0","package":"other"}]}
]}"#;

const PLAYBOOK: &str = r#"playbook NAME { mode block key ip
  stage hit { when path == "/attack" do deny } }"#;

/// A frameworks directory with one framework and playbooks in CVE folders.
fn tree(name: &str) -> PathBuf {
    let root = scratch(name);
    let demo = root.join("demo");
    fs::create_dir_all(demo.join("info")).unwrap();
    fs::write(demo.join("info/info.yml"), INFO).unwrap();
    fs::write(demo.join("advisories.json"), ADVISORIES).unwrap();
    for (folder, playbook) in [
        ("CVE-2026-1", "demo_cve"),
        ("GHSA-dddd-eeee-ffff", "demo_other"),
        ("hardening", "demo_hardening"),
    ] {
        let dir = demo.join("playbooks").join(folder);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("p.wxs"), PLAYBOOK.replace("NAME", playbook)).unwrap();
    }
    root
}

fn runtime(root: &Path) -> (Arc<Registry>, Arc<Runtime>) {
    let catalog = Catalog::load(root).unwrap();
    let program = playbook::load_sources(None, &catalog.playbook_dirs(), None).unwrap();
    (
        Registry::new(catalog),
        Runtime::new(program, Limits::default()),
    )
}

fn request(path: &str) -> RequestInfo {
    RequestInfo::from_http(
        "10.0.0.1".parse::<IpAddr>().unwrap(),
        &http::Method::GET,
        &path.parse().unwrap(),
        &HeaderMap::new(),
    )
}

fn names(registry: &Registry, site: &str, runtime: &Arc<Runtime>) -> Vec<String> {
    let view = registry.view(site);
    let mut allowed: Vec<String> = runtime
        .program()
        .playbooks
        .iter()
        .filter(|playbook| view.allows(playbook))
        .map(|playbook| playbook.name.clone())
        .collect();
    allowed.sort();
    allowed
}

fn powered_by(value: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-powered-by", HeaderValue::from_static(value));
    headers
}

#[test]
fn versions_and_ranges_compare() {
    let range = Range::parse(">= 16.0.0, <= 16.4.4").unwrap();
    assert!(range.contains(&Version::parse("16.4.4").unwrap()));
    assert!(range.contains(&Version::parse("v16.0.0").unwrap()));
    assert!(!range.contains(&Version::parse("16.4.5").unwrap()));
    assert!(!range.contains(&Version::parse("15.9.9").unwrap()));
    // A pre-release comes before its release.
    assert!(
        Range::parse("< 1.0.0")
            .unwrap()
            .contains(&Version::parse("1.0.0-rc.1").unwrap())
    );
    assert!(Version::parse("16.4").is_some());
    assert!(Version::parse("next").is_none());
    assert!(Range::parse("~> 1.0").is_none());
}

#[test]
fn playbooks_load_from_cve_folders_and_carry_their_tags() {
    let root = tree("load");
    let (_, runtime) = runtime(&root);
    let program = runtime.program();
    let tag = |name: &str| {
        let playbook = program.playbooks.iter().find(|p| p.name == name).unwrap();
        (playbook.framework.clone(), playbook.advisory.clone())
    };
    assert_eq!(
        tag("demo_cve"),
        (Some("demo".into()), Some("CVE-2026-1".into()))
    );
    assert_eq!(
        tag("demo_hardening"),
        (Some("demo".into()), Some("hardening".into()))
    );
}

#[test]
fn everything_runs_while_a_site_is_unknown() {
    let root = tree("unknown");
    let (registry, runtime) = runtime(&root);
    assert_eq!(names(&registry, "shop", &runtime).len(), 3);
}

#[test]
fn a_fixed_version_leaves_out_the_playbook_of_a_fixed_advisory() {
    let root = tree("version");
    let (registry, runtime) = runtime(&root);
    registry.observe_response("shop", &powered_by("Demo 2.5.0"), true);
    // 2.5.0 is outside both ranges of CVE-2026-1: only the playbooks that name
    // no advisory range stay. `other` has a range of another package, which says
    // nothing about this one.
    assert_eq!(
        names(&registry, "shop", &runtime),
        ["demo_hardening", "demo_other"]
    );
    // Another site is not affected by what this one showed.
    assert_eq!(names(&registry, "blog", &runtime).len(), 3);
    registry.observe_response("old", &powered_by("Demo 2.1.0"), true);
    assert_eq!(names(&registry, "old", &runtime).len(), 3);
}

#[test]
fn signals_in_the_path_detect_the_framework_and_clean_pages_drop_it() {
    let root = tree("absent");
    let (registry, runtime) = runtime(&root);
    registry.observe_request("a", &request("/_demo/chunk.js"));
    for _ in 0..CLEAN_PAGES_BEFORE_ABSENT + 5 {
        registry.observe_response("a", &HeaderMap::new(), true);
    }
    assert_eq!(
        names(&registry, "a", &runtime).len(),
        3,
        "a detected framework stays"
    );
    for _ in 0..CLEAN_PAGES_BEFORE_ABSENT {
        registry.observe_response("b", &HeaderMap::new(), true);
    }
    assert!(
        names(&registry, "b", &runtime)
            .iter()
            .all(|n| !n.starts_with("demo"))
    );
    // A signal that shows up later brings the playbooks back.
    registry.observe_response("b", &powered_by("Demo"), true);
    assert_eq!(names(&registry, "b", &runtime).len(), 3);
}

#[test]
fn a_session_follows_only_what_the_site_runs() {
    let root = tree("session");
    let (registry, runtime) = runtime(&root);
    registry.observe_response("shop", &powered_by("Demo 2.5.0"), true);
    let view = registry.view("shop");
    let mut filtered = runtime.session_filtered(request("/attack"), |p| view.allows(p));
    let outcome = filtered.head_at(0);
    let verdict = outcome.enforced().expect("a playbook still denies");
    assert_ne!(verdict.playbook, "demo_cve");
}

#[test]
fn broken_info_is_reported() {
    let root = tree("broken");
    fs::write(
        root.join("demo/info/info.yml"),
        "name: demo\ndetect: {threshold: 3, signals: [{in: request_path, prefix: /a}]}",
    )
    .unwrap();
    assert!(Catalog::load(&root).unwrap_err().contains("threshold"));
    fs::write(root.join("demo/info/info.yml"), "name: other").unwrap();
    assert!(Catalog::load(&root).unwrap_err().contains("folder"));
}

#[test]
fn the_snapshot_reports_status_and_version_per_site() {
    let root = tree("snapshot");
    let (registry, _runtime) = runtime(&root);
    assert!(registry.snapshot().is_empty());
    registry.observe_response("shop", &powered_by("Demo 2.5.0"), true);
    for _ in 0..CLEAN_PAGES_BEFORE_ABSENT {
        registry.observe_response("blog", &HeaderMap::new(), true);
    }
    registry.observe_response("new", &HeaderMap::new(), true);
    let report = registry.snapshot();
    let sites: Vec<&str> = report.iter().map(|s| s.site.as_str()).collect();
    assert_eq!(sites, ["blog", "new", "shop"], "sorted by site");
    let status = |site: usize| {
        (
            report[site].frameworks[0].status,
            &report[site].frameworks[0].version,
        )
    };
    assert_eq!(status(0), ("absent", &None));
    assert_eq!(status(1), ("unknown", &None));
    assert_eq!(status(2), ("detected", &Some("2.5.0".to_owned())));
    assert_eq!(registry.framework_names(), ["demo"]);
}

#[test]
fn a_script_body_gives_the_version_and_is_read_only_while_needed() {
    let root = tree("body");
    let (registry, runtime) = runtime(&root);
    let path = "/_demo/chunk.js";
    // Pages are not read for a script signal; the script path is.
    assert!(!registry.wants_body("s", "/index", true));
    assert!(registry.wants_body("s", path, false));
    let mut tap = BodyTap::new(&registry, "s", path, false).expect("wanted");
    tap.feed(b"var a=1;window.demo={vers");
    assert_eq!(registry.snapshot().len(), 0, "nothing read yet");
    tap.feed(b"ion:\"2.5.0\",x:1}");
    let report = registry.snapshot();
    assert_eq!(report[0].frameworks[0].version.as_deref(), Some("2.5.0"));
    // Once the version is known the body is no longer worth reading.
    assert!(!registry.wants_body("s", path, false));
    assert!(BodyTap::new(&registry, "s", path, false).is_none());
    assert!(registry.wants_body("other", path, false), "per site");
    // A version read from a body filters playbooks like one from a header.
    assert!(!names(&registry, "s", &runtime).contains(&"demo_cve".to_owned()));
}
