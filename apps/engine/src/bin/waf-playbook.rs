//! Checks attack playbooks and replays a request against them.
//!
//! ```text
//! waf-playbook check <file.wxs | directory>
//! waf-playbook try <file.wxs | directory> <METHOD> <URI> [-H "name: value"]... [--body TEXT] [--ip ADDR]
//! ```
//!
//! `try` sends the request as one visitor through every stage in the script
//! and prints what the playbooks would do. Repeat `try` steps in one run with
//! `--then` to follow a chain: `... --then POST /b --body "..."`.

use std::{path::Path, process::ExitCode};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use waf::playbook::{self, Limits, RequestInfo, Runtime};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(command), Some(path)) = (args.next(), args.next()) else {
        eprintln!("usage: waf-playbook check <path> | try <path> <METHOD> <URI> [options]");
        return ExitCode::from(2);
    };
    let program = match load(Path::new(&path)) {
        Ok(program) => program,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };
    match command.as_str() {
        "check" => {
            for playbook in &program.playbooks {
                println!(
                    "{} [{}] mode={:?} severity={} stages={}",
                    playbook.name,
                    playbook.category,
                    playbook.mode,
                    playbook.severity,
                    playbook
                        .stages
                        .iter()
                        .map(|stage| stage.name.as_str())
                        .collect::<Vec<_>>()
                        .join(" > ")
                );
            }
            println!("ok: {} playbook(s)", program.playbooks.len());
            ExitCode::SUCCESS
        }
        "try" => replay(program, args.collect()),
        other => {
            eprintln!("unknown command `{other}`");
            ExitCode::from(2)
        }
    }
}

fn load(path: &Path) -> Result<playbook::Program, String> {
    if path.is_dir() {
        return playbook::load_dir(path, None).map_err(|error| error.to_string());
    }
    let source =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    playbook::compile(&source, None).map_err(|mut error| {
        error.file = Some(path.display().to_string());
        error.to_string()
    })
}

struct Step {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

fn replay(program: playbook::Program, args: Vec<String>) -> ExitCode {
    let mut ip = "203.0.113.10".to_owned();
    let mut steps: Vec<Step> = Vec::new();
    let mut words = args.into_iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--ip" => ip = words.next().unwrap_or_default(),
            "--then" => {}
            "-H" => {
                let header = words.next().unwrap_or_default();
                if let (Some(step), Some((name, value))) =
                    (steps.last_mut(), header.split_once(':'))
                {
                    step.headers
                        .push((name.trim().to_owned(), value.trim().to_owned()));
                }
            }
            "--body" => {
                if let Some(step) = steps.last_mut() {
                    step.body = words.next();
                }
            }
            _ => {
                let uri = words.next().unwrap_or_default();
                steps.push(Step {
                    method: word,
                    uri,
                    headers: Vec::new(),
                    body: None,
                });
            }
        }
    }
    let Ok(ip) = ip.parse() else {
        eprintln!("--ip is not an address");
        return ExitCode::from(2);
    };
    let runtime = Runtime::new(program, Limits::default());
    let mut denied = false;
    for (index, step) in steps.iter().enumerate() {
        let (Ok(method), Ok(uri)) = (step.method.parse::<Method>(), step.uri.parse::<Uri>()) else {
            eprintln!("step {}: bad method or URI", index + 1);
            return ExitCode::from(2);
        };
        let mut headers = HeaderMap::new();
        for (name, value) in &step.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.append(name, value);
            }
        }
        let mut session = runtime.session(RequestInfo::from_http(ip, &method, &uri, &headers));
        println!("step {}: {} {}", index + 1, step.method, step.uri);
        let mut outcomes = vec![session.head()];
        if let Some(body) = &step.body {
            outcomes.push(session.body(body.as_bytes()));
        }
        for outcome in outcomes {
            for event in &outcome.events {
                println!(
                    "  {:?} {}:{} score={} {}{}",
                    event.kind,
                    event.playbook,
                    event.stage,
                    event.score,
                    event.message,
                    if event.enforced { "" } else { " (monitor)" }
                );
            }
            if let Some(verdict) = &outcome.deny {
                let action = if verdict.enforced {
                    "DENY"
                } else {
                    "would deny (monitor)"
                };
                println!("  => {action}: {}", verdict.reason());
                denied |= verdict.enforced;
            }
        }
    }
    if denied {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
