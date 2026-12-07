//! Playbooks: scripts that describe an attack as a sequence of steps.
//!
//! A playbook names the stages an attacker goes through, what each stage
//! looks like in a request and what to do when it is reached. The runtime
//! keeps one track per visitor and advances it as requests arrive. See
//! `docs/playbooks.md` for the language.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    hash::{Hash, Hasher},
    io,
    path::{Path, PathBuf},
};

mod ast;
mod compile;
mod eval;
mod lexer;
mod parser;
mod runtime;
#[cfg(test)]
mod tests;

pub use ast::ActionKind;
pub use compile::{Mode, Phase, Playbook, Program};
pub use eval::RequestInfo;
pub use runtime::{
    Event, EventKind, Limits, Outcome, PlaybookStatus, Runtime, Session, Status, Verdict, now_ms,
};

/// File extension of playbook scripts.
pub const EXTENSION: &str = "wxs";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub file: Option<String>,
    pub line: u32,
    pub col: u32,
    pub message: String,
}

impl Error {
    pub(crate) fn at(line: u32, col: u32, message: impl Into<String>) -> Self {
        Self {
            file: None,
            line,
            col,
            message: message.into(),
        }
    }

    pub fn general(message: impl Into<String>) -> Self {
        Self::at(0, 0, message)
    }

    fn in_file(mut self, file: &Path) -> Self {
        self.file = Some(file.display().to_string());
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{file}:")?;
        }
        if self.line > 0 {
            write!(f, "{}:{}: ", self.line, self.col)?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Parses and validates one script. `known_rules`, when given, is the set of
/// rule names `rule("...")` may refer to.
pub fn compile(source: &str, known_rules: Option<&HashSet<String>>) -> Result<Program, Error> {
    compile::compile(parser::parse(source)?, known_rules)
}

/// How deep below a playbook directory `*.wxs` files are looked for. The
/// rules repository keeps one folder per CVE: `playbooks/<id>/<name>.wxs`.
const MAX_DEPTH: usize = 4;

fn collect(directory: &Path, depth: usize, files: &mut Vec<PathBuf>) -> Result<(), Error> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound && depth == 0 => return Ok(()),
        Err(error) => {
            return Err(Error::general(format!(
                "cannot read {}: {error}",
                directory.display()
            )));
        }
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        // A link is not followed, so a folder cannot lead out of the tree.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && depth < MAX_DEPTH {
            collect(&path, depth + 1, files)?;
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == EXTENSION) {
            files.push(path);
        }
    }
    Ok(())
}

/// Loads every `*.wxs` file of a directory and its sub-folders as one program.
/// A missing directory is an empty program.
pub fn load_dir(directory: &Path, known_rules: Option<&HashSet<String>>) -> Result<Program, Error> {
    load_sources(Some(directory), &[], known_rules)
}

/// Loads one program from a plain directory and from framework trees.
///
/// A framework tree is `(framework name, playbooks directory)`. Its playbooks
/// are tagged with the framework, and with the folder they sit in when that is
/// a sub-folder (a CVE or advisory id); the engine uses the tags to leave out
/// playbooks of a framework a site does not run, or whose flaw the site's
/// version has fixed. Playbooks of the plain directory carry no tags.
pub fn load_sources(
    plain: Option<&Path>,
    trees: &[(String, PathBuf)],
    known_rules: Option<&HashSet<String>>,
) -> Result<Program, Error> {
    let mut script = ast::Script {
        playbooks: Vec::new(),
    };
    let mut tags: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    let sources = plain
        .map(|directory| (None, directory.to_path_buf()))
        .into_iter()
        .chain(
            trees
                .iter()
                .map(|(name, dir)| (Some(name.clone()), dir.clone())),
        );
    for (framework, directory) in sources {
        let mut files = Vec::new();
        collect(&directory, 0, &mut files)?;
        files.sort();
        for file in files {
            let source = fs::read_to_string(&file)
                .map_err(|error| Error::general(format!("{}: {error}", file.display())))?;
            let parsed = parser::parse(&source).map_err(|error| error.in_file(&file))?;
            // Compiled alone first so an error names the file it is in.
            compile::compile(parsed.clone(), known_rules).map_err(|error| error.in_file(&file))?;
            let advisory = framework.as_ref().and_then(|_| {
                let relative = file.strip_prefix(&directory).ok()?;
                let mut parts = relative.components();
                let first = parts.next()?;
                parts.next()?;
                Some(first.as_os_str().to_string_lossy().into_owned())
            });
            for def in &parsed.playbooks {
                tags.insert(def.name.clone(), (framework.clone(), advisory.clone()));
            }
            script.playbooks.extend(parsed.playbooks);
        }
    }
    let mut program = compile::compile(script, known_rules)?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    program.digest.hash(&mut hasher);
    for playbook in &mut program.playbooks {
        if let Some((framework, advisory)) = tags.remove(&playbook.name) {
            (&playbook.name, &framework, &advisory).hash(&mut hasher);
            playbook.framework = framework;
            playbook.advisory = advisory;
        }
    }
    program.digest = hasher.finish();
    Ok(program)
}

/// Puts a freshly loaded program in use when it differs from the current one.
pub fn apply(runtime: &Runtime, program: Program) {
    if program.digest != runtime.program().digest {
        runtime.replace(program);
    }
}

/// Loads the playbooks of `directory`. A script with an error is reported and
/// the program in use stays; progress of visitors is kept for playbooks whose
/// stages did not change.
pub fn reload(
    directory: &Path,
    runtime: &Runtime,
    known_rules: Option<&HashSet<String>>,
) -> Result<(), Error> {
    apply(runtime, load_dir(directory, known_rules)?);
    Ok(())
}

/// Runs `reload` on an interval until `stop` changes. Interval 0 means never.
pub async fn watch(
    seconds: u64,
    reload: impl Fn() -> Result<(), Error> + Send + 'static,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    if seconds == 0 {
        return;
    }
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(seconds));
    tick.tick().await;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Err(error) = reload() {
                    tracing::warn!(%error, "playbook reload failed; keeping the loaded playbooks");
                }
            }
            _ = stop.changed() => return,
        }
    }
}
