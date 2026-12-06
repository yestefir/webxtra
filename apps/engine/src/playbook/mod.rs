//! Playbooks: scripts that describe an attack as a sequence of steps.
//!
//! A playbook names the stages an attacker goes through, what each stage
//! looks like in a request and what to do when it is reached. The runtime
//! keeps one track per visitor and advances it as requests arrive. See
//! `docs/playbooks.md` for the language.

use std::{collections::HashSet, fmt, fs, io, path::Path};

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

    pub(crate) fn general(message: impl Into<String>) -> Self {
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

/// Loads every `*.wxs` file of a directory as one program. A missing
/// directory is an empty program.
pub fn load_dir(
    directory: &Path,
    known_rules: Option<&HashSet<String>>,
) -> Result<Program, Error> {
    let mut files = match fs::read_dir(directory) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == EXTENSION))
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(Error::general(format!(
                "cannot read {}: {error}",
                directory.display()
            )));
        }
    };
    files.sort();
    let mut script = ast::Script {
        playbooks: Vec::new(),
    };
    for file in files {
        let source = fs::read_to_string(&file)
            .map_err(|error| Error::general(format!("{}: {error}", file.display())))?;
        let parsed = parser::parse(&source).map_err(|error| error.in_file(&file))?;
        // Compiled alone first so an error names the file it is in.
        compile::compile(parsed.clone(), known_rules).map_err(|error| error.in_file(&file))?;
        script.playbooks.extend(parsed.playbooks);
    }
    compile::compile(script, known_rules)
}

/// Loads the playbooks of `directory`. A script with an error is reported and
/// the program in use stays; progress of visitors is kept for playbooks whose
/// stages did not change.
pub fn reload(
    directory: &Path,
    runtime: &Runtime,
    known_rules: Option<&HashSet<String>>,
) -> Result<(), Error> {
    let program = load_dir(directory, known_rules)?;
    if program.digest != runtime.program().digest {
        runtime.replace(program);
    }
    Ok(())
}

/// Reloads on an interval until `stop` changes. Interval 0 means never.
pub async fn watch(
    directory: std::path::PathBuf,
    runtime: std::sync::Arc<Runtime>,
    seconds: u64,
    known_rules: impl Fn() -> HashSet<String> + Send + 'static,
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
                if let Err(error) = reload(&directory, &runtime, Some(&known_rules())) {
                    tracing::warn!(%error, "playbook reload failed; keeping the loaded playbooks");
                }
            }
            _ = stop.changed() => return,
        }
    }
}
