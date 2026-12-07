//! Validation of a parsed script and its translation into a runnable program.

use std::{
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
    net::IpAddr,
};

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};

use super::{Error, ast::*};

pub const MAX_PLAYBOOKS: usize = 64;
pub const MAX_STAGES: usize = 32;
pub const MAX_TIMES: i64 = 256;
pub const MAX_PATTERN_BYTES: usize = 4096;
pub const MIN_WINDOW_MS: u64 = 10_000;
pub const MAX_WINDOW_MS: u64 = 7 * 86_400_000;
pub const MAX_BLOCK_MS: u64 = 30 * 86_400_000;
const REGEX_SIZE_LIMIT: usize = 10 << 20;
const REGEX_NEST_LIMIT: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Matches are reported; nothing is denied.
    Monitor,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Ip,
    IpUa,
    IpHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Head,
    Body,
    Rule,
}

#[derive(Debug)]
pub struct Program {
    pub playbooks: Vec<Playbook>,
    pub digest: u64,
}

#[derive(Debug)]
pub struct Playbook {
    pub name: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub severity: String,
    pub cve: Option<String>,
    /// The framework whose folder the playbook was loaded from.
    pub framework: Option<String>,
    /// The folder it sat in: a CVE or advisory id.
    pub advisory: Option<String>,
    pub mode: Mode,
    pub key: KeyKind,
    pub window_ms: i64,
    pub enabled: bool,
    pub stages: Vec<Stage>,
    pub escalations: Vec<Escalation>,
    /// Changes whenever the stage layout changes, so stale state is dropped.
    pub signature: u64,
}

#[derive(Debug)]
pub struct Stage {
    pub name: String,
    pub after: Option<usize>,
    pub within_ms: Option<i64>,
    pub when: Cexpr,
    pub phase: Phase,
    pub times: Option<Times>,
    pub repeat: bool,
    pub actions: Vec<ActionKind>,
}

#[derive(Debug)]
pub struct Times {
    pub count: usize,
    pub distinct: Option<Field>,
    pub within_ms: Option<i64>,
}

#[derive(Debug)]
pub struct Escalation {
    pub score: i64,
    pub actions: Vec<ActionKind>,
}

#[derive(Debug)]
pub enum Cexpr {
    Or(Vec<Cexpr>),
    And(Vec<Cexpr>),
    Not(Box<Cexpr>),
    Cond(Ccond),
}

#[derive(Debug)]
pub struct Ccond {
    pub field: Field,
    pub test: Ctest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    Method,
    Path,
    Query,
    Body,
    BodyLen,
    ContentType,
    UserAgent,
    Ip,
    Host,
    Header(String),
    Rule,
}

#[derive(Debug)]
pub enum Ctest {
    Exists,
    /// Case-insensitive text comparisons; the operand is stored lowercase.
    Text(TextOp, String),
    TextIn(Vec<String>),
    Regex(Regex, bool),
    Num(CmpOp, i64),
    NumIn(Vec<i64>),
    Cidr(Vec<IpNet>),
    Rule(Vec<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextOp {
    Eq,
    Ne,
    Contains,
    StartsWith,
    EndsWith,
}

pub fn compile(script: Script, known_rules: Option<&HashSet<String>>) -> Result<Program, Error> {
    if script.playbooks.len() > MAX_PLAYBOOKS {
        return Err(Error::general(format!(
            "at most {MAX_PLAYBOOKS} playbooks are allowed"
        )));
    }
    let mut names = HashSet::new();
    let mut playbooks = Vec::new();
    for def in script.playbooks {
        if !names.insert(def.name.clone()) {
            return Err(Error::at(
                def.pos.line,
                def.pos.col,
                format!("playbook `{}` is defined twice", def.name),
            ));
        }
        playbooks.push(playbook(def, known_rules)?);
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for item in &playbooks {
        item.name.hash(&mut hasher);
        item.signature.hash(&mut hasher);
    }
    Ok(Program {
        playbooks,
        digest: hasher.finish(),
    })
}

fn playbook(def: PlaybookDef, known_rules: Option<&HashSet<String>>) -> Result<Playbook, Error> {
    let mut seen = HashSet::new();
    let mut result = Playbook {
        name: def.name.clone(),
        title: def.name.clone(),
        description: String::new(),
        category: "playbook".into(),
        severity: "medium".into(),
        cve: None,
        framework: None,
        advisory: None,
        mode: Mode::Monitor,
        key: KeyKind::Ip,
        window_ms: 15 * 60_000,
        enabled: true,
        stages: Vec::new(),
        escalations: Vec::new(),
        signature: 0,
    };
    for setting in def.settings {
        let at = |message: String| Error::at(setting.pos.line, setting.pos.col, message);
        if !seen.insert(setting.key.clone()) {
            return Err(at(format!("`{}` is set twice", setting.key)));
        }
        match (setting.key.as_str(), &setting.value) {
            ("title", Lit::Str(text)) => result.title = bounded(text, 160, &at)?,
            ("description", Lit::Str(text)) => result.description = bounded(text, 1024, &at)?,
            ("cve", Lit::Str(text)) => result.cve = Some(bounded(text, 64, &at)?),
            ("category", Lit::Word(word)) => {
                if !word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                {
                    return Err(at(
                        "category must be lowercase letters, digits or `_`".into()
                    ));
                }
                result.category = word.clone();
            }
            ("severity", Lit::Word(word)) => {
                if !["low", "medium", "high", "critical"].contains(&word.as_str()) {
                    return Err(at("severity must be low, medium, high or critical".into()));
                }
                result.severity = word.clone();
            }
            ("mode", Lit::Word(word)) => {
                result.mode = match word.as_str() {
                    "monitor" => Mode::Monitor,
                    "block" => Mode::Block,
                    _ => return Err(at("mode must be monitor or block".into())),
                }
            }
            ("key", Lit::Word(word)) => {
                result.key = match word.as_str() {
                    "ip" => KeyKind::Ip,
                    "ip+ua" => KeyKind::IpUa,
                    "ip+host" => KeyKind::IpHost,
                    _ => return Err(at("key must be ip, ip+ua or ip+host".into())),
                }
            }
            ("window", Lit::Duration(millis)) => {
                if !(MIN_WINDOW_MS..=MAX_WINDOW_MS).contains(millis) {
                    return Err(at("window must be between 10s and 7d".into()));
                }
                result.window_ms = *millis as i64;
            }
            ("enabled", Lit::Word(word)) => {
                result.enabled = match word.as_str() {
                    "true" | "yes" | "on" => true,
                    "false" | "no" | "off" => false,
                    _ => return Err(at("enabled must be true or false".into())),
                }
            }
            (
                "title" | "description" | "cve" | "category" | "severity" | "mode" | "key"
                | "window" | "enabled",
                _,
            ) => return Err(at(format!("`{}` has the wrong kind of value", setting.key))),
            (other, _) => return Err(at(format!("unknown setting `{other}`"))),
        }
    }
    if def.stages.is_empty() {
        return Err(Error::at(
            def.pos.line,
            def.pos.col,
            format!("playbook `{}` has no stage", def.name),
        ));
    }
    if def.stages.len() > MAX_STAGES {
        return Err(Error::at(
            def.pos.line,
            def.pos.col,
            format!("at most {MAX_STAGES} stages per playbook"),
        ));
    }
    let mut index: HashMap<String, usize> = HashMap::new();
    for stage_def in def.stages {
        let at = |message: String| Error::at(stage_def.pos.line, stage_def.pos.col, message);
        if index.contains_key(&stage_def.name) {
            return Err(at(format!("stage `{}` is defined twice", stage_def.name)));
        }
        let after = match &stage_def.after {
            None => None,
            Some((name, pos)) => Some(*index.get(name).ok_or_else(|| {
                Error::at(
                    pos.line,
                    pos.col,
                    format!("`after {name}` must name a stage defined earlier in the playbook"),
                )
            })?),
        };
        if stage_def.within.is_some() && after.is_none() {
            return Err(at("`within` needs an `after`".into()));
        }
        let within_ms = stage_def.within.map(|value| value as i64);
        if let Some(value) = within_ms
            && value > result.window_ms
        {
            return Err(at("`within` exceeds the playbook window".into()));
        }
        let Some(when) = stage_def.when else {
            return Err(at(format!("stage `{}` has no `when`", stage_def.name)));
        };
        let mut uses = Uses::default();
        let when = expr(when, known_rules, &mut uses)?;
        if uses.body && uses.rule {
            return Err(at(
                "a stage cannot mix `body` conditions with `rule()` conditions".into(),
            ));
        }
        let phase = if uses.body {
            Phase::Body
        } else if uses.rule {
            Phase::Rule
        } else {
            Phase::Head
        };
        let times = match stage_def.times {
            None => None,
            Some(times) => {
                let at = |message: &str| Error::at(times.pos.line, times.pos.col, message);
                if !(1..=MAX_TIMES).contains(&times.count) {
                    return Err(at("`times` must be between 1 and 256"));
                }
                let distinct = match &times.distinct {
                    None => None,
                    Some((name, pos)) => {
                        let field = distinct_field(name).ok_or_else(|| {
                            Error::at(
                                pos.line,
                                pos.col,
                                format!(
                                    "cannot count distinct `{name}` \
                                     (use path, query, ip, user_agent, host or header(\"name\"))"
                                ),
                            )
                        })?;
                        Some(field)
                    }
                };
                if let Some(within) = times.within
                    && (within as i64) > result.window_ms
                {
                    return Err(at("`in` exceeds the playbook window"));
                }
                Some(Times {
                    count: times.count as usize,
                    distinct,
                    within_ms: times.within.map(|value| value as i64),
                })
            }
        };
        let actions = actions(stage_def.actions)?;
        index.insert(stage_def.name.clone(), result.stages.len());
        result.stages.push(Stage {
            name: stage_def.name,
            after,
            within_ms,
            when,
            phase,
            times,
            repeat: stage_def.repeat,
            actions,
        });
    }
    let mut thresholds = HashSet::new();
    for escalation in def.escalations {
        if escalation.score < 1 {
            return Err(Error::at(
                escalation.pos.line,
                escalation.pos.col,
                "`escalate at` needs a score of at least 1",
            ));
        }
        if !thresholds.insert(escalation.score) {
            return Err(Error::at(
                escalation.pos.line,
                escalation.pos.col,
                format!("`escalate at {}` appears twice", escalation.score),
            ));
        }
        result.escalations.push(Escalation {
            score: escalation.score,
            actions: actions(escalation.actions)?,
        });
    }
    result.escalations.sort_by_key(|item| item.score);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for stage in &result.stages {
        stage.name.hash(&mut hasher);
        stage.after.hash(&mut hasher);
    }
    result.escalations.len().hash(&mut hasher);
    result.signature = hasher.finish();
    Ok(result)
}

fn bounded(text: &str, limit: usize, at: &impl Fn(String) -> Error) -> Result<String, Error> {
    if text.len() > limit {
        return Err(at(format!("text is longer than {limit} bytes")));
    }
    Ok(text.to_owned())
}

fn distinct_field(name: &str) -> Option<Field> {
    match name {
        "path" => Some(Field::Path),
        "query" => Some(Field::Query),
        "ip" => Some(Field::Ip),
        "user_agent" => Some(Field::UserAgent),
        "host" => Some(Field::Host),
        "method" => Some(Field::Method),
        _ => name
            .strip_prefix("header(")
            .and_then(|rest| rest.strip_suffix(')'))
            .map(|header| Field::Header(header.to_ascii_lowercase())),
    }
}

fn actions(defs: Vec<ActionDef>) -> Result<Vec<ActionKind>, Error> {
    let mut result = Vec::new();
    for def in defs {
        match &def.kind {
            ActionKind::Score(value) if value.abs() > 1000 => {
                return Err(Error::at(
                    def.pos.line,
                    def.pos.col,
                    "score must be between -1000 and 1000",
                ));
            }
            ActionKind::Block(millis) if !(1_000..=MAX_BLOCK_MS).contains(millis) => {
                return Err(Error::at(
                    def.pos.line,
                    def.pos.col,
                    "block must last between 1s and 30d",
                ));
            }
            ActionKind::Tag(text) | ActionKind::Log(text) if text.len() > 128 => {
                return Err(Error::at(
                    def.pos.line,
                    def.pos.col,
                    "text is longer than 128 bytes",
                ));
            }
            _ => {}
        }
        result.push(def.kind);
    }
    Ok(result)
}

#[derive(Default)]
struct Uses {
    body: bool,
    rule: bool,
}

fn expr(
    node: Expr,
    known_rules: Option<&HashSet<String>>,
    uses: &mut Uses,
) -> Result<Cexpr, Error> {
    Ok(match node {
        Expr::Or(parts) => Cexpr::Or(
            parts
                .into_iter()
                .map(|part| expr(part, known_rules, uses))
                .collect::<Result<_, _>>()?,
        ),
        Expr::And(parts) => Cexpr::And(
            parts
                .into_iter()
                .map(|part| expr(part, known_rules, uses))
                .collect::<Result<_, _>>()?,
        ),
        Expr::Not(inner) => Cexpr::Not(Box::new(expr(*inner, known_rules, uses)?)),
        Expr::Cond(cond) => Cexpr::Cond(condition(cond, known_rules, uses)?),
    })
}

fn condition(
    cond: Cond,
    known_rules: Option<&HashSet<String>>,
    uses: &mut Uses,
) -> Result<Ccond, Error> {
    let at = |message: String| Error::at(cond.pos.line, cond.pos.col, message);
    let field = match (cond.field.name.as_str(), &cond.field.arg) {
        ("method", None) => Field::Method,
        ("path", None) => Field::Path,
        ("query", None) => Field::Query,
        ("body", None) => Field::Body,
        ("body_len", None) => Field::BodyLen,
        ("content_type", None) => Field::ContentType,
        ("user_agent", None) => Field::UserAgent,
        ("ip", None) => Field::Ip,
        ("host", None) => Field::Host,
        ("rule", None) => Field::Rule,
        ("header", Some(name)) => {
            if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
                return Err(at("header name is not valid".into()));
            }
            Field::Header(name.to_ascii_lowercase())
        }
        ("header", None) => return Err(at("`header` needs a name: header(\"x-name\")".into())),
        (name, Some(_)) => return Err(at(format!("`{name}` takes no argument"))),
        (name, None) => {
            return Err(at(format!(
                "unknown field `{name}` (expected method, path, query, body, body_len, \
                 content_type, user_agent, ip, host, header(\"name\") or rule(\"name\"))"
            )));
        }
    };
    match field {
        Field::Body => uses.body = true,
        Field::Rule => uses.rule = true,
        _ => {}
    }
    let test = match cond.test {
        Test::Rule(names) => {
            if let Some(known) = known_rules {
                for name in &names {
                    if !known.contains(name) {
                        return Err(at(format!("unknown rule `{name}`")));
                    }
                }
            }
            Ctest::Rule(names)
        }
        Test::Exists => {
            if matches!(field, Field::BodyLen | Field::Ip) {
                return Err(at("`exists` does not apply to this field".into()));
            }
            Ctest::Exists
        }
        Test::Compare(op, lit) => compare(&field, op, lit, &at)?,
        Test::In(items) => match &field {
            Field::BodyLen => Ctest::NumIn(
                items
                    .into_iter()
                    .map(|item| match item {
                        Lit::Int(value) => Ok(value),
                        _ => Err(at("`in` list must hold numbers".into())),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            Field::Ip => Ctest::Cidr(
                items
                    .into_iter()
                    .map(|item| match item {
                        Lit::Str(text) => cidr(&text)
                            .ok_or_else(|| at(format!("`{text}` is not an IP address or network"))),
                        _ => Err(at("`in` list must hold strings".into())),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            _ => Ctest::TextIn(
                items
                    .into_iter()
                    .map(|item| match item {
                        Lit::Str(text) => Ok(text.to_ascii_lowercase()),
                        _ => Err(at("`in` list must hold strings".into())),
                    })
                    .collect::<Result<_, _>>()?,
            ),
        },
    };
    Ok(Ccond { field, test })
}

fn cidr(text: &str) -> Option<IpNet> {
    text.parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))
}

fn compare(
    field: &Field,
    op: CmpOp,
    lit: Lit,
    at: &impl Fn(String) -> Error,
) -> Result<Ctest, Error> {
    if *field == Field::BodyLen {
        let Lit::Int(value) = lit else {
            return Err(at("`body_len` is compared with a number".into()));
        };
        if matches!(
            op,
            CmpOp::Match | CmpOp::NoMatch | CmpOp::Contains | CmpOp::StartsWith | CmpOp::EndsWith
        ) {
            return Err(at("`body_len` only supports == != > >= < <=".into()));
        }
        return Ok(Ctest::Num(op, value));
    }
    if *field == Field::Ip {
        let Lit::Str(text) = lit else {
            return Err(at("`ip` is compared with a string".into()));
        };
        if op != CmpOp::Eq {
            return Err(at(
                "`ip` supports == and `in`; write `not ip == ...` for the opposite".into(),
            ));
        }
        let net =
            cidr(&text).ok_or_else(|| at(format!("`{text}` is not an IP address or network")))?;
        return Ok(Ctest::Cidr(vec![net]));
    }
    let Lit::Str(text) = lit else {
        return Err(at("this field is compared with a string".into()));
    };
    Ok(match op {
        CmpOp::Match | CmpOp::NoMatch => {
            if text.len() > MAX_PATTERN_BYTES {
                return Err(at(format!(
                    "pattern is longer than {MAX_PATTERN_BYTES} bytes"
                )));
            }
            let regex = RegexBuilder::new(&text)
                .size_limit(REGEX_SIZE_LIMIT)
                .nest_limit(REGEX_NEST_LIMIT)
                .build()
                .map_err(|error| at(format!("pattern does not compile: {error}")))?;
            Ctest::Regex(regex, op == CmpOp::NoMatch)
        }
        CmpOp::Eq => Ctest::Text(TextOp::Eq, text.to_ascii_lowercase()),
        CmpOp::Ne => Ctest::Text(TextOp::Ne, text.to_ascii_lowercase()),
        CmpOp::Contains => Ctest::Text(TextOp::Contains, text.to_ascii_lowercase()),
        CmpOp::StartsWith => Ctest::Text(TextOp::StartsWith, text.to_ascii_lowercase()),
        CmpOp::EndsWith => Ctest::Text(TextOp::EndsWith, text.to_ascii_lowercase()),
        CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le => {
            return Err(at("ordering comparisons only apply to `body_len`".into()));
        }
    })
}
