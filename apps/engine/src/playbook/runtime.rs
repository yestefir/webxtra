//! The per-visitor state machine behind the playbooks.
//!
//! A visitor gets a track the first time one of its requests completes a
//! stage that is allowed to start. Tracks and bans are bounded and expire.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    hash::{Hash, Hasher},
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use serde::Serialize;

use super::{
    ast::ActionKind,
    compile::{Field, KeyKind, Mode, Phase, Playbook, Program},
    eval::{Ctx, RequestInfo, eval},
};

const MAX_TAGS: usize = 16;
const MAX_HITS: usize = 512;
const PURGE_EVERY_MS: i64 = 5_000;
const EVICT_EVERY_MS: i64 = 1_000;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_tracks: usize,
    pub max_bans: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_tracks: 100_000,
            max_bans: 100_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Stage,
    Escalation,
    Log,
    Banned,
}

/// Something worth recording, whether or not it is enforced.
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub playbook: String,
    pub stage: String,
    pub kind: EventKind,
    pub category: String,
    pub severity: String,
    pub cve: Option<String>,
    pub message: String,
    pub score: i64,
    pub enforced: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub playbook: String,
    pub stage: String,
    pub category: String,
    /// False in monitor mode: the request would have been denied.
    pub enforced: bool,
    pub banned: bool,
}

impl Verdict {
    pub fn reason(&self) -> String {
        if self.banned {
            format!("{}:{}:banned", self.category, self.playbook)
        } else {
            format!("{}:{}:{}", self.category, self.playbook, self.stage)
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub deny: Option<Verdict>,
    pub challenge: bool,
    pub events: Vec<Event>,
}

impl Outcome {
    /// The verdict that stops the request, if there is one.
    pub fn enforced(&self) -> Option<&Verdict> {
        self.deny.as_ref().filter(|verdict| verdict.enforced)
    }

    fn merge(&mut self, other: Outcome) {
        if let Some(verdict) = other.deny
            && self
                .deny
                .as_ref()
                .is_none_or(|current| verdict.enforced && !current.enforced)
        {
            self.deny = Some(verdict);
        }
        self.challenge |= other.challenge;
        self.events.extend(other.events);
    }
}

#[derive(Default)]
struct StageState {
    done_at: Option<i64>,
    hits: VecDeque<(i64, u64)>,
    seq: u64,
}

struct Track {
    signature: u64,
    expires: i64,
    last_seen: i64,
    score: i64,
    stages: Vec<StageState>,
    escalated: Vec<bool>,
    tags: Vec<String>,
}

impl Track {
    fn new(playbook: &Playbook, now: i64) -> Self {
        Self {
            signature: playbook.signature,
            expires: now + playbook.window_ms,
            last_seen: now,
            score: 0,
            stages: playbook
                .stages
                .iter()
                .map(|_| StageState::default())
                .collect(),
            escalated: vec![false; playbook.escalations.len()],
            tags: Vec::new(),
        }
    }

    fn reset(&mut self, playbook: &Playbook, now: i64) {
        *self = Self::new(playbook, now);
    }
}

#[derive(Default)]
struct State {
    tracks: HashMap<(String, String), Track>,
    bans: HashMap<(String, String), i64>,
    last_purge: i64,
    last_evict: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlaybookStatus {
    pub name: String,
    pub title: String,
    pub mode: &'static str,
    pub enabled: bool,
    pub stages: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub digest: String,
    pub playbooks: Vec<PlaybookStatus>,
    pub tracks: usize,
    pub bans: usize,
    /// Visitors that could not be tracked because the state was full.
    pub dropped: u64,
}

pub struct Runtime {
    program: ArcSwap<Program>,
    state: Mutex<State>,
    limits: Limits,
    dropped: AtomicU64,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

impl Runtime {
    pub fn new(program: Program, limits: Limits) -> Arc<Self> {
        Arc::new(Self {
            program: ArcSwap::from_pointee(program),
            state: Mutex::default(),
            limits,
            dropped: AtomicU64::new(0),
        })
    }

    /// Activates a new program. State of unchanged playbooks is kept.
    pub fn replace(&self, program: Program) {
        self.program.store(Arc::new(program));
    }

    pub fn program(&self) -> Arc<Program> {
        self.program.load_full()
    }

    pub fn is_empty(&self) -> bool {
        self.program
            .load()
            .playbooks
            .iter()
            .all(|playbook| !playbook.enabled)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn status(&self) -> Status {
        let program = self.program.load();
        let state = self.lock();
        Status {
            digest: format!("{:016x}", program.digest),
            playbooks: program
                .playbooks
                .iter()
                .map(|playbook| PlaybookStatus {
                    name: playbook.name.clone(),
                    title: playbook.title.clone(),
                    mode: match playbook.mode {
                        Mode::Monitor => "monitor",
                        Mode::Block => "block",
                    },
                    enabled: playbook.enabled,
                    stages: playbook.stages.iter().map(|s| s.name.clone()).collect(),
                })
                .collect(),
            tracks: state.tracks.len(),
            bans: state.bans.len(),
            dropped: self.dropped.load(Relaxed),
        }
    }

    /// Lifts the bans of one address, for operators.
    pub fn unban(&self, ip: IpAddr) -> usize {
        let marker = ip_key(ip);
        let mut state = self.lock();
        let before = state.bans.len();
        state
            .bans
            .retain(|(_, key), _| key.split('|').next() != Some(marker.as_str()));
        before - state.bans.len()
    }

    pub fn session(self: &Arc<Self>, info: RequestInfo) -> Session {
        self.session_filtered(info, |_| true)
    }

    /// A session that follows only the playbooks `active` accepts.
    pub fn session_filtered(
        self: &Arc<Self>,
        info: RequestInfo,
        active: impl Fn(&Playbook) -> bool,
    ) -> Session {
        let program = self.program.load_full();
        let active = program.playbooks.iter().map(active).collect();
        let keys = program
            .playbooks
            .iter()
            .map(|playbook| key_of(playbook.key, &info))
            .collect();
        let hit = program
            .playbooks
            .iter()
            .map(|playbook| vec![false; playbook.stages.len()])
            .collect();
        Session {
            runtime: self.clone(),
            program,
            active,
            info,
            keys,
            hit,
            rules: Vec::new(),
            checked_bans: false,
        }
    }
}

fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => {
            let mut octets = ip.octets();
            octets[8..].fill(0);
            format!("{}/64", std::net::Ipv6Addr::from(octets))
        }
    }
}

fn key_of(kind: KeyKind, info: &RequestInfo) -> String {
    let ip = ip_key(info.ip);
    match kind {
        KeyKind::Ip => ip,
        KeyKind::IpUa => format!("{ip}|{}", info.user_agent),
        KeyKind::IpHost => format!("{ip}|{}", info.host),
    }
}

/// One request moving through the playbooks.
pub struct Session {
    runtime: Arc<Runtime>,
    program: Arc<Program>,
    /// Which playbooks of `program` this visitor's site runs.
    active: Vec<bool>,
    info: RequestInfo,
    keys: Vec<String>,
    hit: Vec<Vec<bool>>,
    rules: Vec<String>,
    checked_bans: bool,
}

impl Session {
    /// Request line and headers. Also tells whether the visitor is banned.
    pub fn head(&mut self) -> Outcome {
        self.head_at(now_ms())
    }

    /// One window of the request body. May be called repeatedly; a stage
    /// counts at most once per request.
    pub fn body(&mut self, window: &[u8]) -> Outcome {
        self.body_at(window, now_ms())
    }

    /// A built-in rule matched this request.
    pub fn rule(&mut self, name: &str) -> Outcome {
        self.rule_at(name, now_ms())
    }

    pub fn head_at(&mut self, now: i64) -> Outcome {
        let mut outcome = Outcome::default();
        if !self.checked_bans {
            self.checked_bans = true;
            outcome.merge(self.check_bans(now));
        }
        outcome.merge(self.run(Phase::Head, &[], now));
        outcome
    }

    pub fn body_at(&mut self, window: &[u8], now: i64) -> Outcome {
        self.info.body_len = self.info.body_len.max(window.len() as u64);
        self.run(Phase::Body, window, now)
    }

    pub fn rule_at(&mut self, name: &str, now: i64) -> Outcome {
        if !self.rules.iter().any(|known| known == name) {
            self.rules.push(name.to_owned());
        }
        self.run(Phase::Rule, &[], now)
    }

    fn check_bans(&self, now: i64) -> Outcome {
        let mut outcome = Outcome::default();
        let state = self.runtime.lock();
        if state.bans.is_empty() {
            return outcome;
        }
        for (index, playbook) in self.program.playbooks.iter().enumerate() {
            if !self.active[index] {
                continue;
            }
            let key = (playbook.name.clone(), self.keys[index].clone());
            if state.bans.get(&key).is_some_and(|until| *until > now) {
                outcome.deny = Some(Verdict {
                    playbook: playbook.name.clone(),
                    stage: String::new(),
                    category: playbook.category.clone(),
                    enforced: true,
                    banned: true,
                });
                break;
            }
        }
        outcome
    }

    fn run(&mut self, phase: Phase, body: &[u8], now: i64) -> Outcome {
        let mut outcome = Outcome::default();
        let program = self.program.clone();
        let text = match phase {
            Phase::Body => String::from_utf8_lossy(body),
            _ => Cow::Borrowed(""),
        };
        let ctx = Ctx::new(&self.info, text, &self.rules);
        for (index, playbook) in program.playbooks.iter().enumerate() {
            if !playbook.enabled || !self.active[index] {
                continue;
            }
            let matched: Vec<usize> = playbook
                .stages
                .iter()
                .enumerate()
                .filter(|(stage, def)| {
                    def.phase == phase && !self.hit[index][*stage] && eval(&def.when, &ctx)
                })
                .map(|(stage, _)| stage)
                .collect();
            if matched.is_empty() {
                continue;
            }
            let mut state = self.runtime.lock();
            let State {
                tracks,
                bans,
                last_purge,
                last_evict,
            } = &mut *state;
            if now - *last_purge >= PURGE_EVERY_MS {
                *last_purge = now;
                tracks.retain(|_, track| track.expires > now);
                bans.retain(|_, until| *until > now);
            }
            let key = (playbook.name.clone(), self.keys[index].clone());
            if !tracks.contains_key(&key) && tracks.len() >= self.runtime.limits.max_tracks {
                if now - *last_evict < EVICT_EVERY_MS {
                    self.runtime.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                *last_evict = now;
                tracks.retain(|_, track| track.expires > now);
                if tracks.len() >= self.runtime.limits.max_tracks {
                    let mut seen: Vec<i64> = tracks.values().map(|t| t.last_seen).collect();
                    seen.sort_unstable();
                    let cutoff = seen[(seen.len() / 16).min(seen.len() - 1)];
                    tracks.retain(|_, track| track.last_seen > cutoff);
                }
                if tracks.len() >= self.runtime.limits.max_tracks {
                    self.runtime.dropped.fetch_add(1, Relaxed);
                    continue;
                }
            }
            let track = tracks
                .entry(key.clone())
                .or_insert_with(|| Track::new(playbook, now));
            if track.signature != playbook.signature || track.expires <= now {
                track.reset(playbook, now);
            }
            track.last_seen = now;
            let mut progressed = false;
            for stage_index in matched {
                let stage = &playbook.stages[stage_index];
                if let Some(previous) = stage.after {
                    let Some(done) = track.stages[previous].done_at else {
                        continue;
                    };
                    if now - done > stage.within_ms.unwrap_or(playbook.window_ms) {
                        continue;
                    }
                }
                self.hit[index][stage_index] = true;
                let state = &mut track.stages[stage_index];
                if let Some(times) = &stage.times {
                    let horizon = times.within_ms.unwrap_or(playbook.window_ms);
                    while state.hits.front().is_some_and(|(at, _)| now - at > horizon) {
                        state.hits.pop_front();
                    }
                    state.seq += 1;
                    let tag = match &times.distinct {
                        Some(field) => hash_value(&ctx, field),
                        None => state.seq,
                    };
                    state.hits.push_back((now, tag));
                    if state.hits.len() > MAX_HITS {
                        state.hits.pop_front();
                    }
                    let distinct = state.hits.iter().map(|hit| hit.1).collect::<HashSet<_>>();
                    if distinct.len() < times.count {
                        continue;
                    }
                }
                let first = state.done_at.is_none();
                state.done_at = Some(now);
                if !first && !stage.repeat {
                    continue;
                }
                progressed = true;
                outcome.events.push(event(
                    playbook,
                    &stage.name,
                    EventKind::Stage,
                    format!("stage {} reached", stage.name),
                    track.score,
                ));
                apply(
                    playbook,
                    &stage.name,
                    &stage.actions,
                    track,
                    bans,
                    &key,
                    &self.runtime.limits,
                    now,
                    &mut outcome,
                );
            }
            if progressed {
                for (number, escalation) in playbook.escalations.iter().enumerate() {
                    if track.score >= escalation.score && !track.escalated[number] {
                        track.escalated[number] = true;
                        outcome.events.push(event(
                            playbook,
                            "escalate",
                            EventKind::Escalation,
                            format!("score reached {}", escalation.score),
                            track.score,
                        ));
                        apply(
                            playbook,
                            "escalate",
                            &escalation.actions,
                            track,
                            bans,
                            &key,
                            &self.runtime.limits,
                            now,
                            &mut outcome,
                        );
                    }
                }
            }
        }
        outcome
    }
}

fn hash_value(ctx: &Ctx<'_>, field: &Field) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ctx.value(field).as_deref().unwrap_or("").hash(&mut hasher);
    hasher.finish()
}

fn event(playbook: &Playbook, stage: &str, kind: EventKind, message: String, score: i64) -> Event {
    Event {
        playbook: playbook.name.clone(),
        stage: stage.to_owned(),
        kind,
        category: playbook.category.clone(),
        severity: playbook.severity.clone(),
        cve: playbook.cve.clone(),
        message,
        score,
        enforced: playbook.mode == Mode::Block,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply(
    playbook: &Playbook,
    stage: &str,
    actions: &[ActionKind],
    track: &mut Track,
    bans: &mut HashMap<(String, String), i64>,
    key: &(String, String),
    limits: &Limits,
    now: i64,
    outcome: &mut Outcome,
) {
    let enforced = playbook.mode == Mode::Block;
    let deny = |banned: bool, outcome: &mut Outcome| {
        let verdict = Verdict {
            playbook: playbook.name.clone(),
            stage: stage.to_owned(),
            category: playbook.category.clone(),
            enforced,
            banned,
        };
        if outcome
            .deny
            .as_ref()
            .is_none_or(|current| enforced && !current.enforced)
        {
            outcome.deny = Some(verdict);
        }
    };
    for action in actions {
        match action {
            ActionKind::Score(value) => {
                track.score = (track.score + value).clamp(-10_000, 10_000);
            }
            ActionKind::Tag(tag) => {
                if track.tags.len() < MAX_TAGS && !track.tags.contains(tag) {
                    track.tags.push(tag.clone());
                }
            }
            ActionKind::Log(message) => outcome.events.push(event(
                playbook,
                stage,
                EventKind::Log,
                message.clone(),
                track.score,
            )),
            ActionKind::Deny => deny(false, outcome),
            ActionKind::Block(millis) => {
                if enforced && (bans.len() < limits.max_bans || bans.contains_key(key)) {
                    bans.insert(key.clone(), now + *millis as i64);
                }
                outcome.events.push(event(
                    playbook,
                    stage,
                    EventKind::Banned,
                    format!("visitor blocked for {}s", millis / 1000),
                    track.score,
                ));
                deny(false, outcome);
            }
            ActionKind::Challenge => outcome.challenge |= enforced,
            ActionKind::Reset => {
                let tags = std::mem::take(&mut track.tags);
                track.reset(playbook, now);
                track.tags = tags;
            }
        }
    }
}
