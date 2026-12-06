//! The syntax tree the parser produces, before names and patterns are checked.

#[derive(Clone, Debug, PartialEq)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

#[derive(Clone, Debug)]
pub struct Script {
    pub playbooks: Vec<PlaybookDef>,
}

#[derive(Clone, Debug)]
pub struct PlaybookDef {
    pub name: String,
    pub pos: Pos,
    pub settings: Vec<Setting>,
    pub stages: Vec<StageDef>,
    pub escalations: Vec<EscalateDef>,
}

#[derive(Clone, Debug)]
pub struct Setting {
    pub key: String,
    pub pos: Pos,
    pub value: Lit,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Lit {
    Str(String),
    Int(i64),
    Duration(u64),
    Word(String),
    List(Vec<Lit>),
}

#[derive(Clone, Debug)]
pub struct StageDef {
    pub name: String,
    pub pos: Pos,
    pub after: Option<(String, Pos)>,
    pub within: Option<u64>,
    pub when: Option<Expr>,
    pub times: Option<TimesDef>,
    pub repeat: bool,
    pub actions: Vec<ActionDef>,
}

#[derive(Clone, Debug)]
pub struct TimesDef {
    pub count: i64,
    pub distinct: Option<(String, Pos)>,
    pub within: Option<u64>,
    pub pos: Pos,
}

#[derive(Clone, Debug)]
pub struct EscalateDef {
    pub score: i64,
    pub pos: Pos,
    pub actions: Vec<ActionDef>,
}

#[derive(Clone, Debug)]
pub struct ActionDef {
    pub pos: Pos,
    pub kind: ActionKind,
}

#[derive(Clone, Debug)]
pub enum ActionKind {
    Score(i64),
    Tag(String),
    Log(String),
    Deny,
    Block(u64),
    Challenge,
    Reset,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Or(Vec<Expr>),
    And(Vec<Expr>),
    Not(Box<Expr>),
    Cond(Cond),
}

#[derive(Clone, Debug)]
pub struct Cond {
    pub pos: Pos,
    pub field: FieldRef,
    pub test: Test,
}

#[derive(Clone, Debug)]
pub struct FieldRef {
    pub name: String,
    pub arg: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Test {
    Exists,
    Compare(CmpOp, Lit),
    In(Vec<Lit>),
    /// `rule("name", ...)`: one of the named rules matched.
    Rule(Vec<String>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CmpOp {
    Eq,
    Ne,
    Match,
    NoMatch,
    Contains,
    StartsWith,
    EndsWith,
    Gt,
    Ge,
    Lt,
    Le,
}
