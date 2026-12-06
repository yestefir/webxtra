//! Recursive descent parser for playbook scripts.

use super::{
    Error,
    ast::*,
    lexer::{Tok, Token, lex},
};

const ACTIONS: [&str; 7] = ["score", "tag", "log", "deny", "block", "challenge", "reset"];

pub fn parse(source: &str) -> Result<Script, Error> {
    let mut parser = Parser {
        tokens: lex(source)?,
        index: 0,
    };
    let mut playbooks = Vec::new();
    while !matches!(parser.peek(), Tok::Eof) {
        playbooks.push(parser.playbook()?);
    }
    Ok(Script { playbooks })
}

struct Parser {
    tokens: Vec<Token>,
    index: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.tokens[self.index].tok
    }

    fn pos(&self) -> Pos {
        let token = &self.tokens[self.index];
        Pos {
            line: token.line,
            col: token.col,
        }
    }

    fn next(&mut self) -> Tok {
        let tok = self.tokens[self.index].tok.clone();
        if self.index + 1 < self.tokens.len() {
            self.index += 1;
        }
        tok
    }

    fn fail<T>(&self, message: impl Into<String>) -> Result<T, Error> {
        let pos = self.pos();
        Err(Error::at(pos.line, pos.col, message))
    }

    fn describe(tok: &Tok) -> String {
        match tok {
            Tok::Ident(name) => format!("`{name}`"),
            Tok::Str(_) => "a string".into(),
            Tok::Int(_) => "a number".into(),
            Tok::Duration(_) => "a duration".into(),
            Tok::Eof => "the end of the file".into(),
            other => format!("{other:?}"),
        }
    }

    fn expect(&mut self, wanted: Tok) -> Result<(), Error> {
        if *self.peek() == wanted {
            self.next();
            Ok(())
        } else {
            self.fail(format!(
                "expected {wanted:?}, found {}",
                Self::describe(self.peek())
            ))
        }
    }

    fn word(&mut self) -> Result<(String, Pos), Error> {
        let pos = self.pos();
        match self.next() {
            Tok::Ident(name) => Ok((name, pos)),
            other => Err(Error::at(
                pos.line,
                pos.col,
                format!("expected a name, found {}", Self::describe(&other)),
            )),
        }
    }

    fn keyword(&mut self, wanted: &str) -> Result<(), Error> {
        let (name, pos) = self.word()?;
        if name == wanted {
            Ok(())
        } else {
            Err(Error::at(
                pos.line,
                pos.col,
                format!("expected `{wanted}`, found `{name}`"),
            ))
        }
    }

    fn is_word(&self, wanted: &str) -> bool {
        matches!(self.peek(), Tok::Ident(name) if name == wanted)
    }

    fn string(&mut self) -> Result<String, Error> {
        let pos = self.pos();
        match self.next() {
            Tok::Str(text) => Ok(text),
            other => Err(Error::at(
                pos.line,
                pos.col,
                format!("expected a string, found {}", Self::describe(&other)),
            )),
        }
    }

    fn duration(&mut self) -> Result<u64, Error> {
        let pos = self.pos();
        match self.next() {
            Tok::Duration(millis) => Ok(millis),
            other => Err(Error::at(
                pos.line,
                pos.col,
                format!(
                    "expected a duration such as 30s, 5m, 2h or 7d, found {}",
                    Self::describe(&other)
                ),
            )),
        }
    }

    fn integer(&mut self) -> Result<i64, Error> {
        let pos = self.pos();
        match self.next() {
            Tok::Int(value) => Ok(value),
            other => Err(Error::at(
                pos.line,
                pos.col,
                format!("expected a number, found {}", Self::describe(&other)),
            )),
        }
    }

    fn playbook(&mut self) -> Result<PlaybookDef, Error> {
        self.keyword("playbook")?;
        let (name, pos) = self.word()?;
        self.expect(Tok::LBrace)?;
        let mut playbook = PlaybookDef {
            name,
            pos,
            settings: Vec::new(),
            stages: Vec::new(),
            escalations: Vec::new(),
        };
        while !matches!(self.peek(), Tok::RBrace) {
            if matches!(self.peek(), Tok::Eof) {
                return self.fail("playbook is not closed with `}`");
            }
            if self.is_word("stage") {
                playbook.stages.push(self.stage()?);
            } else if self.is_word("escalate") {
                playbook.escalations.push(self.escalate()?);
            } else {
                playbook.settings.push(self.setting()?);
            }
        }
        self.expect(Tok::RBrace)?;
        Ok(playbook)
    }

    fn setting(&mut self) -> Result<Setting, Error> {
        let (key, pos) = self.word()?;
        let value = self.literal()?;
        let value = match value {
            Lit::Word(mut word) => {
                while matches!(self.peek(), Tok::Plus) {
                    self.next();
                    let (part, _) = self.word()?;
                    word.push('+');
                    word.push_str(&part);
                }
                Lit::Word(word)
            }
            other => other,
        };
        Ok(Setting { key, pos, value })
    }

    fn literal(&mut self) -> Result<Lit, Error> {
        let pos = self.pos();
        match self.next() {
            Tok::Str(text) => Ok(Lit::Str(text)),
            Tok::Int(value) => Ok(Lit::Int(value)),
            Tok::Minus => match self.next() {
                Tok::Int(value) => Ok(Lit::Int(-value)),
                _ => Err(Error::at(pos.line, pos.col, "expected a number after `-`")),
            },
            Tok::Duration(millis) => Ok(Lit::Duration(millis)),
            Tok::Ident(name) => Ok(Lit::Word(name)),
            Tok::LBracket => {
                let mut items = Vec::new();
                while !matches!(self.peek(), Tok::RBracket) {
                    items.push(self.literal()?);
                    if matches!(self.peek(), Tok::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Tok::RBracket)?;
                Ok(Lit::List(items))
            }
            other => Err(Error::at(
                pos.line,
                pos.col,
                format!("expected a value, found {}", Self::describe(&other)),
            )),
        }
    }

    fn stage(&mut self) -> Result<StageDef, Error> {
        self.keyword("stage")?;
        let (name, pos) = self.word()?;
        self.expect(Tok::LBrace)?;
        let mut stage = StageDef {
            name,
            pos,
            after: None,
            within: None,
            when: None,
            times: None,
            repeat: false,
            actions: Vec::new(),
        };
        while !matches!(self.peek(), Tok::RBrace) {
            let (keyword, at) = self.word()?;
            match keyword.as_str() {
                "after" => {
                    if stage.after.is_some() {
                        return Err(Error::at(at.line, at.col, "`after` appears twice"));
                    }
                    stage.after = Some(self.word()?);
                    if self.is_word("within") {
                        self.next();
                        stage.within = Some(self.duration()?);
                    }
                }
                "when" => {
                    if stage.when.is_some() {
                        return Err(Error::at(at.line, at.col, "`when` appears twice"));
                    }
                    stage.when = Some(self.expr()?);
                }
                "times" => {
                    if stage.times.is_some() {
                        return Err(Error::at(at.line, at.col, "`times` appears twice"));
                    }
                    let count = self.integer()?;
                    let mut times = TimesDef {
                        count,
                        distinct: None,
                        within: None,
                        pos: at,
                    };
                    if self.is_word("distinct") {
                        self.next();
                        let (field, pos) = self.word()?;
                        let field = if self.is_word_arg(&field) {
                            self.expect(Tok::LParen)?;
                            let arg = self.string()?;
                            self.expect(Tok::RParen)?;
                            format!("{field}({arg})")
                        } else {
                            field
                        };
                        times.distinct = Some((field, pos));
                    }
                    if self.is_word("in") {
                        self.next();
                        times.within = Some(self.duration()?);
                    }
                    stage.times = Some(times);
                }
                "repeat" => stage.repeat = true,
                "do" => {
                    if matches!(self.peek(), Tok::LBrace) {
                        self.next();
                        while !matches!(self.peek(), Tok::RBrace) {
                            stage.actions.push(self.action()?);
                            if matches!(self.peek(), Tok::Comma) {
                                self.next();
                            }
                        }
                        self.expect(Tok::RBrace)?;
                    } else {
                        loop {
                            stage.actions.push(self.action()?);
                            if matches!(self.peek(), Tok::Comma) {
                                self.next();
                            } else if !self.at_action() {
                                break;
                            }
                        }
                    }
                }
                other => {
                    return Err(Error::at(
                        at.line,
                        at.col,
                        format!(
                            "unknown stage statement `{other}` \
                             (expected after, when, times, repeat or do)"
                        ),
                    ));
                }
            }
        }
        self.expect(Tok::RBrace)?;
        Ok(stage)
    }

    fn is_word_arg(&self, field: &str) -> bool {
        field == "header" && matches!(self.peek(), Tok::LParen)
    }

    fn at_action(&self) -> bool {
        matches!(self.peek(), Tok::Ident(name) if ACTIONS.contains(&name.as_str()))
    }

    fn escalate(&mut self) -> Result<EscalateDef, Error> {
        let (_, pos) = self.word()?;
        self.keyword("at")?;
        let score = self.integer()?;
        self.expect(Tok::LBrace)?;
        let mut actions = Vec::new();
        while !matches!(self.peek(), Tok::RBrace) {
            actions.push(self.action()?);
            if matches!(self.peek(), Tok::Comma) {
                self.next();
            }
        }
        self.expect(Tok::RBrace)?;
        Ok(EscalateDef {
            score,
            pos,
            actions,
        })
    }

    fn action(&mut self) -> Result<ActionDef, Error> {
        let (name, pos) = self.word()?;
        let kind = match name.as_str() {
            "score" => {
                let sign = match self.peek() {
                    Tok::Plus => {
                        self.next();
                        1
                    }
                    Tok::Minus => {
                        self.next();
                        -1
                    }
                    _ => 1,
                };
                ActionKind::Score(sign * self.integer()?)
            }
            "tag" => ActionKind::Tag(self.string()?),
            "log" => ActionKind::Log(self.string()?),
            "deny" => ActionKind::Deny,
            "block" => ActionKind::Block(self.duration()?),
            "challenge" => ActionKind::Challenge,
            "reset" => ActionKind::Reset,
            other => {
                return Err(Error::at(
                    pos.line,
                    pos.col,
                    format!(
                        "unknown action `{other}` \
                         (expected score, tag, log, deny, block, challenge or reset)"
                    ),
                ));
            }
        };
        Ok(ActionDef { pos, kind })
    }

    fn expr(&mut self) -> Result<Expr, Error> {
        let mut parts = vec![self.and()?];
        while self.is_word("or") {
            self.next();
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::Or(parts)
        })
    }

    fn and(&mut self) -> Result<Expr, Error> {
        let mut parts = vec![self.not()?];
        while self.is_word("and") {
            self.next();
            parts.push(self.not()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::And(parts)
        })
    }

    fn not(&mut self) -> Result<Expr, Error> {
        if self.is_word("not") {
            self.next();
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, Error> {
        if matches!(self.peek(), Tok::LParen) {
            self.next();
            let inner = self.expr()?;
            self.expect(Tok::RParen)?;
            return Ok(inner);
        }
        let (name, pos) = self.word()?;
        if name == "rule" {
            self.expect(Tok::LParen)?;
            let mut names = vec![self.string()?];
            while matches!(self.peek(), Tok::Comma) {
                self.next();
                names.push(self.string()?);
            }
            self.expect(Tok::RParen)?;
            return Ok(Expr::Cond(Cond {
                pos,
                field: FieldRef { name, arg: None },
                test: Test::Rule(names),
            }));
        }
        let arg = if matches!(self.peek(), Tok::LParen) {
            self.next();
            let arg = self.string()?;
            self.expect(Tok::RParen)?;
            Some(arg)
        } else {
            None
        };
        let field = FieldRef { name, arg };
        let op_pos = self.pos();
        let test = match self.next() {
            Tok::Eq => Test::Compare(CmpOp::Eq, self.literal()?),
            Tok::Ne => Test::Compare(CmpOp::Ne, self.literal()?),
            Tok::Match => Test::Compare(CmpOp::Match, self.literal()?),
            Tok::NoMatch => Test::Compare(CmpOp::NoMatch, self.literal()?),
            Tok::Gt => Test::Compare(CmpOp::Gt, self.literal()?),
            Tok::Ge => Test::Compare(CmpOp::Ge, self.literal()?),
            Tok::Lt => Test::Compare(CmpOp::Lt, self.literal()?),
            Tok::Le => Test::Compare(CmpOp::Le, self.literal()?),
            Tok::Ident(word) => match word.as_str() {
                "exists" => Test::Exists,
                "contains" => Test::Compare(CmpOp::Contains, self.literal()?),
                "startswith" => Test::Compare(CmpOp::StartsWith, self.literal()?),
                "endswith" => Test::Compare(CmpOp::EndsWith, self.literal()?),
                "in" => match self.literal()? {
                    Lit::List(items) => Test::In(items),
                    _ => {
                        return Err(Error::at(
                            op_pos.line,
                            op_pos.col,
                            "`in` needs a list such as [\"a\", \"b\"]",
                        ));
                    }
                },
                other => {
                    return Err(Error::at(
                        op_pos.line,
                        op_pos.col,
                        format!("unknown operator `{other}`"),
                    ));
                }
            },
            other => {
                return Err(Error::at(
                    op_pos.line,
                    op_pos.col,
                    format!("expected an operator, found {}", Self::describe(&other)),
                ));
            }
        };
        Ok(Expr::Cond(Cond { pos, field, test }))
    }
}
