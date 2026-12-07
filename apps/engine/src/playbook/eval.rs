//! Evaluation of `when` expressions against one request.

use std::{borrow::Cow, cell::OnceCell, collections::HashMap, net::IpAddr};

use http::{HeaderMap, Method, Uri};

use super::{ast::CmpOp, compile::*};

const MAX_HEADER_BYTES: usize = 8 * 1024;

/// What the playbooks know about a request. Owned, so a session can live
/// across `await` points while the body is read.
#[derive(Clone, Debug)]
pub struct RequestInfo {
    pub ip: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub user_agent: String,
    pub content_type: String,
    pub body_len: u64,
    /// Lowercase names; repeated headers joined with `, `.
    pub headers: HashMap<String, String>,
}

impl RequestInfo {
    pub fn from_http(ip: IpAddr, method: &Method, uri: &Uri, headers: &HeaderMap) -> Self {
        let mut map: HashMap<String, String> = HashMap::new();
        for (name, value) in headers {
            let value = String::from_utf8_lossy(value.as_bytes());
            let entry = map.entry(name.as_str().to_owned()).or_default();
            if !entry.is_empty() {
                entry.push_str(", ");
            }
            let room = MAX_HEADER_BYTES.saturating_sub(entry.len());
            let end = floor_boundary(&value, room);
            entry.push_str(&value[..end]);
        }
        let path = crate::rules::decode(uri.path()).replace('\\', "/");
        let query = crate::rules::decode(uri.query().unwrap_or_default());
        let host = headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .or_else(|| uri.host().map(str::to_owned))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let body_len = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0);
        Self {
            ip: ip.to_canonical(),
            method: method.as_str().to_owned(),
            host,
            path,
            query,
            user_agent: map.get("user-agent").cloned().unwrap_or_default(),
            content_type: map.get("content-type").cloned().unwrap_or_default(),
            body_len,
            headers: map,
        }
    }
}

fn floor_boundary(text: &str, mut end: usize) -> usize {
    end = end.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

pub struct Ctx<'a> {
    pub info: &'a RequestInfo,
    body: Cow<'a, str>,
    body_lower: OnceCell<String>,
    rules: &'a [String],
}

impl<'a> Ctx<'a> {
    pub fn new(info: &'a RequestInfo, body: Cow<'a, str>, rules: &'a [String]) -> Self {
        Self {
            info,
            body,
            body_lower: OnceCell::new(),
            rules,
        }
    }

    /// The value as the request carries it, or `None` when it is absent.
    pub fn value(&self, field: &Field) -> Option<Cow<'_, str>> {
        let text = match field {
            Field::Method => &self.info.method,
            Field::Path => &self.info.path,
            Field::Query => &self.info.query,
            Field::Body => return (!self.body.is_empty()).then_some(Cow::Borrowed(&*self.body)),
            Field::ContentType => &self.info.content_type,
            Field::UserAgent => &self.info.user_agent,
            Field::Host => &self.info.host,
            Field::Ip => return Some(Cow::Owned(self.info.ip.to_string())),
            Field::Header(name) => self.info.headers.get(name)?,
            Field::BodyLen | Field::Rule => return None,
        };
        (!text.is_empty()).then_some(Cow::Borrowed(text.as_str()))
    }

    fn lowered(&self, field: &Field) -> Option<Cow<'_, str>> {
        if *field == Field::Body {
            if self.body.is_empty() {
                return None;
            }
            return Some(Cow::Borrowed(
                self.body_lower
                    .get_or_init(|| self.body.to_ascii_lowercase())
                    .as_str(),
            ));
        }
        self.value(field)
            .map(|value| Cow::Owned(value.to_ascii_lowercase()))
    }
}

pub fn eval(expr: &Cexpr, ctx: &Ctx<'_>) -> bool {
    match expr {
        Cexpr::Or(parts) => parts.iter().any(|part| eval(part, ctx)),
        Cexpr::And(parts) => parts.iter().all(|part| eval(part, ctx)),
        Cexpr::Not(inner) => !eval(inner, ctx),
        Cexpr::Cond(cond) => condition(cond, ctx),
    }
}

fn condition(cond: &Ccond, ctx: &Ctx<'_>) -> bool {
    match &cond.test {
        Ctest::Exists => ctx.value(&cond.field).is_some(),
        Ctest::Rule(names) => names.iter().any(|name| ctx.rules.contains(name)),
        Ctest::Regex(regex, negate) => {
            let found = ctx
                .value(&cond.field)
                .is_some_and(|value| regex.is_match(&value));
            found != *negate
        }
        Ctest::Text(op, wanted) => {
            let value = ctx.lowered(&cond.field);
            match (op, value) {
                (TextOp::Ne, None) => true,
                (_, None) => false,
                (TextOp::Eq, Some(value)) => value == *wanted,
                (TextOp::Ne, Some(value)) => value != *wanted,
                (TextOp::Contains, Some(value)) => value.contains(wanted.as_str()),
                (TextOp::StartsWith, Some(value)) => value.starts_with(wanted.as_str()),
                (TextOp::EndsWith, Some(value)) => value.ends_with(wanted.as_str()),
            }
        }
        Ctest::TextIn(list) => ctx
            .lowered(&cond.field)
            .is_some_and(|value| list.iter().any(|item| *item == *value)),
        Ctest::Num(op, wanted) => {
            let value = ctx.info.body_len as i64;
            match op {
                CmpOp::Eq => value == *wanted,
                CmpOp::Ne => value != *wanted,
                CmpOp::Gt => value > *wanted,
                CmpOp::Ge => value >= *wanted,
                CmpOp::Lt => value < *wanted,
                CmpOp::Le => value <= *wanted,
                _ => false,
            }
        }
        Ctest::NumIn(list) => list.contains(&(ctx.info.body_len as i64)),
        Ctest::Cidr(nets) => nets.iter().any(|net| net.contains(&ctx.info.ip)),
    }
}
