use super::*;

impl Target {
    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "path" => Some(Self::Path),
            "query" => Some(Self::Query),
            "headers" => Some(Self::Headers),
            "body" => Some(Self::Body),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Headers => "headers",
            Self::Body => "body",
        }
    }
}

pub(super) fn canonical_header_name(name: &str) -> String {
    let mut capitalize = true;
    name.bytes()
        .map(|byte| {
            if byte == b'-' {
                capitalize = true;
                byte
            } else if capitalize {
                capitalize = false;
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .map(char::from)
        .collect()
}

pub(super) fn deserialize_regex<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Regex, D::Error> {
    let pattern = String::deserialize(deserializer)?;
    RegexBuilder::new(&go_regex_pattern(&pattern))
        .octal(true)
        .nest_limit(GO_REGEX_NEST_LIMIT)
        .size_limit(GO_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| {
            de::Error::custom(format!(
                "exclusion regex {pattern:?}: {}",
                go_regex_error(&pattern, err)
            ))
        })
}

pub(super) fn deserialize_methods<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<HashSet<String>, D::Error> {
    Ok(Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|method| method.trim().to_ascii_uppercase())
        .collect())
}

impl<'a> Scope<'a> {
    pub fn new(
        categories: &'a HashMap<String, bool>,
        exclusions: &'a [Exclusion],
        method: &'a Method,
        path: &str,
    ) -> Self {
        let path = percent_decode_str(path).decode_utf8_lossy();
        Self::decoded(categories, exclusions, method.as_str(), &path)
    }

    pub fn decoded(
        categories: &'a HashMap<String, bool>,
        exclusions: &'a [Exclusion],
        method: &'a str,
        path: &str,
    ) -> Self {
        let matched = exclusions
            .iter()
            .filter(|exclusion| exclusion.path.is_match(path))
            .collect();
        Self {
            categories,
            matched,
            method,
        }
    }

    pub(super) fn binary_base64_libinjection_exclusions(
        &self,
    ) -> impl Iterator<Item = &BinaryBase64LibinjectionExclusion> {
        self.matched
            .iter()
            .filter(|exclusion| exclusion.applies(self.method, Some(Target::Body)))
            .filter_map(|exclusion| exclusion.binary_base64_libinjection.as_ref())
    }

    pub fn category_enabled(&self, category: &str) -> bool {
        self.categories.get(category).copied().unwrap_or(true)
    }

    pub fn permits_check(&self, category: &str, name: &str) -> bool {
        self.permits_named(category, name, None)
    }

    pub(super) fn permits(&self, rule: &Rule, target: Option<Target>) -> bool {
        self.permits_named(&rule.category, &rule.name, target)
    }

    pub(super) fn permits_named(&self, category: &str, name: &str, target: Option<Target>) -> bool {
        self.category_enabled(category)
            && !self.matched.iter().any(|exclusion| {
                exclusion.applies(self.method, target)
                    && (exclusion.categories.is_empty()
                        && exclusion.rules.is_empty()
                        && exclusion.binary_base64_libinjection.is_none()
                        || exclusion.categories.contains(category)
                        || exclusion.rules.contains(name))
            })
    }
}

impl Exclusion {
    fn applies(&self, method: &str, target: Option<Target>) -> bool {
        match target {
            Some(target) => {
                (self.methods.is_empty() || self.methods.contains(method))
                    && (self.targets.is_empty() || self.targets.contains(&target))
            }
            None => self.methods.is_empty() && self.targets.is_empty(),
        }
    }
}
