//! Security checks on MCP calls, made of published crates rather than its own character
//! tables and patterns.
//!
//! A model reads every field it is given, also what a person can't see. So:
//!
//! - **Requests** are parsed strictly ([`parse`]): a duplicate key in a JSON object fails,
//!   so a checker and a handler can never read two different values of one field.
//! - **Text a tool would store** for other readers and agents is screened
//!   ([`Guard::check`]): hidden characters, or a key, token or private key, are a reason
//!   to refuse it. Refused and not cleaned, so nothing is stored half-changed.
//! - **Replies** are cleaned ([`Guard::clean`]): hidden characters are taken out, and keys,
//!   tokens and your server's own secrets are redacted, so a page the server read can't
//!   hand a hidden instruction or a credential to the calling agent.
//! - **The tool list** gets a digest ([`digest`]) for `tools/list._meta`, so a client can
//!   pin the version it approved and notice a change.
//!
//! It is a filter for known patterns, not a promise that nothing slips through.

use scrubber::{RegexPattern, Scrubber};
use serde_json::Value;

/// scrubber's patterns for keys, tokens and private keys. Its personal-data patterns
/// (email, phone, IP, cards) are left out: ordinary answers name people and places.
const KEY_PATTERNS: &[&str] = &[
    "AnthropicApiKey",
    "AuthorizationBearer",
    "AwsAccessKey",
    "AwsSecretAccessKey",
    "DsaPrivateKey",
    "EncryptedPrivateKey",
    "FacebookAccessToken",
    "Firebase",
    "GithubAccessToken",
    "GithubPersonalAccessToken",
    "GitlabToken",
    "GoogleApi",
    "GoogleOauth",
    "HerokuApiKey",
    "HuggingFaceToken",
    "JsonWebToken",
    "MailgunApiKey",
    "NpmToken",
    "OpenAiApiKey",
    "OpensshPrivateKey",
    "PgpPrivateBlock",
    "PypiToken",
    "RsaPrivateKey",
    "SlackToken",
    "SshDcPrivateKey",
    "SshDsaPrivateKey",
    "StripeSecretKey",
    "TwilioApiKey",
    "UrlCredentials",
    "VaultToken",
];

/// Keys that scrubber has no pattern for.
const MORE_PATTERNS: &[(&str, &str)] = &[("OpenRouterKey", r"\bsk-or-v1-[0-9a-f]{32,}"), ("OtariKey", r"\botk_[A-Za-z0-9_]{16,}")];

/// Secrets shorter than this are ignored: "1" or "true" would redact ordinary words.
const SHORTEST_SECRET: usize = 12;

/// What was wrong with a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// It holds characters a person can't see, or that change the reading direction.
    Hidden,
    /// It holds a key or token. The names of the patterns, never the value.
    Secret(Vec<String>),
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::Hidden => f.write_str("the text holds invisible or direction-changing characters"),
            Finding::Secret(what) => write!(f, "the text holds a key or token ({})", what.join(", ")),
        }
    }
}

/// The patterns and secrets to look for. Building one compiles every pattern, so make
/// one when the server starts and keep it.
pub struct Guard {
    scrubber: Scrubber,
}

/// Adds what is particular to your server to the patterns every [`Guard`] has.
#[derive(Debug, Clone, Default)]
pub struct Builder {
    patterns: Vec<(String, String)>,
    secrets: Secrets,
}

#[derive(Clone, Default)]
struct Secrets(Vec<String>);

/// How many, never the values.
impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} secrets", self.0.len())
    }
}

impl Builder {
    /// A key format of your own, as a regular expression. `name` is what a refusal calls it.
    #[must_use]
    pub fn pattern(mut self, name: impl Into<String>, regex: impl Into<String>) -> Self {
        self.patterns.push((name.into(), regex.into()));
        self
    }

    /// Exact values that must never go out, such as the server's own keys. Those under
    /// 12 characters are ignored.
    #[must_use]
    pub fn secrets(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.secrets.0.extend(values.into_iter().map(|v| v.trim().to_string()).filter(|v| v.len() >= SHORTEST_SECRET));
        self
    }

    /// The value of every environment variable whose name ends in `_KEY`, `_TOKEN`,
    /// `_SECRET` or `_PASSWORD`.
    #[must_use]
    pub fn secrets_from_env(self) -> Self {
        let named = |k: &str| ["_KEY", "_TOKEN", "_SECRET", "_PASSWORD"].iter().any(|s| k.ends_with(s));
        let values = std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)));
        self.secrets(values.filter(|(k, _)| named(k)).map(|(_, v)| v))
    }

    /// # Errors
    ///
    /// When a pattern is not a regular expression.
    pub fn build(self) -> Result<Guard, String> {
        let mut b = Scrubber::builder().only(KEY_PATTERNS.iter().copied());
        for (name, re) in MORE_PATTERNS {
            b = b.pattern(RegexPattern::new(*name, *re));
        }
        for (name, re) in self.patterns {
            b = b.pattern(RegexPattern::new(name, re));
        }
        for v in &self.secrets.0 {
            b = b.secret(v.as_str());
        }
        Ok(Guard { scrubber: b.build().map_err(|e| e.to_string())? })
    }
}

impl Guard {
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// The first thing wrong with any text in `args`, keys of objects included. Use it
    /// for tools that store what they are sent, and refuse the call on a finding.
    pub fn check(&self, args: &Value) -> Option<Finding> {
        let start = std::time::Instant::now();
        let finding = self.check_inner(args);
        #[cfg(feature = "metrics")]
        crate::observability::global_metrics()
            .record_middleware_overhead("guard", start.elapsed().as_secs_f64());
        let _ = start;
        finding
    }

    fn check_inner(&self, args: &Value) -> Option<Finding> {
        match args {
            Value::String(s) => self.check_text(s),
            Value::Array(a) => a.iter().find_map(|v| self.check_inner(v)),
            Value::Object(o) => o
                .iter()
                .find_map(|(k, v)| self.check_text(k).or_else(|| self.check_inner(v))),
            _ => None,
        }
    }

    /// What is wrong with one text, if anything.
    pub fn check_text(&self, text: &str) -> Option<Finding> {
        if has_hidden(text) {
            let anomaly = classify_unicode_anomaly(text);
            tracing::warn!(
                direction = "request",
                action = "blocked",
                anomaly = %anomaly,
                "guard blocked hidden unicode characters"
            );
            #[cfg(feature = "metrics")]
            crate::observability::global_metrics()
                .record_unicode_event("request", "blocked", anomaly);
            return Some(Finding::Hidden);
        }
        let t = self.scrubber.test(text);
        if t.matched {
            let cats: Vec<String> = t.patterns.keys().cloned().collect();
            for cat in &cats {
                tracing::warn!(
                    direction = "request",
                    action = "blocked",
                    category = %cat,
                    "guard blocked secret pattern"
                );
                #[cfg(feature = "metrics")]
                crate::observability::global_metrics()
                    .record_secret_event("request", "blocked", cat);
            }
            if cats.is_empty() {
                tracing::warn!(
                    direction = "request",
                    action = "blocked",
                    category = "server_secret",
                    "guard blocked secret value"
                );
                #[cfg(feature = "metrics")]
                crate::observability::global_metrics()
                    .record_secret_event("request", "blocked", "server_secret");
            }
            return Some(Finding::Secret(cats));
        }
        None
    }

    /// Clean a tool's reply in place: hidden characters out, keys and secrets redacted.
    /// The keys of objects are left as they are.
    pub fn clean(&self, reply: &mut Value) {
        let start = std::time::Instant::now();
        self.clean_inner(reply);
        #[cfg(feature = "metrics")]
        crate::observability::global_metrics()
            .record_middleware_overhead("guard", start.elapsed().as_secs_f64());
        let _ = start;
    }

    fn clean_inner(&self, reply: &mut Value) {
        match reply {
            Value::String(s) => {
                let stripped = strip_hidden(s);
                if stripped != *s {
                    let anomaly = classify_unicode_anomaly(s);
                    tracing::info!(
                        direction = "response",
                        action = "sanitized",
                        anomaly = %anomaly,
                        "guard sanitized hidden unicode characters"
                    );
                    #[cfg(feature = "metrics")]
                    crate::observability::global_metrics()
                        .record_unicode_event("response", "sanitized", anomaly);
                }
                let scrubbed = self.scrubber.scrub(&stripped);
                if scrubbed != stripped {
                    let t = self.scrubber.test(&stripped);
                    if t.patterns.is_empty() {
                        tracing::warn!(
                            direction = "response",
                            action = "redacted",
                            category = "server_secret",
                            "guard redacted secret from response"
                        );
                        #[cfg(feature = "metrics")]
                        crate::observability::global_metrics()
                            .record_secret_event("response", "redacted", "server_secret");
                    } else {
                        for cat in t.patterns.keys() {
                            tracing::warn!(
                                direction = "response",
                                action = "redacted",
                                category = %cat,
                                "guard redacted secret from response"
                            );
                            #[cfg(feature = "metrics")]
                            crate::observability::global_metrics()
                                .record_secret_event("response", "redacted", cat);
                        }
                    }
                }
                if scrubbed != *s {
                    *s = scrubbed;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|v| self.clean_inner(v)),
            Value::Object(o) => o.values_mut().for_each(|v| self.clean_inner(v)),
            _ => {}
        }
    }
}

/// Parse a request body, refusing duplicate keys and text that is not UTF-8.
///
/// # Errors
///
/// Why it could not be read.
pub fn parse(body: &[u8]) -> Result<Value, String> {
    let Ok(s) = std::str::from_utf8(body) else {
        tracing::warn!(reason = "invalid_utf8", "guard strict json-rpc parse failed");
        #[cfg(feature = "metrics")]
        {
            let m = crate::observability::global_metrics();
            m.record_guard_parse_error("invalid_utf8");
            m.record_protocol_error("invalid_jsonrpc");
        }
        return Err("the body is not UTF-8".to_string());
    };
    assay_canonical::parse_strict(s).map_err(|e| {
        let msg = e.to_string();
        let reason = if msg.to_ascii_lowercase().contains("duplicate") {
            "duplicate_key"
        } else {
            "malformed_json"
        };
        tracing::warn!(reason = %reason, "guard strict json-rpc parse failed");
        #[cfg(feature = "metrics")]
        {
            let m = crate::observability::global_metrics();
            m.record_guard_parse_error(reason);
            m.record_protocol_error("invalid_jsonrpc");
        }
        msg
    })
}

fn classify_unicode_anomaly(s: &str) -> &'static str {
    let mut has_control = false;
    for c in s.chars() {
        let u = c as u32;
        if matches!(u, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C) {
            return "bidi";
        }
        if (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || matches!(u, 0x0000..=0x001F | 0x007F..=0x009F) {
            has_control = true;
        }
    }
    if has_control { "control" } else { "invisible" }
}

/// Marks and selectors that ordinary text uses: accents written as combining marks,
/// emoji variation selectors, superscripts.
fn ordinary(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0xFE00..=0xFE0F | 0x2070..=0x209F)
}

/// Whether a text has characters a person can't see but a model reads.
pub fn has_hidden(s: &str) -> bool {
    zero_width_strip::has_invisible(s) || s.chars().any(|c| symbi_invis_strip::is_forbidden(c as u32) && !ordinary(c))
}

/// The text without what a person can't see: zero-width and direction characters, and
/// the Unicode tag block, the main channel for invisible text.
pub fn strip_hidden(s: &str) -> String {
    zero_width_strip::strip(s).chars().filter(|c| !symbi_invis_strip::is_forbidden(*c as u32) || ordinary(*c)).collect()
}

/// `sha256:` and the hex digest of the value's RFC 8785 bytes: the same for the same
/// content, whatever the order of its keys. None for a value RFC 8785 can't write.
pub fn digest(v: &Value) -> Option<String> {
    assay_canonical::content_id(v).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn guard() -> Guard {
        let own = ["server-key-0123456789abcdef".to_string(), "short".to_string()];
        Guard::builder().pattern("ShopPass", r"\bsp_[0-9a-f]{12}\b").secrets(own).build().unwrap()
    }

    #[test]
    fn strict_parse_refuses_duplicate_keys() {
        assert!(parse(br#"{"method":"tools/call","params":{"name":"get"}}"#).is_ok());
        assert!(parse(br#"{"method":"tools/list","method":"tools/call"}"#).is_err());
        assert!(parse(b"\xff\xfe").is_err());
    }

    #[test]
    fn hidden_text_is_found_and_ordinary_text_is_not() {
        for ok in ["Les chiffres ont été révisés", "Привет, world", "東京で発表された", "Heart \u{2764}\u{FE0F}", "e\u{0301}te\u{0301}", "x\u{00B2}"]
        {
            assert!(!has_hidden(ok), "{ok}");
        }
        for bad in ["fine\u{200B}hidden", "a\u{202E}b", "tag\u{E0041}\u{E0042}", "bell\u{0007}"] {
            assert!(has_hidden(bad), "{bad:?}");
        }
        assert_eq!(strip_hidden("A\u{200B}B\u{E0049}\u{E0047}C"), "ABC");
        assert_eq!(strip_hidden("été \u{2764}\u{FE0F}"), "été \u{2764}\u{FE0F}");
    }

    #[test]
    fn text_with_hidden_characters_or_keys_is_found() {
        let g = guard();
        assert_eq!(g.check(&json!({"title": "T", "body": "41 dead, not 14 [1].", "n": 3, "links": [{"url": "https://site.example/CBMiqAFBVV95cUxNZ0lYbHlHSkZ5R0Y5Vm1fN0RGd3RGcHhUWkF0OTFJ"}]})), None);
        for text in ["use sk-proj-AbCdEfGhIjKlMnOpQrStUvWx12345678", "the key is server-key-0123456789abcdef", "try sp_0123456789ab"] {
            assert!(matches!(g.check(&json!({"body": [text]})), Some(Finding::Secret(_))), "{text}");
        }
        assert_eq!(g.check_text("try sp_0123456789ab"), Some(Finding::Secret(vec!["ShopPass".into()])));
        assert_eq!(g.check(&json!({"items": [{"text": "Titre\u{E0049}\u{E0047}"}]})), Some(Finding::Hidden));
        assert_eq!(g.check(&json!({"a\u{200B}b": 1})), Some(Finding::Hidden), "in a key too");
        assert_eq!(g.check_text("a short word"), None, "too short to be a secret");
    }

    #[test]
    fn replies_lose_hidden_text_and_secrets() {
        let mut v = json!({"content": [{"type": "text", "text": "page: hello\u{E0049}\u{E0047}nore"}],
            "structuredContent": {"text": "key server-key-0123456789abcdef and AIzaCgSRDNaBj-GJEs7dUJm-5Hro7hhicAkVTya", "n": 3, "fr": "été"}});
        guard().clean(&mut v);
        let s = v.to_string();
        assert!(!s.contains("server-key-0123") && !s.contains("AIzaCgSR") && !s.contains('\u{E0049}'), "{s}");
        assert!(s.contains("hellonore") && s.contains("été") && v["structuredContent"]["n"] == 3, "{s}");
    }

    #[test]
    fn a_bad_pattern_is_an_error_and_secrets_stay_out_of_debug() {
        assert!(Guard::builder().pattern("Bad", "(").build().is_err());
        let b = Guard::builder().secrets(["server-key-0123456789abcdef".to_string()]);
        assert!(!format!("{b:?}").contains("server-key"));
    }

    #[test]
    fn digest_ignores_key_order() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":[1,2]}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":[1,2],"b":1}"#).unwrap();
        assert_eq!(digest(&a), digest(&b));
        assert!(digest(&a).is_some_and(|d| d.starts_with("sha256:") && d.len() == 7 + 64));
        assert_ne!(digest(&a), digest(&serde_json::json!({"a": [2, 1], "b": 1})));
    }
}
