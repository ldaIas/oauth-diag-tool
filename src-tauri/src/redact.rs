// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Pure redaction of secrets in headers, URLs, JSON, form bodies, HTML and free text.
//! It works from names (`access_token`, `Set-Cookie`, ...), from shapes (JWTs, bearer and
//! basic credentials, private keys) and from secret values the caller already knows. When a
//! value is ambiguous it is hidden.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::{Captures, Regex};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub const PLACEHOLDER: &str = "[REDACTED]";

/// Nesting levels of JSON-in-strings and percent-encoding that are unpacked; anything still
/// packed below that is hidden.
const MAX_DEPTH: usize = 4;

/// A known secret shorter than this would also match ordinary words and numbers.
const MIN_LITERAL: usize = 8;

/// Secrets from `MIN_SHORT_LITERAL` up to `MIN_LITERAL` are matched as whole words only, and
/// only when they mix letters and digits.
const MIN_SHORT_LITERAL: usize = 5;

/// The shortest part of a known secret that counts as one at the end of cut-off text.
const MIN_CUT_PART: usize = 4;

/// Protocol vocabulary that people also use as test secrets. Hiding these everywhere would
/// wreck the output; under a secret name they are hidden like any other value.
const PROTOCOL_WORDS: &[&str] = &[
    "access_denied", "access_token", "authorization", "authorization_code", "client_credentials", "client_id",
    "client_secret", "invalid_client", "invalid_grant", "invalid_request", "invalid_scope", "invalid_token",
    "localhost", "offline_access", "password", "refresh_token", "unauthorized", "unauthorized_client",
];

/// Normalized names (see `normalize`) whose value is always a secret.
const SECRET_NAMES: &[&str] = &[
    "authcode", "authorization", "authorizationcode", "authreqid", "code", "codeverifier", "cookie", "cookie2",
    "credentials", "devicecode", "idtokenhint", "jwt", "mcpsessionid", "otp", "proxyauthorization", "pwd", "samlresponse",
    "sessionid", "setcookie", "setcookie2", "totp", "usercode", "userdata", "verificationuricomplete",
];

const SECRET_SUFFIXES: &[&str] = &[
    "token", "secret", "password", "passwd", "passphrase", "assertion", "apikey", "privatekey", "credential",
    "codeverifier",
];

/// Private members of a JWK; single letters are only meaningful next to `kty`.
const JWK_PRIVATE: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/// Words that follow "token:" and the like in error prose.
const PLAIN_WORDS: &[&str] = &[
    "a", "an", "cannot", "could", "does", "expired", "false", "has", "invalid", "is", "it", "malformed", "missing",
    "must", "no", "none", "not", "null", "required", "revoked", "that", "the", "this", "true", "undefined", "unexpected",
    "unknown", "unsupported", "was", "wrong",
];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

static PRIVATE_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)"));
static USERINFO: LazyLock<Regex> = LazyLock::new(|| re(r#"(?i)([a-z][a-z0-9+.\-]*:(?:\\?/){2})[^/\s?#"'<>\\]+@"#));
static HEADER_LINE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\b((?:proxy-)?authorization|set-cookie2?|cookie2?|x-api-key|mcp-session-id)([ \t]*:[ \t]*)([^\r\n<]+)")
});
static PERCENT_RUN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"[^\s"'<>&=?#;,]*%[0-9A-Fa-f]{2}[^\s"'<>&=?#;,]*"#));
static NAME_AND_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)(?P<name>[a-z%][a-z0-9_.%\-]*(?: [a-z][a-z0-9_\-]*){0,2})\]?(?:\\*["']|&quot;|&#(?:3[49]|x2[27]);)?(?P<sep>\s*(?:=>|={1,3}|:)\s*)"#)
});
static SCHEME_CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer|basic|dpop|negotiate|ntlm)([ \t]+)([a-z0-9\-._~+/]+=*)"));
static JWT: LazyLock<Regex> =
    LazyLock::new(|| re(r"eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*){1,4}|eyJ[A-Za-z0-9_-]{20,}"));
/// Dotted base64url whose header may start with whitespace, so it lacks the usual `eyJ`.
static JWT_CANDIDATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\be[w-z3][A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_.-]*"));
static TAG: LazyLock<Regex> =
    LazyLock::new(|| re(r#"<([A-Za-z][\w:.\-]*)((?:"[^"]*"|'[^']*'|[^<>"'])*)>([^<]*)"#));
static ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)([a-z][\w:.\-]*)(\s*=\s*)("[^"]*"|'[^']*'|[^\s"'<>]+)"#));
static LABELLED_CELL: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(>\s*)([A-Za-z][\w \-]*?)(\s*:?\s*</(?:th|td|dt|b|strong|span|label|code)>\s*(?:<[^<>]*>\s*)+)([^<]+)")
});
static CODE_NUMBER: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:\d{1,3}|-\d{1,5})[.,;:)\]}]*$"));
static SYMBOLIC_ERROR_CODE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z]+(?:_[A-Za-z]+)+$"));

fn normalize(name: &str) -> String {
    name.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn is_secret_normalized(name: &str) -> bool {
    SECRET_NAMES.contains(&name) || SECRET_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// True for parameter, property and header names whose value is a secret, in any case or
/// word-separator style, optionally qualified (`response.access_token`, `data[code]`).
pub fn is_secret_name(name: &str) -> bool {
    let last = name.trim_end_matches(']').rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))).next().unwrap_or(name);
    is_secret_normalized(&normalize(name)) || is_secret_normalized(&normalize(last))
}

fn is_code_name(name: &str) -> bool {
    normalize(name).ends_with("code")
}

/// The string values held under secret names anywhere in a JSON body.
pub fn secrets_in_json(body: &str) -> Vec<String> {
    fn collect(value: &Value, secret: bool, found: &mut Vec<String>) {
        match value {
            Value::String(s) if secret => found.push(s.clone()),
            Value::Array(items) => items.iter().for_each(|item| collect(item, secret, found)),
            Value::Object(map) => map.iter().for_each(|(k, v)| collect(v, secret || is_secret_name(k), found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        collect(&value, false, &mut found);
    }
    found
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|d| d as u8)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let pair = (bytes[i] == b'%' && i + 2 < bytes.len())
            .then(|| Some(hex_digit(bytes[i + 1])? * 16 + hex_digit(bytes[i + 2])?))
            .flatten();
        match pair {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

fn lowercase_escapes(encoded: &str) -> String {
    static ESCAPE: LazyLock<Regex> = LazyLock::new(|| re("%[0-9A-F]{2}"));
    ESCAPE.replace_all(encoded, |c: &Captures| c[0].to_ascii_lowercase()).into_owned()
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The base64 characters `secret` produces wherever it starts inside a longer encoded value
/// (`client_id:secret`), one string per alignment.
fn embedded_base64(secret: &str) -> Vec<String> {
    (0..3usize)
        .flat_map(|offset| {
            let mut bytes = vec![0u8; offset];
            bytes.extend_from_slice(secret.as_bytes());
            let first = (offset * 8).div_ceil(6);
            let end = bytes.len() * 8 / 6;
            [STANDARD_NO_PAD.encode(&bytes)[first..end].to_string(), URL_SAFE_NO_PAD.encode(&bytes)[first..end].to_string()]
        })
        .filter(|s| s.len() >= MIN_LITERAL)
        .collect()
}

/// The written forms a secret can take in output.
fn variants(secret: &str) -> Vec<String> {
    let form = percent_encode(secret);
    let percent = form.replace('+', "%20");
    let json = serde_json::to_string(secret).unwrap_or_default();
    let json = json.trim_start_matches('"').strip_suffix('"').unwrap_or_default().to_string();
    let mut all = vec![
        lowercase_escapes(&form),
        lowercase_escapes(&percent),
        form,
        percent,
        json.replace('/', "\\/"),
        json,
        html_escape(secret),
        html_escape(secret).replace('\'', "&#39;"),
        html_escape(secret).replace('\'', "&#x27;"),
    ];
    all.extend(embedded_base64(secret));
    all.push(secret.to_string());
    all
}

/// Finds where the value after a secret name ends. Returns the byte range to hide within
/// `rest`, or None when there is nothing to hide.
fn value_range(rest: &str, name: &str) -> Option<(usize, usize)> {
    for entity in ["&quot;", "&#34;", "&#39;", "&#x22;", "&#x27;"] {
        if let Some(inner) = rest.strip_prefix(entity) {
            let len = inner.find(entity).unwrap_or(inner.len());
            return (len > 0).then_some((entity.len(), entity.len() + len));
        }
    }

    let slashes = rest.len() - rest.trim_start_matches('\\').len();
    if let Some(quote @ ('"' | '\'')) = rest[slashes..].chars().next() {
        let start = slashes + 1;
        let end = closing_quote(&rest[start..], quote, slashes).map_or(rest.len(), |len| start + len);
        return (end > start).then_some((start, end));
    }

    if rest.starts_with(['[', '{']) && !rest.starts_with(PLACEHOLDER) {
        let close = if rest.starts_with('[') { ']' } else { '}' };
        return Some((0, rest.find(close).map_or(rest.len(), |i| i + 1)));
    }

    let mut end = bare_end(rest);
    let scheme = &rest[..end];
    if ["bearer", "basic", "dpop", "token", "negotiate"].iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
        let gap = rest[end..].len() - rest[end..].trim_start_matches([' ', '\t']).len();
        if gap > 0 {
            end += gap + bare_end(&rest[end + gap..]);
        }
    }
    let value = &rest[..end];
    let word = value.trim_end_matches(['.', ',', ':', ';', ')', '}', ']']).to_ascii_lowercase();
    let keep = value.is_empty()
        || PLAIN_WORDS.contains(&word.as_str())
        || (is_code_name(name) && CODE_NUMBER.is_match(value));
    (!keep).then_some((0, end))
}

/// The closing quote for a value opened by a quote behind `slashes` backslashes. More
/// backslashes than that mean an escaped quote inside the value.
fn closing_quote(text: &str, quote: char, slashes: usize) -> Option<usize> {
    let mut run = 0;
    for (i, c) in text.char_indices() {
        if c == quote && (run <= slashes || (slashes == 0 && run % 2 == 0)) {
            return Some(i - run.min(slashes));
        }
        run = if c == '\\' { run + 1 } else { 0 };
    }
    None
}

fn bare_end(text: &str) -> usize {
    for (i, c) in text.char_indices() {
        let stops = match c {
            '&' | '"' | '\'' | '<' | '>' => true,
            ',' | ';' => ends_list_item(&text[i + 1..]),
            '}' | ')' => text[i + 1..].chars().next().is_none_or(|n| n.is_whitespace() || matches!(n, '}' | ')' | ',' | ']')),
            _ => c.is_whitespace(),
        };
        if stops {
            return i;
        }
    }
    text.len()
}

/// After a comma or semicolon: true when a new item follows rather than more of the value.
fn ends_list_item(rest: &str) -> bool {
    let Some(next) = rest.chars().next() else {
        return true;
    };
    let name = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    next.is_whitespace() || matches!(next, '"' | '\'') || (name.len() < rest.len() && name.starts_with(['=', ':']))
}

/// Opaque credentials rather than words: "Bearer token" and "Basic authentication" are prose.
fn looks_like_credential(scheme: &str, value: &str) -> bool {
    let value = value.trim_end_matches('.');
    let decodes_to_pair = || {
        [STANDARD, URL_SAFE]
            .iter()
            .map(|engine| engine.decode(value))
            .chain([STANDARD_NO_PAD, URL_SAFE_NO_PAD].iter().map(|engine| engine.decode(value)))
            .any(|decoded| decoded.is_ok_and(|bytes| bytes.contains(&b':')))
    };
    if scheme.eq_ignore_ascii_case("basic") && decodes_to_pair() {
        return true;
    }
    value.len() >= 16
        || value.chars().any(|c| c.is_ascii_digit() || matches!(c, '.' | '_' | '~' | '+' | '/' | '='))
        || value.chars().skip(1).any(|c| c.is_ascii_uppercase())
}

fn starts_with_json_object(segment: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(segment)
        .is_ok_and(|bytes| matches!(serde_json::from_slice::<Value>(&bytes), Ok(Value::Object(_))))
}

fn unquoted(value: &str) -> &str {
    value.trim_matches(['"', '\''])
}

/// Hides form values in `<input name="code" value="...">`, and the text of elements named (by
/// tag, `name` or `id`) after a secret.
fn redact_tag(caps: &Captures) -> String {
    let (tag, attributes, text) = (&caps[1], &caps[2], &caps[3]);
    let attribute_names_secret = ATTRIBUTE.captures_iter(attributes).any(|a| {
        let value = unquoted(&a[3]);
        match a[1].to_ascii_lowercase().as_str() {
            "name" | "id" | "itemprop" | "property" => is_secret_name(value),
            "type" => value.eq_ignore_ascii_case("password"),
            _ => false,
        }
    });
    let local_name = tag.rsplit(':').next().unwrap_or(tag);
    // `<code>` is ordinary HTML markup around error codes and samples.
    let tag_names_secret = local_name != "code" && is_secret_name(local_name);
    if !attribute_names_secret && !tag_names_secret {
        return caps[0].to_string();
    }
    let attributes = ATTRIBUTE.replace_all(attributes, |a: &Captures| {
        match a[1].to_ascii_lowercase().as_str() {
            "value" | "content" if !unquoted(&a[3]).is_empty() => format!("{}{}\"{}\"", &a[1], &a[2], PLACEHOLDER),
            _ => a[0].to_string(),
        }
    });
    let text = if text.trim().is_empty() { text } else { PLACEHOLDER };
    format!("<{}{}>{}", tag, attributes, text)
}

/// Every literal is at least this long.
fn literal_start(bytes: &[u8]) -> [u8; MIN_LITERAL] {
    let mut start = [0; MIN_LITERAL];
    start.copy_from_slice(&bytes[..MIN_LITERAL]);
    start
}

/// Hides secrets in text, JSON, URLs and headers.
pub struct Redactor {
    /// Written forms of the known secrets, longest first so a short one never splits a long one.
    literals: Vec<String>,
    /// Which literals begin with these bytes, so that a text is searched only for the ones it
    /// can contain.
    by_start: HashMap<[u8; MIN_LITERAL], Vec<usize>>,
    short_literals: HashSet<String>,
}

impl Redactor {
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut literals = HashSet::new();
        let mut short_literals = HashSet::new();
        for secret in secrets {
            let secret = secret.as_ref().trim();
            if PROTOCOL_WORDS.iter().any(|word| word.eq_ignore_ascii_case(secret)) {
                continue;
            }
            if secret.len() >= MIN_LITERAL {
                literals.extend(variants(secret).into_iter().filter(|v| !v.is_empty()));
            } else if secret.len() >= MIN_SHORT_LITERAL
                && secret.chars().any(|c| c.is_ascii_digit())
                && secret.chars().any(|c| c.is_ascii_alphabetic())
            {
                short_literals.insert(secret.to_string());
            }
        }
        let mut literals: Vec<String> = literals.into_iter().collect();
        literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let mut by_start: HashMap<_, Vec<usize>> = HashMap::new();
        for (index, literal) in literals.iter().enumerate() {
            by_start.entry(literal_start(literal.as_bytes())).or_default().push(index);
        }
        Self { literals, by_start, short_literals }
    }

    /// A response body: JSON is redacted by structure and re-serialized, anything else as text.
    pub fn body(&self, body: &str) -> String {
        match serde_json::from_str::<Value>(body) {
            Ok(value @ (Value::Object(_) | Value::Array(_))) => {
                serde_json::to_string_pretty(&self.json(&value)).unwrap_or_else(|_| PLACEHOLDER.to_string())
            }
            _ => self.text(body),
        }
    }

    pub fn json(&self, value: &Value) -> Value {
        self.json_at(value, "", 0)
    }

    pub fn headers(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        headers
            .iter()
            .map(|(name, value)| {
                let value = if is_secret_name(name) { PLACEHOLDER.to_string() } else { self.text(value) };
                (name.clone(), value)
            })
            .collect()
    }

    /// Any text, including URLs, form bodies and HTML.
    pub fn text(&self, text: &str) -> String {
        self.text_at(text, 0)
    }

    /// For text that was cut off before this redactor saw it: removes an ending that may be the
    /// first part of a known secret.
    pub fn hide_cut_end(&self, text: &str) -> String {
        let cut = self
            .literals
            .iter()
            .filter_map(|literal| {
                let parts = (MIN_CUT_PART..literal.len()).rev().filter(|end| literal.is_char_boundary(*end));
                parts.map(|end| &literal[..end]).find(|part| text.ends_with(part)).map(str::len)
            })
            .max();
        match cut {
            Some(len) => format!("{}{}", &text[..text.len() - len], PLACEHOLDER),
            None => text.to_string(),
        }
    }

    fn json_at(&self, value: &Value, parent: &str, depth: usize) -> Value {
        match value {
            Value::String(s) => Value::String(self.json_string(s, depth)),
            Value::Array(items) => {
                // Header lists are often serialized as [name, value] pairs.
                if let [Value::String(name), Value::String(_)] = items.as_slice() {
                    if matches!(normalize(name).as_str(), "authorization" | "proxyauthorization" | "cookie" | "setcookie") {
                        return Value::Array(vec![Value::String(name.clone()), PLACEHOLDER.into()]);
                    }
                }
                Value::Array(items.iter().map(|item| self.json_at(item, parent, depth)).collect())
            }
            Value::Object(map) => Value::Object(self.json_object(map, parent, depth)),
            other => other.clone(),
        }
    }

    fn json_object(&self, map: &Map<String, Value>, parent: &str, depth: usize) -> Map<String, Value> {
        let names_secret = ["name", "key"]
            .iter()
            .any(|label| map.get(*label).and_then(Value::as_str).is_some_and(is_secret_name));
        let is_jwk = map.contains_key("kty");
        map.iter()
            .map(|(key, value)| {
                let error_code = key == "code"
                    && matches!(parent, "error" | "errors")
                    && value.as_str().is_some_and(|s| SYMBOLIC_ERROR_CODE.is_match(s));
                let secret = is_secret_name(key)
                    || (names_secret && key == "value")
                    || (is_jwk && JWK_PRIVATE.contains(&key.as_str()));
                let redacted = if error_code || !secret {
                    self.json_at(value, key, depth)
                } else {
                    hide_leaves(value, normalize(key) == "code")
                };
                (self.text_at(key, depth), redacted)
            })
            .collect()
    }

    fn json_string(&self, text: &str, depth: usize) -> String {
        if text.trim_start().starts_with(['{', '[', '"']) {
            if let Ok(value @ (Value::Object(_) | Value::Array(_) | Value::String(_))) = serde_json::from_str::<Value>(text) {
                if depth >= MAX_DEPTH {
                    return PLACEHOLDER.to_string();
                }
                return self.json_at(&value, "", depth + 1).to_string();
            }
        }
        self.text_at(text, depth)
    }

    fn text_at(&self, text: &str, depth: usize) -> String {
        let mut out = self.hide_literals(text);
        replace(&mut out, &PRIVATE_KEY, |_| PLACEHOLDER.to_string());
        replace(&mut out, &USERINFO, |c| format!("{}{}@", &c[1], PLACEHOLDER));
        replace(&mut out, &HEADER_LINE, |c| format!("{}{}{}", &c[1], &c[2], PLACEHOLDER));
        replace(&mut out, &TAG, redact_tag);
        replace(&mut out, &LABELLED_CELL, |c| {
            if is_secret_name(&c[2]) && !c[4].trim().is_empty() {
                format!("{}{}{}{}", &c[1], &c[2], &c[3], PLACEHOLDER)
            } else {
                c[0].to_string()
            }
        });
        replace(&mut out, &PERCENT_RUN, |c| self.redact_percent_run(&c[0], depth));
        out = hide_named_values(&out);
        out = hide_scheme_credentials(&out);
        replace(&mut out, &JWT, |_| PLACEHOLDER.to_string());
        replace(&mut out, &JWT_CANDIDATE, |c| {
            let header = c[0].split('.').next().unwrap_or_default();
            if starts_with_json_object(header) { PLACEHOLDER.to_string() } else { c[0].to_string() }
        });
        out
    }

    fn hide_literals(&self, text: &str) -> String {
        let mut out = text.to_string();
        let mut candidates: Vec<usize> = Vec::new();
        if !self.by_start.is_empty() {
            let starts = text.as_bytes().windows(MIN_LITERAL).map(literal_start);
            candidates.extend(starts.filter_map(|start| self.by_start.get(&start)).flatten());
            candidates.sort_unstable();
            candidates.dedup();
        }
        for literal in candidates.into_iter().map(|index| &self.literals[index]) {
            if out.contains(literal.as_str()) {
                out = out.replace(literal.as_str(), PLACEHOLDER);
            }
        }
        self.hide_short_literals(out)
    }

    /// Hides short secrets that stand alone. What is hidden next to one counts as a separator,
    /// so hiding one can make another stand alone; ones that overlap are all hidden.
    fn hide_short_literals(&self, text: String) -> String {
        if self.short_literals.is_empty() {
            return text;
        }
        let in_word = |c: char| c.is_alphabetic() || c.is_ascii_digit() || matches!(c, '_' | '-');
        let mut found: Vec<(usize, usize)> = Vec::new();
        for (at, _) in text.char_indices() {
            for end in (MIN_SHORT_LITERAL..MIN_LITERAL).map(|len| at + len) {
                if text.get(at..end).is_some_and(|part| self.short_literals.contains(part)) {
                    found.push((at, end));
                }
            }
        }
        if found.is_empty() {
            return text;
        }
        let mut touching: HashMap<usize, Vec<usize>> = HashMap::new();
        for (index, (start, end)) in found.iter().enumerate() {
            touching.entry(*start).or_default().push(index);
            touching.entry(*end).or_default().push(index);
        }
        let mut hidden = vec![false; text.len()];
        let mut waiting: Vec<usize> = (0..found.len()).collect();
        while let Some(index) = waiting.pop() {
            let (start, end) = found[index];
            let free_before = start == 0 || hidden[start - 1] || !text[..start].chars().next_back().is_some_and(in_word);
            let free_after = end == text.len() || hidden[end] || !text[end..].chars().next().is_some_and(in_word);
            if !free_before || !free_after {
                continue;
            }
            for (at, hidden) in hidden.iter_mut().enumerate().take(end).skip(start) {
                if !std::mem::replace(hidden, true) {
                    waiting.extend([at, at + 1].iter().filter_map(|edge| touching.get(edge)).flatten());
                }
            }
        }
        let mut out = String::with_capacity(text.len());
        for (at, c) in text.char_indices() {
            if !hidden[at] {
                out.push(c);
            } else if at == 0 || !hidden[at - 1] {
                out.push_str(PLACEHOLDER);
            }
        }
        out
    }

    /// Percent-encoded text can hold a whole nested URL, form or JSON document.
    fn redact_percent_run(&self, run: &str, depth: usize) -> String {
        let decoded = percent_decode(run);
        if decoded == run {
            return run.to_string();
        }
        if depth >= MAX_DEPTH {
            return PLACEHOLDER.to_string();
        }
        let redacted = self.json_string(&decoded, depth + 1);
        // Reformatting alone, such as JSON whitespace, is not a reason to rewrite the run.
        if !redacted.contains(PLACEHOLDER) {
            return run.to_string();
        }
        percent_encode(&redacted).replace("%5BREDACTED%5D", PLACEHOLDER)
    }
}

fn replace(text: &mut String, pattern: &Regex, replacement: impl Fn(&Captures) -> String) {
    if let Cow::Owned(changed) = pattern.replace_all(text, |c: &Captures| replacement(c)) {
        *text = changed;
    }
}

/// Hides every string and number below a secret name. Numeric `code` values are protocol
/// error codes, not authorization codes.
fn hide_leaves(value: &Value, keep_numbers: bool) -> Value {
    match value {
        Value::String(s) if s.is_empty() => value.clone(),
        Value::String(_) => PLACEHOLDER.into(),
        Value::Number(_) if keep_numbers => value.clone(),
        Value::Number(_) => PLACEHOLDER.into(),
        Value::Array(items) => Value::Array(items.iter().map(|item| hide_leaves(item, keep_numbers)).collect()),
        Value::Object(map) => {
            Value::Object(map.iter().map(|(k, v)| (k.clone(), hide_leaves(v, keep_numbers))).collect())
        }
        Value::Bool(_) | Value::Null => value.clone(),
    }
}

/// True when the last words before a separator name a secret ("the client secret", "code"),
/// except for the codes that describe an outcome ("error code").
fn ends_in_secret_name(words: &str) -> bool {
    let words: Vec<&str> = words.split(' ').collect();
    if let [.., kind, "code" | "Code"] = words.as_slice() {
        if ["error", "status", "exit", "response", "reason", "result"].iter().any(|k| kind.eq_ignore_ascii_case(k)) {
            return false;
        }
    }
    (0..words.len()).any(|first| is_secret_name(&words[first..].join(" ")))
}

/// `name=value` and `name: value`, quoted or not, wherever the name is a secret one. A name
/// that is not secret is stepped over without its value, which may hold a pair of its own.
fn hide_named_values(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut position = 0;
    while let Some(caps) = NAME_AND_SEPARATOR.captures_at(text, position) {
        let (Some(whole), Some(name)) = (caps.get(0), caps.name("name")) else {
            break;
        };
        position = whole.end();
        let name = percent_decode(name.as_str());
        if !ends_in_secret_name(&name) {
            continue;
        }
        let Some((start, end)) = value_range(&text[position..], &name) else {
            continue;
        };
        out.push_str(&text[copied..position + start]);
        out.push_str(PLACEHOLDER);
        position += end;
        copied = position;
    }
    out.push_str(&text[copied..]);
    out
}

fn hide_scheme_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for caps in SCHEME_CREDENTIAL.captures_iter(text) {
        let Some(value) = caps.get(3) else {
            continue;
        };
        let after = text[value.end()..].chars().next();
        // `Bearer realm="x"` and `Bearer error=invalid_token` are challenge parameters.
        let is_parameter = value.as_str().ends_with('=') && after.is_some_and(|c| !c.is_whitespace() && c != ',');
        if is_parameter || !looks_like_credential(&caps[1], value.as_str()) {
            continue;
        }
        out.push_str(&text[copied..value.start()]);
        out.push_str(PLACEHOLDER);
        copied = value.end();
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plain() -> Redactor {
        Redactor::new(Vec::<String>::new())
    }

    #[track_caller]
    fn assert_hidden(output: &str, secrets: &[&str]) {
        for secret in secrets {
            assert!(!output.contains(secret), "{secret} survived in: {output}");
        }
        assert!(output.contains("REDACTED"), "nothing was hidden in: {output}");
    }

    #[track_caller]
    fn assert_kept(output: &str, parts: &[&str]) {
        for part in parts {
            assert!(output.contains(part), "{part} is missing from: {output}");
        }
    }

    const JWT_SAMPLE: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwbGFudGVkIn0.c2lnbmF0dXJlLXBsYW50ZWQ";

    const ALL_SECRET_NAMES: &[&str] = &[
        "access_token", "refresh_token", "id_token", "token", "client_secret", "code", "code_verifier", "password",
        "assertion", "client_assertion", "subject_token", "actor_token", "device_code", "user_code",
        "registration_access_token", "initial_access_token", "api_key", "private_key", "login_token",
        "id_token_hint", "auth_req_id", "authorization_code",
    ];

    /// snake_case in the other common styles.
    fn styles(name: &str) -> Vec<String> {
        let camel: String = name
            .split('_')
            .enumerate()
            .map(|(i, part)| if i == 0 { part.to_string() } else { part[..1].to_uppercase() + &part[1..] })
            .collect();
        vec![
            name.to_string(),
            name.to_uppercase(),
            name.replace('_', "-"),
            name.replace('_', ""),
            name.replace('_', " "),
            camel[..1].to_uppercase() + &camel[1..],
            camel,
        ]
    }

    #[test]
    fn every_secret_name_is_hidden_in_every_style_and_format() {
        for (i, name) in ALL_SECRET_NAMES.iter().enumerate() {
            for style in styles(name) {
                let secret = format!("planted{i}Val9zq");
                let r = plain();
                let json_body = r.body(&json!({ &style: secret, "scope": "openid" }).to_string());
                assert_hidden(&json_body, &[&secret]);
                assert_kept(&json_body, &["openid"]);
                let nested = r.body(&json!({ "a": [{ "b": { &style: [secret] } }] }).to_string());
                assert_hidden(&nested, &[&secret]);
                let embedded = r.body(&json!({ "log": json!({ &style: secret }).to_string() }).to_string());
                assert_hidden(&embedded, &[&secret]);
                assert_hidden(&r.text(&format!("before \"{style}\": \"{secret}\", after")), &[&secret]);
                assert_hidden(&r.text(&format!("before \\\"{style}\\\":\\\"{secret}\\\" after")), &[&secret]);
                assert_hidden(&r.text(&format!("&quot;{style}&quot;:&quot;{secret}&quot;")), &[&secret]);
                assert_hidden(&r.text(&format!("{style}: {secret}")), &[&secret]);
                assert_hidden(&r.text(&format!("<input value=\"{secret}\" name='{style}'>")), &[&secret]);
                if !style.contains(' ') {
                    let form = r.text(&format!("x=1&{style}={secret}&token_type=bearer"));
                    assert_hidden(&form, &[&secret]);
                    assert_kept(&form, &["x=1", "token_type=bearer"]);
                    let url = r.text(&format!("https://h.test/p?{style}={secret}#frag&{style}={secret}"));
                    assert_hidden(&url, &[&secret]);
                    assert_kept(&url, &["https://h.test/p?"]);
                }
            }
        }
    }

    #[test]
    fn diagnostics_survive_in_json() {
        let body = json!({
            "error": "invalid_grant",
            "error_description": "The authorization code has expired",
            "error_uri": "https://h.test/errors?id=4",
            "status": 400,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid offline_access",
            "client_id": "my-client",
            "grant_types_supported": ["authorization_code", "password", "refresh_token"],
            "response_types_supported": ["code", "token"],
            "token_endpoint": "https://h.test/token",
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
            "code_challenge_methods_supported": ["S256"],
            "client_secret_expires_at": 0,
            "authorization_endpoint": "https://h.test/authorize",
        });
        assert_eq!(plain().json(&body), body);
    }

    #[test]
    fn diagnostics_survive_in_text() {
        for text in [
            "Browser closed before authorization completed",
            "Authorization failed: access_denied: The user said no",
            "No refresh token stored for this config",
            "error sending request for url (http://localhost:9500/token): Connection refused (os error 61)",
            "Unexpected HTTP status 401",
            "JSON-RPC error: {\"code\":-32600,\"message\":\"Invalid Request\"}",
            "error code: ECONNRESET, status code: 503, code: 404",
            "Bearer realm=\"mcp\", error=\"invalid_token\", resource_metadata=\"https://h.test/.well-known/x\", scope=\"a b\"",
            "Bearer error=invalid_token",
            "The Bearer token is missing. Use Basic authentication",
            "invalid token: expired",
            "error=invalid_token&error_description=The+token+expired&state=xyz",
            "https://h.test/authorize?response_type=code&client_id=abc&redirect_uri=http%3A%2F%2Flocalhost%3A5757%2Fcallback&code_challenge=Zm9v&code_challenge_method=S256",
            "Unsupported grant type: password",
            "urn:ietf:params:oauth:grant-type:device_code",
            "Nothing is answering at http://localhost:9500/token. Server \"mine\" on port 9500 is stopped",
        ] {
            assert_eq!(plain().text(text), text);
        }
    }

    #[test]
    fn numeric_json_codes_are_kept_and_string_codes_are_hidden() {
        let out = plain().json(&json!({ "error": { "code": -32600, "message": "Invalid Request" }, "code": "SplxlOBeZQ" }));
        assert_eq!(out, json!({ "error": { "code": -32600, "message": "Invalid Request" }, "code": PLACEHOLDER }));
        let out = plain().json(&json!({ "error": { "code": "invalid_api_key" } }));
        assert_eq!(out["error"]["code"], "invalid_api_key");
        let out = plain().json(&json!({ "error": { "code": "SplxlOBeZQ9" } }));
        assert_eq!(out["error"]["code"], PLACEHOLDER);
    }

    #[test]
    fn numeric_secrets_other_than_codes_are_hidden() {
        let out = plain().json(&json!({ "user_code": 81234567, "password": 998877, "token": { "value": "plantedQ" } }));
        assert_hidden(&out.to_string(), &["81234567", "998877", "plantedQ"]);
    }

    #[test]
    fn secret_headers_are_hidden_and_others_are_scanned() {
        let secret_names = [
            "Authorization", "proxy-authorization", "COOKIE", "Set-Cookie", "set-cookie2", "X-Api-Key", "X-Auth-Token",
            "X-Amz-Security-Token", "Mcp-Session-Id", "X-CSRF-Token",
        ];
        let mut headers: Vec<(String, String)> =
            secret_names.iter().enumerate().map(|(i, n)| (n.to_string(), format!("plantedheader{i}"))).collect();
        headers.push(("location".into(), "http://localhost/cb?code=plantedlocation&state=s1".into()));
        headers.push(("www-authenticate".into(), "Bearer realm=\"r\", error=\"invalid_token\"".into()));
        headers.push(("content-type".into(), "application/json".into()));
        let out = plain().headers(&headers);
        assert!(out.iter().all(|(_, v)| !v.contains("planted")), "{out:?}");
        assert_eq!(out[secret_names.len()].1, "http://localhost/cb?code=[REDACTED]&state=s1");
        assert_eq!(out[secret_names.len() + 1], headers[secret_names.len() + 1]);
        assert_eq!(out[secret_names.len() + 2], headers[secret_names.len() + 2]);
    }

    #[test]
    fn header_lines_in_text_are_hidden() {
        let out = plain().text("GET / HTTP/1.1\r\nAuthorization: Bearer lowercaseopaque\r\nCookie: sid=\"plantedA\"; b=plantedB\r\nAccept: */*\r\nproxy-authorization: Basic YTpi");
        assert_hidden(&out, &["lowercaseopaque", "plantedA", "plantedB", "YTpi"]);
        assert_kept(&out, &["Accept: */*", "HTTP/1.1"]);
    }

    #[test]
    fn urls_hide_userinfo_query_and_fragment() {
        let out = plain().text("see https://user:plantedpw@h.test/cb?code=plantedcode&state=s#access_token=plantedtok&expires_in=60 now");
        assert_hidden(&out, &["plantedpw", "plantedcode", "plantedtok"]);
        assert_kept(&out, &["https://[REDACTED]@h.test/cb?", "state=s", "expires_in=60", " now"]);
        assert_hidden(&plain().text("https://us@er:plantedpw@h.test/"), &["plantedpw"]);
        assert_hidden(&plain().text(r"https:\/\/user:plantedpw@h.test\/"), &["plantedpw"]);
    }

    #[test]
    fn percent_encoded_content_is_unpacked() {
        let inner = percent_encode("https://u:plantedpw@h.test/cb?code=plantedcode&state=s");
        let out = plain().text(&format!("https://h.test/?next={inner}&scope=a"));
        assert_hidden(&out, &["plantedpw", "plantedcode"]);
        assert_kept(&out, &["scope=a", "state%3Ds"]);

        let twice = percent_encode(&inner);
        assert_hidden(&plain().text(&format!("https://h.test/?next={twice}")), &["plantedpw", "plantedcode"]);

        let encoded_json = percent_encode("{\"access_token\":\"plantedtok\",\"n\":1}");
        assert_hidden(&plain().text(&format!("https://h.test/?data={encoded_json}")), &["plantedtok"]);
        assert_hidden(&plain().text("access%5Ftoken=plantedtok&x=1"), &["plantedtok"]);
        assert_hidden(&plain().text("data%5Bcode%5D=plantedtok"), &["plantedtok"]);
        assert_hidden(&plain().text("x=Bearer%20plantedtok9"), &["plantedtok9"]);

        let mut deep = "code=plantedcode&x=%20".to_string();
        for _ in 0..8 {
            deep = percent_encode(&deep);
        }
        assert!(!plain().text(&format!("next={deep}")).contains("plantedcode"));
    }

    #[test]
    fn json_inside_strings_is_unpacked_to_a_limit() {
        let mut value = json!({ "client_secret": "plantedsecret", "scope": "a" });
        for _ in 0..3 {
            value = json!({ "inner": value.to_string() });
        }
        let out = plain().body(&value.to_string());
        assert_hidden(&out, &["plantedsecret"]);
        assert_kept(&out, &["scope"]);
        for _ in 0..4 {
            value = json!({ "inner": value.to_string() });
        }
        assert_hidden(&plain().body(&value.to_string()), &["plantedsecret"]);
        assert_hidden(&plain().body("\"{\\\"password\\\":\\\"plantedsecret\\\"}\""), &["plantedsecret"]);
    }

    #[test]
    fn json_pairs_and_private_keys_are_hidden() {
        let out = plain().json(&json!({
            "params": [{ "name": "refresh_token", "value": "plantedpair" }, { "name": "scope", "value": "openid" }],
            "headers": [["Authorization", "plantedarray"], ["accept", "text/html"]],
            "jwk": { "kty": "RSA", "n": "modulus", "e": "AQAB", "d": "plantedexponent", "p": "plantedprime" },
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nplantedpem\n-----END RSA PRIVATE KEY-----",
        }));
        let text = out.to_string();
        assert_hidden(&text, &["plantedpair", "plantedarray", "plantedexponent", "plantedprime", "plantedpem"]);
        assert_kept(&text, &["openid", "text/html", "modulus", "AQAB"]);
    }

    #[test]
    fn malformed_and_streamed_json_is_hidden() {
        let out = plain().text("data: {\"access_token\":\"planted1\",\"scope\":\"a\"}\n\ndata: {\"refresh_token\" : \"planted\\\"2\", \"expires_in\": 5}");
        assert_hidden(&out, &["planted1", "planted\\\"2", "\"2"]);
        assert_kept(&out, &["\"scope\":\"a\"", "\"expires_in\": 5"]);
        assert_hidden(&plain().text("{\"access_token\":\"plantedunterminated and more"), &["plantedunterminated", "more"]);
        assert_hidden(&plain().text("{'client_secret': 'planted3'"), &["planted3"]);
        assert_hidden(&plain().text("\"token\": [\"planted4\", \"planted5\"], x"), &["planted4", "planted5"]);
    }

    #[test]
    fn html_forms_tables_and_elements_are_hidden() {
        let out = plain().text(
            "<form><input type=\"hidden\" name=\"id_token\" value=\"planted1\"/><input value='planted2' name=code>\
             <input type=password value=planted3><textarea id=\"refresh-token\">planted4</textarea>\
             <access_token>planted5</access_token><saml:Assertion>planted6</saml:Assertion>\
             <table><tr><th>Client Secret</th><td class=\"v\">planted7</td></tr></table>\
             <input name=\"username\" value=\"alice\"><code>invalid_grant</code><h1>Login failed</h1></form>",
        );
        assert_hidden(&out, &["planted"]);
        assert_kept(&out, &["alice", "invalid_grant", "Login failed"]);
        let entity = plain().text("<pre>{&quot;password&quot;: &quot;planted8&quot;, &#34;code&#34;:&#34;planted9&#34;}</pre><a href=\"/cb?x=1&amp;code=planted10&amp;state=s\">");
        assert_hidden(&entity, &["planted"]);
        assert_kept(&entity, &["state=s"]);
    }

    #[test]
    fn credentials_and_jwts_are_hidden_by_shape() {
        let basic = STANDARD.encode("id:plantedpw");
        let spaced_jwt = format!("{}.{}.sigplanted", URL_SAFE_NO_PAD.encode("{ \"alg\": \"none\" }"), URL_SAFE_NO_PAD.encode("{}"));
        for (text, secret) in [
            ("sent Bearer plantedOpaque9 to it".to_string(), "plantedOpaque9"),
            ("sent bearer abcdefghijklmnopqrst".to_string(), "abcdefghijklmnopqrst"),
            (format!("sent Basic {basic}."), basic.as_str()),
            ("Basic YTpi".to_string(), "YTpi"),
            (format!("got {JWT_SAMPLE}, ok"), JWT_SAMPLE),
            (format!("x{JWT_SAMPLE}"), "c2lnbmF0dXJl"),
            (format!("{}..iv.cipherplanted.tag", "eyJhbGciOiJkaXIifQ"), "cipherplanted"),
            ("cut eyJhbGciOiJIUzI1NiJ9eyJzdWIiOi".to_string(), "eyJhbGci"),
            (format!("odd {spaced_jwt}"), "sigplanted"),
        ] {
            assert_hidden(&plain().text(&text), &[secret]);
        }
        let host = "example-host.something-long.example.com";
        assert_eq!(plain().text(host), host);
    }

    #[test]
    fn known_secrets_are_hidden_in_every_written_form() {
        let secret = "s3cr/et+pl&nt<ed \"q\"=";
        let r = Redactor::new([secret]);
        let percent: String = percent_encode(secret);
        let forms = [
            secret.to_string(),
            percent.clone(),
            lowercase_escapes(&percent),
            percent.replace('+', "%20"),
            serde_json::to_string(secret).unwrap(),
            html_escape(secret),
        ];
        for form in &forms {
            let out = r.text(&format!("<{form}>"));
            assert_hidden(&out, &[form, "cr/et", "cr%2Fet", "cr%2fet"]);
        }
        assert_hidden(&r.body(&json!({ "echo": secret, "list": [secret], secret: 1 }).to_string()), &["pl&nt", "s3cr"]);
        for id in ["", "a", "ab", "abc", "client-1"] {
            for encoded in [
                STANDARD.encode(format!("{id}:{secret}")),
                URL_SAFE_NO_PAD.encode(format!("{id}:{secret}")),
                STANDARD.encode(format!("{id}:{percent}")),
            ] {
                let out = r.text(&format!("header was Basic {encoded} end"));
                assert_hidden(&out, &[&encoded]);
                assert_kept(&out, &["header was", "end"]);
            }
            let bare = STANDARD.encode(format!("{id}:{secret}"));
            let out = r.text(&format!("sent {bare}"));
            assert_hidden(&out, &[&bare[bare.len() / 2 - 6..bare.len() / 2 + 6]]);
        }
    }

    #[test]
    fn tiny_empty_and_protocol_literals_do_not_damage_output() {
        let r = Redactor::new(["", " ", "a", "abc", "9500", "secret", "password", "client_secret", "360000"]);
        let text = "abc a secret at 9500, 360000, password grant, client_secret missing";
        assert_eq!(r.text(text), text);
    }

    #[test]
    fn short_mixed_literals_match_whole_words_only() {
        let r = Redactor::new(["pw123"]);
        assert_eq!(r.text("pw123 pw123 xpw1234"), "[REDACTED] [REDACTED] xpw1234");
    }

    #[test]
    fn overlapping_literals_leave_no_tail() {
        let r = Redactor::new(["planted-token", "planted-token-longer"]);
        assert_eq!(r.text("planted-token-longer planted-token"), "[REDACTED] [REDACTED]");
        assert_eq!(r.text("token=planted-token-tail&x=1"), "token=[REDACTED]&x=1");
    }

    #[test]
    fn separators_inside_values_do_not_end_them_early() {
        assert_hidden(&plain().text("password=pl,ant;ed)x&y=1"), &["pl,", "ant", "ed)"]);
        let list = plain().text("token=planted, error=invalid_token");
        assert_hidden(&list, &["planted"]);
        assert_kept(&list, &["error=invalid_token"]);
        assert_kept(&plain().text("{access_token: planted, scope: a}"), &["scope: a}"]);
        assert_hidden(&plain().text("authorization=Bearer plantedword end"), &["plantedword"]);
    }

    #[test]
    fn redaction_is_stable_when_repeated() {
        let r = Redactor::new(["plantedknown"]);
        for text in [
            "https://u:p@h.test/?code=abc&next=https%3A%2F%2Fx%3Fcode%3Dabc#id_token=zzz",
            "{\"access_token\":\"abc\"",
            "Authorization: Bearer abc\nplantedknown code: xyz",
            "<input name=code value=abc>",
        ] {
            let once = r.text(text);
            assert_eq!(r.text(&once), once);
        }
    }

    #[test]
    fn arbitrary_unicode_and_punctuation_never_panics() {
        let alphabet = ["é", "😀", "%", "%2", "%C3", "\\", "\"", "'", "code", "=", ":", "token", "&", "&quot;", "<", ">", "[", "{", "}", " ", "\n", "Bearer", "eyJ", ".", "://", "@", "ß="];
        let r = Redactor::new(["sécrét-ß-ünï"]);
        let mut seed = 7u64;
        for _ in 0..4000 {
            let text: String = (0..12)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    alphabet[(seed >> 33) as usize % alphabet.len()]
                })
                .collect();
            r.body(&text);
        }
        assert_hidden(&r.text("x sécrét-ß-ünï y"), &["sécrét"]);
    }

    #[test]
    fn secrets_in_json_collects_values_under_secret_names() {
        let mut found = secrets_in_json(r#"{"access_token":"a1","nested":[{"client_secret":"b2"}],"scope":"c","code":5}"#);
        found.sort();
        assert_eq!(found, ["a1", "b2"]);
        assert!(secrets_in_json("not json").is_empty());
    }

    #[test]
    fn a_cut_off_known_secret_is_removed_from_the_end() {
        let r = Redactor::new(["plantedliteral01"]);
        for len in MIN_CUT_PART..16 {
            assert_eq!(r.hide_cut_end(&format!("x {}", &"plantedliteral01"[..len])), format!("x {PLACEHOLDER}"));
        }
        assert_eq!(r.hide_cut_end("x planted elsewhere"), "x planted elsewhere");
    }

    #[test]
    fn touching_short_secrets_are_all_hidden() {
        for (secrets, text) in [
            (["ab12c", "$a1b2"], "x ab12c$a1b2 y"),
            (["a1b2$", "ab12c"], "x a1b2$ab12c y"),
            (["ab1$$", "$$cd3"], "x ab1$$$cd3 y"),
            (["ab12c", "zz9zz"], "x ab12c zz9zz y"),
            (["ab12c", "zz9zz"], "x \u{bd}ab12c\u{b2} y"),
        ] {
            let shown = Redactor::new(secrets).text(text);
            assert!(!secrets.iter().any(|secret| shown.contains(&secret[..3])), "{text}: {shown}");
        }
        assert_eq!(Redactor::new(["ab12c"]).text("xab12c ab12cx"), "xab12c ab12cx");
    }
}
