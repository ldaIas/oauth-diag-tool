// Copyright 2026 Sam Sovereign
// SPDX-License-Identifier: Apache-2.0

//! Captured bodies: how much of one was kept, and what it says as text.

use serde_json::Value;

use super::facts::header;
use super::MAX_BODY_BYTES;
use crate::redact::{self, Redactor, PLACEHOLDER};

/// How far back to look for a place to cut unfinished text.
const MAX_TAIL: usize = 8 * 1024;
const MAX_JSON_DEPTH: usize = 64;
/// Stands around the place of a data block; what it stands for is already redacted.
const BLOCK: char = '\u{e000}';

#[derive(Clone, Copy, Default, PartialEq)]
enum Progress {
    /// Its end was seen, or there is no body.
    #[default]
    Complete,
    NotRead,
    Partial,
}

/// A body as far as it was seen, up to the size limit.
#[derive(Clone, Default)]
pub struct Body {
    bytes: Vec<u8>,
    over_limit: bool,
    progress: Progress,
}

impl Body {
    /// One whose bytes are still to come.
    pub fn expected() -> Self {
        Self { progress: Progress::NotRead, ..Self::default() }
    }

    pub fn whole(bytes: &[u8]) -> Self {
        let mut body = Self::expected();
        body.push(bytes);
        body.end();
        body
    }

    pub fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let room = MAX_BODY_BYTES - self.bytes.len();
        self.over_limit |= chunk.len() > room;
        self.bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
        self.progress = Progress::Partial;
    }

    pub fn end(&mut self) {
        self.progress = Progress::Complete;
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn truncated(&self) -> bool {
        self.over_limit || self.progress == Progress::Partial
    }

    pub fn not_read(&self) -> bool {
        self.progress == Progress::NotRead
    }

    /// The text in the charset it is in. None when that is not known here, which would let a
    /// secret pass unrecognized.
    pub fn decoded(&self, headers: &[(String, String)]) -> Option<String> {
        if header(headers, "content-encoding").is_some_and(|value| !value.trim().eq_ignore_ascii_case("identity")) {
            return None;
        }
        let bytes = self.bytes.as_slice();
        let content_type = header(headers, "content-type").unwrap_or_default().to_ascii_lowercase();
        let charset = parameter(&content_type, "charset").unwrap_or_default();
        let text = match (bytes, charset.as_str()) {
            ([0xef, 0xbb, 0xbf, rest @ ..], _) => utf8(rest),
            ([0xff, 0xfe, rest @ ..], _) => utf16(rest, u16::from_le_bytes),
            ([0xfe, 0xff, rest @ ..], _) => utf16(rest, u16::from_be_bytes),
            (_, "utf-16le" | "utf-16") => utf16(bytes, u16::from_le_bytes),
            (_, "utf-16be") => utf16(bytes, u16::from_be_bytes),
            (_, "iso-8859-1" | "latin1" | "windows-1252") => bytes.iter().map(|byte| char::from(*byte)).collect(),
            (_, "" | "utf-8" | "utf8" | "us-ascii" | "ascii") => utf8(bytes),
            _ => return None,
        };
        // Zero bytes are a wide encoding nobody named, or binary data.
        (!text.contains('\0')).then_some(text)
    }

    /// The text as it is, readable or not.
    pub fn text(&self, headers: &[(String, String)]) -> String {
        self.decoded(headers).unwrap_or_else(|| utf8(&self.bytes))
    }
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| unit([pair[0], pair[1]])).collect();
    String::from_utf16_lossy(&units)
}

fn parameter(header_value: &str, name: &str) -> Option<String> {
    header_value.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().trim_matches('"').to_string())
    })
}

enum Shape {
    Events,
    /// With its boundary.
    Multipart(Option<String>),
    Other,
}

const EVENT_FIELDS: [&str; 5] = ["data:", "event:", "id:", "retry:", ":"];

fn is_form_data(text: &str) -> bool {
    let is_disposition = |line: &str| {
        let line = line.to_ascii_lowercase();
        line.strip_prefix("content-disposition:").is_some_and(|value| value.trim_start().starts_with("form-data"))
    };
    text.lines().any(is_disposition)
}

fn shape(text: &str, headers: &[(String, String)]) -> Shape {
    let content_type = header(headers, "content-type").unwrap_or_default();
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("multipart/") {
        return Shape::Multipart(parameter(content_type, "boundary").filter(|boundary| !boundary.is_empty()));
    }
    if lower.starts_with("text/event-stream") || (EVENT_FIELDS.iter().any(|field| text.trim_start().starts_with(field)) && text.lines().any(|line| line.starts_with("data:"))) {
        return Shape::Events;
    }
    // Sent without its content type.
    let text = text.trim_start();
    if text.starts_with("--") && is_form_data(text) {
        let boundary = text.lines().next().unwrap_or_default()[2..].trim_end();
        return Shape::Multipart(Some(boundary.to_string()).filter(|boundary| !boundary.is_empty()));
    }
    Shape::Other
}

fn normalized_lines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// The data of one event, its lines joined as a client would.
fn event_data(event: &str) -> String {
    let lines: Vec<&str> = event.lines().filter_map(|line| line.strip_prefix("data:")).map(|data| data.strip_prefix(' ').unwrap_or(data)).collect();
    lines.join("\n")
}

/// A part's headers, field name and value.
fn parts<'a>(text: &'a str, boundary: &str) -> Vec<(&'a str, String, &'a str)> {
    text.split(&format!("--{boundary}"))
        .skip(1)
        .take_while(|part| !part.starts_with("--"))
        .map(|part| {
            let part = part.trim_start_matches("\r\n").trim_start_matches('\n');
            let (head, value) = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")).unwrap_or((part, ""));
            let disposition = head.lines().find(|line| line.to_ascii_lowercase().starts_with("content-disposition:")).unwrap_or_default();
            (head, parameter(disposition, "name").unwrap_or_default(), value.trim_end_matches(['\r', '\n']))
        })
        .collect()
}

/// Values that their place in the body marks as secret.
pub fn secrets(body: &Body, headers: &[(String, String)]) -> Vec<String> {
    let Some(text) = body.decoded(headers) else {
        return Vec::new();
    };
    match shape(&text, headers) {
        Shape::Events => normalized_lines(&text).split("\n\n").flat_map(|event| redact::secrets_in_json(&event_data(event))).collect(),
        Shape::Multipart(Some(boundary)) => parts(&text, &boundary)
            .into_iter()
            .filter(|(_, name, _)| redact::is_secret_name(name))
            .map(|(_, _, value)| value.to_string())
            .collect(),
        Shape::Multipart(None) => Vec::new(),
        Shape::Other => redact::secrets_in_json(&text),
    }
}

pub fn redacted(body: &Body, headers: &[(String, String)], redactors: &[&Redactor]) -> String {
    if body.bytes.is_empty() {
        return String::new();
    }
    let Some(text) = body.decoded(headers) else {
        return PLACEHOLDER.to_string();
    };
    let cut = body.truncated();
    let hidden = match shape(&text, headers) {
        Shape::Events => redact_events(&text, cut, redactors),
        Shape::Multipart(Some(boundary)) => redact_parts(&text, &boundary, cut, redactors),
        Shape::Multipart(None) => return PLACEHOLDER.to_string(),
        Shape::Other => redact_whole(&text, cut, redactors),
    };
    if cut { redactors.iter().fold(hidden, |text, redactor| redactor.hide_cut_end(&text)) } else { hidden }
}

fn redact_whole(text: &str, cut: bool, redactors: &[&Redactor]) -> String {
    let whole = if cut { without_cut_end(text) } else { text.to_string() };
    redactors.iter().fold(whole, |text, redactor| redactor.body(&text))
}

/// Data is redacted event by event. The other lines stay together, because a secret can take
/// more than one of them.
fn redact_events(text: &str, cut: bool, redactors: &[&Redactor]) -> String {
    let text = normalized_lines(text);
    let events: Vec<&str> = text.split("\n\n").collect();
    let last = events.len() - 1;
    let mut data_blocks = Vec::new();
    let rest: Vec<String> = events
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let mut lines: Vec<String> = event.lines().filter(|line| !line.starts_with("data:")).map(str::to_string).collect();
            let data = event_data(event);
            if !data.is_empty() {
                let shown = redact_whole(&data, cut && index == last, redactors);
                lines.push(format!("{BLOCK}{}{BLOCK}", data_blocks.len()));
                data_blocks.push(shown.lines().map(|line| format!("data: {line}")).collect::<Vec<_>>().join("\n"));
            }
            lines.join("\n")
        })
        .collect();
    // The line feed keeps the last data from counting as an unfinished word.
    let rest = redact_whole(&format!("{}{}", rest.join("\n\n"), if text.ends_with('\n') || ends_in_data(&events) { "\n" } else { "" }), cut, redactors);
    let mut shown = String::new();
    for (index, piece) in rest.split(BLOCK).enumerate() {
        match piece.parse::<usize>().ok().filter(|_| index % 2 == 1).and_then(|at| data_blocks.get(at)) {
            Some(block) => shown.push_str(block),
            None => shown.push_str(piece),
        }
    }
    shown.trim_end_matches('\n').to_string()
}

fn ends_in_data(events: &[&str]) -> bool {
    events.last().and_then(|event| event.lines().last()).is_some_and(|line| line.starts_with("data:"))
}

fn redact_parts(text: &str, boundary: &str, cut: bool, redactors: &[&Redactor]) -> String {
    let mut fields = parts(text, boundary);
    if cut {
        fields.pop();
    }
    let shown: Vec<String> = fields
        .into_iter()
        .map(|(head, name, value)| {
            let head = redactors.iter().fold(head.to_string(), |text, redactor| redactor.text(&text));
            // A part without a name cannot be judged.
            let value = if name.is_empty() || redact::is_secret_name(&name) { PLACEHOLDER.to_string() } else { redact_whole(value, false, redactors) };
            format!("--{boundary}\n{head}\n\n{value}\n")
        })
        .collect();
    shown.concat()
}

/// Drops the unfinished end of a cut-off text, which can be half of a secret, and completes
/// JSON so that it can be redacted by structure.
fn without_cut_end(text: &str) -> String {
    if text.trim_start().starts_with(['{', '[']) {
        // The end can be missing without any text missing.
        if serde_json::from_str::<Value>(text).is_ok() {
            return text.to_string();
        }
        if let Some(closed) = closed_json(text) {
            return closed;
        }
    }
    // An unfinished tag hides its attributes from the redactor.
    let text = match text.rfind('<') {
        Some(open) if !text[open..].contains('>') => &text[..open],
        _ => text,
    };
    let is_boundary = |c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | '<' | '>' | ',' | ';');
    match text.rfind(is_boundary) {
        Some(end) if text.len() - end <= MAX_TAIL => text[..end].to_string(),
        _ if text.is_empty() => String::new(),
        _ => PLACEHOLDER.to_string(),
    }
}

/// The complete members of a JSON text that was cut off.
fn closed_json(text: &str) -> Option<String> {
    let mut open = Vec::new();
    let mut cut = None;
    let mut in_string = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' | '[' => {
                open.push(if c == '{' { '}' } else { ']' });
                cut = Some((at + 1, open.clone()));
            }
            '}' | ']' => {
                open.pop();
            }
            ',' => cut = Some((at, open.clone())),
            _ => {}
        }
        // Each step copies the open brackets.
        if open.len() > MAX_JSON_DEPTH {
            return None;
        }
    }
    let (end, open) = cut?;
    let closed: String = text[..end].chars().chain(open.into_iter().rev()).collect();
    serde_json::from_str::<Value>(&closed).is_ok().then_some(closed)
}
