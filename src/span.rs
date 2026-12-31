//! Source spans and structured diagnostics (human + JSON).

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub const fn dummy() -> Self {
        Self { start: 0, end: 0 }
    }

    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    pub span: Span,
    pub hint: Option<String>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            code,
            severity: Severity::Error,
            message: message.into(),
            span,
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// Maps byte offsets in a source buffer to 1-based (line, column).
pub struct SourceFile {
    pub name: String,
    pub src: String,
    line_starts: Vec<usize>,
}

impl SourceFile {
    pub fn new(name: impl Into<String>, src: impl Into<String>) -> Self {
        let src = src.into();
        let mut line_starts = vec![0usize];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self {
            name: name.into(),
            src,
            line_starts,
        }
    }

    pub fn line_col(&self, offset: usize) -> (usize, usize) {
        let clamped = offset.min(self.src.len());
        let line_idx = match self.line_starts.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let col = clamped.saturating_sub(self.line_starts[line_idx]) + 1;
        (line_idx + 1, col)
    }

    pub fn line_text(&self, line_1based: usize) -> &str {
        if line_1based == 0 || line_1based > self.line_starts.len() {
            return "";
        }
        let start = self.line_starts[line_1based - 1];
        let end = if line_1based < self.line_starts.len() {
            self.line_starts[line_1based]
        } else {
            self.src.len()
        };
        self.src[start..end].trim_end_matches(&['\r', '\n'][..])
    }

    pub fn format_human(&self, d: &Diagnostic) -> String {
        let (line, col) = self.line_col(d.span.start);
        let sev = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let mut out = format!(
            "{sev}[{}]: {}\n  --> {}:{}:{}\n",
            d.code, d.message, self.name, line, col
        );
        let text = self.line_text(line);
        if !text.is_empty() {
            let gutter = format!("{line}");
            let pad = " ".repeat(gutter.len());
            let caret_pad = " ".repeat(col.saturating_sub(1));
            let len = d.span.end.saturating_sub(d.span.start).max(1).min(text.len().saturating_sub(col.saturating_sub(1)).max(1));
            let carets = "^".repeat(len);
            out.push_str(&format!("{pad} |\n{gutter} | {text}\n{pad} | {caret_pad}{carets}\n"));
        }
        if let Some(hint) = &d.hint {
            out.push_str(&format!("  = hint: {hint}\n"));
        }
        out
    }

    pub fn format_json_list(&self, diags: &[Diagnostic]) -> String {
        let mut out = String::from("{\"ok\":");
        let has_err = diags.iter().any(|d| d.severity == Severity::Error);
        out.push_str(if has_err { "false" } else { "true" });
        out.push_str(",\"diagnostics\":[");
        for (i, d) in diags.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let (line, col) = self.line_col(d.span.start);
            let (end_line, end_col) = self.line_col(d.span.end);
            let sev = match d.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            out.push_str(&format!(
                "{{\"code\":\"{}\",\"severity\":\"{}\",\"message\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"end_line\":{},\"end_col\":{}",
                json_escape(d.code),
                sev,
                json_escape(&d.message),
                json_escape(&self.name),
                line,
                col,
                end_line,
                end_col
            ));
            if let Some(h) = &d.hint {
                out.push_str(&format!(",\"hint\":\"{}\"", json_escape(h)));
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
