use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde_json::Value;
use tracing_subscriber::fmt::MakeWriter;

static TOKEN_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:zts_|sk_|sk-proj-|sk-ant-|phx_|polar_oat_|ghp_|gho_|re_|plunk_)[a-zA-Z0-9_.-]+",
    )
    .expect("valid token prefix regex")
});

static AUTH_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:Bearer|Basic)\s+[a-zA-Z0-9+/_=.-]+").expect("valid auth header regex")
});

static CREDENTIALED_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(https?|postgres(?:ql)?|mysql|rediss?|amqps?)://[^\s/@]+:[^\s/@]+@")
        .expect("valid credentialed URL regex")
});

static SENSITIVE_DQ_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)"?\s*[:=]\s*")([^"\\]|\\.)*""#,
    )
    .expect("valid double-quoted sensitive field regex")
});

static SENSITIVE_SQ_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)'?\s*[:=]\s*')([^'\\]|\\.)*'"#,
    )
    .expect("valid single-quoted sensitive field regex")
});

static SENSITIVE_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\b(?:code|state|access_token|refresh_token|token|key|api_key|apiKey|client_secret|clientSecret|password|secret|email)["']?\s*[:=]\s*)[^&\s"',}]+"#,
    )
    .expect("valid sensitive field regex")
});

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").expect("valid email regex")
});

fn is_sensitive_json_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "code"
            | "state"
            | "access_token"
            | "refresh_token"
            | "token"
            | "key"
            | "api_key"
            | "apikey"
            | "client_secret"
            | "clientsecret"
            | "password"
            | "secret"
            | "email"
    )
}

fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            *s = redact_plain_text(s);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_json_key(k) {
                    *v = Value::String("[redacted]".to_owned());
                } else {
                    redact_json_value(v);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn redact_plain_text(text: &str) -> String {
    let step1 = TOKEN_PREFIX_RE.replace_all(text, "[redacted]");
    let step2 = AUTH_HEADER_RE.replace_all(&step1, "[redacted]");
    let step3 = CREDENTIALED_URL_RE.replace_all(&step2, "$1://[redacted]@");
    let step4a = SENSITIVE_DQ_FIELD_RE.replace_all(&step3, r#"${1}[redacted]""#);
    let step4b = SENSITIVE_SQ_FIELD_RE.replace_all(&step4a, "${1}[redacted]'");
    let step4 = SENSITIVE_FIELD_RE.replace_all(&step4b, "${1}[redacted]");
    EMAIL_RE
        .replace_all(&step4, "[redacted-email]")
        .into_owned()
}

/// Redacts API tokens, auth headers, credentialed database/HTTP URLs, sensitive key-value fields,
/// and email addresses from arbitrary error or log text.
///
/// Structured JSON objects and arrays are parsed and transformed as JSON so non-string sensitive
/// values (numbers, booleans, null, arrays, nested objects) remain valid JSON after redaction.
///
/// Grounded in `gifs.so`'s `error-privacy.ts` and extended for ZTS / Laravel for Rust token
/// prefixes (`zts_`, `sk_`, `sk-proj-`, `sk-ant-`, `phx_`, `polar_oat_`, `ghp_`, `gho_`, `re_`,
/// `plunk_`), `Bearer`/`Basic` credentials, `postgres://` URLs with credentials, and emails.
#[must_use]
pub fn redact_error_text(text: &str) -> String {
    let trimmed = text.trim();
    let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if looks_like_json && let Ok(mut value) = serde_json::from_str::<Value>(trimmed) {
        redact_json_value(&mut value);
        if let Ok(serialized) = serde_json::to_string(&value) {
            let leading_len = text.len() - text.trim_start().len();
            let trailing_start = text.trim_end().len();
            let mut out = String::with_capacity(
                leading_len + serialized.len() + (text.len() - trailing_start),
            );
            out.push_str(&text[..leading_len]);
            out.push_str(&serialized);
            out.push_str(&text[trailing_start..]);
            return out;
        }
    }

    redact_plain_text(text)
}

/// Formats an error and its full `.source()` chain with [`redact_error_text`].
#[must_use]
pub fn redact_error(error: &dyn std::error::Error) -> String {
    let mut parts = vec![redact_error_text(&error.to_string())];
    let mut current = error.source();
    while let Some(source) = current {
        parts.push(redact_error_text(&source.to_string()));
        current = source.source();
    }
    parts.join(": ")
}

/// Wrapper around any [`fmt::Display`] value whose `Display` and `Debug` implementations scrub
/// secrets and PII via [`redact_error_text`].
///
/// Handy inside `tracing` macros:
/// ```
/// use laravel_rust_auth_guard::Redacted;
/// tracing::error!(error = %Redacted("Authorization: Bearer sk_live_abc123"), "Upstream failed");
/// ```
#[derive(Clone, Copy)]
pub struct Redacted<T>(pub T);

impl<T: fmt::Display> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&redact_error_text(&self.0.to_string()))
    }
}

impl<T: fmt::Display> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Redacted")
            .field(&redact_error_text(&self.0.to_string()))
            .finish()
    }
}

/// Owned, already-redacted error message implementing [`std::error::Error`].
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedError {
    message: String,
}

impl RedactedError {
    /// Captures and scrubs an error (including its `.source()` chain).
    #[must_use]
    pub fn from_error(error: &dyn std::error::Error) -> Self {
        Self {
            message: redact_error(error),
        }
    }

    /// Captures and scrubs an arbitrary error message string.
    #[must_use]
    pub fn from_message(message: impl AsRef<str>) -> Self {
        Self {
            message: redact_error_text(message.as_ref()),
        }
    }

    /// Returns the redacted error text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for RedactedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl fmt::Debug for RedactedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactedError")
            .field("message", &self.message)
            .finish()
    }
}

impl std::error::Error for RedactedError {}

type DropErrorHandler = Arc<dyn Fn(&io::Error) + Send + Sync>;

/// A [`tracing_subscriber::fmt::MakeWriter`] wrapper that scrubs every formatted tracing record
/// through [`redact_error_text`] before writing it to the inner sink.
///
/// Works with both human-readable and JSON `tracing_subscriber::fmt` layers so tokens, auth
/// headers, database passwords, and emails never reach log files or stdout.
pub struct RedactingMakeWriter<W> {
    inner: W,
    drop_errors: Option<Arc<AtomicU64>>,
    on_drop_error: Option<DropErrorHandler>,
}

impl<W: fmt::Debug> fmt::Debug for RedactingMakeWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactingMakeWriter")
            .field("inner", &self.inner)
            .field(
                "drop_errors",
                &self
                    .drop_errors
                    .as_ref()
                    .map(|c| c.load(Ordering::Relaxed)),
            )
            .field("has_on_drop_error", &self.on_drop_error.is_some())
            .finish()
    }
}

impl<W: Clone> Clone for RedactingMakeWriter<W> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            drop_errors: self.drop_errors.clone(),
            on_drop_error: self.on_drop_error.clone(),
        }
    }
}

impl<W> RedactingMakeWriter<W> {
    /// Wraps any [`MakeWriter`] (e.g. `std::io::stderr`, `std::io::stdout`, or a shared test
    /// buffer) so all emitted tracing lines are redacted.
    #[must_use]
    pub const fn new(inner: W) -> Self {
        Self {
            inner,
            drop_errors: None,
            on_drop_error: None,
        }
    }

    /// Attaches a shared atomic counter incremented whenever a buffered writer fails to flush
    /// during [`Drop`].
    #[must_use]
    pub fn with_drop_error_counter(mut self, counter: Arc<AtomicU64>) -> Self {
        self.drop_errors = Some(counter);
        self
    }

    /// Attaches a non-recursive callback invoked whenever a buffered writer fails to flush during
    /// [`Drop`].
    #[must_use]
    pub fn with_on_drop_error<F>(mut self, handler: F) -> Self
    where
        F: Fn(&io::Error) + Send + Sync + 'static,
    {
        self.on_drop_error = Some(Arc::new(handler));
        self
    }

    /// Returns the number of [`Drop`] flush failures observed if a counter was configured.
    #[must_use]
    pub fn drop_error_count(&self) -> u64 {
        self.drop_errors
            .as_ref()
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }
}

/// Per-event buffered writer produced by [`RedactingMakeWriter`].
pub struct RedactingWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
    pending: Vec<u8>,
    pending_offset: usize,
    drop_errors: Option<Arc<AtomicU64>>,
    on_drop_error: Option<DropErrorHandler>,
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()?;
        self.inner.flush()
    }
}

impl<W: Write> RedactingWriter<W> {
    fn flush_buffer(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let text = String::from_utf8_lossy(&self.buf);
            let scrubbed = redact_error_text(&text);
            self.pending.extend_from_slice(scrubbed.as_bytes());
            self.buf.clear();
        }

        while self.pending_offset < self.pending.len() {
            match self.inner.write(&self.pending[self.pending_offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write redacted buffer to inner writer",
                    ));
                }
                Ok(n) => {
                    self.pending_offset += n;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }

        self.pending.clear();
        self.pending_offset = 0;
        Ok(())
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        if let Err(err) = self.flush_buffer() {
            if let Some(counter) = &self.drop_errors {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(handler) = &self.on_drop_error {
                handler(&err);
            }
        }
    }
}

impl<'a, W> MakeWriter<'a> for RedactingMakeWriter<W>
where
    W: MakeWriter<'a>,
{
    type Writer = RedactingWriter<W::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer(),
            buf: Vec::with_capacity(256),
            pending: Vec::new(),
            pending_offset: 0,
            drop_errors: self.drop_errors.clone(),
            on_drop_error: self.on_drop_error.clone(),
        }
    }

    fn make_writer_for(&'a self, metadata: &tracing::Metadata<'_>) -> Self::Writer {
        RedactingWriter {
            inner: self.inner.make_writer_for(metadata),
            buf: Vec::with_capacity(256),
            pending: Vec::new(),
            pending_offset: 0,
            drop_errors: self.drop_errors.clone(),
            on_drop_error: self.on_drop_error.clone(),
        }
    }
}
