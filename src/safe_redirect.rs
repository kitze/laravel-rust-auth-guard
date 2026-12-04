use std::fmt;

use laravel::errors::Status;
use laravel::http::Request;
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

const SENTINEL_ORIGIN: &str = "https://safe-redirect.invalid";

/// Default fallback redirect target matching ZTS / gifs.so (`"/app"`).
pub const DEFAULT_SAFE_REDIRECT: &str = "/app";

/// Rejection reasons returned by [`SafeRedirect::parse`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
#[non_exhaustive]
pub enum SafeRedirectError {
    #[error("redirect path must not be empty")]
    #[status(422)]
    Empty,

    #[error("redirect path must not contain control characters")]
    #[status(422)]
    ControlCharacters,

    #[error("redirect path must not contain backslashes")]
    #[status(422)]
    Backslash,

    #[error("redirect path must be a relative path starting with `/`")]
    #[status(422)]
    NotRelativePath,

    #[error("protocol-relative and cross-origin redirects are not allowed")]
    #[status(422)]
    CrossOrigin,

    #[error("malformed redirect URL")]
    #[status(422)]
    Malformed,
}

/// An open-redirect-proof same-origin relative path (e.g. `"/app"`, `"/settings?tab=billing"`).
///
/// Rejects:
/// - Protocol-relative URLs (`//evil.com`)
/// - Backslashes (`/\evil.com`, `\evil.com`)
/// - ASCII control characters (`\r`, `\n`, `\t`, `\0`)
/// - Schemes (`https://evil.com`, `javascript:alert(1)`, `data:...`)
/// - Cross-origin URLs or userinfo tricks (`/@evil.com` / malformed authority resolution)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SafeRedirect(String);

impl SafeRedirect {
    /// Validates and normalizes `candidate` as a strictly same-origin relative redirect path.
    pub fn parse(candidate: &str) -> Result<Self, SafeRedirectError> {
        if candidate.is_empty() {
            return Err(SafeRedirectError::Empty);
        }

        // Reject ASCII control chars (0x00..=0x1F, 0x7F) and leading/trailing whitespace tricks.
        if candidate.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(SafeRedirectError::ControlCharacters);
        }

        if candidate.contains('\\') {
            return Err(SafeRedirectError::Backslash);
        }

        if !candidate.starts_with('/') {
            return Err(SafeRedirectError::NotRelativePath);
        }

        if candidate.starts_with("//") {
            return Err(SafeRedirectError::CrossOrigin);
        }

        // Check path segment before `?` / `#` for encoded backslash or scheme-like prefixes.
        let path_part = candidate.split(['?', '#']).next().unwrap_or(candidate);
        let lower_path = path_part.to_ascii_lowercase();
        if lower_path.contains("%5c") || lower_path.starts_with("/%2f") {
            return Err(SafeRedirectError::CrossOrigin);
        }

        let sentinel = Url::parse(SENTINEL_ORIGIN).expect("sentinel origin is valid");
        let parsed = sentinel
            .join(candidate)
            .map_err(|_| SafeRedirectError::Malformed)?;

        if parsed.origin() != sentinel.origin()
            || parsed.scheme() != "https"
            || parsed.host_str() != Some("safe-redirect.invalid")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(SafeRedirectError::CrossOrigin);
        }

        let normalized = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };

        if !normalized.starts_with('/') || normalized.starts_with("//") {
            return Err(SafeRedirectError::CrossOrigin);
        }

        Ok(Self(normalized))
    }

    /// Validates `candidate` either as a safe relative path OR as an absolute URL whose origin
    /// exactly matches `allowed_origin` (returning the normalized path + query).
    pub fn parse_for_origin(
        candidate: &str,
        allowed_origin: &str,
    ) -> Result<Self, SafeRedirectError> {
        if candidate.starts_with('/') {
            return Self::parse(candidate);
        }

        if candidate.is_empty() {
            return Err(SafeRedirectError::Empty);
        }
        if candidate.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(SafeRedirectError::ControlCharacters);
        }
        if candidate.contains('\\') {
            return Err(SafeRedirectError::Backslash);
        }

        let allowed = Url::parse(allowed_origin).map_err(|_| SafeRedirectError::Malformed)?;
        let parsed = Url::parse(candidate).map_err(|_| SafeRedirectError::NotRelativePath)?;

        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.origin() != allowed.origin()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(SafeRedirectError::CrossOrigin);
        }

        let relative = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        Self::parse(&relative)
    }

    /// Parses `candidate` or returns the validated `fallback` (falling back to `"/app"` if
    /// `fallback` itself is unsafe).
    #[must_use]
    pub fn parse_or_default(candidate: Option<&str>, fallback: &str) -> Self {
        candidate
            .and_then(|raw| Self::parse(raw).ok())
            .or_else(|| Self::parse(fallback).ok())
            .unwrap_or_else(|| Self(DEFAULT_SAFE_REDIRECT.to_owned()))
    }

    /// Extracts and validates `param` (e.g. `"next"`) from a raw URL query string (`?next=/foo`
    /// or `next=/foo`), returning `fallback` when missing or unsafe.
    #[must_use]
    pub fn from_query(query: &str, param: &str, fallback: &str) -> Self {
        let stripped = query.strip_prefix('?').unwrap_or(query);
        let value = url::form_urlencoded::parse(stripped.as_bytes())
            .find(|(k, _)| k == param)
            .map(|(_, v)| v.into_owned());
        Self::parse_or_default(value.as_deref(), fallback)
    }

    /// Extracts and validates `?next=` from a Laravel [`Request`], returning `fallback` if absent
    /// or rejected.
    #[must_use]
    pub fn from_request(request: &Request, fallback: &str) -> Self {
        let query = request.uri().query().unwrap_or("");
        Self::from_query(query, "next", fallback)
    }

    /// Extracts and validates an arbitrary query parameter (e.g. `"redirectTo"`, `"return_to"`)
    /// from a Laravel [`Request`].
    #[must_use]
    pub fn from_request_param(request: &Request, param: &str, fallback: &str) -> Self {
        let query = request.uri().query().unwrap_or("");
        Self::from_query(query, param, fallback)
    }

    /// Returns the validated path (and optional query string).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the validated redirect string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for SafeRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SafeRedirect {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for SafeRedirect {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}
