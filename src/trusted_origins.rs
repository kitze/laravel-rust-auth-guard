use laravel::http::Request;
use url::Url;

/// Wildcard-capable allowlist of trusted web origins, browser extensions, and mobile deep links.
///
/// Supported pattern formats:
/// - Exact web origins: `https://app.example.com`, `http://localhost:3000`
/// - Subdomain wildcards: `https://*.example.com` (matches `https://a.example.com` and
///   `https://a.b.example.com`, rejects `https://evil-example.com` and `http://a.example.com`)
/// - Port wildcards: `http://localhost:*`
/// - Browser extensions: `chrome-extension://*`, `chrome-extension://<id>`, `moz-extension://*`,
///   `safari-web-extension://*`
/// - Mobile deep links / custom schemes: `myapp://`, `myapp://*`, `myapp://auth/*`, `exp://*`
///
/// Bare `"*"` patterns without a scheme are intentionally rejected to prevent accidental open
/// origin bypasses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedOrigins {
    patterns: Vec<OriginPattern>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OriginPattern {
    Web {
        scheme: String,
        host: HostPattern,
        port: PortPattern,
    },
    CustomScheme {
        scheme: String,
        /// Remainder after `scheme://` (e.g. `"*"`, `""`, `"auth/*"`, `"abcdefghijklmnop"`).
        rest: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPattern {
    Exact(String),
    /// Suffix after `*.` (e.g. `"example.com"` for `*.example.com`).
    SubdomainSuffix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortPattern {
    Any,
    Exact(Option<u16>),
}

impl TrustedOrigins {
    /// Creates an empty allowlist (trusts nothing).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            patterns: Vec::new(),
        }
    }

    /// Parses a comma-separated list of origin patterns (matching `BETTER_AUTH_TRUSTED_ORIGINS`).
    #[must_use]
    pub fn from_csv(raw: &str) -> Self {
        Self::new(raw.split(',').map(str::trim).filter(|s| !s.is_empty()))
    }

    /// Builds a [`TrustedOrigins`] allowlist from an iterator of origin pattern strings.
    /// Malformed or bare wildcard (`"*"`) entries are ignored safely.
    #[must_use]
    pub fn new<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let parsed = patterns
            .into_iter()
            .filter_map(|p| parse_pattern(p.as_ref()))
            .collect();
        Self { patterns: parsed }
    }

    /// Returns a copy with an additional pattern appended (if valid).
    #[must_use]
    pub fn with_pattern(mut self, pattern: &str) -> Self {
        if let Some(parsed) = parse_pattern(pattern) {
            self.patterns.push(parsed);
        }
        self
    }

    /// Returns the number of valid configured origin patterns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Returns `true` when no trusted origin patterns are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Returns `true` if `candidate` (an HTTP `Origin` header value, extension origin, or custom
    /// scheme URI) matches at least one configured pattern.
    #[must_use]
    pub fn is_trusted(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b <= 0x1F || b == 0x7F || b.is_ascii_whitespace())
            || trimmed.contains('\\')
        {
            return false;
        }

        let Some((scheme_raw, rest_raw)) = trimmed.split_once("://") else {
            return false;
        };
        let scheme = scheme_raw.to_ascii_lowercase();

        if matches!(scheme.as_str(), "http" | "https") {
            let Ok(url) = Url::parse(trimmed) else {
                return false;
            };
            if !url.username().is_empty() || url.password().is_some() {
                return false;
            }
            let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
                return false;
            };
            let port = url.port_or_known_default();
            return self.patterns.iter().any(|pattern| match pattern {
                OriginPattern::Web {
                    scheme: pat_scheme,
                    host: pat_host,
                    port: pat_port,
                } => {
                    pat_scheme == &scheme
                        && matches_host(pat_host, &host)
                        && matches_port(pat_port, port)
                }
                OriginPattern::CustomScheme { .. } => false,
            });
        }

        // Custom scheme: browser extension (chrome-extension://id) or mobile deep link (myapp://...).
        if !is_valid_scheme(&scheme) {
            return false;
        }
        // Reject scheme-only bypasses that contain path traversal or userinfo.
        if rest_raw.contains("..") || rest_raw.contains('@') {
            return false;
        }
        let normalized_rest = rest_raw.trim_end_matches('/').to_ascii_lowercase();

        self.patterns.iter().any(|pattern| match pattern {
            OriginPattern::CustomScheme {
                scheme: pat_scheme,
                rest: pat_rest,
            } => pat_scheme == &scheme && matches_custom_rest(pat_rest, &normalized_rest),
            OriginPattern::Web { .. } => false,
        })
    }

    /// Validates an incoming request's `Origin` header (or `Referer` origin if `Origin` is absent).
    /// Returns `false` if neither header is present or the origin is not allowlisted.
    #[must_use]
    pub fn is_trusted_request(&self, request: &Request) -> bool {
        if let Some(origin) = request.header("origin") {
            return self.is_trusted(origin);
        }
        if let Some(referer) = request.header("referer")
            && let Ok(url) = Url::parse(referer)
            && matches!(url.scheme(), "http" | "https")
            && let Some(host) = url.host_str()
        {
            let origin = match url.port() {
                Some(port) => format!("{}://{host}:{port}", url.scheme()),
                None => format!("{}://{host}", url.scheme()),
            };
            return self.is_trusted(&origin);
        }
        false
    }
}

fn parse_pattern(raw: &str) -> Option<OriginPattern> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed
            .bytes()
            .any(|b| b <= 0x1F || b == 0x7F || b.is_ascii_whitespace())
        || trimmed.contains('\\')
    {
        return None;
    }

    let (scheme_raw, rest_raw) = trimmed.split_once("://")?;
    let rest_raw = rest_raw.trim_end_matches('/');
    let scheme = scheme_raw.to_ascii_lowercase();
    if !is_valid_scheme(&scheme) {
        return None;
    }

    if matches!(scheme.as_str(), "http" | "https") {
        // Strip any accidental path component on web origins (origins have no path).
        let authority = rest_raw.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return None;
        }

        let (host_part, port_part) = split_host_port(authority)?;
        let host_lower = host_part.to_ascii_lowercase();
        let host = if let Some(suffix) = host_lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') || !suffix.contains('.') {
                // Reject `https://*` or `https://*.com` (single-label TLD wildcard).
                return None;
            }
            HostPattern::SubdomainSuffix(suffix.to_owned())
        } else {
            if host_lower.is_empty() || host_lower.contains('*') {
                return None;
            }
            // Canonicalize via `url::Url` so IPv6 literals keep canonical bracketed form (`[::1]`)
            // matching `Url::host_str()` in `is_trusted`.
            let canonical_host = Url::parse(&format!("{scheme}://{host_lower}"))
                .ok()?
                .host_str()?
                .to_ascii_lowercase();
            HostPattern::Exact(canonical_host)
        };

        let port = match port_part {
            None => PortPattern::Exact(default_port(&scheme)),
            Some("*") => PortPattern::Any,
            Some(p) => {
                let parsed: u16 = p.parse().ok()?;
                PortPattern::Exact(Some(parsed))
            }
        };

        return Some(OriginPattern::Web { scheme, host, port });
    }

    // Reject dangerous executable pseudo-schemes.
    if matches!(scheme.as_str(), "javascript" | "data" | "vbscript" | "file") {
        return None;
    }

    Some(OriginPattern::CustomScheme {
        scheme,
        rest: rest_raw.trim_end_matches('/').to_ascii_lowercase(),
    })
}

fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let after = &authority[end + 1..];
        if after.is_empty() {
            Some((host, None))
        } else {
            let port = after.strip_prefix(':')?;
            Some((host, Some(port)))
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        Some((host, Some(port)))
    } else {
        Some((authority, None))
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn matches_host(pattern: &HostPattern, candidate: &str) -> bool {
    match pattern {
        HostPattern::Exact(expected) => candidate == expected,
        HostPattern::SubdomainSuffix(suffix) => {
            if let Some(prefix) = candidate.strip_suffix(suffix) {
                prefix.ends_with('.') && prefix.len() > 1
            } else {
                false
            }
        }
    }
}

fn matches_port(pattern: &PortPattern, candidate: Option<u16>) -> bool {
    match pattern {
        PortPattern::Any => true,
        PortPattern::Exact(expected) => *expected == candidate,
    }
}

fn matches_custom_rest(pattern: &str, candidate: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return !candidate.is_empty() || pattern.is_empty();
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return candidate == prefix || candidate.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }
    candidate == pattern
}
