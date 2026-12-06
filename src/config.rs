use laravel::config::Section;

use crate::real_ip::TrustedProxyConfig;
use crate::resend_cooldown::ResendCooldownConfig;
use crate::trusted_origins::TrustedOrigins;

/// Configuration section for `laravel-rust-auth-guard`.
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct AuthGuardConfig {
    /// Comma-separated trusted proxy CIDRs/IPs, or presets:
    /// `"none"` (default, fail-closed), `"loopback"`, `"private"`, or `"*"`.
    #[env("AUTH_GUARD_TRUSTED_PROXIES", default = "none")]
    pub trusted_proxies_raw: String,

    /// Whether to inspect `CF-Connecting-IP` when the immediate peer is a trusted proxy.
    ///
    /// Disabled by default (opt-in only when traffic is guaranteed to enter through Cloudflare or a
    /// proxy that overwrites/strips `CF-Connecting-IP`).
    #[env("AUTH_GUARD_TRUST_CF_CONNECTING_IP", default = false)]
    pub trust_cf_connecting_ip: bool,

    /// Whether to inspect `X-Real-IP` when the immediate peer is a trusted proxy.
    ///
    /// Disabled by default (opt-in only when your trusted proxy overwrites/strips `X-Real-IP`).
    #[env("AUTH_GUARD_TRUST_X_REAL_IP", default = false)]
    pub trust_x_real_ip: bool,

    /// Whether to inspect `X-Forwarded-For` (right-to-left) when the peer is a trusted proxy.
    #[env("AUTH_GUARD_TRUST_X_FORWARDED_FOR", default = true)]
    pub trust_x_forwarded_for: bool,

    /// Default post-auth redirect target when `?next=` is absent or rejected.
    #[env("AUTH_GUARD_DEFAULT_REDIRECT", default = "/app")]
    pub default_redirect: String,

    /// Comma-separated trusted origins (supports wildcards like `https://*.example.com`,
    /// `chrome-extension://*`, `myapp://*`). Also checks `BETTER_AUTH_TRUSTED_ORIGINS` as fallback.
    #[env("AUTH_GUARD_TRUSTED_ORIGINS", default = "")]
    pub trusted_origins_raw: String,

    /// Optional ZTS / Better Auth compatible comma-separated trusted origins fallback.
    #[env("BETTER_AUTH_TRUSTED_ORIGINS", default = "")]
    pub better_auth_trusted_origins_raw: String,

    /// Minimum cooldown between verification email resends in seconds (default: `60`).
    #[env("AUTH_GUARD_RESEND_COOLDOWN_SECS", default = 60)]
    pub resend_cooldown_secs: u64,

    /// Maximum verification email resends allowed per rolling window (default: `5`).
    #[env("AUTH_GUARD_RESEND_MAX_PER_HOUR", default = 5)]
    pub resend_max_per_hour: usize,

    /// Rolling rate-limit window for email resends in seconds (default: `3600`).
    #[env("AUTH_GUARD_RESEND_WINDOW_SECS", default = 3600)]
    pub resend_window_secs: u64,
}

impl AuthGuardConfig {
    /// Parses proxy trust rules from configuration. Fails closed to `TrustedProxyConfig::none()`
    /// if the raw specification cannot be parsed.
    #[must_use]
    pub fn trusted_proxy_config(&self) -> TrustedProxyConfig {
        let mut cfg = TrustedProxyConfig::parse(&self.trusted_proxies_raw).unwrap_or_else(|err| {
            tracing::error!(
                error = %err,
                "Invalid AUTH_GUARD_TRUSTED_PROXIES; failing closed to trusting no proxies"
            );
            TrustedProxyConfig::none()
        });
        cfg.trust_cf_connecting_ip = self.trust_cf_connecting_ip;
        cfg.trust_x_real_ip = self.trust_x_real_ip;
        cfg.trust_x_forwarded_for = self.trust_x_forwarded_for;
        cfg
    }

    /// Parses configured trusted origins (combining `AUTH_GUARD_TRUSTED_ORIGINS` and
    /// `BETTER_AUTH_TRUSTED_ORIGINS`).
    #[must_use]
    pub fn trusted_origins(&self) -> TrustedOrigins {
        let combined = match (
            self.trusted_origins_raw.trim(),
            self.better_auth_trusted_origins_raw.trim(),
        ) {
            ("", b) => b.to_owned(),
            (a, "") => a.to_owned(),
            (a, b) => format!("{a},{b}"),
        };
        TrustedOrigins::from_csv(&combined)
    }

    /// Builds a [`ResendCooldownConfig`] from this configuration section.
    #[must_use]
    pub fn resend_cooldown_config(&self) -> ResendCooldownConfig {
        ResendCooldownConfig::new(
            self.resend_cooldown_secs,
            self.resend_max_per_hour,
            self.resend_window_secs,
        )
    }
}
