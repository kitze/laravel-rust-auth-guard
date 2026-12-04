#![forbid(unsafe_code)]
//! Auth security primitives for Laravel for Rust.
//!
//! Includes:
//! - [`RealClientIp`]: trusted-proxy-aware `CF-Connecting-IP` / `X-Real-IP` / `X-Forwarded-For`
//!   extractor that prevents client IP spoofing.
//! - [`SafeRedirect`]: open-redirect-proof `?next=` parser/validator rejecting `//`, `\`, control
//!   characters, schemes, and cross-origin URLs.
//! - [`ResendCooldown`]: 60-second cooldown + 5/hour rolling window with human-readable wait
//!   messages (cache-backed or in-memory).
//! - [`TrustedOrigins`]: wildcard origin allowlist supporting subdomains, Chrome/browser
//!   extensions, and mobile deep links.
//! - [`redact_error_text`], [`Redacted`], [`RedactedError`], and [`RedactingMakeWriter`]:
//!   error and tracing scrubber masking API keys, auth headers, credentialed DB URLs, and emails.

pub mod config;
pub mod real_ip;
pub mod redact;
pub mod resend_cooldown;
pub mod safe_redirect;
pub mod trusted_origins;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::AuthGuardConfig;
pub use crate::real_ip::{
    InvalidTrustedProxy, ProxyTrustMode, RealClientIp, TrustedProxyConfig, parse_forwarded_ip,
};
pub use crate::redact::{
    Redacted, RedactedError, RedactingMakeWriter, RedactingWriter, redact_error, redact_error_text,
};
pub use crate::resend_cooldown::{
    DEFAULT_RESEND_COOLDOWN_SECS, DEFAULT_RESEND_MAX_PER_HOUR, DEFAULT_RESEND_WINDOW_SECS,
    ResendCooldown, ResendCooldownConfig, ResendCooldownError, ResendStatus,
    evaluate_resend_status, recent_send_timestamps_ms,
};
pub use crate::safe_redirect::{DEFAULT_SAFE_REDIRECT, SafeRedirect, SafeRedirectError};
pub use crate::trusted_origins::TrustedOrigins;

/// Registers [`TrustedProxyConfig`], [`TrustedOrigins`], and cache-backed [`ResendCooldown`]
/// singletons from [`AuthGuardConfig`].
pub struct AuthGuardServiceProvider;

impl ServiceProvider for AuthGuardServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(async |app| {
            let cfg = app.config().section::<AuthGuardConfig>();
            Ok(cfg.trusted_proxy_config())
        });

        app.singleton(async |app| {
            let cfg = app.config().section::<AuthGuardConfig>();
            Ok(cfg.trusted_origins())
        });

        app.singleton(async |app| {
            let cfg = app.config().section::<AuthGuardConfig>();
            Ok(ResendCooldown::cache_backed(cfg.resend_cooldown_config()))
        });
    }
}
