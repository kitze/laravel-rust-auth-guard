use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::{HeaderMap, HeaderValue};
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel_rust_auth_guard::{
    AuthGuardServiceProvider, RealClientIp, Redacted, RedactedError, RedactingMakeWriter,
    ResendCooldown, ResendCooldownConfig, ResendCooldownError, SafeRedirect, SafeRedirectError,
    TrustedOrigins, TrustedProxyConfig, evaluate_resend_status, redact_error_text,
};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;

fn create_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("AUTH_GUARD_TRUSTED_PROXIES", "*"),
            ("AUTH_GUARD_TRUST_CF_CONNECTING_IP", "true"),
            (
                "AUTH_GUARD_TRUSTED_ORIGINS",
                "https://app.example.com,https://*.preview.example.com,chrome-extension://*,myapp://*",
            ),
            ("AUTH_GUARD_RESEND_COOLDOWN_SECS", "60"),
            ("AUTH_GUARD_RESEND_MAX_PER_HOUR", "5"),
        ])
        .with_providers(|providers| {
            providers.add(AuthGuardServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/whoami", |ip: RealClientIp| async move {
                    Json(serde_json::json!({ "ip": ip.to_string() }))
                });
                route.get("/safe-next", |request: Request| async move {
                    let target = SafeRedirect::from_request(&request, "/app");
                    Json(serde_json::json!({ "next": target.as_str() }))
                });
            });
        })
        .create()
}

#[test]
fn real_client_ip_prevents_spoofing_and_walks_xff_right_to_left() {
    let mut headers = HeaderMap::new();
    headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));
    headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, 203.0.113.55, 10.0.0.5"),
    );

    let untrusted_peer: IpAddr = "192.0.2.99".parse().unwrap();
    let trusted_peer: IpAddr = "10.0.0.10".parse().unwrap();

    // 1. Default config (fail-closed) ignores ALL proxy headers!
    let none = TrustedProxyConfig::none();
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(untrusted_peer), &none).ip(),
        untrusted_peer
    );

    // 2. Private-proxy config ignores headers when peer is a public untrusted client (anti-spoofing!).
    let private = TrustedProxyConfig::private_networks();
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(untrusted_peer), &private).ip(),
        untrusted_peer
    );

    // 3. By default, CF-Connecting-IP and X-Real-IP are OFF (opt-in) so generic proxies
    //    (nginx/Caddy/Traefik) cannot have their client IP spoofed via forwarded single-value headers.
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private).ip(),
        "203.0.113.55".parse::<IpAddr>().unwrap()
    );

    // 3b. CGNAT / Tailscale range (100.64.0.0/10) is NOT implicitly trusted by `private_networks()`.
    let cgnat_peer: IpAddr = "100.64.0.10".parse().unwrap();
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(cgnat_peer), &private).ip(),
        cgnat_peer
    );

    // 3c. When explicitly opted in, CF-Connecting-IP and X-Real-IP take precedence.
    let mut private_with_cf_and_real = private.clone();
    private_with_cf_and_real.trust_cf_connecting_ip = true;
    private_with_cf_and_real.trust_x_real_ip = true;
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private_with_cf_and_real).ip(),
        "198.51.100.7".parse::<IpAddr>().unwrap()
    );

    // 4. Without CF-Connecting-IP, X-Real-IP is used when explicitly enabled.
    headers.remove("cf-connecting-ip");
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private_with_cf_and_real).ip(),
        "203.0.113.9".parse::<IpAddr>().unwrap()
    );

    // 5. Without CF-Connecting-IP or X-Real-IP, X-Forwarded-For walks RIGHT-TO-LEFT skipping
    //    trusted proxy hops (10.0.0.5), landing on 203.0.113.55 — NOT the spoofed left-most 1.2.3.4!
    headers.remove("x-real-ip");
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private).ip(),
        "203.0.113.55".parse::<IpAddr>().unwrap()
    );

    // 6. IPv4-mapped IPv6 peer (::ffff:10.0.0.10) matches IPv4 CIDR 10.0.0.0/8.
    let mapped_peer: IpAddr = "::ffff:10.0.0.10".parse().unwrap();
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(mapped_peer), &private).ip(),
        "203.0.113.55".parse::<IpAddr>().unwrap()
    );

    // 7. Duplicate CF-Connecting-IP headers are rejected cleanly even when CF-Connecting-IP is
    //    explicitly trusted (positive control first, then duplicate falls through to XFF).
    headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private_with_cf_and_real).ip(),
        "198.51.100.1".parse::<IpAddr>().unwrap()
    );
    headers.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.2"));
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private_with_cf_and_real).ip(),
        "203.0.113.55".parse::<IpAddr>().unwrap()
    );

    // 8. When ALL X-Forwarded-For entries are trusted proxies, fail closed to `peer`
    //    instead of returning the attacker-controlled leftmost entry!
    let mut all_trusted_xff = HeaderMap::new();
    all_trusted_xff.insert(
        "x-forwarded-for",
        HeaderValue::from_static("192.168.1.99, 10.0.0.5"),
    );
    assert_eq!(
        RealClientIp::from_headers(&all_trusted_xff, Some(trusted_peer), &private).ip(),
        trusted_peer
    );
}

#[test]
fn real_client_ip_warns_when_connect_info_is_missing_in_networks_mode() {
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    struct BufGuard(Arc<Mutex<Vec<u8>>>);
    impl io::Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufGuard;
        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(Arc::clone(&self.0))
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.42"));
    let private = TrustedProxyConfig::private_networks();

    let sink = SharedBuf::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(sink.clone()),
    );

    let resolved = tracing::subscriber::with_default(subscriber, || {
        RealClientIp::from_headers(&headers, None, &private)
    });

    assert_eq!(resolved.ip(), "0.0.0.0".parse::<IpAddr>().unwrap());
    let logged = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.contains("WARN") && logged.contains("ProxyTrustMode::Networks"),
        "expected tracing::warn! when ConnectInfo/peer is missing in Networks mode, got: {logged}"
    );
}

#[test]
fn safe_redirect_blocks_open_redirect_vectors_and_preserves_valid_paths() {
    assert_eq!(SafeRedirect::parse("/app").unwrap().as_str(), "/app");
    assert_eq!(
        SafeRedirect::parse("/api/mobile/v1/auth/authorize?state=abc&code_challenge=xyz")
            .unwrap()
            .as_str(),
        "/api/mobile/v1/auth/authorize?state=abc&code_challenge=xyz"
    );

    // Same-origin absolute URL allowed only via parse_for_origin.
    assert_eq!(
        SafeRedirect::parse_for_origin(
            "https://app.example.com/billing?plan=pro",
            "https://app.example.com"
        )
        .unwrap()
        .as_str(),
        "/billing?plan=pro"
    );
    assert!(
        SafeRedirect::parse_for_origin("https://evil.com/billing", "https://app.example.com")
            .is_err()
    );

    // Attack vectors that MUST be rejected.
    let attacks = [
        "",
        "   ",
        "https://evil.com",
        "http://evil.com/app",
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "\\evil.com",
        "/app\\..\\evil",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "/app\r\nSet-Cookie: pwn=1",
        "/app\nLocation: https://evil.com",
        "/app\0evil",
        "/%2f/evil.com",
        "/%5cevil.com",
        "evil.com/path",
    ];
    for attack in attacks {
        assert!(
            SafeRedirect::parse(attack).is_err(),
            "expected attack {attack:?} to be rejected"
        );
    }

    assert_eq!(
        SafeRedirect::parse("/app\r\n").unwrap_err(),
        SafeRedirectError::ControlCharacters
    );
    assert_eq!(
        SafeRedirect::from_query("?next=//evil.com", "next", "/app").as_str(),
        "/app"
    );
    assert_eq!(
        SafeRedirect::from_query("?next=%2Fsettings%3Ftab%3Dbilling", "next", "/app").as_str(),
        "/settings?tab=billing"
    );
}

#[test]
fn resend_cooldown_enforces_60s_cooldown_and_5_per_hour_rolling_window() {
    let cfg = ResendCooldownConfig::default();
    let t0: i64 = 1_700_000_000_000;

    // Fresh user can resend immediately.
    let s0 = evaluate_resend_status(&[], t0, &cfg);
    assert!(s0.can_resend);
    assert_eq!(s0.sends_in_last_hour, 0);
    assert_eq!(s0.message, "You can resend the verification email now.");

    // 15s after first send: blocked for 45s.
    let s1 = evaluate_resend_status(&[t0], t0 + 15_000, &cfg);
    assert!(!s1.can_resend);
    assert_eq!(s1.retry_after_secs, Some(45));
    assert_eq!(
        s1.message,
        "Please wait 45 seconds before requesting another verification email."
    );

    // Singular second grammar check (59.5s elapsed -> 1 second remaining).
    let s1_singular = evaluate_resend_status(&[t0], t0 + 59_500, &cfg);
    assert_eq!(
        s1_singular.message,
        "Please wait 1 second before requesting another verification email."
    );

    // Exactly at 60s: allowed again!
    let s2 = evaluate_resend_status(&[t0], t0 + 60_000, &cfg);
    assert!(s2.can_resend);

    // After 5 sends spaced 60s apart (t0, t0+60s, t0+120s, t0+180s, t0+240s),
    // at t0+300s cooldown has elapsed but hourly cap (5/hr) blocks until t0+3600s (55 minutes left)!
    let five_sends = [t0, t0 + 60_000, t0 + 120_000, t0 + 180_000, t0 + 240_000];
    let s5 = evaluate_resend_status(&five_sends, t0 + 300_000, &cfg);
    assert!(!s5.can_resend);
    assert_eq!(s5.sends_in_last_hour, 5);
    assert_eq!(s5.retry_after_secs, Some(3_300));
    assert_eq!(
        s5.message,
        "Please wait 55 minutes before requesting another verification email."
    );

    // Once t0 falls out of the 1-hour window (t0 + 3600s), user can resend again!
    let s6 = evaluate_resend_status(&five_sends, t0 + 3_600_000, &cfg);
    assert!(s6.can_resend);
    assert_eq!(s6.sends_in_last_hour, 4);
}

#[tokio::test]
async fn resend_cooldown_in_memory_check_and_record() {
    let cooldown = ResendCooldown::in_memory(ResendCooldownConfig::default());
    let t0 = 1_700_000_000_000_i64;

    let first = cooldown.check_and_record_at("user_1", t0).await.unwrap();
    assert_eq!(first.sends_in_last_hour, 1);
    assert!(!first.can_resend);

    // Second attempt 10s later is rejected with 429 Throttled.
    let err = cooldown.check_and_record_at("user_1", t0 + 10_000).await;
    assert!(err.is_err());

    // After 61s it succeeds.
    let second = cooldown
        .check_and_record_at("user_1", t0 + 61_000)
        .await
        .unwrap();
    assert_eq!(second.sends_in_last_hour, 2);

    // Reset clears history.
    cooldown.reset("user_1").await.unwrap();
    assert!(
        cooldown
            .status_at("user_1", t0 + 62_000)
            .await
            .unwrap()
            .can_resend
    );
}

#[test]
fn trusted_origins_supports_exact_subdomains_extensions_and_mobile_deep_links() {
    let origins = TrustedOrigins::from_csv(
        "https://app.example.com, https://*.example.com, http://localhost:*, chrome-extension://*, myapp://auth/*, zts://, *",
    );

    // Bare `*` is ignored so evil origins are never trusted!
    assert!(!origins.is_trusted("https://evil.com"));
    assert!(!origins.is_trusted("javascript:alert(1)"));

    // Exact & default-port normalized matches.
    assert!(origins.is_trusted("https://app.example.com"));
    assert!(origins.is_trusted("https://app.example.com:443"));
    assert!(!origins.is_trusted("http://app.example.com"));

    // Subdomain wildcard matches nested subdomains but NOT apex or suffix-spoofed domains.
    assert!(origins.is_trusted("https://pr-42.example.com"));
    assert!(origins.is_trusted("https://a.b.example.com"));
    assert!(!origins.is_trusted("https://example.com"));
    assert!(!origins.is_trusted("https://evil-example.com"));
    assert!(!origins.is_trusted("http://pr-42.example.com"));

    // Port wildcard.
    assert!(origins.is_trusted("http://localhost:3000"));
    assert!(origins.is_trusted("http://localhost:5173"));
    assert!(!origins.is_trusted("https://localhost:3000"));

    // Chrome extensions & mobile deep links.
    assert!(origins.is_trusted("chrome-extension://abcdefghijklmnop"));
    assert!(origins.is_trusted("myapp://auth/callback"));
    assert!(!origins.is_trusted("myapp://other/callback"));
    assert!(origins.is_trusted("zts://auth/callback"));
    assert!(!origins.is_trusted("myapp://auth/../evil"));
}

#[test]
fn redact_error_text_and_tracing_scrubber_mask_all_secrets_and_pii() {
    let raw = concat!(
        "Failed calling API with zts_abc123 sk_live_987654 phx_personal_xyz ",
        "polar_oat_tok123 ghp_githubSecret re_resendKey99 plunk_pk_456 ",
        "Authorization: Bearer eyJhbGciOi.secret.sig Basic dXNlcjpwYXNz ",
        "db=postgres://admin:s3cr3tPass@db.internal:5432/prod ",
        "url=https://user:pass123@api.example.com/v1 ",
        "contact=kitze@example.com api_key=rawSecretValue"
    );

    let scrubbed = redact_error_text(raw);
    for secret in [
        "zts_abc123",
        "sk_live_987654",
        "phx_personal_xyz",
        "polar_oat_tok123",
        "ghp_githubSecret",
        "re_resendKey99",
        "plunk_pk_456",
        "eyJhbGciOi.secret.sig",
        "dXNlcjpwYXNz",
        "s3cr3tPass",
        "pass123",
        "kitze@example.com",
        "rawSecretValue",
    ] {
        assert!(
            !scrubbed.contains(secret),
            "secret {secret:?} leaked in scrubbed output: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("postgres://[redacted]@db.internal:5432/prod"));
    assert!(scrubbed.contains("https://[redacted]@api.example.com/v1"));
    assert!(scrubbed.contains("[redacted-email]"));

    // Redacted wrapper & RedactedError scrub both Display and Debug.
    let wrapped = Redacted("Bearer secret_token_123 for bob@acme.io");
    assert!(!format!("{wrapped}").contains("secret_token_123"));
    assert!(!format!("{wrapped:?}").contains("bob@acme.io"));
    let err = RedactedError::from_message("ghp_myToken123 failed");
    assert!(!err.to_string().contains("ghp_myToken123"));

    // Tracing subscriber using RedactingMakeWriter scrubs logs automatically!
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    struct BufGuard(Arc<Mutex<Vec<u8>>>);
    impl io::Write for BufGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufGuard;
        fn make_writer(&'a self) -> Self::Writer {
            BufGuard(Arc::clone(&self.0))
        }
    }

    let sink = SharedBuf::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(RedactingMakeWriter::new(sink.clone())),
    );
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(
            token = "polar_oat_supersecret123",
            db = "postgres://u:pw@host/db",
            "Provider request failed for alice@example.com"
        );
    });

    let logged = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(!logged.contains("polar_oat_supersecret123"));
    assert!(!logged.contains("alice@example.com"));
    assert!(!logged.contains("u:pw@"));
    assert!(logged.contains("[redacted]"));
    assert!(logged.contains("[redacted-email]"));
}

#[laravel::test(app = create_app)]
async fn service_provider_integrates_extractor_safe_redirect_and_cache_cooldown(
    app: Application,
) -> laravel::Result<()> {
    // Extractor resolves CF-Connecting-IP when behind trusted proxy.
    let resp = app
        .get("/api/whoami")
        .header("cf-connecting-ip", "203.0.113.42")
        .await;
    resp.assert_ok();
    assert_eq!(resp.json()["ip"], "203.0.113.42");

    // Safe redirect helper rejects open redirect on HTTP route.
    let bad_next = app.get("/api/safe-next?next=//evil.com/phish").await;
    bad_next.assert_ok();
    assert_eq!(bad_next.json()["next"], "/app");

    let good_next = app.get("/api/safe-next?next=%2Fchat%3Fid%3D123").await;
    good_next.assert_ok();
    assert_eq!(good_next.json()["next"], "/chat?id=123");

    // Cache-backed ResendCooldown & TrustedOrigins resolve from container.
    let cooldown = app.resolve::<ResendCooldown>().await;
    let first = cooldown.check_and_record("user_99").await?;
    assert_eq!(first.sends_in_last_hour, 1);
    assert!(cooldown.check_and_record("user_99").await.is_err());

    let origins = app.resolve::<TrustedOrigins>().await;
    assert!(origins.is_trusted("https://pr-12.preview.example.com"));
    assert!(origins.is_trusted("chrome-extension://abcdef"));
    assert!(!origins.is_trusted("https://attacker.org"));

    // Concurrent cache-backed check_and_record must serialize via cache lock (at most 1 winner).
    let (r1, r2, r3, r4) = tokio::join!(
        cooldown.check_and_record("race_user"),
        cooldown.check_and_record("race_user"),
        cooldown.check_and_record("race_user"),
        cooldown.check_and_record("race_user"),
    );
    let ok_count = [&r1, &r2, &r3, &r4].iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok_count, 1, "exactly one concurrent resend must succeed");

    Ok(())
}

#[test]
fn redacts_quoted_secrets_with_spaces_and_ampersands_and_matches_ipv6_origins_and_long_cooldowns() {
    let scrubbed_dq = redact_error_text(r#"password="correct horse battery staple" next=ok"#);
    assert!(!scrubbed_dq.contains("horse"));
    assert!(!scrubbed_dq.contains("staple"));
    assert!(scrubbed_dq.contains(r#"password="[redacted]""#));
    assert!(scrubbed_dq.contains("next=ok"));

    let scrubbed_json = redact_error_text(r#"{"password":"abc&remainingSecret","ok":true}"#);
    assert!(!scrubbed_json.contains("remainingSecret"));
    assert!(scrubbed_json.contains(r#""password":"[redacted]""#));
    assert!(scrubbed_json.contains(r#""ok":true"#));

    let scrubbed_sq = redact_error_text("secret='part one & part two' done=1");
    assert!(!scrubbed_sq.contains("part two"));
    assert!(scrubbed_sq.contains("secret='[redacted]'"));

    // IPv6 trusted origin patterns match canonical bracketed Url::host_str().
    let ipv6_origins = TrustedOrigins::new(["http://[::1]:3000", "https://[2001:db8::1]"]);
    assert!(ipv6_origins.is_trusted("http://[::1]:3000"));
    assert!(ipv6_origins.is_trusted("http://[0:0::1]:3000"));
    assert!(ipv6_origins.is_trusted("https://[2001:db8::1]"));
    assert!(!ipv6_origins.is_trusted("http://[::1]:4000"));

    // Cooldown longer than rolling window remains enforced after window_secs elapses.
    let cfg = ResendCooldownConfig::new(120, 5, 60);
    let t0 = 1_700_000_000_000_i64;
    let status = evaluate_resend_status(&[t0], t0 + 60_000, &cfg);
    assert!(!status.can_resend);
    assert_eq!(status.retry_after_secs, Some(60));
}

#[test]
fn resend_cooldown_retry_time_accounts_for_history_exceeding_max_per_hour() {
    let cfg = ResendCooldownConfig::new(60, 5, 3_600);
    let t0 = 1_700_000_000_000_i64;
    let m = 60_000_i64;
    // 6 sends at minutes 0, 1, 2, 3, 4, 5 with max_per_hour = 5.
    // Minute 0 expiring at minute 60 still leaves 5 sends [1, 2, 3, 4, 5].
    // Next available slot is minute 61 (when minute 1 expires, leaving 4 sends).
    let six_sends = [t0, t0 + m, t0 + 2 * m, t0 + 3 * m, t0 + 4 * m, t0 + 5 * m];

    let at_min_10 = evaluate_resend_status(&six_sends, t0 + 10 * m, &cfg);
    assert!(!at_min_10.can_resend);
    assert_eq!(at_min_10.sends_in_last_hour, 6);
    assert_eq!(at_min_10.retry_after_secs, Some(51 * 60));

    // At minute 60 (just 1 minute before availability): still blocked (5 sends remain).
    let at_min_60 = evaluate_resend_status(&six_sends, t0 + 60 * m, &cfg);
    assert!(!at_min_60.can_resend);
    assert_eq!(at_min_60.sends_in_last_hour, 5);
    assert_eq!(at_min_60.retry_after_secs, Some(60));

    // At 1ms before minute 61: still blocked.
    let before_61 = evaluate_resend_status(&six_sends, t0 + 61 * m - 1, &cfg);
    assert!(!before_61.can_resend);

    // Exactly at minute 61: allowed (4 sends remain).
    let at_min_61 = evaluate_resend_status(&six_sends, t0 + 61 * m, &cfg);
    assert!(at_min_61.can_resend);
    assert_eq!(at_min_61.sends_in_last_hour, 4);
}

#[tokio::test]
async fn resend_cooldown_in_memory_enforces_capacity_and_reclaims_expired_subjects() {
    let cooldown = ResendCooldown::in_memory(ResendCooldownConfig::default());
    let t0 = 1_700_000_000_000_i64;

    // Prepopulate to MAX_IN_MEMORY_SUBJECTS (10_000).
    for i in 0..10_000 {
        cooldown
            .record_send_at(&format!("subj_{i}"), t0)
            .await
            .unwrap();
    }

    // Existing subject can still be updated at capacity.
    let updated = cooldown
        .record_send_at("subj_0", t0 + 1_000)
        .await
        .unwrap();
    assert_eq!(updated.sends_in_last_hour, 2);

    // New subject at full active capacity must return CapacityExceeded from both record_send_at
    // and check_and_record_at (never reporting Ok without persisting!).
    let err_rec = cooldown
        .record_send_at("subj_overflow", t0 + 2_000)
        .await
        .unwrap_err();
    assert!(matches!(
        err_rec.downcast_ref::<ResendCooldownError>(),
        Some(ResendCooldownError::CapacityExceeded)
    ));
    let err_chk = cooldown
        .check_and_record_at("subj_overflow", t0 + 2_000)
        .await
        .unwrap_err();
    assert!(matches!(
        err_chk.downcast_ref::<ResendCooldownError>(),
        Some(ResendCooldownError::CapacityExceeded)
    ));
    // Verify nothing was silently persisted for overflow subject.
    assert_eq!(
        cooldown
            .status_at("subj_overflow", t0 + 2_000)
            .await
            .unwrap()
            .sends_in_last_hour,
        0
    );

    // Once active subjects expire past the 1-hour window, capacity is reclaimed lazily on insert.
    let reclaimed = cooldown
        .record_send_at("subj_after_expiry", t0 + 3_602_000)
        .await
        .unwrap();
    assert_eq!(reclaimed.sends_in_last_hour, 1);
}

#[tokio::test]
async fn resend_cooldown_storage_key_reports_utf8_byte_limit() {
    let cooldown = ResendCooldown::in_memory(ResendCooldownConfig::default());
    let t0 = 1_700_000_000_000_i64;

    // 256 ASCII bytes succeeds; 257 fails.
    assert!(cooldown.status_at(&"a".repeat(256), t0).await.is_ok());
    let ascii_err = cooldown.status_at(&"a".repeat(257), t0).await.unwrap_err();
    assert!(ascii_err.to_string().contains("1..=256 UTF-8 bytes"));

    // 64 4-byte emoji = 256 UTF-8 bytes succeeds; 65 = 260 UTF-8 bytes fails with UTF-8 byte error.
    assert!(cooldown.status_at(&"🔑".repeat(64), t0).await.is_ok());
    let utf8_err = cooldown.status_at(&"🔑".repeat(65), t0).await.unwrap_err();
    assert!(utf8_err.to_string().contains("1..=256 UTF-8 bytes"));
}

#[test]
fn redact_error_text_preserves_valid_json_for_non_string_sensitive_values() {
    let input = concat!(
        r#"{"code":429,"secret":true,"token":null,"password":["a","b"],"#,
        r#""api_key":{"nested":1},"email":"alice@example.com","#,
        r#""ok":true,"status":200,"count":3,"meta":{"msg":"Bearer sk_live_abc for bob@acme.io"}}"#,
        "\n"
    );
    let scrubbed = redact_error_text(input);
    assert!(scrubbed.ends_with('\n'));

    let parsed: serde_json::Value =
        serde_json::from_str(&scrubbed).expect("redacted JSON must remain valid JSON");
    assert_eq!(parsed["code"], "[redacted]");
    assert_eq!(parsed["secret"], "[redacted]");
    assert_eq!(parsed["token"], "[redacted]");
    assert_eq!(parsed["password"], "[redacted]");
    assert_eq!(parsed["api_key"], "[redacted]");
    assert_eq!(parsed["email"], "[redacted]");

    // Unrelated fields retain original JSON types.
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    assert_eq!(parsed["status"], serde_json::json!(200));
    assert_eq!(parsed["count"], serde_json::json!(3));

    // Nested string fields still get plain-text secret/email scrubbing.
    let nested_msg = parsed["meta"]["msg"].as_str().unwrap();
    assert!(!nested_msg.contains("sk_live_abc"));
    assert!(!nested_msg.contains("bob@acme.io"));
    assert!(nested_msg.contains("[redacted]"));
    assert!(nested_msg.contains("[redacted-email]"));
}

#[test]
fn redacting_make_writer_preserves_make_writer_for_metadata_routing() {
    #[derive(Clone, Default)]
    struct LevelRouter {
        errors: Arc<Mutex<Vec<u8>>>,
        infos: Arc<Mutex<Vec<u8>>>,
    }
    struct VecWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for LevelRouter {
        type Writer = VecWriter;
        fn make_writer(&'a self) -> Self::Writer {
            VecWriter(Arc::clone(&self.infos))
        }
        fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
            if *meta.level() == tracing::Level::ERROR {
                VecWriter(Arc::clone(&self.errors))
            } else {
                VecWriter(Arc::clone(&self.infos))
            }
        }
    }

    let router = LevelRouter::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(RedactingMakeWriter::new(router.clone())),
    );

    tracing::subscriber::with_default(subscriber, || {
        tracing::error!("error with sk_live_secret1");
        tracing::info!("info with alice@example.com");
    });

    let err_log = String::from_utf8(router.errors.lock().unwrap().clone()).unwrap();
    let info_log = String::from_utf8(router.infos.lock().unwrap().clone()).unwrap();
    assert!(err_log.contains("[redacted]"));
    assert!(!err_log.contains("sk_live_secret1"));
    assert!(!err_log.contains("info with"));
    assert!(info_log.contains("[redacted-email]"));
    assert!(!info_log.contains("alice@example.com"));
    assert!(!info_log.contains("error with"));
}

#[test]
fn redacting_writer_propagates_flush_errors_resumes_partial_writes_and_tracks_drop_failures() {
    #[derive(Clone)]
    struct FlakySink {
        state: Arc<Mutex<FlakyState>>,
    }
    struct FlakyState {
        calls: usize,
        fail_first: bool,
        partial_on_second: Option<usize>,
        always_fail: bool,
        written: Vec<u8>,
    }
    struct FlakyWriter(Arc<Mutex<FlakyState>>);
    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut st = self.0.lock().unwrap();
            st.calls += 1;
            if st.always_fail {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
            }
            if st.fail_first && st.calls == 1 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "first fail"));
            }
            if let Some(limit) = st.partial_on_second.take() {
                let n = limit.min(buf.len());
                st.written.extend_from_slice(&buf[..n]);
                return Ok(n);
            }
            if st.calls == 3 && !st.written.is_empty() && st.fail_first {
                // Fail after partial write to ensure retry resumes without duplicating prefix.
                st.fail_first = false;
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mid fail"));
            }
            st.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for FlakySink {
        type Writer = FlakyWriter;
        fn make_writer(&'a self) -> Self::Writer {
            FlakyWriter(Arc::clone(&self.state))
        }
    }

    // 1. Explicit flush propagates BrokenPipe, preserves pending bytes, resumes partial write
    //    without duplicating already-written prefix, and succeeds on retry.
    let sink = FlakySink {
        state: Arc::new(Mutex::new(FlakyState {
            calls: 0,
            fail_first: true,
            partial_on_second: Some(5),
            always_fail: false,
            written: Vec::new(),
        })),
    };
    let mw = RedactingMakeWriter::new(sink.clone());
    let mut writer = mw.make_writer();
    writer.write_all(b"failed with sk_live_secret123").unwrap();

    // First flush fails with BrokenPipe.
    let err1 = writer.flush().unwrap_err();
    assert_eq!(err1.kind(), io::ErrorKind::BrokenPipe);

    // Second flush writes 5 bytes, then third write call returns BrokenPipe.
    let err2 = writer.flush().unwrap_err();
    assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);

    // Third flush completes the remaining bytes without duplicating the first 5 bytes.
    writer.flush().unwrap();
    drop(writer);

    let final_output = String::from_utf8(sink.state.lock().unwrap().written.clone()).unwrap();
    assert_eq!(final_output, "failed with [redacted]");

    // 2. Drop failure is observable via counter and callback.
    let always_broken = FlakySink {
        state: Arc::new(Mutex::new(FlakyState {
            calls: 0,
            fail_first: false,
            partial_on_second: None,
            always_fail: true,
            written: Vec::new(),
        })),
    };
    let drop_counter = Arc::new(AtomicU64::new(0));
    let callback_hits = Arc::new(AtomicU64::new(0));
    let cb_hits_clone = Arc::clone(&callback_hits);
    let mw_broken = RedactingMakeWriter::new(always_broken)
        .with_drop_error_counter(Arc::clone(&drop_counter))
        .with_on_drop_error(move |err| {
            if err.kind() == io::ErrorKind::BrokenPipe {
                cb_hits_clone.fetch_add(1, Ordering::Relaxed);
            }
        });
    {
        let mut w = mw_broken.make_writer();
        w.write_all(b"secret=abc").unwrap();
    }
    assert_eq!(drop_counter.load(Ordering::Relaxed), 1);
    assert_eq!(mw_broken.drop_error_count(), 1);
    assert_eq!(callback_hits.load(Ordering::Relaxed), 1);
}
