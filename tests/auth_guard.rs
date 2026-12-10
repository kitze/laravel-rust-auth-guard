use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use http::{HeaderMap, HeaderValue};
use laravel::prelude::*;
use laravel::testing::prelude::*;
use laravel_rust_auth_guard::{
    AuthGuardServiceProvider, RealClientIp, Redacted, RedactedError, RedactingMakeWriter,
    ResendCooldown, ResendCooldownConfig, SafeRedirect, SafeRedirectError, TrustedOrigins,
    TrustedProxyConfig, evaluate_resend_status, redact_error_text,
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

    // 7. Duplicate CF-Connecting-IP headers are rejected cleanly (falls through to XFF).
    headers.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
    headers.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.2"));
    assert_eq!(
        RealClientIp::from_headers(&headers, Some(trusted_peer), &private).ip(),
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
