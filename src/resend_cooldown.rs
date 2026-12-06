use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use laravel::cache;
use laravel::errors::Status;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Default cooldown between verification email resends (60 seconds).
pub const DEFAULT_RESEND_COOLDOWN_SECS: u64 = 60;

/// Default maximum verification email resends within a rolling 1-hour window (`5`).
pub const DEFAULT_RESEND_MAX_PER_HOUR: usize = 5;

/// Default rolling window duration in seconds (3,600 seconds = 1 hour).
pub const DEFAULT_RESEND_WINDOW_SECS: u64 = 3_600;

const MAX_IN_MEMORY_SUBJECTS: usize = 10_000;

/// Errors returned when a resend request is throttled or invalid.
#[derive(Debug, Clone, thiserror::Error, Status)]
#[non_exhaustive]
pub enum ResendCooldownError {
    /// Rate limit or cooldown active; carries structured status and human-readable message.
    #[error("{message}")]
    #[status(429)]
    Throttled {
        message: String,
        status: ResendStatus,
    },

    /// Empty or invalid rate-limit subject key.
    #[error("invalid resend cooldown key: {0}")]
    #[status(422)]
    InvalidKey(String),
}

/// Configuration for [`ResendCooldown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResendCooldownConfig {
    /// Minimum wait in seconds after the most recent send.
    pub cooldown_secs: u64,
    /// Maximum number of sends allowed within [`Self::window_secs`].
    pub max_per_hour: usize,
    /// Rolling window duration in seconds.
    pub window_secs: u64,
    /// Cache key prefix used when backed by `laravel::cache`.
    pub cache_prefix: String,
    /// Human-readable noun used in wait messages (default: `"verification email"`).
    pub subject_label: String,
}

impl Default for ResendCooldownConfig {
    fn default() -> Self {
        Self::new(
            DEFAULT_RESEND_COOLDOWN_SECS,
            DEFAULT_RESEND_MAX_PER_HOUR,
            DEFAULT_RESEND_WINDOW_SECS,
        )
    }
}

impl ResendCooldownConfig {
    /// Creates a new configuration with the given cooldown, max sends per window, and window size.
    #[must_use]
    pub fn new(cooldown_secs: u64, max_per_hour: usize, window_secs: u64) -> Self {
        Self {
            cooldown_secs: cooldown_secs.max(1),
            max_per_hour: max_per_hour.max(1),
            window_secs: window_secs.max(1),
            cache_prefix: "auth_guard:resend:".to_owned(),
            subject_label: "verification email".to_owned(),
        }
    }

    /// Customizes the human-readable subject label used in wait messages (e.g. `"password reset email"`).
    #[must_use]
    pub fn with_subject_label(mut self, label: impl Into<String>) -> Self {
        self.subject_label = label.into();
        self
    }

    /// Customizes the cache key prefix.
    #[must_use]
    pub fn with_cache_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.cache_prefix = prefix.into();
        self
    }
}

/// Serializable resend cooldown status matching ZTS `VerificationEmailResendStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResendStatus {
    pub can_resend: bool,
    pub can_resend_at: Option<Timestamp>,
    pub retry_after_secs: Option<u64>,
    pub max_per_hour: usize,
    pub sends_in_last_hour: usize,
    pub message: String,
}

impl ResendStatus {
    /// Formats a human-readable wait message matching ZTS `getVerificationEmailResendBlockMessage`.
    #[must_use]
    pub fn format_message(
        can_resend: bool,
        retry_after_secs: Option<u64>,
        subject: &str,
    ) -> String {
        if can_resend {
            return format!("You can resend the {subject} now.");
        }

        let wait_secs = retry_after_secs.unwrap_or(1).max(1);
        if wait_secs < 60 {
            let unit = if wait_secs == 1 { "second" } else { "seconds" };
            return format!("Please wait {wait_secs} {unit} before requesting another {subject}.");
        }

        let wait_mins = wait_secs.div_ceil(60);
        let unit = if wait_mins == 1 { "minute" } else { "minutes" };
        format!("Please wait {wait_mins} {unit} before requesting another {subject}.")
    }
}

/// Filters and sorts send timestamps (milliseconds since Unix epoch) within the active rolling window.
#[must_use]
pub fn recent_send_timestamps_ms(timestamps_ms: &[i64], now_ms: i64, window_secs: u64) -> Vec<i64> {
    let window_ms = i64::try_from(window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let mut recent: Vec<i64> = timestamps_ms
        .iter()
        .copied()
        .filter(|&ts| ts <= now_ms && now_ms.saturating_sub(ts) < window_ms)
        .collect();
    recent.sort_unstable();
    recent
}

/// Pure, deterministic evaluator for ZTS's 60-second cooldown + 5-per-hour rolling window rule.
#[must_use]
pub fn evaluate_resend_status(
    timestamps_ms: &[i64],
    now_ms: i64,
    config: &ResendCooldownConfig,
) -> ResendStatus {
    let retention_secs = config.window_secs.max(config.cooldown_secs);
    let retained = recent_send_timestamps_ms(timestamps_ms, now_ms, retention_secs);
    let recent = recent_send_timestamps_ms(&retained, now_ms, config.window_secs);
    let cooldown_ms = i64::try_from(config.cooldown_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    let window_ms = i64::try_from(config.window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);

    let cooldown_ends_at = retained
        .last()
        .map(|&last_ts| last_ts.saturating_add(cooldown_ms));

    let hourly_window_ends_at = if recent.len() >= config.max_per_hour {
        recent
            .first()
            .map(|&oldest_ts| oldest_ts.saturating_add(window_ms))
    } else {
        None
    };

    let blocked_until_ms = match (cooldown_ends_at, hourly_window_ends_at) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let can_resend = blocked_until_ms.is_none_or(|until| now_ms >= until);

    let (can_resend_at, retry_after_secs) = if can_resend {
        (None, None)
    } else {
        let until_ms = blocked_until_ms.unwrap_or(now_ms);
        let wait_ms = (until_ms - now_ms).max(1) as u64;
        let wait_secs = wait_ms.div_ceil(1_000).max(1);
        let ts = Timestamp::from_millisecond(until_ms).ok();
        (ts, Some(wait_secs))
    };

    let message = ResendStatus::format_message(can_resend, retry_after_secs, &config.subject_label);

    ResendStatus {
        can_resend,
        can_resend_at,
        retry_after_secs,
        max_per_hour: config.max_per_hour,
        sends_in_last_hour: recent.len(),
        message,
    }
}

#[derive(Clone)]
enum ResendBackend {
    Cache,
    Memory(Arc<Mutex<HashMap<String, Vec<i64>>>>),
}

/// Stateful resend cooldown tracker backed either by `laravel::cache` or an in-memory map.
///
/// Enforces both a short per-send cooldown (default 60s) and a rolling hourly cap (default 5/hr)
/// with human-readable wait messages matching ZTS `verification-email-resend.ts`.
#[derive(Clone)]
pub struct ResendCooldown {
    config: ResendCooldownConfig,
    backend: ResendBackend,
}

impl std::fmt::Debug for ResendCooldown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResendCooldown")
            .field("config", &self.config)
            .field(
                "backend",
                match &self.backend {
                    ResendBackend::Cache => &"laravel::cache",
                    ResendBackend::Memory(_) => &"in-memory",
                },
            )
            .finish()
    }
}

impl ResendCooldown {
    /// Creates a cache-backed [`ResendCooldown`] using Laravel's configured cache store.
    #[must_use]
    pub fn cache_backed(config: ResendCooldownConfig) -> Self {
        Self {
            config,
            backend: ResendBackend::Cache,
        }
    }

    /// Creates an in-memory [`ResendCooldown`] suitable for unit tests or single-node services.
    #[must_use]
    pub fn in_memory(config: ResendCooldownConfig) -> Self {
        Self {
            config,
            backend: ResendBackend::Memory(Arc::new(Mutex::new(HashMap::new()))),
        }
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &ResendCooldownConfig {
        &self.config
    }

    /// Reads the current [`ResendStatus`] for `key` (typically a user ID or normalized email).
    pub async fn status(&self, key: &str) -> laravel::Result<ResendStatus> {
        self.status_at(key, now_ms()).await
    }

    /// Deterministic variant of [`Self::status`] accepting an explicit `now_ms` epoch timestamp.
    pub async fn status_at(&self, key: &str, now_ms: i64) -> laravel::Result<ResendStatus> {
        let storage_key = self.storage_key(key)?;
        let timestamps = self.load_timestamps(&storage_key).await?;
        Ok(evaluate_resend_status(&timestamps, now_ms, &self.config))
    }

    /// Checks whether `key` is currently allowed to resend, returning
    /// `Err(ResendCooldownError::Throttled)` (HTTP 429) if blocked.
    pub async fn check(&self, key: &str) -> laravel::Result<ResendStatus> {
        self.check_at(key, now_ms()).await
    }

    /// Deterministic variant of [`Self::check`] accepting an explicit `now_ms` epoch timestamp.
    pub async fn check_at(&self, key: &str, now_ms: i64) -> laravel::Result<ResendStatus> {
        let status = self.status_at(key, now_ms).await?;
        if !status.can_resend {
            return Err(ResendCooldownError::Throttled {
                message: status.message.clone(),
                status,
            }
            .into());
        }
        Ok(status)
    }

    /// Records a sent email timestamp for `key` and returns the updated [`ResendStatus`].
    pub async fn record_send(&self, key: &str) -> laravel::Result<ResendStatus> {
        self.record_send_at(key, now_ms()).await
    }

    /// Deterministic variant of [`Self::record_send`] accepting an explicit `now_ms` timestamp.
    pub async fn record_send_at(&self, key: &str, now_ms: i64) -> laravel::Result<ResendStatus> {
        let storage_key = self.storage_key(key)?;
        let retention_secs = self.config.window_secs.max(self.config.cooldown_secs);
        match &self.backend {
            ResendBackend::Memory(map) => {
                let mut guard = map.lock().unwrap_or_else(|poison| poison.into_inner());
                prune_memory_map(&mut guard, now_ms, retention_secs);
                let existing = guard.get(&storage_key).cloned().unwrap_or_default();
                let mut retained = recent_send_timestamps_ms(&existing, now_ms, retention_secs);
                retained.push(now_ms);
                let updated = evaluate_resend_status(&retained, now_ms, &self.config);
                if guard.contains_key(&storage_key) || guard.len() < MAX_IN_MEMORY_SUBJECTS {
                    guard.insert(storage_key, retained);
                }
                Ok(updated)
            }
            ResendBackend::Cache => {
                let lock = cache::lock(&format!("{storage_key}:lock"), Duration::from_secs(5))?;
                let config = self.config.clone();
                lock.block(Duration::from_secs(2))
                    .get(|| async move {
                        let existing: Vec<i64> =
                            cache::get(&storage_key).await?.unwrap_or_default();
                        let mut retained =
                            recent_send_timestamps_ms(&existing, now_ms, retention_secs);
                        retained.push(now_ms);
                        cache::put(&storage_key, &retained, Duration::from_secs(retention_secs))
                            .await?;
                        Ok(evaluate_resend_status(&retained, now_ms, &config))
                    })
                    .await
            }
        }
    }

    /// Checks whether `key` may resend and, if allowed, records the send in one step.
    ///
    /// Returns `Err(ResendCooldownError::Throttled)` (HTTP 429) if throttled without recording a
    /// new send.
    pub async fn check_and_record(&self, key: &str) -> laravel::Result<ResendStatus> {
        self.check_and_record_at(key, now_ms()).await
    }

    /// Deterministic variant of [`Self::check_and_record`] accepting an explicit `now_ms` timestamp.
    pub async fn check_and_record_at(
        &self,
        key: &str,
        now_ms: i64,
    ) -> laravel::Result<ResendStatus> {
        let storage_key = self.storage_key(key)?;
        let retention_secs = self.config.window_secs.max(self.config.cooldown_secs);
        match &self.backend {
            ResendBackend::Memory(map) => {
                let mut guard = map.lock().unwrap_or_else(|poison| poison.into_inner());
                prune_memory_map(&mut guard, now_ms, retention_secs);
                let existing = guard.get(&storage_key).cloned().unwrap_or_default();
                let current = evaluate_resend_status(&existing, now_ms, &self.config);
                if !current.can_resend {
                    return Err(ResendCooldownError::Throttled {
                        message: current.message.clone(),
                        status: current,
                    }
                    .into());
                }
                if !guard.contains_key(&storage_key) && guard.len() >= MAX_IN_MEMORY_SUBJECTS {
                    return Err(ResendCooldownError::Throttled {
                        message: "Too many active resend cooldown subjects; please retry later."
                            .into(),
                        status: ResendStatus {
                            can_resend: false,
                            can_resend_at: None,
                            retry_after_secs: Some(self.config.cooldown_secs),
                            max_per_hour: self.config.max_per_hour,
                            sends_in_last_hour: 0,
                            message:
                                "Too many active resend cooldown subjects; please retry later."
                                    .into(),
                        },
                    }
                    .into());
                }
                let mut next = recent_send_timestamps_ms(&existing, now_ms, retention_secs);
                next.push(now_ms);
                let updated = evaluate_resend_status(&next, now_ms, &self.config);
                guard.insert(storage_key, next);
                Ok(updated)
            }
            ResendBackend::Cache => {
                let lock = cache::lock(&format!("{storage_key}:lock"), Duration::from_secs(5))?;
                let config = self.config.clone();
                lock.block(Duration::from_secs(2))
                    .get(|| async move {
                        let existing: Vec<i64> =
                            cache::get(&storage_key).await?.unwrap_or_default();
                        let current = evaluate_resend_status(&existing, now_ms, &config);
                        if !current.can_resend {
                            return Err(ResendCooldownError::Throttled {
                                message: current.message.clone(),
                                status: current,
                            }
                            .into());
                        }
                        let mut next = recent_send_timestamps_ms(&existing, now_ms, retention_secs);
                        next.push(now_ms);
                        cache::put(&storage_key, &next, Duration::from_secs(retention_secs))
                            .await?;
                        Ok(evaluate_resend_status(&next, now_ms, &config))
                    })
                    .await
            }
        }
    }

    /// Clears recorded resend history for `key`.
    pub async fn reset(&self, key: &str) -> laravel::Result<()> {
        let storage_key = self.storage_key(key)?;
        match &self.backend {
            ResendBackend::Memory(map) => {
                let mut guard = map.lock().unwrap_or_else(|poison| poison.into_inner());
                guard.remove(&storage_key);
                Ok(())
            }
            ResendBackend::Cache => {
                let _ = cache::forget(&storage_key).await?;
                Ok(())
            }
        }
    }

    fn storage_key(&self, key: &str) -> Result<String, ResendCooldownError> {
        let trimmed = key.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(ResendCooldownError::InvalidKey(
                "key must be 1..=256 characters".into(),
            ));
        }
        Ok(format!("{}{trimmed}", self.config.cache_prefix))
    }

    async fn load_timestamps(&self, storage_key: &str) -> laravel::Result<Vec<i64>> {
        match &self.backend {
            ResendBackend::Memory(map) => {
                let guard = map.lock().unwrap_or_else(|poison| poison.into_inner());
                Ok(guard.get(storage_key).cloned().unwrap_or_default())
            }
            ResendBackend::Cache => {
                let stored: Option<Vec<i64>> = cache::get(storage_key).await?;
                Ok(stored.unwrap_or_default())
            }
        }
    }
}

fn prune_memory_map(map: &mut HashMap<String, Vec<i64>>, now_ms: i64, retention_secs: u64) {
    let retention_ms = i64::try_from(retention_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
    map.retain(|_, timestamps| {
        timestamps.retain(|&ts| ts <= now_ms && now_ms.saturating_sub(ts) < retention_ms);
        !timestamps.is_empty()
    });
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
