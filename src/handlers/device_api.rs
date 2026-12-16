use std::convert::Infallible;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{Extension, Json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::AppState;
use crate::models::now_epoch_ms;
use crate::models::{
    AppGroupPolicy, BrowserHistoryUpload, CommandResultRequest, Device, DeviceCommand,
    DevicePolicy, DnsBlocklistCategory, DnsEventReport, DnsFilterSettings, EnrollRequest,
    EnrollResponse, InstallProgressReport, InstalledApp, JournalEntryUpload, LockedReportRequest,
    PendingCommand, PhoneUnlockRequest, PlaySigninRequest, PlaySigninResponse, PolicyResponse,
    StatusReportRequest, TrackedApp, TrackedAppSplit, TrackedAppUpdate,
};
use crate::security::{self, AuthedDevice};

/// First launcher build that installs split APKs (v0.55.0) - see `tracked_app_updates`.
const MIN_SPLIT_APK_LAUNCHER_VERSION_CODE: i64 = 135;

pub async fn enroll(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>(
        "SELECT * FROM devices WHERE enrollment_code = ? \
         AND enrollment_code_expires_at > datetime('now')",
    )
    .bind(&req.enrollment_code)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let Some(device) = device else {
        return (
            StatusCode::UNAUTHORIZED,
            "invalid or expired enrollment code",
        )
            .into_response();
    };

    let token = security::generate_device_token();
    let token_hash = security::hash_token(&token);

    sqlx::query(
        "UPDATE devices SET token_hash = ?, enrollment_code = NULL, \
         enrollment_code_expires_at = NULL, enrolled_at = datetime('now') WHERE id = ?",
    )
    .bind(&token_hash)
    .bind(device.id)
    .execute(&state.db)
    .await
    .ok();

    Json(EnrollResponse {
        device_id: device.id,
        device_token: token,
    })
    .into_response()
}

pub async fn policy(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let policy =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(device.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(DevicePolicy {
                device_id: device.id,
                // bool::default() is false - a brand new device (no device_policy row saved
                // yet) must still default to filtering ON, matching the DB column's own
                // DEFAULT 1, or a device's very first policy fetch would report filtering off.
                vpn_filter_enabled: true,
                ..Default::default()
            });

    let allowlist = policy
        .allowlist_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok());

    // The phone's own schedule from the Limits page, or the default one - see handlers::limits.
    let schedule = crate::handlers::limits::schedule_for(&state, policy.schedule_id).await;
    let weekday_start_minutes = schedule.weekday_start_minutes;
    let weekday_end_minutes = schedule.weekday_end_minutes;
    let weekend_start_minutes = schedule.weekend_start_minutes;
    let weekend_end_minutes = schedule.weekend_end_minutes;
    let bedtime_start_minutes = schedule.bedtime_start_minutes;
    let bedtime_end_minutes = schedule.bedtime_end_minutes;

    // The oldest undelivered command, if any - marked delivered right here,
    // in the same request that serves it, so a second poll before the device
    // acknowledges never hands out the same command twice. See
    // migrations/0010_find_my_device.sql and handlers::locate.
    let pending = sqlx::query_as::<_, DeviceCommand>(
        "SELECT * FROM device_commands WHERE device_id = ? AND delivered_at IS NULL \
         ORDER BY requested_at ASC LIMIT 1",
    )
    .bind(device.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let pending_command = if let Some(cmd) = pending {
        sqlx::query("UPDATE device_commands SET delivered_at = datetime('now') WHERE id = ?")
            .bind(cmd.id)
            .execute(&state.db)
            .await
            .ok();
        Some(PendingCommand {
            id: cmd.id,
            command: cmd.command,
        })
    } else {
        None
    };

    let dns_upstream_provider =
        sqlx::query_as::<_, DnsFilterSettings>("SELECT * FROM dns_filter_settings WHERE id = 1")
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .map(|s| s.upstream)
            .unwrap_or_else(|| "cloudflare".to_string());

    let dns_filter_version = compute_dns_filter_version(&state, device.id).await;

    let packages_to_uninstall: Vec<String> = sqlx::query_scalar(
        "SELECT package_name FROM device_pending_uninstalls WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let now_ms = now_epoch_ms();
    let (lock_override, lock_override_until_ms) = match policy.active_lock_override(now_ms) {
        Some((mode, until)) => (Some(mode.to_string()), until),
        None => (None, None),
    };

    let vpn_bypass_packages = policy.vpn_bypass_packages();
    let im_config = crate::handlers::messenger::im_config_for(&policy);
    let app_groups = crate::handlers::app_groups::groups_for_device(&state, device.id)
        .await
        .iter()
        .map(|g| AppGroupPolicy::from_group(g, now_ms))
        .collect();

    Json(PolicyResponse {
        allowlist,
        weekday_start_minutes,
        weekday_end_minutes,
        weekend_start_minutes,
        weekend_end_minutes,
        bedtime_start_minutes,
        bedtime_end_minutes,
        kiosk_desired: policy.kiosk_desired,
        lock_task_features: policy.lock_task_features.unwrap_or(0),
        override_pin_hash: policy.override_pin_hash,
        override_pin_salt: policy.override_pin_salt,
        quick_controls_mask: policy.quick_controls_mask,
        pending_command,
        vpn_filter_enabled: policy.vpn_filter_enabled,
        dns_filter_version,
        dns_upstream_provider,
        packages_to_uninstall,
        lock_override,
        lock_override_until_ms,
        app_groups,
        vpn_bypass_packages,
        im_config,
        allow_debugging: policy.allow_debugging,
    })
    .into_response()
}

/// Opaque per-device token combining the global compiled blocklist's content
/// hash with a summary of this device's own overrides/custom domains, so the
/// client can tell "has my effective blocklist changed since I last fetched
/// it" (see `PolicyResponse.dns_filter_version`'s doc comment) without
/// needing to compare the full ~100k+ domain list on every poll.
async fn compute_dns_filter_version(state: &AppState, device_id: i64) -> String {
    use sha2::{Digest, Sha256};

    let global_hash = state.dns_compiled.read().await.content_hash.clone();

    let mut overrides: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT blocklist_id, enabled FROM device_blocklist_overrides WHERE device_id = ? \
         ORDER BY blocklist_id",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    overrides.sort();

    let mut custom: Vec<(String, String)> = sqlx::query_as(
        "SELECT domain, list_type FROM dns_custom_domains WHERE device_id = ? ORDER BY domain",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    custom.sort();

    let mut hasher = Sha256::new();
    hasher.update(global_hash.as_bytes());
    for (id, enabled) in overrides {
        hasher.update(format!("\nov:{id}:{enabled}").as_bytes());
    }
    for (domain, list_type) in custom {
        hasher.update(format!("\ncd:{list_type}:{domain}").as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// This device's fully-resolved effective blocklist: every feed the global
/// default has on (minus this device's overrides that turn one off), plus
/// any feed this device's override turns on even if the global default has
/// it off, plus global + device-scoped custom block domains, minus global +
/// device-scoped custom allow domains. Only fetched by the client when
/// `PolicyResponse.dns_filter_version` changes - see that field's doc
/// comment - since this can be a large (~100k+ domain) payload.
pub async fn dns_blocklist(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let global_enabled: std::collections::HashMap<i64, bool> =
        sqlx::query_as::<_, (i64, bool)>("SELECT id, enabled FROM dns_blocklists")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

    let overrides: std::collections::HashMap<i64, bool> = sqlx::query_as::<_, (i64, bool)>(
        "SELECT blocklist_id, enabled FROM device_blocklist_overrides WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();

    let device_custom = sqlx::query_as::<_, crate::models::DnsCustomDomain>(
        "SELECT * FROM dns_custom_domains WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let device_allow: std::collections::HashSet<String> = device_custom
        .iter()
        .filter(|d| d.list_type == "allow")
        .map(|d| d.domain.to_lowercase())
        .collect();
    let device_block: std::collections::HashSet<String> = device_custom
        .iter()
        .filter(|d| d.list_type == "block")
        .map(|d| d.domain.to_lowercase())
        .collect();

    let compiled = state.dns_compiled.read().await;

    let mut categories: Vec<DnsBlocklistCategory> = compiled
        .lists
        .iter()
        .filter(|list| {
            let effective = overrides
                .get(&list.blocklist_id)
                .copied()
                .unwrap_or_else(|| {
                    global_enabled
                        .get(&list.blocklist_id)
                        .copied()
                        .unwrap_or(false)
                });
            effective
        })
        .map(|list| DnsBlocklistCategory {
            category: list.category.clone(),
            domains: list
                .domains
                .iter()
                .filter(|d| !device_allow.contains(*d))
                .cloned()
                .collect(),
        })
        .collect();

    let custom_block: Vec<String> = compiled
        .global_custom_block
        .iter()
        .chain(device_block.iter())
        .filter(|d| !device_allow.contains(*d) && !compiled.global_custom_allow.contains(*d))
        .cloned()
        .collect();
    if !custom_block.is_empty() {
        categories.push(DnsBlocklistCategory {
            category: "Custom".to_string(),
            domains: custom_block,
        });
    }

    Json(categories).into_response()
}

/// Ingests a batch of blocked-domain events the device's on-device filter
/// has queued since its last successful report - see
/// `PolicyResponse.dns_filter_version`'s doc comment and
/// migrations/0011_client_side_dns_filtering.sql. Fire-and-forget per row,
/// same pattern as `status()`'s single `location` insert - a failed insert
/// here should never fail the whole batch/block the client's sync cycle.
pub async fn dns_events(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(events): Json<Vec<DnsEventReport>>,
) -> impl IntoResponse {
    for event in events.into_iter().take(200) {
        sqlx::query(
            "INSERT INTO device_dns_events (device_id, domain, category, blocked_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(&event.domain)
        .bind(&event.category)
        .bind(&event.blocked_at)
        .execute(&state.db)
        .await
        .ok();
    }

    StatusCode::NO_CONTENT
}

pub async fn status(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(report): Json<StatusReportRequest>,
) -> impl IntoResponse {
    let installed_apps_json = report
        .installed_apps
        .as_ref()
        .and_then(|apps| serde_json::to_string(apps).ok());

    sqlx::query(
        "INSERT INTO device_status \
         (device_id, lock_reason, kiosk_engaged, installed_apps_json, app_version, app_version_code, \
          offline_override_used, usage_access_granted) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(device.id)
    .bind(&report.lock_reason)
    .bind(report.kiosk_engaged)
    .bind(&installed_apps_json)
    .bind(&report.app_version)
    .bind(report.app_version_code)
    .bind(report.offline_override_used)
    .bind(report.usage_access_granted)
    .execute(&state.db)
    .await
    .ok();

    // Latest per-group usage straight onto this phone's row for the group - only the newest report
    // matters, so there's no history table. Scoped by device_id so a phone can only ever update
    // its own rows.
    for usage in report.app_group_usage.iter().flatten() {
        sqlx::query(
            "UPDATE app_group_devices SET used_minutes = ?, usage_day = ?, blocked_reason = ?, \
             usage_reported_at = datetime('now') WHERE group_id = ? AND device_id = ?",
        )
        .bind(usage.used_minutes)
        .bind(&usage.day)
        .bind(&usage.blocked_reason)
        .bind(usage.group_id)
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();
    }

    sqlx::query("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?")
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();

    // Self-cleans device_pending_uninstalls - once a real installed-apps report no longer lists a
    // package that was queued for uninstall, it's confirmed gone, so there's nothing left to keep
    // asking the device to do. See migrations/0014_device_pending_uninstalls.sql's doc comment for
    // why this table exists instead of reusing the device_commands queue.
    if let Some(installed) = &report.installed_apps {
        let installed_names: std::collections::HashSet<&str> =
            installed.iter().map(|a| a.package_name.as_str()).collect();
        let pending: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM device_pending_uninstalls WHERE device_id = ?",
        )
        .bind(device.id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        for package_name in pending {
            if !installed_names.contains(package_name.as_str()) {
                sqlx::query(
                    "DELETE FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?",
                )
                .bind(device.id)
                .bind(&package_name)
                .execute(&state.db)
                .await
                .ok();
            }
        }
    }

    // Bootstraps a brand-new device's allowlist to a snapshot of whatever it reports installed on
    // its very first heartbeat - kiosk_desired is mandatory for every device now (see
    // handlers::devices), but engaging kiosk still requires a non-empty allowlist
    // (AppEnforcer.apply's shouldEngageKiosk check client-side), so without this a freshly
    // enrolled device would sit fully unpinned until an admin manually checked boxes on the Apps
    // page. Only ever fires once per device - `allowlist_json` being non-null (even "[]") means an
    // admin or an earlier toggle has already taken ownership of it, so this never overwrites a
    // real, intentional selection.
    if let Some(installed) = &report.installed_apps {
        if !installed.is_empty() {
            let allowlist_already_set = sqlx::query_scalar::<_, Option<String>>(
                "SELECT allowlist_json FROM device_policy WHERE device_id = ?",
            )
            .bind(device.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten()
            .is_some();

            if !allowlist_already_set {
                let package_names: Vec<&str> =
                    installed.iter().map(|a| a.package_name.as_str()).collect();
                if let Ok(json) = serde_json::to_string(&package_names) {
                    sqlx::query(
                        "UPDATE device_policy SET allowlist_json = ?, updated_at = datetime('now') \
                         WHERE device_id = ?",
                    )
                    .bind(&json)
                    .bind(device.id)
                    .execute(&state.db)
                    .await
                    .ok();
                }
            }
        }
    }

    // Backfills tracked_apps.package_name for a catalog app that doesn't have one on file yet
    // (a real, supported state - see tracked_app_detail.html, "Android package name (optional)" -
    // PackageInstaller determines the real package from the APK's own signed manifest, not this
    // field), the moment it becomes knowable from what's newly installed on this device.
    //
    // Without this, a no-package-name catalog app that gets pushed and installed shows up as BOTH
    // a real "Installed" row (under its real package name, with no way to associate it back to
    // its catalog entry) *and* a permanent phantom "Not installed" row (the catalog entry itself,
    // which can never match anything by package name) - confirmed live. Worse, it silently never
    // gets allowlisted either: `toggle_app`'s add_to_allowlist call at check-time is a no-op
    // without a package name, so the app installs successfully and is then immediately suspended
    // by the kid's own device under kiosk mode, with nothing on the admin site showing why.
    //
    // Heuristic, not exact - only fires when this device has exactly one catalog app selected with
    // no package name on file, and exactly one package newly appeared since its last heartbeat.
    // Ambiguous if more than one no-package app is mid-install for the same device at once (rare -
    // an admin adds one, waits for it to land, then adds the next), but even a wrong guess there is
    // strictly better than the guaranteed-wrong permanent duplicate this replaces.
    if let Some(installed) = &report.installed_apps {
        let awaiting_package_name: Vec<i64> = sqlx::query_scalar(
            "SELECT ta.id FROM tracked_apps ta \
             JOIN device_tracked_apps dta ON dta.tracked_app_id = ta.id \
             WHERE dta.device_id = ? AND ta.package_name = ''",
        )
        .bind(device.id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

        if let [tracked_app_id] = awaiting_package_name.as_slice() {
            let previous_json: Option<String> = sqlx::query_scalar(
                "SELECT installed_apps_json FROM device_status WHERE device_id = ? \
                 ORDER BY reported_at DESC LIMIT 1 OFFSET 1",
            )
            .bind(device.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let previously_installed: std::collections::HashSet<String> = previous_json
                .as_deref()
                .and_then(|j| serde_json::from_str::<Vec<InstalledApp>>(j).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|a| a.package_name)
                .collect();
            let newly_appeared: Vec<&InstalledApp> = installed
                .iter()
                .filter(|a| !previously_installed.contains(&a.package_name))
                .collect();

            if let [app] = newly_appeared.as_slice() {
                sqlx::query("UPDATE tracked_apps SET package_name = ? WHERE id = ?")
                    .bind(&app.package_name)
                    .bind(*tracked_app_id)
                    .execute(&state.db)
                    .await
                    .ok();
                crate::handlers::devices::add_to_allowlist(&state, device.id, &app.package_name)
                    .await;
            }
        }
    }

    // Attached on every regular heartbeat when the device has a location
    // reading available, not just after a `locate` command - see
    // LocationReport's doc comment. Pruned on a schedule (30 days) by
    // handlers::locate::run_location_pruning.
    if let Some(loc) = report.location {
        sqlx::query(
            "INSERT INTO device_locations \
             (device_id, latitude, longitude, accuracy_meters, captured_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(loc.latitude)
        .bind(loc.longitude)
        .bind(loc.accuracy_meters)
        .bind(&loc.captured_at)
        .execute(&state.db)
        .await
        .ok();
    }

    StatusCode::NO_CONTENT
}

/// See [LockedReportRequest] - only proves the phone is alive (`last_seen_at`) and adds a point to
/// the Find My Device trail; never touches `device_status`.
/// The launcher's "Sign in to Google Play" screen hands over the one-time sign-in code Google's
/// page set once the parent signed in there. Only accepted while the parent has "Sign in using a
/// phone" open on Settings → Google Play (a few minutes), and the window closes on success - so a
/// kid's device can never quietly swap in some other Google account. The server keeps only the
/// long-lived token it gets for the code (see `play::sign_in`), never a password.
pub async fn play_signin(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(request): Json<PlaySigninRequest>,
) -> impl IntoResponse {
    let settings = crate::play::settings(&state).await;
    let Some(email) = settings
        .signin_email
        .clone()
        .filter(|_| settings.signin_window_open(now_epoch_ms()))
    else {
        return Json(PlaySigninResponse {
            ok: false,
            message: "The server isn't expecting a sign-in. On the parent website, open \
                      Settings → Google Play and press \"Sign in using a phone\" first."
                .to_string(),
        });
    };
    match crate::play::sign_in(&state, &email, &request.oauth_token).await {
        Ok(()) => {
            security::record_security_event(
                &state.db,
                "google_play_signed_in",
                None,
                None,
                Some(&format!("{email} (from device {})", device.id)),
            )
            .await;
            Json(PlaySigninResponse {
                ok: true,
                message: format!("Signed in to Google Play as {email}."),
            })
        }
        Err(message) => Json(PlaySigninResponse { ok: false, message }),
    }
}

/// Longest unlock a phone's lock-screen PIN may record (the launcher asks for 1 hour).
const MAX_PHONE_UNLOCK_MS: i64 = 4 * 60 * 60 * 1000;

/// The parent PIN typed on the phone's lock screen (launcher v0.62.0+): the phone has already
/// unlocked screen time on its own (it works offline), and this records it as this phone's Unlock
/// override, so the device page shows "Unlocked on the phone" and the parent's Lock can end it.
/// Ignored if the parent pressed Lock / Unlock / Back to schedule after the PIN was typed - a
/// phone reporting late mustn't undo that. 204 either way: the phone then follows whatever the
/// next policy fetch says.
pub async fn phone_unlock(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(req): Json<PhoneUnlockRequest>,
) -> impl IntoResponse {
    let length = req.until_ms - req.entered_at_ms;
    if !(1..=MAX_PHONE_UNLOCK_MS).contains(&length) {
        return StatusCode::BAD_REQUEST;
    }
    sqlx::query(
        "UPDATE device_policy SET lock_override = 'unlock', lock_override_until_ms = ?, \
         lock_override_source = 'phone', lock_override_set_ms = ?, updated_at = datetime('now') \
         WHERE device_id = ? AND (lock_override_set_ms IS NULL OR lock_override_set_ms <= ?)",
    )
    .bind(req.until_ms)
    .bind(req.entered_at_ms)
    .bind(device.id)
    .bind(req.entered_at_ms)
    .execute(&state.db)
    .await
    .ok();
    StatusCode::NO_CONTENT
}

pub async fn locked_report(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(report): Json<LockedReportRequest>,
) -> impl IntoResponse {
    sqlx::query("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?")
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();

    if let Some(loc) = report.location {
        sqlx::query(
            "INSERT INTO device_locations \
             (device_id, latitude, longitude, accuracy_meters, captured_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(loc.latitude)
        .bind(loc.longitude)
        .bind(loc.accuracy_meters)
        .bind(&loc.captured_at)
        .execute(&state.db)
        .await
        .ok();
    }

    StatusCode::NO_CONTENT
}

/// The device reports back whether a delivered command actually succeeded -
/// never called for `wipe` (the device is gone by the time it would report).
/// Scoped to this device's own commands only, so one device can't ack
/// another's queue entry.
pub async fn command_result(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(req): Json<CommandResultRequest>,
) -> impl IntoResponse {
    sqlx::query(
        "UPDATE device_commands SET acknowledged_at = datetime('now'), result = ? \
         WHERE id = ? AND device_id = ?",
    )
    .bind(if req.success {
        req.message.unwrap_or_else(|| "ok".to_string())
    } else {
        req.message.unwrap_or_else(|| "failed".to_string())
    })
    .bind(req.command_id)
    .bind(device.id)
    .execute(&state.db)
    .await
    .ok();

    StatusCode::NO_CONTENT
}

/// Upserts this device's current download/install status for one tracked app - purely transient,
/// driving the unified Apps list's "Installing NN%"/"Install failed" status label (see
/// `handlers::devices::view_device`), not permanent history. The device calls this on its own
/// throttled schedule during a download (see kids-launcher-mdm's `checkForTrackedAppUpdates`), and
/// once more on a failure (from either that function or `AppInstallReceiver`) so a failed install
/// is visible here instead of silently vanishing - previously a failure only ever showed up as a
/// client-local, permanently-sticky "don't retry" marker with nothing surfaced server-side at all,
/// which looked to the admin exactly like the request never left the device. Best-effort,
/// fire-and-forget from the client's side either way - a dropped report just means one
/// stale-looking status until the next one lands or the row goes stale entirely (see the staleness
/// window in `view_device`).
pub async fn install_progress(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(report): Json<InstallProgressReport>,
) -> impl IntoResponse {
    sqlx::query(
        "INSERT INTO device_install_progress \
         (device_id, tracked_app_id, percent, failed, failure_message, source, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, datetime('now')) \
         ON CONFLICT(device_id, tracked_app_id) DO UPDATE SET \
         percent = excluded.percent, failed = excluded.failed, \
         failure_message = excluded.failure_message, \
         source = excluded.source, \
         updated_at = excluded.updated_at",
    )
    .bind(device.id)
    .bind(report.tracked_app_id)
    .bind(report.percent)
    .bind(report.failed)
    // Capped so a misbehaving client can't fill the database with one report.
    .bind(
        report
            .message
            .as_deref()
            .filter(|_| report.failed)
            .map(|m| m.chars().take(500).collect::<String>()),
    )
    // Only the known values, so nothing else ever reaches the page.
    .bind(
        report
            .source
            .as_deref()
            .filter(|s| matches!(*s, "google_play" | "github" | "server")),
    )
    .execute(&state.db)
    .await
    .ok();

    StatusCode::NO_CONTENT
}

/// Held open by the client's foreground service (see kids-launcher-mdm's `CommandListenerService`)
/// for near-instant ring/lock/stop-ring/wipe delivery - a supplement to, not a replacement for,
/// the regular 2-minute policy poll (which is still the actual delivery mechanism; this only tells
/// the device *when* to poll early). Every event is a content-free "something changed, go check"
/// nudge, not the command payload itself - the client always re-fetches `GET /api/devices/policy`
/// to get the real `pending_command`, reusing the exact same dispatch path as a normal scheduled
/// sync. `KeepAlive` pings keep the connection alive through idle proxies/NATs and let the client
/// detect a silently-dead connection and reconnect.
pub async fn commands_stream(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let device_id = device.id;
    let rx = state.command_notify.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok(id) if id == device_id => Some(Ok(Event::default().data("command"))),
        _ => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// Every enabled tracked app that has a synced release AND is actually scoped to this device -
/// either explicitly selected (`device_tracked_apps`) or the launcher itself (`is_launcher`,
/// always included for every device regardless of selection - see migrations/0013's doc comment).
/// `download_url` is computed per-row rather than a fixed string, since there's one download
/// endpoint per app id. `release_tag` is composited with the asset id when one's cached
/// (GitHub-sourced apps) - see `handlers::tracked_apps::sync_one_app`'s doc comment for why a
/// rolling tag alone can't be trusted to signal "this is a new build" client-side.
pub async fn tracked_app_updates(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let apps = sqlx::query_as::<_, TrackedApp>(
        "SELECT ta.* FROM tracked_apps ta \
         WHERE ta.enabled = 1 AND ta.latest_release_tag IS NOT NULL \
         AND (ta.is_launcher = 1 OR EXISTS ( \
             SELECT 1 FROM device_tracked_apps dta \
             WHERE dta.device_id = ? AND dta.tracked_app_id = ta.id))",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    // Split-APK releases (Google Play) are only offered to launchers that can install them - an
    // older one would install just the base APK, which Android refuses, and then never retry that
    // release. It picks them up after its own self-update.
    let launcher_version_code: i64 = sqlx::query_scalar(
        "SELECT app_version_code FROM device_status WHERE device_id = ? \
         ORDER BY reported_at DESC LIMIT 1",
    )
    .bind(device.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .flatten()
    .unwrap_or(0);
    let can_install_splits = launcher_version_code >= MIN_SPLIT_APK_LAUNCHER_VERSION_CODE;

    let mut updates: Vec<TrackedAppUpdate> = Vec::new();
    for app in apps {
        let splits = app.latest_splits();
        if !splits.is_empty() && !can_install_splits {
            continue;
        }
        let Some(tag) = app.latest_release_tag.clone() else {
            continue;
        };
        let release_tag = match app.latest_release_asset_id {
            Some(asset_id) => format!("{tag}@{asset_id}"),
            None => tag,
        };
        let size = match &app.latest_release_file_path {
            Some(path) => file_size(path).await,
            None => None,
        };
        let mut split_entries = Vec::new();
        for (index, split) in splits.iter().enumerate() {
            split_entries.push(TrackedAppSplit {
                name: format!("split{index}"),
                download_url: format!("/api/devices/apps/{}/split/{index}", app.id),
                size: file_size(&split.path).await,
            });
        }
        let version_code = app.latest_apk().map(|apk| apk.version_code);
        updates.push(TrackedAppUpdate {
            version_code,
            id: app.id,
            name: app.name,
            package_name: app.package_name,
            release_tag,
            download_url: format!("/api/devices/apps/{}/download", app.id),
            size,
            is_launcher: app.is_launcher,
            splits: split_entries,
        });
    }

    Json(updates).into_response()
}

pub async fn tracked_app_download(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(AuthedDevice(_device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let app = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(file_path) = app.and_then(|a| a.latest_release_file_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    send_apk(&file_path).await
}

/// One split APK of a tracked app's live release, by its position in the list
/// `tracked_app_updates` sent - see migrations/0026_split_apks.sql.
pub async fn tracked_app_split_download(
    State(state): State<AppState>,
    Path((id, index)): Path<(i64, usize)>,
    Extension(AuthedDevice(_device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let app = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(split) = app.and_then(|a| a.latest_splits().into_iter().nth(index)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    send_apk(&split.path).await
}

/// Fresh links to a tracked app's live release straight from Google Play / GitHub, so the phone
/// can skip this server's slow Wi-Fi (launcher v0.56.0+) - see src/direct.rs. 404 when there's no
/// direct option right now (manual upload, no fingerprint yet, the source said no or was slow);
/// the phone then downloads this server's copy as before.
pub async fn tracked_app_direct(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    // Same scoping as tracked_app_updates: only apps this device is meant to install.
    let app = sqlx::query_as::<_, TrackedApp>(
        "SELECT ta.* FROM tracked_apps ta \
         WHERE ta.id = ? AND ta.enabled = 1 \
         AND (ta.is_launcher = 1 OR EXISTS ( \
             SELECT 1 FROM device_tracked_apps dta \
             WHERE dta.device_id = ? AND dta.tracked_app_id = ta.id))",
    )
    .bind(id)
    .bind(device.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some(app) = app else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match crate::direct::direct_links(&state, &app).await {
        Ok(links) => Json(links).into_response(),
        Err(why) => {
            tracing::info!(
                "no direct download of '{}' for device {}: {why}",
                app.name,
                device.id
            );
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

async fn file_size(path: &str) -> Option<u64> {
    tokio::fs::metadata(path).await.ok().map(|m| m.len())
}

/// Streams an APK from disk with its length set, so the phone can show download progress and the
/// Pi never holds a whole (possibly several-hundred-MB) file in memory.
async fn send_apk(path: &str) -> axum::response::Response {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let length = file.metadata().await.map(|m| m.len()).ok();
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
        crate::disk::CacheDroppingReader::new(file),
        64 * 1024,
    ));
    let mut response = (
        [(
            header::CONTENT_TYPE,
            "application/vnd.android.package-archive",
        )],
        body,
    )
        .into_response();
    if let Some(length) = length {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.into());
    }
    response
}

const JOURNAL_MEDIA_DIR: &str = "data/journal_media";

/// Batch-ingests conversation journal rows pulled from kids-mdm-im by the client - see
/// migrations/0015_device_journal.sql and kids-launcher-mdm's JournalSync.kt. Runs as one
/// transaction, all-or-nothing: the client only advances its own sync cursor after this returns
/// success, so a partial write here (some rows landed, one failed) would let it silently skip the
/// failed row forever on the next sync. `ON CONFLICT` upsert makes a full-batch retry after a
/// genuine failure safe - same `remote_id` just overwrites itself with identical data.
pub async fn journal_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(entries): Json<Vec<JournalEntryUpload>>,
) -> impl IntoResponse {
    let Ok(mut tx) = state.db.begin().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    for entry in entries.iter().take(200) {
        // Deleted by a parent on the Messages page - don't let a re-sent batch bring it back.
        let deleted: Option<i64> = match sqlx::query_scalar(
            "SELECT 1 FROM device_journal_deleted WHERE device_id = ? AND remote_id = ?",
        )
        .bind(device.id)
        .bind(entry.remote_id)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(found) => found,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if deleted.is_some() {
            continue;
        }

        let result = sqlx::query(
            "INSERT INTO device_journal_entries \
             (device_id, remote_id, thread_id, recipient_id, display_name, direction, \
              entry_type, occurred_at, body, media_content_type, call_type, call_event, \
              device_created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_id, remote_id) DO UPDATE SET \
                display_name = excluded.display_name, \
                body = excluded.body, \
                media_content_type = excluded.media_content_type",
        )
        .bind(device.id)
        .bind(entry.remote_id)
        .bind(entry.thread_id)
        .bind(&entry.recipient_id)
        .bind(&entry.display_name)
        .bind(&entry.direction)
        .bind(&entry.entry_type)
        .bind(entry.occurred_at)
        .bind(&entry.body)
        .bind(&entry.media_content_type)
        .bind(&entry.call_type)
        .bind(&entry.call_event)
        .bind(entry.device_created_at)
        .execute(&mut *tx)
        .await;

        if result.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Uploads the media bytes for one already-ingested MEDIA row - kept as a separate call from
/// [journal_upload] rather than inlined (e.g. base64 in the JSON batch) since photos/video can run
/// well past what belongs in a single JSON request, and one bad/huge attachment shouldn't be able
/// to fail an entire batch of otherwise-fine text entries. Requires the row to already exist (i.e.
/// [journal_upload] must run first for this `remote_id`) - both scopes a device to only ever
/// overwrite its own rows and rejects an orphan upload for a `remote_id` that was never announced.
pub async fn journal_media_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Path(remote_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM device_journal_entries WHERE device_id = ? AND remote_id = ?",
    )
    .bind(device.id)
    .bind(remote_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if exists.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let dir = format!("{JOURNAL_MEDIA_DIR}/{}", device.id);
    if tokio::fs::create_dir_all(&dir).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let ext = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(guess_media_extension)
        .unwrap_or("bin");
    let file_path = format!("{dir}/{remote_id}.{ext}");
    if tokio::fs::write(&file_path, &body).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    sqlx::query(
        "UPDATE device_journal_entries SET media_path = ? WHERE device_id = ? AND remote_id = ?",
    )
    .bind(&file_path)
    .bind(device.id)
    .bind(remote_id)
    .execute(&state.db)
    .await
    .ok();

    StatusCode::NO_CONTENT.into_response()
}

/// Cosmetic only - the extension just makes a file on disk recognizable at a glance. The admin
/// viewer renders using the DB's own `media_content_type` column, never this.
fn guess_media_extension(content_type: &str) -> &'static str {
    match content_type.split(';').next().unwrap_or("").trim() {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "video/3gpp" => "3gp",
        "audio/mpeg" => "mp3",
        "audio/aac" => "aac",
        "audio/ogg" => "ogg",
        // Signal-style voice notes (recorded messages, not just forwarded audio files) - m4a
        // container, 3gpp for older/low-bitrate recordings.
        "audio/mp4" => "m4a",
        "audio/3gpp" => "3ga",
        _ => "bin",
    }
}

/// Batch-ingests browsing-history rows pulled from the kids-mdm-browser fork by the client -
/// see migrations/0016_device_browser_history.sql and kids-launcher-mdm's BrowserHistorySync.kt.
/// Same all-or-nothing transaction and upsert-on-conflict rationale as [journal_upload]: the
/// client only advances its sync cursor after this returns success, and a retried batch after a
/// genuine failure is safe because `remote_id` just overwrites itself with identical data.
pub async fn browser_history_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(entries): Json<Vec<BrowserHistoryUpload>>,
) -> impl IntoResponse {
    let Ok(mut tx) = state.db.begin().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    for entry in entries.iter().take(200) {
        let result = sqlx::query(
            "INSERT INTO device_browser_history_entries \
             (device_id, remote_id, url, title, visited_at, device_created_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_id, remote_id) DO UPDATE SET \
                title = excluded.title",
        )
        .bind(device.id)
        .bind(entry.remote_id)
        .bind(&entry.url)
        .bind(&entry.title)
        .bind(entry.visited_at)
        .bind(entry.device_created_at)
        .execute(&mut *tx)
        .await;

        if result.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}
