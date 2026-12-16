use askama::Template;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::handlers::app_groups::{self, AppGroupSummary};
use crate::models::{Device, DevicePolicy, DeviceStatus, InstalledApp, TrackedApp, now_epoch_ms};
use crate::security::{self, CurrentAdmin};

/// How long a freshly-generated enrollment code stays valid before it must
/// be regenerated - long enough to walk from the computer to the phone and
/// type it in, short enough that a code shown once on screen isn't a
/// standing credential.
const ENROLLMENT_CODE_MINUTES: i64 = 30;

struct DeviceListRow {
    id: i64,
    name: String,
    status_text: String,
}

#[derive(Template)]
#[template(path = "devices_list.html")]
struct DevicesListTemplate {
    title: String,
    devices: Vec<DeviceListRow>,
}

pub async fn list_devices(State(state): State<AppState>) -> impl IntoResponse {
    let devices = sqlx::query_as::<_, Device>("SELECT * FROM devices ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let rows = devices
        .into_iter()
        .map(|d| {
            let status_text = if d.enrolled_at.is_none() {
                "Not enrolled yet".to_string()
            } else {
                match &d.last_seen_at {
                    Some(t) => format!("Last seen {t}"),
                    None => "Enrolled, not seen yet".to_string(),
                }
            };
            DeviceListRow {
                id: d.id,
                name: d.name,
                status_text,
            }
        })
        .collect();

    Html(
        DevicesListTemplate {
            title: "Devices".to_string(),
            devices: rows,
        }
        .render()
        .unwrap(),
    )
}

#[derive(Template)]
#[template(path = "device_add.html")]
struct DeviceAddTemplate {
    title: String,
}

pub async fn new_device_form() -> impl IntoResponse {
    Html(
        DeviceAddTemplate {
            title: "Add a device".to_string(),
        }
        .render()
        .unwrap(),
    )
}

#[derive(Deserialize)]
pub struct CreateDeviceForm {
    name: String,
}

pub async fn create_device(
    State(state): State<AppState>,
    Form(form): Form<CreateDeviceForm>,
) -> impl IntoResponse {
    let code = security::generate_enrollment_code();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO devices (name, enrollment_code, enrollment_code_expires_at) \
         VALUES (?, ?, datetime('now', ?)) RETURNING id",
    )
    .bind(&form.name)
    .bind(&code)
    .bind(format!("+{ENROLLMENT_CODE_MINUTES} minutes"))
    .fetch_one(&state.db)
    .await
    .expect("failed to create device");

    // Kiosk mode on, with the full always-on feature set, and only Settings allowed - see
    // [DEFAULT_ALLOWLIST]. Kiosk mode only engages once the allowlist has something in it, so
    // before v0.30.0 a new phone started with every preinstalled app showing and the parent had to
    // untick them one by one.
    sqlx::query(
        "INSERT INTO device_policy (device_id, kiosk_desired, lock_task_features, allowlist_json) \
         VALUES (?, 1, ?, ?)",
    )
    .bind(id)
    .bind(DEFAULT_LOCK_TASK_FEATURES)
    .bind(serde_json::to_string(DEFAULT_ALLOWLIST).expect("a list of strings always serializes"))
    .execute(&state.db)
    .await
    .ok();

    Redirect::to(&format!("/devices/{id}"))
}

pub async fn regenerate_code(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let code = security::generate_enrollment_code();
    sqlx::query(
        "UPDATE devices SET enrollment_code = ?, \
         enrollment_code_expires_at = datetime('now', ?) WHERE id = ?",
    )
    .bind(&code)
    .bind(format!("+{ENROLLMENT_CODE_MINUTES} minutes"))
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    Redirect::to(&format!("/devices/{id}"))
}

/// One row in the unified Apps list - either an app the device has actually reported installed
/// (`status` is `Preinstalled` or `Installed`), or a catalog (`tracked_apps`) app it doesn't have
/// yet (`status` is `NotInstalled`). Replaces what used to be two separate lists/cards ("Allowed
/// apps" from `device_status.installed_apps_json`, "Apps to install" from the full `tracked_apps`
/// catalog) - an app that's both installed *and* in the catalog now gets exactly one row, not two
/// independently-checkable ones telling two different, sometimes-contradictory stories.
///
/// `package_name` can be empty only for a manual-upload catalog app nobody's typed a package name
/// for yet - it can never be matched against a real installed app by name, so it always shows as
/// `NotInstalled` until an admin adds one (see `tracked_apps.rs`).
struct UnifiedAppRow {
    /// On the "App Catalog" tab: a catalog app (installed or not). Everything else the phone
    /// reports - preinstalled apps, and apps Google Play put there itself (SafetyCore, Key
    /// Verifier, ...) - is on the "Preinstalled" tab.
    in_catalog: bool,
    /// A preinstalled app that's on the phone but not set up for its user, and not ticked -
    /// folded into the Preinstalled tab's collapsed "Not set up on this phone" section.
    not_set_up: bool,
    package_name: String,
    label: String,
    tracked_app_id: Option<i64>,
    checked: bool,
    /// Precomputed display text rather than a template-side call to `status.label()` - lets a
    /// `NotInstalled` row show live download progress ("Installing 42%") instead of the plain
    /// static label when a fresh `device_install_progress` row exists for it - see `view_device`.
    status_label: String,
    /// True exactly when `status_label` carries a live percentage - drives device_detail.html's
    /// self-polling reload (there's no push mechanism to this page, so it has to ask again) rather
    /// than the template trying to parse `status_label`'s text back apart.
    is_installing: bool,
    /// True when the device reported a failed install attempt for this app that hasn't cleared yet
    /// (see `device_install_progress.failed`) - a separate flag from `is_installing` so
    /// device_detail.html can style it distinctly rather than parsing `status_label`'s text.
    install_failed: bool,
    /// Why the install failed, in plain words plus Android's own code - empty if not failed or the
    /// launcher didn't say (older than v0.55.1). See `install_failure_text`.
    failure_text: String,
    /// Ticked to install but not on the phone yet - progress.js keeps polling while any row is.
    awaiting_install: bool,
    /// Already on the phone, so any progress is an update ("Updating 45%"), and once its download
    /// is done it's "Installed" again rather than "Installing…".
    is_update: bool,
    /// Precomputed rather than compared in the template (`status == AppRowStatus::NotInstalled`) -
    /// flags a catalog app that's checked but has nothing to actually push yet (no GitHub release
    /// synced, or a manual-upload app nobody's uploaded a build to yet). Selecting it used to
    /// silently do nothing until a release showed up, with no indication why.
    show_no_release_hint: bool,
}

/// The six parent-facing LockTask features, decoded from/encoded into the
/// raw `lock_task_features` bitmask Android's `setLockTaskFeatures` expects.
/// Not exposing `LOCK_TASK_FEATURE_BLOCK_ACTIVITY_START_IN_TASK` (64) - no
/// clear parent-facing meaning.
const LOCK_FEATURE_SYSTEM_INFO: i64 = 1;
const LOCK_FEATURE_NOTIFICATIONS: i64 = 2;
const LOCK_FEATURE_HOME: i64 = 4;
const LOCK_FEATURE_OVERVIEW: i64 = 8;
const LOCK_FEATURE_GLOBAL_ACTIONS: i64 = 16;
const LOCK_FEATURE_KEYGUARD: i64 = 32;

/// None of the six are admin-configurable anymore - see `update_policy`'s doc comment on why each
/// one is always on whenever kiosk mode is - so this is just the one value `lock_task_features`
/// ever takes for a kiosk-mode device. Used both there and in `create_device`, so a newly enrolled
/// device starts with the exact same features a save from the device detail page would produce.
/// What a newly added device starts out allowing (v0.30.0): just the Settings app. Every other
/// launchable app - all the preinstalled ones - is hidden on the phone and kiosk mode engages as
/// soon as it enrolls; the parent ticks back what they want under "Allowed apps". Apps picked
/// under "Apps to install" are added automatically as before. Not a special case anywhere else:
/// the Play Store keeps its own "paused - works in the background" treatment when unticked, and
/// the launcher never touches core system components (only apps with a launcher icon). Existing
/// devices are unaffected - this only seeds a new device's policy row.
const DEFAULT_ALLOWLIST: &[&str] = &["com.android.settings"];

/// What [remove_from_allowlist] leaves behind when the last allowed app is unticked - see there.
const NOTHING_ELSE_ALLOWED: &str = "com.kidslauncher.mdm";

const DEFAULT_LOCK_TASK_FEATURES: i64 = LOCK_FEATURE_SYSTEM_INFO
    | LOCK_FEATURE_HOME
    | LOCK_FEATURE_OVERVIEW
    | LOCK_FEATURE_KEYGUARD
    | LOCK_FEATURE_NOTIFICATIONS
    | LOCK_FEATURE_GLOBAL_ACTIONS;

/// Bits for `quick_controls_mask` - which switches show up on the launcher's
/// swipe-left-from-home "Quick Controls" screen (see kids-launcher-mdm's
/// `ui/quickcontrols/QuickControlsActivity`), the kid-facing replacement for
/// Android's native Quick Settings shade.
const QUICK_CONTROL_WIFI: i64 = 1;
const QUICK_CONTROL_BLUETOOTH: i64 = 2;
const QUICK_CONTROL_BRIGHTNESS: i64 = 4;

#[derive(Template)]
#[template(path = "device_detail.html")]
struct DeviceDetailTemplate {
    title: String,
    device: Device,
    apps: Vec<UnifiedAppRow>,
    pin_configured: bool,
    offline_override_used: bool,
    vpn_filter_enabled: bool,
    quick_control_wifi: bool,
    quick_control_bluetooth: bool,
    quick_control_brightness: bool,
    latest_status: Option<DeviceStatus>,
    /// The parent's "Lock now"/"Unlock now" currently in effect (`"lock"`/`"unlock"`), None when
    /// following the schedule (including once an override has expired).
    lock_override: Option<String>,
    /// Plain-language lock state from the last status report ("Locked (bedtime)" etc).
    lock_state_label: String,
    /// This device's app groups, one line each - see `handlers::app_groups::summaries`.
    app_groups: Vec<AppGroupSummary>,
    /// Warning when app groups can't fully work on this phone, else empty.
    app_groups_note: String,
    /// The "Apps that skip the content filter" checkboxes - see [set_vpn_bypass].
    vpn_bypass_apps: Vec<VpnBypassRow>,
    vpn_bypass_count: usize,
    /// See [set_allow_debugging].
    allow_debugging: bool,
    /// How many rows go in the Preinstalled tab's collapsed "Not set up on this phone" section.
    not_set_up_count: usize,
    /// The Limits-page schedule this phone follows, and its hours in one line.
    schedule_id: i64,
    schedule_name: String,
    schedule_hours: String,
    /// The Screen time row's status pill: "Following schedule", "Locked by you for another 45 min"...
    lock_status_label: String,
}

struct VpnBypassRow {
    package_name: String,
    label: String,
    checked: bool,
}

#[derive(serde::Serialize)]
struct InstallStatusEntry {
    percent: i64,
    failed: bool,
    /// " from Google Play" etc, or empty - see [source_suffix].
    source: &'static str,
}

const PLAY_STORE_PACKAGE: &str = "com.android.vending";
/// Launcher v0.58.1 - pauses the Play Store instead of hiding it when it isn't allowed.
const PLAY_STORE_PAUSE_LAUNCHER_VERSION_CODE: i64 = 143;

/// Where the phone said it's downloading from, as shown after the percentage ("Downloading 45%
/// from Google Play") - so a parent can tell a direct download (launcher v0.56.0+, see
/// src/direct.rs) from one off this server. Empty for older launchers, which don't say.
fn source_suffix(source: Option<&str>) -> &'static str {
    match source {
        Some("google_play") => " from Google Play",
        Some("github") => " from GitHub",
        Some("server") => " from this server",
        _ => "",
    }
}

#[derive(serde::Serialize)]
struct InstallStatus {
    apps: std::collections::HashMap<String, InstallStatusEntry>,
}

/// The device's current install progress per catalog app, for the device page's live status
/// labels (static/progress.js) - same freshness rules as `view_device`.
pub async fn install_status(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let rows = sqlx::query_as::<_, (i64, i64, bool, Option<String>)>(
        "SELECT tracked_app_id, percent, failed, source FROM device_install_progress \
         WHERE device_id = ? AND (updated_at > datetime('now', '-10 minutes') \
         OR (failed = 1 AND updated_at > datetime('now', '-1 day')))",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    axum::Json(InstallStatus {
        apps: rows
            .into_iter()
            .map(|(app, percent, failed, source)| {
                (
                    app.to_string(),
                    InstallStatusEntry {
                        percent,
                        failed,
                        source: source_suffix(source.as_deref()),
                    },
                )
            })
            .collect(),
    })
}

/// Turns Android's install failure message (e.g. "INSTALL_FAILED_OLDER_SDK: Requires newer sdk
/// version #35 (current version is #34)") into something a parent can act on, keeping the original
/// for anyone who wants the detail.
fn install_failure_text(message: &str) -> String {
    let hints = [
        (
            "INSTALL_FAILED_OLDER_SDK",
            "needs a newer Android version than this device has",
        ),
        (
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
            "a copy of this app signed by a different developer key is already on the device - \
             uninstall that copy first",
        ),
        (
            "INSTALL_FAILED_VERSION_DOWNGRADE",
            "the device already has a newer version of this app",
        ),
        (
            "INSTALL_FAILED_INSUFFICIENT_STORAGE",
            "not enough free storage on the device",
        ),
        (
            "INSTALL_FAILED_MISSING_SPLIT",
            "a piece of this app is missing",
        ),
        (
            "INSTALL_FAILED_NO_MATCHING_ABIS",
            "this app isn't built for this device's processor",
        ),
        (
            "Download failed",
            "the device couldn't download it from this server",
        ),
    ];
    match hints.iter().find(|(code, _)| message.contains(code)) {
        Some((_, hint)) => format!("{hint} ({message})"),
        None => message.to_string(),
    }
}

/// Turns the device's reported `LockReason` enum name into something a parent can read.
fn lock_reason_label(reason: &str) -> String {
    match reason {
        "NONE" => "Unlocked".to_string(),
        "BEDTIME" => "Locked (bedtime)".to_string(),
        "SCREEN_TIME" => "Locked (outside screen time hours)".to_string(),
        "PARENT" => "Locked (by a parent)".to_string(),
        other => other.to_string(),
    }
}

/// "for another 1 h 5 min" style countdown for the device page, rounded up to the minute.
pub(crate) fn remaining_label(until_ms: i64, now_ms: i64) -> String {
    let minutes = ((until_ms - now_ms).max(0) + 59_999) / 60_000;
    let (h, m) = (minutes / 60, minutes % 60);
    match (h, m) {
        (0, m) => format!("for another {m} min"),
        (h, 0) => format!("for another {h} h"),
        (h, m) => format!("for another {h} h {m} min"),
    }
}

pub async fn view_device(State(state): State<AppState>, Path(id): Path<i64>) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(device) = device else {
        return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
    };

    let policy =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(DevicePolicy {
                device_id: id,
                // See the matching comment in device_api::policy - bool::default() is false,
                // but a never-configured device must still show/default to filtering on.
                vpn_filter_enabled: true,
                ..Default::default()
            });

    let latest_status = sqlx::query_as::<_, DeviceStatus>(
        "SELECT * FROM device_status WHERE device_id = ? ORDER BY reported_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let allowed: std::collections::HashSet<String> = policy
        .allowlist_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
        .unwrap_or_default()
        .into_iter()
        .collect();

    let installed: Vec<InstalledApp> = latest_status
        .as_ref()
        .and_then(|s| s.installed_apps_json.as_deref())
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();

    let all_tracked = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    let selected_app_ids: std::collections::HashSet<i64> =
        sqlx::query_scalar("SELECT tracked_app_id FROM device_tracked_apps WHERE device_id = ?")
            .bind(id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

    // Fresh (not stale) download-progress rows for this device - only ever meaningful for a
    // NotInstalled row below, so this is the only place they're consulted. The 10-minute window
    // matches the client's own in-flight-attempt timeout (TrackedAppUpdateState) for consistency -
    // long enough to cover a slow download, short enough that an abandoned attempt's last-reported
    // percentage doesn't linger looking "in progress" forever.
    // A failure stays visible for a day (not just 10 minutes) so a parent who checks back later
    // still sees that - and why - it didn't install.
    let install_progress: std::collections::HashMap<i64, (i64, bool, Option<String>, &str)> =
        sqlx::query_as::<_, (i64, i64, bool, Option<String>, Option<String>)>(
            "SELECT tracked_app_id, percent, failed, failure_message, source \
             FROM device_install_progress \
             WHERE device_id = ? AND (updated_at > datetime('now', '-10 minutes') \
             OR (failed = 1 AND updated_at > datetime('now', '-1 day')))",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(tracked_app_id, percent, failed, message, source)| {
            (
                tracked_app_id,
                (percent, failed, message, source_suffix(source.as_deref())),
            )
        })
        .collect();

    let launcher_version_code = latest_status
        .as_ref()
        .and_then(|s| s.app_version_code)
        .unwrap_or(0);
    let mut apps: Vec<UnifiedAppRow> = Vec::new();
    let mut seen_packages: std::collections::HashSet<String> = std::collections::HashSet::new();

    // First pass: every app the device actually reports installed (preinstalled or otherwise),
    // matched against the catalog by package name where possible so an app that's both installed
    // *and* trackable still gets exactly one row.
    for app in &installed {
        let tracked_match = all_tracked
            .iter()
            .find(|t| !t.package_name.is_empty() && t.package_name == app.package_name);
        // The launcher itself isn't listed - it's always installed and always allowed.
        if tracked_match.is_some_and(|t| t.is_launcher) {
            continue;
        }
        // An update on its way - only while it's downloading: once the phone reports 100% the
        // installed version is about to be replaced, so "Installed" is right again.
        let updating = tracked_match
            .and_then(|t| install_progress.get(&t.id))
            .filter(|(percent, failed, _, _)| !failed && *percent < 100);
        let checked = allowed.contains(&app.package_name);
        apps.push(UnifiedAppRow {
            status_label: match updating {
                Some((percent, _, _, source)) => format!("Updating {percent}%{source}"),
                // On the phone but not set up for this user - see InstalledApp::installed.
                None if !app.installed && checked => "Setting up on the phone…".to_string(),
                None if !app.installed => "Not set up on the phone".to_string(),
                // Launcher v0.58.1+ pauses rather than hides it when it's not allowed, so games
                // can still use it in the background - "Preinstalled" + unticked read as off.
                None if app.package_name == PLAY_STORE_PACKAGE
                    && !checked
                    && launcher_version_code >= PLAY_STORE_PAUSE_LAUNCHER_VERSION_CODE =>
                {
                    "Paused - works in the background".to_string()
                }
                None if app.preinstalled => "Preinstalled".to_string(),
                None => "Installed".to_string(),
            },
            is_update: true,
            is_installing: updating.is_some(),
            install_failed: false,
            failure_text: String::new(),
            awaiting_install: false,
            checked,
            tracked_app_id: tracked_match.map(|t| t.id),
            show_no_release_hint: false,
            in_catalog: tracked_match.is_some(),
            not_set_up: !app.installed && !checked,
            package_name: app.package_name.clone(),
            label: app.label.clone(),
        });
        seen_packages.insert(app.package_name.clone());
    }

    // Second pass: catalog apps not currently installed (including manual-upload apps with no
    // package name typed yet, which can never match an installed app by name) - the launcher's
    // own row is handled separately below, it never belongs here.
    for t in &all_tracked {
        if t.is_launcher {
            continue;
        }
        if !t.package_name.is_empty() && seen_packages.contains(&t.package_name) {
            continue;
        }
        let has_release = t.latest_release_tag.is_some();
        let progress = install_progress.get(&t.id);
        let (status_label, is_installing, install_failed) = match progress {
            Some((_, true, _, _)) => ("Install failed".to_string(), false, true),
            // The phone reports 100% once the download is done; Android's own install of a big
            // app can take minutes more after that.
            Some((percent, false, _, _)) if *percent >= 100 => {
                ("Installing…".to_string(), true, false)
            }
            Some((percent, false, _, source)) => {
                (format!("Downloading {percent}%{source}"), true, false)
            }
            None => ("Not installed".to_string(), false, false),
        };
        let failure_text = match progress {
            Some((_, true, Some(message), _)) => install_failure_text(message),
            _ => String::new(),
        };
        apps.push(UnifiedAppRow {
            status_label,
            is_installing,
            install_failed,
            failure_text,
            is_update: false,
            awaiting_install: selected_app_ids.contains(&t.id) && has_release && !install_failed,
            checked: selected_app_ids.contains(&t.id),
            tracked_app_id: Some(t.id),
            show_no_release_hint: !has_release,
            in_catalog: true,
            not_set_up: false,
            package_name: t.package_name.clone(),
            label: t.name.clone(),
        });
    }

    apps.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));

    let offline_override_used = latest_status
        .as_ref()
        .map(|s| s.offline_override_used)
        .unwrap_or(false);

    let now_ms = now_epoch_ms();
    let (lock_override, lock_override_remaining) = match policy.active_lock_override(now_ms) {
        Some((mode, until)) => (
            Some(mode.to_string()),
            until
                .map(|u| remaining_label(u, now_ms))
                .unwrap_or_default(),
        ),
        None => (None, String::new()),
    };
    let lock_state_label = latest_status
        .as_ref()
        .map(|s| lock_reason_label(&s.lock_reason))
        .unwrap_or_default();

    // Allowed apps (the only ones a kid can open), plus any already skipping the filter so they
    // can always be unticked again.
    let bypassed: std::collections::HashSet<String> =
        policy.vpn_bypass_packages().into_iter().collect();
    let mut vpn_bypass_apps: Vec<VpnBypassRow> = installed
        .iter()
        .filter(|app| allowed.contains(&app.package_name) || bypassed.contains(&app.package_name))
        .map(|app| VpnBypassRow {
            package_name: app.package_name.clone(),
            label: app.label.clone(),
            checked: bypassed.contains(&app.package_name),
        })
        .collect();
    vpn_bypass_apps.sort_by_key(|row| row.label.to_lowercase());
    vpn_bypass_apps.dedup_by(|a, b| a.package_name == b.package_name);
    let vpn_bypass_count = vpn_bypass_apps.iter().filter(|row| row.checked).count();

    let groups = app_groups::groups_for_device(&state, id).await;
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let app_groups_note = app_groups::usage_note(&groups, latest_status.as_ref());
    let app_groups = app_groups::summaries(&groups, now_ms, &today);

    let not_set_up_count = apps.iter().filter(|a| a.not_set_up).count();
    let schedule = crate::handlers::limits::schedule_for(&state, policy.schedule_id).await;
    let schedule_hours = crate::handlers::limits::schedule_hours(&schedule);
    let by_phone = policy.lock_override_source.as_deref() == Some("phone");
    let lock_status_label = match lock_override.as_deref() {
        Some(mode) => format!(
            "{} {}",
            match (mode, by_phone) {
                ("lock", _) => "Locked by you",
                (_, true) => "Unlocked on the phone",
                _ => "Unlocked by you",
            },
            if lock_override_remaining.is_empty() {
                "until you change it"
            } else {
                lock_override_remaining.as_str()
            }
        ),
        None => "Following schedule".to_string(),
    };

    Html(
        DeviceDetailTemplate {
            title: device.name.clone(),
            pin_configured: policy.override_pin_hash.is_some(),
            offline_override_used,
            vpn_filter_enabled: policy.vpn_filter_enabled,
            quick_control_wifi: policy.quick_controls_mask & QUICK_CONTROL_WIFI != 0,
            quick_control_bluetooth: policy.quick_controls_mask & QUICK_CONTROL_BLUETOOTH != 0,
            quick_control_brightness: policy.quick_controls_mask & QUICK_CONTROL_BRIGHTNESS != 0,
            device,
            apps,
            latest_status,
            lock_override,
            lock_state_label,
            app_groups,
            app_groups_note,
            vpn_bypass_apps,
            vpn_bypass_count,
            allow_debugging: policy.allow_debugging,
            not_set_up_count,
            schedule_id: schedule.id,
            schedule_name: schedule.name,
            schedule_hours,
            lock_status_label,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

/// Flips one row of the unified Apps list for one device - a standalone auto-submitting toggle
/// (see device_detail.html), not folded into the big `update_policy` form like the rest of a
/// device's settings. Deliberately different from that form's "edit several things, then click
/// Save" pattern - live testing (back when this was two separate lists) showed an admin checking
/// a box and *not* separately scrolling down to hit an unrelated form's Save button, since every
/// other on/off switch in this app already auto-saves on change. The launcher's own row never
/// reaches this handler - its checkbox in the template is `disabled`, and a disabled control can't
/// be interacted with to submit a request in the first place.
///
/// Takes both `package_name` and `tracked_app_id` as (independently optional) form fields rather
/// than a single path-scoped id, since a row here might be catalog-only (no package name on file
/// yet), install-only (a preinstalled or otherwise-installed app never added to the catalog), or
/// both - see `UnifiedAppRow`'s own doc comment. At least one is expected to be present; a toggle
/// with neither is a no-op.
///
/// Checking: adds the `device_tracked_apps` row if there's a catalog entry to track (so a
/// not-yet-installed app actually gets pushed, and an already-installed one starts picking up
/// future updates), and allows the package if there's one on file - both no-ops if already in
/// that state.
///
/// Unchecking: removes the `device_tracked_apps` row and disallows the package the same way.
/// Whether it *also* queues a silent uninstall depends on current on-device status - a preinstalled
/// app can never actually be uninstalled (only suspended/hidden), so that step is skipped entirely
/// for one; any other currently-installed package gets queued via `device_pending_uninstalls`,
/// same as before this was generalized from tracked-apps-only.
pub async fn toggle_app(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let checked = form.contains_key("selected");
    let package_name = form
        .get("package_name")
        .map(String::as_str)
        .unwrap_or("")
        .to_string();
    let tracked_app_id: Option<i64> = form.get("tracked_app_id").and_then(|s| s.parse().ok());

    if checked {
        if let Some(tid) = tracked_app_id {
            sqlx::query(
                "INSERT OR IGNORE INTO device_tracked_apps (device_id, tracked_app_id) VALUES (?, ?)",
            )
            .bind(id)
            .bind(tid)
            .execute(&state.db)
            .await
            .ok();
        }
        if !package_name.is_empty() {
            add_to_allowlist(&state, id, &package_name).await;
        }
    } else {
        if let Some(tid) = tracked_app_id {
            sqlx::query(
                "DELETE FROM device_tracked_apps WHERE device_id = ? AND tracked_app_id = ?",
            )
            .bind(id)
            .bind(tid)
            .execute(&state.db)
            .await
            .ok();
        }
        if !package_name.is_empty() {
            remove_from_allowlist(&state, id, &package_name).await;
            let (installed, preinstalled) = installed_app_status(&state, id, &package_name).await;
            if installed && !preinstalled {
                sqlx::query(
                    "INSERT OR IGNORE INTO device_pending_uninstalls (device_id, package_name) \
                     VALUES (?, ?)",
                )
                .bind(id)
                .bind(&package_name)
                .execute(&state.db)
                .await
                .ok();
            }
        }
    }

    let _ = state.command_notify.send(id);
    // Back to the Apps card, on the tab the checkbox was on (the page's script reads the hash).
    let anchor = match form.get("tab").map(String::as_str) {
        Some("preinstalled") => "apps-preinstalled",
        _ => "apps",
    };
    Redirect::to(&format!("/devices/{id}#{anchor}"))
}

/// Whether the device's most recent status report lists this package as installed, and if so,
/// whether it was reported as a preinstalled (`ApplicationInfo.FLAG_SYSTEM`) app - gates both
/// whether [toggle_app] has anything to uninstall at all, and whether it should even try (a
/// preinstalled app can only ever be suspended/hidden, never actually removed).
async fn installed_app_status(
    state: &AppState,
    device_id: i64,
    package_name: &str,
) -> (bool, bool) {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT installed_apps_json FROM device_status WHERE device_id = ? \
         ORDER BY reported_at DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let installed: Vec<InstalledApp> = json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    match installed.iter().find(|a| a.package_name == package_name) {
        Some(a) => (true, a.preinstalled),
        None => (false, false),
    }
}

/// Adds one package to a device's allowlist if it isn't already there. Used by
/// [toggle_app] - see its own doc comment for why. `updated_at` is bumped like every other
/// `device_policy` write, so the "changed since last sync" nudge story stays consistent even though
/// this isn't going through the normal `update_policy` form save.
pub(crate) async fn add_to_allowlist(state: &AppState, device_id: i64, package_name: &str) {
    let current: Option<String> =
        sqlx::query_scalar("SELECT allowlist_json FROM device_policy WHERE device_id = ?")
            .bind(device_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();

    let mut packages: Vec<String> = current
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();

    if packages.iter().any(|p| p == package_name) {
        return;
    }
    packages.push(package_name.to_string());

    let Ok(json) = serde_json::to_string(&packages) else {
        return;
    };
    sqlx::query(
        "UPDATE device_policy SET allowlist_json = ?, updated_at = datetime('now') \
         WHERE device_id = ?",
    )
    .bind(&json)
    .bind(device_id)
    .execute(&state.db)
    .await
    .ok();
}

/// Removes one package from a device's allowlist if present - the uncheck-side counterpart to
/// [add_to_allowlist], used by [toggle_app].
async fn remove_from_allowlist(state: &AppState, device_id: i64, package_name: &str) {
    let current: Option<String> =
        sqlx::query_scalar("SELECT allowlist_json FROM device_policy WHERE device_id = ?")
            .bind(device_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();

    let mut packages: Vec<String> = current
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();

    let original_len = packages.len();
    packages.retain(|p| p != package_name);
    if packages.len() == original_len {
        return;
    }
    // An empty allowlist means "no restriction" to the phone - unticking the last allowed app
    // would show every app again and turn kiosk mode off, the opposite of what was meant. Keep
    // the launcher's own package instead: the phone never hides itself, so a list holding only
    // it means "nothing else allowed" and kiosk mode stays on (v0.30.0).
    if packages.is_empty() {
        packages.push(NOTHING_ELSE_ALLOWED.to_string());
    }

    let Ok(json) = serde_json::to_string(&packages) else {
        return;
    };
    sqlx::query(
        "UPDATE device_policy SET allowlist_json = ?, updated_at = datetime('now') \
         WHERE device_id = ?",
    )
    .bind(&json)
    .bind(device_id)
    .execute(&state.db)
    .await
    .ok();
}

/// Handles everything on a device's page *except* the Apps list, which is now its own set of
/// per-row [toggle_app] saves - this form used to also carry "Allowed apps" checkboxes, which
/// needed the allowlist-reconciliation dance now gone from here entirely (see git history if that
/// logic is ever needed for reference). `Form<HashMap<...>>` is safe to use directly again now
/// that nothing here is a repeated-name checkbox group.
pub async fn update_policy(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Form(fields): Form<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let field = |k: &str| fields.get(k).cloned().unwrap_or_default();

    // Home, status bar info, recents, notifications, and the power button menu don't let a kid
    // reach anything outside the pinned/allowed app set - Home just re-navigates within it,
    // recents only lists apps already in it, status bar info is read-only, notifications can only
    // come from allowed apps, and the power button menu just offers power off/restart/etc, not
    // app access. None of these are real restrictions, just navigation/system convenience, so
    // they're always on rather than admin-configurable - previously notifications and the power
    // button menu had their own checkboxes, but there was never a real reason for a parent to want
    // either one off while kiosk mode is on, so those were removed (see device_detail.html).
    //
    // Keyguard is also forced on unconditionally, for a very different reason: a real device got
    // stuck at boot after GrapheneOS's own auto-reboot-after-inactivity feature re-locked storage
    // (Before First Unlock/FBE) while this bit was off. LOCK_TASK_FEATURE_KEYGUARD is disabled by
    // default in lock-task mode, and that suppression is a DevicePolicyManager-level setting
    // enforced by system_server itself - it keeps applying even before the device is decrypted,
    // when this app's own process can't run at all (its components aren't resolvable pre-unlock).
    // With keyguard off and this app the exclusive enforced Home app, there was no lock screen to
    // enter a PIN into *and* no launcher available either - a total deadlock recoverable only via
    // hardware-level recovery mode. Forcing this bit on guarantees Android's own (already
    // direct-boot-aware) keyguard can always come up after any reboot, regardless of kiosk
    // config. The real tradeoff: every kiosk-mode device now also requires a PIN to resume from
    // sleep, not just after a reboot - Android doesn't expose those as separate bits.
    let lock_task_features: i64 = DEFAULT_LOCK_TASK_FEATURES;

    let mut quick_controls_mask: i64 = 0;
    if fields.contains_key("quick_control_wifi") {
        quick_controls_mask |= QUICK_CONTROL_WIFI;
    }
    if fields.contains_key("quick_control_bluetooth") {
        quick_controls_mask |= QUICK_CONTROL_BLUETOOTH;
    }
    if fields.contains_key("quick_control_brightness") {
        quick_controls_mask |= QUICK_CONTROL_BRIGHTNESS;
    }

    let vpn_filter_enabled = fields.contains_key("vpn_filter_enabled");

    // The PIN fields are optional on every save (this form saves everything
    // together) - leave the stored hash/salt untouched unless the admin
    // actually typed a new PIN or explicitly asked to clear it, so blank
    // fields on an unrelated save can't silently wipe an already-configured
    // PIN.
    let current =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let current_pin = current.as_ref().and_then(|p| p.override_pin_hash.clone());
    let current_salt = current.as_ref().and_then(|p| p.override_pin_salt.clone());

    let new_pin = field("new_pin");
    let new_pin = new_pin.trim();
    let (override_pin_hash, override_pin_salt, pin_event) = if fields.contains_key("clear_pin") {
        (None, None, Some("override_pin_cleared"))
    } else if !new_pin.is_empty() {
        if new_pin.len() >= 6 && new_pin.chars().all(|c| c.is_ascii_digit()) {
            let (hash, salt) = security::hash_pin(new_pin);
            (Some(hash), Some(salt), Some("override_pin_changed"))
        } else {
            // Invalid PIN typed - ignore it rather than fail the whole save,
            // keeping whatever was already configured.
            (current_pin, current_salt, None)
        }
    } else {
        (current_pin, current_salt, None)
    };

    if let Some(event_type) = pin_event {
        security::record_security_event(
            &state.db,
            event_type,
            Some(&admin.username),
            None,
            Some(&format!("device {id}")),
        )
        .await;
    }

    sqlx::query(
        "UPDATE device_policy SET kiosk_desired = 1, \
         lock_task_features = ?, override_pin_hash = ?, override_pin_salt = ?, \
         quick_controls_mask = ?, vpn_filter_enabled = ?, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(lock_task_features)
    .bind(&override_pin_hash)
    .bind(&override_pin_salt)
    .bind(quick_controls_mask)
    .bind(vpn_filter_enabled)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    // Nudges the device to re-sync immediately over the same SSE connection Find My Device uses
    // for ring/lock, rather than waiting out the rest of the background poll interval - the nudge
    // itself carries no data, the device just re-fetches /api/devices/policy on it, so this reuses
    // the exact same dispatch path as a normal scheduled sync.
    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}"))
}

/// Longest "Lock now"/"Unlock now" duration accepted from the form - anything longer should just
/// use "until I change it" instead.
const MAX_LOCK_OVERRIDE_MINUTES: i64 = 7 * 24 * 60;

#[derive(Deserialize)]
pub struct LockOverrideForm {
    /// `lock`, `unlock`, or `schedule` (clear the override and follow the schedule again).
    action: String,
    /// Blank = until the parent changes it.
    #[serde(default)]
    duration_minutes: String,
}

/// The device page's "Lock now" / "Unlock now" / "Back to schedule" buttons. Overrides the
/// bedtime/screen-time schedule for this one device, for a set time or until changed - it's only
/// about the screen-time lock, not the app allowlist or anything else. Delivered the same way as
/// any policy save: an SSE nudge, then the phone re-fetches `/api/devices/policy` (see
/// `PolicyResponse.lock_override`), and the phone checks the end time against its own clock so it
/// goes back to the schedule on time even if it's offline by then.
pub async fn set_lock_override(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<LockOverrideForm>,
) -> impl IntoResponse {
    let (mode, until_ms) = match form.action.as_str() {
        "lock" | "unlock" => {
            let until_ms = form
                .duration_minutes
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|m| (1..=MAX_LOCK_OVERRIDE_MINUTES).contains(m))
                .map(|m| now_epoch_ms() + m * 60_000);
            (Some(form.action.as_str()), until_ms)
        }
        "schedule" => (None, None),
        _ => return Redirect::to(&format!("/devices/{id}#limits")),
    };

    sqlx::query(
        "UPDATE device_policy SET lock_override = ?, lock_override_until_ms = ?, \
         lock_override_source = 'parent', lock_override_set_ms = ?, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(mode)
    .bind(until_ms)
    .bind(now_epoch_ms())
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}#limits"))
}

/// Saves which apps skip the launcher's content-filter VPN on this device (repeated `packages`
/// checkboxes, so raw form parsing - see the `Form` gotcha in CLAUDE.md). For apps that refuse to
/// work while any VPN is running: the launcher (v0.57.0+) leaves them out of the VPN entirely, so
/// Android reports no VPN to them - and their traffic isn't filtered. Delivered like any policy
/// save (SSE nudge, then the phone re-fetches its policy).
pub async fn set_vpn_bypass(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let mut packages: Vec<String> = form_urlencoded::parse(&body)
        .filter(|(key, _)| key == "packages")
        .map(|(_, value)| value.trim().to_string())
        .filter(|p| !p.is_empty() && p.len() <= 255)
        .collect();
    packages.sort();
    packages.dedup();
    let json = (!packages.is_empty())
        .then(|| serde_json::to_string(&packages).unwrap_or_else(|_| "[]".to_string()));

    sqlx::query(
        "UPDATE device_policy SET vpn_bypass_json = ?, updated_at = datetime('now') \
         WHERE device_id = ?",
    )
    .bind(json)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}#vpn-bypass"))
}

#[derive(Deserialize)]
pub struct AllowDebuggingForm {
    /// Present ("on") when the checkbox is ticked, absent when it isn't.
    allow: Option<String>,
}

/// "Allow debugging" on the device page - lets a parent turn adb back on for troubleshooting.
/// Launcher v0.60.0+ blocks it otherwise (see migrations/0031_allow_debugging.sql).
pub async fn set_allow_debugging(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<AllowDebuggingForm>,
) -> impl IntoResponse {
    sqlx::query(
        "UPDATE device_policy SET allow_debugging = ?, updated_at = datetime('now') \
         WHERE device_id = ?",
    )
    .bind(form.allow.is_some())
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}#debugging"))
}

pub async fn delete_device(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await
        .ok();

    Redirect::to("/")
}

#[cfg(test)]
mod install_failure_tests {
    use super::install_failure_text;

    #[test]
    fn explains_known_android_codes_and_keeps_the_original() {
        let text = install_failure_text(
            "INSTALL_FAILED_OLDER_SDK: Requires newer sdk version #35 (current version is #34)",
        );
        assert!(text.starts_with("needs a newer Android version"));
        assert!(text.contains("current version is #34"));
        assert_eq!(install_failure_text("something new"), "something new");
    }
}
