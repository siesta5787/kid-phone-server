use serde::{Deserialize, Serialize};

use crate::apk::ApkInfo;

#[derive(sqlx::FromRow, Clone)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub must_change_password: bool,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub failed_login_attempts: i64,
    pub locked_until: Option<String>,
}

#[derive(sqlx::FromRow, Clone)]
pub struct Device {
    pub id: i64,
    pub name: String,
    pub enrollment_code: Option<String>,
    pub enrollment_code_expires_at: Option<String>,
    pub token_hash: Option<String>,
    pub enrolled_at: Option<String>,
    pub last_seen_at: Option<String>,
}

#[derive(sqlx::FromRow, Clone, Default)]
pub struct DevicePolicy {
    pub device_id: i64,
    pub allowlist_json: Option<String>,
    pub weekday_start_minutes: Option<i64>,
    pub weekday_end_minutes: Option<i64>,
    pub weekend_start_minutes: Option<i64>,
    pub weekend_end_minutes: Option<i64>,
    pub bedtime_start_minutes: Option<i64>,
    pub bedtime_end_minutes: Option<i64>,
    pub kiosk_desired: bool,
    pub lock_task_features: Option<i64>,
    pub override_pin_hash: Option<String>,
    pub override_pin_salt: Option<String>,
    pub quick_controls_mask: i64,
    pub vpn_filter_enabled: bool,
    /// Unused since v0.31.0 (as are the *_minutes columns above) - a phone with a custom schedule
    /// was given its own named [Schedule] by migrations/0032_limits.sql; see [Self::schedule_id].
    pub custom_schedule_enabled: bool,
    /// A parent's "Lock now"/"Unlock now" - `"lock"`, `"unlock"`, or None to follow the schedule.
    /// Use [DevicePolicy::active_lock_override] rather than reading this directly, since it may
    /// already have expired. See migrations/0023_lock_override.sql.
    pub lock_override: Option<String>,
    /// When [Self::lock_override] lapses back to the schedule (epoch millis), None = no end time.
    pub lock_override_until_ms: Option<i64>,
    /// Who set [Self::lock_override]: `"parent"` (device page) or `"phone"` (the parent PIN on the
    /// phone's lock screen, launcher v0.62.0+), None for overrides from before migration 0034.
    pub lock_override_source: Option<String>,
    /// When [Self::lock_override] was set (epoch millis) - see `device_api::phone_unlock`.
    pub lock_override_set_ms: Option<i64>,
    /// Apps that skip the content filter - use [DevicePolicy::vpn_bypass_packages]. See
    /// migrations/0029_vpn_bypass.sql.
    pub vpn_bypass_json: Option<String>,
    /// Kids MDM IM settings - see migrations/0030_messenger_settings.sql and
    /// `handlers::messenger`. None = "set on the phone".
    pub im_block_voice_calls: Option<bool>,
    pub im_block_video_calls: Option<bool>,
    pub im_approved_contacts_only: Option<bool>,
    pub im_approved_contacts: Option<String>,
    pub im_mollysocket_url: Option<String>,
    /// Goes up on every save of the Messenger page; 0 = never saved.
    pub im_settings_revision: i64,
    /// Whether the phone may have USB / Wireless debugging - see migrations/0031_allow_debugging.sql.
    pub allow_debugging: bool,
    /// The [Schedule] this phone follows; None = the default one. See migrations/0032_limits.sql.
    pub schedule_id: Option<i64>,
}

impl DevicePolicy {
    /// Package names left out of the launcher's content-filter VPN on this device.
    pub fn vpn_bypass_packages(&self) -> Vec<String> {
        self.vpn_bypass_json
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default()
    }

    /// [Self::lock_override] and its end time, or None if there isn't one or it has expired.
    pub fn active_lock_override(&self, now_ms: i64) -> Option<(&str, Option<i64>)> {
        let mode = self.lock_override.as_deref()?;
        if mode != "lock" && mode != "unlock" {
            return None;
        }
        match self.lock_override_until_ms {
            Some(until) if now_ms >= until => None,
            until => Some((mode, until)),
        }
    }
}

/// Current wall-clock time as Unix epoch milliseconds.
pub fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A named schedule on the Limits page, shared by any number of phones - see
/// migrations/0032_limits.sql and `handlers::limits`. A phone follows the one in its
/// `device_policy.schedule_id`, or the [Self::is_default] one when that's NULL.
#[derive(sqlx::FromRow, Clone, Default)]
pub struct Schedule {
    pub id: i64,
    pub name: String,
    pub is_default: bool,
    pub weekday_start_minutes: Option<i64>,
    pub weekday_end_minutes: Option<i64>,
    pub weekend_start_minutes: Option<i64>,
    pub weekend_end_minutes: Option<i64>,
    pub bedtime_start_minutes: Option<i64>,
    pub bedtime_end_minutes: Option<i64>,
    pub created_at: String,
}

#[derive(sqlx::FromRow, Clone)]
pub struct DeviceStatus {
    pub id: i64,
    pub device_id: i64,
    pub lock_reason: String,
    pub kiosk_engaged: bool,
    pub installed_apps_json: Option<String>,
    pub app_version: Option<String>,
    pub app_version_code: Option<i64>,
    pub offline_override_used: bool,
    pub reported_at: String,
    /// Whether the launcher has Android's usage access (needed to count app-group time limits).
    /// None = a launcher too old to report it. See migrations/0024_app_groups.sql.
    pub usage_access_granted: Option<bool>,
}

/// One app group as it applies to one phone: the shared group's rules (`app_groups`) joined with
/// that phone's own Pause/Allow and last usage report (`app_group_devices`) - see
/// migrations/0032_limits.sql and [crate::handlers::app_groups::groups_for_device], which is the
/// only query that builds it.
#[derive(sqlx::FromRow, Clone, Default)]
pub struct AppGroup {
    pub id: i64,
    pub device_id: i64,
    pub name: String,
    pub packages_json: String,
    pub daily_limit_minutes: Option<i64>,
    pub allowed_start_minutes: Option<i64>,
    pub allowed_end_minutes: Option<i64>,
    /// `"pause"`, `"allow"`, or None. Use [AppGroup::active_override] - it may have expired.
    pub override_mode: Option<String>,
    pub override_until_ms: Option<i64>,
    pub used_minutes: Option<i64>,
    pub usage_day: Option<String>,
    pub blocked_reason: Option<String>,
    pub usage_reported_at: Option<String>,
    pub created_at: String,
}

impl AppGroup {
    pub fn packages(&self) -> Vec<String> {
        serde_json::from_str(&self.packages_json).unwrap_or_default()
    }

    /// [Self::override_mode] and its end time, or None if there isn't one or it has expired.
    /// Same rules as [DevicePolicy::active_lock_override].
    pub fn active_override(&self, now_ms: i64) -> Option<(&str, Option<i64>)> {
        let mode = self.override_mode.as_deref()?;
        if mode != "pause" && mode != "allow" {
            return None;
        }
        match self.override_until_ms {
            Some(until) if now_ms >= until => None,
            until => Some((mode, until)),
        }
    }
}

#[derive(sqlx::FromRow, Clone)]
pub struct SecurityEvent {
    pub id: i64,
    pub event_type: String,
    pub username: Option<String>,
    pub ip_address: Option<String>,
    pub detail: Option<String>,
    pub created_at: String,
}

#[derive(sqlx::FromRow, Clone)]
pub struct BannedIp {
    pub ip_address: String,
    pub banned_until: String,
    pub reason: Option<String>,
}

#[derive(sqlx::FromRow, Clone)]
pub struct TrackedApp {
    pub id: i64,
    pub name: String,
    pub package_name: String,
    /// "github" or "manual" - see migrations/0008_tracked_apps_source_type.sql.
    pub source_type: String,
    /// Empty string (not NULL) for manual-source apps - avoids a SQLite
    /// table rebuild to loosen the original NOT NULL constraint; a real
    /// repo string is never empty, so it's an unambiguous sentinel.
    pub github_repo: String,
    pub asset_pattern: Option<String>,
    pub include_prereleases: bool,
    pub enabled: bool,
    pub latest_release_tag: Option<String>,
    pub latest_release_asset_id: Option<i64>,
    pub latest_release_file_path: Option<String>,
    pub last_checked_at: Option<String>,
    pub created_at: String,
    /// See migrations/0013_device_tracked_apps.sql - marks the one row that
    /// is the launcher itself, which can't be deleted or deselected on any
    /// device.
    pub is_launcher: bool,
    /// See migrations/0022_app_release_review.sql for this and the fields below.
    pub latest_apk_json: Option<String>,
    pub signing_cert_sha256: Option<String>,
    pub pending_release_tag: Option<String>,
    pub pending_release_asset_id: Option<i64>,
    pub pending_release_file_path: Option<String>,
    pub pending_apk_json: Option<String>,
    pub pending_review_reasons: Option<String>,
    pub pending_publish_after: Option<String>,
    pub pending_found_at: Option<String>,
    pub rejected_release_key: Option<String>,
    pub hold_days: i64,
    /// Why the last update check failed, None once one succeeds - see
    /// migrations/0025_google_play.sql.
    pub last_check_error: Option<String>,
    /// The live/pending release's split APKs, JSON [ReleaseSplit] list - use
    /// [TrackedApp::latest_splits]/[TrackedApp::pending_splits]. See migrations/0026_split_apks.sql.
    pub latest_release_splits_json: Option<String>,
    pub pending_release_splits_json: Option<String>,
}

/// One split APK of a release, stored next to its base APK.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ReleaseSplit {
    /// Play's split name, e.g. `config.arm64_v8a`.
    pub name: String,
    pub path: String,
}

fn parse_splits(json: Option<&str>) -> Vec<ReleaseSplit> {
    json.and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default()
}

impl TrackedApp {
    pub fn latest_splits(&self) -> Vec<ReleaseSplit> {
        parse_splits(self.latest_release_splits_json.as_deref())
    }

    pub fn pending_splits(&self) -> Vec<ReleaseSplit> {
        parse_splits(self.pending_release_splits_json.as_deref())
    }

    pub fn latest_apk(&self) -> Option<ApkInfo> {
        serde_json::from_str(self.latest_apk_json.as_deref()?).ok()
    }

    pub fn pending_apk(&self) -> Option<ApkInfo> {
        serde_json::from_str(self.pending_apk_json.as_deref()?).ok()
    }

    pub fn has_pending(&self) -> bool {
        self.pending_release_file_path.is_some()
    }

    pub fn pending_reasons(&self) -> Vec<String> {
        self.pending_review_reasons
            .as_deref()
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default()
    }

    /// A pending release the parent has to approve, as opposed to one just waiting out its hold.
    pub fn needs_review(&self) -> bool {
        self.has_pending() && self.pending_publish_after.is_none()
    }
}

/// Singleton row (id always 1) - see migrations/0009_dns_filter.sql.
#[derive(sqlx::FromRow, Clone)]
pub struct DnsFilterSettings {
    pub id: i64,
    pub upstream: String,
    pub updated_at: String,
}

/// Singleton row (id always 1) - see migrations/0018_provisioning_settings.sql. Embedded into
/// every device's QR provisioning payload (handlers::provisioning) - one server and one reusable
/// Tailscale pre-auth key cover every device, so neither is per-device.
#[derive(sqlx::FromRow, Clone, Default)]
pub struct ProvisioningSettings {
    pub id: i64,
    pub server_url: String,
    pub tailscale_auth_key: String,
    pub updated_at: String,
}

#[derive(sqlx::FromRow, Clone)]
pub struct DnsBlocklist {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(sqlx::FromRow, Clone)]
pub struct DnsCustomDomain {
    pub id: i64,
    pub domain: String,
    pub list_type: String,
    /// NULL = applies to all devices, set = this device only. See
    /// migrations/0011_client_side_dns_filtering.sql.
    pub device_id: Option<i64>,
    pub created_at: String,
}

/// Per-device on/off override for a curated blocklist feed - absence of a
/// row for a given device means "use `DnsBlocklist.enabled`". See
/// migrations/0011_client_side_dns_filtering.sql.
#[derive(sqlx::FromRow, Clone)]
pub struct DeviceBlocklistOverride {
    pub device_id: i64,
    pub blocklist_id: i64,
    pub enabled: bool,
    pub updated_at: String,
}

/// One blocked-domain event, self-reported by the device's on-device filter -
/// `blocked_at` is the device's own timestamp, `received_at` is server
/// ingest time (mirrors `DeviceLocation`'s captured_at/received_at split).
/// See migrations/0011_client_side_dns_filtering.sql.
#[derive(sqlx::FromRow, Clone, Serialize)]
pub struct DeviceDnsEvent {
    pub id: i64,
    pub device_id: i64,
    pub domain: String,
    pub category: String,
    pub blocked_at: String,
    pub received_at: String,
}

/// One point in a device's location trail - see migrations/0010_find_my_device.sql.
/// `captured_at` is the device's own fix timestamp, not when the server received it.
#[derive(sqlx::FromRow, Clone, Serialize)]
pub struct DeviceLocation {
    pub id: i64,
    pub device_id: i64,
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy_meters: Option<f64>,
    pub captured_at: String,
    pub received_at: String,
}

/// A queued remote command (ring/lock/wipe/locate) - `delivered_at` is set the
/// instant `policy()` serves it to the device, `acknowledged_at` when the
/// device reports back (never, for `wipe`). See
/// migrations/0010_find_my_device.sql.
#[derive(sqlx::FromRow, Clone)]
pub struct DeviceCommand {
    pub id: i64,
    pub device_id: i64,
    pub command: String,
    pub requested_at: String,
    pub delivered_at: Option<String>,
    pub acknowledged_at: Option<String>,
    pub result: Option<String>,
}

/// One entry in a device's self-reported installed-app list, used to build
/// the admin UI's allowlist checkboxes from real data instead of asking a
/// parent to type raw Android package names.
///
/// `preinstalled` mirrors the client's own `ApplicationInfo.FLAG_SYSTEM` check (already used
/// there to decide what's controllable at all - see `controllablePackages()`) - it's what lets
/// the unified Apps list tell "can't be uninstalled, only suspended" apps apart from ones this
/// server pushed itself. `#[serde(default)]` since old `device_status.installed_apps_json` rows
/// (an append-only log) predate this field and won't have it - they should read as `false`, not
/// fail to deserialize.
#[derive(Serialize, Deserialize, Clone)]
pub struct InstalledApp {
    pub package_name: String,
    pub label: String,
    #[serde(default)]
    pub preinstalled: bool,
    /// False for a preinstalled app that's on the phone but not set up for this user (skipped in
    /// the phone's own setup, say) - Android shows it nowhere until it's allowed, when launcher
    /// v0.58.2+ sets it up. Older launchers don't send it, so it defaults to true.
    #[serde(default = "default_true")]
    pub installed: bool,
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------
// Device-facing API wire types (plain JSON, no wrapper envelope)
// ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EnrollRequest {
    pub enrollment_code: String,
}

#[derive(Serialize)]
pub struct EnrollResponse {
    pub device_id: i64,
    pub device_token: String,
}

#[derive(Serialize)]
pub struct PolicyResponse {
    pub allowlist: Option<Vec<String>>,
    pub weekday_start_minutes: Option<i64>,
    pub weekday_end_minutes: Option<i64>,
    pub weekend_start_minutes: Option<i64>,
    pub weekend_end_minutes: Option<i64>,
    pub bedtime_start_minutes: Option<i64>,
    pub bedtime_end_minutes: Option<i64>,
    pub kiosk_desired: bool,
    pub lock_task_features: i64,
    pub override_pin_hash: Option<String>,
    pub override_pin_salt: Option<String>,
    pub quick_controls_mask: i64,
    pub pending_command: Option<PendingCommand>,
    /// Per-device on/off for the on-device DNS filter's VPN piece
    /// (KidVpnService) - see `AppEnforcer.applyVpnRestrictions` on the
    /// client. Defaults true; a parent can turn it off per kid from the
    /// device detail page.
    pub vpn_filter_enabled: bool,
    /// Opaque token summarizing this device's fully-resolved blocklist
    /// (global feeds + this device's overrides + global/device-scoped custom
    /// domains). The client compares this against its last-fetched value and
    /// only calls `GET /api/devices/dns-blocklist` (a potentially 100k+
    /// domain payload) when it actually changes, rather than on every
    /// 2-minute sync. See `handlers::device_api::policy`.
    pub dns_filter_version: String,
    /// Which public DoT resolver the client's on-device filter should send
    /// allowed (non-blocked) queries to - "cloudflare" or "quad9", mirrors
    /// `dns_filter_settings.upstream`.
    pub dns_upstream_provider: String,
    /// Packages the device should silently uninstall - see migrations/0014_device_pending_uninstalls.sql
    /// and `handlers::devices::toggle_tracked_app`. Populated fresh on every fetch (not a one-shot
    /// queue like `pending_command`); the row backing an entry here is only cleared once a status
    /// report confirms the package is actually gone, so the instruction survives being missed by
    /// any single sync cycle.
    pub packages_to_uninstall: Vec<String>,
    /// A parent's "Lock now" (`"lock"`) / "Unlock now" (`"unlock"`), beating the schedule above
    /// until `lock_override_until_ms` (epoch millis, checked against the phone's own clock so it
    /// lapses on time offline; None = until the parent clears it). None = follow the schedule.
    /// Already-expired overrides are never sent. See `handlers::devices::set_lock_override`.
    pub lock_override: Option<String>,
    pub lock_override_until_ms: Option<i64>,
    /// This device's app groups - the phone suspends a group's apps while it's paused, outside
    /// its allowed hours, or out of daily time. See [AppGroupPolicy] and `handlers::app_groups`.
    pub app_groups: Vec<AppGroupPolicy>,
    /// Apps the launcher leaves out of its content-filter VPN (launcher v0.57.0+) - for apps that
    /// refuse to work while a VPN is running. See migrations/0029_vpn_bypass.sql.
    pub vpn_bypass_packages: Vec<String>,
    /// Kids MDM IM settings from the device's Messenger page (launcher v0.59.0+ passes them on).
    /// None until that page has been saved once. See `handlers::messenger`.
    pub im_config: Option<ImConfigPolicy>,
    /// False (the default) = launcher v0.60.0+ blocks USB / Wireless debugging and Developer
    /// options. See migrations/0031_allow_debugging.sql.
    pub allow_debugging: bool,
}

/// The messenger's parental controls as the launcher hands them to Kids MDM IM. The messenger
/// applies them whenever [Self::revision] changes; None means "leave the phone's own choice
/// alone". The parental PIN isn't here: the launcher passes on this device's offline override
/// PIN (`override_pin_hash`/`override_pin_salt`) as the messenger's PIN.
#[derive(Serialize)]
pub struct ImConfigPolicy {
    pub revision: i64,
    pub block_voice_calls: Option<bool>,
    pub block_video_calls: Option<bool>,
    pub approved_contacts_only: Option<bool>,
    /// The full server-side list. The messenger adds these and removes ones a previous save
    /// sent that are gone now; people added on the phone itself are left alone.
    pub approved_contacts: Vec<ImContact>,
    pub mollysocket_url: Option<String>,
}

/// One approved contact: a phone number (digits, optional leading +) or a Signal username, and
/// the parent's name for them (may be empty).
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct ImContact {
    pub address: String,
    pub label: String,
}

/// One [AppGroup] as the phone needs it. Already-expired overrides are never sent, same as
/// `PolicyResponse::lock_override`.
#[derive(Serialize)]
pub struct AppGroupPolicy {
    pub id: i64,
    pub name: String,
    pub packages: Vec<String>,
    pub daily_limit_minutes: Option<i64>,
    pub allowed_start_minutes: Option<i64>,
    pub allowed_end_minutes: Option<i64>,
    pub override_mode: Option<String>,
    pub override_until_ms: Option<i64>,
}

impl AppGroupPolicy {
    pub fn from_group(group: &AppGroup, now_ms: i64) -> Self {
        let (override_mode, override_until_ms) = match group.active_override(now_ms) {
            Some((mode, until)) => (Some(mode.to_string()), until),
            None => (None, None),
        };
        Self {
            id: group.id,
            name: group.name.clone(),
            packages: group.packages(),
            daily_limit_minutes: group.daily_limit_minutes,
            allowed_start_minutes: group.allowed_start_minutes,
            allowed_end_minutes: group.allowed_end_minutes,
            override_mode,
            override_until_ms,
        }
    }
}

/// The oldest undelivered [DeviceCommand] for this device, if any - `policy()`
/// marks it delivered the instant it's serialized into a response, so a
/// second poll before the device acknowledges never hands out the same
/// command twice. See `handlers::device_api::policy`.
#[derive(Serialize)]
pub struct PendingCommand {
    pub id: i64,
    pub command: String,
}

#[derive(Deserialize)]
pub struct StatusReportRequest {
    pub lock_reason: String,
    pub kiosk_engaged: bool,
    pub installed_apps: Option<Vec<InstalledApp>>,
    pub app_version: Option<String>,
    pub app_version_code: Option<i64>,
    #[serde(default)]
    pub offline_override_used: bool,
    pub location: Option<LocationReport>,
    /// None from launchers older than app groups.
    #[serde(default)]
    pub usage_access_granted: Option<bool>,
    #[serde(default)]
    pub app_group_usage: Option<Vec<AppGroupUsageReport>>,
}

/// From the launcher's "Sign in to Google Play" screen: the one-time `oauth_token` cookie Google's
/// sign-in page set - see `handlers::device_api::play_signin`.
#[derive(Deserialize)]
pub struct PlaySigninRequest {
    pub oauth_token: String,
}

#[derive(Serialize)]
pub struct PlaySigninResponse {
    pub ok: bool,
    /// Shown to the parent on the phone as-is.
    pub message: String,
}

/// The phone's view of one app group right now - see `handlers::device_api::status`.
#[derive(Deserialize)]
pub struct AppGroupUsageReport {
    pub group_id: i64,
    /// None when the phone can't count time (no usage access).
    pub used_minutes: Option<i64>,
    /// The phone's local date `used_minutes` is for (YYYY-MM-DD).
    pub day: String,
    /// `"PAUSED"`, `"OUTSIDE_HOURS"`, `"TIME_UP"`, or None when the group's apps are usable.
    pub blocked_reason: Option<String>,
}

/// Attached to a status report whenever the device has a location reading
/// available - on every regular heartbeat, not just after a `locate` command
/// (see kids-launcher-mdm's `MdmSyncWorker`) - so the trail on the admin map
/// stays reasonably fresh without needing repeated explicit requests.
#[derive(Deserialize)]
pub struct LocationReport {
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy_meters: Option<f64>,
    pub captured_at: String,
}

/// Find My Device's heartbeat from a phone that has rebooted but not been unlocked yet (launcher
/// v0.52.0+). Deliberately not a [StatusReportRequest]: before the first unlock the launcher can't
/// read its installed apps, kiosk state or lock reason, and a status row without them would
/// replace the last real snapshot the admin site's allowlist checkboxes are built from.
/// The parent PIN was typed on the phone's lock screen (launcher v0.62.0+) - see
/// `handlers::device_api::phone_unlock`. Both times are the phone's clock, epoch millis.
#[derive(Deserialize)]
pub struct PhoneUnlockRequest {
    pub entered_at_ms: i64,
    pub until_ms: i64,
}

#[derive(Deserialize)]
pub struct LockedReportRequest {
    pub location: Option<LocationReport>,
}

#[derive(Deserialize)]
pub struct CommandResultRequest {
    pub command_id: i64,
    pub success: bool,
    pub message: Option<String>,
}

/// Reported by the device during a tracked app's download, or once if the install ultimately
/// fails - see migrations/0019_device_install_progress.sql, 0020_device_install_failed.sql, and
/// `handlers::device_api::install_progress`. `percent` is meaningless when `failed` is true (the
/// device sends 0); kept as a plain required field rather than `Option` since every call site
/// already has a value on hand either way.
#[derive(Deserialize)]
pub struct InstallProgressReport {
    pub tracked_app_id: i64,
    pub percent: i64,
    #[serde(default)]
    pub failed: bool,
    /// Why it failed (launcher v0.55.1+) - see migrations/0027_install_failure_message.sql.
    #[serde(default)]
    pub message: Option<String>,
    /// Where it's downloading from (launcher v0.56.0+): `google_play`, `github` or `server` - see
    /// migrations/0028_direct_downloads.sql.
    #[serde(default)]
    pub source: Option<String>,
}

/// One blocked-domain event as reported by the device - see
/// `POST /api/devices/dns-events` and migrations/0011_client_side_dns_filtering.sql.
/// The client already knows which category caused the block (it evaluated
/// the domain against its own locally-cached, categorized list), so this
/// carries that through rather than the server re-deriving it.
#[derive(Deserialize)]
pub struct DnsEventReport {
    pub domain: String,
    pub category: String,
    pub blocked_at: String,
}

/// Response body for `GET /api/devices/dns-blocklist` - this device's fully
/// resolved effective blocklist, grouped by category rather than a flat
/// domain->category map, since at ~100k+ domains a flat JSON object would
/// repeat far more per-key overhead (quoted key + colon per domain) than
/// writing the category name once per group.
#[derive(Serialize)]
pub struct DnsBlocklistCategory {
    pub category: String,
    pub domains: Vec<String>,
}

#[derive(Serialize)]
pub struct TrackedAppUpdate {
    pub id: i64,
    /// The admin-facing name from the Apps catalog (e.g. "Tailscale") - used client-side for the
    /// install-progress notification, since [package_name] can no longer be relied on to be
    /// present or human-meaningful.
    pub name: String,
    /// Kept for the admin's own reference and for backward compat with
    /// already-installed older client builds that still key their local
    /// install-state tracking off it - no longer load-bearing on the server
    /// side, and may be empty (see tracked_apps_add.html - typing a real
    /// Android package name is optional now). A current client keys off
    /// [id]/[is_launcher] instead - see kids-launcher-mdm's
    /// `MdmSyncWorker.checkForTrackedAppUpdates`.
    pub package_name: String,
    pub release_tag: String,
    pub download_url: String,
    /// Size of `download_url`'s file in bytes - with the splits' sizes, lets the phone show true
    /// overall progress and time left (launcher v0.55.2+).
    pub size: Option<u64>,
    pub is_launcher: bool,
    /// The release's versionCode, when the server could read its APK. Launcher v0.60.3+ skips a
    /// release whose versionCode is already installed - without it, a freshly set-up phone
    /// reinstalled its own launcher (same build) on its first sync, which restarts the app.
    pub version_code: Option<i64>,
    /// The release's split APKs, installed in the same session as `download_url`'s base APK -
    /// empty for single-APK releases. Only ever non-empty for launchers that can install them.
    pub splits: Vec<TrackedAppSplit>,
}

#[derive(Serialize)]
pub struct TrackedAppSplit {
    pub name: String,
    pub download_url: String,
    pub size: Option<u64>,
}

/// `GET /api/devices/apps/{id}/direct` - fresh links to a release's files straight from Google Play
/// or GitHub, and what each must match - see src/direct.rs.
#[derive(Serialize)]
pub struct DirectDownloads {
    /// `google_play` or `github`.
    pub source: String,
    /// Same value as [TrackedAppUpdate::release_tag], so the phone can tell the links are for the
    /// release it's about to install.
    pub release_tag: String,
    /// Base APK first, then the splits in [TrackedAppUpdate::splits] order.
    pub files: Vec<DirectDownloadFile>,
}

#[derive(Serialize)]
pub struct DirectDownloadFile {
    pub url: String,
    /// Lowercase hex SHA-256 of this server's copy.
    pub sha256: String,
    pub size: u64,
}

// ---------------------------------------------------------------------
// Conversation journal (kids-mdm-im integration) - see
// migrations/0015_device_journal.sql and kids-launcher-mdm's JournalSync.kt
// ---------------------------------------------------------------------

/// One row pulled from kids-mdm-im's `content://com.kidsmdm.im.journal/entries`
/// provider and forwarded by the client - see `handlers::device_api::journal_upload`.
/// `occurred_at`/`device_created_at` are the provider's own `timestamp`/`created_at`
/// columns, renamed here to avoid reading as "when the server received this."
#[derive(Deserialize)]
pub struct JournalEntryUpload {
    pub remote_id: i64,
    pub thread_id: i64,
    pub recipient_id: String,
    pub display_name: Option<String>,
    pub direction: String,
    pub entry_type: String,
    pub occurred_at: i64,
    pub body: Option<String>,
    pub media_content_type: Option<String>,
    pub call_type: Option<String>,
    pub call_event: Option<String>,
    pub device_created_at: i64,
}

#[derive(sqlx::FromRow, Clone)]
pub struct DeviceJournalEntry {
    pub id: i64,
    pub device_id: i64,
    pub remote_id: i64,
    pub thread_id: i64,
    pub recipient_id: String,
    pub display_name: Option<String>,
    pub direction: String,
    pub entry_type: String,
    pub occurred_at: i64,
    pub body: Option<String>,
    pub media_content_type: Option<String>,
    pub media_path: Option<String>,
    pub call_type: Option<String>,
    pub call_event: Option<String>,
    pub device_created_at: i64,
    pub received_at: String,
}

/// One entry in the thread-picker sidebar - `preview` is the most recent
/// message body (or a placeholder for MEDIA/CALL rows), so an admin can
/// recognize a conversation without opening it.
pub struct JournalThreadSummary {
    pub thread_id: i64,
    pub display_name: Option<String>,
    pub preview: String,
    pub last_occurred_at: i64,
}

// ---------------------------------------------------------------------
// Browsing history (kids-mdm-browser integration) - see
// migrations/0016_device_browser_history.sql and kids-launcher-mdm's
// BrowserHistorySync.kt. Same journal-provider pattern as the conversation
// journal above, but URL visits have no thread/recipient, hence a separate
// table/struct rather than reusing JournalEntryUpload.
// ---------------------------------------------------------------------

/// One row pulled from the browser fork's `content://<applicationId>.journal/entries`
/// provider and forwarded by the client - see `handlers::device_api::browser_history_upload`.
/// `visited_at`/`device_created_at` are the provider's own `timestamp`/`created_at` columns,
/// renamed here to avoid reading as "when the server received this."
#[derive(Deserialize)]
pub struct BrowserHistoryUpload {
    pub remote_id: i64,
    pub url: String,
    pub title: Option<String>,
    pub visited_at: i64,
    pub device_created_at: i64,
}

#[derive(sqlx::FromRow, Clone)]
pub struct DeviceBrowserHistoryEntry {
    pub id: i64,
    pub device_id: i64,
    pub remote_id: i64,
    pub url: String,
    pub title: Option<String>,
    pub visited_at: i64,
    pub device_created_at: i64,
    pub received_at: String,
}

#[cfg(test)]
mod tests {
    use super::{AppGroup, DevicePolicy};

    #[test]
    fn app_group_override_expires_and_ignores_unknown_modes() {
        let g = AppGroup {
            override_mode: Some("pause".to_string()),
            override_until_ms: Some(1_000),
            ..Default::default()
        };
        assert_eq!(g.active_override(999), Some(("pause", Some(1_000))));
        assert_eq!(g.active_override(1_000), None);
        let bogus = AppGroup {
            override_mode: Some("lock".to_string()),
            ..Default::default()
        };
        assert_eq!(bogus.active_override(0), None);
    }

    #[test]
    fn app_group_packages_tolerates_bad_json() {
        let g = AppGroup {
            packages_json: "not json".to_string(),
            ..Default::default()
        };
        assert!(g.packages().is_empty());
    }

    fn with_override(mode: Option<&str>, until: Option<i64>) -> DevicePolicy {
        DevicePolicy {
            lock_override: mode.map(str::to_string),
            lock_override_until_ms: until,
            ..Default::default()
        }
    }

    #[test]
    fn lock_override_expires_at_its_end_time() {
        let p = with_override(Some("lock"), Some(1_000));
        assert_eq!(p.active_lock_override(999), Some(("lock", Some(1_000))));
        assert_eq!(p.active_lock_override(1_000), None);
    }

    #[test]
    fn lock_override_without_end_time_never_expires() {
        let p = with_override(Some("unlock"), None);
        assert_eq!(p.active_lock_override(i64::MAX), Some(("unlock", None)));
    }

    #[test]
    fn no_or_unknown_lock_override_is_none() {
        assert_eq!(with_override(None, None).active_lock_override(0), None);
        assert_eq!(
            with_override(Some("bogus"), None).active_lock_override(0),
            None
        );
    }
}
