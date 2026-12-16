//! "Set up this phone over Wi-Fi" - the adb-based replacement for QR / 6-tap provisioning, which
//! Google's setup wizard started refusing on GMS devices (onn tablet, Android 16, 2026-12-05).
//!
//! The parent turns on Wireless debugging on the new phone and either scans the pairing QR code
//! on this page ("Pair device with QR code") or types the 6-digit code ("Pair device with pairing
//! code"). A background job then, all from this server (`crate::adb`, no `adb` program):
//!
//! 1. pairs with the phone (the QR flow waits for the phone to announce itself over mDNS under
//!    the random name in the QR code),
//! 2. finds the phone's debugging port (mDNS, instance name = the GUID pairing returned),
//! 3. checks it can take a Device Owner (new enough Android, no accounts, no other owner),
//! 4. installs the launcher's live release from the catalog and runs `dpm set-device-owner`,
//! 5. hands the launcher the server URL, Tailscale key and a fresh enrollment code
//!    (`AdbSetupActivity`, launcher v0.60.0+; older launchers just say "scan the setup QR"),
//! 6. turns Developer options and Wireless debugging off (the launcher then also blocks
//!    debugging with `DISALLOW_DEBUGGING_FEATURES` unless "Allow debugging" is on),
//! 7. waits for the phone to enroll.
//!
//! Progress lives in memory only (`JOBS`, one job per device; opening the page again cancels the
//! old one) and the page polls `status`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adb_client::ADBDeviceExt;
use adb_client::tcp::ADBTcpDevice;
use askama::Template;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Json};
use axum::{Extension, Form};
use qrcode::QrCode;
use qrcode::render::svg;
use rand::Rng;
use rand::distributions::Alphanumeric;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::adb::discover::{self, CONNECT_SERVICE, PAIRING_SERVICE};
use crate::adb::key::AdbKey;
use crate::adb::pair;
use crate::models::{Device, ProvisioningSettings, TrackedApp};
use crate::security::{self, CurrentAdmin};

/// The launcher's Device Owner receiver, for `dpm set-device-owner`. Only changes if the receiver
/// class is renamed.
const ADMIN_COMPONENT: &str =
    "com.kidslauncher.mdm/com.kidslauncher.mdm.server.MdmDeviceAdminReceiver";

const LAUNCHER_PACKAGE: &str = "com.kidslauncher.mdm";
/// Launcher v0.60.0+: takes the enrollment details from `am start` extras, only from adb.
const SETUP_ACTIVITY: &str = "com.kidslauncher.mdm/.server.AdbSetupActivity";
/// The QR flow keeps waiting this long for the phone to scan (the page is usually left open
/// while the parent finds the setting).
const QR_WAIT: Duration = Duration::from_secs(15 * 60);
const FIND_PAIRING_WAIT: Duration = Duration::from_secs(30);
const FIND_CONNECT_WAIT: Duration = Duration::from_secs(20);
/// Enrolling first connects the phone to the tailnet (up to 30 s in the launcher).
const ENROLL_WAIT: Duration = Duration::from_secs(120);
const ENROLLMENT_CODE_MINUTES: i64 = 30;

static JOBS: Mutex<Option<HashMap<i64, Arc<SetupJob>>>> = Mutex::new(None);

#[derive(Default)]
struct SetupJob {
    cancelled: AtomicBool,
    progress: Mutex<Progress>,
}

#[derive(Clone, Default, Serialize)]
struct Progress {
    /// "waiting" (for the phone to scan / pair), "running", "done", "failed" or "cancelled".
    state: &'static str,
    steps: Vec<String>,
    error: Option<String>,
    /// Set when setup finished but something still needs a hand (e.g. an older launcher).
    note: Option<String>,
}

impl SetupJob {
    fn step(&self, message: impl Into<String>) {
        let message = message.into();
        tracing::info!("phone setup: {message}");
        let mut p = self.progress.lock().unwrap();
        if p.state == "waiting" || p.state.is_empty() {
            p.state = "running";
        }
        p.steps.push(message);
    }

    fn waiting(&self, message: impl Into<String>) {
        let mut p = self.progress.lock().unwrap();
        p.state = "waiting";
        p.steps.push(message.into());
    }

    fn finish(&self, state: &'static str, error: Option<String>, note: Option<String>) {
        let mut p = self.progress.lock().unwrap();
        // A job replaced by a newer one stays "cancelled" whatever its last step returned.
        if p.state == "cancelled" {
            return;
        }
        p.state = state;
        p.error = error;
        p.note = note;
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// Registers a fresh job for this device, cancelling whatever was running before.
fn new_job(device_id: i64) -> Arc<SetupJob> {
    let job = Arc::new(SetupJob::default());
    let mut jobs = JOBS.lock().unwrap();
    if let Some(old) = jobs
        .get_or_insert_with(HashMap::new)
        .insert(device_id, job.clone())
    {
        old.cancelled.store(true, Ordering::Relaxed);
        let mut p = old.progress.lock().unwrap();
        if p.state == "waiting" || p.state == "running" {
            p.state = "cancelled";
        }
    }
    job
}

fn current_job(device_id: i64) -> Option<Arc<SetupJob>> {
    JOBS.lock()
        .unwrap()
        .as_ref()
        .and_then(|jobs| jobs.get(&device_id).cloned())
}

enum PairWith {
    /// "Pair device with QR code": the phone announces `name` once it has scanned the QR code,
    /// and `password` is the pairing secret inside it.
    Qr { name: String, password: String },
    /// "Pair device with pairing code". An empty `code` skips pairing (the phone already trusts
    /// this server, e.g. a retry after finding the debugging port failed).
    Code {
        code: String,
        pair_addr: Option<SocketAddr>,
        connect_addr: Option<SocketAddr>,
    },
}

#[derive(Template)]
#[template(path = "phone_setup.html")]
struct PhoneSetupTemplate {
    title: String,
    device: Device,
    qr_svg: String,
    /// What blocks setup before it starts (no server URL, no launcher release) - shown instead
    /// of the steps.
    blocker: Option<String>,
}

/// The setup page. Loading it starts a fresh QR-pairing job (cancelling an older one), since the
/// QR code shown is only good for that job.
pub async fn show(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    let Some(device) = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
    else {
        return Html("No such device".to_string()).into_response();
    };

    let blocker = prerequisites(&state).await.err();
    let name = format!("kidsmdm-{}", random_alphanumeric(8));
    let password = random_alphanumeric(12);
    // Android's "Pair device with QR code" format (what Android Studio shows).
    let payload = format!("WIFI:T:ADB;S:{name};P:{password};;");
    let qr_svg = QrCode::new(payload.as_bytes())
        .expect("pairing payload always fits a QR code")
        .render()
        .min_dimensions(260, 260)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();

    if blocker.is_none() {
        let job = new_job(id);
        tokio::spawn(run(state.clone(), id, job, PairWith::Qr { name, password }));
    }

    Html(
        PhoneSetupTemplate {
            title: format!("Set up {}", device.name),
            device,
            qr_svg,
            blocker,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

#[derive(Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    pair_address: String,
    #[serde(default)]
    connect_address: String,
}

/// "Use a pairing code instead": replaces the QR job with a code job. Answered as JSON for the
/// page's own fetch().
pub async fn start_with_code(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<CodeForm>,
) -> impl IntoResponse {
    let code: String = form.code.chars().filter(|c| !c.is_whitespace()).collect();
    let pair_addr = match parse_addr(&form.pair_address) {
        Ok(a) => a,
        Err(e) => return Json(serde_json::json!({ "error": e })),
    };
    let connect_addr = match parse_addr(&form.connect_address) {
        Ok(a) => a,
        Err(e) => return Json(serde_json::json!({ "error": e })),
    };
    if code.is_empty() && connect_addr.is_none() {
        return Json(serde_json::json!({ "error": "Type the 6-digit pairing code." }));
    }
    if let Err(e) = prerequisites(&state).await {
        return Json(serde_json::json!({ "error": e }));
    }
    let job = new_job(id);
    tokio::spawn(run(
        state.clone(),
        id,
        job,
        PairWith::Code {
            code,
            pair_addr,
            connect_addr,
        },
    ));
    Json(serde_json::json!({ "ok": true }))
}

pub async fn status(
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    let progress = current_job(id)
        .map(|job| job.progress.lock().unwrap().clone())
        .unwrap_or_default();
    Json(progress)
}

/// "192.168.0.63:37899" → Some, "" → None, anything else → a readable error.
fn parse_addr(text: &str) -> Result<Option<SocketAddr>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse().map(Some).map_err(|_| {
        format!("\"{text}\" isn't an address like 192.168.0.63:37899 - copy it exactly as the phone shows it.")
    })
}

fn random_alphanumeric(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

struct Prerequisites {
    settings: ProvisioningSettings,
    launcher_apk: PathBuf,
    launcher_min_sdk: Option<i64>,
}

/// What has to be in place on the server before a phone can be set up.
async fn prerequisites(state: &AppState) -> Result<Prerequisites, String> {
    let settings = sqlx::query_as::<_, ProvisioningSettings>(
        "SELECT * FROM provisioning_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();
    if settings.server_url.trim().is_empty() {
        return Err("Set this server's address under Settings → Provisioning first - the phone needs it to check in.".into());
    }
    let launcher = sqlx::query_as::<_, TrackedApp>(
        "SELECT * FROM tracked_apps WHERE is_launcher = 1 ORDER BY id LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .ok_or("No app is marked as the launcher in Apps yet.")?;
    let path = launcher
        .latest_release_file_path
        .clone()
        .filter(|p| std::path::Path::new(p).exists())
        .ok_or("The server hasn't downloaded Kids Launcher yet - open it under Apps and press Check now.")?;
    Ok(Prerequisites {
        settings,
        launcher_apk: PathBuf::from(path),
        launcher_min_sdk: launcher.latest_apk().and_then(|a| a.min_sdk),
    })
}

async fn run(state: AppState, device_id: i64, job: Arc<SetupJob>, with: PairWith) {
    match run_steps(&state, device_id, &job, with).await {
        Ok(note) => job.finish("done", None, note),
        Err(_) if job.is_cancelled() => job.finish("cancelled", None, None),
        Err(error) => {
            tracing::warn!("phone setup for device {device_id} failed: {error}");
            job.finish("failed", Some(error), None);
        }
    }
}

/// Runs a blocking step (adb I/O) off the async threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("internal error: {e}"))?
}

/// Returns a note for the parent when setup finished but needs a hand.
async fn run_steps(
    state: &AppState,
    device_id: i64,
    job: &Arc<SetupJob>,
    with: PairWith,
) -> Result<Option<String>, String> {
    let pre = prerequisites(state).await?;
    let key = Arc::new(blocking(AdbKey::load_or_create).await?);

    // 1-2. Pair, then find the phone's debugging port.
    let connect_addr = {
        let job = job.clone();
        let key = key.clone();
        blocking(move || pair_and_locate(&job, &key, with)).await?
    };
    if job.is_cancelled() {
        return Err("cancelled".into());
    }

    // A fresh one-shot code, exactly like the QR page and "Generate new code" make.
    let code = security::generate_enrollment_code();
    sqlx::query(
        "UPDATE devices SET enrollment_code = ?, \
         enrollment_code_expires_at = datetime('now', ?) WHERE id = ?",
    )
    .bind(&code)
    .bind(format!("+{ENROLLMENT_CODE_MINUTES} minutes"))
    .bind(device_id)
    .execute(&state.db)
    .await
    .map_err(|e| format!("couldn't save an enrollment code: {e}"))?;

    // 3-6. Everything on the phone.
    let extras = SetupExtras {
        server_url: pre.settings.server_url.trim().to_string(),
        tailscale_auth_key: pre.settings.tailscale_auth_key.trim().to_string(),
        enrollment_code: code.clone(),
    };
    let auto_enroll = {
        let job = job.clone();
        let key_path = key.path.clone();
        blocking(move || {
            configure_phone(
                &job,
                connect_addr,
                &key_path,
                &pre.launcher_apk,
                pre.launcher_min_sdk,
                &extras,
            )
        })
        .await?
    };

    if !auto_enroll {
        return Ok(Some(format!(
            "This version of Kids Launcher can't take its settings over Wi-Fi yet. On the phone, open Kids Launcher's settings and enter the enrollment code {code}."
        )));
    }

    // 7. Wait for the phone to use the code (enroll clears it).
    job.step("Waiting for the phone to check in…");
    let deadline = tokio::time::Instant::now() + ENROLL_WAIT;
    while tokio::time::Instant::now() < deadline {
        if job.is_cancelled() {
            return Err("cancelled".into());
        }
        let still_pending: Option<String> =
            sqlx::query_scalar("SELECT enrollment_code FROM devices WHERE id = ?")
                .bind(device_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten()
                .flatten();
        if still_pending.as_deref() != Some(code.as_str()) {
            job.step("The phone checked in - it's ready.");
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(Some(
        "Setup finished, but the phone hasn't checked in yet. It may still be connecting - give it a minute and refresh this device's page. If it stays \"Not enrolled\", check the server address and Tailscale key under Settings → Provisioning.".into(),
    ))
}

/// Pairs (unless skipped) and returns the phone's debugging address.
fn pair_and_locate(job: &SetupJob, key: &AdbKey, with: PairWith) -> Result<SocketAddr, String> {
    let (guid, manual_connect) = match with {
        PairWith::Qr { name, password } => {
            job.waiting("Waiting for the phone to scan the QR code…");
            let found = discover::wait_for(PAIRING_SERVICE, |i| i == name, QR_WAIT, &job.cancelled)?
                .ok_or_else(|| {
                    if job.is_cancelled() {
                        "cancelled".to_string()
                    } else {
                        "The phone never showed up. Make sure it's on the same Wi-Fi as this server, then reload this page to try again - or use a pairing code instead.".to_string()
                    }
                })?;
            (Some(pair_with(job, key, found.addr, &password)?), None)
        }
        PairWith::Code {
            code,
            pair_addr,
            connect_addr,
        } => {
            if code.is_empty() {
                (None, connect_addr)
            } else {
                let addr = match pair_addr {
                    Some(addr) => addr,
                    None => {
                        job.step("Looking for the phone's pairing screen on the network…");
                        discover::wait_for(PAIRING_SERVICE, |_| true, FIND_PAIRING_WAIT, &job.cancelled)?
                            .ok_or("Couldn't find the phone's pairing screen on the network. Keep \"Pair device with pairing code\" open on the phone and type the IP address & Port it shows, too.")?
                            .addr
                    }
                };
                (Some(pair_with(job, key, addr, &code)?), connect_addr)
            }
        }
    };

    if let Some(addr) = manual_connect {
        return Ok(addr);
    }
    job.step("Finding the phone's debugging port…");
    let found = discover::wait_for(
        CONNECT_SERVICE,
        |instance| guid.as_deref().is_none_or(|g| g == instance),
        FIND_CONNECT_WAIT,
        &job.cancelled,
    )?;
    if let Some(f) = &found {
        tracing::info!("phone setup: {} is debuggable at {}", f.instance, f.addr);
    }
    found.map(|f| f.addr).ok_or_else(|| {
        "Paired, but couldn't find the phone's debugging port on the network. Under \"Use a pairing code instead\", leave the code empty, type the IP address & Port shown at the top of the phone's Wireless debugging screen, and press Start.".into()
    })
}

fn pair_with(
    job: &SetupJob,
    key: &AdbKey,
    addr: SocketAddr,
    secret: &str,
) -> Result<String, String> {
    job.step(format!("Pairing with the phone at {}…", addr.ip()));
    let info = pair::pair(addr, secret, &key.pkcs8_der, &key.cert_der, &key.public_key_line)
        .map_err(|e| {
            if e.0.contains("wrong pairing code") {
                "Pairing failed - the code didn't match. The code changes every time the pairing screen opens; use the one showing now.".to_string()
            } else {
                format!("Pairing failed: {e}")
            }
        })?;
    job.step("Paired.");
    tracing::info!(
        "phone setup: paired, peer info type {} = {}",
        info.kind,
        info.data
    );
    Ok(info.data)
}

struct SetupExtras {
    server_url: String,
    tailscale_auth_key: String,
    enrollment_code: String,
}

/// Steps 3-6 on the phone. Returns whether the launcher took the enrollment details itself.
fn configure_phone(
    job: &SetupJob,
    addr: SocketAddr,
    key_path: &std::path::Path,
    launcher_apk: &std::path::Path,
    launcher_min_sdk: Option<i64>,
    extras: &SetupExtras,
) -> Result<bool, String> {
    job.step(format!("Connecting to {addr}…"));
    let device = ADBTcpDevice::new_with_custom_private_key(addr, key_path)
        .map_err(|e| format!("Couldn't connect to the phone: {e}"))?;
    let shell = |command: &str| -> Result<String, String> {
        let mut out = Vec::new();
        let mut err = Vec::new();
        device
            .shell_command(command, Some(&mut out), Some(&mut err))
            .map_err(|e| format!("the phone stopped answering: {e}"))?;
        out.extend_from_slice(&err);
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    };

    let model = shell("getprop ro.product.model")?;
    let release = shell("getprop ro.build.version.release")?;
    let sdk: i64 = shell("getprop ro.build.version.sdk")?.parse().unwrap_or(0);
    job.step(format!("Connected to {model} (Android {release})."));
    if let Some(min_sdk) = launcher_min_sdk
        && sdk < min_sdk
    {
        return Err(format!(
            "This phone has Android {release}, which is too old for Kids Launcher (it needs Android API level {min_sdk} or newer)."
        ));
    }

    let owners = shell("dpm list-owners")?;
    let already_owner = owners.contains(LAUNCHER_PACKAGE);
    if !already_owner && owners.contains("admin=") {
        return Err(format!(
            "Another app already manages this phone ({}). Factory reset the phone first.",
            owners.lines().last().unwrap_or_default().trim()
        ));
    }
    if !already_owner {
        let accounts = account_count(&shell("dumpsys account")?);
        if accounts > 0 {
            return Err(format!(
                "This phone has {accounts} account(s) signed in (usually Google). Android only lets an app take charge of a phone with no accounts on it: remove them under Settings → Passwords & accounts, or factory reset and skip signing in. You can sign in to Google again after setup."
            ));
        }
    }

    let size_mb = std::fs::metadata(launcher_apk)
        .map(|m| m.len() / 1_000_000)
        .unwrap_or(0);
    job.step(format!(
        "Installing Kids Launcher ({size_mb} MB)… If the phone asks \"Send app for a security check?\", tap Don't send."
    ));
    // Google Play Protect stops an adb install of an app it doesn't know with a "Send app for a
    // security check?" dialog and waits for an answer (seen on the onn tablet, Android 16).
    // Skip its check for adb installs just for this one - this server already reviewed the
    // release - and put the setting back right after, whatever happens.
    let previous = shell("settings get global verifier_verify_adb_installs")?;
    let _ = shell("settings put global verifier_verify_adb_installs 0");
    let installed = device.install(&launcher_apk, None);
    let _ = shell(&if previous.is_empty() || previous == "null" {
        "settings delete global verifier_verify_adb_installs".to_string()
    } else {
        format!(
            "settings put global verifier_verify_adb_installs {}",
            shell_quote(&previous)
        )
    });
    installed.map_err(|e| format!("Installing Kids Launcher failed: {e}"))?;

    if already_owner {
        job.step("Kids Launcher was already in charge of this phone.");
    } else {
        job.step("Putting Kids Launcher in charge of the phone…");
        let out = shell(&format!("dpm set-device-owner {ADMIN_COMPONENT}"))?;
        if !out.contains("Success") {
            return Err(format!(
                "Android refused to put Kids Launcher in charge: {}",
                out.lines().next().unwrap_or_default()
            ));
        }
    }

    job.step("Sending the server address and enrollment code to the launcher…");
    let out = shell(&format!(
        "am start -n {SETUP_ACTIVITY} --es server_url {} --es tailscale_auth_key {} --es enrollment_code {}",
        shell_quote(&extras.server_url),
        shell_quote(&extras.tailscale_auth_key),
        shell_quote(&extras.enrollment_code),
    ))?;
    let auto_enroll = !out.contains("Error");
    if !auto_enroll {
        tracing::info!("phone setup: launcher has no {SETUP_ACTIVITY}: {out}");
    }

    // Last, because turning wireless debugging off drops this connection.
    shell("settings put global development_settings_enabled 0")?;
    job.step("Turned off Developer options.");
    let _ = shell("settings put global adb_wifi_enabled 0");
    job.step("Turned off Wireless debugging.");
    Ok(auto_enroll)
}

/// `dumpsys account` starts with "Accounts: N" for the current user.
fn account_count(dumpsys: &str) -> u32 {
    dumpsys
        .lines()
        .find_map(|l| l.trim().strip_prefix("Accounts:"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0)
}

/// Single-quotes `value` for the phone's shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_accounts() {
        assert_eq!(
            account_count("User UserInfo{0:Owner:c13}:\n  Accounts: 0\n"),
            0
        );
        assert_eq!(
            account_count(
                "User UserInfo{0:Owner:c13}:\n  Accounts: 2\n    Account {name=a@gmail.com}"
            ),
            2
        );
    }

    #[test]
    fn quotes_for_the_shell() {
        assert_eq!(shell_quote("tskey-auth-abc"), "'tskey-auth-abc'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_addr("  ").unwrap(), None);
        assert_eq!(
            parse_addr("192.168.0.63:37899").unwrap(),
            Some("192.168.0.63:37899".parse().unwrap())
        );
        assert!(parse_addr("192.168.0.63").is_err());
    }
}
