//! Find My Device admin UI: a device picker + map (see `templates/device_locate.html`,
//! Leaflet against public OSM tiles) plus Ring/Lock/Wipe. Commands are queued
//! into `device_commands` and picked up by the device on its next regular
//! policy fetch (see `handlers::device_api::policy`) - no push mechanism,
//! same 2-minute-polling tradeoff as the rest of this project.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Json, Redirect};
use axum::{Extension, Form};
use std::collections::HashMap;
use std::time::Duration;

use crate::AppState;
use crate::models::{Device, DeviceCommand, DeviceLocation};
use crate::security::{self, CurrentAdmin};

#[derive(Template)]
#[template(path = "device_locate.html")]
struct LocateTemplate {
    title: String,
    devices: Vec<Device>,
    selected: Option<Device>,
    /// Same id as `selected.id`, but as a plain `i64` (0 = none selected) so
    /// the dropdown's `<option>` loop can compare without nested `if let`.
    selected_id: i64,
    commands: Vec<DeviceCommand>,
    wipe_error: Option<String>,
}

async fn render_locate_page(
    state: &AppState,
    selected_id: Option<i64>,
    wipe_error: Option<String>,
) -> Html<String> {
    let devices = sqlx::query_as::<_, Device>("SELECT * FROM devices ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let selected = selected_id.and_then(|id| devices.iter().find(|d| d.id == id).cloned());

    let commands = if let Some(ref dev) = selected {
        sqlx::query_as::<_, DeviceCommand>(
            "SELECT * FROM device_commands WHERE device_id = ? \
             ORDER BY requested_at DESC LIMIT 20",
        )
        .bind(dev.id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let selected_id = selected.as_ref().map(|d| d.id).unwrap_or(0);

    Html(
        LocateTemplate {
            title: "Find My Device".to_string(),
            devices,
            selected,
            selected_id,
            commands,
            wipe_error,
        }
        .render()
        .unwrap(),
    )
}

pub async fn show_locate(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let selected_id = params.get("device").and_then(|s| s.parse::<i64>().ok());
    render_locate_page(&state, selected_id, None).await
}

/// One point of the map's trail - only what the map draws.
#[derive(serde::Serialize)]
struct TrailPoint {
    latitude: f64,
    longitude: f64,
    captured_at: String,
}

/// Points closer than this to the previous one add nothing visible to the line.
const TRAIL_MIN_STEP_METERS: f64 = 25.0;
/// Rough fixes (cell towers / Wi-Fi only) draw long straight jumps across the map.
const TRAIL_MAX_ACCURACY_METERS: f64 = 500.0;

/// Straight-line distance between two coordinates, in meters (haversine).
fn distance_meters(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (lat1, lat2) = (a.0.to_radians(), b.0.to_radians());
    let dlat = lat2 - lat1;
    let dlon = (b.1 - a.1).to_radians();
    let h = (dlat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * h.sqrt().asin()
}

/// The phone reports its location with every check-in (every few minutes, kept 30 days), so the
/// raw history runs to thousands of points, most of them the phone sitting still. Sends only the
/// points where it moved, skipping rough fixes - always ending with the latest report, which the
/// map marks as "Last seen".
fn thin_trail(points: Vec<DeviceLocation>) -> Vec<TrailPoint> {
    let total = points.len();
    let mut trail: Vec<TrailPoint> = Vec::new();
    for (i, p) in points.into_iter().enumerate() {
        let is_last = i + 1 == total;
        let rough = p
            .accuracy_meters
            .is_some_and(|a| a > TRAIL_MAX_ACCURACY_METERS);
        let moved = trail.last().is_none_or(|prev| {
            distance_meters((prev.latitude, prev.longitude), (p.latitude, p.longitude))
                >= TRAIL_MIN_STEP_METERS
        });
        if is_last || (!rough && moved) {
            trail.push(TrailPoint {
                latitude: p.latitude,
                longitude: p.longitude,
                captured_at: p.captured_at,
            });
        }
    }
    trail
}

pub async fn locations_json(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let locations = sqlx::query_as::<_, DeviceLocation>(
        "SELECT * FROM device_locations WHERE device_id = ? ORDER BY captured_at ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Json(thin_trail(locations))
}

/// Deletes any not-yet-delivered command for this device before inserting the
/// new one - "your last action wins", and doubles as a way to cancel a
/// queued-but-not-yet-delivered wipe by queuing something else before it
/// lands. Once a command is delivered it's no longer touched by this.
/// Broadcasts on `command_notify` afterwards so a connected device's SSE
/// listener (see `device_api::commands_stream`) wakes it immediately instead
/// of waiting for its next 2-minute poll - a `send` with no subscribers
/// (device offline/asleep) is expected and harmless, it just falls back to
/// that regular poll.
async fn queue_command(state: &AppState, device_id: i64, command: &str) {
    sqlx::query("DELETE FROM device_commands WHERE device_id = ? AND delivered_at IS NULL")
        .bind(device_id)
        .execute(&state.db)
        .await
        .ok();
    sqlx::query("INSERT INTO device_commands (device_id, command) VALUES (?, ?)")
        .bind(device_id)
        .bind(command)
        .execute(&state.db)
        .await
        .ok();

    let _ = state.command_notify.send(device_id);
}

pub async fn ring(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    queue_command(&state, id, "ring").await;
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("ring"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}"))
}

pub async fn stop_ring(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    queue_command(&state, id, "stop_ring").await;
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("stop_ring"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}"))
}

pub async fn lock(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    queue_command(&state, id, "lock").await;
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("lock"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}"))
}

/// Gated the same way backup restore/delete already are in this project
/// (`templates/backups.html`) - the admin must type the device's exact name
/// before this actually queues anything. Wipe is irreversible and the device
/// can never acknowledge it (it's gone), so this confirmation is the only
/// safety net there is.
pub async fn wipe(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(device) = device else {
        return Redirect::to("/devices/locate").into_response();
    };

    let confirm = form.get("confirm_name").map(|s| s.trim()).unwrap_or("");
    if confirm != device.name {
        return render_locate_page(
            &state,
            Some(id),
            Some("That didn't match the device name - nothing was wiped.".to_string()),
        )
        .await
        .into_response();
    }

    queue_command(&state, id, "wipe").await;
    security::record_security_event(
        &state.db,
        "device_wipe_queued",
        Some(&admin.username),
        None,
        Some(&device.name),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}")).into_response()
}

/// Keeps the location trail bounded - same shape as the other scheduled
/// background loops in this project (`handlers::backups::run_scheduled_backups`,
/// `handlers::tracked_apps::run_scheduled_tracked_app_sync`).
pub async fn run_location_pruning(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(60 * 60 * 24));
    loop {
        interval.tick().await;
        sqlx::query("DELETE FROM device_locations WHERE received_at < datetime('now', '-30 days')")
            .execute(&state.db)
            .await
            .ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(lat: f64, lon: f64, accuracy: Option<f64>) -> DeviceLocation {
        DeviceLocation {
            id: 0,
            device_id: 1,
            latitude: lat,
            longitude: lon,
            accuracy_meters: accuracy,
            captured_at: String::new(),
            received_at: String::new(),
        }
    }

    #[test]
    fn distance_is_about_right() {
        // 0.001 degrees of latitude is about 111 m.
        let d = distance_meters((28.0, -82.0), (28.001, -82.0));
        assert!((d - 111.2).abs() < 1.0, "{d}");
    }

    #[test]
    fn thinning_drops_standing_still_and_rough_fixes_but_keeps_the_last() {
        let points = vec![
            loc(28.0, -82.0, Some(10.0)),
            loc(28.00001, -82.0, Some(10.0)), // ~1 m - standing still
            loc(28.1, -82.1, Some(2000.0)),   // rough fix
            loc(28.001, -82.0, Some(10.0)),   // moved ~111 m
            loc(28.001, -82.0, Some(3000.0)), // last report: kept even though rough
        ];
        let trail = thin_trail(points);
        let lats: Vec<f64> = trail.iter().map(|p| p.latitude).collect();
        assert_eq!(lats, vec![28.0, 28.001, 28.001]);
        assert!(thin_trail(Vec::new()).is_empty());
    }
}
