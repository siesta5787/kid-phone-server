//! App groups as they apply to one phone - see migrations/0032_limits.sql. A group's rules are
//! shared and edited on the Limits page (`handlers::limits`); each phone counts its own time and
//! has its own Pause/Allow, which is what this module reads and sets.
//!
//! The phone does all the enforcing and time counting against its own clock (kids-launcher-mdm's
//! `AppGroups.kt`), so it keeps working offline - this module only shows the phone's last report
//! and stores the parent's Pause/Allow.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::handlers::devices::remaining_label;
use crate::models::{AppGroup, DeviceStatus, now_epoch_ms};
use crate::security::CurrentAdmin;

/// Longest Pause/Allow accepted from the form - anything longer should use "until I change it".
const MAX_OVERRIDE_MINUTES: i64 = 7 * 24 * 60;

/// The groups this phone is in, each with this phone's own Pause/Allow and usage report.
pub async fn groups_for_device(state: &AppState, device_id: i64) -> Vec<AppGroup> {
    sqlx::query_as::<_, AppGroup>(
        "SELECT g.id, d.device_id, g.name, g.packages_json, g.daily_limit_minutes, \
         g.allowed_start_minutes, g.allowed_end_minutes, d.override_mode, d.override_until_ms, \
         d.used_minutes, d.usage_day, d.blocked_reason, d.usage_reported_at, g.created_at \
         FROM app_groups g JOIN app_group_devices d ON d.group_id = g.id \
         WHERE d.device_id = ? ORDER BY g.name COLLATE NOCASE, g.id",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
}

/// "45 min", "1 h", "1 h 30 min".
pub fn duration_label(minutes: i64) -> String {
    let (h, m) = (minutes / 60, minutes % 60);
    match (h, m) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// "3:00 PM" for a minutes-since-midnight value.
pub fn clock_label(minutes: i64) -> String {
    let (h, m) = (minutes / 60 % 24, minutes % 60);
    let suffix = if h < 12 { "AM" } else { "PM" };
    let h12 = match h % 12 {
        0 => 12,
        h => h,
    };
    format!("{h12}:{m:02} {suffix}")
}

/// The allowed-hours window as text, or None when there isn't one (any time). Same "null or
/// start == end means no restriction" rule as the phone.
pub fn hours_label(start: Option<i64>, end: Option<i64>) -> Option<String> {
    match (start, end) {
        (Some(s), Some(e)) if s != e => Some(format!("{} to {}", clock_label(s), clock_label(e))),
        _ => None,
    }
}

/// One group's line on the device page - see `device_detail.html`.
pub struct AppGroupSummary {
    pub id: i64,
    pub name: String,
    /// e.g. "3 apps · 1 h a day · 3:00 PM to 8:00 PM".
    pub rules_label: String,
    /// e.g. "35 min of 1 h used today" - empty when there's nothing to show yet.
    pub usage_label: String,
    /// e.g. "Available", "Paused by you for another 45 min", "Blocked - time's up for today".
    pub status_label: String,
    /// The group's apps can't be opened right now.
    pub blocked: bool,
    /// A parent's Pause/Allow is in effect - the page offers "Back to rules".
    pub has_override: bool,
}

/// Builds the device page's group lines. `today` is the server's local date (YYYY-MM-DD) - the
/// phone reports usage against its own date, so a report from an earlier day is labelled with
/// that day instead of passing for today's.
pub fn summaries(groups: &[AppGroup], now_ms: i64, today: &str) -> Vec<AppGroupSummary> {
    groups
        .iter()
        .map(|g| {
            let app_count = g.packages().len();
            let plural = if app_count == 1 { "" } else { "s" };
            let mut rules = vec![format!("{app_count} app{plural}")];
            if let Some(limit) = g.daily_limit_minutes {
                rules.push(format!("{} a day", duration_label(limit)));
            }
            if let Some(hours) = hours_label(g.allowed_start_minutes, g.allowed_end_minutes) {
                rules.push(hours);
            }
            if rules.len() == 1 {
                rules.push("no limit or hours set".to_string());
            }

            let usage_label = match (g.used_minutes, g.usage_day.as_deref()) {
                (Some(used), Some(day)) if day == today => {
                    let used = duration_label(used);
                    match g.daily_limit_minutes {
                        Some(limit) => format!("{used} of {} used today", duration_label(limit)),
                        None => format!("{used} used today"),
                    }
                }
                (Some(used), Some(day)) => {
                    format!("{} used on {day} (last report)", duration_label(used))
                }
                _ => String::new(),
            };

            let until_text = |until: Option<i64>| match until {
                Some(u) => remaining_label(u, now_ms),
                None => "until you change it".to_string(),
            };
            let active_override = g.active_override(now_ms);
            let (status_label, blocked) = match active_override {
                Some(("pause", until)) => (format!("Paused by you {}", until_text(until)), true),
                Some((_, until)) => (format!("Allowed by you {}", until_text(until)), false),
                // No parent override - go by what the phone last reported. A "PAUSED" report with
                // no override left means one just ended and the phone hasn't re-reported yet.
                None => match g.blocked_reason.as_deref() {
                    Some("OUTSIDE_HOURS") => ("Blocked - outside allowed hours".to_string(), true),
                    Some("TIME_UP") => ("Blocked - time's up for today".to_string(), true),
                    _ if g.usage_reported_at.is_none() => {
                        ("Waiting for the phone to pick this up".to_string(), false)
                    }
                    _ => ("Available".to_string(), false),
                },
            };

            AppGroupSummary {
                id: g.id,
                name: g.name.clone(),
                rules_label: rules.join(" · "),
                usage_label,
                status_label,
                blocked,
                has_override: active_override.is_some(),
            }
        })
        .collect()
}

const NOTE_OLD_LAUNCHER: &str = "This phone's launcher is too old for app groups - they'll \
    start working after its next update.";

const NOTE_NO_USAGE_ACCESS: &str = "This phone can't count app time yet, so daily limits don't \
    apply. On the phone, open the launcher's Settings and tap \"App time tracking\". Allowed hours \
    and Pause work without it.";

/// A warning for the device page/manage page when app groups can't fully work on this phone, or
/// an empty string when they can.
pub fn usage_note(groups: &[AppGroup], latest_status: Option<&DeviceStatus>) -> String {
    if groups.is_empty() {
        return String::new();
    }
    match latest_status.map(|s| s.usage_access_granted) {
        Some(None) => NOTE_OLD_LAUNCHER.to_string(),
        Some(Some(false)) if groups.iter().any(|g| g.daily_limit_minutes.is_some()) => {
            NOTE_NO_USAGE_ACCESS.to_string()
        }
        _ => String::new(),
    }
}

#[derive(Deserialize)]
pub struct GroupOverrideForm {
    /// `pause`, `allow`, or `rules` (clear the override and follow the group's rules again).
    action: String,
    /// Blank = until the parent changes it.
    #[serde(default)]
    duration_minutes: String,
    /// `limits` when sent from the Limits page, so the redirect goes back there.
    #[serde(default)]
    back: String,
}

/// One phone's "Pause" / "Allow" / "Back to rules" for one group - on the device page's Limits
/// card and next to each phone on the Limits page. Pause blocks the
/// group's apps regardless of its limit and hours; Allow lets them be used regardless (e.g. extra
/// time once today's limit is used up). Same delivery as the screen-time "Lock now": an SSE nudge,
/// then the phone checks the end time against its own clock.
pub async fn set_group_override(
    State(state): State<AppState>,
    Path((id, gid)): Path<(i64, i64)>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<GroupOverrideForm>,
) -> impl IntoResponse {
    let back = if form.back == "limits" {
        Redirect::to(&format!("/limits#group-{gid}"))
    } else {
        Redirect::to(&format!("/devices/{id}#limits"))
    };
    let (mode, until_ms) = match form.action.as_str() {
        "pause" | "allow" => {
            let until_ms = form
                .duration_minutes
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|m| (1..=MAX_OVERRIDE_MINUTES).contains(m))
                .map(|m| now_epoch_ms() + m * 60_000);
            (Some(form.action.as_str()), until_ms)
        }
        "rules" => (None, None),
        _ => return back,
    };

    sqlx::query(
        "UPDATE app_group_devices SET override_mode = ?, override_until_ms = ? \
         WHERE group_id = ? AND device_id = ?",
    )
    .bind(mode)
    .bind(until_ms)
    .bind(gid)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);
    back
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(limit: Option<i64>, start: Option<i64>, end: Option<i64>) -> AppGroup {
        AppGroup {
            id: 1,
            name: "Streaming".to_string(),
            packages_json: r#"["a","b"]"#.to_string(),
            daily_limit_minutes: limit,
            allowed_start_minutes: start,
            allowed_end_minutes: end,
            ..Default::default()
        }
    }

    #[test]
    fn labels() {
        assert_eq!(duration_label(45), "45 min");
        assert_eq!(duration_label(60), "1 h");
        assert_eq!(duration_label(90), "1 h 30 min");
        assert_eq!(clock_label(0), "12:00 AM");
        assert_eq!(clock_label(15 * 60 + 5), "3:05 PM");
        assert_eq!(hours_label(Some(60), Some(60)), None);
        assert_eq!(hours_label(None, Some(60)), None);
    }

    #[test]
    fn summary_shows_rules_usage_and_status() {
        let mut g = group(Some(60), Some(15 * 60), Some(20 * 60));
        g.used_minutes = Some(35);
        g.usage_day = Some("2026-11-16".to_string());
        g.usage_reported_at = Some("2026-11-16 15:40:00".to_string());
        let s = &summaries(&[g], 0, "2026-11-16")[0];
        assert_eq!(s.rules_label, "2 apps · 1 h a day · 3:00 PM to 8:00 PM");
        assert_eq!(s.usage_label, "35 min of 1 h used today");
        assert_eq!(s.status_label, "Available");
        assert!(!s.blocked && !s.has_override);
    }

    #[test]
    fn summary_labels_an_old_report_with_its_day() {
        let mut g = group(None, None, None);
        g.used_minutes = Some(10);
        g.usage_day = Some("2026-11-15".to_string());
        let s = &summaries(&[g], 0, "2026-11-16")[0];
        assert_eq!(s.rules_label, "2 apps · no limit or hours set");
        assert_eq!(s.usage_label, "10 min used on 2026-11-15 (last report)");
    }

    #[test]
    fn parent_override_beats_the_phones_report() {
        let mut g = group(Some(60), None, None);
        g.blocked_reason = Some("TIME_UP".to_string());
        g.usage_reported_at = Some("x".to_string());
        assert!(summaries(std::slice::from_ref(&g), 0, "d")[0].blocked);

        g.override_mode = Some("allow".to_string());
        g.override_until_ms = Some(30 * 60_000);
        let s = &summaries(std::slice::from_ref(&g), 0, "d")[0];
        assert!(!s.blocked && s.has_override);
        assert_eq!(s.status_label, "Allowed by you for another 30 min");

        g.override_mode = Some("pause".to_string());
        g.override_until_ms = None;
        let s = &summaries(std::slice::from_ref(&g), 0, "d")[0];
        assert!(s.blocked);
        assert_eq!(s.status_label, "Paused by you until you change it");
    }
}
