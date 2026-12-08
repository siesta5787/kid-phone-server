//! The Limits page (`/limits`, v0.31.0): schedules and app groups are created once and then
//! shared by any number of phones - see migrations/0032_limits.sql.
//!
//! - **Schedules**: each phone follows exactly one - the one in `device_policy.schedule_id`, or
//!   the default schedule when that's NULL (new phones, phones taken off another schedule, phones
//!   whose schedule was deleted). Ticking a phone on a schedule's card moves it there; unticking
//!   sends it back to the default.
//! - **App groups**: a group's rules (apps, daily limit, allowed hours) are shared, but each phone
//!   counts its own time and has its own Pause/Allow (`app_group_devices`). An app may end up in
//!   two groups on one phone; the phone then blocks it whenever either group does.
//!
//! The phone-facing API is unchanged: `device_api::policy` still sends one resolved schedule
//! ([schedule_for]) and the phone's groups (`app_groups::groups_for_device`).

use std::collections::{BTreeMap, HashSet};

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::handlers::app_groups::{self, AppGroupSummary, duration_label, hours_label};
use crate::models::{Device, DevicePolicy, DeviceStatus, InstalledApp, Schedule, now_epoch_ms};
use crate::security::CurrentAdmin;

/// Longest schedule / group name accepted - it has to fit on one line.
const MAX_NAME_CHARS: usize = 40;

/// Daily-limit choices offered for a group, in minutes.
const LIMIT_CHOICES: [i64; 9] = [15, 30, 45, 60, 90, 120, 180, 240, 360];

/// HTML `<input type="time">` gives/expects "HH:MM" - these convert to/from the minutes-since-
/// midnight representation the schema and the phone's own schedule logic use.
pub(crate) fn minutes_to_time_input(minutes: Option<i64>) -> String {
    match minutes {
        Some(m) => format!("{:02}:{:02}", m / 60, m % 60),
        None => String::new(),
    }
}

pub(crate) fn time_input_to_minutes(value: &str) -> Option<i64> {
    let (h, m) = value.split_once(':')?;
    let minutes = h.parse::<i64>().ok()? * 60 + m.parse::<i64>().ok()?;
    (0..24 * 60).contains(&minutes).then_some(minutes)
}

fn clean_name(raw: &str) -> Option<String> {
    let name: String = raw.trim().chars().take(MAX_NAME_CHARS).collect();
    (!name.is_empty()).then_some(name)
}

/// The schedule a phone follows: `schedule_id`'s, or the default one. Never fails - with no
/// schedule rows at all (can't happen after the migration) it's an empty, unrestricted schedule.
pub async fn schedule_for(state: &AppState, schedule_id: Option<i64>) -> Schedule {
    if let Some(id) = schedule_id {
        if let Ok(Some(s)) = sqlx::query_as::<_, Schedule>("SELECT * FROM schedules WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
        {
            return s;
        }
    }
    sqlx::query_as::<_, Schedule>("SELECT * FROM schedules ORDER BY is_default DESC, id LIMIT 1")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Wakes every phone so it re-fetches its policy now - schedule and group changes can affect any
/// number of phones, and there are only ever a handful.
async fn nudge_all(state: &AppState) {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM devices")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    for id in ids {
        let _ = state.command_notify.send(id);
    }
}

/// Repeated form fields (`devices`, `packages`) need the raw body - axum's `Form` can't collect
/// them (see the matching gotcha in CLAUDE.md).
struct RawForm {
    fields: BTreeMap<String, String>,
    devices: Vec<i64>,
    packages: Vec<String>,
}

fn parse_raw_form(body: &Bytes) -> RawForm {
    let mut form = RawForm {
        fields: BTreeMap::new(),
        devices: Vec::new(),
        packages: Vec::new(),
    };
    for (key, value) in form_urlencoded::parse(body) {
        match &*key {
            "devices" => {
                if let Ok(id) = value.trim().parse::<i64>() {
                    if !form.devices.contains(&id) {
                        form.devices.push(id);
                    }
                }
            }
            "packages" => {
                let package = value.trim().to_string();
                if !package.is_empty() && !form.packages.contains(&package) {
                    form.packages.push(package);
                }
            }
            _ => {
                form.fields.insert(key.into_owned(), value.into_owned());
            }
        }
    }
    form
}

impl RawForm {
    fn get(&self, key: &str) -> &str {
        self.fields.get(key).map(String::as_str).unwrap_or_default()
    }
}

/// "Weekdays 7:00 AM to 9:00 PM · Bedtime 9:30 PM to 7:00 AM · 2 phones".
fn schedule_summary(s: &Schedule, phone_count: usize) -> String {
    format!("{} · {}", schedule_hours(s), plural(phone_count, "phone"))
}

/// "Weekdays 7:00 AM to 9:00 PM · Bedtime 9:30 PM to 7:00 AM", or "No time limits".
pub fn schedule_hours(s: &Schedule) -> String {
    let mut parts = Vec::new();
    for (label, start, end) in [
        ("Weekdays", s.weekday_start_minutes, s.weekday_end_minutes),
        ("Weekends", s.weekend_start_minutes, s.weekend_end_minutes),
        ("Bedtime", s.bedtime_start_minutes, s.bedtime_end_minutes),
    ] {
        if let Some(hours) = hours_label(start, end) {
            parts.push(format!("{label} {hours}"));
        }
    }
    if parts.is_empty() {
        parts.push("No time limits".to_string());
    }
    parts.join(" · ")
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

// ---------------------------------------------------------------------------------------------
// The page

struct PhoneChoice {
    id: i64,
    name: String,
    checked: bool,
}

struct ScheduleCard {
    id: i64,
    name: String,
    is_default: bool,
    weekday_start: String,
    weekday_end: String,
    weekend_start: String,
    weekend_end: String,
    bedtime_start: String,
    bedtime_end: String,
    /// Checkboxes for a non-default schedule.
    phones: Vec<PhoneChoice>,
    /// For the default schedule: who follows it (every phone not on another schedule).
    default_phone_names: String,
    /// The collapsed row's one-liner, e.g. "Weekdays 7:00 AM to 9:00 PM · 2 phones".
    summary: String,
}

struct AppChoice {
    package_name: String,
    label: String,
    checked: bool,
}

struct LimitChoice {
    minutes: i64,
    label: String,
    selected: bool,
}

/// One phone on a group's card: its checkbox, and when it's in the group, its own usage, status
/// and Pause/Allow.
struct GroupPhone {
    id: i64,
    name: String,
    attached: bool,
    summary: Option<AppGroupSummary>,
    note: String,
}

struct GroupCard {
    id: i64,
    name: String,
    no_limit: bool,
    limit_choices: Vec<LimitChoice>,
    allowed_start: String,
    allowed_end: String,
    apps: Vec<AppChoice>,
    phones: Vec<GroupPhone>,
    /// The collapsed row's one-liner, e.g. "1 h a day · 3 apps · Ava, Ben".
    summary: String,
}

#[derive(Template)]
#[template(path = "limits.html")]
struct LimitsTemplate {
    title: String,
    schedules: Vec<ScheduleCard>,
    groups: Vec<GroupCard>,
    has_phones: bool,
}

pub async fn show_limits(State(state): State<AppState>) -> impl IntoResponse {
    let devices = sqlx::query_as::<_, Device>("SELECT * FROM devices ORDER BY name COLLATE NOCASE")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    let policies: Vec<DevicePolicy> = sqlx::query_as("SELECT * FROM device_policy")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    let schedule_of = |device_id: i64| {
        policies
            .iter()
            .find(|p| p.device_id == device_id)
            .and_then(|p| p.schedule_id)
    };

    let schedules: Vec<Schedule> =
        sqlx::query_as("SELECT * FROM schedules ORDER BY is_default DESC, name COLLATE NOCASE, id")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    let known_schedule_ids: HashSet<i64> = schedules.iter().map(|s| s.id).collect();
    // A phone follows the default when its schedule_id is NULL or (defensively) points nowhere.
    let follows = |device_id: i64, schedule: &Schedule| match schedule_of(device_id) {
        Some(id) if known_schedule_ids.contains(&id) => id == schedule.id,
        _ => schedule.is_default,
    };

    let schedule_cards = schedules
        .iter()
        .map(|s| ScheduleCard {
            id: s.id,
            name: s.name.clone(),
            is_default: s.is_default,
            weekday_start: minutes_to_time_input(s.weekday_start_minutes),
            weekday_end: minutes_to_time_input(s.weekday_end_minutes),
            weekend_start: minutes_to_time_input(s.weekend_start_minutes),
            weekend_end: minutes_to_time_input(s.weekend_end_minutes),
            bedtime_start: minutes_to_time_input(s.bedtime_start_minutes),
            bedtime_end: minutes_to_time_input(s.bedtime_end_minutes),
            phones: devices
                .iter()
                .map(|d| PhoneChoice {
                    id: d.id,
                    name: d.name.clone(),
                    checked: follows(d.id, s),
                })
                .collect(),
            default_phone_names: devices
                .iter()
                .filter(|d| follows(d.id, s))
                .map(|d| d.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            summary: schedule_summary(s, devices.iter().filter(|d| follows(d.id, s)).count()),
        })
        .collect();

    // Apps to offer in a group: every app any phone reports, that its phone allows (a disallowed
    // app is hidden anyway), plus whatever a group already holds.
    let mut offered: BTreeMap<String, (String, String)> = BTreeMap::new(); // package -> (sort key, label)
    let mut latest_status: BTreeMap<i64, DeviceStatus> = BTreeMap::new();
    for d in &devices {
        let status = sqlx::query_as::<_, DeviceStatus>(
            "SELECT * FROM device_status WHERE device_id = ? ORDER BY reported_at DESC LIMIT 1",
        )
        .bind(d.id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        let allowed: Option<HashSet<String>> = policies
            .iter()
            .find(|p| p.device_id == d.id)
            .and_then(|p| p.allowlist_json.as_deref())
            .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
            .filter(|l| !l.is_empty())
            .map(|l| l.into_iter().collect());
        let apps: Vec<InstalledApp> = status
            .as_ref()
            .and_then(|s| s.installed_apps_json.as_deref())
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default();
        for a in apps {
            if a.installed
                && allowed
                    .as_ref()
                    .is_none_or(|al| al.contains(&a.package_name))
            {
                offered
                    .entry(a.package_name.clone())
                    .or_insert_with(|| (a.label.to_lowercase(), a.label.clone()));
            }
        }
        if let Some(s) = status {
            latest_status.insert(d.id, s);
        }
    }

    #[derive(sqlx::FromRow)]
    struct GroupRow {
        id: i64,
        name: String,
        packages_json: String,
        daily_limit_minutes: Option<i64>,
        allowed_start_minutes: Option<i64>,
        allowed_end_minutes: Option<i64>,
    }
    let groups: Vec<GroupRow> = sqlx::query_as(
        "SELECT id, name, packages_json, daily_limit_minutes, allowed_start_minutes, \
         allowed_end_minutes FROM app_groups ORDER BY name COLLATE NOCASE, id",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let now_ms = now_epoch_ms();
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let mut group_cards = Vec::new();
    for g in groups {
        let in_group: Vec<String> = serde_json::from_str(&g.packages_json).unwrap_or_default();
        let mut apps: Vec<(String, AppChoice)> = offered
            .iter()
            .map(|(package, (key, label))| {
                (
                    key.clone(),
                    AppChoice {
                        package_name: package.clone(),
                        label: label.clone(),
                        checked: in_group.contains(package),
                    },
                )
            })
            .collect();
        // Keep a package that's in the group but no longer offered visible, so it can be unticked.
        for package in &in_group {
            if !offered.contains_key(package) {
                apps.push((
                    package.to_lowercase(),
                    AppChoice {
                        package_name: package.clone(),
                        label: format!("{package} (not on any phone right now)"),
                        checked: true,
                    },
                ));
            }
        }
        apps.sort_by(|a, b| a.0.cmp(&b.0));

        let mut limits: Vec<i64> = LIMIT_CHOICES.to_vec();
        if let Some(current) = g.daily_limit_minutes {
            if !limits.contains(&current) {
                limits.push(current);
                limits.sort_unstable();
            }
        }

        let mut phones = Vec::new();
        for d in &devices {
            let row = app_groups::groups_for_device(&state, d.id)
                .await
                .into_iter()
                .find(|row| row.id == g.id);
            let (summary, note) = match &row {
                Some(r) => (
                    app_groups::summaries(std::slice::from_ref(r), now_ms, &today)
                        .into_iter()
                        .next(),
                    app_groups::usage_note(std::slice::from_ref(r), latest_status.get(&d.id)),
                ),
                None => (None, String::new()),
            };
            phones.push(GroupPhone {
                id: d.id,
                name: d.name.clone(),
                attached: row.is_some(),
                summary,
                note,
            });
        }

        let mut summary = vec![match g.daily_limit_minutes {
            Some(m) => format!("{} a day", duration_label(m)),
            None => "No daily limit".to_string(),
        }];
        if let Some(hours) = hours_label(g.allowed_start_minutes, g.allowed_end_minutes) {
            summary.push(hours);
        }
        summary.push(plural(in_group.len(), "app"));
        let attached: Vec<&str> = phones
            .iter()
            .filter(|p| p.attached)
            .map(|p| p.name.as_str())
            .collect();
        summary.push(if attached.is_empty() {
            "No phones".to_string()
        } else {
            attached.join(", ")
        });

        group_cards.push(GroupCard {
            summary: summary.join(" · "),
            id: g.id,
            name: g.name,
            no_limit: g.daily_limit_minutes.is_none(),
            limit_choices: limits
                .into_iter()
                .map(|m| LimitChoice {
                    minutes: m,
                    label: duration_label(m),
                    selected: g.daily_limit_minutes == Some(m),
                })
                .collect(),
            allowed_start: minutes_to_time_input(g.allowed_start_minutes),
            allowed_end: minutes_to_time_input(g.allowed_end_minutes),
            apps: apps.into_iter().map(|(_, a)| a).collect(),
            phones,
        });
    }

    Html(
        LimitsTemplate {
            title: "Limits".to_string(),
            has_phones: !devices.is_empty(),
            schedules: schedule_cards,
            groups: group_cards,
        }
        .render()
        .unwrap(),
    )
}

// ---------------------------------------------------------------------------------------------
// Schedules

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

pub async fn create_schedule(
    State(state): State<AppState>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<NameForm>,
) -> impl IntoResponse {
    let Some(name) = clean_name(&form.name) else {
        return Redirect::to("/limits#schedules");
    };
    let id: Option<i64> =
        sqlx::query_scalar("INSERT INTO schedules (name) VALUES (?) RETURNING id")
            .bind(&name)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    match id {
        Some(id) => Redirect::to(&format!("/limits#schedule-{id}")),
        None => Redirect::to("/limits#schedules"),
    }
}

/// Saves a schedule card: name, hours, and (for a non-default schedule) which phones follow it.
pub async fn save_schedule(
    State(state): State<AppState>,
    Path(sid): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    body: Bytes,
) -> impl IntoResponse {
    let back = Redirect::to(&format!("/limits#schedule-{sid}"));
    let form = parse_raw_form(&body);
    let Some(name) = clean_name(form.get("name")) else {
        return back;
    };
    let is_default: Option<bool> =
        sqlx::query_scalar("SELECT is_default FROM schedules WHERE id = ?")
            .bind(sid)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some(is_default) = is_default else {
        return Redirect::to("/limits");
    };

    sqlx::query(
        "UPDATE schedules SET name = ?, weekday_start_minutes = ?, weekday_end_minutes = ?, \
         weekend_start_minutes = ?, weekend_end_minutes = ?, bedtime_start_minutes = ?, \
         bedtime_end_minutes = ? WHERE id = ?",
    )
    .bind(&name)
    .bind(time_input_to_minutes(form.get("weekday_start")))
    .bind(time_input_to_minutes(form.get("weekday_end")))
    .bind(time_input_to_minutes(form.get("weekend_start")))
    .bind(time_input_to_minutes(form.get("weekend_end")))
    .bind(time_input_to_minutes(form.get("bedtime_start")))
    .bind(time_input_to_minutes(form.get("bedtime_end")))
    .bind(sid)
    .execute(&state.db)
    .await
    .ok();

    // The default schedule's phones are "everyone not on another schedule" - nothing to tick.
    if !is_default {
        sqlx::query("UPDATE device_policy SET schedule_id = NULL WHERE schedule_id = ?")
            .bind(sid)
            .execute(&state.db)
            .await
            .ok();
        for device_id in &form.devices {
            sqlx::query("UPDATE device_policy SET schedule_id = ? WHERE device_id = ?")
                .bind(sid)
                .bind(device_id)
                .execute(&state.db)
                .await
                .ok();
        }
    }

    nudge_all(&state).await;
    back
}

/// Makes this the default schedule - every phone not on another schedule follows it from now on.
pub async fn make_default_schedule(
    State(state): State<AppState>,
    Path(sid): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM schedules WHERE id = ?")
        .bind(sid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    if exists.is_some() {
        sqlx::query("UPDATE schedules SET is_default = (id = ?)")
            .bind(sid)
            .execute(&state.db)
            .await
            .ok();
        // Phones explicitly on it now just follow it as the default.
        sqlx::query("UPDATE device_policy SET schedule_id = NULL WHERE schedule_id = ?")
            .bind(sid)
            .execute(&state.db)
            .await
            .ok();
        nudge_all(&state).await;
    }
    Redirect::to(&format!("/limits#schedule-{sid}"))
}

/// Deletes a schedule (never the default); its phones go back to the default schedule
/// (`ON DELETE SET NULL`).
pub async fn delete_schedule(
    State(state): State<AppState>,
    Path(sid): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM schedules WHERE id = ? AND is_default = 0")
        .bind(sid)
        .execute(&state.db)
        .await
        .ok();
    nudge_all(&state).await;
    Redirect::to("/limits#schedules")
}

// ---------------------------------------------------------------------------------------------
// App groups

pub async fn create_group(
    State(state): State<AppState>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<NameForm>,
) -> impl IntoResponse {
    let Some(name) = clean_name(&form.name) else {
        return Redirect::to("/limits#groups");
    };
    let id: Option<i64> =
        sqlx::query_scalar("INSERT INTO app_groups (name) VALUES (?) RETURNING id")
            .bind(&name)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    match id {
        Some(id) => Redirect::to(&format!("/limits#group-{id}")),
        None => Redirect::to("/limits#groups"),
    }
}

/// Saves a group card: name, daily limit, allowed hours, apps, and which phones it applies to.
/// A phone taken out of the group loses its Pause/Allow and usage report for it; a phone added
/// starts fresh.
pub async fn save_group(
    State(state): State<AppState>,
    Path(gid): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    body: Bytes,
) -> impl IntoResponse {
    let back = Redirect::to(&format!("/limits#group-{gid}"));
    let form = parse_raw_form(&body);
    let Some(name) = clean_name(form.get("name")) else {
        return back;
    };
    let daily_limit_minutes = form
        .get("daily_limit_minutes")
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|m| (1..=24 * 60).contains(m));
    let (allowed_start, allowed_end) = match (
        time_input_to_minutes(form.get("allowed_start")),
        time_input_to_minutes(form.get("allowed_end")),
    ) {
        (Some(s), Some(e)) if s != e => (Some(s), Some(e)),
        _ => (None, None),
    };
    let Ok(packages_json) = serde_json::to_string(&form.packages) else {
        return back;
    };

    let updated = sqlx::query(
        "UPDATE app_groups SET name = ?, packages_json = ?, daily_limit_minutes = ?, \
         allowed_start_minutes = ?, allowed_end_minutes = ? WHERE id = ?",
    )
    .bind(&name)
    .bind(&packages_json)
    .bind(daily_limit_minutes)
    .bind(allowed_start)
    .bind(allowed_end)
    .bind(gid)
    .execute(&state.db)
    .await
    .map(|r| r.rows_affected() > 0)
    .unwrap_or(false);
    if !updated {
        return Redirect::to("/limits");
    }

    let current: Vec<i64> =
        sqlx::query_scalar("SELECT device_id FROM app_group_devices WHERE group_id = ?")
            .bind(gid)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    for device_id in current.iter().filter(|d| !form.devices.contains(d)) {
        sqlx::query("DELETE FROM app_group_devices WHERE group_id = ? AND device_id = ?")
            .bind(gid)
            .bind(device_id)
            .execute(&state.db)
            .await
            .ok();
    }
    for device_id in form.devices.iter().filter(|d| !current.contains(d)) {
        sqlx::query("INSERT OR IGNORE INTO app_group_devices (group_id, device_id) VALUES (?, ?)")
            .bind(gid)
            .bind(device_id)
            .execute(&state.db)
            .await
            .ok();
    }

    nudge_all(&state).await;
    back
}

pub async fn delete_group(
    State(state): State<AppState>,
    Path(gid): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM app_groups WHERE id = ?")
        .bind(gid)
        .execute(&state.db)
        .await
        .ok();
    nudge_all(&state).await;
    Redirect::to("/limits#groups")
}

/// Old links: `/schedules`, `/schedules?device=…` and `/devices/{id}/app-groups` now all live on
/// the Limits page.
pub async fn redirect_to_limits() -> impl IntoResponse {
    Redirect::to("/limits")
}

pub async fn redirect_to_groups() -> impl IntoResponse {
    Redirect::to("/limits#groups")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_inputs_round_trip() {
        assert_eq!(time_input_to_minutes("07:30"), Some(450));
        assert_eq!(time_input_to_minutes(""), None);
        assert_eq!(time_input_to_minutes("25:00"), None);
        assert_eq!(minutes_to_time_input(Some(450)), "07:30");
        assert_eq!(minutes_to_time_input(None), "");
    }

    #[test]
    fn schedule_one_liner() {
        let s = Schedule {
            weekday_start_minutes: Some(7 * 60),
            weekday_end_minutes: Some(21 * 60),
            bedtime_start_minutes: Some(21 * 60 + 30),
            bedtime_end_minutes: Some(7 * 60),
            ..Default::default()
        };
        assert_eq!(
            schedule_summary(&s, 2),
            "Weekdays 7:00 AM to 9:00 PM · Bedtime 9:30 PM to 7:00 AM · 2 phones"
        );
        assert_eq!(
            schedule_summary(&Schedule::default(), 1),
            "No time limits · 1 phone"
        );
    }

    #[test]
    fn raw_form_collects_repeated_fields() {
        let body = Bytes::from_static(
            b"name=School+nights&devices=2&devices=5&devices=2&packages=a.b&packages=&weekday_start=07%3A00",
        );
        let form = parse_raw_form(&body);
        assert_eq!(form.get("name"), "School nights");
        assert_eq!(form.get("weekday_start"), "07:00");
        assert_eq!(form.devices, vec![2, 5]);
        assert_eq!(form.packages, vec!["a.b".to_string()]);
    }
}
