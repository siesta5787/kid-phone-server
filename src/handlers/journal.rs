//! Admin viewer for the conversation journal pulled from kids-mdm-im - see
//! migrations/0015_device_journal.sql and `handlers::device_api::journal_upload`. A
//! device-detail sub-page (linked from `device_detail.html`) rather than its own bottom-nav
//! tab - not every device runs kids-mdm-im, and this is "what's on this specific phone," the
//! same category as the Apps-to-install card, not a fleet-wide view like DNS/Filters.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect};
use std::collections::HashMap;

use crate::AppState;
use crate::models::{Device, DeviceJournalEntry, JournalThreadSummary};

/// Messages shown per page of a conversation - the newest ones; "Load earlier messages" pages back.
const PAGE_SIZE: i64 = 200;

#[derive(Template)]
#[template(path = "device_journal.html")]
struct ConversationListTemplate {
    title: String,
    device: Device,
    threads: Vec<JournalThreadSummary>,
}

/// One message in a conversation, plus what the page needs to draw it.
struct ConversationEntry {
    entry: DeviceJournalEntry,
    /// Sender's name above an incoming message - only in a group conversation.
    sender: Option<String>,
}

#[derive(Template)]
#[template(path = "device_conversation.html")]
struct ConversationTemplate {
    title: String,
    device: Device,
    thread_id: i64,
    name: String,
    entries: Vec<ConversationEntry>,
    /// `before` cursor for "Load earlier messages", None when this page reaches the start.
    earlier: Option<String>,
    /// Showing an older page - offer a way back to the newest messages.
    paged: bool,
}

async fn find_device(state: &AppState, id: i64) -> Option<Device> {
    sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
}

/// The conversation list, most recently active first - like a texting app's home screen.
/// (`?thread_id=` from older links goes straight to that conversation.)
pub async fn show_journal(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Some(thread_id) = params.get("thread_id").and_then(|s| s.parse::<i64>().ok()) {
        return Redirect::to(&format!("/devices/{id}/journal/{thread_id}")).into_response();
    }
    let Some(device) = find_device(&state, id).await else {
        return (StatusCode::NOT_FOUND, "Device not found").into_response();
    };

    // One row per thread, its own most-recent entry, most-recently-active thread first -
    // SQLite's "bare column in an aggregate query picks the row from the MAX() group" behavior
    // (documented, not accidental - see https://sqlite.org/lang_select.html#bareagg) is exactly
    // what makes `display_name`/`entry_type`/`body` here line up with the same row `MAX(occurred_at)`
    // picked, without a second query per thread.
    let thread_rows: Vec<(i64, Option<String>, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT thread_id, display_name, entry_type, body, MAX(occurred_at) as last_occurred_at \
         FROM device_journal_entries WHERE device_id = ? \
         GROUP BY thread_id ORDER BY last_occurred_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let threads = thread_rows
        .into_iter()
        .map(
            |(thread_id, display_name, entry_type, body, last_occurred_at)| JournalThreadSummary {
                thread_id,
                display_name,
                preview: preview(&entry_type, body),
                last_occurred_at,
            },
        )
        .collect();

    Html(
        ConversationListTemplate {
            title: format!("{} - Conversations", device.name),
            device,
            threads,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

fn preview(entry_type: &str, body: Option<String>) -> String {
    match entry_type {
        "MESSAGE" => body.unwrap_or_default(),
        "MEDIA" => "\u{1F4CE} Photo/video".to_string(),
        "CALL" => "\u{1F4DE} Call".to_string(),
        _ => String::new(),
    }
}

/// `before` cursor: "<occurred_at>_<id>" of the oldest message already on screen.
fn parse_cursor(raw: &str) -> Option<(i64, i64)> {
    let (ts, id) = raw.split_once('_')?;
    Some((ts.parse().ok()?, id.parse().ok()?))
}

/// One conversation: its newest [PAGE_SIZE] messages (or the page before `?before=`), shown oldest
/// to newest so the page reads like a chat and opens scrolled to the bottom.
pub async fn show_conversation(
    State(state): State<AppState>,
    Path((id, thread_id)): Path<(i64, i64)>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let Some(device) = find_device(&state, id).await else {
        return (StatusCode::NOT_FOUND, "Device not found").into_response();
    };
    let cursor = params.get("before").and_then(|b| parse_cursor(b));

    // Newest first with one extra row to know whether there's anything earlier, then reversed.
    let mut rows: Vec<DeviceJournalEntry> = match cursor {
        Some((ts, entry_id)) => {
            sqlx::query_as(
                "SELECT * FROM device_journal_entries WHERE device_id = ? AND thread_id = ? \
                 AND (occurred_at < ? OR (occurred_at = ? AND id < ?)) \
                 ORDER BY occurred_at DESC, id DESC LIMIT ?",
            )
            .bind(id)
            .bind(thread_id)
            .bind(ts)
            .bind(ts)
            .bind(entry_id)
            .bind(PAGE_SIZE + 1)
            .fetch_all(&state.db)
            .await
        }
        None => {
            sqlx::query_as(
                "SELECT * FROM device_journal_entries WHERE device_id = ? AND thread_id = ? \
                 ORDER BY occurred_at DESC, id DESC LIMIT ?",
            )
            .bind(id)
            .bind(thread_id)
            .bind(PAGE_SIZE + 1)
            .fetch_all(&state.db)
            .await
        }
    }
    .unwrap_or_default();
    let has_earlier = rows.len() as i64 > PAGE_SIZE;
    rows.truncate(PAGE_SIZE as usize);
    rows.reverse();
    let earlier = if has_earlier {
        rows.first().map(|e| format!("{}_{}", e.occurred_at, e.id))
    } else {
        None
    };

    // The conversation's name and whether it's a group (more than one other person in it).
    let (name, people): (Option<String>, i64) = sqlx::query_as(
        "SELECT (SELECT display_name FROM device_journal_entries WHERE device_id = ?1 \
                 AND thread_id = ?2 ORDER BY occurred_at DESC LIMIT 1), \
                (SELECT COUNT(DISTINCT recipient_id) FROM device_journal_entries \
                 WHERE device_id = ?1 AND thread_id = ?2 AND direction = 'INCOMING')",
    )
    .bind(id)
    .bind(thread_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or((None, 0));
    let is_group = people > 1;

    let entries = rows
        .into_iter()
        .map(|entry| ConversationEntry {
            sender: (is_group && entry.direction.eq_ignore_ascii_case("INCOMING")).then(|| {
                entry
                    .display_name
                    .clone()
                    .unwrap_or_else(|| entry.recipient_id.clone())
            }),
            entry,
        })
        .collect();

    let name = name.unwrap_or_else(|| "Unknown contact".to_string());
    Html(
        ConversationTemplate {
            title: format!("{name} - {}", device.name),
            device,
            thread_id,
            name,
            entries,
            earlier,
            paged: cursor.is_some(),
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

/// Repeated `ids` fields from the press-and-hold "Delete" bar (raw parsing - axum's `Form` can't
/// collect repeated keys, see CLAUDE.md).
fn parse_ids(body: &Bytes) -> Vec<i64> {
    let mut ids = Vec::new();
    for (key, value) in form_urlencoded::parse(body) {
        if key == "ids" {
            if let Ok(id) = value.trim().parse::<i64>() {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

/// Deletes this phone's journal rows matching `filter` (an SQL condition on one bound id), keeping
/// their phone-side ids in `device_journal_deleted` so a re-sent batch can't restore them, then
/// removes their media files. Only affects this server - the phone keeps its own copy.
async fn delete_where(state: &AppState, device_id: i64, filter: &str, ids: &[i64]) {
    let mut media_paths: Vec<String> = Vec::new();
    let Ok(mut tx) = state.db.begin().await else {
        return;
    };
    for &key in ids {
        let paths: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT media_path FROM device_journal_entries \
             WHERE device_id = ? AND {filter} AND media_path IS NOT NULL"
        ))
        .bind(device_id)
        .bind(key)
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_default();
        media_paths.extend(paths);

        let tombstoned = sqlx::query(&format!(
            "INSERT OR IGNORE INTO device_journal_deleted (device_id, remote_id) \
             SELECT device_id, remote_id FROM device_journal_entries WHERE device_id = ? AND {filter}"
        ))
        .bind(device_id)
        .bind(key)
        .execute(&mut *tx)
        .await;
        let deleted = sqlx::query(&format!(
            "DELETE FROM device_journal_entries WHERE device_id = ? AND {filter}"
        ))
        .bind(device_id)
        .bind(key)
        .execute(&mut *tx)
        .await;
        if tombstoned.is_err() || deleted.is_err() {
            return; // dropping the transaction rolls it back
        }
    }
    if tx.commit().await.is_err() {
        return;
    }
    for path in media_paths {
        let _ = tokio::fs::remove_file(&path).await;
    }
}

/// "Delete" on the conversation list: whole conversations (`ids` = thread ids).
pub async fn delete_conversations(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    body: Bytes,
) -> impl IntoResponse {
    let threads = parse_ids(&body);
    delete_where(&state, id, "thread_id = ?", &threads).await;
    Redirect::to(&format!("/devices/{id}/journal"))
}

/// "Delete" inside a conversation: individual messages (`ids` = entry ids). Back to the
/// conversation, or to the list once nothing is left in it.
pub async fn delete_messages(
    State(state): State<AppState>,
    Path((id, thread_id)): Path<(i64, i64)>,
    body: Bytes,
) -> impl IntoResponse {
    let entries = parse_ids(&body);
    // thread_id is an i64 from the path, so formatting it into the SQL is safe.
    let filter = format!("thread_id = {thread_id} AND id = ?");
    delete_where(&state, id, &filter, &entries).await;
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM device_journal_entries WHERE device_id = ? AND thread_id = ?",
    )
    .bind(id)
    .bind(thread_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    if left == 0 {
        Redirect::to(&format!("/devices/{id}/journal"))
    } else {
        Redirect::to(&format!("/devices/{id}/journal/{thread_id}"))
    }
}

/// Serves one media file - gated behind the same admin-session auth as every other route in
/// `admin_routes` (see main.rs), unlike the device-facing bearer-token API. `entry.id` isn't part
/// of the URL (just `remote_id`, scoped to `device_id`) since that's what the admin page's links
/// already have on hand from the same `device_journal_entries` row.
pub async fn download_media(
    State(state): State<AppState>,
    Path((id, remote_id)): Path<(i64, i64)>,
) -> impl IntoResponse {
    let entry = sqlx::query_as::<_, DeviceJournalEntry>(
        "SELECT * FROM device_journal_entries WHERE device_id = ? AND remote_id = ?",
    )
    .bind(id)
    .bind(remote_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let Some(entry) = entry else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(media_path) = entry.media_path else {
        return StatusCode::NOT_FOUND.into_response();
    };

    match tokio::fs::read(&media_path).await {
        Ok(bytes) => {
            let content_type = entry
                .media_content_type
                .unwrap_or_else(|| "application/octet-stream".to_string());
            ([(header::CONTENT_TYPE, content_type)], bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips() {
        assert_eq!(
            parse_cursor("1733500000000_42"),
            Some((1_733_500_000_000, 42))
        );
        assert_eq!(parse_cursor("nope"), None);
        assert_eq!(parse_cursor("1_x"), None);
    }
}
