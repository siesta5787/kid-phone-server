//! The device's Messenger page (`/devices/{id}/messenger`) - Kids MDM IM's parental controls,
//! set from here. See migrations/0030_messenger_settings.sql.
//!
//! The settings travel in the policy reply as `im_config` ([im_config_for]); the launcher
//! (v0.59.0+) hands them to the messenger as Android managed configuration, which only a Device
//! Owner can set. "Last change wins": the messenger applies everything here each time this page
//! is saved (the revision goes up), and a change made on the phone afterwards stays until the next
//! save. Settings left on "Set on the phone" are never touched. The parental PIN isn't on this
//! page - the launcher passes on this device's offline override PIN as the messenger's PIN.

use askama::Template;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::models::{Device, DevicePolicy, ImConfigPolicy, ImContact};
use crate::security::CurrentAdmin;

/// Most approved contacts accepted - far more than a kid's list should ever need.
const MAX_CONTACTS: usize = 200;
const MAX_LABEL_CHARS: usize = 60;
const MAX_URL_CHARS: usize = 300;

/// Characters a phone number may be typed with.
fn is_phone_char(c: char) -> bool {
    c.is_ascii_digit() || "+()-. ".contains(c)
}

/// Reads the approved-contacts box: one person per line, a phone number or Signal username first,
/// then an optional name ("+1 555 123 4567 Mom", "grandpa.42 Grandpa"). Blank lines and lines
/// starting with `#` are skipped. Returns the contacts (duplicates dropped) or one message per
/// line that couldn't be read.
pub fn parse_contacts(text: &str) -> Result<Vec<ImContact>, Vec<String>> {
    let mut contacts: Vec<ImContact> = Vec::new();
    let mut errors = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (address, rest) = if line.starts_with('+')
            || line.starts_with(|c: char| c.is_ascii_digit())
        {
            let end = line.find(|c: char| !is_phone_char(c)).unwrap_or(line.len());
            let digits: String = line[..end].chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() < 7 || digits.len() > 15 {
                errors.push(format!(
                    "Line {}: \"{line}\" doesn't look like a full phone number - include the country code, like +1 555 123 4567.",
                    index + 1
                ));
                continue;
            }
            let plus = if line.starts_with('+') { "+" } else { "" };
            (format!("{plus}{digits}"), &line[end..])
        } else {
            let end = line.find(char::is_whitespace).unwrap_or(line.len());
            let username = line[..end].trim_start_matches('@').trim_end_matches(',');
            // Signal usernames are a nickname, a dot, and at least two digits ("name.42").
            let valid = username.rsplit_once('.').is_some_and(|(nick, num)| {
                !nick.is_empty() && num.len() >= 2 && num.chars().all(|c| c.is_ascii_digit())
            });
            if !valid {
                errors.push(format!(
                    "Line {}: \"{line}\" doesn't start with a phone number or a Signal username (like name.42).",
                    index + 1
                ));
                continue;
            }
            (username.to_lowercase(), &line[end..])
        };
        let label: String = rest
            .trim_start_matches(|c: char| c.is_whitespace() || ",:-–".contains(c))
            .trim()
            .chars()
            .take(MAX_LABEL_CHARS)
            .collect();
        if !contacts.iter().any(|c| c.address == address) {
            contacts.push(ImContact { address, label });
        }
    }
    if contacts.len() > MAX_CONTACTS {
        errors.push(format!("At most {MAX_CONTACTS} people."));
    }
    if errors.is_empty() {
        Ok(contacts)
    } else {
        Err(errors)
    }
}

/// What the phone gets in its policy reply - None until the Messenger page has been saved once.
pub fn im_config_for(policy: &DevicePolicy) -> Option<ImConfigPolicy> {
    if policy.im_settings_revision <= 0 {
        return None;
    }
    Some(ImConfigPolicy {
        revision: policy.im_settings_revision,
        block_voice_calls: policy.im_block_voice_calls,
        block_video_calls: policy.im_block_video_calls,
        approved_contacts_only: policy.im_approved_contacts_only,
        // Already checked when saved; a line that somehow fails now just isn't sent.
        approved_contacts: policy
            .im_approved_contacts
            .as_deref()
            .map(|text| parse_contacts(text).unwrap_or_default())
            .unwrap_or_default(),
        mollysocket_url: policy
            .im_mollysocket_url
            .clone()
            .filter(|url| !url.trim().is_empty()),
    })
}

/// One of the three-way choices: "phone" (leave alone), "on", "off".
fn choice_value(setting: Option<bool>) -> &'static str {
    match setting {
        None => "phone",
        Some(true) => "on",
        Some(false) => "off",
    }
}

fn parse_choice(value: &str) -> Option<bool> {
    match value {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

#[derive(Template)]
#[template(path = "device_messenger.html")]
struct MessengerTemplate {
    title: String,
    device: Device,
    block_voice_calls: &'static str,
    block_video_calls: &'static str,
    approved_contacts_only: &'static str,
    approved_contacts: String,
    mollysocket_url: String,
    pin_configured: bool,
    saved_before: bool,
    saved: bool,
    errors: Vec<String>,
}

async fn load(state: &AppState, id: i64) -> Option<(Device, DevicePolicy)> {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    let policy =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
    Some((device, policy))
}

#[derive(Deserialize)]
pub struct ShowQuery {
    #[serde(default)]
    saved: Option<String>,
}

pub async fn show_messenger(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    axum::extract::Query(query): axum::extract::Query<ShowQuery>,
) -> Response {
    let Some((device, policy)) = load(&state, id).await else {
        return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
    };
    render(MessengerTemplate {
        title: format!("{} - Messenger", device.name),
        block_voice_calls: choice_value(policy.im_block_voice_calls),
        block_video_calls: choice_value(policy.im_block_video_calls),
        approved_contacts_only: choice_value(policy.im_approved_contacts_only),
        approved_contacts: policy.im_approved_contacts.clone().unwrap_or_default(),
        mollysocket_url: policy.im_mollysocket_url.clone().unwrap_or_default(),
        pin_configured: policy.override_pin_hash.is_some(),
        saved_before: policy.im_settings_revision > 0,
        saved: query.saved.is_some(),
        errors: Vec::new(),
        device,
    })
}

fn render(template: MessengerTemplate) -> Response {
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("messenger page failed to render: {e}");
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Page failed to render",
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct MessengerForm {
    #[serde(default)]
    block_voice_calls: String,
    #[serde(default)]
    block_video_calls: String,
    #[serde(default)]
    approved_contacts_only: String,
    #[serde(default)]
    approved_contacts: String,
    #[serde(default)]
    mollysocket_url: String,
}

pub async fn save_messenger(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<MessengerForm>,
) -> Response {
    let Some((device, policy)) = load(&state, id).await else {
        return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
    };

    let mut errors = match parse_contacts(&form.approved_contacts) {
        Ok(_) => Vec::new(),
        Err(errors) => errors,
    };
    let url = form
        .mollysocket_url
        .trim()
        .trim_end_matches('/')
        .to_string();
    if !url.is_empty()
        && (!(url.starts_with("https://") || url.starts_with("http://"))
            || url.len() > MAX_URL_CHARS
            || url.contains(char::is_whitespace))
    {
        errors.push(
            "The MollySocket address should be a full web address, like https://pi.example.ts.net:8443."
                .to_string(),
        );
    }

    if !errors.is_empty() {
        return render(MessengerTemplate {
            title: format!("{} - Messenger", device.name),
            block_voice_calls: choice_value(parse_choice(&form.block_voice_calls)),
            block_video_calls: choice_value(parse_choice(&form.block_video_calls)),
            approved_contacts_only: choice_value(parse_choice(&form.approved_contacts_only)),
            approved_contacts: form.approved_contacts,
            mollysocket_url: form.mollysocket_url,
            pin_configured: policy.override_pin_hash.is_some(),
            saved_before: policy.im_settings_revision > 0,
            saved: false,
            errors,
            device,
        });
    }

    let contacts = form.approved_contacts.trim();
    sqlx::query(
        "UPDATE device_policy SET im_block_voice_calls = ?, im_block_video_calls = ?, \
         im_approved_contacts_only = ?, im_approved_contacts = ?, im_mollysocket_url = ?, \
         im_settings_revision = im_settings_revision + 1, updated_at = datetime('now') \
         WHERE device_id = ?",
    )
    .bind(parse_choice(&form.block_voice_calls))
    .bind(parse_choice(&form.block_video_calls))
    .bind(parse_choice(&form.approved_contacts_only))
    .bind((!contacts.is_empty()).then_some(contacts))
    .bind((!url.is_empty()).then_some(url))
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}/messenger?saved=1")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(address: &str, label: &str) -> ImContact {
        ImContact {
            address: address.to_string(),
            label: label.to_string(),
        }
    }

    #[test]
    fn reads_numbers_and_usernames() {
        let text = "+1 (555) 123-4567 Mom\n\n# grandparents\n@Grandpa.42, Grandpa\n15551234568\n";
        assert_eq!(
            parse_contacts(text).unwrap(),
            vec![
                contact("+15551234567", "Mom"),
                contact("grandpa.42", "Grandpa"),
                contact("15551234568", ""),
            ]
        );
    }

    #[test]
    fn drops_duplicates() {
        let text = "+15551234567 Mom\n+1 555 123 4567 Mum";
        assert_eq!(
            parse_contacts(text).unwrap(),
            vec![contact("+15551234567", "Mom")]
        );
    }

    #[test]
    fn reports_bad_lines() {
        let errors = parse_contacts("Mom +15551234567\n555 12\nok.12").unwrap_err();
        assert_eq!(errors.len(), 2);
        assert!(errors[0].starts_with("Line 1:"));
        assert!(errors[1].starts_with("Line 2:"));
    }

    #[test]
    fn nothing_sent_before_first_save() {
        assert!(im_config_for(&DevicePolicy::default()).is_none());
        let policy = DevicePolicy {
            im_settings_revision: 3,
            im_block_video_calls: Some(true),
            im_approved_contacts: Some("+15551234567 Mom".to_string()),
            im_mollysocket_url: Some(" ".to_string()),
            ..Default::default()
        };
        let config = im_config_for(&policy).unwrap();
        assert_eq!(config.revision, 3);
        assert_eq!(config.block_voice_calls, None);
        assert_eq!(config.block_video_calls, Some(true));
        assert_eq!(
            config.approved_contacts,
            vec![contact("+15551234567", "Mom")]
        );
        assert_eq!(config.mollysocket_url, None);
    }
}
