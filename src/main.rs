mod adb;
mod apk;
mod box_api;
mod direct;
mod disk;
mod dns_engine;
mod handlers;
mod models;
mod play;
mod security;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::response::Redirect;
use axum::routing::{get, post};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous};
use std::str::FromStr;
use tower_http::services::ServeDir;
use tower_sessions::cookie::time::Duration as CookieDuration;
use tower_sessions::session_store::ExpiredDeletion;
use tower_sessions::{Expiry, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    /// The compiled blocklist every device's on-device filter resolves its own effective list
    /// from - see `dns_engine::CompiledBlocklist`'s doc comment. This server no longer runs a
    /// live DNS server itself (Phase E of the on-device-filtering migration retired it, see
    /// CLAUDE.md) - filtering happens entirely on-device now.
    pub dns_compiled: dns_engine::SharedCompiledBlocklist,
    /// Broadcasts a device id the instant a command is queued for it (see
    /// `handlers::locate::queue_command`) - lets `handlers::device_api::commands_stream`'s SSE
    /// connection wake a connected device immediately instead of waiting for its next 2-minute
    /// policy poll. A `send` with no active subscribers (device offline/asleep) is expected and
    /// harmless - that device just picks the command up on its next regular poll instead, same as
    /// before this existed.
    pub command_notify: tokio::sync::broadcast::Sender<i64>,
}

pub const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt::init();
    tracing::info!("Kids Device MDM {APP_VERSION} starting");

    // Rustls 0.23+ requires an explicit process-wide default crypto provider
    // before any TLS connection works - without this, the DNS filter's
    // upstream (DNS-over-TLS) forwarding silently fails with
    // NetError(NoConnections), no clearer error given. "ring" to match
    // hickory-resolver's "tls-ring" feature.
    #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum key exchange; fine here
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("failed to install default rustls crypto provider");

    // A backup restore requested on a Box happens now, before the database is opened
    handlers::backups::apply_pending_restore();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://data/kidphone.db".into());
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3100".into());

    std::fs::create_dir_all("data").expect("failed to create data directory");

    let connect_options = SqliteConnectOptions::from_str(&database_url)
        .expect("invalid DATABASE_URL")
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let db = SqlitePoolOptions::new()
        .connect_with(connect_options)
        .await
        .expect("failed to connect to database");

    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("failed to run migrations");

    security::bootstrap_admin(&db).await;

    let session_store = SqliteStore::new(db.clone());
    session_store
        .migrate()
        .await
        .expect("failed to run session store migrations");

    tokio::task::spawn(
        session_store
            .clone()
            .continuously_delete_expired(tokio::time::Duration::from_secs(60 * 60)),
    );

    let insecure_cookies = std::env::var("INSECURE_COOKIES")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    if insecure_cookies {
        tracing::warn!(
            "INSECURE_COOKIES is set - session cookies will be sent over plain HTTP. \
             This is for local LAN testing only and must never be set in production."
        );
    }

    let session_layer = SessionManagerLayer::new(session_store)
        .with_expiry(Expiry::OnInactivity(CookieDuration::days(30)))
        .with_secure(!insecure_cookies);

    let (command_notify, _) = tokio::sync::broadcast::channel(64);
    let state = AppState {
        db,
        dns_compiled: dns_engine::empty_compiled_blocklist(),
        command_notify,
    };
    dns_engine::compile_blocklist(&state, &state.dns_compiled).await;

    // Reachable without any session at all. /sw.js lives here too - a
    // service-worker fetch has no session cookie context the way a page
    // load does, so it can't sit behind require_full_auth.
    let public_routes = Router::new()
        .route(
            "/login",
            get(handlers::auth::login_form).post(handlers::auth::login),
        )
        .route(
            "/auth/verify-2fa",
            get(handlers::auth::verify_2fa_form).post(handlers::auth::verify_2fa),
        )
        .route("/sw.js", get(handlers::sw::serve_sw));

    // Reachable with a valid session, even mid-onboarding (forced password
    // change / mandatory 2FA setup) - these routes ARE the onboarding gate,
    // so they can't themselves require onboarding to be complete.
    let onboarding_routes = Router::new()
        .route(
            "/auth/change-password",
            get(handlers::auth::change_password_form).post(handlers::auth::change_password),
        )
        .route(
            "/auth/setup-2fa",
            get(handlers::auth::setup_2fa_form).post(handlers::auth::setup_2fa_verify),
        )
        .route("/logout", post(handlers::auth::logout))
        .layer(from_fn_with_state(state.clone(), security::require_session));

    let admin_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/devices") }))
        .route("/devices", get(handlers::devices::list_devices))
        .route("/limits", get(handlers::limits::show_limits))
        .route("/limits/schedules", post(handlers::limits::create_schedule))
        .route(
            "/limits/schedules/{sid}",
            post(handlers::limits::save_schedule),
        )
        .route(
            "/limits/schedules/{sid}/default",
            post(handlers::limits::make_default_schedule),
        )
        .route(
            "/limits/schedules/{sid}/delete",
            post(handlers::limits::delete_schedule),
        )
        .route("/limits/groups", post(handlers::limits::create_group))
        .route("/limits/groups/{gid}", post(handlers::limits::save_group))
        .route(
            "/limits/groups/{gid}/delete",
            post(handlers::limits::delete_group),
        )
        .route("/schedules", get(handlers::limits::redirect_to_limits))
        .route(
            "/devices/new",
            get(handlers::devices::new_device_form).post(handlers::devices::create_device),
        )
        .route(
            "/devices/{id}/provision",
            get(handlers::provisioning::provision_form),
        )
        .route("/devices/{id}/setup", get(handlers::phone_setup::show))
        .route(
            "/devices/{id}/setup/code",
            post(handlers::phone_setup::start_with_code),
        )
        .route(
            "/devices/{id}/setup/status",
            get(handlers::phone_setup::status),
        )
        .route(
            "/devices/{id}/allow-debugging",
            post(handlers::devices::set_allow_debugging),
        )
        .route("/devices/{id}", get(handlers::devices::view_device))
        .route(
            "/devices/{id}/install-status",
            get(handlers::devices::install_status),
        )
        .route(
            "/devices/{id}/policy",
            post(handlers::devices::update_policy),
        )
        .route(
            "/devices/{id}/lock-override",
            post(handlers::devices::set_lock_override),
        )
        .route(
            "/devices/{id}/vpn-bypass",
            post(handlers::devices::set_vpn_bypass),
        )
        .route(
            "/devices/{id}/messenger",
            get(handlers::messenger::show_messenger).post(handlers::messenger::save_messenger),
        )
        .route(
            "/devices/{id}/app-groups",
            get(handlers::limits::redirect_to_groups),
        )
        .route(
            "/devices/{id}/app-groups/{gid}/override",
            post(handlers::app_groups::set_group_override),
        )
        .route(
            "/devices/{id}/regenerate-code",
            post(handlers::devices::regenerate_code),
        )
        .route(
            "/devices/{id}/delete",
            post(handlers::devices::delete_device),
        )
        .route("/devices/locate", get(handlers::locate::show_locate))
        .route(
            "/devices/{id}/locations.json",
            get(handlers::locate::locations_json),
        )
        .route("/devices/{id}/command/ring", post(handlers::locate::ring))
        .route(
            "/devices/{id}/command/stop-ring",
            post(handlers::locate::stop_ring),
        )
        .route("/devices/{id}/command/lock", post(handlers::locate::lock))
        .route("/devices/{id}/command/wipe", post(handlers::locate::wipe))
        .route("/apps", get(handlers::tracked_apps::list_apps))
        .route(
            "/apps/tracked/new",
            get(handlers::tracked_apps::new_tracked_app_form)
                .post(handlers::tracked_apps::create_tracked_app),
        )
        .route(
            "/apps/tracked/{id}",
            get(handlers::tracked_apps::view_tracked_app),
        )
        .route(
            "/apps/tracked/{id}/edit",
            post(handlers::tracked_apps::update_tracked_app),
        )
        .route(
            "/apps/tracked/{id}/upload",
            post(handlers::tracked_apps::upload_tracked_app_release).layer(DefaultBodyLimit::max(
                (handlers::tracked_apps::MAX_UPLOAD_GB * 1024 * 1024 * 1024) as usize,
            )),
        )
        .route(
            "/apps/tracked/{id}/check",
            post(handlers::tracked_apps::check_now),
        )
        .route(
            "/apps/tracked/{id}/enabled",
            post(handlers::tracked_apps::set_enabled),
        )
        .route(
            "/apps/tracked/{id}/include-prereleases",
            post(handlers::tracked_apps::set_include_prereleases),
        )
        .route(
            "/apps/tracked/{id}/is-launcher",
            post(handlers::tracked_apps::set_is_launcher),
        )
        .route(
            "/apps/tracked/{id}/forget-package-name",
            post(handlers::tracked_apps::forget_package_name),
        )
        .route(
            "/apps/tracked/{id}/publish-pending",
            post(handlers::tracked_apps::publish_pending_release),
        )
        .route(
            "/apps/tracked/{id}/reject-pending",
            post(handlers::tracked_apps::reject_pending_release),
        )
        .route(
            "/apps/tracked/{id}/hold-days",
            post(handlers::tracked_apps::set_hold_days),
        )
        .route(
            "/apps/tracked/{id}/delete",
            post(handlers::tracked_apps::delete_tracked_app),
        )
        .route(
            "/devices/{id}/apps/toggle",
            post(handlers::devices::toggle_app),
        )
        .route("/dns", get(handlers::dns_filter::show_dns_filter))
        .route("/dns/upstream", post(handlers::dns_filter::set_upstream))
        .route(
            "/dns/blocklists/new",
            post(handlers::dns_filter::create_blocklist),
        )
        .route(
            "/dns/blocklists/{id}/toggle",
            post(handlers::dns_filter::toggle_blocklist),
        )
        .route(
            "/dns/blocklists/{id}/delete",
            post(handlers::dns_filter::delete_blocklist),
        )
        .route(
            "/dns/domains/new",
            post(handlers::dns_filter::create_custom_domain),
        )
        .route(
            "/dns/domains/{id}/delete",
            post(handlers::dns_filter::delete_custom_domain),
        )
        .route(
            "/dns/devices/{device_id}/blocklists/{blocklist_id}/override",
            post(handlers::dns_filter::set_device_blocklist_override),
        )
        .route("/dns/log", get(handlers::dns_filter::show_dns_log))
        .route(
            "/devices/{id}/journal",
            get(handlers::journal::show_journal),
        )
        .route(
            "/devices/{id}/journal/{thread_id}",
            get(handlers::journal::show_conversation),
        )
        .route(
            "/devices/{id}/journal/delete",
            post(handlers::journal::delete_conversations),
        )
        .route(
            "/devices/{id}/journal/{thread_id}/delete",
            post(handlers::journal::delete_messages),
        )
        .route(
            "/devices/{id}/journal/media/{remote_id}",
            get(handlers::journal::download_media),
        )
        .route(
            "/devices/{id}/browser-history",
            get(handlers::browser_history::show_history),
        )
        .route("/settings", get(handlers::settings::settings_hub))
        .route(
            "/settings/google-play",
            get(handlers::google_play::show_settings),
        )
        .route(
            "/settings/google-play/phone-signin",
            post(handlers::google_play::start_phone_signin),
        )
        .route(
            "/settings/google-play/cancel-signin",
            post(handlers::google_play::cancel_phone_signin),
        )
        .route(
            "/settings/google-play/manual-signin",
            post(handlers::google_play::manual_signin),
        )
        .route(
            "/settings/google-play/test",
            post(handlers::google_play::test_connection),
        )
        .route(
            "/settings/google-play/sign-out",
            post(handlers::google_play::sign_out),
        )
        .route(
            "/apps/play/new",
            get(handlers::google_play::add_form).post(handlers::google_play::add_app),
        )
        .route(
            "/settings/provisioning",
            get(handlers::settings::provisioning_settings_form)
                .post(handlers::settings::update_provisioning_settings),
        )
        .route("/backups", get(handlers::backups::list_backups))
        .route("/backups/create", post(handlers::backups::create_backup))
        .route(
            "/backups/upload",
            post(handlers::backups::upload_backup).layer(DefaultBodyLimit::max(200 * 1024 * 1024)),
        )
        .route(
            "/backups/{filename}/download",
            get(handlers::backups::download_backup),
        )
        .route(
            "/backups/{filename}/delete",
            post(handlers::backups::delete_backup),
        )
        .route(
            "/backups/{filename}/restore",
            post(handlers::backups::restore_backup),
        )
        .route(
            "/backups/schedule",
            post(handlers::backups::save_backup_schedule),
        )
        .route(
            "/backups/format-drive",
            post(handlers::backups::format_drive),
        )
        .route("/updates", get(handlers::updates::show_updates_page))
        .route("/updates/check", post(handlers::updates::check))
        .route("/updates/system", post(handlers::updates::install_system))
        .route("/updates/app", post(handlers::updates::update_app))
        .route(
            "/updates/tailscale",
            post(handlers::updates::update_tailscale),
        )
        .route("/updates/restart", post(handlers::updates::restart_box))
        .route("/security", get(handlers::admin::security_log))
        .route("/security/unban/{ip}", post(handlers::admin::unban_ip))
        .route("/account", get(handlers::auth::account_page))
        .route(
            "/account/password",
            post(handlers::auth::update_account_password),
        )
        .route("/account/reset-2fa", post(handlers::auth::reset_totp))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_full_auth,
        ));

    // Device-facing API. Enrollment is unauthenticated (the enrollment code
    // itself is the one-shot credential); policy/status require the bearer
    // token issued at enrollment.
    let device_public_routes =
        Router::new().route("/api/devices/enroll", post(handlers::device_api::enroll));

    let device_authed_routes = Router::new()
        .route("/api/devices/policy", get(handlers::device_api::policy))
        .route("/api/devices/status", post(handlers::device_api::status))
        .route(
            "/api/devices/play-signin",
            post(handlers::device_api::play_signin),
        )
        .route(
            "/api/devices/locked-report",
            post(handlers::device_api::locked_report),
        )
        .route(
            "/api/devices/command-result",
            post(handlers::device_api::command_result),
        )
        .route(
            "/api/devices/commands/stream",
            get(handlers::device_api::commands_stream),
        )
        .route(
            "/api/devices/apps",
            get(handlers::device_api::tracked_app_updates),
        )
        .route(
            "/api/devices/apps/{id}/download",
            get(handlers::device_api::tracked_app_download),
        )
        .route(
            "/api/devices/apps/{id}/split/{index}",
            get(handlers::device_api::tracked_app_split_download),
        )
        .route(
            "/api/devices/apps/{id}/direct",
            get(handlers::device_api::tracked_app_direct),
        )
        .route(
            "/api/devices/apps/progress",
            post(handlers::device_api::install_progress),
        )
        .route(
            "/api/devices/dns-blocklist",
            get(handlers::device_api::dns_blocklist),
        )
        .route(
            "/api/devices/dns-events",
            post(handlers::device_api::dns_events),
        )
        .route(
            "/api/devices/journal",
            post(handlers::device_api::journal_upload),
        )
        .route(
            "/api/devices/journal/media/{remote_id}",
            post(handlers::device_api::journal_media_upload)
                .layer(DefaultBodyLimit::max(200 * 1024 * 1024)),
        )
        .route(
            "/api/devices/browser-history",
            post(handlers::device_api::browser_history_upload),
        )
        .layer(from_fn_with_state(
            state.clone(),
            security::require_device_token,
        ));

    tokio::task::spawn(handlers::backups::run_scheduled_backups(state.clone()));
    tokio::task::spawn(handlers::backups::run_live_mirror(state.clone()));
    tokio::task::spawn(handlers::tracked_apps::run_scheduled_tracked_app_sync(
        state.clone(),
    ));
    tokio::task::spawn(handlers::dns_filter::run_blocklist_refresh(state.clone()));
    tokio::task::spawn(handlers::dns_filter::run_dns_event_pruning(state.clone()));
    tokio::task::spawn(handlers::locate::run_location_pruning(state.clone()));

    let app = Router::new()
        .merge(public_routes)
        .merge(onboarding_routes)
        .merge(admin_routes)
        .merge(device_public_routes)
        .merge(device_authed_routes)
        .nest_service("/static", ServeDir::new("static"))
        .with_state(state)
        .layer(session_layer);

    tracing::info!("listening on {bind_addr}");
    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}
