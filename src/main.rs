mod auth;
mod config_api;
mod db;
mod email;
mod error;
mod oauth;
mod shares;
mod ui;
mod users;

use axum::{
    extract::DefaultBodyLimit,
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, patch, post},
    Router,
};
use db::now_ms;
use sqlx::SqlitePool;
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tower_http::{
    compression::CompressionLayer,
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub data_dir: PathBuf,
    pub images_dir: PathBuf,
}

async fn spa_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html(ui::INDEX_HTML),
    )
}

async fn cleanup_loop(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    loop {
        interval.tick().await;
        let now = now_ms();

        if let Ok(expired) = sqlx::query_as::<_, (String,)>(
            r#"SELECT "id" FROM "Share" WHERE "expiration" > 0 AND "expiration" < ?"#,
        )
        .bind(now)
        .fetch_all(&state.pool)
        .await
        {
            for (sid,) in expired {
                let _ = sqlx::query(r#"DELETE FROM "Share" WHERE "id" = ?"#)
                    .bind(&sid)
                    .execute(&state.pool)
                    .await;
                let _ = tokio::fs::remove_dir_all(
                    state.data_dir.join("uploads").join("shares").join(&sid),
                )
                .await;
                tracing::info!("Cleaned expired share {sid}");
            }
        }

        let _ = sqlx::query(r#"DELETE FROM "RefreshToken" WHERE "expiresAt" < ?"#)
            .bind(now)
            .execute(&state.pool)
            .await;
        let _ = sqlx::query(r#"DELETE FROM "LoginToken" WHERE "expiresAt" < ?"#)
            .bind(now)
            .execute(&state.pool)
            .await;
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pingvin_rs=info,tower_http=warn".into()),
        )
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3000);
    let data_dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "/data".into()));
    let images_dir =
        PathBuf::from(std::env::var("IMAGES_DIR").unwrap_or_else(|_| "/images".into()));

    let db_path = data_dir.join("pingvin-share.db");
    let pool = db::init_pool(&db_path)
        .await
        .expect("Failed to initialize SQLite database");

    let _ = tokio::fs::create_dir_all(data_dir.join("uploads").join("_temp")).await;
    let _ = tokio::fs::create_dir_all(data_dir.join("uploads").join("shares")).await;

    let state = AppState {
        pool,
        data_dir,
        images_dir: images_dir.clone(),
    };

    tokio::spawn(cleanup_loop(state.clone()));

    let api = Router::new()
        .route("/health", get(config_api::health))
        .route("/oauth/available", get(oauth::available))
        .route("/oauth/status", get(oauth::status))
        .route("/oauth/auth/{provider}", get(oauth::auth_redirect))
        .route("/oauth/callback/{provider}", get(oauth::callback))
        .route("/oauth/unlink/{provider}", post(oauth::unlink))
        // Auth
        .route("/auth/signIn", post(auth::sign_in))
        .route("/auth/signIn/totp", post(auth::sign_in_totp))
        .route("/auth/signUp", post(auth::sign_up))
        .route("/auth/token", post(auth::refresh_access_token))
        .route("/auth/signOut", post(auth::sign_out))
        .route("/auth/password", patch(auth::update_password))
        .route("/auth/resetPassword", post(auth::reset_password))
        .route(
            "/auth/resetPassword/{email}",
            post(auth::request_reset_password),
        )
        .route("/auth/totp/enable", post(auth::enable_totp))
        .route("/auth/totp/verify", post(auth::verify_totp))
        .route("/auth/totp/disable", post(auth::disable_totp))
        // Users
        .route(
            "/users/me",
            get(users::get_current_user)
                .patch(users::update_current_user)
                .delete(users::delete_current_user),
        )
        .route("/users", get(users::list_users).post(users::create_user))
        .route(
            "/users/{id}",
            patch(users::update_user).delete(users::delete_user),
        )
        // Configs & System
        .route("/configs", get(config_api::list_public))
        .route("/configs/admin", patch(config_api::update_many))
        .route("/configs/admin/logo", post(config_api::upload_logo))
        .route("/configs/admin/testEmail", post(config_api::test_email))
        .route("/configs/admin/{category}", get(config_api::get_by_category))
        .route("/system/stats", get(config_api::system_stats))
        // Shares
        .route(
            "/shares",
            get(shares::get_my_shares).post(shares::create_share),
        )
        .route("/shares/all", get(shares::get_all_shares))
        .route(
            "/shares/isShareIdAvailable/{id}",
            get(shares::is_share_id_available),
        )
        .route(
            "/shares/{id}",
            get(shares::get_share).delete(shares::delete_share),
        )
        .route("/shares/{id}/from-owner", get(shares::get_share_from_owner))
        .route("/shares/{id}/metaData", get(shares::get_share_metadata))
        .route("/shares/{id}/token", post(shares::get_share_token))
        .route(
            "/shares/{id}/complete",
            post(shares::complete_share).delete(shares::revert_complete),
        )
        .route(
            "/shares/{id}/files",
            post(shares::upload_file_chunk).layer(DefaultBodyLimit::disable()),
        )
        .route("/shares/{id}/files/zip", get(shares::download_zip))
        .route(
            "/shares/{id}/files/{fileId}",
            get(shares::download_file).delete(shares::delete_file),
        )
        // Reverse Shares
        .route(
            "/reverseShares",
            get(shares::get_reverse_shares).post(shares::create_reverse_share),
        )
        .route(
            "/reverseShares/{id}",
            get(shares::get_reverse_share_by_token).delete(shares::delete_reverse_share),
        );

    let app = Router::new()
        .nest("/api", api)
        .nest_service("/img", ServeDir::new(&images_dir))
        .route_service("/favicon.ico", ServeFile::new(images_dir.join("favicon.ico")))
        .fallback(get(spa_handler))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(CompressionLayer::new())
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!("pingvin-rs listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind port");
    axum::serve(listener, app).await.expect("Server error");
}
