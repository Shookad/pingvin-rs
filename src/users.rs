use crate::{
    auth::{hash_password, AdminUser, AuthUser},
    db::{ms_to_iso, now_ms},
    error::ApiError,
    AppState,
};
use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateMeDto {
    pub username: Option<String>,
    pub email: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminCreateUserDto {
    pub username: String,
    pub email: String,
    pub password: String,
    pub is_admin: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUpdateUserDto {
    pub username: Option<String>,
    pub email: Option<String>,
    pub password: Option<String>,
    pub is_admin: Option<bool>,
}

pub async fn get_current_user(user: AuthUser) -> impl IntoResponse {
    Json(json!({
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "isAdmin": user.is_admin,
        "totpEnabled": user.totp_enabled,
        "hasPassword": true,
    }))
}

pub async fn update_current_user(
    State(state): State<AppState>,
    user: AuthUser,
    Json(dto): Json<UpdateMeDto>,
) -> Result<impl IntoResponse, ApiError> {
    let username = dto
        .username
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(user.username.clone());
    let email = dto
        .email
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(user.email.clone());

    sqlx::query(
        r#"UPDATE "User" SET "username" = ?, "email" = ?, "updatedAt" = ? WHERE "id" = ?"#,
    )
    .bind(&username)
    .bind(&email)
    .bind(now_ms())
    .bind(&user.id)
    .execute(&state.pool)
    .await
    .map_err(|_| ApiError::conflict("Username or email already exists"))?;

    Ok(Json(json!({
        "id": user.id,
        "username": username,
        "email": email,
        "isAdmin": user.is_admin,
        "totpEnabled": user.totp_enabled,
    })))
}

pub async fn delete_current_user(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<impl IntoResponse, ApiError> {
    sqlx::query(r#"DELETE FROM "User" WHERE "id" = ?"#)
        .bind(&user.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn list_users(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT "id", "createdAt", "username", "email", "isAdmin", "totpEnabled"
           FROM "User" ORDER BY "createdAt" ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let list: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let created_ms: i64 = r.try_get("createdAt").unwrap_or(0);
            json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "createdAt": ms_to_iso(created_ms),
                "username": r.try_get::<String, _>("username").unwrap_or_default(),
                "email": r.try_get::<String, _>("email").unwrap_or_default(),
                "isAdmin": r.try_get::<bool, _>("isAdmin").unwrap_or(false),
                "totpEnabled": r.try_get::<bool, _>("totpEnabled").unwrap_or(false),
            })
        })
        .collect();

    Ok(Json(list))
}

pub async fn create_user(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(dto): Json<AdminCreateUserDto>,
) -> Result<impl IntoResponse, ApiError> {
    if dto.username.trim().len() < 3 || dto.password.len() < 8 {
        return Err(ApiError::bad_request(
            "Username >= 3 chars and password >= 8 chars required",
        ));
    }
    let id = Uuid::new_v4().to_string();
    let hash = hash_password(&dto.password)?;
    let now = now_ms();
    let is_admin = dto.is_admin.unwrap_or(false);

    sqlx::query(
        r#"INSERT INTO "User" ("id", "createdAt", "updatedAt", "username", "email", "password", "isAdmin")
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(now)
    .bind(now)
    .bind(dto.username.trim())
    .bind(dto.email.trim())
    .bind(&hash)
    .bind(is_admin)
    .execute(&state.pool)
    .await
    .map_err(|_| ApiError::conflict("Username or email already exists"))?;

    Ok(Json(json!({
        "id": id,
        "username": dto.username.trim(),
        "email": dto.email.trim(),
        "isAdmin": is_admin,
    })))
}

pub async fn update_user(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(id): Path<String>,
    Json(dto): Json<AdminUpdateUserDto>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(r#"SELECT "username", "email", "isAdmin" FROM "User" WHERE "id" = ?"#)
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("User not found"))?;

    let username = dto
        .username
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| row.try_get("username").unwrap_or_default());
    let email = dto
        .email
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| row.try_get("email").unwrap_or_default());
    let is_admin = dto
        .is_admin
        .unwrap_or_else(|| row.try_get("isAdmin").unwrap_or(false));

    if let Some(pw) = dto.password.filter(|s| !s.is_empty()) {
        if pw.len() < 8 {
            return Err(ApiError::bad_request(
                "Password must be at least 8 characters",
            ));
        }
        let hash = hash_password(&pw)?;
        sqlx::query(
            r#"UPDATE "User" SET "username" = ?, "email" = ?, "isAdmin" = ?, "password" = ?, "updatedAt" = ? WHERE "id" = ?"#,
        )
        .bind(&username)
        .bind(&email)
        .bind(is_admin)
        .bind(&hash)
        .bind(now_ms())
        .bind(&id)
        .execute(&state.pool)
        .await?;
    } else {
        sqlx::query(
            r#"UPDATE "User" SET "username" = ?, "email" = ?, "isAdmin" = ?, "updatedAt" = ? WHERE "id" = ?"#,
        )
        .bind(&username)
        .bind(&email)
        .bind(is_admin)
        .bind(now_ms())
        .bind(&id)
        .execute(&state.pool)
        .await?;
    }

    Ok(Json(json!({
        "id": id,
        "username": username,
        "email": email,
        "isAdmin": is_admin,
    })))
}

pub async fn delete_user(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if admin.0.id == id {
        return Err(ApiError::bad_request("Cannot delete your own admin account"));
    }
    sqlx::query(r#"DELETE FROM "User" WHERE "id" = ?"#)
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}
