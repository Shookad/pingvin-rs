use crate::{
    db::{get_config_bool, get_config_str, now_ms, parse_timespan_ms},
    error::ApiError,
    AppState,
};
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    extract::{FromRef, FromRequestParts, State},
    http::{header, request::Parts, HeaderMap, HeaderValue},
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::Sha256;
use sqlx::{Row, SqlitePool};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthUser {
    pub id: String,
    pub username: String,
    pub email: String,
    pub is_admin: bool,
    pub totp_enabled: bool,
}

pub struct OptionalUser(pub Option<AuthUser>);
pub struct AdminUser(pub AuthUser);

pub fn hash_password(pw: &str) -> Result<String, ApiError> {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| ApiError::internal(format!("Salt error: {e}")))?;
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError::internal(format!("Hash error: {e}")))
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(pw.as_bytes(), &parsed)
        .is_ok()
}

pub fn sign_jwt(sub: &str, ttl_secs: i64, secret: &str) -> Result<String, ApiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let claims = Claims {
        sub: sub.to_string(),
        iat: now,
        exp: now + ttl_secs,
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_string(&claims)
        .map_err(|e| ApiError::internal(format!("JWT serialize error: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC key error: {e}")))?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn verify_jwt(token: &str, secret: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let signing_input = format!("{h}.{p}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let sig_bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
    mac.verify_slice(&sig_bytes).ok()?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(p).ok()?;
    let claims: Claims = serde_json::from_slice(&payload_bytes).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if claims.exp < now {
        return None;
    }
    Some(claims)
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for pair in s.split(';') {
            let pair = pair.trim();
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn extract_bearer_or_cookie(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(tok.trim().to_string());
        }
    }
    extract_cookie(headers, "access_token")
}

pub async fn load_user_by_id(pool: &SqlitePool, id: &str) -> Option<AuthUser> {
    let row = sqlx::query(
        r#"SELECT "id", "username", "email", "isAdmin", "totpEnabled" FROM "User" WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    Some(AuthUser {
        id: row.try_get("id").ok()?,
        username: row.try_get("username").ok()?,
        email: row.try_get("email").ok()?,
        is_admin: row.try_get::<bool, _>("isAdmin").unwrap_or(false),
        totp_enabled: row.try_get::<bool, _>("totpEnabled").unwrap_or(false),
    })
}

async fn resolve_user_from_headers(state: &AppState, headers: &HeaderMap) -> Option<AuthUser> {
    let token = extract_bearer_or_cookie(headers)?;
    let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
    let claims = verify_jwt(&token, &secret)?;
    load_user_by_id(&state.pool, &claims.sub).await
}

impl<S> FromRequestParts<S> for OptionalUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        Ok(OptionalUser(
            resolve_user_from_headers(&app_state, &parts.headers).await,
        ))
    }
}

impl<S> FromRequestParts<S> for AuthUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        resolve_user_from_headers(&app_state, &parts.headers)
            .await
            .ok_or_else(|| ApiError::forbidden("Forbidden resource"))
    }
}

impl<S> FromRequestParts<S> for AdminUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let user = resolve_user_from_headers(&app_state, &parts.headers)
            .await
            .ok_or_else(|| ApiError::forbidden("Forbidden resource"))?;
        if !user.is_admin {
            return Err(ApiError::forbidden("Admin privileges required"));
        }
        Ok(AdminUser(user))
    }
}

pub fn format_cookie(
    name: &str,
    value: &str,
    max_age_secs: i64,
    secure: bool,
    http_only: bool,
) -> String {
    let mut s = format!("{name}={value}; Path=/; SameSite=Lax; Max-Age={max_age_secs}");
    if http_only {
        s.push_str("; HttpOnly");
    }
    if secure {
        s.push_str("; Secure");
    }
    s
}

pub async fn issue_session_headers(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<(HeaderMap, String, String), ApiError> {
    let secret = get_config_str(pool, "internal.jwtSecret").await;
    let secure = get_config_bool(pool, "general.secureCookies").await;
    let session_str = get_config_str(pool, "general.sessionDuration").await;
    let refresh_ms = parse_timespan_ms(&session_str).unwrap_or(90 * 86_400_000);
    let refresh_secs = (refresh_ms / 1_000).max(3600);

    let access_token = sign_jwt(user_id, 900, &secret)?;
    let refresh_token = Uuid::new_v4().to_string();
    let rt_id = Uuid::new_v4().to_string();
    let now = now_ms();
    let expires_at = now + refresh_secs * 1_000;

    sqlx::query(
        r#"INSERT INTO "RefreshToken" ("id", "token", "createdAt", "expiresAt", "userId")
           VALUES (?, ?, ?, ?, ?)"#,
    )
    .bind(&rt_id)
    .bind(&refresh_token)
    .bind(now)
    .bind(expires_at)
    .bind(user_id)
    .execute(pool)
    .await?;

    let mut headers = HeaderMap::new();
    let c1 = format_cookie("access_token", &access_token, 900, secure, true);
    let c2 = format_cookie("refresh_token", &refresh_token, refresh_secs, secure, true);
    if let Ok(v) = HeaderValue::from_str(&c1) {
        headers.append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&c2) {
        headers.append(header::SET_COOKIE, v);
    }
    Ok((headers, access_token, refresh_token))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInDto {
    pub email: Option<String>,
    pub username: Option<String>,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpDto {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInTotpDto {
    pub login_token: String,
    pub totp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePasswordDto {
    pub old_password: Option<String>,
    pub password: String,
}

#[derive(Deserialize)]
pub struct TotpCodeDto {
    pub code: String,
}

fn verify_totp_code(secret_b32: &str, code: &str) -> bool {
    let Ok(secret) = data_encoding::BASE32_NOPAD.decode(secret_b32.trim().to_uppercase().as_bytes())
    else {
        return false;
    };
    let Ok(code_num) = code.trim().parse::<u32>() else {
        return false;
    };
    let now_step = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / 30) as i64;

    for offset in -1..=1 {
        let counter = (now_step + offset) as u64;
        let Ok(mut mac) = HmacSha1::new_from_slice(&secret) else {
            return false;
        };
        mac.update(&counter.to_be_bytes());
        let hash = mac.finalize().into_bytes();
        let idx = (hash[19] & 0x0f) as usize;
        let bin = ((hash[idx] as u32 & 0x7f) << 24)
            | ((hash[idx + 1] as u32) << 16)
            | ((hash[idx + 2] as u32) << 8)
            | (hash[idx + 3] as u32);
        if bin % 1_000_000 == code_num {
            return true;
        }
    }
    false
}

pub async fn sign_in(
    State(state): State<AppState>,
    Json(dto): Json<SignInDto>,
) -> Result<impl IntoResponse, ApiError> {
    if get_config_bool(&state.pool, "oauth.disablePassword").await {
        return Err(ApiError::forbidden("Password login is disabled"));
    }
    let identifier = dto
        .email
        .as_deref()
        .or(dto.username.as_deref())
        .unwrap_or("")
        .trim();
    if identifier.is_empty() {
        return Err(ApiError::bad_request("Username or email is required"));
    }

    let row = sqlx::query(
        r#"SELECT "id", "username", "email", "password", "isAdmin", "totpEnabled", "totpVerified"
           FROM "User" WHERE lower("email") = lower(?) OR lower("username") = lower(?)"#,
    )
    .bind(identifier)
    .bind(identifier)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::unauthorized("Wrong email or password"))?;

    let pw_hash: Option<String> = row.try_get("password").ok().flatten();
    let Some(pw_hash) = pw_hash else {
        return Err(ApiError::unauthorized("Wrong email or password"));
    };

    if !verify_password(&dto.password, &pw_hash) {
        return Err(ApiError::unauthorized("Wrong email or password"));
    }

    let user_id: String = row.try_get("id")?;
    let totp_enabled: bool = row.try_get::<bool, _>("totpEnabled").unwrap_or(false);
    let totp_verified: bool = row.try_get::<bool, _>("totpVerified").unwrap_or(false);

    if totp_enabled && totp_verified {
        let login_token = Uuid::new_v4().to_string();
        let now = now_ms();
        sqlx::query(
            r#"INSERT INTO "LoginToken" ("token", "createdAt", "expiresAt", "userId", "used")
               VALUES (?, ?, ?, ?, 0)"#,
        )
        .bind(&login_token)
        .bind(now)
        .bind(now + 300_000)
        .bind(&user_id)
        .execute(&state.pool)
        .await?;

        return Ok((
            HeaderMap::new(),
            Json(json!({ "loginToken": login_token })),
        ));
    }

    let (headers, access_token, refresh_token) =
        issue_session_headers(&state.pool, &user_id).await?;
    Ok((
        headers,
        Json(json!({
            "accessToken": access_token,
            "refreshToken": refresh_token
        })),
    ))
}

pub async fn sign_in_totp(
    State(state): State<AppState>,
    Json(dto): Json<SignInTotpDto>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(
        r#"SELECT l."userId", l."expiresAt", l."used", u."totpSecret"
           FROM "LoginToken" l JOIN "User" u ON u."id" = l."userId"
           WHERE l."token" = ?"#,
    )
    .bind(&dto.login_token)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::unauthorized("Invalid login token"))?;

    let used: bool = row.try_get("used")?;
    let expires_at: i64 = row.try_get("expiresAt")?;
    let user_id: String = row.try_get("userId")?;
    let secret: String = row
        .try_get::<Option<String>, _>("totpSecret")?
        .unwrap_or_default();

    if used || expires_at < now_ms() {
        return Err(ApiError::unauthorized("Login token expired"));
    }
    if !verify_totp_code(&secret, &dto.totp) {
        return Err(ApiError::unauthorized("Invalid TOTP code"));
    }

    sqlx::query(r#"UPDATE "LoginToken" SET "used" = 1 WHERE "token" = ?"#)
        .bind(&dto.login_token)
        .execute(&state.pool)
        .await?;

    let (headers, access_token, refresh_token) =
        issue_session_headers(&state.pool, &user_id).await?;
    Ok((
        headers,
        Json(json!({
            "accessToken": access_token,
            "refreshToken": refresh_token
        })),
    ))
}

pub async fn sign_up(
    State(state): State<AppState>,
    Json(dto): Json<SignUpDto>,
) -> Result<impl IntoResponse, ApiError> {
    if !get_config_bool(&state.pool, "share.allowRegistration").await {
        return Err(ApiError::forbidden("Registration is disabled"));
    }

    let username = dto.username.trim();
    let email = dto.email.trim();
    if username.len() < 3 || dto.password.len() < 8 || !email.contains('@') {
        return Err(ApiError::bad_request(
            "Username >= 3 chars, valid email, and password >= 8 chars required",
        ));
    }

    let exists: Option<(String,)> = sqlx::query_as(
        r#"SELECT "id" FROM "User" WHERE lower("email") = lower(?) OR lower("username") = lower(?)"#,
    )
    .bind(email)
    .bind(username)
    .fetch_optional(&state.pool)
    .await?;

    if exists.is_some() {
        return Err(ApiError::conflict("Username or email already in use"));
    }

    let count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "User""#)
        .fetch_one(&state.pool)
        .await?;
    let is_admin = count.0 == 0;

    let id = Uuid::new_v4().to_string();
    let hash = hash_password(&dto.password)?;
    let now = now_ms();

    sqlx::query(
        r#"INSERT INTO "User" ("id", "createdAt", "updatedAt", "username", "email", "password", "isAdmin")
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(now)
    .bind(now)
    .bind(username)
    .bind(email)
    .bind(&hash)
    .bind(is_admin)
    .execute(&state.pool)
    .await?;

    let (headers, access_token, refresh_token) = issue_session_headers(&state.pool, &id).await?;
    Ok((
        headers,
        Json(json!({
            "accessToken": access_token,
            "refreshToken": refresh_token
        })),
    ))
}

pub async fn refresh_access_token(
    State(state): State<AppState>,
    req_headers: HeaderMap,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, ApiError> {
    let rt = extract_cookie(&req_headers, "refresh_token").or_else(|| {
        body.and_then(|b| {
            b.get("refreshToken")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
    });

    let Some(rt) = rt else {
        return Err(ApiError::unauthorized("Refresh token missing"));
    };

    let row = sqlx::query(r#"SELECT "userId", "expiresAt" FROM "RefreshToken" WHERE "token" = ?"#)
        .bind(&rt)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::unauthorized("Invalid refresh token"))?;

    let user_id: String = row.try_get("userId")?;
    let expires_at: i64 = row.try_get("expiresAt")?;
    if expires_at < now_ms() {
        let _ = sqlx::query(r#"DELETE FROM "RefreshToken" WHERE "token" = ?"#)
            .bind(&rt)
            .execute(&state.pool)
            .await;
        return Err(ApiError::unauthorized("Refresh token expired"));
    }

    let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
    let secure = get_config_bool(&state.pool, "general.secureCookies").await;
    let access_token = sign_jwt(&user_id, 900, &secret)?;

    let mut headers = HeaderMap::new();
    let c = format_cookie("access_token", &access_token, 900, secure, true);
    if let Ok(v) = HeaderValue::from_str(&c) {
        headers.append(header::SET_COOKIE, v);
    }

    Ok((headers, Json(json!({ "accessToken": access_token }))))
}

pub async fn sign_out(
    State(state): State<AppState>,
    req_headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(rt) = extract_cookie(&req_headers, "refresh_token") {
        let _ = sqlx::query(r#"DELETE FROM "RefreshToken" WHERE "token" = ?"#)
            .bind(&rt)
            .execute(&state.pool)
            .await;
    }
    let secure = get_config_bool(&state.pool, "general.secureCookies").await;
    let mut headers = HeaderMap::new();
    for name in ["access_token", "refresh_token"] {
        let c = format_cookie(name, "", 0, secure, true);
        if let Ok(v) = HeaderValue::from_str(&c) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    Ok((headers, Json(json!({ "ok": true }))))
}

pub async fn update_password(
    State(state): State<AppState>,
    user: AuthUser,
    Json(dto): Json<UpdatePasswordDto>,
) -> Result<impl IntoResponse, ApiError> {
    if dto.password.len() < 8 {
        return Err(ApiError::bad_request(
            "Password must be at least 8 characters",
        ));
    }
    let row = sqlx::query(r#"SELECT "password" FROM "User" WHERE "id" = ?"#)
        .bind(&user.id)
        .fetch_one(&state.pool)
        .await?;
    let current_hash: Option<String> = row.try_get("password").ok().flatten();
    if let Some(h) = current_hash {
        let old = dto.old_password.as_deref().unwrap_or("");
        if !verify_password(old, &h) {
            return Err(ApiError::bad_request("Old password is incorrect"));
        }
    }

    let new_hash = hash_password(&dto.password)?;
    sqlx::query(r#"UPDATE "User" SET "password" = ?, "updatedAt" = ? WHERE "id" = ?"#)
        .bind(&new_hash)
        .bind(now_ms())
        .bind(&user.id)
        .execute(&state.pool)
        .await?;

    Ok(Json(json!({ "ok": true })))
}

pub async fn enable_totp(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<impl IntoResponse, ApiError> {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    let secret = data_encoding::BASE32_NOPAD.encode(&bytes);
    let app_name = get_config_str(&state.pool, "general.appName").await;
    let issuer = if app_name.is_empty() {
        "Pingvin Share"
    } else {
        &app_name
    };
    let otpauth = format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}",
        issuer, user.email, secret, issuer
    );

    sqlx::query(
        r#"UPDATE "User" SET "totpSecret" = ?, "totpEnabled" = 1, "totpVerified" = 0, "updatedAt" = ? WHERE "id" = ?"#,
    )
    .bind(&secret)
    .bind(now_ms())
    .bind(&user.id)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "totpSecret": secret,
        "totpAuthUrl": otpauth,
    })))
}

pub async fn verify_totp(
    State(state): State<AppState>,
    user: AuthUser,
    Json(dto): Json<TotpCodeDto>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(r#"SELECT "totpSecret" FROM "User" WHERE "id" = ?"#)
        .bind(&user.id)
        .fetch_one(&state.pool)
        .await?;
    let secret: String = row
        .try_get::<Option<String>, _>("totpSecret")?
        .unwrap_or_default();
    if !verify_totp_code(&secret, &dto.code) {
        return Err(ApiError::bad_request("Invalid TOTP code"));
    }
    sqlx::query(r#"UPDATE "User" SET "totpVerified" = 1, "updatedAt" = ? WHERE "id" = ?"#)
        .bind(now_ms())
        .bind(&user.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn disable_totp(
    State(state): State<AppState>,
    user: AuthUser,
    Json(dto): Json<TotpCodeDto>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(r#"SELECT "totpSecret" FROM "User" WHERE "id" = ?"#)
        .bind(&user.id)
        .fetch_one(&state.pool)
        .await?;
    let secret: String = row
        .try_get::<Option<String>, _>("totpSecret")?
        .unwrap_or_default();
    if !verify_totp_code(&secret, &dto.code) {
        return Err(ApiError::bad_request("Invalid TOTP code"));
    }
    sqlx::query(
        r#"UPDATE "User" SET "totpEnabled" = 0, "totpVerified" = 0, "totpSecret" = NULL, "updatedAt" = ? WHERE "id" = ?"#,
    )
    .bind(now_ms())
    .bind(&user.id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ResetPasswordDto {
    pub token: String,
    pub password: String,
}

pub async fn request_reset_password(
    State(state): State<AppState>,
    axum::extract::Path(email): axum::extract::Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !get_config_bool(&state.pool, "smtp.enabled").await {
        return Err(ApiError::bad_request("SMTP is not enabled"));
    }

    let row = sqlx::query(r#"SELECT "id", "email" FROM "User" WHERE lower("email") = lower(?)"#)
        .bind(email.trim())
        .fetch_optional(&state.pool)
        .await?;

    if let Some(r) = row {
        let user_id: String = r.try_get("id")?;
        let user_email: String = r.try_get("email")?;
        let token = Uuid::new_v4().to_string();
        let now = now_ms();
        let expires_at = now + 3_600_000; // 1 hour

        sqlx::query(
            r#"INSERT OR REPLACE INTO "ResetPasswordToken" ("token", "createdAt", "expiresAt", "userId")
               VALUES (?, ?, ?, ?)"#,
        )
        .bind(&token)
        .bind(now)
        .bind(expires_at)
        .bind(&user_id)
        .execute(&state.pool)
        .await?;

        let app_url = get_config_str(&state.pool, "general.appUrl").await;
        let reset_url = format!("{}/auth/resetPassword/{}", app_url.trim_end_matches('/'), token);
        let subj = get_config_str(&state.pool, "email.resetPasswordSubject").await;
        let msg = get_config_str(&state.pool, "email.resetPasswordMessage")
            .await
            .replace("{url}", &reset_url);
        let subj = if subj.is_empty() { "Pingvin Share password reset".to_string() } else { subj };
        let msg = if msg.is_empty() { format!("Reset your password: {reset_url}") } else { msg };

        let _ = crate::email::send_email(&state.pool, &user_email, &subj, &msg).await;
    }

    // Always return OK to avoid email enumeration
    Ok(Json(json!({ "ok": true })))
}

pub async fn reset_password(
    State(state): State<AppState>,
    Json(dto): Json<ResetPasswordDto>,
) -> Result<impl IntoResponse, ApiError> {
    if dto.password.len() < 8 {
        return Err(ApiError::bad_request("Password must be at least 8 characters"));
    }

    let row = sqlx::query(
        r#"SELECT "userId", "expiresAt" FROM "ResetPasswordToken" WHERE "token" = ?"#,
    )
    .bind(dto.token.trim())
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::bad_request("Invalid or expired reset token"))?;

    let user_id: String = row.try_get("userId")?;
    let expires_at: i64 = row.try_get("expiresAt")?;
    if expires_at < now_ms() {
        let _ = sqlx::query(r#"DELETE FROM "ResetPasswordToken" WHERE "token" = ?"#)
            .bind(dto.token.trim())
            .execute(&state.pool)
            .await;
        return Err(ApiError::bad_request("Reset token has expired"));
    }

    let new_hash = hash_password(&dto.password)?;
    sqlx::query(r#"UPDATE "User" SET "password" = ?, "updatedAt" = ? WHERE "id" = ?"#)
        .bind(&new_hash)
        .bind(now_ms())
        .bind(&user_id)
        .execute(&state.pool)
        .await?;

    sqlx::query(r#"DELETE FROM "ResetPasswordToken" WHERE "token" = ?"#)
        .bind(dto.token.trim())
        .execute(&state.pool)
        .await?;

    Ok(Json(json!({ "ok": true })))
}
