use crate::{
    auth::{issue_session_headers, sign_jwt, verify_jwt, AuthUser},
    db::{get_config_bool, get_config_str, now_ms},
    error::ApiError,
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

const PROVIDERS: &[&str] = &["google", "github", "discord", "microsoft", "oidc"];

pub async fn available(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let mut enabled = Vec::new();
    for &p in PROVIDERS {
        if get_config_bool(&state.pool, &format!("oauth.{p}-enabled")).await {
            enabled.push(p);
        }
    }
    Ok(Json(enabled))
}

pub async fn status(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT "provider", "providerUsername" FROM "OAuthUser" WHERE "userId" = ?"#,
    )
    .bind(&user.id)
    .fetch_all(&state.pool)
    .await?;

    let mut map = serde_json::Map::new();
    for r in rows {
        let p: String = r.try_get("provider").unwrap_or_default();
        let u: String = r.try_get("providerUsername").unwrap_or_default();
        map.insert(p, json!({ "providerUsername": u }));
    }
    Ok(Json(Value::Object(map)))
}

pub async fn unlink(
    State(state): State<AppState>,
    user: AuthUser,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    sqlx::query(r#"DELETE FROM "OAuthUser" WHERE "userId" = ? AND "provider" = ?"#)
        .bind(&user.id)
        .bind(&provider)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn callback_url(state: &AppState, provider: &str) -> String {
    let app_url = get_config_str(&state.pool, "general.appUrl").await;
    format!(
        "{}/api/oauth/callback/{}",
        app_url.trim_end_matches('/'),
        provider
    )
}

async fn fetch_oidc_discovery(uri: &str) -> Result<Value, ApiError> {
    let url = if uri.ends_with("/.well-known/openid-configuration") {
        uri.to_string()
    } else {
        format!("{}/.well-known/openid-configuration", uri.trim_end_matches('/'))
    };
    let client = reqwest::Client::new();
    client
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("OIDC discovery error: {e}")))?
        .json::<Value>()
        .await
        .map_err(|e| ApiError::internal(format!("OIDC discovery JSON error: {e}")))
}

pub async fn auth_redirect(
    State(state): State<AppState>,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !PROVIDERS.contains(&provider.as_str()) {
        return Err(ApiError::bad_request("Unknown OAuth provider"));
    }
    if !get_config_bool(&state.pool, &format!("oauth.{provider}-enabled")).await {
        return Err(ApiError::forbidden("OAuth provider is disabled"));
    }

    let client_id = get_config_str(&state.pool, &format!("oauth.{provider}-clientId")).await;
    if client_id.is_empty() {
        return Err(ApiError::bad_request("OAuth clientId is not configured"));
    }

    let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
    let state_tok = sign_jwt(&format!("oauth:{provider}"), 600, &secret)?;
    let redirect_uri = callback_url(&state, &provider).await;

    let (auth_url, scope) = match provider.as_str() {
        "google" => (
            "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            "openid email profile".to_string(),
        ),
        "github" => (
            "https://github.com/login/oauth/authorize".to_string(),
            "read:user user:email".to_string(),
        ),
        "discord" => (
            "https://discord.com/api/oauth2/authorize".to_string(),
            "identify email guilds".to_string(),
        ),
        "microsoft" => {
            let tenant = get_config_str(&state.pool, "oauth.microsoft-tenant").await;
            let t = if tenant.is_empty() { "common" } else { &tenant };
            (
                format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/authorize"),
                "openid email profile User.Read".to_string(),
            )
        }
        "oidc" => {
            let disc_uri = get_config_str(&state.pool, "oauth.oidc-discoveryUri").await;
            let disc = fetch_oidc_discovery(&disc_uri).await?;
            let ep = disc["authorization_endpoint"]
                .as_str()
                .ok_or_else(|| ApiError::internal("OIDC missing authorization_endpoint"))?
                .to_string();
            let sc = get_config_str(&state.pool, "oauth.oidc-scope").await;
            (
                ep,
                if sc.is_empty() {
                    "openid email profile".to_string()
                } else {
                    sc
                },
            )
        }
        _ => return Err(ApiError::bad_request("Unsupported provider")),
    };

    let full_url = format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        auth_url,
        urlencoding::encode(&client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(&scope),
        urlencoding::encode(&state_tok),
    );

    Ok(Redirect::temporary(&full_url))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

pub async fn callback(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(err) = q.error {
        return Err(ApiError::bad_request(format!("OAuth error: {err}")));
    }
    let code = q
        .code
        .ok_or_else(|| ApiError::bad_request("Missing OAuth code"))?;
    let state_tok = q
        .state
        .ok_or_else(|| ApiError::bad_request("Missing OAuth state"))?;

    let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
    let claims = verify_jwt(&state_tok, &secret)
        .filter(|c| c.sub == format!("oauth:{provider}"))
        .ok_or_else(|| ApiError::bad_request("Invalid or expired OAuth state"))?;
    let _ = claims;

    let client_id = get_config_str(&state.pool, &format!("oauth.{provider}-clientId")).await;
    let client_secret =
        get_config_str(&state.pool, &format!("oauth.{provider}-clientSecret")).await;
    let redirect_uri = callback_url(&state, &provider).await;
    let http = reqwest::Client::new();

    let (token_url, userinfo_url) = match provider.as_str() {
        "google" => (
            "https://oauth2.googleapis.com/token".to_string(),
            "https://www.googleapis.com/oauth2/v3/userinfo".to_string(),
        ),
        "github" => (
            "https://github.com/login/oauth/access_token".to_string(),
            "https://api.github.com/user".to_string(),
        ),
        "discord" => (
            "https://discord.com/api/oauth2/token".to_string(),
            "https://discord.com/api/users/@me".to_string(),
        ),
        "microsoft" => {
            let tenant = get_config_str(&state.pool, "oauth.microsoft-tenant").await;
            let t = if tenant.is_empty() { "common" } else { &tenant };
            (
                format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/token"),
                "https://graph.microsoft.com/v1.0/me".to_string(),
            )
        }
        "oidc" => {
            let disc_uri = get_config_str(&state.pool, "oauth.oidc-discoveryUri").await;
            let disc = fetch_oidc_discovery(&disc_uri).await?;
            let te = disc["token_endpoint"]
                .as_str()
                .ok_or_else(|| ApiError::internal("OIDC missing token_endpoint"))?
                .to_string();
            let ui = disc["userinfo_endpoint"]
                .as_str()
                .ok_or_else(|| ApiError::internal("OIDC missing userinfo_endpoint"))?
                .to_string();
            (te, ui)
        }
        _ => return Err(ApiError::bad_request("Unsupported provider")),
    };

    let tok_resp: Value = http
        .post(&token_url)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("Token request failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("Token JSON error: {e}")))?;

    let access_tok = tok_resp["access_token"]
        .as_str()
        .ok_or_else(|| ApiError::unauthorized("OAuth token exchange failed"))?;

    let info: Value = http
        .get(&userinfo_url)
        .header("Authorization", format!("Bearer {access_tok}"))
        .header("User-Agent", "pingvin-rs")
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("Userinfo request failed: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("Userinfo JSON error: {e}")))?;

    let provider_user_id = info["sub"]
        .as_str()
        .or_else(|| info["id"].as_str())
        .map(|s| s.to_string())
        .or_else(|| info["id"].as_i64().map(|n| n.to_string()))
        .ok_or_else(|| ApiError::unauthorized("OAuth userinfo missing ID"))?;

    let mut email = info["email"]
        .as_str()
        .or_else(|| info["mail"].as_str())
        .or_else(|| info["userPrincipalName"].as_str())
        .unwrap_or("")
        .to_string();

    if provider == "github" && email.is_empty() {
        if let Ok(resp) = http
            .get("https://api.github.com/user/emails")
            .header("Authorization", format!("Bearer {access_tok}"))
            .header("User-Agent", "pingvin-rs")
            .send()
            .await
        {
            if let Ok(emails) = resp.json::<Vec<Value>>().await {
                if let Some(primary) = emails
                    .iter()
                    .find(|e| e["primary"].as_bool() == Some(true))
                    .or_else(|| emails.first())
                {
                    email = primary["email"].as_str().unwrap_or("").to_string();
                }
            }
        }
    }

    let username_claim = get_config_str(&state.pool, "oauth.oidc-usernameClaim").await;
    let username = if provider == "oidc" && !username_claim.is_empty() {
        info[&username_claim].as_str().unwrap_or("")
    } else {
        ""
    };
    let provider_username = if !username.is_empty() {
        username.to_string()
    } else {
        info["preferred_username"]
            .as_str()
            .or_else(|| info["login"].as_str())
            .or_else(|| info["username"].as_str())
            .or_else(|| info["name"].as_str())
            .unwrap_or(&provider_user_id)
            .to_string()
    };

    // Check if OAuthUser already linked
    let existing_oauth: Option<(String,)> = sqlx::query_as(
        r#"SELECT "userId" FROM "OAuthUser" WHERE "provider" = ? AND "providerUserId" = ?"#,
    )
    .bind(&provider)
    .bind(&provider_user_id)
    .fetch_optional(&state.pool)
    .await?;

    let user_id = if let Some((uid,)) = existing_oauth {
        uid
    } else {
        // Match by email if present
        let existing_user: Option<(String,)> = if !email.is_empty() {
            sqlx::query_as(r#"SELECT "id" FROM "User" WHERE lower("email") = lower(?)"#)
                .bind(&email)
                .fetch_optional(&state.pool)
                .await?
        } else {
            None
        };

        let uid = if let Some((uid,)) = existing_user {
            uid
        } else {
            if !get_config_bool(&state.pool, "oauth.allowRegistration").await {
                return Err(ApiError::forbidden("OAuth registration is disabled"));
            }
            let new_uid = Uuid::new_v4().to_string();
            let now = now_ms();
            let final_email = if email.is_empty() {
                format!("{provider}_{provider_user_id}@oauth.local")
            } else {
                email.clone()
            };
            let mut final_user = provider_username
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>();
            if final_user.len() < 3 {
                final_user = format!("user_{}", &new_uid[..6]);
            }
            let dup: Option<(String,)> =
                sqlx::query_as(r#"SELECT "id" FROM "User" WHERE lower("username") = lower(?)"#)
                    .bind(&final_user)
                    .fetch_optional(&state.pool)
                    .await?;
            if dup.is_some() {
                final_user = format!("{}_{}", final_user, &new_uid[..4]);
            }

            sqlx::query(
                r#"INSERT INTO "User" ("id", "createdAt", "updatedAt", "username", "email", "isAdmin")
                   VALUES (?, ?, ?, ?, ?, 0)"#,
            )
            .bind(&new_uid)
            .bind(now)
            .bind(now)
            .bind(&final_user)
            .bind(&final_email)
            .execute(&state.pool)
            .await?;

            new_uid
        };

        sqlx::query(
            r#"INSERT INTO "OAuthUser" ("id", "provider", "providerUserId", "providerUsername", "userId")
               VALUES (?, ?, ?, ?, ?)"#,
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&provider)
        .bind(&provider_user_id)
        .bind(&provider_username)
        .bind(&uid)
        .execute(&state.pool)
        .await?;

        uid
    };

    let (headers, _, _) = issue_session_headers(&state.pool, &user_id).await?;
    Ok((headers, Redirect::temporary("/upload")))
}
