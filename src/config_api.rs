use crate::{
    auth::AdminUser,
    db::now_ms,
    email::send_email,
    error::ApiError,
    AppState,
};
use axum::{
    extract::{Multipart, Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

pub async fn health() -> &'static str {
    "OK"
}

pub async fn list_public(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT "category", "name", "type", COALESCE("value", "defaultValue") AS "val"
           FROM "Config" WHERE "secret" = 0 AND "category" != 'internal' ORDER BY "order" ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let cat: String = r.try_get("category").unwrap_or_default();
            let name: String = r.try_get("name").unwrap_or_default();
            let typ: String = r.try_get("type").unwrap_or_default();
            let val: String = r.try_get("val").unwrap_or_default();
            json!({
                "key": format!("{cat}.{name}"),
                "value": val,
                "type": typ,
            })
        })
        .collect();

    Ok(Json(items))
}

pub async fn get_by_category(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(category): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT "category", "name", "type", "defaultValue", "value", "obscured", "locked"
           FROM "Config" WHERE "category" = ? ORDER BY "order" ASC"#,
    )
    .bind(&category)
    .fetch_all(&state.pool)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let cat: String = r.try_get("category").unwrap_or_default();
            let name: String = r.try_get("name").unwrap_or_default();
            let typ: String = r.try_get("type").unwrap_or_default();
            let def: String = r.try_get("defaultValue").unwrap_or_default();
            let val: Option<String> = r.try_get("value").ok().flatten();
            let obscured: bool = r.try_get("obscured").unwrap_or(false);
            let locked: bool = r.try_get("locked").unwrap_or(false);
            json!({
                "key": format!("{cat}.{name}"),
                "name": name,
                "category": cat,
                "type": typ,
                "defaultValue": def,
                "value": val.unwrap_or_else(|| def.clone()),
                "obscured": obscured,
                "locked": locked,
            })
        })
        .collect();

    Ok(Json(items))
}

#[derive(Deserialize)]
pub struct UpdateConfigItem {
    pub key: String,
    pub value: Value,
}

pub async fn update_many(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(items): Json<Vec<UpdateConfigItem>>,
) -> Result<impl IntoResponse, ApiError> {
    let now = now_ms();
    for item in items {
        let Some((cat, name)) = item.key.split_once('.') else {
            continue;
        };
        if cat == "internal" {
            continue;
        }
        let val_str = match &item.value {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null => continue,
            other => other.to_string(),
        };
        sqlx::query(
            r#"UPDATE "Config" SET "value" = ?, "updatedAt" = ? WHERE "category" = ? AND "name" = ? AND "locked" = 0"#,
        )
        .bind(&val_str)
        .bind(now)
        .bind(cat)
        .bind(name)
        .execute(&state.pool)
        .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct TestEmailDto {
    pub email: String,
}

pub async fn test_email(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(dto): Json<TestEmailDto>,
) -> Result<impl IntoResponse, ApiError> {
    send_email(
        &state.pool,
        &dto.email,
        "Pingvin Share Test Email",
        "Your SMTP configuration is working!",
    )
    .await
    .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn upload_logo(
    State(state): State<AppState>,
    _admin: AdminUser,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, ApiError> {
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Multipart error: {e}")))?
    {
        let data = field
            .bytes()
            .await
            .map_err(|e| ApiError::bad_request(format!("Read error: {e}")))?;
        if !data.is_empty() {
            let dest = state.images_dir.join("logo.png");
            tokio::fs::create_dir_all(&state.images_dir)
                .await
                .map_err(|e| ApiError::internal(format!("Dir error: {e}")))?;
            tokio::fs::write(&dest, &data)
                .await
                .map_err(|e| ApiError::internal(format!("Write error: {e}")))?;
            return Ok(Json(json!({ "ok": true })));
        }
    }
    Err(ApiError::bad_request("No logo file uploaded"))
}

pub async fn system_stats(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<impl IntoResponse, ApiError> {
    let shares_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "Share""#)
        .fetch_one(&state.pool)
        .await?;
    let files_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "File""#)
        .fetch_one(&state.pool)
        .await?;
    let users_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "User""#)
        .fetch_one(&state.pool)
        .await?;
    let reverse_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "ReverseShare""#)
        .fetch_one(&state.pool)
        .await?;

    let sizes: Vec<(String,)> = sqlx::query_as(r#"SELECT "size" FROM "File""#)
        .fetch_all(&state.pool)
        .await?;
    let total_bytes: u64 = sizes
        .into_iter()
        .filter_map(|(s,)| s.parse::<u64>().ok())
        .sum();

    let rss_kb = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0);

    Ok(Json(json!({
        "shares": shares_count.0,
        "files": files_count.0,
        "users": users_count.0,
        "reverseShares": reverse_count.0,
        "totalStorageBytes": total_bytes,
        "memoryRssKb": rss_kb,
        "engine": "pingvin-rs (Rust/Axum)",
    })))
}
