use crate::{
    auth::{
        extract_cookie, format_cookie, hash_password, sign_jwt, verify_jwt, verify_password,
        AdminUser, AuthUser, OptionalUser,
    },
    db::{get_config_bool, get_config_str, get_config_u64, ms_to_iso, now_ms, parse_timespan_ms},
    email::send_email,
    error::ApiError,
    AppState,
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::StreamExt;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    fs::File as StdFile,
    io::{Read, Write},
    path::PathBuf,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter};
use tokio_util::io::ReaderStream;
use uuid::Uuid;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sanitize_filename(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .trim();
    if base.is_empty() || base == "." || base == ".." {
        "file".to_string()
    } else {
        base.to_string()
    }
}

fn random_share_id(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    let mut rng = rand::thread_rng();
    (0..len.max(4).min(32))
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn share_dir(state: &AppState, share_id: &str) -> PathBuf {
    state.data_dir.join("uploads").join("shares").join(share_id)
}

fn temp_file_path(state: &AppState, share_id: &str, file_id: &str) -> PathBuf {
    state
        .data_dir
        .join("uploads")
        .join("_temp")
        .join(format!("{share_id}_{file_id}.part"))
}

async fn check_share_access(
    state: &AppState,
    share_id: &str,
    headers: &HeaderMap,
    user: &Option<AuthUser>,
) -> Result<(sqlx::sqlite::SqliteRow, Option<String>, Option<i64>), ApiError> {
    let row = sqlx::query(
        r#"SELECT "id", "createdAt", "name", "uploadLocked", "isZipReady", "views", "expiration", "description", "removedReason", "creatorId", "reverseShareId"
           FROM "Share" WHERE "id" = ?"#,
    )
    .bind(share_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Share not found"))?;

    let removed_reason: Option<String> = row.try_get("removedReason").ok().flatten();
    if let Some(reason) = removed_reason {
        if !reason.is_empty() {
            return Err(ApiError::not_found(format!("Share removed: {reason}")));
        }
    }

    let expiration: i64 = row.try_get("expiration").unwrap_or(0);
    if expiration > 0 && expiration < now_ms() {
        return Err(ApiError::not_found("Share expired"));
    }

    let sec = sqlx::query(
        r#"SELECT "password", "maxViews" FROM "ShareSecurity" WHERE "shareId" = ?"#,
    )
    .bind(share_id)
    .fetch_optional(&state.pool)
    .await?;

    let pw_hash: Option<String> = sec
        .as_ref()
        .and_then(|s| s.try_get::<Option<String>, _>("password").ok().flatten())
        .filter(|s| !s.is_empty());
    let max_views: Option<i64> = sec
        .as_ref()
        .and_then(|s| s.try_get::<Option<i64>, _>("maxViews").ok().flatten());

    let creator_id: Option<String> = row.try_get("creatorId").ok().flatten();
    let is_owner_or_admin = user
        .as_ref()
        .map(|u| u.is_admin || creator_id.as_deref() == Some(&u.id))
        .unwrap_or(false);

    let views: i64 = row.try_get("views").unwrap_or(0);
    if !is_owner_or_admin {
        if let Some(mv) = max_views {
            if mv > 0 && views >= mv {
                return Err(ApiError::forbidden("Maximum views exceeded"));
            }
        }
        if pw_hash.is_some() {
            let cookie_name = format!("share_{share_id}_token");
            let tok = extract_cookie(headers, &cookie_name);
            let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
            let valid = tok
                .as_deref()
                .and_then(|t| verify_jwt(t, &secret))
                .map(|c| c.sub == format!("share:{share_id}"))
                .unwrap_or(false);
            if !valid {
                return Err(ApiError::forbidden("Password required"));
            }
        }
    }

    Ok((row, pw_hash, max_views))
}

async fn load_share_files(state: &AppState, share_id: &str) -> Result<Vec<Value>, ApiError> {
    let files = sqlx::query(
        r#"SELECT "id", "createdAt", "name", "size" FROM "File" WHERE "shareId" = ? ORDER BY "createdAt" ASC"#,
    )
    .bind(share_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(files
        .into_iter()
        .map(|f| {
            let created: i64 = f.try_get("createdAt").unwrap_or(0);
            json!({
                "id": f.try_get::<String, _>("id").unwrap_or_default(),
                "createdAt": ms_to_iso(created),
                "name": f.try_get::<String, _>("name").unwrap_or_default(),
                "size": f.try_get::<String, _>("size").unwrap_or_else(|_| "0".into()),
            })
        })
        .collect())
}

pub async fn is_share_id_available(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !is_safe_id(&id) {
        return Ok(Json(json!({ "isAvailable": false })));
    }
    let exists: Option<(String,)> =
        sqlx::query_as(r#"SELECT "id" FROM "Share" WHERE "id" = ?"#)
            .bind(&id)
            .fetch_optional(&state.pool)
            .await?;
    Ok(Json(json!({ "isAvailable": exists.is_none() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareSecurityDto {
    pub password: Option<String>,
    pub max_views: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareDto {
    pub id: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub expiration: Option<String>,
    pub recipients: Option<Vec<String>>,
    pub security: Option<CreateShareSecurityDto>,
    pub reverse_share_token: Option<String>,
}

pub async fn create_share(
    State(state): State<AppState>,
    OptionalUser(user): OptionalUser,
    headers: HeaderMap,
    Json(dto): Json<CreateShareDto>,
) -> Result<impl IntoResponse, ApiError> {
    let rev_cookie = extract_cookie(&headers, "reverse_share_token");
    let effective_rev_token = dto
        .reverse_share_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            rev_cookie
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let mut reverse_share_id: Option<String> = None;
    let mut forced_expiration_ms: Option<i64> = None;
    let mut creator_id = user.as_ref().map(|u| u.id.clone());

    if let Some(rt) = effective_rev_token {
        let rev = sqlx::query(
            r#"SELECT "id", "shareExpiration", "remainingUses", "publicAccess", "creatorId"
               FROM "ReverseShare" WHERE "token" = ?"#,
        )
        .bind(rt)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Reverse share token not found"))?;

        let rem: i64 = rev.try_get("remainingUses").unwrap_or(0);
        let pub_access: bool = rev.try_get("publicAccess").unwrap_or(true);
        if rem <= 0 {
            return Err(ApiError::forbidden("Reverse share has no remaining uses"));
        }
        if !pub_access && user.is_none() {
            return Err(ApiError::forbidden("Sign in required for this reverse share"));
        }
        reverse_share_id = Some(rev.try_get("id")?);
        forced_expiration_ms = Some(rev.try_get("shareExpiration").unwrap_or(0));
        if creator_id.is_none() {
            creator_id = rev.try_get("creatorId").ok();
        }
    } else if user.is_none() && !get_config_bool(&state.pool, "share.allowUnauthenticatedShares").await
    {
        return Err(ApiError::forbidden("Authentication required to create shares"));
    }

    let id_len = get_config_u64(&state.pool, "share.shareIdLength", 8).await as usize;
    let share_id = match dto.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            if !is_safe_id(custom) {
                return Err(ApiError::bad_request(
                    "Share ID may only contain letters, numbers, '-' and '_'",
                ));
            }
            let exists: Option<(String,)> =
                sqlx::query_as(r#"SELECT "id" FROM "Share" WHERE "id" = ?"#)
                    .bind(custom)
                    .fetch_optional(&state.pool)
                    .await?;
            if exists.is_some() {
                return Err(ApiError::conflict("Share ID already in use"));
            }
            custom.to_string()
        }
        None => {
            let mut candidate = random_share_id(id_len);
            for _ in 0..5 {
                let exists: Option<(String,)> =
                    sqlx::query_as(r#"SELECT "id" FROM "Share" WHERE "id" = ?"#)
                        .bind(&candidate)
                        .fetch_optional(&state.pool)
                        .await?;
                if exists.is_none() {
                    break;
                }
                candidate = random_share_id(id_len);
            }
            candidate
        }
    };

    let now = now_ms();
    let expiration_ms = if let Some(forced) = forced_expiration_ms {
        forced
    } else {
        let exp_str = dto.expiration.as_deref().unwrap_or("1 day");
        let delta = parse_timespan_ms(exp_str).unwrap_or(86_400_000);
        if delta == 0 {
            0
        } else {
            let max_exp_str = get_config_str(&state.pool, "share.maxExpiration").await;
            let max_delta = parse_timespan_ms(&max_exp_str).unwrap_or(0);
            let clamped = if max_delta > 0 && delta > max_delta {
                max_delta
            } else {
                delta
            };
            now + clamped
        }
    };

    sqlx::query(
        r#"INSERT INTO "Share" ("id", "createdAt", "name", "uploadLocked", "isZipReady", "views", "expiration", "description", "creatorId", "reverseShareId", "storageProvider")
           VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?, ?, 'LOCAL')"#,
    )
    .bind(&share_id)
    .bind(now)
    .bind(dto.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(expiration_ms)
    .bind(dto.description.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(&creator_id)
    .bind(&reverse_share_id)
    .execute(&state.pool)
    .await?;

    if let Some(sec) = dto.security {
        let pw_hash = match sec.password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(pw) => Some(hash_password(pw)?),
            None => None,
        };
        let max_views = sec.max_views.filter(|&v| v > 0);
        if pw_hash.is_some() || max_views.is_some() {
            sqlx::query(
                r#"INSERT INTO "ShareSecurity" ("id", "createdAt", "password", "maxViews", "shareId")
                   VALUES (?, ?, ?, ?, ?)"#,
            )
            .bind(Uuid::new_v4().to_string())
            .bind(now)
            .bind(pw_hash)
            .bind(max_views)
            .bind(&share_id)
            .execute(&state.pool)
            .await?;
        }
    }

    if let Some(recips) = dto.recipients {
        for email in recips {
            let trimmed = email.trim();
            if trimmed.contains('@') {
                sqlx::query(
                    r#"INSERT INTO "ShareRecipient" ("id", "email", "shareId") VALUES (?, ?, ?)"#,
                )
                .bind(Uuid::new_v4().to_string())
                .bind(trimmed)
                .bind(&share_id)
                .execute(&state.pool)
                .await?;
            }
        }
    }

    tokio::fs::create_dir_all(share_dir(&state, &share_id))
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create share dir: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": share_id,
            "name": dto.name,
            "expiration": if expiration_ms == 0 { Value::Null } else { json!(ms_to_iso(expiration_ms)) },
            "description": dto.description,
            "createdAt": ms_to_iso(now),
        })),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadQuery {
    pub id: Option<String>,
    pub name: Option<String>,
    pub chunk_index: Option<u64>,
    pub total_chunks: Option<u64>,
}

pub async fn upload_file_chunk(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Result<impl IntoResponse, ApiError> {
    if !is_safe_id(&share_id) {
        return Err(ApiError::bad_request("Invalid share ID"));
    }

    let share = sqlx::query(
        r#"SELECT "uploadLocked", "reverseShareId" FROM "Share" WHERE "id" = ?"#,
    )
    .bind(&share_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Share not found"))?;

    if share.try_get::<bool, _>("uploadLocked").unwrap_or(false) {
        return Err(ApiError::forbidden("Share upload is locked"));
    }

    let mut max_size = get_config_u64(&state.pool, "share.maxSize", 1_000_000_000).await;
    if let Ok(Some(rev_id)) = share.try_get::<Option<String>, _>("reverseShareId") {
        if let Ok(Some((ms,))) =
            sqlx::query_as::<_, (String,)>(r#"SELECT "maxShareSize" FROM "ReverseShare" WHERE "id" = ?"#)
                .bind(&rev_id)
                .fetch_optional(&state.pool)
                .await
        {
            if let Ok(v) = ms.parse::<u64>() {
                max_size = v;
            }
        }
    }

    let file_id = q
        .id
        .as_deref()
        .filter(|s| is_safe_id(s))
        .map(|s| s.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let file_name = sanitize_filename(q.name.as_deref().unwrap_or("file"));
    let chunk_index = q.chunk_index.unwrap_or(0);
    let total_chunks = q.total_chunks.unwrap_or(1).max(1);

    let temp_dir = state.data_dir.join("uploads").join("_temp");
    tokio::fs::create_dir_all(&temp_dir)
        .await
        .map_err(|e| ApiError::internal(format!("Temp dir error: {e}")))?;
    let temp_path = temp_file_path(&state, &share_id, &file_id);

    let file = if chunk_index == 0 {
        tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .await
    } else {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&temp_path)
            .await
    }
    .map_err(|e| ApiError::internal(format!("Open temp file error: {e}")))?;

    let existing_size = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let mut written_this_chunk: u64 = 0;

    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut stream = body.into_data_stream();
    while let Some(chunk_res) = stream.next().await {
        let bytes = chunk_res.map_err(|e| ApiError::bad_request(format!("Upload stream error: {e}")))?;
        written_this_chunk += bytes.len() as u64;
        if max_size > 0 && existing_size + written_this_chunk > max_size {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(ApiError::bad_request("File exceeds maximum allowed share size"));
        }
        writer
            .write_all(&bytes)
            .await
            .map_err(|e| ApiError::internal(format!("Write error: {e}")))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| ApiError::internal(format!("Flush error: {e}")))?;
    drop(writer);

    let is_final = chunk_index + 1 >= total_chunks;
    if is_final {
        let total_size = tokio::fs::metadata(&temp_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let dest_dir = share_dir(&state, &share_id);
        tokio::fs::create_dir_all(&dest_dir)
            .await
            .map_err(|e| ApiError::internal(format!("Share dir error: {e}")))?;
        let dest_path = dest_dir.join(&file_id);

        if tokio::fs::rename(&temp_path, &dest_path).await.is_err() {
            tokio::fs::copy(&temp_path, &dest_path)
                .await
                .map_err(|e| ApiError::internal(format!("Copy error: {e}")))?;
            let _ = tokio::fs::remove_file(&temp_path).await;
        }

        sqlx::query(
            r#"INSERT OR REPLACE INTO "File" ("id", "createdAt", "name", "size", "shareId")
               VALUES (?, ?, ?, ?, ?)"#,
        )
        .bind(&file_id)
        .bind(now_ms())
        .bind(&file_name)
        .bind(total_size.to_string())
        .bind(&share_id)
        .execute(&state.pool)
        .await?;

        return Ok(Json(json!({
            "id": file_id,
            "name": file_name,
            "size": total_size.to_string(),
            "completed": true,
        })));
    }

    Ok(Json(json!({
        "id": file_id,
        "name": file_name,
        "chunkIndex": chunk_index,
        "completed": false,
    })))
}

pub async fn delete_file(
    State(state): State<AppState>,
    user: AuthUser,
    Path((share_id, file_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    if !is_safe_id(&share_id) || !is_safe_id(&file_id) {
        return Err(ApiError::bad_request("Invalid ID"));
    }
    let row = sqlx::query(r#"SELECT "creatorId" FROM "Share" WHERE "id" = ?"#)
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Share not found"))?;
    let creator: Option<String> = row.try_get("creatorId").ok().flatten();
    if !user.is_admin && creator.as_deref() != Some(&user.id) {
        return Err(ApiError::forbidden("Forbidden"));
    }

    sqlx::query(r#"DELETE FROM "File" WHERE "id" = ? AND "shareId" = ?"#)
        .bind(&file_id)
        .bind(&share_id)
        .execute(&state.pool)
        .await?;
    let _ = tokio::fs::remove_file(share_dir(&state, &share_id).join(&file_id)).await;
    Ok(Json(json!({ "ok": true })))
}

fn build_zip_sync(dir: &PathBuf, files: &[(String, String)], level: i64) -> Result<(), String> {
    let zip_path = dir.join("archive.zip");
    let tmp_path = dir.join("archive.zip.tmp");
    let out = StdFile::create(&tmp_path).map_err(|e| format!("Zip create error: {e}"))?;
    let mut zip = ZipWriter::new(out);

    let method = if level <= 0 {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let opts = SimpleFileOptions::default()
        .compression_method(method)
        .compression_level(Some(level.clamp(0, 9)));

    let mut buf = vec![0u8; 256 * 1024];
    let mut seen = std::collections::HashSet::new();
    for (file_id, file_name) in files {
        let src_path = dir.join(file_id);
        let Ok(mut src) = StdFile::open(&src_path) else {
            continue;
        };
        let mut entry_name = file_name.clone();
        if !seen.insert(entry_name.clone()) {
            entry_name = format!("{file_id}_{file_name}");
            seen.insert(entry_name.clone());
        }
        if zip.start_file(&entry_name, opts).is_err() {
            continue;
        }
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if zip.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    zip.finish().map_err(|e| format!("Zip finish error: {e}"))?;
    std::fs::rename(&tmp_path, &zip_path).map_err(|e| format!("Zip rename error: {e}"))?;
    Ok(())
}

pub async fn complete_share(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !is_safe_id(&share_id) {
        return Err(ApiError::bad_request("Invalid share ID"));
    }

    let share = sqlx::query(
        r#"SELECT "id", "expiration", "description", "creatorId", "reverseShareId" FROM "Share" WHERE "id" = ?"#,
    )
    .bind(&share_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Share not found"))?;

    let files: Vec<(String, String)> = sqlx::query_as(
        r#"SELECT "id", "name" FROM "File" WHERE "shareId" = ? ORDER BY "createdAt" ASC"#,
    )
    .bind(&share_id)
    .fetch_all(&state.pool)
    .await?;

    let multi = files.len() > 1;
    sqlx::query(r#"UPDATE "Share" SET "uploadLocked" = 1, "isZipReady" = ? WHERE "id" = ?"#)
        .bind(!multi)
        .bind(&share_id)
        .execute(&state.pool)
        .await?;

    if multi {
        let pool = state.pool.clone();
        let dir = share_dir(&state, &share_id);
        let sid = share_id.clone();
        tokio::spawn(async move {
            let level = get_config_u64(&pool, "share.zipCompressionLevel", 6).await as i64;
            let res = tokio::task::spawn_blocking(move || build_zip_sync(&dir, &files, level)).await;
            if matches!(res, Ok(Ok(()))) {
                let _ = sqlx::query(r#"UPDATE "Share" SET "isZipReady" = 1 WHERE "id" = ?"#)
                    .bind(&sid)
                    .execute(&pool)
                    .await;
            }
        });
    }

    if let Ok(Some(rev_id)) = share.try_get::<Option<String>, _>("reverseShareId") {
        let _ = sqlx::query(
            r#"UPDATE "ReverseShare" SET "remainingUses" = MAX(0, "remainingUses" - 1) WHERE "id" = ?"#,
        )
        .bind(&rev_id)
        .execute(&state.pool)
        .await;

        let rev_info = sqlx::query(
            r#"SELECT r."sendEmailNotification", u."email" FROM "ReverseShare" r JOIN "User" u ON u."id" = r."creatorId" WHERE r."id" = ?"#,
        )
        .bind(&rev_id)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();

        if let Some(ri) = rev_info {
            if ri.try_get::<bool, _>("sendEmailNotification").unwrap_or(false) {
                let to_email: String = ri.try_get("email").unwrap_or_default();
                let pool = state.pool.clone();
                let sid = share_id.clone();
                tokio::spawn(async move {
                    let app_url = get_config_str(&pool, "general.appUrl").await;
                    let share_url = format!("{}/s/{}", app_url.trim_end_matches('/'), sid);
                    let subj = get_config_str(&pool, "email.reverseShareSubject").await;
                    let msg = get_config_str(&pool, "email.reverseShareMessage")
                        .await
                        .replace("{shareUrl}", &share_url);
                    let _ = send_email(&pool, &to_email, &subj, &msg).await;
                });
            }
        }
    }

    if get_config_bool(&state.pool, "email.enableShareEmailRecipients").await
        && get_config_bool(&state.pool, "smtp.enabled").await
    {
        let recips: Vec<(String,)> =
            sqlx::query_as(r#"SELECT "email" FROM "ShareRecipient" WHERE "shareId" = ?"#)
                .bind(&share_id)
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default();

        if !recips.is_empty() {
            let pool = state.pool.clone();
            let sid = share_id.clone();
            let desc: String = share
                .try_get::<Option<String>, _>("description")
                .ok()
                .flatten()
                .unwrap_or_default();
            let exp_ms: i64 = share.try_get("expiration").unwrap_or(0);
            let exp_str = if exp_ms == 0 {
                "never".to_string()
            } else {
                ms_to_iso(exp_ms)
            };
            let creator_id: Option<String> = share.try_get("creatorId").ok().flatten();
            tokio::spawn(async move {
                let (creator, creator_email) = if let Some(cid) = creator_id {
                    sqlx::query_as::<_, (String, String)>(
                        r#"SELECT "username", "email" FROM "User" WHERE "id" = ?"#,
                    )
                    .bind(&cid)
                    .fetch_optional(&pool)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| ("Someone".into(), "".into()))
                } else {
                    ("Someone".into(), "".into())
                };
                let app_url = get_config_str(&pool, "general.appUrl").await;
                let share_url = format!("{}/s/{}", app_url.trim_end_matches('/'), sid);
                let subj = get_config_str(&pool, "email.shareRecipientsSubject").await;
                let tmpl = get_config_str(&pool, "email.shareRecipientsMessage").await;
                let body = tmpl
                    .replace("{creator}", &creator)
                    .replace("{creatorEmail}", &creator_email)
                    .replace("{shareUrl}", &share_url)
                    .replace("{expires}", &exp_str)
                    .replace("{desc}", &desc);
                for (to_email,) in recips {
                    let _ = send_email(&pool, &to_email, &subj, &body).await;
                }
            });
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": share_id,
            "isZipReady": !multi,
        })),
    ))
}

pub async fn revert_complete(
    State(state): State<AppState>,
    user: AuthUser,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(r#"SELECT "creatorId" FROM "Share" WHERE "id" = ?"#)
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Share not found"))?;
    let creator: Option<String> = row.try_get("creatorId").ok().flatten();
    if !user.is_admin && creator.as_deref() != Some(&user.id) {
        return Err(ApiError::forbidden("Forbidden"));
    }
    sqlx::query(r#"UPDATE "Share" SET "uploadLocked" = 0, "isZipReady" = 0 WHERE "id" = ?"#)
        .bind(&share_id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn get_share(
    State(state): State<AppState>,
    OptionalUser(user): OptionalUser,
    headers: HeaderMap,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (row, pw_hash, max_views) = check_share_access(&state, &share_id, &headers, &user).await?;

    let _ = sqlx::query(r#"UPDATE "Share" SET "views" = "views" + 1 WHERE "id" = ?"#)
        .bind(&share_id)
        .execute(&state.pool)
        .await;

    let files = load_share_files(&state, &share_id).await?;
    let exp: i64 = row.try_get("expiration").unwrap_or(0);
    let created: i64 = row.try_get("createdAt").unwrap_or(0);

    Ok(Json(json!({
        "id": share_id,
        "name": row.try_get::<Option<String>, _>("name").ok().flatten(),
        "description": row.try_get::<Option<String>, _>("description").ok().flatten(),
        "expiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
        "createdAt": ms_to_iso(created),
        "uploadLocked": row.try_get::<bool, _>("uploadLocked").unwrap_or(false),
        "isZipReady": row.try_get::<bool, _>("isZipReady").unwrap_or(false),
        "views": row.try_get::<i64, _>("views").unwrap_or(0) + 1,
        "hasPassword": pw_hash.is_some(),
        "maxViews": max_views,
        "files": files,
    })))
}

pub async fn get_share_metadata(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(
        r#"SELECT s."id", s."name", s."description", s."expiration", s."views", s."isZipReady", sec."password" IS NOT NULL AS "hasPassword"
           FROM "Share" s LEFT JOIN "ShareSecurity" sec ON sec."shareId" = s."id"
           WHERE s."id" = ?"#,
    )
    .bind(&share_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Share not found"))?;

    let exp: i64 = row.try_get("expiration").unwrap_or(0);
    Ok(Json(json!({
        "id": share_id,
        "name": row.try_get::<Option<String>, _>("name").ok().flatten(),
        "description": row.try_get::<Option<String>, _>("description").ok().flatten(),
        "expiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
        "isZipReady": row.try_get::<bool, _>("isZipReady").unwrap_or(false),
        "hasPassword": row.try_get::<bool, _>("hasPassword").unwrap_or(false),
    })))
}

pub async fn get_share_from_owner(
    State(state): State<AppState>,
    user: AuthUser,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(
        r#"SELECT "id", "createdAt", "name", "uploadLocked", "isZipReady", "views", "expiration", "description", "creatorId"
           FROM "Share" WHERE "id" = ?"#,
    )
    .bind(&share_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Share not found"))?;

    let creator: Option<String> = row.try_get("creatorId").ok().flatten();
    if !user.is_admin && creator.as_deref() != Some(&user.id) {
        return Err(ApiError::forbidden("Forbidden"));
    }

    let files = load_share_files(&state, &share_id).await?;
    let exp: i64 = row.try_get("expiration").unwrap_or(0);
    let created: i64 = row.try_get("createdAt").unwrap_or(0);

    Ok(Json(json!({
        "id": share_id,
        "name": row.try_get::<Option<String>, _>("name").ok().flatten(),
        "description": row.try_get::<Option<String>, _>("description").ok().flatten(),
        "expiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
        "createdAt": ms_to_iso(created),
        "uploadLocked": row.try_get::<bool, _>("uploadLocked").unwrap_or(false),
        "isZipReady": row.try_get::<bool, _>("isZipReady").unwrap_or(false),
        "views": row.try_get::<i64, _>("views").unwrap_or(0),
        "files": files,
    })))
}

#[derive(Deserialize)]
pub struct ShareTokenDto {
    pub password: String,
}

pub async fn get_share_token(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
    Json(dto): Json<ShareTokenDto>,
) -> Result<impl IntoResponse, ApiError> {
    let sec = sqlx::query(r#"SELECT "password" FROM "ShareSecurity" WHERE "shareId" = ?"#)
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Share security not found"))?;

    let pw_hash: Option<String> = sec.try_get("password").ok().flatten();
    if let Some(h) = pw_hash {
        if !verify_password(&dto.password, &h) {
            return Err(ApiError::forbidden("Wrong password"));
        }
    }

    let secret = get_config_str(&state.pool, "internal.jwtSecret").await;
    let secure = get_config_bool(&state.pool, "general.secureCookies").await;
    let token = sign_jwt(&format!("share:{share_id}"), 3600 * 12, &secret)?;

    let mut headers = HeaderMap::new();
    let cookie = format_cookie(
        &format!("share_{share_id}_token"),
        &token,
        3600 * 12,
        secure,
        true,
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        headers.append(header::SET_COOKIE, v);
    }

    Ok((headers, Json(json!({ "token": token }))))
}

pub async fn get_my_shares(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT s."id", s."createdAt", s."name", s."views", s."expiration", s."description", s."uploadLocked", s."isZipReady",
                  (SELECT COUNT(*) FROM "File" f WHERE f."shareId" = s."id") AS "fileCount",
                  (SELECT COALESCE(SUM(CAST(f."size" AS INTEGER)), 0) FROM "File" f WHERE f."shareId" = s."id") AS "totalSize",
                  (SELECT sec."password" IS NOT NULL FROM "ShareSecurity" sec WHERE sec."shareId" = s."id") AS "hasPassword"
           FROM "Share" s WHERE s."creatorId" = ? ORDER BY s."createdAt" DESC"#,
    )
    .bind(&user.id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(map_share_list(rows)))
}

pub async fn get_all_shares(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT s."id", s."createdAt", s."name", s."views", s."expiration", s."description", s."uploadLocked", s."isZipReady",
                  u."username" AS "creatorName",
                  (SELECT COUNT(*) FROM "File" f WHERE f."shareId" = s."id") AS "fileCount",
                  (SELECT COALESCE(SUM(CAST(f."size" AS INTEGER)), 0) FROM "File" f WHERE f."shareId" = s."id") AS "totalSize",
                  (SELECT sec."password" IS NOT NULL FROM "ShareSecurity" sec WHERE sec."shareId" = s."id") AS "hasPassword"
           FROM "Share" s LEFT JOIN "User" u ON u."id" = s."creatorId" ORDER BY s."createdAt" DESC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(map_share_list(rows)))
}

fn map_share_list(rows: Vec<sqlx::sqlite::SqliteRow>) -> Vec<Value> {
    rows.into_iter()
        .map(|r| {
            let exp: i64 = r.try_get("expiration").unwrap_or(0);
            let created: i64 = r.try_get("createdAt").unwrap_or(0);
            json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "createdAt": ms_to_iso(created),
                "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
                "description": r.try_get::<Option<String>, _>("description").ok().flatten(),
                "expiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
                "views": r.try_get::<i64, _>("views").unwrap_or(0),
                "uploadLocked": r.try_get::<bool, _>("uploadLocked").unwrap_or(false),
                "isZipReady": r.try_get::<bool, _>("isZipReady").unwrap_or(false),
                "fileCount": r.try_get::<i64, _>("fileCount").unwrap_or(0),
                "size": r.try_get::<i64, _>("totalSize").unwrap_or(0).to_string(),
                "hasPassword": r.try_get::<Option<bool>, _>("hasPassword").ok().flatten().unwrap_or(false),
                "creator": r.try_get::<Option<String>, _>("creatorName").ok().flatten(),
            })
        })
        .collect()
}

pub async fn delete_share(
    State(state): State<AppState>,
    user: AuthUser,
    Path(share_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !is_safe_id(&share_id) {
        return Err(ApiError::bad_request("Invalid share ID"));
    }
    let row = sqlx::query(r#"SELECT "creatorId" FROM "Share" WHERE "id" = ?"#)
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Share not found"))?;
    let creator: Option<String> = row.try_get("creatorId").ok().flatten();
    if !user.is_admin && creator.as_deref() != Some(&user.id) {
        return Err(ApiError::forbidden("Forbidden"));
    }

    sqlx::query(r#"DELETE FROM "Share" WHERE "id" = ?"#)
        .bind(&share_id)
        .execute(&state.pool)
        .await?;
    let _ = tokio::fs::remove_dir_all(share_dir(&state, &share_id)).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    pub download: Option<String>,
}

fn parse_range(range_hdr: &str, total: u64) -> Option<(u64, u64)> {
    let spec = range_hdr.strip_prefix("bytes=")?;
    let (s, e) = spec.split_once('-')?;
    if s.is_empty() {
        let suffix: u64 = e.parse().ok()?;
        if suffix == 0 || total == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = s.parse().ok()?;
    let end: u64 = if e.is_empty() {
        total.checked_sub(1)?
    } else {
        e.parse::<u64>().ok()?.min(total.checked_sub(1)?)
    };
    if start <= end && end < total {
        Some((start, end))
    } else {
        None
    }
}

pub async fn download_file(
    State(state): State<AppState>,
    OptionalUser(user): OptionalUser,
    headers: HeaderMap,
    Path((share_id, file_id)): Path<(String, String)>,
    Query(q): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    if !is_safe_id(&share_id) || !is_safe_id(&file_id) {
        return Err(ApiError::bad_request("Invalid ID"));
    }
    let _ = check_share_access(&state, &share_id, &headers, &user).await?;

    let row = sqlx::query(r#"SELECT "name" FROM "File" WHERE "id" = ? AND "shareId" = ?"#)
        .bind(&file_id)
        .bind(&share_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("File not found"))?;
    let file_name: String = row.try_get("name")?;

    let path = share_dir(&state, &share_id).join(&file_id);
    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiError::not_found("File missing on disk"))?;
    let meta = file
        .metadata()
        .await
        .map_err(|e| ApiError::internal(format!("Metadata error: {e}")))?;
    let total = meta.len();

    let mime = mime_guess::from_path(&file_name)
        .first_or_octet_stream()
        .to_string();
    let inline = q.download.as_deref() == Some("false");
    let disp_type = if inline { "inline" } else { "attachment" };
    let ascii_name: String = file_name
        .chars()
        .map(|c| if c.is_ascii() && c != '"' && c != '\\' { c } else { '_' })
        .collect();
    let disp = format!("{disp_type}; filename=\"{ascii_name}\"");
    let mime_hdr = HeaderValue::from_str(&mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let disp_hdr = HeaderValue::from_str(&disp)
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));

    if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some((start, end)) = parse_range(range_hdr, total) {
            let len = end - start + 1;
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|e| ApiError::internal(format!("Seek error: {e}")))?;
            let limited = file.take(len);
            let stream = ReaderStream::with_capacity(limited, 256 * 1024);
            let mut resp = Response::new(Body::from_stream(stream));
            *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
            let h = resp.headers_mut();
            h.insert(header::CONTENT_TYPE, mime_hdr);
            h.insert(header::CONTENT_DISPOSITION, disp_hdr);
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                h.insert(header::CONTENT_RANGE, cr);
            }
            if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
                h.insert(header::CONTENT_LENGTH, cl);
            }
            return Ok(resp);
        }
    }

    let stream = ReaderStream::with_capacity(file, 256 * 1024);
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, mime_hdr);
    h.insert(header::CONTENT_DISPOSITION, disp_hdr);
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(cl) = HeaderValue::from_str(&total.to_string()) {
        h.insert(header::CONTENT_LENGTH, cl);
    }
    Ok(resp)
}

pub async fn download_zip(
    State(state): State<AppState>,
    OptionalUser(user): OptionalUser,
    headers: HeaderMap,
    Path(share_id): Path<String>,
) -> Result<Response, ApiError> {
    if !is_safe_id(&share_id) {
        return Err(ApiError::bad_request("Invalid share ID"));
    }
    let _ = check_share_access(&state, &share_id, &headers, &user).await?;

    let dir = share_dir(&state, &share_id);
    let zip_path = dir.join("archive.zip");
    if !zip_path.exists() {
        let files: Vec<(String, String)> = sqlx::query_as(
            r#"SELECT "id", "name" FROM "File" WHERE "shareId" = ? ORDER BY "createdAt" ASC"#,
        )
        .bind(&share_id)
        .fetch_all(&state.pool)
        .await?;
        let level = get_config_u64(&state.pool, "share.zipCompressionLevel", 6).await as i64;
        let dir_clone = dir.clone();
        tokio::task::spawn_blocking(move || build_zip_sync(&dir_clone, &files, level))
            .await
            .map_err(|e| ApiError::internal(format!("Zip join error: {e}")))?
            .map_err(ApiError::internal)?;
        let _ = sqlx::query(r#"UPDATE "Share" SET "isZipReady" = 1 WHERE "id" = ?"#)
            .bind(&share_id)
            .execute(&state.pool)
            .await;
    }

    let file = tokio::fs::File::open(&zip_path)
        .await
        .map_err(|_| ApiError::not_found("Archive not available"))?;
    let total = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let stream = ReaderStream::with_capacity(file, 256 * 1024);
    let mut resp = Response::new(Body::from_stream(stream));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{share_id}.zip\"")).unwrap(),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_str(&total.to_string()).unwrap());
    Ok(resp)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReverseShareDto {
    pub share_expiration: String,
    pub max_share_size: String,
    pub send_email_notification: Option<bool>,
    pub max_use_count: Option<i64>,
    pub simplified: Option<bool>,
    pub public_access: Option<bool>,
}

pub async fn create_reverse_share(
    State(state): State<AppState>,
    user: AuthUser,
    Json(dto): Json<CreateReverseShareDto>,
) -> Result<impl IntoResponse, ApiError> {
    let id = Uuid::new_v4().to_string();
    let token = random_share_id(12);
    let now = now_ms();
    let exp_delta = parse_timespan_ms(&dto.share_expiration).unwrap_or(7 * 86_400_000);
    let exp_ms = if exp_delta == 0 { 0 } else { now + exp_delta };
    let max_uses = dto.max_use_count.unwrap_or(1).max(1);
    let send_email = dto.send_email_notification.unwrap_or(false);
    let simplified = dto.simplified.unwrap_or(false);
    let public_access = dto.public_access.unwrap_or(true);

    sqlx::query(
        r#"INSERT INTO "ReverseShare" ("id", "createdAt", "token", "shareExpiration", "maxShareSize", "sendEmailNotification", "remainingUses", "simplified", "publicAccess", "creatorId")
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&id)
    .bind(now)
    .bind(&token)
    .bind(exp_ms)
    .bind(dto.max_share_size.trim())
    .bind(send_email)
    .bind(max_uses)
    .bind(simplified)
    .bind(public_access)
    .bind(&user.id)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "token": token,
            "shareExpiration": if exp_ms == 0 { Value::Null } else { json!(ms_to_iso(exp_ms)) },
            "maxShareSize": dto.max_share_size,
            "remainingUses": max_uses,
            "sendEmailNotification": send_email,
            "simplified": simplified,
            "publicAccess": public_access,
        })),
    ))
}

pub async fn get_reverse_shares(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<impl IntoResponse, ApiError> {
    let rows = sqlx::query(
        r#"SELECT "id", "createdAt", "token", "shareExpiration", "maxShareSize", "sendEmailNotification", "remainingUses", "simplified", "publicAccess"
           FROM "ReverseShare" WHERE "creatorId" = ? ORDER BY "createdAt" DESC"#,
    )
    .bind(&user.id)
    .fetch_all(&state.pool)
    .await?;

    let list: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let exp: i64 = r.try_get("shareExpiration").unwrap_or(0);
            let created: i64 = r.try_get("createdAt").unwrap_or(0);
            json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "createdAt": ms_to_iso(created),
                "token": r.try_get::<String, _>("token").unwrap_or_default(),
                "shareExpiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
                "maxShareSize": r.try_get::<String, _>("maxShareSize").unwrap_or_default(),
                "sendEmailNotification": r.try_get::<bool, _>("sendEmailNotification").unwrap_or(false),
                "remainingUses": r.try_get::<i64, _>("remainingUses").unwrap_or(0),
                "simplified": r.try_get::<bool, _>("simplified").unwrap_or(false),
                "publicAccess": r.try_get::<bool, _>("publicAccess").unwrap_or(true),
            })
        })
        .collect();

    Ok(Json(list))
}

pub async fn get_reverse_share_by_token(
    State(state): State<AppState>,
    OptionalUser(user): OptionalUser,
    Path(token): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(
        r#"SELECT "id", "shareExpiration", "maxShareSize", "remainingUses", "simplified", "publicAccess"
           FROM "ReverseShare" WHERE "token" = ?"#,
    )
    .bind(&token)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::not_found("Reverse share link not found"))?;

    let rem: i64 = row.try_get("remainingUses").unwrap_or(0);
    let pub_access: bool = row.try_get("publicAccess").unwrap_or(true);
    if rem <= 0 {
        return Err(ApiError::not_found("Reverse share link has expired or reached max uses"));
    }
    if !pub_access && user.is_none() {
        return Err(ApiError::forbidden("Sign in required"));
    }

    let exp: i64 = row.try_get("shareExpiration").unwrap_or(0);
    Ok(Json(json!({
        "token": token,
        "shareExpiration": if exp == 0 { Value::Null } else { json!(ms_to_iso(exp)) },
        "maxShareSize": row.try_get::<String, _>("maxShareSize").unwrap_or_default(),
        "remainingUses": rem,
        "simplified": row.try_get::<bool, _>("simplified").unwrap_or(false),
        "publicAccess": pub_access,
    })))
}

pub async fn delete_reverse_share(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let row = sqlx::query(r#"SELECT "creatorId" FROM "ReverseShare" WHERE "id" = ?"#)
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("Reverse share not found"))?;
    let creator: String = row.try_get("creatorId")?;
    if !user.is_admin && creator != user.id {
        return Err(ApiError::forbidden("Forbidden"));
    }
    sqlx::query(r#"DELETE FROM "ReverseShare" WHERE "id" = ?"#)
        .bind(&id)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "ok": true })))
}
