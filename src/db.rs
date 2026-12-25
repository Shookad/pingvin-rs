use chrono::Utc;
use rand::RngCore;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    Row, SqlitePool,
};
use std::{path::Path, str::FromStr, time::Duration};

pub async fn init_pool(db_path: &Path) -> Result<SqlitePool, sqlx::Error> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let opts = SqliteConnectOptions::from_str(&url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;

    ensure_schema(&pool).await?;
    seed_defaults(&pool).await?;
    Ok(pool)
}

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

pub fn ms_to_iso(ms: i64) -> String {
    chrono::DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(Utc::now)
        .to_rfc3339()
}

pub fn parse_timespan_ms(s: &str) -> Option<i64> {
    let trimmed = s.trim().to_lowercase();
    if trimmed.is_empty() || trimmed == "never" || trimmed == "0" || trimmed.starts_with("0 ") {
        return Some(0);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 {
        if let Ok(n) = parts[0].parse::<i64>() {
            let unit = parts[1].trim_end_matches('s');
            let mult = match unit {
                "second" | "sec" => 1_000,
                "minute" | "min" => 60_000,
                "hour" | "hr" => 3_600_000,
                "day" => 86_400_000,
                "week" => 7 * 86_400_000,
                "month" => 30 * 86_400_000,
                "year" => 365 * 86_400_000,
                _ => return None,
            };
            return Some(n.saturating_mul(mult));
        }
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Some(n.saturating_mul(1_000));
    }
    None
}

async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let stmts = [
        r#"CREATE TABLE IF NOT EXISTS "User" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "updatedAt" DATETIME NOT NULL,
            "username" TEXT NOT NULL,
            "email" TEXT NOT NULL,
            "password" TEXT,
            "isAdmin" BOOLEAN NOT NULL DEFAULT false,
            "totpEnabled" BOOLEAN NOT NULL DEFAULT false,
            "totpVerified" BOOLEAN NOT NULL DEFAULT false,
            "totpSecret" TEXT,
            "ldapDN" TEXT
        )"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "User_username_key" ON "User"("username")"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "User_email_key" ON "User"("email")"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "User_ldapDN_key" ON "User"("ldapDN")"#,
        r#"CREATE TABLE IF NOT EXISTS "ReverseShare" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "token" TEXT NOT NULL,
            "shareExpiration" DATETIME NOT NULL,
            "maxShareSize" TEXT NOT NULL,
            "sendEmailNotification" BOOLEAN NOT NULL,
            "remainingUses" INTEGER NOT NULL,
            "simplified" BOOLEAN NOT NULL DEFAULT false,
            "publicAccess" BOOLEAN NOT NULL DEFAULT true,
            "creatorId" TEXT NOT NULL,
            CONSTRAINT "ReverseShare_creatorId_fkey" FOREIGN KEY ("creatorId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "ReverseShare_token_key" ON "ReverseShare"("token")"#,
        r#"CREATE TABLE IF NOT EXISTS "Share" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "name" TEXT,
            "uploadLocked" BOOLEAN NOT NULL DEFAULT false,
            "isZipReady" BOOLEAN NOT NULL DEFAULT false,
            "views" INTEGER NOT NULL DEFAULT 0,
            "expiration" DATETIME NOT NULL,
            "description" TEXT,
            "removedReason" TEXT,
            "creatorId" TEXT,
            "reverseShareId" TEXT,
            "storageProvider" TEXT NOT NULL DEFAULT 'LOCAL',
            CONSTRAINT "Share_creatorId_fkey" FOREIGN KEY ("creatorId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
            CONSTRAINT "Share_reverseShareId_fkey" FOREIGN KEY ("reverseShareId") REFERENCES "ReverseShare" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE TABLE IF NOT EXISTS "File" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "name" TEXT NOT NULL,
            "size" TEXT NOT NULL,
            "shareId" TEXT NOT NULL,
            CONSTRAINT "File_shareId_fkey" FOREIGN KEY ("shareId") REFERENCES "Share" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE TABLE IF NOT EXISTS "ShareSecurity" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "password" TEXT,
            "maxViews" INTEGER,
            "shareId" TEXT,
            CONSTRAINT "ShareSecurity_shareId_fkey" FOREIGN KEY ("shareId") REFERENCES "Share" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "ShareSecurity_shareId_key" ON "ShareSecurity"("shareId")"#,
        r#"CREATE TABLE IF NOT EXISTS "ShareRecipient" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "email" TEXT NOT NULL,
            "shareId" TEXT NOT NULL,
            CONSTRAINT "ShareRecipient_shareId_fkey" FOREIGN KEY ("shareId") REFERENCES "Share" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE TABLE IF NOT EXISTS "RefreshToken" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "token" TEXT NOT NULL,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "expiresAt" DATETIME NOT NULL,
            "userId" TEXT NOT NULL,
            "oauthIDToken" TEXT,
            CONSTRAINT "RefreshToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "RefreshToken_token_key" ON "RefreshToken"("token")"#,
        r#"CREATE TABLE IF NOT EXISTS "LoginToken" (
            "token" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "expiresAt" DATETIME NOT NULL,
            "userId" TEXT NOT NULL,
            "used" BOOLEAN NOT NULL DEFAULT false,
            CONSTRAINT "LoginToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE TABLE IF NOT EXISTS "ResetPasswordToken" (
            "token" TEXT NOT NULL PRIMARY KEY,
            "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "expiresAt" DATETIME NOT NULL,
            "userId" TEXT NOT NULL,
            CONSTRAINT "ResetPasswordToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )"#,
        r#"CREATE UNIQUE INDEX IF NOT EXISTS "ResetPasswordToken_userId_key" ON "ResetPasswordToken"("userId")"#,
        r#"CREATE TABLE IF NOT EXISTS "Config" (
            "updatedAt" DATETIME NOT NULL,
            "name" TEXT NOT NULL,
            "category" TEXT NOT NULL,
            "type" TEXT NOT NULL,
            "defaultValue" TEXT NOT NULL DEFAULT '',
            "value" TEXT,
            "obscured" BOOLEAN NOT NULL DEFAULT false,
            "secret" BOOLEAN NOT NULL DEFAULT true,
            "locked" BOOLEAN NOT NULL DEFAULT false,
            "order" INTEGER NOT NULL,
            PRIMARY KEY ("name", "category")
        )"#,
    ];

    for s in stmts {
        sqlx::query(s).execute(pool).await?;
    }
    Ok(())
}

async fn seed_defaults(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let now = now_ms();
    let defaults: &[(&str, &str, &str, &str, bool, bool, i32)] = &[
        ("general", "appName", "string", "Pingvin Share", false, false, 1),
        ("general", "appUrl", "string", "http://localhost:3000", false, false, 2),
        ("general", "showHomePage", "boolean", "true", false, false, 3),
        ("general", "sessionDuration", "timespan", "3 months", false, true, 4),
        ("general", "secureCookies", "boolean", "false", false, true, 5),
        ("share", "allowRegistration", "boolean", "true", false, false, 10),
        ("share", "allowUnauthenticatedShares", "boolean", "false", false, false, 11),
        ("share", "maxExpiration", "timespan", "0 days", false, false, 12),
        ("share", "shareIdLength", "number", "8", false, false, 13),
        ("share", "maxSize", "filesize", "1000000000", false, false, 14),
        ("share", "chunkSize", "filesize", "10000000", false, false, 15),
        ("share", "autoOpenShareModal", "boolean", "false", false, false, 16),
        ("share", "zipCompressionLevel", "number", "9", false, true, 17),
        ("email", "enableShareEmailRecipients", "boolean", "false", false, false, 20),
        ("email", "shareRecipientsSubject", "string", "Files shared with you", false, true, 21),
        ("email", "shareRecipientsMessage", "text", "Hey!\n\n{creator} ({creatorEmail}) shared some files with you. You can view or download the files with this link: {shareUrl}\n\nThe share will expire {expires}.\n\nNote: {desc}\n\nShared securely with Pingvin Share 🐧", false, true, 22),
        ("email", "reverseShareSubject", "string", "Reverse share link used", false, true, 23),
        ("email", "reverseShareMessage", "text", "Hey!\n\nA share was just created with your reverse share link: {shareUrl}\n\nShared securely with Pingvin Share 🐧", false, true, 24),
        ("smtp", "enabled", "boolean", "false", false, false, 30),
        ("smtp", "host", "string", "", false, true, 31),
        ("smtp", "port", "number", "0", false, true, 32),
        ("smtp", "email", "string", "", false, true, 33),
        ("smtp", "username", "string", "", false, true, 34),
        ("smtp", "password", "string", "", true, true, 35),
        ("smtp", "allowUnauthorizedCertificates", "boolean", "false", false, false, 36),
        ("legal", "enabled", "boolean", "false", false, false, 40),
        ("legal", "imprintText", "text", "", false, false, 41),
        ("legal", "imprintUrl", "string", "", false, false, 42),
        ("legal", "privacyPolicyText", "text", "", false, false, 43),
        ("legal", "privacyPolicyUrl", "string", "", false, false, 44),
    ];

    for &(cat, name, typ, def, obscured, secret, order) in defaults {
        sqlx::query(
            r#"INSERT OR IGNORE INTO "Config"
               ("updatedAt", "name", "category", "type", "defaultValue", "value", "obscured", "secret", "locked", "order")
               VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 0, ?)"#,
        )
        .bind(now)
        .bind(name)
        .bind(cat)
        .bind(typ)
        .bind(def)
        .bind(obscured)
        .bind(secret)
        .bind(order)
        .execute(pool)
        .await?;
    }

    let existing: Option<(Option<String>,)> = sqlx::query_as(
        r#"SELECT "value" FROM "Config" WHERE "category" = 'internal' AND "name" = 'jwtSecret'"#,
    )
    .fetch_optional(pool)
    .await?;

    if existing.and_then(|r| r.0).unwrap_or_default().is_empty() {
        let mut bytes = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut bytes);
        use base64::Engine;
        let secret = base64::engine::general_purpose::STANDARD.encode(bytes);
        sqlx::query(
            r#"INSERT OR REPLACE INTO "Config"
               ("updatedAt", "name", "category", "type", "defaultValue", "value", "obscured", "secret", "locked", "order")
               VALUES (?, 'jwtSecret', 'internal', 'string', '', ?, 0, 1, 1, 0)"#,
        )
        .bind(now)
        .bind(secret)
        .execute(pool)
        .await?;
    }

    Ok(())
}

pub async fn get_config_str(pool: &SqlitePool, key: &str) -> String {
    let Some((cat, name)) = key.split_once('.') else {
        return String::new();
    };
    let row = sqlx::query(
        r#"SELECT COALESCE("value", "defaultValue") AS v FROM "Config" WHERE "category" = ? AND "name" = ?"#,
    )
    .bind(cat)
    .bind(name)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    row.and_then(|r| r.try_get::<String, _>("v").ok())
        .unwrap_or_default()
}

pub async fn get_config_bool(pool: &SqlitePool, key: &str) -> bool {
    get_config_str(pool, key).await.eq_ignore_ascii_case("true")
}

pub async fn get_config_u64(pool: &SqlitePool, key: &str, fallback: u64) -> u64 {
    get_config_str(pool, key)
        .await
        .trim()
        .parse::<u64>()
        .unwrap_or(fallback)
}
