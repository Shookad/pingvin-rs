use crate::db::get_config_str;
use lettre::{
    message::header::ContentType,
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use sqlx::SqlitePool;

pub async fn send_email(
    pool: &SqlitePool,
    to_email: &str,
    subject: &str,
    body: &str,
) -> Result<(), String> {
    if !get_config_str(pool, "smtp.enabled")
        .await
        .eq_ignore_ascii_case("true")
    {
        return Err("SMTP is disabled".to_string());
    }

    let host = get_config_str(pool, "smtp.host").await;
    let port: u16 = get_config_str(pool, "smtp.port")
        .await
        .parse()
        .unwrap_or(587);
    let from_email = get_config_str(pool, "smtp.email").await;
    let username = get_config_str(pool, "smtp.username").await;
    let password = get_config_str(pool, "smtp.password").await;

    if host.is_empty() || from_email.is_empty() {
        return Err("SMTP host or sender email is not configured".to_string());
    }

    let email = Message::builder()
        .from(
            from_email
                .parse()
                .map_err(|e| format!("Invalid sender email: {e}"))?,
        )
        .to(to_email
            .parse()
            .map_err(|e| format!("Invalid recipient email: {e}"))?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|e| format!("Failed to build email: {e}"))?;

    let mut builder = if port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
            .map_err(|e| format!("SMTP relay error: {e}"))?
            .port(port)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
            .map_err(|e| format!("SMTP starttls error: {e}"))?
            .port(port)
    };

    if !username.is_empty() || !password.is_empty() {
        builder = builder.credentials(Credentials::new(username, password));
    }

    let mailer = builder.build();
    mailer
        .send(email)
        .await
        .map_err(|e| format!("SMTP send error: {e}"))?;

    Ok(())
}
