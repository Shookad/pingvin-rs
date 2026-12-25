# pingvin-rs

Lightweight, single-binary Rust replacement for [Pingvin Share](https://github.com/stonith404/pingvin-share), built with Axum, Tokio, and SQLx (SQLite WAL).

## Resource Comparison (ct105)

| Metric | `stonith404/pingvin-share:latest` | `pingvin-rs:latest` |
| --- | --- | --- |
| Docker Image | `817 MB` | `28.7 MB` (`8.41 MB` compressed) |
| Idle RAM | `180.7 MiB` | `1.74 MiB` |

## Features

- **Drop-in SQLite & Disk Compatibility:** Uses existing `pingvin-share.db` (`User`, `Share`, `File`, `ShareSecurity`, `ShareRecipient`, `ReverseShare`, `Config`, `RefreshToken`, `OAuthUser`, `ResetPasswordToken`) with `$argon2id$` password verification and Prisma-compatible millisecond timestamps.
- **Constant-Memory Streaming I/O:** Chunked uploads streamed directly to disk (`_temp` -> `uploads/shares/<shareId>/<fileId>`), HTTP `Range` (`206 Partial Content`) downloads, inline media/PDF/text previews (`?download=false`), and background ZIP archive creation.
- **Auth & Security:** JWT + HTTP-only refresh cookies, TOTP 2FA, password reset via SMTP (`lettre`), and OAuth/OIDC (Google, GitHub, Discord, Microsoft, generic OIDC discovery).
- **Reverse Shares & Cleanup:** Public/authenticated reverse share links with remaining-use tracking and a background expiration cleanup task.
- **Embedded Web UI:** Single-file dark/light SPA with chunked upload progress/speed/ETA, offline pure-JS QR code SVG generator, 2FA setup, and Admin panel (settings, users, all shares, logo upload, SMTP test).

## Quick Start (Docker)

```bash
docker build -t pingvin-rs:latest .
docker run -d \
  --name pingvin-share \
  -p 3000:3000 \
  -v /opt/pingvin-share/data:/data \
  -v /opt/pingvin-share/images:/images \
  pingvin-rs:latest
```
