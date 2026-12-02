use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::Utc;
use riskguard_core::models::{
    AdminConfig, KeywordMatchType, KeywordScope, ListType, Platform, QuotaRule, ScheduleRule,
    SiteMatchType, TypingSubmission, UninstallToken,
};
use riskguard_core::RiskGuardEngine;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

/// Lightweight authenticated local HTTP/JSON IPC server for the Flutter Desktop UI
/// and the Manifest V3 Browser Extension.
pub async fn run_ipc_server(
    bind_addr: SocketAddr,
    engine: Arc<Mutex<RiskGuardEngine>>,
    boot_instant: Instant,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!("RiskGuard IPC API listening on http://{bind_addr}");

    loop {
        let (mut stream, _) = listener.accept().await?;
        let eng = Arc::clone(&engine);

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            let (status, body) = handle_http_request(&raw, &eng, boot_instant);
            let body_str = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type, X-Admin-Session\r\nAccess-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            if let Err(e) = stream.write_all(resp.as_bytes()).await {
                warn!("IPC write error: {e}");
            }
        });
    }
}

pub fn handle_http_request(
    raw: &str,
    engine: &Arc<Mutex<RiskGuardEngine>>,
    boot_instant: Instant,
) -> (&'static str, Value) {
    let mut lines = raw.lines();
    let Some(req_line) = lines.next() else {
        return ("400 Bad Request", json!({ "error": "Empty request" }));
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");

    if method == "OPTIONS" {
        return ("200 OK", json!({ "ok": true }));
    }

    let mut admin_token: Option<String> = None;
    for line in &mut lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("x-admin-session") {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    admin_token = Some(trimmed.to_string());
                }
            }
        }
    }

    let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("").trim();
    let now = Utc::now();
    let now_ts = now.timestamp();
    let mono_ms = boot_instant.elapsed().as_millis() as u64;

    let guard = engine.lock().unwrap();
    let session = admin_token.as_deref();

    match (method, path) {
        ("GET", "/health") => (
            "200 OK",
            json!({
                "service": "riskguard-daemon",
                "vendor": "Risk Technologies",
                "status": "running",
                "timestamp": now_ts
            }),
        ),

        ("GET", "/api/v1/status") => {
            let cfg = guard.get_config();
            let sites = guard.list_site_rules();
            let keywords = guard.list_keyword_rules();
            let apps = guard.list_app_rules();
            let schedules = guard.list_schedules();
            let quotas = guard.list_quotas();
            let pending = guard.list_pending_changes();
            let usage = guard.list_today_usage(now);
            let integrity = guard.verify_integrity().unwrap_or(false);
            match (cfg, sites, keywords, apps, schedules, quotas, pending, usage) {
                (Ok(cfg), Ok(s), Ok(k), Ok(a), Ok(sc), Ok(q), Ok(p), Ok(u)) => (
                    "200 OK",
                    json!({
                        "vendor": "Risk Technologies",
                        "product": "RiskGuard",
                        "integrity_ok": integrity,
                        "bundled_adult_domains": guard.bundled_lists().adult_domains.len(),
                        "bundled_adult_keywords": guard.bundled_lists().adult_keywords.len(),
                        "config": cfg,
                        "counts": {
                            "sites": s.len(),
                            "keywords": k.len(),
                            "apps": a.len(),
                            "schedules": sc.len(),
                            "quotas": q.len(),
                            "pending_changes": p.len(),
                        },
                        "today_usage": u,
                    }),
                ),
                _ => ("500 Internal Server Error", json!({ "error": "Failed loading status" })),
            }
        }

        // --- Real-Time Evaluation ---
        ("POST", "/api/v1/evaluate/site") => {
            #[derive(Deserialize)]
            struct Req {
                target: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.check_site(&r.target, now)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/evaluate/keywords") => {
            #[derive(Deserialize)]
            struct Req {
                text: String,
                scope: KeywordScope,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.check_keywords(&r.text, r.scope)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/evaluate/app") => {
            #[derive(Deserialize)]
            struct Req {
                identifier: String,
                platform: Platform,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => match guard.check_app(&r.identifier, r.platform, now) {
                    Ok((dec, quota)) => (
                        "200 OK",
                        json!({
                            "decision": dec,
                            "quota_remaining_seconds": quota.map(|q| q.remaining_seconds),
                        }),
                    ),
                    Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
                },
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }

        // --- Rules: Sites ---
        ("GET", "/api/v1/rules/sites") => to_response(guard.list_site_rules()),
        ("POST", "/api/v1/rules/sites") => {
            #[derive(Deserialize)]
            struct Req {
                pattern: String,
                match_type: SiteMatchType,
                list_type: ListType,
                category: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.add_site_rule(
                    &r.pattern,
                    r.match_type,
                    r.list_type,
                    &r.category,
                    session,
                    now_ts,
                )),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/rules/sites/") => {
            let id = &p["/api/v1/rules/sites/".len()..];
            to_response(guard.remove_site_rule(id, session, now_ts))
        }

        // --- Rules: Keywords ---
        ("GET", "/api/v1/rules/keywords") => to_response(guard.list_keyword_rules()),
        ("POST", "/api/v1/rules/keywords") => {
            #[derive(Deserialize)]
            struct Req {
                keyword: String,
                match_type: KeywordMatchType,
                list_type: ListType,
                scope: KeywordScope,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.add_keyword_rule(
                    &r.keyword,
                    r.match_type,
                    r.list_type,
                    r.scope,
                    session,
                    now_ts,
                )),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/rules/keywords/") => {
            let id = &p["/api/v1/rules/keywords/".len()..];
            to_response(guard.remove_keyword_rule(id, session, now_ts))
        }

        // --- Rules: Apps ---
        ("GET", "/api/v1/rules/apps") => to_response(guard.list_app_rules()),
        ("POST", "/api/v1/rules/apps") => {
            #[derive(Deserialize)]
            struct Req {
                platform: Platform,
                identifier: String,
                display_name: String,
                list_type: ListType,
                category: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.add_app_rule(
                    r.platform,
                    &r.identifier,
                    &r.display_name,
                    r.list_type,
                    &r.category,
                    session,
                    now_ts,
                )),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/rules/apps/") => {
            let id = &p["/api/v1/rules/apps/".len()..];
            to_response(guard.remove_app_rule(id, session, now_ts))
        }

        // --- Schedules & Quotas ---
        ("GET", "/api/v1/schedules") => to_response(guard.list_schedules()),
        ("POST", "/api/v1/schedules") => match serde_json::from_str::<ScheduleRule>(body_str) {
            Ok(r) => to_response(guard.add_schedule(r, session, now_ts)),
            Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
        },
        ("DELETE", p) if p.starts_with("/api/v1/schedules/") => {
            let id = &p["/api/v1/schedules/".len()..];
            to_response(guard.remove_schedule(id, session, now_ts))
        }

        ("GET", "/api/v1/quotas") => to_response(guard.list_quotas()),
        ("POST", "/api/v1/quotas") => match serde_json::from_str::<QuotaRule>(body_str) {
            Ok(r) => to_response(guard.add_or_tighten_quota(r, session, now_ts)),
            Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
        },
        ("DELETE", p) if p.starts_with("/api/v1/quotas/") => {
            let id = &p["/api/v1/quotas/".len()..];
            to_response(guard.remove_quota(id, session, now_ts))
        }

        ("GET", "/api/v1/usage/today") => to_response(guard.list_today_usage(now)),
        ("GET", "/api/v1/audit") => to_response(guard.list_audit_log(100)),

        // --- Admin Mode, 24h Cooldown, Long-Text Typing, Uninstall Token ---
        ("GET", "/api/v1/admin/config") => to_response(guard.get_config()),
        ("PUT", "/api/v1/admin/config") => match serde_json::from_str::<AdminConfig>(body_str) {
            Ok(cfg) => to_response(guard.update_admin_config(cfg, session, now_ts)),
            Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
        },
        ("POST", "/api/v1/admin/pin") => {
            #[derive(Deserialize)]
            struct Req {
                pin: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.set_admin_pin(&r.pin, session, now_ts)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/admin/cooldowns") => to_response(guard.list_pending_changes()),
        ("POST", "/api/v1/admin/cooldown/start") => {
            #[derive(Deserialize)]
            struct Req {
                pin: String,
                action_summary: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.start_cooldown_unlock(
                    &r.pin,
                    &r.action_summary,
                    now_ts,
                    mono_ms,
                )),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", p) if p.starts_with("/api/v1/admin/cooldown/") && p.ends_with("/refresh") => {
            let id = &p["/api/v1/admin/cooldown/".len()..p.len() - "/refresh".len()];
            to_response(guard.refresh_cooldown(id, now_ts, mono_ms))
        }
        ("POST", p) if p.starts_with("/api/v1/admin/cooldown/") && p.ends_with("/cancel") => {
            let id = &p["/api/v1/admin/cooldown/".len()..p.len() - "/cancel".len()];
            to_response(guard.cancel_pending_change(id, now_ts))
        }
        ("POST", p) if p.starts_with("/api/v1/admin/cooldown/") && p.ends_with("/claim") => {
            let id = &p["/api/v1/admin/cooldown/".len()..p.len() - "/claim".len()];
            #[derive(Deserialize)]
            struct Req {
                pin: String,
                verified_typing_challenge_id: Option<String>,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.claim_cooldown_session(
                    &r.pin,
                    id,
                    r.verified_typing_challenge_id.as_deref(),
                    now_ts,
                    mono_ms,
                )),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/admin/typing/start") => {
            #[derive(Deserialize)]
            struct Req {
                pin: String,
            }
            match serde_json::from_str::<Req>(body_str) {
                Ok(r) => to_response(guard.start_typing_challenge(&r.pin, now_ts)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/admin/typing/submit") => {
            match serde_json::from_str::<TypingSubmission>(body_str) {
                Ok(sub) => to_response(guard.submit_typing_challenge(&sub, now_ts)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/admin/session/lock") => match session {
            Some(tok) => to_response(guard.lock_admin_session(tok, now_ts)),
            None => ("400 Bad Request", json!({ "error": "Missing X-Admin-Session header" })),
        },
        ("POST", "/api/v1/admin/uninstall-token") => {
            to_response(guard.issue_uninstall_token(session, now_ts))
        }
        ("POST", "/api/v1/admin/uninstall-token/verify") => {
            match serde_json::from_str::<UninstallToken>(body_str) {
                Ok(tok) => to_response(guard.verify_uninstall_token(&tok, now_ts)),
                Err(e) => ("400 Bad Request", json!({ "error": e.to_string() })),
            }
        }

        _ => ("404 Not Found", json!({ "error": format!("Unknown route: {method} {path}") })),
    }
}

fn to_response<T: serde::Serialize>(res: riskguard_core::error::Result<T>) -> (&'static str, Value) {
    match res {
        Ok(val) => ("200 OK", serde_json::to_value(val).unwrap_or(json!({}))),
        Err(e) => ("403 Forbidden", json!({ "error": e.to_string() })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_handles_site_evaluation_and_admin_lock() {
        let engine = Arc::new(Mutex::new(
            RiskGuardEngine::open_in_memory(b"ipc-test-key-32-bytes-long-0000!".to_vec()).unwrap(),
        ));
        let boot = Instant::now();

        let (st, val) = handle_http_request("GET /health HTTP/1.1\r\n\r\n", &engine, boot);
        assert_eq!(st, "200 OK");
        assert_eq!(val["vendor"], "Risk Technologies");

        let req = "POST /api/v1/evaluate/site HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"target\":\"https://xvideos.com/test\"}";
        let (st2, val2) = handle_http_request(req, &engine, boot);
        assert_eq!(st2, "200 OK");
        assert_eq!(val2["allowed"], false);
        assert_eq!(val2["reason"], "adult_domain");
    }
}
