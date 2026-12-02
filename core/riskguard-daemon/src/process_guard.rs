use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use riskguard_core::models::{Platform, TargetType};
use riskguard_core::RiskGuardEngine;
use sysinfo::{ProcessesToUpdate, System};
use tracing::{info, warn};

pub fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

/// Periodically scans running desktop processes, tracks quota usage, and enforces
/// app blocklists, schedules, and daily time limits.
pub async fn run_process_guard(
    engine: Arc<Mutex<RiskGuardEngine>>,
    boot_instant: Instant,
    poll_interval_secs: u64,
    enforce_kill: bool,
) {
    let platform = current_platform();
    let mut sys = System::new();
    let mut interval = tokio::time::interval(Duration::from_secs(poll_interval_secs.max(1)));
    info!(
        "RiskGuard process guard active (platform={:?}, poll={}s, enforce_kill={})",
        platform, poll_interval_secs, enforce_kill
    );

    loop {
        interval.tick().await;
        sys.refresh_processes(ProcessesToUpdate::All, true);

        let now = Utc::now();
        let mono_ms = boot_instant.elapsed().as_millis() as u64;

        let quotas = {
            let guard = engine.lock().unwrap();
            guard.list_quotas().unwrap_or_default()
        };

        let mut counted_quota_apps: HashSet<String> = HashSet::new();

        for (pid, proc_info) in sys.processes() {
            let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }

            // Record active running seconds for quota-tracked apps (deduplicated per process name)
            let has_quota = quotas.iter().any(|q| {
                q.enabled
                    && q.target_type == TargetType::App
                    && q.target_identifier.eq_ignore_ascii_case(&name)
            });
            if has_quota && counted_quota_apps.insert(name.clone()) {
                let guard = engine.lock().unwrap();
                let _ = guard.record_usage(
                    TargetType::App,
                    &name,
                    poll_interval_secs,
                    now,
                    mono_ms,
                );
            }

            // Check policy decision
            let decision = {
                let guard = engine.lock().unwrap();
                guard.check_app(&name, platform, now)
            };

            if let Ok((dec, _)) = decision {
                if !dec.allowed {
                    warn!(
                        "App blocked: {} (pid={}, reason={:?}, rule={:?})",
                        name, pid, dec.reason, dec.matched_rule
                    );
                    if enforce_kill {
                        let killed = proc_info.kill();
                        info!("Terminated blocked process {} (pid={}): {}", name, pid, killed);
                    }
                }
            }
        }
    }
}
