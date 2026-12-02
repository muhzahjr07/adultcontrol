mod dns;
mod ipc;
mod process_guard;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use clap::Parser;
use rand::RngCore;
use riskguard_core::RiskGuardEngine;
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(
    name = "riskguard-daemon",
    about = "RiskGuard Privileged Enforcement Service (Risk Technologies)"
)]
struct Args {
    /// Directory storing the HMAC-sealed policy DB and seal key.
    #[arg(long, default_value = "/var/lib/riskguard")]
    data_dir: PathBuf,

    /// Local UDP bind address for the RiskGuard DNS filter.
    #[arg(long, default_value = "127.0.0.1:5353")]
    dns_bind: SocketAddr,

    /// Upstream DNS resolver used for allowed domains.
    #[arg(long, default_value = "1.1.1.1:53")]
    upstream_dns: SocketAddr,

    /// Local HTTP/JSON IPC bind address for the Flutter UI & Browser Extension.
    #[arg(long, default_value = "127.0.0.1:17420")]
    ipc_bind: SocketAddr,

    /// Process monitor poll interval in seconds.
    #[arg(long, default_value_t = 2)]
    process_poll_secs: u64,

    /// Terminate blocked desktop processes when matched.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
    enforce_process_kill: bool,
}

fn load_or_create_seal_key(data_dir: &Path) -> std::io::Result<Vec<u8>> {
    fs::create_dir_all(data_dir)?;
    let key_path = data_dir.join("seal.key");
    if key_path.exists() {
        let hex_key = fs::read_to_string(&key_path)?;
        if let Ok(bytes) = hex::decode(hex_key.trim()) {
            if bytes.len() >= 32 {
                return Ok(bytes);
            }
        }
    }
    let mut key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    fs::write(&key_path, hex::encode(&key))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "riskguard_daemon=info".into()),
        )
        .init();

    let args = Args::parse();
    info!("Starting RiskGuard Daemon (Risk Technologies)...");

    let seal_key = match load_or_create_seal_key(&args.data_dir) {
        Ok(k) => k,
        Err(e) => {
            error!("Failed initializing seal key: {e}");
            std::process::exit(1);
        }
    };

    let db_path = args.data_dir.join("riskguard.db");
    let engine = match RiskGuardEngine::open(&db_path, seal_key) {
        Ok(eng) => Arc::new(Mutex::new(eng)),
        Err(e) => {
            error!("Failed opening RiskGuard policy database: {e}");
            std::process::exit(1);
        }
    };

    {
        let guard = engine.lock().unwrap();
        match guard.verify_integrity() {
            Ok(true) => info!("Policy HMAC seal & audit hash-chain verified OK."),
            Ok(false) => error!("WARNING: Audit log hash-chain verification failed!"),
            Err(e) => error!("WARNING: Policy HMAC seal verification failed: {e}"),
        }
    }

    let boot_instant = Instant::now();

    let dns_engine = Arc::clone(&engine);
    let dns_task = tokio::spawn(async move {
        if let Err(e) = dns::run_dns_server(args.dns_bind, args.upstream_dns, dns_engine).await {
            error!("DNS server failed: {e}");
        }
    });

    let proc_engine = Arc::clone(&engine);
    let proc_task = tokio::spawn(async move {
        process_guard::run_process_guard(
            proc_engine,
            boot_instant,
            args.process_poll_secs,
            args.enforce_process_kill,
        )
        .await;
    });

    let ipc_engine = Arc::clone(&engine);
    let ipc_task = tokio::spawn(async move {
        if let Err(e) = ipc::run_ipc_server(args.ipc_bind, ipc_engine, boot_instant).await {
            error!("IPC server failed: {e}");
        }
    });

    let _ = tokio::join!(dns_task, proc_task, ipc_task);
}
