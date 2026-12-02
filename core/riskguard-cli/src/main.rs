use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use clap::{Parser, Subcommand};
use riskguard_core::models::{KeywordScope, UninstallToken};
use riskguard_core::RiskGuardEngine;

#[derive(Parser)]
#[command(
    name = "riskguard-cli",
    about = "RiskGuard Admin & Token-Gated Uninstall CLI (Risk Technologies)"
)]
struct Cli {
    #[arg(long, default_value = "/var/lib/riskguard")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify policy HMAC seal and audit log hash chain.
    VerifyIntegrity,
    /// Test whether a site/URL would be allowed or blocked right now.
    CheckSite { target: String },
    /// Test whether a text snippet triggers keyword filtering.
    CheckKeywords { text: String },
    /// Validate a signed Uninstall Token (issued after Admin 24h wait or Long-Text typing)
    /// before OS uninstaller removes RiskGuard.
    VerifyUninstallToken {
        /// JSON string of the UninstallToken issued by RiskGuard Admin Mode.
        #[arg(long)]
        token_json: String,
    },
}

fn open_engine(data_dir: &Path) -> Result<RiskGuardEngine, String> {
    let key_path = data_dir.join("seal.key");
    let hex_key = fs::read_to_string(&key_path)
        .map_err(|e| format!("Could not read seal key at {}: {e}", key_path.display()))?;
    let seal_key = hex::decode(hex_key.trim()).map_err(|e| format!("Invalid seal key: {e}"))?;
    let db_path = data_dir.join("riskguard.db");
    RiskGuardEngine::open(&db_path, seal_key).map_err(|e| format!("Failed opening DB: {e}"))
}

fn main() {
    let cli = Cli::parse();
    let engine = match open_engine(&cli.data_dir) {
        Ok(e) => e,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            std::process::exit(1);
        }
    };

    match cli.command {
        Commands::VerifyIntegrity => match engine.verify_integrity() {
            Ok(true) => println!("OK: Policy HMAC seal and hash-chained audit log verified."),
            Ok(false) => {
                eprintln!("FAIL: Audit log hash chain integrity failure.");
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                std::process::exit(2);
            }
        },
        Commands::CheckSite { target } => match engine.check_site(&target, Utc::now()) {
            Ok(dec) => println!("{}", serde_json::to_string_pretty(&dec).unwrap()),
            Err(e) => {
                eprintln!("ERROR: {e}");
                std::process::exit(1);
            }
        },
        Commands::CheckKeywords { text } => match engine.check_keywords(&text, KeywordScope::All) {
            Ok(dec) => println!("{}", serde_json::to_string_pretty(&dec).unwrap()),
            Err(e) => {
                eprintln!("ERROR: {e}");
                std::process::exit(1);
            }
        },
        Commands::VerifyUninstallToken { token_json } => {
            let token: UninstallToken = match serde_json::from_str(&token_json) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("INVALID_TOKEN_JSON: {e}");
                    std::process::exit(3);
                }
            };
            match engine.verify_uninstall_token(&token, Utc::now().timestamp()) {
                Ok(()) => println!("UNINSTALL_AUTHORIZED"),
                Err(e) => {
                    eprintln!("UNINSTALL_DENIED: {e}");
                    std::process::exit(4);
                }
            }
        }
    }
}
