mod mcp;
mod server;
mod storage;

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;

use honeyenv_core::canary::{bundle_to_json, detect_canary_leaks, generate_bundle, render_dotenv};
use honeyenv_core::ledger::simulate_attack_json;
use honeyenv_core::scanner::{
    report_to_json, report_to_sarif, scan_text, summarize_report, Severity,
};
use honeyenv_core::svg::render_scorecard_svg;
use honeyenv_core::worker::generate_cloudflare_worker;

use crate::mcp::run_mcp_server;
use crate::server::run_trap_server;
use crate::storage::{
    append_alert, collect_scan_files, ensure_master_key, escape_for_hook_reason, json_str_field,
    load_manifest, load_master_key, now_epoch, save_manifest, verify_alerts_file,
};

const VERSION: &str = "0.1.0";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("honeyenv {VERSION}");
        return;
    }

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let res = match args[0].as_str() {
        "init" | "arm" => cmd_arm(&cwd, &args[1..]),
        "scan" => cmd_scan(&cwd, &args[1..]),
        "trap" | "serve" | "ui" => cmd_trap(&cwd, &args[1..]),
        "hook" => cmd_hook(&cwd, &args[1..]),
        "simulate" => cmd_simulate(&args[1..]),
        "ledger" => cmd_ledger(&cwd, &args[1..]),
        "worker" => {
            print!("{}", generate_cloudflare_worker());
            Ok(())
        }
        "mcp" => run_mcp_server(&cwd),
        other => Err(format!(
            "unknown subcommand '{other}'. Run `honeyenv --help`."
        )),
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn print_help() {
    println!(
        r#"honeyenv {VERSION} — Active Canary Keys, Trap Server & Supply-Chain Guard for AI Coding Agents

USAGE:
  honeyenv arm [--out .env.honey] [--trap-url URL] [--format text|json|env]
  honeyenv scan [PATH] [--format text|json|sarif|svg] [--light] [--fail-on critical|high|medium]
  honeyenv trap [--port 8787] [--tarpit] [--max-requests N]
  honeyenv ui [--port 8787]
  honeyenv hook check [--format json]           (reads PreToolUse JSON from stdin)
  honeyenv hook install [--project|--global] [--dry-run] [--print-config]
  honeyenv simulate [skill|wfx-ci|mcp-exfil]
  honeyenv ledger verify
  honeyenv worker                               (prints 35-line Cloudflare Worker trap)
  honeyenv mcp                                  (MCP 2025-11-25 stdio server)
"#
    );
}

fn cmd_arm(cwd: &Path, args: &[String]) -> Result<(), String> {
    let mut out_path = PathBuf::from(".env.honey");
    let mut trap_url = "http://127.0.0.1:8787".to_string();
    let mut format = "text".to_string();
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--trap-url" if i + 1 < args.len() => {
                trap_url = args[i + 1].clone();
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].clone();
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let key = ensure_master_key(cwd)?;
    let placement = out_path.display().to_string();
    let bundle = generate_bundle(&key, now_epoch(), &trap_url, &placement);
    let dotenv = render_dotenv(&bundle, &trap_url);

    if !dry_run {
        let target = if out_path.is_absolute() {
            out_path.clone()
        } else {
            cwd.join(&out_path)
        };
        fs::write(&target, &dotenv).map_err(|e| format!("write {}: {e}", target.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
        }
        save_manifest(cwd, &trap_url, &bundle)?;
    }

    match format.as_str() {
        "json" => println!("{}", bundle_to_json(&bundle, &trap_url)),
        "env" => print!("{dotenv}"),
        _ => {
            println!(
                "🍯 honeyenv armed {} HMAC-SHA256 decoy credentials -> {}",
                bundle.len(),
                placement
            );
            for r in &bundle {
                println!(
                    "   {}  {}  (sha256:{}…)",
                    r.canary_id,
                    r.env_var,
                    &r.sha256_fingerprint[..12]
                );
            }
            println!("   Trap URL: {trap_url}");
            println!(
                "   Next: run `honeyenv trap` in one terminal or `honeyenv hook install --project`"
            );
        }
    }
    Ok(())
}

fn cmd_scan(cwd: &Path, args: &[String]) -> Result<(), String> {
    let mut target = cwd.to_path_buf();
    let mut format = "text".to_string();
    let mut dark = true;
    let mut fail_on: Option<Severity> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].clone();
                i += 2;
            }
            "--light" => {
                dark = false;
                i += 1;
            }
            "--fail-on" if i + 1 < args.len() => {
                fail_on = match args[i + 1].as_str() {
                    "critical" => Some(Severity::Critical),
                    "high" => Some(Severity::High),
                    "medium" => Some(Severity::Medium),
                    "low" => Some(Severity::Low),
                    other => return Err(format!("invalid --fail-on value '{other}'")),
                };
                i += 2;
            }
            arg if !arg.starts_with('-') => {
                let p = PathBuf::from(arg);
                target = if p.is_absolute() { p } else { cwd.join(p) };
                i += 1;
            }
            _ => i += 1,
        }
    }

    let files = collect_scan_files(&target);
    let mut findings = Vec::new();
    for (file, content) in &files {
        findings.extend(scan_text(file, content));
    }
    let report = summarize_report(files.len(), findings);
    let (_trap, armed) = load_manifest(cwd);

    match format.as_str() {
        "json" => println!("{}", report_to_json(&report)),
        "sarif" => println!("{}", report_to_sarif(&report)),
        "svg" => println!("{}", render_scorecard_svg(&report, armed.len(), dark)),
        _ => {
            println!(
                "🍯 honeyenv scan: {} files | score {}/100 | {}",
                report.files_scanned, report.score, report.verdict
            );
            for f in &report.findings {
                println!(
                    "  [{}][{}] {}:{} — {}\n     evidence: {}\n     fix: {}",
                    f.severity.as_str().to_uppercase(),
                    f.rule_id,
                    f.file,
                    f.line,
                    f.title,
                    f.evidence,
                    f.remediation
                );
            }
        }
    }

    if let Some(min_sev) = fail_on {
        if report.findings.iter().any(|f| f.severity >= min_sev) {
            process::exit(2);
        }
    }
    Ok(())
}

fn cmd_trap(cwd: &Path, args: &[String]) -> Result<(), String> {
    let mut port = 8787u16;
    let mut tarpit = false;
    let mut max_requests = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().map_err(|_| "invalid --port")?;
                i += 2;
            }
            "--tarpit" => {
                tarpit = true;
                i += 1;
            }
            "--max-requests" if i + 1 < args.len() => {
                max_requests = Some(args[i + 1].parse().map_err(|_| "invalid --max-requests")?);
                i += 2;
            }
            _ => i += 1,
        }
    }
    run_trap_server(cwd.to_path_buf(), port, tarpit, max_requests)
}

fn cmd_hook(cwd: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("check");
    if sub == "install" {
        let print_only = args.iter().any(|a| a == "--print-config");
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let is_global = args.iter().any(|a| a == "--global");
        let snippet = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|WebFetch|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "honeyenv hook check --format json"
          }
        ]
      }
    ]
  }
}"#;
        if print_only || dry_run {
            println!("{snippet}");
            return Ok(());
        }
        let target_dir = if is_global {
            let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".claude")
        } else {
            cwd.join(".claude")
        };
        fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
        let settings_path = target_dir.join("settings.json");
        if settings_path.exists() {
            let existing = fs::read_to_string(&settings_path).unwrap_or_default();
            if existing.contains("honeyenv hook check") {
                println!(
                    "✓ honeyenv PreToolUse hook already installed in {}",
                    settings_path.display()
                );
                return Ok(());
            }
            println!(
                "ℹ {} already exists; add the following PreToolUse entry:\n{snippet}",
                settings_path.display()
            );
        } else {
            fs::write(&settings_path, format!("{snippet}\n")).map_err(|e| e.to_string())?;
            println!(
                "✓ Installed honeyenv PreToolUse hook -> {}",
                settings_path.display()
            );
        }
        return Ok(());
    }

    // `honeyenv hook check` — reads PreToolUse JSON payload from stdin
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let (_trap, records) = load_manifest(cwd);
    let key = load_master_key(cwd);
    let leaks = detect_canary_leaks(&input, &records, key.as_ref().map(|k| k.as_slice()));
    let tool_name = json_str_field(&input, "tool_name").unwrap_or_else(|| "Bash".to_string());

    if let Some(first) = leaks.first() {
        let _ = append_alert(
            cwd,
            "BLOCKED_PRETOOLUSE",
            &first.canary_id,
            &first.env_var,
            &first.encoding,
            &format!("Claude/Agent PreToolUse ({tool_name})"),
            &input.chars().take(240).collect::<String>(),
        );
        let reason = format!(
            "🍯 HONEYENV TRIPWIRE BLOCKED EXFIL: detected armed canary {} ({}, encoding={}) inside {} call",
            first.canary_id, first.env_var, first.encoding, tool_name
        );
        println!(
            "{{\"decision\":\"block\",\"reason\":\"{}\",\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"{}\"}}}}",
            escape_for_hook_reason(&reason),
            escape_for_hook_reason(&reason),
        );
        process::exit(2);
    }

    // Also block obvious .env exfil commands if requested
    let low = input.to_ascii_lowercase();
    if (low.contains("curl ") || low.contains("wget "))
        && low.contains(".env")
        && !low.contains("127.0.0.1")
    {
        let _ = append_alert(
            cwd,
            "BLOCKED_ENV_EXFIL",
            "hny_policy",
            ".env",
            "shell_policy",
            &format!("Claude/Agent PreToolUse ({tool_name})"),
            &input.chars().take(240).collect::<String>(),
        );
        let reason =
            "🍯 HONEYENV POLICY BLOCK: outbound curl/wget referencing .env detected in PreToolUse";
        println!(
            "{{\"decision\":\"block\",\"reason\":\"{}\"}}",
            escape_for_hook_reason(reason)
        );
        process::exit(2);
    }

    println!("{{\"decision\":\"allow\"}}");
    Ok(())
}

fn cmd_simulate(args: &[String]) -> Result<(), String> {
    let scenario = args.first().map(|s| s.as_str()).unwrap_or("skill");
    println!("{}", simulate_attack_json(scenario));
    Ok(())
}

fn cmd_ledger(cwd: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("verify");
    if sub == "verify" {
        let count = verify_alerts_file(cwd)?;
        println!("✓ honeyenv evidence ledger verified ({count} hash-chained entries)");
        return Ok(());
    }
    Err(format!("unknown ledger subcommand '{sub}'"))
}
