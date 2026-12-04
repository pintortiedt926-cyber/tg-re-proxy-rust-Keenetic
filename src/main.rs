//! Minimal low-footprint CLI entrypoint for `tg-re-proxy-rs`.
//!
//! Emits only sanitized diagnostic strings — never prints client IP addresses,
//! upstream request URLs, keys, secrets, or stack traces.

#![forbid(unsafe_code)]
#![deny(clippy::all)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use tg_re_proxy_rs::config::ProxyConfig;
use tg_re_proxy_rs::server::BoundServer;
use tg_re_proxy_rs::{UPSTREAM_REF_VERSION, VERSION};

enum CliAction {
    Run { config: Option<PathBuf> },
    CheckConfig { config: Option<PathBuf> },
    Version,
    Help,
}

fn parse_args() -> Result<CliAction, &'static str> {
    let mut args = env::args().skip(1);
    let mut config: Option<PathBuf> = env::var_os("TG_RE_PROXY_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut check_only = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--check-config" => check_only = true,
            "-c" | "--config" => {
                let path = args.next().ok_or("missing path after --config")?;
                config = Some(PathBuf::from(path));
            }
            _ => return Err("unknown command-line option (use --help)"),
        }
    }

    if check_only {
        Ok(CliAction::CheckConfig { config })
    } else {
        Ok(CliAction::Run { config })
    }
}

fn print_help() {
    println!(
        "tg-re-proxy-rs {VERSION} (upstream ref: tg-re-proxy {UPSTREAM_REF_VERSION})\n\
         Transparent secretless MTProto proxy for Linux / KeeneticOS + Entware.\n\n\
         USAGE:\n\
         \x20 tg-re-proxy-rs [OPTIONS]\n\n\
         OPTIONS:\n\
         \x20 -c, --config <FILE>   Load KEY=VALUE defaults from FILE (env overrides)\n\
         \x20     --check-config    Validate configuration and exit\n\
         \x20 -V, --version         Print version and exit\n\
         \x20 -h, --help            Print this help message and exit"
    );
}

fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(2)
        .thread_stack_size(256 * 1024)
        .thread_keep_alive(Duration::from_secs(10))
        .build()
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let sigterm = signal(SignalKind::terminate());
        let sigint = signal(SignalKind::interrupt());
        match (sigterm, sigint) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Ok(mut term), Err(_)) => {
                let _ = term.recv().await;
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() -> ExitCode {
    let action = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        CliAction::Version => {
            println!("tg-re-proxy-rs {VERSION} (upstream tg-re-proxy {UPSTREAM_REF_VERSION})");
            ExitCode::SUCCESS
        }
        CliAction::CheckConfig { config } => match ProxyConfig::load(config.as_deref()) {
            Ok(cfg) => {
                println!(
                    "configuration valid (port={}, max_connections={}, pool_size={}, buf_kb={}, cf_domains={}, h2={}, socks={})",
                    cfg.port,
                    cfg.max_connections,
                    cfg.pool_size,
                    cfg.buffer_size / 1024,
                    cfg.effective_cf_domains().len(),
                    cfg.h2_enabled(),
                    cfg.socks_relay.is_some()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("configuration error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Run { config } => {
            let Ok(cfg) = ProxyConfig::load(config.as_deref()) else {
                eprintln!("Unable to start proxy; check the configuration and listener.");
                return ExitCode::FAILURE;
            };
            let Ok(rt) = build_runtime() else {
                eprintln!("Unable to start proxy; check the configuration and listener.");
                return ExitCode::FAILURE;
            };
            let ok = rt.block_on(async move {
                let server = match BoundServer::bind(Arc::new(cfg)) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                let (tx, rx) = watch::channel(false);
                tokio::spawn(async move {
                    wait_for_shutdown_signal().await;
                    let _ = tx.send(true);
                });
                server.serve(rx).await.is_ok()
            });
            if ok {
                ExitCode::SUCCESS
            } else {
                eprintln!("Unable to start proxy; check the configuration and listener.");
                ExitCode::FAILURE
            }
        }
    }
}
