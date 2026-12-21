//! `hwfleet-oob` binary: break-glass CLI and off-cluster MCP + metrics service.
//!
//! The read-only CLI subcommands (`identify`, `power-state`, `inventory`) reuse the
//! same configuration parser and service layer as `serve`; no CLI subcommand can
//! change power state.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use clap::Parser as _;
use clap::Subcommand;
use tokio::sync::watch;
use tracing::info;

use hwfleet_oob::{
    Metrics, OobConfig, OobService, inventory_to_json, mcp_router, power_status_to_json,
};

/// Command-line interface.
#[derive(Debug, clap::Parser)]
#[command(
    name = "hwfleet-oob",
    version,
    about = "Out-of-band DASH management service and break-glass CLI"
)]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(long, global = true)]
    config: PathBuf,

    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate the configuration and credential sources, then exit.
    Check,
    /// Run the MCP and Prometheus service.
    Serve,
    /// Read WS-Management Identify metadata from a target (read-only).
    Identify {
        /// Configured target name.
        target: String,
    },
    /// Read the host power state from a target (read-only).
    PowerState {
        /// Configured target name.
        target: String,
    },
    /// Read hardware inventory from a target (read-only).
    Inventory {
        /// Configured target name.
        target: String,
    },
}

fn main() {
    init_tracing();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn run(cli: Cli) -> Result<(), String> {
    let config_path = cli.config.to_string_lossy().into_owned();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("start async runtime: {err}"))?;
    runtime.block_on(async_run(cli, &config_path))
}

async fn async_run(cli: Cli, config_path: &str) -> Result<(), String> {
    match cli.command {
        Command::Check => check(config_path).await,
        Command::Serve => serve(config_path).await,
        Command::Identify { target } => read_target(config_path, &target, ReadKind::Identify).await,
        Command::PowerState { target } => {
            read_target(config_path, &target, ReadKind::PowerState).await
        }
        Command::Inventory { target } => {
            read_target(config_path, &target, ReadKind::Inventory).await
        }
    }
}

async fn check(config_path: &str) -> Result<(), String> {
    let config = OobConfig::load(config_path).map_err(|err| err.to_string())?;
    for t in &config.targets {
        println!(
            "target {} endpoint {} tls_insecure={} allow_power_control={}",
            t.name,
            t.endpoint.url(),
            t.endpoint.tls_insecure(),
            t.policy.allows_power_control()
        );
    }
    println!(
        "auth: {}",
        if config.auth_token.is_some() {
            "bearer token configured"
        } else {
            "no bearer token (MCP endpoint is unauthenticated)"
        }
    );
    println!(
        "listen {} metrics_listen {} scrape_interval {:?}",
        config.listen, config.metrics_listen, config.scrape_interval
    );
    Ok(())
}

enum ReadKind {
    Identify,
    PowerState,
    Inventory,
}

async fn read_target(config_path: &str, raw: &str, kind: ReadKind) -> Result<(), String> {
    let config = OobConfig::load(config_path).map_err(|err| err.to_string())?;
    let service = OobService::from_config(&config).map_err(|err| err.to_string())?;
    let target = hwfleet_oob_core::TargetName::parse(raw).map_err(|err| err.to_string())?;
    let json = match kind {
        ReadKind::Identify => {
            let info = service
                .identify(&target)
                .await
                .map_err(|err| err.to_string())?;
            hwfleet_oob::identify_to_json(&info)
        }
        ReadKind::PowerState => {
            let status = service
                .power_status(&target)
                .await
                .map_err(|err| err.to_string())?;
            power_status_to_json(&status)
        }
        ReadKind::Inventory => {
            let inv = service
                .inventory(&target)
                .await
                .map_err(|err| err.to_string())?;
            inventory_to_json(&inv)
        }
    };
    println!("{json:#}");
    Ok(())
}

async fn serve(config_path: &str) -> Result<(), String> {
    let config = OobConfig::load(config_path).map_err(|err| err.to_string())?;
    let service = Arc::new(OobService::from_config(&config).map_err(|err| err.to_string())?);
    let metrics = Arc::new(Metrics::new(env!("CARGO_PKG_VERSION")));

    let mcp = mcp_router(hwfleet_oob::McpState {
        service: Arc::clone(&service),
        metrics: Arc::clone(&metrics),
        auth_token: config.auth_token.clone(),
    })
    .merge(
        Router::new()
            .route("/healthz", get(healthz))
            .route("/readyz", get(readyz)),
    );

    let metrics_router = Router::new()
        .route("/metrics", get(metrics_handler))
        .with_state(Arc::clone(&metrics));

    let mcp_listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|err| format!("bind {}: {err}", config.listen))?;
    let metrics_listener = tokio::net::TcpListener::bind(config.metrics_listen)
        .await
        .map_err(|err| format!("bind {}: {err}", config.metrics_listen))?;
    info!(
        mcp = %config.listen,
        metrics = %config.metrics_listen,
        targets = config.targets.len(),
        version = env!("CARGO_PKG_VERSION"),
        "hwfleet-oob serving"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| format!("install SIGTERM handler: {err}"))?;
    tokio::spawn(wait_for_signal(sigterm, shutdown_tx));

    let poller_shutdown = shutdown_rx.clone();
    let poller = tokio::spawn(hwfleet_oob::run_poller(
        Arc::clone(&service),
        Arc::clone(&metrics),
        config.scrape_interval,
        poller_shutdown,
    ));

    let mcp_server =
        axum::serve(mcp_listener, mcp).with_graceful_shutdown(shutdown_future(shutdown_rx.clone()));
    let metrics_server = axum::serve(metrics_listener, metrics_router)
        .with_graceful_shutdown(shutdown_future(shutdown_rx));

    let (mcp_res, metrics_res) = tokio::join!(mcp_server, metrics_server);
    mcp_res.map_err(|err| format!("MCP server: {err}"))?;
    metrics_res.map_err(|err| format!("metrics server: {err}"))?;
    poller.abort();
    Ok(())
}

async fn wait_for_signal(
    mut sigterm: tokio::signal::unix::Signal,
    shutdown_tx: watch::Sender<bool>,
) {
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::select! {
        _ = ctrl_c => {}
        _ = sigterm.recv() => {}
    }
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
}

async fn shutdown_future(mut shutdown_rx: watch::Receiver<bool>) {
    // The sender dropped or the flag flipped: shut down either way.
    let _ = shutdown_rx.changed().await;
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz() -> &'static str {
    "ok"
}

async fn metrics_handler(State(metrics): State<Arc<Metrics>>) -> String {
    metrics.render()
}
