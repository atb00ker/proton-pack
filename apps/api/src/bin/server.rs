//! The `protonvpn` container entry point: `server` runs the router API and the tunnel,
//! `server login` and `server logout` manage sign-in, and `server health` is the health check.

use std::process::ExitCode;

use proton_pack_api::helpers::bootstrap::ApiContext;
use proton_pack_api::helpers::probe::HealthListener;
use proton_pack_api::helpers::serve::{Limits, serve as serve_app};
use proton_pack_api::helpers::{login, probe, tasks};
use proton_pack_core::BoxError;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<ExitCode, BoxError> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => Ok(run().await),
        (Some(command), None) if command == "login" => Ok(login::run().await),
        (Some(command), None) if command == "logout" => Ok(login::logout().await),
        (Some(command), None) if command == "health" => Ok(probe::run().await),
        _ => Err("usage: server [login | logout | health]".into()),
    }
}

async fn run() -> ExitCode {
    let context = match ApiContext::create() {
        Ok(context) => context,
        Err(error) => {
            #[expect(
                clippy::print_stderr,
                reason = "the logger is not installed yet, so stderr is the only output"
            )]
            {
                eprintln!("api.server.start.failed {error}");
            }
            return ExitCode::FAILURE;
        }
    };

    match serve(context).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "api.server.failed");
            ExitCode::FAILURE
        }
    }
}

async fn serve(context: ApiContext) -> Result<(), BoxError> {
    let ApiContext {
        config,
        app,
        vpn,
        tunnel,
    } = context;
    let listener = TcpListener::bind((config.host.as_str(), config.port)).await?;
    let health = HealthListener::bind(&config.state_dir)?;
    tracing::info!(
        host = config.host,
        port = config.port,
        environment = %config.environment,
        router_api = config.server,
        tunnel = config.tunnel.is_some(),
        "api.server.listening"
    );

    let maintenance = tokio::spawn(tasks::maintain(
        vpn,
        tunnel.clone(),
        config.refresh_interval,
    ));
    let health_tunnel = tunnel.clone();
    let health = tokio::spawn(async move {
        if let Err(error) = health.serve(health_tunnel).await {
            tracing::error!(error = %error, "api.health.listener.failed");
        }
    });
    let watcher = tunnel.map(|tunnel| tokio::spawn(tasks::watch(tunnel, config.session_file())));
    let result = serve_app(listener, app, Limits::default(), shutdown()).await;

    // The interface stays: containers that joined this network keep a tunnel that holds
    // their traffic instead of a route around it.
    maintenance.abort();
    health.abort();
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    tracing::info!("api.server.stopped");
    result.map_err(Into::into)
}

/// Resolves on Ctrl+C or SIGTERM so in-flight requests can finish.
async fn shutdown() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(error = %error, "api.server.signal.unavailable");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => tracing::info!(signal = "SIGINT", "api.server.shutdown"),
        () = terminate => tracing::info!(signal = "SIGTERM", "api.server.shutdown"),
    }
}
