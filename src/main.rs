use aimili::api::serve_api_on_listener;
use aimili::cli::cmd_init_config;
use aimili::cli::{
    apply_legacy_env_overrides, cmd_doctor, cmd_logs, cmd_mirror_update, cmd_password,
    cmd_proxy_url, cmd_selfcheck, cmd_status, cmd_systemctl, interactive_menu, paths_for, Cli,
    Commands,
};
use aimili::engine::Engine;
use anyhow::{Context, Result};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().collect();
    let invoked = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if invoked == "ml" || invoked == "ml.exe" {
        if args.len() == 1 {
            args.push("__menu".to_string());
        } else if args[1] == "menu" {
            args[1] = "__menu".to_string();
        }
        // Legacy `ml check` mapped to status.
        if args.get(1).map(String::as_str) == Some("check") {
            args[1] = "status".to_string();
        }
    }

    let cli = Cli::parse_from(args);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(
            "info,hyper=warn,hyper_util=warn,rustls=warn,reqwest=warn",
        )
    });
    let shared_logs = aimili::logging::new_shared_log_buffer();
    if matches!(cli.command, Some(Commands::Run) | None) {
        let mw = aimili::logging::DualMakeWriter::new(&paths_for(&cli).data_dir);
        tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .with_writer(mw),
            )
            .with(aimili::logging::RingBufferLayer::new(shared_logs.clone()))
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }

    match &cli.command {
        Some(Commands::Run) | None => run_daemon(&cli, shared_logs).await,
        Some(Commands::MlMenu) => interactive_menu(&cli).await,
        Some(Commands::Status) => cmd_status(&cli).await,
        Some(Commands::Selfcheck) => {
            let ok = cmd_selfcheck(&cli).await?;
            if !ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Commands::Doctor) => {
            let ok = cmd_doctor(&cli).await?;
            if !ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Commands::Start) => cmd_systemctl("start").await,
        Some(Commands::Stop) => cmd_systemctl("stop").await,
        Some(Commands::Restart) => cmd_systemctl("restart").await,
        Some(Commands::Logs {
            lines,
            follow,
            clear,
        }) => cmd_logs(*lines, *follow, *clear, &cli).await,
        Some(Commands::Password { username, password }) => {
            cmd_password(&cli, username.clone(), password.clone()).await
        }
        Some(Commands::ProxyUrl { slot }) => cmd_proxy_url(&cli, *slot).await,
        Some(Commands::InitConfig {
            ui_host,
            ui_port,
            main_port,
            username,
            password,
            trust_loopback,
            default_slots,
        }) => {
            cmd_init_config(
                &cli,
                ui_host.clone(),
                *ui_port,
                *main_port,
                username.clone(),
                password.clone(),
                *trust_loopback,
                *default_slots,
            )
            .await
        }
        Some(Commands::Uninstall { purge, yes }) => {
            aimili::uninstall::uninstall_aimili(*purge, *yes).await?;
            Ok(())
        }
        Some(Commands::MirrorUpdate { output_dir }) => cmd_mirror_update(&cli, output_dir).await,
    }
}

async fn run_daemon(cli: &Cli, log_buffer: aimili::logging::SharedLogBuffer) -> Result<()> {
    let paths = paths_for(cli);
    paths.ensure_dirs()?;
    let mut settings = paths.load_settings()?;
    apply_legacy_env_overrides(&mut settings);
    paths.save_settings(&settings)?;

    let listener = tokio::net::TcpListener::bind((settings.ui.host.as_str(), settings.ui.port))
        .await
        .with_context(|| format!("管理面板监听失败 {}:{}", settings.ui.host, settings.ui.port))?;
    let ui_addr = listener.local_addr()?;
    println!(
        "AimiliVPN Rust v{} 启动中，管理面板监听 http://{}",
        env!("CARGO_PKG_VERSION"),
        ui_addr
    );

    let engine = Engine::new(paths.clone(), settings.clone(), log_buffer).await?;
    if engine.outer.is_ipv6_only() {
        let _ = engine.outer.ensure_discovered(true).await;
        let info = engine.outer.info_json().await;
        engine.log(
            "INFO",
            "DNS64",
            &format!(
                "IPv6-only 环境探测完成：DNS64 服务器={}，NAT64 前缀={}",
                info["dns64_servers"], info["nat64_prefixes"]
            ),
        );
    }

    let (sd_tx, sd_rx) = watch::channel(false);
    engine.start(sd_rx.clone()).await?;
    let mut api_task = tokio::spawn(serve_api_on_listener(
        engine.clone(),
        listener,
        sd_rx.clone(),
    ));

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    #[cfg(unix)]
    {
        tokio::select! {
            _ = async { if let Some(s) = sigterm.as_mut() { s.recv().await; } } => {}
            _ = tokio::signal::ctrl_c() => {}
            r = &mut api_task => {
                tracing::error!("API server task ended unexpectedly: {:?}", r);
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            r = &mut api_task => {
                tracing::error!("API server task ended unexpectedly: {:?}", r);
            }
        }
    }

    let _ = sd_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(6), &mut api_task).await;
    engine.shutdown().await;
    engine.persist_nodes().await;
    tracing::info!("AimiliVPN Rust stopped cleanly.");
    let _: PathBuf = PathBuf::from("");
    Ok(())
}
