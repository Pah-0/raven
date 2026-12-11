mod config;
mod db;
mod mongo;
mod state;
mod util;
mod wa;
mod web;

use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::EnvFilter;

/// neon_bot-style timestamp: `10-Dec-26 20:01:49` (its log format is
/// `%(asctime)s - %(name)s - %(levelname)s - %(message)s`, datefmt
/// `%d-%b-%y %H:%M:%S`).
struct NeonTimer;

impl FormatTime for NeonTimer {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", chrono::Local::now().format("%d-%b-%y %H:%M:%S"))
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let cfg = config::Config::from_env();

    let log_buffer = state::LogBuffer::new();
    let tee = state::TeeWriter { buffer: log_buffer.clone() };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Plain (no ANSI) so the ring buffer behind `.logs` stays readable in
    // WhatsApp: ANSI escapes showed up literally as `[2m…[0m` before.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(tee)
        .with_ansi(false)
        .with_timer(NeonTimer)
        .init();

    let database = std::sync::Arc::new(db::Db::open(&cfg.app_db_path)?);
    let users = if cfg.database_url.is_empty() {
        mongo::UsersStore::sqlite_only(database.clone())
    } else {
        match mongo::UsersStore::connect_mongo(&cfg.database_url, cfg.mongo_db_name.as_deref(), database.clone()).await {
            Ok(u) => {
                tracing::info!("bans/sudoers store: mongodb (DATABASE_URL set)");
                u
            }
            Err(e) => {
                tracing::warn!("mongodb connect failed ({e:?}); falling back to sqlite for bans/sudoers");
                mongo::UsersStore::sqlite_only(database.clone())
            }
        }
    };
    if let Err(e) = std::fs::create_dir_all(&cfg.media_dir) {
        anyhow::bail!("cannot create MEDIA_DIR {:?}: {e}", cfg.media_dir);
    }

    let mut app_state = state::AppState::new(cfg, database, users);
    app_state.log_buffer = log_buffer.clone();
    if let Ok(saved) = app_state.db.list_user_names() {
        let n = saved.len();
        *app_state.user_names.lock().unwrap() = saved;
        if n > 0 {
            tracing::info!("loaded {n} saved pushname(s)");
        }
    }

    // Purge already-expired media at boot. DB stores basenames under MEDIA_DIR.
    fn remove_stored(media_dir: &std::path::Path, stored: &str) {
        let base = std::path::Path::new(stored).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| stored.to_string());
        let _ = std::fs::remove_file(media_dir.join(base));
    }
    match app_state.db.purge_expired(util::now_ts()) {
        Ok(paths) if !paths.is_empty() => {
            tracing::info!("purged {} expired media file(s) at boot", paths.len());
            for p in paths {
                remove_stored(&app_state.cfg.media_dir, &p);
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("boot purge failed: {e:?}"),
    }

    // Expiry sweeper: delete files whose links have run out.
    {
        let st = app_state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                match st.db.purge_expired(util::now_ts()) {
                    Ok(paths) if !paths.is_empty() => {
                        tracing::info!("purged {} expired media file(s)", paths.len());
                        for p in paths {
                            remove_stored(&st.cfg.media_dir, &p);
                        }
                    }
                    Err(e) => tracing::warn!("expiry sweep failed: {e:?}"),
                    _ => {}
                }
            }
        });
    }

    // HTTP backend (download links + web panel).
    let http_state = app_state.clone();
    let bind_addr = (http_state.cfg.http_host.clone(), http_state.cfg.http_port);
    let listener = tokio::net::TcpListener::bind(bind_addr.clone()).await?;
    tracing::info!(
        "HTTP backend listening on {} (BASE_URL={}, panel {})",
        listener.local_addr()?,
        http_state.cfg.base_url,
        if http_state.cfg.panel_password.is_empty() { "disabled (set PANEL_PASSWORD)" } else { "enabled" }
    );
    let http_task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, web::router(http_state)).await {
            tracing::error!("HTTP server error: {e}");
        }
    });

    // WhatsApp bot.
    let bot = wa::build_bot(app_state.clone()).await?;
    *app_state.wa_client.lock().unwrap() = Some(bot.client());
    let mut handle = bot.spawn();
    tracing::info!("WhatsApp bot started (prefix {:?})", app_state.cfg.cmd_prefix);

    tokio::select! {
        outcome = &mut handle => {
            tracing::warn!("WhatsApp bot exited: {:?}", outcome);
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested (Ctrl-C)");
        }
    }

    let report = handle.shutdown().await;
    tracing::info!("bot shutdown: {:?}", report.shutdown);
    http_task.abort();
    Ok(())
}
