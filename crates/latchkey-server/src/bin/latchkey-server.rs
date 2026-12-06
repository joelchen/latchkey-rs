#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Standalone `latchkey-server` binary (`cmd/server/main.go`).

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use tokio::net::TcpListener;

use latchkey_datastore::{Actor, PostgresStore, Store};
use latchkey_engine::{Holder, SnapshotReader};
use latchkey_server::config::ServerConfig;
use latchkey_server::health::{HealthState, health_router, startup_banner};
use latchkey_server::identity::oidc::OidcAuthenticator;
use latchkey_server::server::Server;
use latchkey_server::ui;

#[derive(Debug, Parser)]
#[command(name = "latchkey-server", about = "Latchkey authorization server")]
struct Args {
    /// Apply database migrations and exit
    #[arg(long = "migrate", short = 'm')]
    migrate: bool,

    /// Print version and exit
    #[arg(long = "version", short = 'v')]
    version: bool,
}

fn preprocess_go_style_flags<I: IntoIterator<Item = String>>(args: I) -> Vec<String> {
    args.into_iter()
        .map(|a| match a.as_str() {
            "-migrate" => "--migrate".to_string(),
            "-version" => "--version".to_string(),
            _ => a,
        })
        .collect()
}

#[tokio::main]
async fn main() {
    let raw_args = preprocess_go_style_flags(std::env::args());
    let args = Args::parse_from(raw_args);

    if args.version {
        println!("{}", startup_banner());
        return;
    }

    if let Err(err) = run(args).await {
        eprintln!("latchkey-server: {err}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    tracing::info!("{}", startup_banner());

    if args.migrate {
        let dsn = std::env::var("LATCHKEY_POSTGRES_DSN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if dsn.is_empty() {
            return Err("LATCHKEY_POSTGRES_DSN is required for -migrate".to_string());
        }
        let store = PostgresStore::connect(&dsn)
            .await
            .map_err(|e| e.to_string())?;
        store.migrate().await.map_err(|e| e.to_string())?;
        tracing::info!("database migrations applied");
        return Ok(());
    }

    let cfg = ServerConfig::from_env().map_err(|e| e.to_string())?;
    let pg_store = PostgresStore::connect(&cfg.postgres_dsn)
        .await
        .map_err(|e| e.to_string())?;
    pg_store.check_schema().await.map_err(|e| e.to_string())?;

    let store: Arc<dyn Store> = Arc::new(pg_store.clone());
    if !cfg.domain_owners_map.is_empty() {
        store
            .set_domain_owners_and_db_roles(
                &cfg.domain_owners_map,
                &cfg.domain_db_roles,
                &Actor::new("service:latchkey"),
            )
            .await
            .map_err(|e| e.to_string())?;
    }

    let snapshots = Arc::new(Holder::new(Arc::clone(&store) as Arc<dyn SnapshotReader>));
    snapshots.load().await.map_err(|e| e.to_string())?;

    // Background LISTEN/NOTIFY & periodic catch-up
    {
        let mut rx = store.subscribe();
        let holder = Arc::clone(&snapshots);
        tokio::spawn(async move {
            while let Ok(n) = rx.recv().await {
                if n.resync {
                    let _ = holder.refresh().await;
                } else if n.tenant.is_empty() {
                    let _ = holder.reload_kinds().await;
                } else {
                    let _ = holder
                        .at_least(&n.tenant, n.revision, 0, Duration::from_secs(2))
                        .await;
                }
            }
        });
    }
    {
        let holder = Arc::clone(&snapshots);
        let interval = cfg.refresh_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let _ = holder.refresh().await;
            }
        });
    }
    {
        let pg_maint = pg_store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(24 * 3600));
            loop {
                ticker.tick().await;
                let _ = pg_maint.maintain_audit(Utc::now()).await;
            }
        });
    }

    let auth =
        Arc::new(OidcAuthenticator::new(cfg.oidc).map_err(|e| format!("oidc authenticator: {e}"))?);
    let server = Server::new(
        Arc::clone(&store),
        Arc::clone(&snapshots),
        auth,
        cfg.authority,
    );

    let health = health_router(HealthState {
        snapshots: Arc::clone(&snapshots),
        max_snapshot_age: (cfg.refresh_interval * 3).max(Duration::from_secs(30)),
        pg_store: Some(pg_store),
    });

    let app = server
        .router()
        .merge(health)
        .merge(ui::handler(cfg.ui.clone()));

    let listen_addr = if cfg.listen_addr.starts_with(':') {
        format!("0.0.0.0{}", cfg.listen_addr)
    } else {
        cfg.listen_addr.clone()
    };

    let listener = TcpListener::bind(&listen_addr)
        .await
        .map_err(|e| format!("bind {listen_addr}: {e}"))?;
    tracing::info!("listening on {listen_addr}");
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("serve: {e}"))
}
