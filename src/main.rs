mod annotate;
mod audit;
mod auth;
mod blobs;
mod codes;
mod config;
mod db;
mod embed;
#[allow(dead_code)] // the blob part is a scaffold, not wired into blob I/O yet
mod encryption;
#[cfg(test)]
mod ftp_fake;
mod headers;
mod integrations;
#[cfg(test)]
mod integrations_dav_tests;
#[cfg(test)]
mod integrations_ftp_tests;
#[cfg(test)]
mod integrations_nc_tests;
#[cfg(test)]
mod integrations_sftp_tests;
#[cfg(test)]
mod integrations_tests;
mod ncsync;
mod ncsync_run;
#[cfg(test)]
mod ncsync_run_tests;
mod ncsync_sched;
#[cfg(test)]
mod ncsync_sched_tests;
#[cfg(test)]
mod ncsync_tests;
mod notebook;
mod notifications;
mod ratelimit;
mod reports;
mod screenshare;
#[cfg(test)]
mod screenshare_tests;
#[cfg(test)]
mod sftp_fake;
mod storage;
mod sync;
#[cfg(test)]
mod test_util_ui;
mod totp;
mod ui_api;
#[cfg(test)]
mod ui_router_tests;
mod util;
mod webdav;
#[cfg(test)]
mod webdav_fake;

use axum::extract::DefaultBodyLimit;
use axum::http::header::{HeaderValue, CONTENT_TYPE};
use axum::response::Response;
use axum::{middleware, Router};
use std::net::SocketAddr;
use std::sync::Arc;

pub struct App {
    pub cfg: config::Config,
    pub db: db::Db,
    /// The running blob backend and the storage config it was built from.
    pub blobs: blobs::Blobs,
    pub hub: notifications::Hub,
    pub rooms: screenshare::Rooms,
    pub offers: screenshare::OfferGate,
    pub started: std::time::Instant,
}
pub type St = Arc<App>;

/// Every error response carries a Content-Type (the UI's error handler reads it unconditionally).
async fn ensure_content_type(mut r: Response) -> Response {
    if r.status().as_u16() >= 400 && !r.headers().contains_key(CONTENT_TYPE) {
        r.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    r
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // the child process of annotate::isolated: synchronous work, so no runtime and no logging
    if args.first().map(String::as_str) == Some("annotate-worker") {
        std::process::exit(annotate::worker_main(args.get(1).map(String::as_str)));
    }
    let rt = tokio::runtime::Runtime::new().expect("cannot start the runtime");
    rt.block_on(serve(args));
}

async fn serve(args: Vec<String>) {
    let filter = std::env::var("RUST_LOG")
        .or_else(|_| std::env::var("LOGLEVEL"))
        .unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter.to_lowercase()))
        .init();

    if args.first().map(String::as_str) == Some("migrate") {
        std::process::exit(storage::migrate(&args[1..]).await);
    }

    let cfg = config::Config::from_env();
    let db = db::Db::open(&cfg.datadir.join("rmshelf.db").to_string_lossy());
    match audit::prune(&db, audit::KEEP_DAYS) {
        Ok(n) if n > 0 => tracing::info!(
            "audit: pruned {n} entries older than {} days",
            audit::KEEP_DAYS
        ),
        Err(e) => tracing::warn!("audit prune failed: {e}"),
        _ => {}
    }
    let storage = storage::load(&db, |k| std::env::var(k).ok());
    let blobs = blobs::backend(&cfg.datadir, |k| storage.get(k)).unwrap_or_else(|e| {
        tracing::error!("{e}");
        std::process::exit(2)
    });
    let from = if storage.from_settings {
        "Settings > Storage"
    } else {
        "environment"
    };
    tracing::info!("storage: {} (from {from})", storage.backend());
    blobs::init_index(&db, &cfg.datadir).expect("cannot create blob index");
    let port = cfg.port;
    tracing::info!(
        "rmshelf on :{port}, data in {}, public URL {}",
        cfg.datadir.display(),
        cfg.storage_url
    );
    let resume = storage::migration::resumable(&db, &cfg.datadir);
    let rooms = screenshare::Rooms::new(&cfg.secret);
    let st: St = Arc::new(App {
        cfg,
        db,
        blobs: blobs::Blobs::new(blobs, storage),
        hub: Default::default(),
        rooms,
        offers: Default::default(),
        started: std::time::Instant::now(),
    });
    if let Some(job) = resume {
        storage::migration::resume(&st, job);
    }

    let app = Router::new()
        .merge(auth::routes())
        .merge(sync::routes())
        .merge(notifications::routes())
        .merge(reports::routes())
        .merge(ui_api::routes())
        .merge(integrations::routes())
        .merge(totp::routes())
        .merge(storage::routes())
        .merge(screenshare::routes())
        .fallback(axum::handler::Handler::layer(
            embed::fallback,
            headers::compression(),
        ))
        .layer(middleware::from_fn(ratelimit::layer))
        .layer(middleware::map_response(ensure_content_type))
        .layer(middleware::map_response(headers::layer))
        // shortcut: no upload size cap (tablet blobs and PDFs can be large); add one if exposed to untrusted users.
        .layer(DefaultBodyLimit::disable())
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(st.clone());

    match integrations::seal_stored(&st) {
        Ok(n) if n > 0 => tracing::info!("integrations: encrypted the saved secrets of {n}"),
        Err(e) => tracing::warn!("integrations: encrypting saved secrets failed: {e}"),
        _ => {}
    }
    ncsync_sched::spawn(st.clone());
    screenshare::spawn_expiry(st.clone());

    // Fill the doc cache now so the first page load after a restart is not the slow one.
    tokio::spawn(async move {
        for u in st.db.users().unwrap_or_default() {
            let _ = sync::docs(&st, &u.id).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("cannot bind port");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .expect("server error");
}
