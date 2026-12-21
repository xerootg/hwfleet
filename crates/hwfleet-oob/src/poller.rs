//! Background poller refreshing per-target reachability, power state, and
//! controller identity so Prometheus scrapes never touch controllers directly.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use tokio::sync::watch;
use tracing::warn;

use hwfleet_oob_core::{IdentifyInfo, PowerState, TargetName};

use crate::error::ServiceError;
use crate::metrics::Metrics;
use crate::service::OobService;

/// Runs the scrape loop until `shutdown` flips to `true`.
pub async fn run_poller(
    service: Arc<OobService>,
    metrics: Arc<Metrics>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    for name in service.target_names() {
        metrics.register_target(&name);
    }
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                // The value flipped to `true` or the sender was dropped: stop.
                let _ = changed;
                break;
            }
            _ = ticker.tick() => {
                scrape_all(&service, &metrics).await;
            }
        }
    }
}

async fn scrape_all(service: &Arc<OobService>, metrics: &Arc<Metrics>) {
    let names = service.target_names();
    let mut joins = Vec::new();
    for name in names {
        joins.push(tokio::spawn(scrape_one(
            Arc::clone(service),
            Arc::clone(metrics),
            name,
        )));
    }
    for join in joins {
        // A panicking scrape task must not take down the poller loop.
        if join.await.is_err() {
            warn!("scrape task panicked");
        }
    }
}

async fn scrape_one(service: Arc<OobService>, metrics: Arc<Metrics>, name: TargetName) {
    let start = Instant::now();
    let result: Result<(PowerState, IdentifyInfo), ServiceError> = async {
        let identify = service.identify(&name).await?;
        let status = service.power_status(&name).await?;
        Ok((status.power_state, identify))
    }
    .await;
    let duration = start.elapsed().as_secs_f64();
    match result {
        Ok((state, identify)) => metrics.record_scrape(&name, duration, Ok((state, identify))),
        Err(err) => {
            warn!(target = %name, error = %err, "scrape failed");
            metrics.record_scrape(&name, duration, Err(()));
        }
    }
}
