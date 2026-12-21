//! Prometheus text-exposition state for the out-of-band service.
//!
//! Metrics are updated by the background poller and the MCP power-tool handler,
//! then rendered on scrape. Hand-rolled text format keeps the exporter free of a
//! metrics dependency; label values are escaped per the exposition grammar.

use std::collections::HashMap;
use std::sync::Mutex;

use hwfleet_oob_core::{IdentifyInfo, PowerAction, PowerState, TargetName};

/// Process-wide metrics state shared by the poller and the MCP handler.
#[derive(Debug)]
pub struct Metrics {
    version: &'static str,
    inner: Mutex<HashMap<TargetName, TargetMetrics>>,
}

#[derive(Debug)]
struct TargetMetrics {
    /// Whether the last scrape of this target succeeded.
    up: bool,
    /// Latest reported CIM power state (Unknown until first successful scrape).
    power_state: PowerState,
    /// Latest `Identify` metadata, for the controller info metric.
    identify: Option<IdentifyInfo>,
    /// Cumulative failed scrapes.
    scrape_errors: u64,
    /// Duration of the last scrape attempt in seconds.
    last_scrape_seconds: f64,
    /// Unix timestamp of the last successful scrape, if any.
    last_success_unix: Option<u64>,
    /// Cumulative power action attempts by (action, outcome).
    power_actions: HashMap<(&'static str, &'static str), u64>,
}

impl Default for TargetMetrics {
    fn default() -> Self {
        Self {
            up: false,
            power_state: PowerState::Unknown,
            identify: None,
            scrape_errors: 0,
            last_scrape_seconds: 0.0,
            last_success_unix: None,
            power_actions: HashMap::new(),
        }
    }
}

/// Outcome label for power action counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The action was authorized and accepted by the controller.
    Ok,
    /// The action was refused by the safety gate before contacting the controller.
    Denied,
    /// The controller rejected or the request failed.
    Failed,
}

impl ActionOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

impl Metrics {
    /// Creates empty metrics for the service version.
    #[must_use]
    pub fn new(version: &'static str) -> Self {
        Self {
            version,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Registers a target before its first scrape so `up` is always present.
    pub fn register_target(&self, target: &TargetName) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.entry(target.clone()).or_default();
    }

    /// Records the result of one scrape attempt.
    pub fn record_scrape(
        &self,
        target: &TargetName,
        duration_secs: f64,
        result: Result<(PowerState, IdentifyInfo), ()>,
    ) {
        let now = unix_now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.entry(target.clone()).or_default();
        entry.last_scrape_seconds = duration_secs;
        match result {
            Ok((state, identify)) => {
                entry.up = true;
                entry.power_state = state;
                entry.identify = Some(identify);
                entry.last_success_unix = Some(now);
            }
            Err(()) => {
                entry.up = false;
                entry.scrape_errors = entry.scrape_errors.saturating_add(1);
            }
        }
    }

    /// Records one power action attempt.
    pub fn record_power_action(
        &self,
        target: &TargetName,
        action: PowerAction,
        outcome: ActionOutcome,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.entry(target.clone()).or_default();
        let counter = entry
            .power_actions
            .entry((action.as_str(), outcome.as_str()))
            .or_default();
        *counter = counter.saturating_add(1);
    }

    /// Renders the Prometheus text exposition.
    ///
    /// HELP/TYPE lines are emitted once per metric family, before the per-target
    /// samples: the exposition grammar rejects a second HELP line for one name.
    #[must_use]
    pub fn render(&self) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Sorted for stable output; scrapes diff cleanly.
        let mut names: Vec<&TargetName> = guard.keys().collect();
        names.sort();
        let mut out = String::new();

        out.push_str("# HELP hwfleet_oob_build_info Build metadata as labels with value 1.\n");
        out.push_str("# TYPE hwfleet_oob_build_info gauge\n");
        out.push_str(&format!(
            "hwfleet_oob_build_info{{version=\"{}\"}} 1\n",
            escape_label(self.version)
        ));

        if names.is_empty() {
            return out;
        }

        out.push_str(
            "# HELP hwfleet_oob_target_up Whether the last scrape of this target succeeded.\n",
        );
        out.push_str("# TYPE hwfleet_oob_target_up gauge\n");
        out.push_str(
            "# HELP hwfleet_oob_power_state CIM power state code of the host (-1 unknown).\n",
        );
        out.push_str("# TYPE hwfleet_oob_power_state gauge\n");
        out.push_str(
            "# HELP hwfleet_oob_scrape_errors_total Failed scrapes since process start.\n",
        );
        out.push_str("# TYPE hwfleet_oob_scrape_errors_total counter\n");
        out.push_str(
            "# HELP hwfleet_oob_scrape_duration_seconds Duration of the last scrape attempt.\n",
        );
        out.push_str("# TYPE hwfleet_oob_scrape_duration_seconds gauge\n");
        out.push_str("# HELP hwfleet_oob_scrape_last_success_timestamp_seconds Unix time of the last successful scrape.\n");
        out.push_str("# TYPE hwfleet_oob_scrape_last_success_timestamp_seconds gauge\n");
        out.push_str(
            "# HELP hwfleet_oob_controller_info Controller identity from Identify with value 1.\n",
        );
        out.push_str("# TYPE hwfleet_oob_controller_info gauge\n");
        out.push_str(
            "# HELP hwfleet_oob_power_actions_total Power action attempts by action and outcome.\n",
        );
        out.push_str("# TYPE hwfleet_oob_power_actions_total counter\n");

        for name in names {
            let t = &guard[name];
            let label = format!("target=\"{}\"", escape_label(name.as_str()));

            out.push_str(&format!(
                "hwfleet_oob_target_up{{{label}}} {}\n",
                i8::from(t.up)
            ));

            out.push_str(&format!(
                "hwfleet_oob_power_state{{{label}}} {}\n",
                t.power_state.metric_value()
            ));

            out.push_str(&format!(
                "hwfleet_oob_scrape_errors_total{{{label}}} {}\n",
                t.scrape_errors
            ));

            out.push_str(&format!(
                "hwfleet_oob_scrape_duration_seconds{{{label}}} {}\n",
                t.last_scrape_seconds
            ));

            if let Some(ts) = t.last_success_unix {
                out.push_str(&format!(
                    "hwfleet_oob_scrape_last_success_timestamp_seconds{{{label}}} {ts}\n"
                ));
            }

            if let Some(identify) = &t.identify {
                out.push_str(&format!(
                    "hwfleet_oob_controller_info{{{label},product_vendor=\"{}\",controller_firmware=\"{}\",dash_version=\"{}\"}} 1\n",
                    escape_label(&identify.product_vendor),
                    escape_label(&identify.product_version),
                    escape_label(&identify.dash_version),
                ));
            }

            let mut actions: Vec<(&'static str, &'static str)> =
                t.power_actions.keys().copied().collect();
            actions.sort();
            for (action, outcome) in actions {
                let count = t.power_actions[&(action, outcome)];
                out.push_str(&format!(
                    "hwfleet_oob_power_actions_total{{{label},action=\"{action}\",outcome=\"{outcome}\"}} {count}\n"
                ));
            }
        }

        out
    }
}

/// Escapes a label value per the Prometheus exposition grammar.
fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwfleet_oob_core::OobError;

    fn sample_identify() -> IdentifyInfo {
        IdentifyInfo {
            protocol_version: "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd".to_owned(),
            product_vendor: "ExampleVendor".to_owned(),
            product_version: "1.0.0".to_owned(),
            dash_version: "1.2.0".to_owned(),
            security_profiles: Vec::new(),
        }
    }

    #[test]
    fn registers_unknown_targets_before_first_scrape() -> Result<(), OobError> {
        let metrics = Metrics::new("0.1.0-test");
        let target = TargetName::parse("node-a")?;
        metrics.register_target(&target);
        let text = metrics.render();
        assert!(text.contains("hwfleet_oob_target_up{target=\"node-a\"} 0"));
        assert!(text.contains("hwfleet_oob_power_state{target=\"node-a\"} -1"));
        // HELP/TYPE for controller_info is always emitted; the sample is not.
        assert!(!text.contains("hwfleet_oob_controller_info{"));
        Ok(())
    }

    #[test]
    fn records_successful_and_failed_scrapes() -> Result<(), OobError> {
        let metrics = Metrics::new("0.1.0-test");
        let target = TargetName::parse("node-a")?;
        metrics.register_target(&target);
        metrics.record_scrape(&target, 0.25, Ok((PowerState::On, sample_identify())));
        let text = metrics.render();
        assert!(text.contains("hwfleet_oob_target_up{target=\"node-a\"} 1"));
        assert!(text.contains("hwfleet_oob_power_state{target=\"node-a\"} 2"));
        assert!(text.contains("product_vendor=\"ExampleVendor\""));
        assert!(text.contains("dash_version=\"1.2.0\""));

        metrics.record_scrape(&target, 0.1, Err(()));
        let text = metrics.render();
        assert!(text.contains("hwfleet_oob_target_up{target=\"node-a\"} 0"));
        assert!(text.contains("hwfleet_oob_scrape_errors_total{target=\"node-a\"} 1"));
        // A failed scrape must not clobber the last known state to Unknown.
        assert!(text.contains("hwfleet_oob_power_state{target=\"node-a\"} 2"));
        Ok(())
    }

    #[test]
    fn records_power_action_outcomes() -> Result<(), OobError> {
        let metrics = Metrics::new("0.1.0-test");
        let target = TargetName::parse("node-a")?;
        metrics.register_target(&target);
        metrics.record_power_action(&target, PowerAction::On, ActionOutcome::Ok);
        metrics.record_power_action(&target, PowerAction::On, ActionOutcome::Ok);
        metrics.record_power_action(&target, PowerAction::OffHard, ActionOutcome::Denied);
        let text = metrics.render();
        assert!(text.contains(
            "hwfleet_oob_power_actions_total{target=\"node-a\",action=\"power_on\",outcome=\"ok\"} 2"
        ));
        assert!(text.contains(
            "hwfleet_oob_power_actions_total{target=\"node-a\",action=\"off_hard\",outcome=\"denied\"} 1"
        ));
        Ok(())
    }

    #[test]
    fn emits_help_and_type_once_per_family_across_targets() -> Result<(), OobError> {
        let metrics = Metrics::new("0.1.0-test");
        metrics.register_target(&TargetName::parse("node-a")?);
        metrics.register_target(&TargetName::parse("node-b")?);
        let text = metrics.render();
        assert_eq!(text.matches("# HELP hwfleet_oob_target_up").count(), 1);
        assert_eq!(text.matches("# TYPE hwfleet_oob_target_up").count(), 1);
        assert_eq!(text.matches("# HELP hwfleet_oob_power_state").count(), 1);
        assert_eq!(
            text.matches("hwfleet_oob_target_up{target=\"node-a\"}")
                .count(),
            1
        );
        assert_eq!(
            text.matches("hwfleet_oob_target_up{target=\"node-b\"}")
                .count(),
            1
        );
        Ok(())
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
