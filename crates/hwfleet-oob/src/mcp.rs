//! Authenticated MCP (Model Context Protocol) endpoint over streamable HTTP.
//!
//! Implements the JSON-RPC 2.0 surface agents need: `initialize`, `tools/list`,
//! `tools/call`, and `ping`, plus accepted notifications. Power-changing tools run
//! through the [`hwfleet_oob_core::SafetyGuard`] and every attempt is audit-logged
//! and counted in metrics.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::response::Response;
use axum::routing::post;
use serde_json::Value;
use serde_json::json;
use subtle::ConstantTimeEq as _;
use tracing::info;

use hwfleet_oob_core::{
    BiosInfo, ChassisInfo, ComputerSystemInfo, FanInfo, HardwareInventory, IdentifyInfo,
    MemoryModuleInfo, PowerAction, PowerChangeReceipt, PowerState, PowerStatus, ProcessorInfo,
    SensorReading, TargetName,
};

use crate::error::ServiceError;
use crate::metrics::{ActionOutcome, Metrics};
use crate::service::OobService;

/// Maximum JSON-RPC batch size accepted on `POST /mcp`.
const MAX_BATCH_MESSAGES: usize = 32;
/// Total wall-clock budget for one batch: a 32-message batch of controller reads
/// must not hold the connection for minutes.
const MAX_BATCH_TIME: std::time::Duration = std::time::Duration::from_secs(90);

/// Shared state for the MCP router.
#[derive(Debug, Clone)]
pub struct McpState {
    /// Target registry and controller clients.
    pub service: Arc<OobService>,
    /// Metrics counters updated by power tools.
    pub metrics: Arc<Metrics>,
    /// Bearer token required on every request, when configured.
    pub auth_token: Option<hwfleet_oob_core::Secret>,
}

/// Builds the MCP router (`POST /mcp`).
pub fn mcp_router(state: McpState) -> Router {
    Router::new()
        .route("/mcp", post(post_mcp))
        .with_state(state)
}

async fn post_mcp(State(state): State<McpState>, headers: HeaderMap, body: Bytes) -> Response {
    if !authorized(&state, &headers) {
        return plain_status(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return plain_status(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
        }
    };
    match parsed {
        Value::Array(messages) => {
            // Bound batch fan-out: each `tools/call` performs a serial controller request,
            // so one batch could otherwise hold the connection for minutes. Dispatch runs
            // in a spawned task so a timeout cannot cancel it mid-await: a power action
            // whose controller request was already sent must still record its audit log
            // entry and metric.
            if messages.len() > MAX_BATCH_MESSAGES {
                return plain_status(
                    StatusCode::BAD_REQUEST,
                    format!("batch exceeds {MAX_BATCH_MESSAGES} messages"),
                );
            }
            let dispatch_task = tokio::spawn({
                let state = state.clone();
                async move {
                    let mut responses = Vec::new();
                    for message in messages {
                        if let Some(resp) = dispatch_message(&state, message).await {
                            responses.push(resp);
                        }
                    }
                    responses
                }
            });
            let responses = match tokio::time::timeout(MAX_BATCH_TIME, dispatch_task).await {
                Ok(Ok(responses)) => responses,
                Ok(Err(_)) => {
                    return plain_status(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "batch dispatch failed",
                    );
                }
                Err(_) => {
                    return plain_status(
                        StatusCode::GATEWAY_TIMEOUT,
                        format!("batch exceeded {MAX_BATCH_TIME:?}"),
                    );
                }
            };
            if responses.is_empty() {
                plain_status(StatusCode::ACCEPTED, "")
            } else {
                match serde_json::to_vec(&Value::Array(responses)) {
                    Ok(bytes) => json_response(StatusCode::OK, bytes),
                    Err(_) => plain_status(StatusCode::INTERNAL_SERVER_ERROR, "encode"),
                }
            }
        }
        Value::Object(message) => match dispatch_message(&state, Value::Object(message)).await {
            Some(resp_value) => match serde_json::to_vec(&resp_value) {
                Ok(bytes) => json_response(StatusCode::OK, bytes),
                Err(_) => plain_status(StatusCode::INTERNAL_SERVER_ERROR, "encode"),
            },
            None => plain_status(StatusCode::ACCEPTED, ""),
        },
        _ => plain_status(
            StatusCode::BAD_REQUEST,
            "body must be a JSON-RPC object or batch",
        ),
    }
}

/// Constant-time bearer-token check; always passes when no token is configured.
fn authorized(state: &McpState, headers: &HeaderMap) -> bool {
    let Some(token) = &state.auth_token else {
        return true;
    };
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    provided.as_bytes().ct_eq(token.expose().as_bytes()).into()
}

fn plain_status(status: StatusCode, text: impl Into<String>) -> Response {
    let mut resp = Response::new(Body::from(text.into()));
    *resp.status_mut() = status;
    resp
}

fn json_response(status: StatusCode, bytes: Vec<u8>) -> Response {
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = status;
    resp
}

async fn dispatch_message(state: &McpState, message: Value) -> Option<Value> {
    let Value::Object(msg) = message else {
        return Some(rpc_error(
            Value::Null,
            -32600,
            "message must be an object".to_owned(),
        ));
    };
    let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);
    let id = msg.get("id").cloned();
    let Some(method) = method else {
        return Some(rpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "missing method".to_owned(),
        ));
    };
    let is_notification = id.is_none();
    if is_notification {
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    match method.as_str() {
        "initialize" => Some(rpc_result(
            id,
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {
                    "name": "hwfleet-oob",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        )),
        "tools/list" => Some(rpc_result(id, json!({"tools": tool_definitions()}))),
        "tools/call" => Some(call_tool(state, id, params).await),
        "ping" => Some(rpc_result(id, json!({}))),
        other => Some(rpc_error(id, -32601, format!("method {other:?} not found"))),
    }
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: Value, code: i64, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

async fn call_tool(state: &McpState, id: Value, params: Value) -> Value {
    let Value::Object(params) = params else {
        return rpc_error(id, -32602, "tools/call params must be an object".to_owned());
    };
    let Some(name) = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return rpc_error(id, -32602, "tools/call params need a tool name".to_owned());
    };
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let outcome = match run_tool(state, &name, args).await {
        Ok(text) => json!({
            "content": [{"type": "text", "text": text}],
            "isError": false,
        }),
        Err(message) => json!({
            "content": [{"type": "text", "text": message}],
            "isError": true,
        }),
    };
    rpc_result(id, outcome)
}

/// Advertised MCP tools with input schemas.
///
/// `power_control` covers power on/off/cycle/reset: one tool, one gate, one audit
/// path. Read-only tools carry `readOnlyHint` so clients can pre-approve them.
#[must_use]
fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_targets",
            "description": "List configured out-of-band targets with their WS-Man endpoints and whether power control is allowed on them.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": true},
        }),
        json!({
            "name": "identify",
            "description": "Read WS-Management Identify metadata (protocol, controller vendor and firmware, DASH version, security profiles) from a target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Configured target name."},
                },
                "required": ["target"],
            },
            "annotations": {"readOnlyHint": true},
        }),
        json!({
            "name": "power_state",
            "description": "Read the current, requested, and available CIM power states of a target host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Configured target name."},
                },
                "required": ["target"],
            },
            "annotations": {"readOnlyHint": true},
        }),
        json!({
            "name": "inventory",
            "description": "Read hardware inventory (system, chassis, BIOS, processors, memory, numeric sensors, fans) from a target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Configured target name."},
                },
                "required": ["target"],
            },
            "annotations": {"readOnlyHint": true},
        }),
        json!({
            "name": "power_control",
            "description": "Request a power state change (on, graceful/soft/hard off, cycle, reset). Refused unless the target has allow_power_control enabled in configuration AND the call passes confirm=true. This changes real hardware power state. Delivery is at-least-once: if the HTTP response times out after the request reached the controller, the action may still complete — check power_state instead of retrying blindly.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Configured target name."},
                    "action": {
                        "type": "string",
                        "description": "One of: on, cycle, cycle_graceful, cycle_hard, reset, reset_graceful, off_graceful, off_soft, off_hard.",
                    },
                    "confirm": {"type": "boolean", "description": "Must be explicitly true to allow the action."},
                    "caller": {"type": "string", "description": "Optional caller identity recorded in the audit log."},
                },
                "required": ["target", "action", "confirm"],
            },
            "annotations": {"readOnlyHint": false},
        }),
    ]
}

/// Dispatches one tool by name; errors become tool-level error messages.
async fn run_tool(state: &McpState, name: &str, args: Value) -> Result<String, String> {
    let Value::Object(args) = args else {
        return Err("arguments must be an object".to_owned());
    };
    let required_target = |args: &serde_json::Map<String, Value>| -> Result<TargetName, String> {
        let raw = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing target".to_owned())?;
        TargetName::parse(raw).map_err(|err| err.to_string())
    };

    match name {
        "list_targets" => {
            let targets = state.service.target_names();
            let items: Vec<Value> = targets
                .iter()
                .filter_map(|t| {
                    let url = state.service.endpoint_url(t)?;
                    let policy = state.service.policy(t)?;
                    Some(json!({
                        "name": t.as_str(),
                        "endpoint": url,
                        "allow_power_control": policy.allows_power_control(),
                    }))
                })
                .collect();
            serde_json::to_string_pretty(&Value::Array(items))
                .map_err(|err| format!("encode result: {err}"))
        }
        "identify" => {
            let target = required_target(&args)?;
            let info = state
                .service
                .identify(&target)
                .await
                .map_err(|err| service_err_text(&err))?;
            serde_json::to_string_pretty(&identify_to_json(&info))
                .map_err(|err| format!("encode result: {err}"))
        }
        "power_state" => {
            let target = required_target(&args)?;
            let status = state
                .service
                .power_status(&target)
                .await
                .map_err(|err| service_err_text(&err))?;
            serde_json::to_string_pretty(&power_status_to_json(&status))
                .map_err(|err| format!("encode result: {err}"))
        }
        "inventory" => {
            let target = required_target(&args)?;
            let inv = state
                .service
                .inventory(&target)
                .await
                .map_err(|err| service_err_text(&err))?;
            serde_json::to_string_pretty(&inventory_to_json(&inv))
                .map_err(|err| format!("encode result: {err}"))
        }
        "power_control" => run_power_control(state, Value::Object(args)).await,
        other => Err(format!(
            "unknown tool {other:?}; expected one of the advertised tools"
        )),
    }
}

fn service_err_text(err: &ServiceError) -> String {
    match err {
        ServiceError::TargetUnknown(t) => format!("unknown target {t}"),
        ServiceError::Dash(d) => format!("controller call failed: {d}"),
        ServiceError::Safety(err) => format!("refused: {err}"),
        ServiceError::Config(msg) => format!("refused: {msg}"),
    }
}

/// Executes a power change with the full gate, audit log, and metric path.
///
/// The safety gate runs inside [`OobService::power_change`]; this function is
/// responsible for mapping the outcome to metrics and the audit log.
async fn run_power_control(state: &McpState, args: Value) -> Result<String, String> {
    let target = {
        let raw = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| "power_control needs target, action, and confirm".to_owned())?;
        TargetName::parse(raw).map_err(|err| err.to_string())?
    };
    let action_raw = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "power_control needs an action".to_owned())?;
    let action = PowerAction::parse(action_raw).map_err(|err| err.to_string())?;
    let confirm = args
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let caller = args.get("caller").and_then(Value::as_str).unwrap_or("mcp");

    let result = state
        .service
        .power_change(&target, action, confirm, caller)
        .await;
    let outcome = match &result {
        // Safety-gate refusals (policy disabled, missing confirm) are denied, not failed.
        Err(ServiceError::Safety(_)) | Err(ServiceError::Config(_)) => ActionOutcome::Denied,
        Err(_) => ActionOutcome::Failed,
        Ok(_) => ActionOutcome::Ok,
    };
    state.metrics.record_power_action(&target, action, outcome);
    info!(
        target = %target,
        action = %action,
        caller = %caller,
        confirm,
        outcome = outcome.as_str(),
        "power action attempt"
    );

    let receipt = result.map_err(|err| service_err_text(&err))?;
    serde_json::to_string_pretty(&receipt_to_json(&receipt))
        .map_err(|err| format!("encode result: {err}"))
}

/// Builds the JSON representation of [`IdentifyInfo`].
#[must_use]
pub fn identify_to_json(info: &IdentifyInfo) -> Value {
    json!({
        "protocol_version": info.protocol_version,
        "product_vendor": info.product_vendor,
        "product_version": info.product_version,
        "dash_version": info.dash_version,
        "security_profiles": info.security_profiles,
    })
}

/// Builds the JSON representation of [`PowerStatus`].
pub fn power_status_to_json(status: &PowerStatus) -> Value {
    json!({
        "power_state": power_state_to_json(status.power_state),
        "requested_power_state": status.requested_power_state.map(power_state_to_json),
        "available_requested_states": status
            .available_requested_states
            .iter()
            .map(|s| power_state_to_json(*s))
            .collect::<Vec<_>>(),
    })
}

fn power_state_to_json(state: PowerState) -> Value {
    json!({
        "code": state.metric_value(),
        "label": state.as_str(),
    })
}

/// Builds the JSON representation of [`HardwareInventory`].
pub fn inventory_to_json(inv: &HardwareInventory) -> Value {
    json!({
        "identify": identify_to_json(&inv.identify),
        "system": inv.system.as_ref().map(system_to_json),
        "chassis": inv.chassis.as_ref().map(chassis_to_json),
        "bios": inv.bios.as_ref().map(bios_to_json),
        "processors": inv.processors.iter().map(processor_to_json).collect::<Vec<_>>(),
        "memory": inv.memory.iter().map(memory_to_json).collect::<Vec<_>>(),
        "sensors": inv.sensors.iter().map(sensor_to_json).collect::<Vec<_>>(),
        "fans": inv.fans.iter().map(fan_to_json).collect::<Vec<_>>(),
        "total_memory_bytes": inv.total_memory_bytes(),
    })
}

fn system_to_json(system: &ComputerSystemInfo) -> Value {
    json!({
        "creation_class_name": system.creation_class_name,
        "name": system.name,
        "element_name": system.element_name,
        "health_state": system.health_state,
        "enabled_state": system.enabled_state,
    })
}

fn chassis_to_json(chassis: &ChassisInfo) -> Value {
    json!({
        "manufacturer": chassis.manufacturer,
        "element_name": chassis.element_name,
        "version": chassis.version,
    })
}

fn bios_to_json(bios: &BiosInfo) -> Value {
    json!({
        "manufacturer": bios.manufacturer,
        "name": bios.name,
        "version": bios.version,
    })
}

fn processor_to_json(processor: &ProcessorInfo) -> Value {
    json!({
        "device_id": processor.device_id,
        "model": processor.model,
        "current_clock_mhz": processor.current_clock_mhz,
        "max_clock_mhz": processor.max_clock_mhz,
        "health_state": processor.health_state,
    })
}

fn memory_to_json(module: &MemoryModuleInfo) -> Value {
    json!({
        "tag": module.tag,
        "bank_label": module.bank_label,
        "capacity_bytes": module.capacity_bytes,
        "manufacturer": module.manufacturer,
        "model": module.model,
        "part_number": module.part_number,
        "speed_mhz": module.speed_mhz,
    })
}

fn sensor_to_json(sensor: &SensorReading) -> Value {
    json!({
        "device_id": sensor.device_id,
        "name": sensor.name,
        "sensor_type": sensor.sensor_type,
        "base_units": sensor.base_units,
        "unit_modifier": sensor.unit_modifier,
        "raw_reading": sensor.raw_reading,
        "scaled_value": sensor.scaled_value,
        "current_state": sensor.current_state,
        "health_state": sensor.health_state,
    })
}

fn fan_to_json(fan: &FanInfo) -> Value {
    json!({
        "device_id": fan.device_id,
        "name": fan.name,
        "active_cooling": fan.active_cooling,
        "variable_speed": fan.variable_speed,
        "health_state": fan.health_state,
    })
}

pub fn receipt_to_json(receipt: &PowerChangeReceipt) -> Value {
    json!({
        "target": receipt.target.as_str(),
        "action": receipt.action.as_str(),
        "return_value": receipt.return_value,
        "job_id": receipt.job_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Metrics;
    use crate::service::OobService;
    use hwfleet_oob_dash::testkit::FakeDashServer;
    use tower::ServiceExt as _;

    type TestResult = Result<(), String>;

    /// Writes credential files and returns the config text pointing at the fake server.
    fn fake_config_text(url: &str, dir: &std::path::Path, allow: bool) -> String {
        let user_file = dir.join("user");
        let pass_file = dir.join("pass");
        let _ = std::fs::write(&user_file, "operator\n");
        let _ = std::fs::write(&pass_file, "test-secret\n");
        format!(
            r#"listen: "127.0.0.1:0"
metrics_listen: "127.0.0.1:1"
scrape_interval_secs: 60
request_timeout_secs: 5
targets:
  - name: node-a
    endpoint: "{url}"
    tls_insecure: false
    allow_power_control: {allow}
    credentials:
      username_file: "{}"
      password_file: "{}"
"#,
            user_file.display(),
            pass_file.display()
        )
    }

    async fn test_state(allow: bool) -> Result<(FakeDashServer, McpState), String> {
        let server = FakeDashServer::start("operator", "test-secret")
            .await
            .map_err(|err| err.to_string())?;
        let dir = tempfile::tempdir().map_err(|err| err.to_string())?;
        let text = fake_config_text(&server.url(), dir.path(), allow);
        let file: crate::config::ConfigFile =
            serde_saphyr::from_str(&text).map_err(|err| err.to_string())?;
        let config = crate::config::OobConfig::validate(file).map_err(|err| err.to_string())?;
        let service = OobService::from_config(&config).map_err(|err| err.to_string())?;
        let metrics = Arc::new(Metrics::new("0.1.0-test"));
        Ok((
            server,
            McpState {
                service: Arc::new(service),
                metrics,
                auth_token: None,
            },
        ))
    }

    /// Drives the router directly; `Router::oneshot` is infallible.
    async fn oneshot_ok(
        router: &Router,
        req: axum::http::Request<Body>,
    ) -> axum::response::Response {
        match router.clone().oneshot(req).await {
            Ok(resp) => resp,
            Err(never) => match never {},
        }
    }

    async fn dispatch(router: &Router, message: Value) -> Result<(StatusCode, String), String> {
        let bytes = serde_json::to_vec(&message).map_err(|err| err.to_string())?;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .body(Body::from(bytes))
            .map_err(|err| err.to_string())?;
        let resp = oneshot_ok(router, req).await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .map_err(|err| err.to_string())?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    async fn dispatch_ok(router: &Router, message: Value) -> Result<String, String> {
        let (status, body) = dispatch(router, message).await?;
        if status != StatusCode::OK {
            return Err(format!("expected 200, got {status}: {body}"));
        }
        Ok(body)
    }

    /// Parses a tools/call response into (tool_error, tool_result_text).
    fn tool_result(resp: &str) -> Result<(bool, String), String> {
        let value: Value = serde_json::from_str(resp).map_err(|err| format!("parse: {err}"))?;
        let result = value
            .get("result")
            .ok_or_else(|| format!("no result: {resp}"))?
            .clone();
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .ok_or_else(|| format!("no isError: {resp}"))?;
        let text = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("no text: {resp}"))?
            .to_owned();
        Ok((is_error, text))
    }

    #[tokio::test]
    async fn mcp_lists_tools_and_reads_identify_and_power_state() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let router = mcp_router(state);

        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await?;
        assert!(resp.contains("power_control"), "tools list: {resp}");
        assert!(resp.contains("readOnlyHint"));

        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": "identify", "arguments": {"target": "node-a"}}}),
        )
        .await?;
        let (is_error, text) = tool_result(&resp)?;
        assert!(!is_error, "identify failed: {text}");
        assert!(text.contains("SyntheticDASH"), "identify result: {text}");

        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "power_state", "arguments": {"target": "node-a"}}}),
        )
        .await?;
        let (is_error, text) = tool_result(&resp)?;
        assert!(!is_error, "power_state failed: {text}");
        assert!(
            text.contains("\"label\": \"on\""),
            "power state result: {text}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn mcp_power_control_denied_without_allow() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let router = mcp_router(state);
        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "power_control", "arguments": {
                       "target": "node-a", "action": "off_hard", "confirm": true}}}),
        )
        .await?;
        let (is_error, text) = tool_result(&resp)?;
        assert!(is_error, "expected denial, got: {text}");
        assert!(
            text.contains("power control is disabled"),
            "denial text: {text}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn mcp_power_control_denied_without_confirm_on_allowed_target() -> TestResult {
        let (_server, state) = test_state(true).await?;
        let router = mcp_router(state);
        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                   "params": {"name": "power_control", "arguments": {
                       "target": "node-a", "action": "off_hard"}}}),
        )
        .await?;
        let (is_error, text) = tool_result(&resp)?;
        assert!(is_error, "expected denial, got: {text}");
        assert!(text.contains("confirm=true"), "denial text: {text}");
        Ok(())
    }

    #[tokio::test]
    async fn mcp_power_control_executes_permitted_action_against_fake_server() -> TestResult {
        let (server, state) = test_state(true).await?;
        let metrics = Arc::clone(&state.metrics);
        let router = mcp_router(state);
        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                   "params": {"name": "power_control", "arguments": {
                       "target": "node-a", "action": "off_hard", "confirm": true,
                       "caller": "unit-test"}}}),
        )
        .await?;
        let (is_error, text) = tool_result(&resp)?;
        assert!(!is_error, "expected success, got: {text}");
        let receipt: Value = serde_json::from_str(&text).map_err(|err| format!("parse: {err}"))?;
        assert_eq!(receipt.get("return_value"), Some(&json!(0)));
        assert_eq!(receipt.get("target"), Some(&json!("node-a")));
        assert_eq!(server.recorded_power_actions().await, vec![6]);
        assert!(
            metrics
                .render()
                .contains("action=\"off_hard\",outcome=\"ok\"} 1"),
            "audit counter missing"
        );
        Ok(())
    }

    #[tokio::test]
    async fn mcp_rejects_unknown_target_and_unknown_method() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let router = mcp_router(state);
        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                   "params": {"name": "identify", "arguments": {"target": "nope"}}}),
        )
        .await?;
        assert!(resp.contains("unknown target"), "result: {resp}");

        let resp = dispatch_ok(
            &router,
            json!({"jsonrpc": "2.0", "id": 8, "method": "frobnicate"}),
        )
        .await?;
        assert!(resp.contains("-32601"), "result: {resp}");
        Ok(())
    }

    #[tokio::test]
    async fn mcp_requires_bearer_token_when_configured() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let token = hwfleet_oob_core::Secret::new("auth token", "unit-test-token")
            .map_err(|err| err.to_string())?;
        let router = mcp_router(McpState {
            service: Arc::clone(&state.service),
            metrics: Arc::clone(&state.metrics),
            auth_token: Some(token),
        });

        let bytes = serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}))
            .map_err(|err| err.to_string())?;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .body(Body::from(bytes))
            .map_err(|err| err.to_string())?;
        let resp = oneshot_ok(&router, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let bytes = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/list"
        }))
        .map_err(|err| err.to_string())?;
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(AUTHORIZATION, "Bearer unit-test-token")
            .body(Body::from(bytes))
            .map_err(|err| err.to_string())?;
        let resp = oneshot_ok(&router, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn mcp_accepts_notifications_without_response() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let router = mcp_router(state);
        let (status, body) = dispatch(
            &router,
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await?;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(body.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn mcp_rejects_oversized_batches() -> TestResult {
        let (_server, state) = test_state(false).await?;
        let router = mcp_router(state);
        let batch: Vec<Value> = (0..=32)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        let (status, body) = dispatch(&router, Value::Array(batch)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("batch exceeds"), "body: {body}");
        Ok(())
    }
}
