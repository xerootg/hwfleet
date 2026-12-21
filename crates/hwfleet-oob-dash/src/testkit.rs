//! In-process fake DMTF DASH WS-Management server for self-contained tests.
//!
//! Simulates multi-header `WWW-Authenticate` (`Negotiate` + `Digest`), RFC 2617 MD5 Digest
//! validation, single-item-per-`Pull` pagination to `EndOfSequence`, synthetic hardware
//! inventory, and stateful `RequestPowerStateChange` transitions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use md5::{Digest as _, Md5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::xml::{
    CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE, CLASS_BIOS_ELEMENT, CLASS_CHASSIS,
    CLASS_COMPUTER_SYSTEM, CLASS_FAN, CLASS_NUMERIC_SENSOR, CLASS_PHYSICAL_MEMORY,
    CLASS_POWER_MANAGEMENT_SERVICE, CLASS_PROCESSOR,
};

const REALM: &str = "Synthetic DASH Controller-test=";
const NONCE: &str = "syntheticNonce0123456789==";
const OPAQUE: &str = "733389c4";

#[derive(Debug)]
struct FakeState {
    username: String,
    password: String,
    power_state: u16,
    recorded_power_actions: Vec<u16>,
    fail_requests: bool,
    /// Delivers each enumeration's full item set inline in the `EnumerateResponse`
    /// (with an `EnumerationContext`, and empty `Pull` pages) instead of paginating.
    inline_enumerate: bool,
    /// How the response body is framed on the wire.
    framing: Framing,
    /// Writes the response in two chunks with a pause between them, so the client
    /// must reassemble reads across buffer boundaries.
    split_writes: bool,
    /// Closes the connection after only half of the promised body bytes.
    truncate_body: bool,
    enum_cursor: HashMap<String, (String, usize)>,
    next_ctx_id: u64,
}

/// How the fake server frames its response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// `Content-Length` plus `Connection: close`.
    ContentLength,
    /// `Transfer-Encoding: chunked`, `Connection: close`.
    Chunked,
    /// No length framing at all: the body runs to EOF.
    EofFramed,
}

/// Running loopback fake WS-Man server shut down cleanly on [`Drop`].
#[derive(Debug)]
pub struct FakeDashServer {
    addr: SocketAddr,
    state: Arc<Mutex<FakeState>>,
    task: JoinHandle<()>,
}

impl FakeDashServer {
    /// Starts a fake DASH controller bound to `127.0.0.1:0`.
    pub async fn start(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(FakeState {
            username: username.into(),
            password: password.into(),
            power_state: 2, // CIM On
            recorded_power_actions: Vec::new(),
            fail_requests: false,
            inline_enumerate: false,
            framing: Framing::ContentLength,
            split_writes: false,
            truncate_body: false,
            enum_cursor: HashMap::new(),
            next_ctx_id: 1,
        }));

        let loop_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&loop_state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, addr, conn_state).await;
                });
            }
        });

        Ok(Self { addr, state, task })
    }

    /// Returns the loopback WS-Man URL (`http://127.0.0.1:<port>/wsman`).
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/wsman", self.addr)
    }

    /// Returns all CIM `PowerState` codes received via `RequestPowerStateChange`.
    pub async fn recorded_power_actions(&self) -> Vec<u16> {
        self.state.lock().await.recorded_power_actions.clone()
    }

    /// Overrides the simulated CIM power state.
    pub async fn set_power_state(&self, code: u16) {
        self.state.lock().await.power_state = code;
    }

    /// Toggles simulated HTTP 500 controller failures.
    pub async fn set_fail_requests(&self, fail: bool) {
        self.state.lock().await.fail_requests = fail;
    }

    /// Switches enumerations to the one-shot-with-context form: full item set inline in
    /// the `EnumerateResponse`, then empty `Pull` pages to `EndOfSequence`.
    pub async fn set_inline_enumerate(&self, inline: bool) {
        self.state.lock().await.inline_enumerate = inline;
    }

    /// Switches the response body framing.
    pub async fn set_framing(&self, framing: Framing) {
        self.state.lock().await.framing = framing;
    }

    /// Writes each response in two chunks across a pause.
    pub async fn set_split_writes(&self, split: bool) {
        self.state.lock().await.split_writes = split;
    }

    /// Closes the connection after half of the promised body bytes.
    pub async fn set_truncate_body(&self, truncate: bool) {
        self.state.lock().await.truncate_body = truncate;
    }
}

impl Drop for FakeDashServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    addr: SocketAddr,
    state: Arc<Mutex<FakeState>>,
) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Ok(());
        }
    }

    let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("POST");
    let uri = parts.next().unwrap_or("/wsman");

    let mut content_len: usize = 0;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            }
        }
    }

    let body_start = header_end + 4;
    while raw.len().saturating_sub(body_start) < content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&raw[body_start..]).into_owned();

    let (status_line, extra_headers, resp_body) = {
        let mut guard = state.lock().await;
        if guard.fail_requests {
            (
                "HTTP/1.1 500 Internal Server Error",
                Vec::new(),
                "simulated controller error".to_owned(),
            )
        } else if !verify_digest(
            auth_header.as_deref(),
            method,
            uri,
            &guard.username,
            &guard.password,
        ) {
            (
                "HTTP/1.1 401 Unauthorized",
                vec![
                    "WWW-Authenticate: Negotiate".to_owned(),
                    format!(
                        r#"WWW-Authenticate: Digest realm="{REALM}", qop="auth", opaque="{OPAQUE}", nonce="{NONCE}""#
                    ),
                ],
                "<html><body><h2>401: Authorization Required</h2></body></html>".to_owned(),
            )
        } else {
            let xml = handle_soap(&mut guard, addr, &body);
            ("HTTP/1.1 200 OK", Vec::new(), xml)
        }
    };

    let (framing, split_writes, truncate_body) = {
        let guard = state.lock().await;
        (guard.framing, guard.split_writes, guard.truncate_body)
    };

    let mut head = format!("{status_line}\r\n");
    for h in extra_headers {
        head.push_str(&h);
        head.push_str("\r\n");
    }
    head.push_str("Content-Type: application/soap+xml;charset=UTF-8\r\n");
    let body = match framing {
        Framing::ContentLength => {
            head.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
            resp_body
        }
        Framing::Chunked => {
            head.push_str("Transfer-Encoding: chunked\r\n");
            let chunk = format!("{:x}\r\n{}\r\n", resp_body.len(), resp_body);
            format!("{chunk}0\r\n\r\n")
        }
        Framing::EofFramed => resp_body,
    };
    head.push_str("Connection: close\r\n\r\n");

    let body_bytes = body.as_bytes();
    let body_out: &[u8] = if truncate_body && framing == Framing::ContentLength {
        // Promise the full body in the header but send only half of it.
        &body_bytes[..body_bytes.len() / 2]
    } else {
        body_bytes
    };

    if split_writes {
        let split = head.len() / 2;
        stream.write_all(&head.as_bytes()[..split]).await?;
        stream.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stream.write_all(&head.as_bytes()[split..]).await?;
        stream.write_all(body_out).await?;
    } else {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body_out).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn verify_digest(
    header: Option<&str>,
    method: &str,
    uri: &str,
    expected_user: &str,
    expected_pass: &str,
) -> bool {
    let Some(hdr) = header else {
        return false;
    };
    let Some(rest) = hdr.strip_prefix("Digest ") else {
        return false;
    };
    let params = parse_simple_params(rest);
    if params.get("username").map(String::as_str) != Some(expected_user) {
        return false;
    }
    if params.get("realm").map(String::as_str) != Some(REALM) {
        return false;
    }
    if params.get("nonce").map(String::as_str) != Some(NONCE) {
        return false;
    }
    let Some(nc) = params.get("nc") else {
        return false;
    };
    let Some(cnonce) = params.get("cnonce") else {
        return false;
    };
    let Some(given_resp) = params.get("response") else {
        return false;
    };
    let ha1 = md5_hex(&format!("{expected_user}:{REALM}:{expected_pass}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let expected_resp = md5_hex(&format!("{ha1}:{NONCE}:{nc}:{cnonce}:auth:{ha2}"));
    given_resp == &expected_resp
}

fn parse_simple_params(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cur = input;
    while !cur.is_empty() {
        cur = cur.trim_start_matches([' ', ',', '\t']);
        let Some((k, rest)) = cur.split_once('=') else {
            break;
        };
        let key = k.trim().to_ascii_lowercase();
        let rest = rest.trim_start();
        let (val, next) = if let Some(after_q) = rest.strip_prefix('"') {
            if let Some(end) = after_q.find('"') {
                (after_q[..end].to_owned(), &after_q[end + 1..])
            } else {
                break;
            }
        } else if let Some((v, next)) = rest.split_once(',') {
            (v.trim().to_owned(), next)
        } else {
            (rest.trim().to_owned(), "")
        };
        map.insert(key, val);
        cur = next;
    }
    map
}

fn md5_hex(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut h = Md5::new();
    h.update(s.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn handle_soap(state: &mut FakeState, addr: SocketAddr, body: &str) -> String {
    if body.contains("Identify/>") || body.contains(":Identify") {
        return concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd" "#,
            r#"xmlns:dash="http://schemas.dmtf.org/wbem/dash/1/dash.xsd">"#,
            r#"<s:Header/><s:Body><wsmid:IdentifyResponse>"#,
            r#"<wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>"#,
            r#"<wsmid:ProductVendor>SyntheticDASH</wsmid:ProductVendor>"#,
            r#"<wsmid:ProductVersion>1.0.0-test</wsmid:ProductVersion>"#,
            r#"<dash:DASHVersion>1.2.0</dash:DASHVersion>"#,
            r#"<wsmid:SecurityProfiles>"#,
            r#"<wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/http/digest</wsmid:SecurityProfileName>"#,
            r#"</wsmid:SecurityProfiles></wsmid:IdentifyResponse></s:Body></s:Envelope>"#
        )
        .to_owned();
    }

    if body.contains("RequestPowerStateChange_INPUT") {
        let code = extract_between(body, "<p:PowerState>", "</p:PowerState>")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(0);
        state.recorded_power_actions.push(code);
        state.power_state = match code {
            2 | 5 | 9 | 10 | 14 | 15 => 2, // On / cycle / reset -> On
            6 => 6,                        // Off-Hard
            8 | 12 => 8,                   // Off-Soft
            other => other,
        };
        return r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService"><p:ReturnValue>0</p:ReturnValue></p:RequestPowerStateChange_OUTPUT></s:Body></s:Envelope>"#.to_owned();
    }

    if body.contains("Enumerate/>") || body.contains(":Enumerate") {
        let cim_class = extract_cim_class(body).unwrap_or_default();
        let ctx_id = format!("FAKE-CTX-{}", state.next_ctx_id);
        state.next_ctx_id += 1;
        state
            .enum_cursor
            .insert(ctx_id.clone(), (cim_class.clone(), 0));
        if state.inline_enumerate {
            let items = synthetic_items(&cim_class, addr, state.power_state);
            let item_xml = items.join("");
            return format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:EnumerateResponse><wsen:EnumerationContext>{ctx_id}</wsen:EnumerationContext><wsen:Items>{item_xml}</wsen:Items></wsen:EnumerateResponse></s:Body></s:Envelope>"#
            );
        }
        return format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:EnumerateResponse><wsen:EnumerationContext>{ctx_id}</wsen:EnumerationContext></wsen:EnumerateResponse></s:Body></s:Envelope>"#
        );
    }

    if body.contains(":Pull") {
        let ctx_id = extract_between(body, "EnumerationContext>", "<")
            .unwrap_or_default()
            .trim()
            .to_owned();
        if state.inline_enumerate {
            return r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:PullResponse><wsen:Items/><wsen:EndOfSequence/></wsen:PullResponse></s:Body></s:Envelope>"#.to_owned();
        }
        if let Some((cim_class, idx)) = state.enum_cursor.remove(&ctx_id) {
            let items = synthetic_items(&cim_class, addr, state.power_state);
            if idx < items.len() {
                let item_xml = &items[idx];
                let next_idx = idx + 1;
                if next_idx < items.len() {
                    let next_ctx = format!("FAKE-CTX-{}", state.next_ctx_id);
                    state.next_ctx_id += 1;
                    state
                        .enum_cursor
                        .insert(next_ctx.clone(), (cim_class, next_idx));
                    return format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:PullResponse><wsen:EnumerationContext>{next_ctx}</wsen:EnumerationContext><wsen:Items>{item_xml}</wsen:Items></wsen:PullResponse></s:Body></s:Envelope>"#
                    );
                }
                return format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:PullResponse><wsen:Items>{item_xml}</wsen:Items><wsen:EndOfSequence/></wsen:PullResponse></s:Body></s:Envelope>"#
                );
            }
        }
        return r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header/><s:Body><wsen:PullResponse><wsen:Items/><wsen:EndOfSequence/></wsen:PullResponse></s:Body></s:Envelope>"#.to_owned();
    }

    r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text>Unsupported WS-Man action</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#.to_owned()
}

fn extract_between<'a>(haystack: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let s = haystack.find(start)? + start.len();
    let e = haystack[s..].find(end)?;
    Some(&haystack[s..s + e])
}

fn extract_cim_class(body: &str) -> Option<String> {
    let uri = extract_between(body, "cim-schema/2/", "<")?;
    Some(uri.trim().to_owned())
}

fn synthetic_items(cim_class: &str, addr: SocketAddr, power_state: u16) -> Vec<String> {
    match cim_class {
        CLASS_POWER_MANAGEMENT_SERVICE => vec![format!(
            r#"<p:CIM_PowerManagementService xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService"><p:CreationClassName>CIM_PowerManagementService</p:CreationClassName><p:ElementName>Power Management Service</p:ElementName><p:Name>PWRMgmt:100</p:Name><p:SystemCreationClassName>CIM_ComputerSystem</p:SystemCreationClassName><p:SystemName>{addr}</p:SystemName></p:CIM_PowerManagementService>"#
        )],
        CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE => vec![format!(
            r#"<p:CIM_AssociatedPowerManagementService xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_AssociatedPowerManagementService"><p:AvailableRequestedPowerStates>12</p:AvailableRequestedPowerStates><p:AvailableRequestedPowerStates>14</p:AvailableRequestedPowerStates><p:AvailableRequestedPowerStates>15</p:AvailableRequestedPowerStates><p:PowerState>{power_state}</p:PowerState><p:RequestedPowerState>11</p:RequestedPowerState></p:CIM_AssociatedPowerManagementService>"#
        )],
        CLASS_COMPUTER_SYSTEM => vec![format!(
            r#"<p:CIM_ComputerSystem xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem"><p:CreationClassName>CIM_ComputerSystem</p:CreationClassName><p:ElementName>node-a</p:ElementName><p:EnabledState>2</p:EnabledState><p:HealthState>5</p:HealthState><p:Name>{addr}</p:Name></p:CIM_ComputerSystem>"#
        )],
        CLASS_CHASSIS => vec![
            r#"<p:CIM_Chassis xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Chassis"><p:ElementName>Chassis</p:ElementName><p:Manufacturer>ExampleCorp</p:Manufacturer><p:Version>1.0</p:Version></p:CIM_Chassis>"#.to_owned(),
        ],
        CLASS_BIOS_ELEMENT => vec![
            r#"<p:CIM_BIOSElement xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BIOSElement"><p:Manufacturer>ExampleBIOS</p:Manufacturer><p:Name>NodeA-BIOS</p:Name><p:Version>V1.00</p:Version></p:CIM_BIOSElement>"#.to_owned(),
        ],
        CLASS_PROCESSOR => vec![
            r#"<p:CIM_Processor xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Processor"><p:DeviceID>Processor:1</p:DeviceID><p:CurrentClockSpeed>3000</p:CurrentClockSpeed><p:MaxClockSpeed>5000</p:MaxClockSpeed><p:HealthState>5</p:HealthState><p:Stepping>Example CPU Model</p:Stepping></p:CIM_Processor>"#.to_owned(),
        ],
        CLASS_PHYSICAL_MEMORY => vec![
            r#"<p:CIM_PhysicalMemory xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PhysicalMemory"><p:BankLabel>CHANNEL A</p:BankLabel><p:Capacity>17179869184</p:Capacity><p:Manufacturer>ExampleMem</p:Manufacturer><p:Model>LPDDR5</p:Model><p:PartNumber>EX-16G</p:PartNumber><p:Speed>6400</p:Speed><p:Tag>Mem:1</p:Tag></p:CIM_PhysicalMemory>"#.to_owned(),
            r#"<p:CIM_PhysicalMemory xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PhysicalMemory"><p:BankLabel>CHANNEL B</p:BankLabel><p:Capacity>17179869184</p:Capacity><p:Manufacturer>ExampleMem</p:Manufacturer><p:Model>LPDDR5</p:Model><p:PartNumber>EX-16G</p:PartNumber><p:Speed>6400</p:Speed><p:Tag>Mem:2</p:Tag></p:CIM_PhysicalMemory>"#.to_owned(),
        ],
        CLASS_NUMERIC_SENSOR => vec![
            r#"<p:CIM_NumericSensor xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_NumericSensor"><p:BaseUnits>2</p:BaseUnits><p:CurrentReading>45</p:CurrentReading><p:CurrentState>Normal</p:CurrentState><p:DeviceID>Sensor:1</p:DeviceID><p:ElementName>CPU Temp</p:ElementName><p:HealthState>5</p:HealthState><p:SensorType>2</p:SensorType><p:UnitModifier>0</p:UnitModifier></p:CIM_NumericSensor>"#.to_owned(),
            r#"<p:CIM_NumericSensor xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_NumericSensor"><p:BaseUnits>19</p:BaseUnits><p:CurrentReading>1800</p:CurrentReading><p:CurrentState>Normal</p:CurrentState><p:DeviceID>Sensor:2</p:DeviceID><p:ElementName>CPU Fan1</p:ElementName><p:HealthState>5</p:HealthState><p:SensorType>5</p:SensorType><p:UnitModifier>0</p:UnitModifier></p:CIM_NumericSensor>"#.to_owned(),
        ],
        CLASS_FAN => vec![
            r#"<p:CIM_Fan xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Fan"><p:ActiveCooling>true</p:ActiveCooling><p:DeviceID>Fan:1</p:DeviceID><p:ElementName>CPU Fan1</p:ElementName><p:HealthState>5</p:HealthState><p:VariableSpeed>true</p:VariableSpeed></p:CIM_Fan>"#.to_owned(),
            r#"<p:CIM_Fan xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Fan"><p:ActiveCooling>true</p:ActiveCooling><p:DeviceID>Fan:2</p:DeviceID><p:ElementName>CPU Fan2</p:ElementName><p:HealthState>5</p:HealthState><p:VariableSpeed>true</p:VariableSpeed></p:CIM_Fan>"#.to_owned(),
        ],
        _ => Vec::new(),
    }
}
