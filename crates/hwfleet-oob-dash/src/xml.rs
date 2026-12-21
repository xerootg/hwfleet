//! Pure DMTF WS-Management SOAP 1.2 envelope builders and XML response parsers.
//!
//! Uses `quick-xml` streaming events and matches elements by local name so namespace prefix
//! differences across DASH implementations (`s:`, `wsen:`, `p:`, `wsmid:`, `dash:`, etc.) are
//! handled uniformly.

use std::collections::BTreeMap;

use hwfleet_oob_core::{
    BiosInfo, ChassisInfo, ComputerSystemInfo, FanInfo, IdentifyInfo, MemoryModuleInfo,
    PowerAction, PowerState, PowerStatus, ProcessorInfo, SensorReading,
};
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::Event;

use crate::error::DashError;

/// DMTF CIM schema v2 resource URI prefix.
pub const CIM_SCHEMA_PREFIX: &str = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/";

/// WS-Enumeration `Enumerate` action URI.
pub const ACTION_ENUMERATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";

/// WS-Enumeration `Pull` action URI.
pub const ACTION_PULL: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";

/// WS-Addressing anonymous reply URI.
pub const WSA_ANONYMOUS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

/// CIM class name for power management service selectors.
pub const CLASS_POWER_MANAGEMENT_SERVICE: &str = "CIM_PowerManagementService";

/// CIM class name for current and available power states.
pub const CLASS_ASSOCIATED_POWER_MANAGEMENT_SERVICE: &str = "CIM_AssociatedPowerManagementService";

/// CIM class name for the managed computer system.
pub const CLASS_COMPUTER_SYSTEM: &str = "CIM_ComputerSystem";

/// CIM class name for chassis summary.
pub const CLASS_CHASSIS: &str = "CIM_Chassis";

/// CIM class name for BIOS summary.
pub const CLASS_BIOS_ELEMENT: &str = "CIM_BIOSElement";

/// CIM class name for processors.
pub const CLASS_PROCESSOR: &str = "CIM_Processor";

/// CIM class name for physical memory modules.
pub const CLASS_PHYSICAL_MEMORY: &str = "CIM_PhysicalMemory";

/// CIM class name for numeric sensors.
pub const CLASS_NUMERIC_SENSOR: &str = "CIM_NumericSensor";

/// CIM class name for fans.
pub const CLASS_FAN: &str = "CIM_Fan";

/// Builds the full DMTF CIM resource URI for a class name.
#[must_use]
pub fn cim_resource_uri(cim_class: &str) -> String {
    format!("{CIM_SCHEMA_PREFIX}{cim_class}")
}

/// Selectors identifying a `CIM_PowerManagementService` instance for `RequestPowerStateChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerServiceRef {
    /// `CreationClassName` selector.
    pub creation_class_name: String,
    /// `Name` selector (e.g. `PWRMgmt:1048617`).
    pub name: String,
    /// `SystemCreationClassName` selector.
    pub system_creation_class_name: String,
    /// `SystemName` selector.
    pub system_name: String,
}

/// Selectors identifying the `CIM_ComputerSystem` passed as `ManagedElement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemRef {
    /// `CreationClassName` selector.
    pub creation_class_name: String,
    /// `Name` selector.
    pub name: String,
}

/// One CIM instance extracted from a `PullResponse` `<Items>` element.
///
/// Maps each child element's XML local name to all text values seen for that property
/// (preserving multi-valued properties like `AvailableRequestedPowerStates`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CimInstance {
    /// Local element name of the CIM class (e.g. `CIM_Processor`).
    pub class_name: String,
    /// Property map (`local_name -> values`).
    pub properties: BTreeMap<String, Vec<String>>,
}

impl CimInstance {
    /// Returns the first trimmed value of `key`, if present.
    #[must_use]
    pub fn first(&self, key: &str) -> Option<&str> {
        self.properties
            .get(key)
            .and_then(|v| v.first())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    }

    /// Returns all values of `key`.
    #[must_use]
    pub fn all(&self, key: &str) -> &[String] {
        self.properties.get(key).map_or(&[], Vec::as_slice)
    }

    fn parse_u16(&self, key: &str) -> Option<u16> {
        self.first(key).and_then(|s| s.parse::<u16>().ok())
    }

    fn parse_u32(&self, key: &str) -> Option<u32> {
        self.first(key).and_then(|s| s.parse::<u32>().ok())
    }

    fn parse_u64(&self, key: &str) -> Option<u64> {
        self.first(key).and_then(|s| s.parse::<u64>().ok())
    }

    fn parse_i32(&self, key: &str) -> Option<i32> {
        self.first(key).and_then(|s| s.parse::<i32>().ok())
    }

    fn parse_i64(&self, key: &str) -> Option<i64> {
        self.first(key).and_then(|s| s.parse::<i64>().ok())
    }

    fn parse_bool(&self, key: &str) -> Option<bool> {
        self.first(key)
            .and_then(|s| match s.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            })
    }
}

/// One page parsed from a WS-Enumeration `PullResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullPage {
    /// CIM instances returned in this pull.
    pub items: Vec<CimInstance>,
    /// Next pagination token, if present.
    pub next_context: Option<String>,
    /// Whether `<EndOfSequence/>` appeared in the response.
    pub end_of_sequence: bool,
}

/// Builds a WS-Management `Identify` SOAP envelope.
#[must_use]
pub fn build_identify() -> String {
    concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
        r#"xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">"#,
        r#"<s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"#
    )
    .to_owned()
}

/// Builds a WS-Enumeration `Enumerate` SOAP envelope for `cim_class`.
#[must_use]
pub fn build_enumerate(to_url: &str, cim_class: &str, message_id: &str) -> String {
    let to_esc = escape_xml(to_url);
    let uri_esc = escape_xml(&cim_resource_uri(cim_class));
    let mid_esc = escape_xml(message_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <a:To>{to_esc}</a:To>
    <w:ResourceURI s:mustUnderstand="true">{uri_esc}</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">{WSA_ANONYMOUS}</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">{ACTION_ENUMERATE}</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>
    <a:MessageID>uuid:{mid_esc}</a:MessageID>
  </s:Header>
  <s:Body><n:Enumerate/></s:Body>
</s:Envelope>"#
    )
}

/// Builds a WS-Enumeration `Pull` SOAP envelope for `cim_class`.
#[must_use]
pub fn build_pull(
    to_url: &str,
    cim_class: &str,
    enum_context: &str,
    max_elements: u32,
    message_id: &str,
) -> String {
    let to_esc = escape_xml(to_url);
    let uri_esc = escape_xml(&cim_resource_uri(cim_class));
    let ctx_esc = escape_xml(enum_context);
    let mid_esc = escape_xml(message_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Header>
    <a:To>{to_esc}</a:To>
    <w:ResourceURI s:mustUnderstand="true">{uri_esc}</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">{WSA_ANONYMOUS}</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">{ACTION_PULL}</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>
    <a:MessageID>uuid:{mid_esc}</a:MessageID>
  </s:Header>
  <s:Body><n:Pull><n:EnumerationContext>{ctx_esc}</n:EnumerationContext><n:MaxElements>{max_elements}</n:MaxElements></n:Pull></s:Body>
</s:Envelope>"#
    )
}

/// Builds a DMTF DSP1027 `CIM_PowerManagementService.RequestPowerStateChange` SOAP envelope.
#[must_use]
pub fn build_request_power_state_change(
    to_url: &str,
    service: &PowerServiceRef,
    system: &SystemRef,
    action: PowerAction,
    message_id: &str,
) -> String {
    let to_esc = escape_xml(to_url);
    let pms_uri = cim_resource_uri(CLASS_POWER_MANAGEMENT_SERVICE);
    let cs_uri = cim_resource_uri(CLASS_COMPUTER_SYSTEM);
    let action_uri = format!("{pms_uri}/RequestPowerStateChange");
    let mid_esc = escape_xml(message_id);
    let power_code = action.cim_code();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
  xmlns:p="{pms_uri}">
  <s:Header>
    <a:To>{to_esc}</a:To>
    <w:ResourceURI s:mustUnderstand="true">{pms_uri}</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">{WSA_ANONYMOUS}</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">{action_uri}</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>
    <a:MessageID>uuid:{mid_esc}</a:MessageID>
    <w:SelectorSet>
      <w:Selector Name="CreationClassName">{}</w:Selector>
      <w:Selector Name="Name">{}</w:Selector>
      <w:Selector Name="SystemCreationClassName">{}</w:Selector>
      <w:Selector Name="SystemName">{}</w:Selector>
    </w:SelectorSet>
  </s:Header>
  <s:Body>
    <p:RequestPowerStateChange_INPUT>
      <p:PowerState>{power_code}</p:PowerState>
      <p:ManagedElement>
        <a:Address>{WSA_ANONYMOUS}</a:Address>
        <a:ReferenceParameters>
          <w:ResourceURI>{cs_uri}</w:ResourceURI>
          <w:SelectorSet>
            <w:Selector Name="CreationClassName">{}</w:Selector>
            <w:Selector Name="Name">{}</w:Selector>
          </w:SelectorSet>
        </a:ReferenceParameters>
      </p:ManagedElement>
    </p:RequestPowerStateChange_INPUT>
  </s:Body>
</s:Envelope>"#,
        escape_xml(&service.creation_class_name),
        escape_xml(&service.name),
        escape_xml(&service.system_creation_class_name),
        escape_xml(&service.system_name),
        escape_xml(&system.creation_class_name),
        escape_xml(&system.name),
    )
}

/// Checks whether a SOAP envelope contains a `<Fault>` element and returns [`DashError::SoapFault`].
pub fn check_soap_fault(xml: &str) -> Result<(), DashError> {
    let mut reader = Reader::from_str(xml);
    let mut in_fault = false;
    let mut current_tag: Option<String> = None;
    let mut code = String::new();
    let mut reason = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if local == "Fault" {
                    in_fault = true;
                } else if in_fault {
                    current_tag = Some(local);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if local == "Fault" {
                    return Err(DashError::SoapFault {
                        code: if code.is_empty() {
                            "UnknownFault".to_owned()
                        } else {
                            code
                        },
                        reason: if reason.is_empty() {
                            "SOAP Fault returned by controller".to_owned()
                        } else {
                            reason
                        },
                    });
                }
                current_tag = None;
            }
            Ok(Event::Text(t)) if in_fault => {
                let text = t.xml_content(XmlVersion::Implicit1_0).trim().to_owned();
                if text.is_empty() {
                    continue;
                }
                match current_tag.as_deref() {
                    Some("Value") if code.is_empty() => code = text,
                    Some("Text") => {
                        if !reason.is_empty() {
                            reason.push_str("; ");
                        }
                        reason.push_str(&text);
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(DashError::Xml(err.to_string())),
            _ => {}
        }
    }
    Ok(())
}

/// Parses a WS-Man `IdentifyResponse` envelope.
pub fn parse_identify(xml: &str) -> Result<IdentifyInfo, DashError> {
    check_soap_fault(xml)?;
    let mut reader = Reader::from_str(xml);
    let mut in_response = false;
    let mut current_tag: Option<String> = None;
    let mut info = IdentifyInfo {
        protocol_version: String::new(),
        product_vendor: String::new(),
        product_version: String::new(),
        dash_version: String::new(),
        security_profiles: Vec::new(),
    };
    let mut saw_response = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if local == "IdentifyResponse" {
                    in_response = true;
                    saw_response = true;
                } else if in_response {
                    current_tag = Some(local);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if local == "IdentifyResponse" {
                    in_response = false;
                }
                current_tag = None;
            }
            Ok(Event::Text(t)) if in_response => {
                let text = t.xml_content(XmlVersion::Implicit1_0).trim().to_owned();
                if text.is_empty() {
                    continue;
                }
                match current_tag.as_deref() {
                    Some("ProtocolVersion") => info.protocol_version = text,
                    Some("ProductVendor") => info.product_vendor = text,
                    Some("ProductVersion") => info.product_version = text,
                    Some("DASHVersion") => info.dash_version = text,
                    Some("SecurityProfileName") => info.security_profiles.push(text),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(DashError::Xml(err.to_string())),
            _ => {}
        }
    }

    if !saw_response {
        return Err(DashError::Xml(
            "missing IdentifyResponse element in SOAP body".to_owned(),
        ));
    }
    Ok(info)
}

/// Parses a WS-Enumeration `PullResponse` page, including items, next context, and `EndOfSequence`.
pub fn parse_pull_response(xml: &str) -> Result<PullPage, DashError> {
    check_soap_fault(xml)?;
    let mut reader = Reader::from_str(xml);
    let mut items = Vec::new();
    let mut next_context = String::new();
    let mut end_of_sequence = false;

    let mut in_ctx = false;
    let mut in_items = false;
    // Depth relative to `<Items>`: 1 = CIM instance element, 2 = direct property element
    // (deeper elements nest inside a property and contribute their text to it).
    let mut item_depth: usize = 0;
    let mut current_item: Option<CimInstance> = None;
    let mut current_prop: Option<String> = None;
    let mut current_text = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if in_items {
                    item_depth += 1;
                    if item_depth == 1 {
                        current_item = Some(CimInstance {
                            class_name: local,
                            properties: BTreeMap::new(),
                        });
                    } else if item_depth == 2 {
                        current_prop = Some(local);
                        current_text.clear();
                    }
                } else {
                    match local.as_str() {
                        "EnumerationContext" => {
                            in_ctx = true;
                            next_context.clear();
                        }
                        "Items" => {
                            in_items = true;
                            item_depth = 0;
                        }
                        "EndOfSequence" => {
                            end_of_sequence = true;
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if in_items {
                    // Self-closing elements sit at depth `item_depth + 1` (no End follows,
                    // so the depth counter is not moved): an instance at depth 0, a direct
                    // property at depth 1, and a nested element inside a property beyond it.
                    if item_depth == 0 {
                        items.push(CimInstance {
                            class_name: local,
                            properties: BTreeMap::new(),
                        });
                    } else if item_depth == 1
                        && let Some(item) = current_item.as_mut()
                    {
                        item.properties.entry(local).or_default();
                    }
                } else if local == "EndOfSequence" {
                    end_of_sequence = true;
                }
            }
            Ok(Event::Text(t)) => {
                let decoded = t.xml_content(XmlVersion::Implicit1_0);
                if in_ctx {
                    next_context.push_str(decoded.trim());
                } else if in_items && item_depth >= 2 && current_prop.is_some() {
                    current_text.push_str(&decoded);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if in_items {
                    if item_depth == 0 && local == "Items" {
                        in_items = false;
                    } else if item_depth == 1 {
                        if let Some(item) = current_item.take() {
                            items.push(item);
                        }
                        item_depth = 0;
                    } else if item_depth == 2 {
                        if let (Some(item), Some(prop)) =
                            (current_item.as_mut(), current_prop.take())
                        {
                            let val = current_text.trim().to_owned();
                            if !val.is_empty() {
                                item.properties.entry(prop).or_default().push(val);
                            }
                        }
                        current_text.clear();
                        item_depth = 1;
                    } else {
                        item_depth = item_depth.saturating_sub(1);
                    }
                } else if local == "EnumerationContext" {
                    in_ctx = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(DashError::Xml(err.to_string())),
            _ => {}
        }
    }

    Ok(PullPage {
        items,
        next_context: if next_context.is_empty() {
            None
        } else {
            Some(next_context)
        },
        end_of_sequence,
    })
}

/// Parses `RequestPowerStateChange_OUTPUT` and returns `(return_value, optional_job_id)`.
pub fn parse_power_change_response(xml: &str) -> Result<(u32, Option<String>), DashError> {
    check_soap_fault(xml)?;
    let mut reader = Reader::from_str(xml);
    let mut current_tag: Option<String> = None;
    let mut in_output = false;
    let mut return_value: Option<u32> = None;
    // Inside the `Job` out parameter the identity text arrives in one of three shapes:
    // an endpoint reference (`Selector` elements, plus `Address`/`EndpointReference`
    // subtrees that must never be mistaken for the id), a DSP0227 embedded instance
    // (`PROPERTY NAME="…"><VALUE>…`), or the id as the element's direct text. Identity
    // text is kept separately from fallback text so an address or a leading non-identity
    // property cannot win.
    let mut in_job = false;
    let mut job_depth = 0usize;
    let mut endpoint_depth = 0usize;
    let mut selector_prefers = false;
    let mut property_prefers = false;
    let mut preferred_job: Option<String> = None;
    let mut selector_fallback: Option<String> = None;
    let mut other_fallback: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                // Scope value capture to the `RequestPowerStateChange_OUTPUT` body element
                // so a controller echoing its request `SelectorSet` header cannot spoof
                // the job id.
                if local == "RequestPowerStateChange_OUTPUT" {
                    in_output = true;
                } else if in_output && local == "Job" {
                    // Only the outermost `Job` element is the out parameter; a nested
                    // `Job` (possible in the free-form endpoint-reference payload) is
                    // not allowed to reset or hijack the capture.
                    job_depth += 1;
                    if job_depth == 1 {
                        in_job = true;
                        preferred_job = None;
                    }
                } else if in_job && is_endpoint_structure(&local) {
                    endpoint_depth += 1;
                } else if in_job && local == "Selector" {
                    // `<a:Selector Name="CreationClassName">…</a:Selector>` is a class
                    // selector; the job identity lives in the selector named after the
                    // instance key property.
                    selector_prefers = e.attributes().any(|attr| {
                        attr.is_ok_and(|attr| {
                            matches!(attr.value.as_ref(), "Name" | "InstanceID" | "JobName")
                        })
                    });
                } else if in_job && local == "PROPERTY" {
                    property_prefers = e.attributes().any(|attr| {
                        attr.is_ok_and(|attr| {
                            matches!(attr.value.as_ref(), "Name" | "InstanceID" | "JobName")
                        })
                    });
                }
                current_tag = Some(local);
            }
            Ok(Event::End(e)) => {
                let local = local_name_string(e.local_name().into_inner());
                if local == "RequestPowerStateChange_OUTPUT" {
                    in_output = false;
                } else if local == "Job" && job_depth > 0 {
                    job_depth -= 1;
                    if job_depth == 0 {
                        in_job = false;
                    }
                } else if endpoint_depth > 0 && is_endpoint_structure(&local) {
                    endpoint_depth -= 1;
                } else if local == "Selector" {
                    selector_prefers = false;
                } else if local == "PROPERTY" {
                    property_prefers = false;
                }
                current_tag = None;
            }
            Ok(Event::Text(t)) => {
                let text = t.xml_content(XmlVersion::Implicit1_0).trim().to_owned();
                if text.is_empty() || !in_output {
                    continue;
                }
                match current_tag.as_deref() {
                    Some("ReturnValue") => {
                        return_value = Some(text.parse::<u32>().map_err(|_| {
                            DashError::Xml(format!("invalid ReturnValue integer {text:?}"))
                        })?);
                    }
                    Some("Job") if in_job && job_depth == 1 => {
                        // `<p:Job>1234</p:Job>`: the out parameter is the job id itself.
                        preferred_job.get_or_insert(text);
                    }
                    Some("Selector") if in_job && job_depth == 1 => {
                        if selector_prefers {
                            preferred_job.get_or_insert(text);
                        } else {
                            selector_fallback.get_or_insert(text);
                        }
                    }
                    Some("VALUE" | "PROPERTY") if in_job && job_depth == 1 => {
                        if property_prefers {
                            preferred_job.get_or_insert(text);
                        } else {
                            other_fallback.get_or_insert(text);
                        }
                    }
                    _ if in_job && job_depth == 1 && endpoint_depth == 0 => {
                        other_fallback.get_or_insert(text);
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(DashError::Xml(err.to_string())),
            _ => {}
        }
    }

    let rv = return_value.ok_or_else(|| {
        DashError::Xml("missing ReturnValue in RequestPowerStateChange_OUTPUT".to_owned())
    })?;
    Ok((rv, preferred_job.or(selector_fallback).or(other_fallback)))
}

/// Elements of a WS-Addressing endpoint reference: their text is addressing
/// metadata, never the job identity.
fn is_endpoint_structure(local: &str) -> bool {
    matches!(local, "Address" | "EndpointReference" | "ResourceURI")
}

/// Converts a `CIM_PowerManagementService` instance into [`PowerServiceRef`].
pub fn instance_to_power_service_ref(inst: &CimInstance) -> Result<PowerServiceRef, DashError> {
    Ok(PowerServiceRef {
        creation_class_name: inst
            .first("CreationClassName")
            .unwrap_or(CLASS_POWER_MANAGEMENT_SERVICE)
            .to_owned(),
        name: inst
            .first("Name")
            .ok_or_else(|| {
                DashError::Xml("CIM_PowerManagementService missing Name selector".to_owned())
            })?
            .to_owned(),
        system_creation_class_name: inst
            .first("SystemCreationClassName")
            .unwrap_or(CLASS_COMPUTER_SYSTEM)
            .to_owned(),
        system_name: inst
            .first("SystemName")
            .ok_or_else(|| {
                DashError::Xml("CIM_PowerManagementService missing SystemName selector".to_owned())
            })?
            .to_owned(),
    })
}

/// Converts a `CIM_AssociatedPowerManagementService` instance into [`PowerStatus`].
#[must_use]
pub fn instance_to_power_status(inst: &CimInstance) -> PowerStatus {
    let power_state = inst
        .parse_u16("PowerState")
        .map_or(PowerState::Unknown, PowerState::from_cim_code);
    let requested_power_state = inst
        .parse_u16("RequestedPowerState")
        .map(PowerState::from_cim_code);
    let available_requested_states = inst
        .all("AvailableRequestedPowerStates")
        .iter()
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .map(PowerState::from_cim_code)
        .collect();
    PowerStatus {
        power_state,
        requested_power_state,
        available_requested_states,
    }
}

/// Converts a `CIM_ComputerSystem` instance into [`ComputerSystemInfo`].
#[must_use]
pub fn instance_to_computer_system(inst: &CimInstance) -> ComputerSystemInfo {
    ComputerSystemInfo {
        creation_class_name: inst
            .first("CreationClassName")
            .unwrap_or(CLASS_COMPUTER_SYSTEM)
            .to_owned(),
        name: inst.first("Name").unwrap_or_default().to_owned(),
        element_name: inst.first("ElementName").unwrap_or_default().to_owned(),
        health_state: inst.parse_u16("HealthState"),
        enabled_state: inst.parse_u16("EnabledState"),
    }
}

/// Converts a `CIM_Chassis` instance into [`ChassisInfo`].
#[must_use]
pub fn instance_to_chassis(inst: &CimInstance) -> ChassisInfo {
    ChassisInfo {
        manufacturer: inst.first("Manufacturer").unwrap_or_default().to_owned(),
        element_name: inst.first("ElementName").unwrap_or_default().to_owned(),
        version: inst.first("Version").unwrap_or_default().to_owned(),
    }
}

/// Converts a `CIM_BIOSElement` instance into [`BiosInfo`].
#[must_use]
pub fn instance_to_bios(inst: &CimInstance) -> BiosInfo {
    BiosInfo {
        manufacturer: inst.first("Manufacturer").unwrap_or_default().to_owned(),
        name: inst.first("Name").unwrap_or_default().to_owned(),
        version: inst.first("Version").unwrap_or_default().to_owned(),
    }
}

/// Converts a `CIM_Processor` instance into [`ProcessorInfo`].
#[must_use]
pub fn instance_to_processor(inst: &CimInstance) -> ProcessorInfo {
    let model = inst
        .first("Stepping")
        .or_else(|| inst.first("ElementName"))
        .unwrap_or_default()
        .to_owned();
    ProcessorInfo {
        device_id: inst.first("DeviceID").unwrap_or_default().to_owned(),
        model,
        current_clock_mhz: inst.parse_u32("CurrentClockSpeed"),
        max_clock_mhz: inst.parse_u32("MaxClockSpeed"),
        health_state: inst.parse_u16("HealthState"),
    }
}

/// Converts a `CIM_PhysicalMemory` instance into [`MemoryModuleInfo`].
#[must_use]
pub fn instance_to_memory(inst: &CimInstance) -> MemoryModuleInfo {
    MemoryModuleInfo {
        tag: inst.first("Tag").unwrap_or_default().to_owned(),
        bank_label: inst.first("BankLabel").unwrap_or_default().to_owned(),
        capacity_bytes: inst.parse_u64("Capacity"),
        manufacturer: inst.first("Manufacturer").unwrap_or_default().to_owned(),
        model: inst.first("Model").unwrap_or_default().to_owned(),
        part_number: inst.first("PartNumber").unwrap_or_default().to_owned(),
        speed_mhz: inst.parse_u32("Speed"),
    }
}

/// Converts a `CIM_NumericSensor` instance into [`SensorReading`].
#[must_use]
pub fn instance_to_sensor(inst: &CimInstance) -> SensorReading {
    let current_state = inst.first("CurrentState").unwrap_or("Unknown").to_owned();
    let unit_modifier = inst.parse_i32("UnitModifier").unwrap_or(0);
    let raw_reading = inst.parse_i64("CurrentReading");
    let state_is_usable = !current_state.eq_ignore_ascii_case("unknown");
    let scaled_value = if state_is_usable {
        raw_reading.map(|raw| (raw as f64) * 10f64.powi(unit_modifier))
    } else {
        None
    };

    SensorReading {
        device_id: inst.first("DeviceID").unwrap_or_default().to_owned(),
        name: inst.first("ElementName").unwrap_or_default().to_owned(),
        sensor_type: inst.parse_u16("SensorType"),
        base_units: inst.parse_u16("BaseUnits"),
        unit_modifier,
        raw_reading,
        scaled_value,
        current_state,
        health_state: inst.parse_u16("HealthState"),
    }
}

/// Converts a `CIM_Fan` instance into [`FanInfo`].
#[must_use]
pub fn instance_to_fan(inst: &CimInstance) -> FanInfo {
    FanInfo {
        device_id: inst.first("DeviceID").unwrap_or_default().to_owned(),
        name: inst.first("ElementName").unwrap_or_default().to_owned(),
        active_cooling: inst.parse_bool("ActiveCooling"),
        variable_speed: inst.parse_bool("VariableSpeed"),
        health_state: inst.parse_u16("HealthState"),
    }
}

fn local_name_string(name: &str) -> String {
    name.to_owned()
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_identify_response() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"
  xmlns:dash="http://schemas.dmtf.org/wbem/dash/1/dash.xsd">
  <s:Header/>
  <s:Body>
    <wsmid:IdentifyResponse>
      <wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>
      <wsmid:ProductVendor>ExampleVendor</wsmid:ProductVendor>
      <wsmid:ProductVersion>1.2.3</wsmid:ProductVersion>
      <dash:DASHVersion>1.2.0</dash:DASHVersion>
      <wsmid:SecurityProfiles>
        <wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/digest</wsmid:SecurityProfileName>
      </wsmid:SecurityProfiles>
    </wsmid:IdentifyResponse>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_identify(xml);
        assert!(parsed.is_ok());
        if let Ok(info) = parsed {
            assert_eq!(info.product_vendor, "ExampleVendor");
            assert_eq!(info.product_version, "1.2.3");
            assert_eq!(info.dash_version, "1.2.0");
            assert_eq!(info.security_profiles.len(), 1);
        }
    }

    #[test]
    fn parses_pull_response_with_multi_valued_power_states() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:Items>
        <p:CIM_AssociatedPowerManagementService xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_AssociatedPowerManagementService">
          <p:AvailableRequestedPowerStates>12</p:AvailableRequestedPowerStates>
          <p:AvailableRequestedPowerStates>14</p:AvailableRequestedPowerStates>
          <p:PowerState>2</p:PowerState>
          <p:RequestedPowerState>11</p:RequestedPowerState>
        </p:CIM_AssociatedPowerManagementService>
      </wsen:Items>
      <wsen:EndOfSequence/>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>"#;
        let page = parse_pull_response(xml);
        assert!(page.is_ok());
        if let Ok(page) = page {
            assert!(page.end_of_sequence);
            assert_eq!(page.items.len(), 1);
            let status = instance_to_power_status(&page.items[0]);
            assert_eq!(status.power_state, PowerState::On);
            assert_eq!(
                status.available_requested_states,
                vec![
                    PowerState::OffSoftGraceful,
                    PowerState::MasterBusResetGraceful
                ]
            );
        }
    }

    #[test]
    fn detects_soap_fault() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>Access Denied</s:Text></s:Reason></s:Fault></s:Body>
</s:Envelope>"#;
        let res = parse_identify(xml);
        assert!(matches!(res, Err(DashError::SoapFault { .. })));
    }

    #[test]
    fn parses_sensor_scaling_and_unknown_state() {
        let mut ok_inst = CimInstance::default();
        ok_inst
            .properties
            .insert("ElementName".to_owned(), vec!["CPU".to_owned()]);
        ok_inst
            .properties
            .insert("CurrentReading".to_owned(), vec!["425".to_owned()]);
        ok_inst
            .properties
            .insert("UnitModifier".to_owned(), vec!["-1".to_owned()]);
        ok_inst
            .properties
            .insert("CurrentState".to_owned(), vec!["Normal".to_owned()]);
        let reading = instance_to_sensor(&ok_inst);
        assert_eq!(reading.scaled_value, Some(42.5));

        let mut unknown_inst = ok_inst;
        unknown_inst
            .properties
            .insert("CurrentState".to_owned(), vec!["Unknown".to_owned()]);
        let reading_unknown = instance_to_sensor(&unknown_inst);
        assert_eq!(reading_unknown.scaled_value, None);
    }

    #[test]
    fn builds_power_change_envelope_with_escaped_selectors() {
        let svc = PowerServiceRef {
            creation_class_name: CLASS_POWER_MANAGEMENT_SERVICE.to_owned(),
            name: "PWRMgmt:1".to_owned(),
            system_creation_class_name: CLASS_COMPUTER_SYSTEM.to_owned(),
            system_name: "192.0.2.10:664".to_owned(),
        };
        let sys = SystemRef {
            creation_class_name: CLASS_COMPUTER_SYSTEM.to_owned(),
            name: "192.0.2.10:664".to_owned(),
        };
        let xml = build_request_power_state_change(
            "https://192.0.2.10:664/wsman",
            &svc,
            &sys,
            PowerAction::OffGraceful,
            "11111111-1111-4111-8111-111111111111",
        );
        assert!(xml.contains("<p:PowerState>12</p:PowerState>"));
        assert!(xml.contains("PWRMgmt:1"));
        assert!(xml.contains("RequestPowerStateChange"));
    }

    #[test]
    fn parses_power_change_output_with_embedded_instance_job() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <INSTANCE CLASSNAME="CIM_ConcreteJob">
          <PROPERTY NAME="Name"><VALUE>job-1234</VALUE></PROPERTY>
        </INSTANCE>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-1234"));
        }
    }

    #[test]
    fn prefers_selector_over_address_in_endpoint_reference_job() {
        // The `Address` subtree is never job-id material; a selector keyed by a name
        // outside the preferred set still beats any other text.
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <a:Address>https://192.0.2.10:664/wsman</a:Address>
        <a:ReferenceParameters>
          <a:SelectorSet>
            <a:Selector Name="JobID">job-5678</a:Selector>
          </a:SelectorSet>
        </a:ReferenceParameters>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-5678"));
        }
    }

    #[test]
    fn embedded_instance_job_ignores_leading_non_identity_property() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <INSTANCE CLASSNAME="CIM_ConcreteJob">
          <PROPERTY NAME="JobStatus"><VALUE>Completed</VALUE></PROPERTY>
          <PROPERTY NAME="Name"><VALUE>job-1234</VALUE></PROPERTY>
        </INSTANCE>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-1234"));
        }
    }

    #[test]
    fn endpoint_reference_resource_uri_is_not_a_job_id() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <a:Address>https://192.0.2.10:664/wsman</a:Address>
        <a:ReferenceParameters>
          <a:ResourceURI>http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ConcreteJob</a:ResourceURI>
        </a:ReferenceParameters>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id, None);
        }
    }

    #[test]
    fn nested_job_selectors_cannot_hijack_the_id() {
        // The spoofed selector inside the nested Job comes first and would win via
        // `get_or_insert` if nested capture were allowed.
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:v="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/vendor">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <a:Address>https://192.0.2.10:664/wsman</a:Address>
        <a:ReferenceParameters>
          <v:Job>
            <a:Selector Name="Name">spoof</a:Selector>
          </v:Job>
          <a:Selector Name="Name">job-1234</a:Selector>
        </a:ReferenceParameters>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-1234"));
        }
    }

    #[test]
    fn nested_job_element_inside_endpoint_payload_cannot_hijack_the_id() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:v="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/vendor">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>
        <a:Address>https://192.0.2.10:664/wsman</a:Address>
        <a:ReferenceParameters>
          <a:Selector Name="Name">job-1234</a:Selector>
          <v:Job>spoof</v:Job>
        </a:ReferenceParameters>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-1234"));
        }
    }

    #[test]
    fn parses_direct_text_job_out_parameter() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job>job-9999</p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-9999"));
        }
    }

    #[test]
    fn parses_power_change_output_with_job_out_parameter() {
        // A echoed request `Selector` in the header must not become the job id; inside the
        // output the instance-key selector wins over the class selector.
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Header><a:SelectorSet><a:Selector Name="Name">header-echo</a:Selector></a:SelectorSet></s:Header>
  <s:Body>
    <p:RequestPowerStateChange_OUTPUT xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_PowerManagementService">
      <p:ReturnValue>0</p:ReturnValue>
      <p:Job xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
        <a:Address>https://192.0.2.10:664/wsman</a:Address>
        <a:ReferenceParameters>
          <a:SelectorSet>
            <a:Selector Name="CreationClassName">CIM_ConcreteJob</a:Selector>
            <a:Selector Name="Name">job-1234</a:Selector>
          </a:SelectorSet>
        </a:ReferenceParameters>
      </p:Job>
    </p:RequestPowerStateChange_OUTPUT>
  </s:Body>
</s:Envelope>"#;
        let parsed = parse_power_change_response(xml);
        assert!(parsed.is_ok(), "power change response: {:?}", parsed);
        if let Ok((rv, job_id)) = parsed {
            assert_eq!(rv, 0);
            assert_eq!(job_id.as_deref(), Some("job-1234"));
        }
    }

    #[test]
    fn parses_one_shot_enumerate_response_with_inline_items() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:EnumerateResponse>
      <wsen:Items>
        <p:CIM_ComputerSystem xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ComputerSystem">
          <p:Name>node-a</p:Name>
        </p:CIM_ComputerSystem>
      </wsen:Items>
      <wsen:EndOfSequence/>
    </wsen:EnumerateResponse>
  </s:Body>
</s:Envelope>"#;
        let page = parse_pull_response(xml);
        assert!(page.is_ok(), "one-shot EnumerateResponse: {:?}", page);
        let Ok(page) = page else {
            return;
        };
        assert!(page.next_context.is_none());
        assert!(page.end_of_sequence);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].class_name, "CIM_ComputerSystem");
        assert_eq!(
            page.items[0].properties.get("Name").map(Vec::as_slice),
            Some(&["node-a".to_owned()][..])
        );
    }

    #[test]
    fn keeps_self_closing_instances_and_nested_property_text() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:Items>
        <p:CIM_Processor xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Processor">
          <p:ElementName>CPU0</p:ElementName>
          <p:Voltage/>
        </p:CIM_Processor>
        <p:CIM_Chassis xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_Chassis"/>
      </wsen:Items>
      <wsen:EndOfSequence/>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>"#;
        let page = parse_pull_response(xml);
        assert!(page.is_ok(), "pull response: {:?}", page);
        let Ok(page) = page else {
            return;
        };
        assert_eq!(page.items.len(), 2);

        assert_eq!(page.items[0].class_name, "CIM_Processor");
        assert_eq!(
            page.items[0]
                .properties
                .get("ElementName")
                .map(Vec::as_slice),
            Some(&["CPU0".to_owned()][..])
        );
        assert!(page.items[0].properties.contains_key("Voltage"));

        assert_eq!(page.items[1].class_name, "CIM_Chassis");
        assert!(page.items[1].properties.is_empty());
    }

    #[test]
    fn collects_text_nested_deeper_than_direct_properties() {
        let xml = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
  <s:Body>
    <wsen:PullResponse>
      <wsen:Items>
        <p:CIM_BIOSElement xmlns:p="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_BIOSElement">
          <p:ElementName>
            <p:DisplayName>Firmware 1.0</p:DisplayName>
          </p:ElementName>
        </p:CIM_BIOSElement>
      </wsen:Items>
      <wsen:EndOfSequence/>
    </wsen:PullResponse>
  </s:Body>
</s:Envelope>"#;
        let page = parse_pull_response(xml);
        assert!(page.is_ok(), "pull response: {:?}", page);
        let Ok(page) = page else {
            return;
        };
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.items[0]
                .properties
                .get("ElementName")
                .map(Vec::as_slice),
            Some(&["Firmware 1.0".to_owned()][..])
        );
    }
}
