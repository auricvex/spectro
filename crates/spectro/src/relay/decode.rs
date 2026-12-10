//! Proto decode, identity stamping, redaction, sampling, and re-encode
//! for relayed OTLP/HTTP protobuf batches.
//!
//! The relay is not a byte-preserving proxy: prost drops unknown fields
//! on decode, so a re-encoded batch may differ from the client's bytes.
//! What it guarantees instead is authenticated, attributed, scrubbed
//! forwarding: every resource carries the authenticated identity, secret
//! values are redacted, and sampling rules filter spans.

use opentelemetry::{Array, KeyValue, Value};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoValue;
use opentelemetry_proto::tonic::common::v1::{AnyValue, ArrayValue, KeyValue as ProtoKeyValue};
use opentelemetry_proto::tonic::logs::v1::ResourceLogs;
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, Span};
use prost::Message;

use super::auth::Identity;
use crate::config::SamplingRules;
use crate::redaction::patterns::is_sensitive_field;
use crate::redaction::{REDACTED, Redactor, is_card_number};

/// Which OTLP signal a batch carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signal {
    /// Traces (`/v1/traces`).
    Traces,
    /// Logs (`/v1/logs`).
    Logs,
}

impl Signal {
    /// The per-signal OTLP/HTTP path suffix (`"traces"` or `"logs"`).
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Logs => "logs",
        }
    }
}

/// A decoded, stamped, redacted, and sampled batch, re-encoded and
/// ready to forward upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessedBatch {
    /// The re-encoded `ExportTraceServiceRequest` /
    /// `ExportLogsServiceRequest` bytes.
    pub(crate) bytes: Vec<u8>,
    /// Spans kept in the batch.
    pub(crate) spans_forwarded: u64,
    /// Log records kept in the batch.
    pub(crate) logs_forwarded: u64,
    /// Spans removed by sampling rules.
    pub(crate) spans_dropped_sampling: u64,
    /// The rule that dropped spans (for example `"drop_route /healthz"`),
    /// or `None` when nothing was dropped.
    pub(crate) dropped_rule: Option<String>,
}

/// Why a batch was rejected before forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessError {
    /// The body is not a valid `ExportTraceServiceRequest` /
    /// `ExportLogsServiceRequest`.
    Malformed,
    /// The batch holds more spans than `max_spans_per_request`.
    TooManySpans,
    /// The batch holds more log records than `max_logs_per_request`.
    TooManyLogs,
}

/// Decode a `/v1/traces` body, stamp the authenticated identity, redact,
/// apply sampling rules, and re-encode.
///
/// An empty batch (no `resource_spans`) is accepted: a resource carrying
/// exactly the stamped attributes is created, with zero spans. Trace and
/// span ID lengths and timestamp ranges are never validated — that is the
/// upstream's job.
pub(crate) fn process_traces(
    body: &[u8],
    identity: &Identity,
    redactor: &dyn Redactor,
    sampling: Option<&SamplingRules>,
    max_spans: usize,
) -> Result<ProcessedBatch, ProcessError> {
    let mut request =
        ExportTraceServiceRequest::decode(body).map_err(|_| ProcessError::Malformed)?;
    let total: usize = request
        .resource_spans
        .iter()
        .map(|resource| resource.scope_spans.iter().map(|scope| scope.spans.len()).sum::<usize>())
        .sum();
    if total > max_spans {
        return Err(ProcessError::TooManySpans);
    }
    if request.resource_spans.is_empty() {
        request.resource_spans.push(ResourceSpans::default());
    }
    let mut spans_forwarded = 0_u64;
    let mut spans_dropped_sampling = 0_u64;
    let mut dropped_rule = None;
    for resource_spans in &mut request.resource_spans {
        stamp(resource_spans.resource.get_or_insert_with(Resource::default), identity);
        for scope_spans in &mut resource_spans.scope_spans {
            for span in &mut scope_spans.spans {
                redact_span(redactor, span);
            }
            if let Some(rules) = sampling {
                let mut kept = Vec::with_capacity(scope_spans.spans.len());
                for span in scope_spans.spans.drain(..) {
                    let attributes = to_sdk_attributes(&span.attributes);
                    match rules.dropped_rule(&span.name, &attributes) {
                        Some(rule) => {
                            spans_dropped_sampling += 1;
                            if dropped_rule.is_none() {
                                dropped_rule = Some(rule);
                            }
                        }
                        None => kept.push(span),
                    }
                }
                scope_spans.spans = kept;
            }
            spans_forwarded = spans_forwarded
                .saturating_add(u64::try_from(scope_spans.spans.len()).unwrap_or(u64::MAX));
        }
    }
    Ok(ProcessedBatch {
        bytes: request.encode_to_vec(),
        spans_forwarded,
        logs_forwarded: 0,
        spans_dropped_sampling,
        dropped_rule,
    })
}

/// Decode a `/v1/logs` body, stamp the authenticated identity, redact,
/// and re-encode. Log records are never sampled.
///
/// An empty batch (no `resource_logs`) is accepted: a resource carrying
/// exactly the stamped attributes is created, with zero log records.
pub(crate) fn process_logs(
    body: &[u8],
    identity: &Identity,
    redactor: &dyn Redactor,
    max_logs: usize,
) -> Result<ProcessedBatch, ProcessError> {
    let mut request =
        ExportLogsServiceRequest::decode(body).map_err(|_| ProcessError::Malformed)?;
    let total: usize = request
        .resource_logs
        .iter()
        .map(|resource| {
            resource.scope_logs.iter().map(|scope| scope.log_records.len()).sum::<usize>()
        })
        .sum();
    if total > max_logs {
        return Err(ProcessError::TooManyLogs);
    }
    if request.resource_logs.is_empty() {
        request.resource_logs.push(ResourceLogs::default());
    }
    let mut logs_forwarded = 0_u64;
    for resource_logs in &mut request.resource_logs {
        stamp(resource_logs.resource.get_or_insert_with(Resource::default), identity);
        for scope_logs in &mut resource_logs.scope_logs {
            for record in &mut scope_logs.log_records {
                for attribute in &mut record.attributes {
                    redact_proto_attribute(redactor, attribute);
                }
                if let Some(body_value) = &mut record.body {
                    redact_body(redactor, body_value);
                }
            }
            logs_forwarded = logs_forwarded
                .saturating_add(u64::try_from(scope_logs.log_records.len()).unwrap_or(u64::MAX));
        }
    }
    Ok(ProcessedBatch {
        bytes: request.encode_to_vec(),
        spans_forwarded: 0,
        logs_forwarded,
        spans_dropped_sampling: 0,
        dropped_rule: None,
    })
}

/// The resource attribute key carrying the authenticated device id.
const DEVICE_ID_KEY: &str = "device.id";

/// Stamp the authenticated identity onto one resource: drop any
/// client-claimed `device.id` and any key matching an
/// [`Identity::attributes`] key (exact match — `OTel` keys are
/// case-sensitive), then set `device.id` to the authenticated id and add
/// the extra attributes. `service.name` and `service.instance.id` are
/// left untouched: they identify the app, not the device.
fn stamp(resource: &mut Resource, identity: &Identity) {
    resource.attributes.retain(|attribute| {
        attribute.key != DEVICE_ID_KEY
            && !identity.attributes.iter().any(|extra| extra.key.as_str() == attribute.key)
    });
    resource.attributes.push(ProtoKeyValue {
        key: DEVICE_ID_KEY.to_string(),
        value: Some(AnyValue { value: Some(ProtoValue::StringValue(identity.device_id.clone())) }),
        // Profiling-only string-table index; always unset on the relay.
        key_strindex: 0,
    });
    for extra in &identity.attributes {
        if let Some(value) = to_proto_value(&extra.value) {
            resource.attributes.push(ProtoKeyValue {
                key: extra.key.as_str().to_string(),
                value: Some(value),
                key_strindex: 0,
            });
        }
    }
}

/// Convert an SDK attribute value to a proto [`AnyValue`], or `None`
/// when the value has no proto form (a future SDK variant, or a
/// heterogeneous array, which the proto model cannot represent).
fn to_proto_value(value: &Value) -> Option<AnyValue> {
    let inner = match value {
        Value::String(text) => ProtoValue::StringValue(text.to_string()),
        Value::I64(number) => ProtoValue::IntValue(*number),
        Value::F64(number) => ProtoValue::DoubleValue(*number),
        Value::Bool(flag) => ProtoValue::BoolValue(*flag),
        Value::Array(array) => ProtoValue::ArrayValue(to_proto_array(array)),
        _ => return None,
    };
    Some(AnyValue { value: Some(inner) })
}

/// Convert an SDK array value to a proto [`ArrayValue`], preserving the
/// element kind.
fn to_proto_array(array: &Array) -> ArrayValue {
    let values = match array {
        Array::String(values) => values
            .iter()
            .map(|text| AnyValue { value: Some(ProtoValue::StringValue(text.to_string())) })
            .collect(),
        Array::I64(values) => values
            .iter()
            .map(|number| AnyValue { value: Some(ProtoValue::IntValue(*number)) })
            .collect(),
        Array::F64(values) => values
            .iter()
            .map(|number| AnyValue { value: Some(ProtoValue::DoubleValue(*number)) })
            .collect(),
        Array::Bool(values) => values
            .iter()
            .map(|flag| AnyValue { value: Some(ProtoValue::BoolValue(*flag)) })
            .collect(),
        _ => Vec::new(),
    };
    ArrayValue { values }
}

/// Convert proto span attributes to SDK [`KeyValue`]s for sampling
/// evaluation. `bytes_value` has no SDK form a rule can match, so it is
/// skipped; heterogeneous arrays are skipped the same way.
fn to_sdk_attributes(attributes: &[ProtoKeyValue]) -> Vec<KeyValue> {
    attributes
        .iter()
        .filter_map(|attribute| {
            let value = attribute.value.as_ref()?;
            let sdk = match &value.value {
                Some(ProtoValue::StringValue(text)) => Value::String(text.clone().into()),
                Some(ProtoValue::IntValue(number)) => Value::I64(*number),
                Some(ProtoValue::DoubleValue(number)) => Value::F64(*number),
                Some(ProtoValue::BoolValue(flag)) => Value::Bool(*flag),
                Some(ProtoValue::ArrayValue(array)) => to_sdk_array(array)?,
                _ => return None,
            };
            Some(KeyValue::new(attribute.key.clone(), sdk))
        })
        .collect()
}

/// Convert a proto array to an SDK array value, or `None` when the
/// elements are mixed kinds — a rule cannot match a mixed array, so the
/// attribute is skipped for sampling.
fn to_sdk_array(array: &ArrayValue) -> Option<Value> {
    let mut strings = Vec::new();
    let mut ints = Vec::new();
    let mut doubles = Vec::new();
    let mut bools = Vec::new();
    for element in &array.values {
        match &element.value {
            Some(ProtoValue::StringValue(text)) => strings.push(text.clone().into()),
            Some(ProtoValue::IntValue(number)) => ints.push(*number),
            Some(ProtoValue::DoubleValue(number)) => doubles.push(*number),
            Some(ProtoValue::BoolValue(flag)) => bools.push(*flag),
            _ => return None,
        }
    }
    let len = array.values.len();
    if strings.len() == len {
        Some(Value::Array(Array::String(strings)))
    } else if ints.len() == len {
        Some(Value::Array(Array::I64(ints)))
    } else if doubles.len() == len {
        Some(Value::Array(Array::F64(doubles)))
    } else if bools.len() == len {
        Some(Value::Array(Array::Bool(bools)))
    } else {
        None
    }
}

/// Redact one proto [`AnyValue`] in place, mirroring
/// [`crate::redaction::redact_value`]: strings go through
/// [`Redactor::redact`] for the field, maps recurse per key, arrays
/// recurse per element, a 13–19 digit Luhn-valid integer is a card
/// number, and `bytes_value` is opaque so it always becomes
/// [`REDACTED`].
fn redact_any_value(redactor: &dyn Redactor, field: &str, value: &mut AnyValue) {
    let Some(inner) = value.value.take() else { return };
    value.value = Some(match inner {
        ProtoValue::StringValue(text) => ProtoValue::StringValue(redactor.redact(field, &text)),
        ProtoValue::IntValue(number) => {
            if is_sensitive_field(field) || is_card_number(number) {
                ProtoValue::StringValue(REDACTED.to_string())
            } else {
                ProtoValue::IntValue(number)
            }
        }
        ProtoValue::ArrayValue(mut array) => {
            for element in &mut array.values {
                redact_any_value(redactor, field, element);
            }
            ProtoValue::ArrayValue(array)
        }
        ProtoValue::KvlistValue(mut list) => {
            for attribute in &mut list.values {
                redact_proto_attribute(redactor, attribute);
            }
            ProtoValue::KvlistValue(list)
        }
        ProtoValue::BytesValue(_) => ProtoValue::StringValue(REDACTED.to_string()),
        // A boolean, double, or profiling string index on a sensitive
        // field has no redacted form of its own kind, so it becomes the
        // replacement string; otherwise it passes through.
        other => {
            if is_sensitive_field(field) {
                ProtoValue::StringValue(REDACTED.to_string())
            } else {
                other
            }
        }
    });
}

/// Redact one proto attribute in place: the value is redacted for its
/// own key, so a nested `password` key is caught wherever it sits.
fn redact_proto_attribute(redactor: &dyn Redactor, attribute: &mut ProtoKeyValue) {
    let key = attribute.key.clone();
    if let Some(value) = &mut attribute.value {
        redact_any_value(redactor, &key, value);
    }
}

/// Redact a span's attributes and its event and link attributes.
fn redact_span(redactor: &dyn Redactor, span: &mut Span) {
    for attribute in &mut span.attributes {
        redact_proto_attribute(redactor, attribute);
    }
    for event in &mut span.events {
        for attribute in &mut event.attributes {
            redact_proto_attribute(redactor, attribute);
        }
    }
    for link in &mut span.links {
        for attribute in &mut link.attributes {
            redact_proto_attribute(redactor, attribute);
        }
    }
}

/// Redact a log record's body: a string body is free text, scrubbed with
/// [`Redactor::redact_text`]; a structured body is walked like an
/// attribute value with an empty field name; a byte body is opaque and
/// always becomes [`REDACTED`].
fn redact_body(redactor: &dyn Redactor, body: &mut AnyValue) {
    let Some(inner) = body.value.take() else { return };
    body.value = Some(match inner {
        ProtoValue::StringValue(text) => ProtoValue::StringValue(redactor.redact_text(&text)),
        ProtoValue::BytesValue(_) => ProtoValue::StringValue(REDACTED.to_string()),
        ProtoValue::IntValue(number) => {
            if is_card_number(number) {
                ProtoValue::StringValue(REDACTED.to_string())
            } else {
                ProtoValue::IntValue(number)
            }
        }
        ProtoValue::ArrayValue(mut array) => {
            for element in &mut array.values {
                redact_any_value(redactor, "", element);
            }
            ProtoValue::ArrayValue(array)
        }
        ProtoValue::KvlistValue(mut list) => {
            for attribute in &mut list.values {
                redact_proto_attribute(redactor, attribute);
            }
            ProtoValue::KvlistValue(list)
        }
        other => other,
    });
}

#[cfg(test)]
#[path = "decode_tests.rs"]
mod tests;
