use opentelemetry_proto::tonic::logs::v1::{LogRecord, ScopeLogs};
use opentelemetry_proto::tonic::trace::v1::{ScopeSpans, Span};

use super::*;
use crate::config::Rule;
use crate::redaction::BuiltInRedactor;

/// A string proto value.
fn string_value(text: &str) -> AnyValue {
    AnyValue { value: Some(ProtoValue::StringValue(text.to_string())) }
}

/// A proto attribute.
fn proto_kv(key: &str, value: AnyValue) -> ProtoKeyValue {
    ProtoKeyValue { key: key.to_string(), value: Some(value), key_strindex: 0 }
}

/// A span with the given name and attributes.
fn span(name: &str, attributes: Vec<ProtoKeyValue>) -> Span {
    Span { name: name.to_string(), attributes, ..Span::default() }
}

/// A traces request holding one span, with a spoofed `device.id`.
fn trace_request(spans: Vec<Span>) -> ExportTraceServiceRequest {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![
                    proto_kv("device.id", string_value("someone-else")),
                    proto_kv("service.name", string_value("my-app")),
                ],
                ..Resource::default()
            }),
            scope_spans: vec![ScopeSpans { spans, ..ScopeSpans::default() }],
            ..ResourceSpans::default()
        }],
    }
}

/// Read back the resource attributes of a processed traces batch.
fn trace_resource(bytes: &[u8]) -> Vec<(String, Option<ProtoValue>)> {
    let request = ExportTraceServiceRequest::decode(bytes).unwrap();
    request
        .resource_spans
        .first()
        .unwrap()
        .resource
        .as_ref()
        .unwrap()
        .attributes
        .iter()
        .map(|attribute| (attribute.key.clone(), attribute.value.clone().and_then(|v| v.value)))
        .collect()
}

#[test]
fn malformed_protobuf_is_rejected() {
    let redactor = BuiltInRedactor::default();
    assert_eq!(
        process_traces(&[0xff; 4], &Identity::new("device-1"), &redactor, None, 10),
        Err(ProcessError::Malformed)
    );
    assert_eq!(
        process_logs(&[0xff; 4], &Identity::new("device-1"), &redactor, 10),
        Err(ProcessError::Malformed)
    );
}

#[test]
fn too_many_spans_rejects_the_whole_batch() {
    let redactor = BuiltInRedactor::default();
    let body = trace_request(vec![span("a", vec![]), span("b", vec![])]).encode_to_vec();
    assert_eq!(
        process_traces(&body, &Identity::new("device-1"), &redactor, None, 1),
        Err(ProcessError::TooManySpans)
    );
}

#[test]
fn stamping_overrides_a_spoofed_device_id() {
    let redactor = BuiltInRedactor::default();
    let body = trace_request(vec![span("GET /items", vec![])]).encode_to_vec();
    let processed = process_traces(&body, &Identity::new("device-1"), &redactor, None, 10).unwrap();
    assert_eq!(processed.spans_forwarded, 1);
    let attributes = trace_resource(&processed.bytes);
    assert_eq!(attributes.len(), 2);
    assert!(attributes.iter().any(|(key, value)| key == "device.id"
        && matches!(value, Some(ProtoValue::StringValue(id)) if id == "device-1")));
    assert!(attributes.iter().any(|(key, value)| key == "service.name"
        && matches!(value, Some(ProtoValue::StringValue(name)) if name == "my-app")));
}

#[test]
fn empty_batch_gains_a_stamped_resource() {
    let redactor = BuiltInRedactor::default();
    let body = ExportTraceServiceRequest::default().encode_to_vec();
    let processed = process_traces(&body, &Identity::new("device-1"), &redactor, None, 10).unwrap();
    assert_eq!(processed.spans_forwarded, 0);
    assert_eq!(
        trace_resource(&processed.bytes),
        vec![("device.id".to_string(), Some(ProtoValue::StringValue("device-1".to_string())))]
    );
}

#[test]
fn password_attribute_and_nested_map_key_are_redacted() {
    let redactor = BuiltInRedactor::default();
    let nested = AnyValue {
        value: Some(ProtoValue::KvlistValue(
            opentelemetry_proto::tonic::common::v1::KeyValueList {
                values: vec![
                    proto_kv("user", string_value("ade")),
                    proto_kv("password", string_value("hunter2")),
                ],
            },
        )),
    };
    let body = trace_request(vec![span(
        "login",
        vec![proto_kv("password", string_value("hunter2")), proto_kv("details", nested)],
    )])
    .encode_to_vec();
    let processed = process_traces(&body, &Identity::new("device-1"), &redactor, None, 10).unwrap();
    let request = ExportTraceServiceRequest::decode(processed.bytes.as_slice()).unwrap();
    let attributes = &request
        .resource_spans
        .first()
        .unwrap()
        .scope_spans
        .first()
        .unwrap()
        .spans
        .first()
        .unwrap()
        .attributes;
    let password = attributes.iter().find(|a| a.key == "password").unwrap();
    assert_eq!(
        password.value.as_ref().unwrap().value,
        Some(ProtoValue::StringValue(REDACTED.to_string()))
    );
    let details = attributes.iter().find(|a| a.key == "details").unwrap();
    let Some(ProtoValue::KvlistValue(list)) = details.value.as_ref().unwrap().value.clone() else {
        panic!("a map must stay a map");
    };
    let nested_password = list.values.iter().find(|a| a.key == "password").unwrap();
    assert_eq!(
        nested_password.value.as_ref().unwrap().value,
        Some(ProtoValue::StringValue(REDACTED.to_string()))
    );
    let user = list.values.iter().find(|a| a.key == "user").unwrap();
    assert_eq!(
        user.value.as_ref().unwrap().value,
        Some(ProtoValue::StringValue("ade".to_string()))
    );
}

#[test]
fn log_body_bearer_token_and_bytes_body_are_redacted() {
    let redactor = BuiltInRedactor::default();
    let request = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource::default()),
            scope_logs: vec![ScopeLogs {
                log_records: vec![
                    LogRecord {
                        body: Some(string_value(
                            "request failed: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
                        )),
                        ..LogRecord::default()
                    },
                    LogRecord {
                        body: Some(AnyValue {
                            value: Some(ProtoValue::BytesValue(b"secret".to_vec())),
                        }),
                        ..LogRecord::default()
                    },
                ],
                ..ScopeLogs::default()
            }],
            ..ResourceLogs::default()
        }],
    };
    let processed =
        process_logs(&request.encode_to_vec(), &Identity::new("device-1"), &redactor, 10).unwrap();
    assert_eq!(processed.logs_forwarded, 2);
    let decoded = ExportLogsServiceRequest::decode(processed.bytes.as_slice()).unwrap();
    let records = &decoded.resource_logs.first().unwrap().scope_logs.first().unwrap().log_records;
    let body = records.first().unwrap().body.as_ref().unwrap().value.clone().unwrap();
    let ProtoValue::StringValue(text) = body else { panic!("a string body must stay a string") };
    assert!(text.contains(REDACTED));
    assert!(!text.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
    assert_eq!(
        records.get(1).unwrap().body.as_ref().unwrap().value,
        Some(ProtoValue::StringValue(REDACTED.to_string()))
    );
}

#[test]
fn sampling_drops_a_route_and_keep_errors_shields() {
    let redactor = BuiltInRedactor::default();
    let rules =
        SamplingRules::new(vec![Rule::keep_errors(), Rule::drop_route("/healthz").unwrap()])
            .unwrap();
    assert!(
        rules.dropped_rule("GET /healthz", &[KeyValue::new("http.route", "/healthz")]).is_some()
    );
    assert!(
        rules
            .dropped_rule(
                "GET /healthz",
                &[KeyValue::new("http.route", "/healthz"), KeyValue::new("error.type", "timeout"),]
            )
            .is_none()
    );
    let body = trace_request(vec![
        span("GET /healthz", vec![proto_kv("http.route", string_value("/healthz"))]),
        span(
            "GET /healthz",
            vec![
                proto_kv("http.route", string_value("/healthz")),
                proto_kv("error.type", string_value("timeout")),
            ],
        ),
    ])
    .encode_to_vec();
    let processed =
        process_traces(&body, &Identity::new("device-1"), &redactor, Some(&rules), 10).unwrap();
    assert_eq!(processed.spans_forwarded, 1);
    assert_eq!(processed.spans_dropped_sampling, 1);
    assert_eq!(processed.dropped_rule.as_deref(), Some("drop_route /healthz"));
}
