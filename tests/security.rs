mod common;

use std::time::Duration;

use common::Mock;
use crabana::{
    Error, SortOrder,
    exceptions::{ListReference, NamespaceType},
    security::{
        AlertHit, AlertStatus, QueryLanguage, QueryRule, RiskScore, RuleKind, RuleSchedule,
        RuleSelector, Severity,
    },
};
use serde_json::{Value, json};

fn rule(id: &str) -> Value {
    json!({
        "id": id, "rule_id": "stable-id", "name": "Failed logins", "description": "d",
        "enabled": false, "severity": "high", "risk_score": 73, "type": "query",
        "query": "event.outcome: failure", "tags": ["soc"], "updated_at": "2026-09-28T00:00:00Z",
        "exceptions_list": [], "execution_summary": {"last_execution": {
            "status": "succeeded", "date": "2026-09-28T00:00:00Z", "message": "",
            "status_order": 0, "metrics": {"total_search_duration_ms": 3}
        }}
    })
}

#[tokio::test]
async fn successful_rule_import_can_still_report_failed_dependencies() {
    let mock = Mock::start().await;
    mock.json(json!({
        "success": true, "success_count": 1, "errors": [],
        "exceptions_success": false,
        "exceptions_errors": [{"list_id": "missing", "error": {"status_code": 409, "message": "conflict"}}],
        "action_connectors_success": false,
        "action_connectors_errors": [{"id": "connector", "error": {"status_code": 403, "message": "forbidden"}}],
        "action_connectors_warnings": [{"type": "missing_secrets"}]
    }));
    let result = mock
        .client()
        .security()
        .import_rules(b"{}\n".to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(result.success);
    assert_eq!(result.exceptions_success, Some(false));
    assert_eq!(
        result.exceptions_errors[0].list_id.as_deref(),
        Some("missing")
    );
    assert_eq!(result.action_connectors_success, Some(false));
    assert_eq!(result.action_connectors_errors[0].error.status_code, 403);
    assert_eq!(
        result.extra["action_connectors_warnings"][0]["type"],
        "missing_secrets"
    );
}

#[tokio::test]
async fn privileges_and_alert_index_initialization() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(json!({"has_encryption_key": true}));
    assert_eq!(
        client
            .security()
            .privileges()
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()["has_encryption_key"],
        true
    );
    mock.take()
        .route("GET", "/s/soc/api/detection_engine/privileges", &[])
        .no_body();

    mock.json(json!({"acknowledged": true}));
    client
        .security()
        .create_alerts_index()
        .send()
        .await
        .unwrap();
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/index", &[])
        .no_body();
}

#[tokio::test]
async fn find_rules_sends_only_selected_options_and_decodes_pages() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(json!({"data": [rule("a")], "page": 2, "perPage": 1, "total": 3}));
    let page = client
        .security()
        .find_rules()
        .page(2)
        .per_page(1)
        .filter("alert.attributes.enabled: true")
        .sort_field("name")
        .sort_order(SortOrder::Desc)
        .page(3)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((page.page, page.per_page, page.total), (2, 1, 3));
    assert_eq!(page.data[0].severity, Severity::High);
    assert_eq!(
        page.data[0]
            .execution_summary
            .as_ref()
            .unwrap()
            .last_execution
            .status,
        "succeeded"
    );
    mock.take().route(
        "GET",
        "/s/soc/api/detection_engine/rules/_find",
        &[
            ("per_page", "1"),
            ("filter", "alert.attributes.enabled: true"),
            ("sort_field", "name"),
            ("sort_order", "desc"),
            ("page", "3"),
        ],
    );

    mock.json(json!({"data": [], "page": 1, "per_page": 20, "total": 0}));
    assert_eq!(
        client
            .security()
            .find_rules()
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
            .per_page,
        20
    );
    mock.take().route(
        "GET",
        "/s/soc/api/detection_engine/rules/_find",
        &[("sort_field", "created_at"), ("sort_order", "asc")],
    );
}

#[tokio::test]
async fn rules_decode_their_exception_lists_and_authors() {
    let mock = Mock::start().await;
    let mut body = rule("a");
    body["exceptions_list"] = json!([{"id": "so-1", "list_id": "global-exceptions-a",
                                      "namespace_type": "single", "type": "detection"}]);
    body["created_by"] = json!("elastic");
    body["updated_by"] = json!("iris");
    mock.json(body);
    let rule = mock
        .client()
        .security()
        .get_rule(RuleSelector::RuleId("stable-id"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rule.exceptions_list[0].list_id, "global-exceptions-a");
    assert_eq!(
        rule.exceptions_list[0].namespace_type,
        NamespaceType::Single
    );
    assert_eq!(rule.created_by.as_deref(), Some("elastic"));
    assert_eq!(rule.updated_by.as_deref(), Some("iris"));
    assert!(!rule.extra.contains_key("exceptions_list"));
}

#[tokio::test]
async fn alert_searches_send_only_set_options_and_decode_totals() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(json!({
        "took": 3, "timed_out": false,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": 7041, "relation": "eq"}, "max_score": null, "hits": []},
        "aggregations": {"hosts": {"buckets": [{"key": "web-01", "doc_count": 7041}]}}
    }));
    let query = json!({"term": {"kibana.alert.rule.rule_id": "failed-logins"}});
    let result = client
        .security()
        .search_alerts()
        .query(&query)
        .aggs(json!({"hosts": {"terms": {"field": "host.name"}}}))
        .size(0)
        .track_total_hits(true)
        .sort(json!([{"@timestamp": "desc"}]))
        .source(false)
        .fields(["host.name"])
        .runtime_mappings(json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(result.total(), 7041);
    assert_eq!(result.hits.total.as_ref().unwrap().relation, "eq");
    assert_eq!(
        result.aggregations.unwrap()["hosts"]["buckets"][0]["doc_count"],
        7041
    );
    assert_eq!(result.extra["took"], 3);
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/search", &[])
        .body(json!({
            "query": query,
            "aggs": {"hosts": {"terms": {"field": "host.name"}}},
            "size": 0,
            "track_total_hits": true,
            "sort": [{"@timestamp": "desc"}],
            "_source": false,
            "fields": ["host.name"],
            "runtime_mappings": {}
        }));

    mock.json(json!({"hits": {"hits": [{"_id": "a", "_source": {}}]}}));
    let result = client
        .default_space()
        .security()
        .search_alerts()
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(result.total(), 0, "an untracked total counts as zero");
    assert_eq!(result.hits.hits[0]["_id"], "a");
    mock.take()
        .route("POST", "/api/detection_engine/signals/search", &[])
        .body(json!({}));
}

#[tokio::test]
async fn typed_hits_support_source_filtering_and_dotted_fields() {
    #[derive(serde::Deserialize)]
    struct Fields {
        #[serde(rename = "kibana.alert.severity")]
        severity: Vec<Severity>,
    }

    let mock = Mock::start().await;
    mock.json(json!({"hits": {
        "total": {"value": 1, "relation": "eq"},
        "hits": [{"_id": "a", "_index": ".alerts", "fields": {"kibana.alert.severity": ["high"]}}]
    }}));
    let result = mock
        .soc()
        .security()
        .search_alerts()
        .source(false)
        .fields(["kibana.alert.severity"])
        .send_typed::<AlertHit<Value, Fields>>()
        .await
        .unwrap();

    assert_eq!(result.total(), 1);
    let hit = &result.hits.hits[0];
    assert_eq!(hit.id, "a");
    assert!(hit.source.is_none());
    assert_eq!(hit.fields.as_ref().unwrap().severity, [Severity::High]);
    mock.take()
        .body(json!({"_source": false, "fields": ["kibana.alert.severity"]}));
}

#[tokio::test]
async fn typed_aggregations_keep_the_search_envelope() {
    #[derive(serde::Deserialize)]
    struct Summary {
        sources: Cardinality,
    }

    #[derive(serde::Deserialize)]
    struct Cardinality {
        value: u64,
    }

    let mock = Mock::start().await;
    mock.json(json!({
        "hits": {"total": {"value": 12, "relation": "eq"}, "hits": []},
        "aggregations": {"sources": {"value": 4}}
    }));
    let result = mock
        .soc()
        .security()
        .search_alerts()
        .size(0)
        .aggs(json!({"sources": {"cardinality": {"field": "source.ip"}}}))
        .send_with_aggregations::<Value, Summary>()
        .await
        .unwrap();

    assert_eq!(result.total(), 12);
    assert_eq!(result.aggregations.unwrap().sources.value, 4);
}

#[tokio::test]
async fn rules_are_selected_by_saved_object_or_stable_id() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(rule("saved/id"));
    let found = client
        .security()
        .get_rule(RuleSelector::Id("saved/id"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(found.id, "saved/id");
    mock.take().route(
        "GET",
        "/s/soc/api/detection_engine/rules",
        &[("id", "saved/id")],
    );

    mock.json(rule("x"));
    client
        .security()
        .get_rule(RuleSelector::RuleId("stable id"))
        .send()
        .await
        .unwrap();
    mock.take().route(
        "GET",
        "/s/soc/api/detection_engine/rules",
        &[("rule_id", "stable id")],
    );

    mock.json(rule("x"));
    let deleted = client
        .security()
        .delete_rule(RuleSelector::RuleId("stable-id"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(deleted.rule_id, "stable-id");
    mock.take()
        .route(
            "DELETE",
            "/s/soc/api/detection_engine/rules",
            &[("rule_id", "stable-id")],
        )
        .no_body();
}

#[tokio::test]
async fn query_rules_serialize_defaults_and_every_option() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(rule("new"));
    client
        .security()
        .create_rule(&QueryRule::new("Default", "Defaults", "host.name: *"))
        .send()
        .await
        .unwrap();
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/rules", &[])
        .body(json!({
            "type": "query", "name": "Default", "description": "Defaults", "query": "host.name: *",
            "language": "kuery", "index": ["logs-*"], "severity": "medium", "risk_score": 47,
            "enabled": false, "interval": "5m", "from": "now-6m", "tags": []
        }));

    let list = ListReference::new("so-id", "allowlist", NamespaceType::Agnostic, "detection");
    let request = QueryRule::new("Custom", "All options", "process.name: nc")
        .language(QueryLanguage::Lucene)
        .index(["auditbeat-*", "logs-endpoint.*"])
        .severity(Severity::Critical)
        .risk_score(RiskScore::new(99).unwrap())
        .enabled(true)
        .schedule(RuleSchedule::new(Duration::from_secs(60), Duration::from_secs(60)).unwrap())
        .tags(["soc", "linux"])
        .rule_id("custom-rule")
        .exceptions_list(vec![list]);
    mock.json(rule("new"));
    client
        .security()
        .create_rule(&request)
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "type": "query", "name": "Custom", "description": "All options", "query": "process.name: nc",
        "language": "lucene", "index": ["auditbeat-*", "logs-endpoint.*"], "severity": "critical",
        "risk_score": 99, "enabled": true, "interval": "1m", "from": "now-2m", "tags": ["soc", "linux"],
        "rule_id": "custom-rule",
        "exceptions_list": [{"id": "so-id", "list_id": "allowlist", "namespace_type": "agnostic", "type": "detection"}]
    }));

    let eql = json!({"type": "eql", "name": "EQL", "description": "d", "query": "process where true",
                     "language": "eql", "severity": "low", "risk_score": 21});
    mock.json(rule("eql"));
    client.security().create_rule(&eql).send().await.unwrap();
    mock.take().body(eql);
}

#[tokio::test]
async fn typed_rules_send_the_right_language_and_type_specific_fields() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let eql =
        QueryRule::eql("Logins", "d", "authentication where true").language(QueryLanguage::Lucene);
    mock.json(rule("eql"));
    client.security().create_rule(&eql).send().await.unwrap();
    mock.take().body(json!({
        "type": "eql", "language": "eql", "name": "Logins", "description": "d",
        "query": "authentication where true", "index": ["logs-*"], "severity": "medium",
        "risk_score": 47, "enabled": false, "interval": "5m", "from": "now-6m", "tags": []
    }));

    let terms = QueryRule::new("New login", "d", "event.outcome:success")
        .language(QueryLanguage::Lucene)
        .new_terms(["user.name", "source.ip"], "now-7d")
        .unwrap();
    assert!(matches!(terms.fields().kind, RuleKind::NewTerms { .. }));
    mock.json(rule("terms"));
    client.security().create_rule(&terms).send().await.unwrap();
    mock.take().body(json!({
        "type": "new_terms", "language": "lucene", "name": "New login", "description": "d",
        "query": "event.outcome:success", "index": ["logs-*"], "severity": "medium",
        "risk_score": 47, "enabled": false, "interval": "5m", "from": "now-6m", "tags": [],
        "new_terms_fields": ["user.name", "source.ip"], "history_window_start": "now-7d"
    }));
}

#[test]
fn invalid_rule_combinations_and_field_counts_are_rejected() {
    let query = || QueryRule::new("n", "d", "q");
    let eql = || QueryRule::eql("n", "d", "q");
    assert!(query().threshold(Vec::<String>::new(), 1).is_ok());
    assert!(query().threshold(["a", "b", "c", "d", "e"], 1).is_ok());
    assert!(query().new_terms(["a", "b", "c"], "now-7d").is_ok());

    for result in [
        eql().threshold(["a"], 1),
        eql().new_terms(["a"], "now-7d"),
        query()
            .threshold(["a"], 1)
            .unwrap()
            .new_terms(["b"], "now-7d"),
        query().threshold(["a"], 0),
        query().threshold(["a", "b", "c", "d", "e", "f"], 1),
        query().threshold([""], 1),
        query().new_terms(Vec::<String>::new(), "now-7d"),
        query().new_terms(["a", "b", "c", "d"], "now-7d"),
        query().new_terms([""], "now-7d"),
        query().new_terms(["a"], ""),
    ] {
        assert!(matches!(result, Err(Error::InvalidRequest(_))));
    }
}

#[tokio::test]
async fn update_rule_replaces_the_definition_and_requires_one_selector() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let security = client.security();
    for invalid in [
        json!({}),
        json!({"id": "", "rule_id": "stable"}),
        json!({"id": "a", "rule_id": "b"}),
        json!({"rule_id": ""}),
        json!({"id": 123}),
        json!([]),
    ] {
        let error = security.update_rule(&invalid).send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)));
    }
    assert_eq!(mock.request_count(), 0);

    let replacement = QueryRule::new("Failures", "d", "event.outcome: failure")
        .threshold(["source.ip"], 10)
        .unwrap()
        .rule_id("stable-id");
    let schedule = RuleSchedule::default();
    assert_eq!(replacement.fields().interval, schedule.interval_value());
    assert_eq!(replacement.fields().from, schedule.lookback_value());
    assert_eq!(replacement.rule_type(), "threshold");
    assert_eq!(replacement.stable_id(), Some("stable-id"));

    let mut response = rule("saved");
    response["type"] = json!("threshold");
    mock.json(response);
    let updated = security
        .update_rule(&replacement)
        .send_json()
        .await
        .unwrap();
    assert_eq!(updated.rule_type, "threshold");
    mock.take()
        .route("PUT", "/s/soc/api/detection_engine/rules", &[])
        .body(json!(replacement));

    let raw = json!({"id": "saved", "type": "query", "name": "n", "description": "d", "severity": "low", "risk_score": 21});
    mock.json(rule("saved"));
    security.update_rule(&raw).send().await.unwrap();
    mock.take().body(raw);
}

#[tokio::test]
async fn patch_rule_sends_the_selector_and_only_changed_fields() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(rule("id-1"));
    let patched = client
        .security()
        .patch_rule(RuleSelector::Id("id-1"))
        .name("Renamed")
        .description("New description")
        .enabled(true)
        .query("event.outcome: success")
        .severity(Severity::Low)
        .risk_score(RiskScore::try_from(10).unwrap())
        .tags(["triaged"])
        .exceptions_list(vec![])
        .field("max_signals", 50)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patched.id, "id-1");
    mock.take().route("PATCH", "/s/soc/api/detection_engine/rules", &[]).body(json!({
        "id": "id-1", "name": "Renamed", "description": "New description", "enabled": true,
        "query": "event.outcome: success", "severity": "low", "risk_score": 10, "tags": ["triaged"],
        "exceptions_list": [], "max_signals": 50
    }));

    mock.json(rule("x"));
    client
        .security()
        .patch_rule(RuleSelector::RuleId("stable"))
        .enabled(false)
        .send()
        .await
        .unwrap();
    mock.take()
        .body(json!({"rule_id": "stable", "enabled": false}));
}

#[tokio::test]
async fn export_preserves_bytes_and_reports_missing_rules_even_at_http_200() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let export = client.security().export_rules().rule_ids(["a", "missing"]);
    let body = concat!(
        "{\"rule_id\":\"a\"}\r\n",
        "{\"exported_count\":1,\"exported_rules_count\":1,",
        "\"missing_rules\":[{\"rule_id\":\"missing\"}]}\r\n\n"
    );
    mock.reply(200, body);
    let result = export
        .clone()
        .exclude_export_details(true)
        .send_export()
        .await
        .unwrap();
    assert_eq!(result.ndjson, body);
    assert_eq!(result.summary.exported_rules_count, 1);
    assert_eq!(result.summary.missing_rules[0].rule_id, "missing");
    mock.take().route(
        "POST",
        "/s/soc/api/detection_engine/rules/_export",
        &[("exclude_export_details", "false")],
    );

    for incomplete in ["", "{\"rule_id\":\"a\"}\n", "{\"exported_count\":1"] {
        mock.reply(200, incomplete);
        let Err(Error::Decode { status, .. }) = export.clone().send_export().await else {
            panic!("expected decode failure on {incomplete:?}");
        };
        assert_eq!(status, 200);
    }
}

#[tokio::test]
async fn exports_stream_ndjson_and_imports_upload_multipart_with_partial_failures() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.reply(200, "{\"rule_id\":\"a\"}\n{\"exported_count\":1}\n");
    let exported = client
        .security()
        .export_rules()
        .rule_ids(["a", "b"])
        .exclude_export_details(true)
        .file_name("rules.ndjson")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(exported.starts_with(b"{\"rule_id\":\"a\"}"));
    mock.take()
        .route(
            "POST",
            "/s/soc/api/detection_engine/rules/_export",
            &[
                ("exclude_export_details", "true"),
                ("file_name", "rules.ndjson"),
            ],
        )
        .body(json!({"objects": [{"rule_id": "a"}, {"rule_id": "b"}]}));

    mock.reply(200, "");
    client.security().export_rules().send().await.unwrap();
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/rules/_export", &[])
        .no_body();

    mock.json(json!({"success": false, "success_count": 0, "errors": [{"rule_id": "a", "error": {"status_code": 409, "message": "conflict"}}],
                     "rules_count": 1, "exceptions_success": true}));
    let result = client
        .security()
        .import_rules(exported.to_vec())
        .overwrite(false)
        .overwrite_exceptions(true)
        .overwrite_action_connectors(false)
        .as_new_list(true)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!result.success);
    assert_eq!(result.errors[0].error.status_code, 409);
    assert_eq!(result.errors[0].rule_id.as_deref(), Some("a"));
    assert_eq!(result.exceptions_success, Some(true));
    assert_eq!(result.extra["rules_count"], 1);
    let request = mock.take();
    request.route(
        "POST",
        "/s/soc/api/detection_engine/rules/_import",
        &[
            ("overwrite", "false"),
            ("overwrite_exceptions", "true"),
            ("overwrite_action_connectors", "false"),
            ("as_new_list", "true"),
        ],
    );
    assert_eq!(
        request
            .multipart_file("rules.ndjson", "application/x-ndjson")
            .as_bytes(),
        exported.as_ref()
    );
}

#[test]
fn risk_scores_above_100_are_rejected() {
    assert_eq!(RiskScore::new(100).unwrap().get(), 100);
    assert!(matches!(
        RiskScore::new(101),
        Err(crabana::Error::InvalidRequest(_))
    ));
    assert!(RiskScore::try_from(255).is_err());
}

#[test]
fn schedules_derive_a_lookback_covering_the_interval() {
    let body = |rule: QueryRule| {
        let value = serde_json::to_value(rule).unwrap();
        (value["interval"].clone(), value["from"].clone())
    };
    let rule = || QueryRule::new("n", "d", "q");
    assert_eq!(body(rule()), (json!("5m"), json!("now-6m")));
    let every = |secs| RuleSchedule::every(Duration::from_secs(secs)).unwrap();
    assert_eq!(
        body(rule().schedule(every(900))),
        (json!("15m"), json!("now-16m"))
    );
    assert_eq!(
        body(rule().schedule(every(3540))),
        (json!("59m"), json!("now-1h"))
    );
    let exact = RuleSchedule::new(Duration::from_secs(90), Duration::ZERO).unwrap();
    assert_eq!(
        body(rule().schedule(exact)),
        (json!("90s"), json!("now-90s"))
    );
    assert_eq!(exact.lookback(), exact.interval());
    assert_eq!(
        body(rule().custom_schedule("1h", "now-2h/h")),
        (json!("1h"), json!("now-2h/h"))
    );
    for invalid in [
        RuleSchedule::every(Duration::ZERO),
        RuleSchedule::every(Duration::from_millis(1500)),
        RuleSchedule::new(Duration::from_secs(60), Duration::from_millis(1)),
    ] {
        assert!(matches!(invalid, Err(Error::InvalidRequest(_))));
    }
}

#[tokio::test]
async fn patches_cannot_silently_change_the_selector_or_bypass_validation() {
    let mock = Mock::start().await;
    let client = mock.soc();
    for (field, value) in [
        ("id", json!("b")),
        ("rule_id", json!("other")),
        ("risk_score", json!(500)),
        ("severity", json!("extreme")),
        ("interval", json!("15m")),
        ("from", json!("now-1m")),
    ] {
        let error = client
            .security()
            .patch_rule(RuleSelector::Id("a"))
            .schedule(RuleSchedule::every(Duration::from_secs(300)).unwrap())
            .field(field, value)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::InvalidRequest(_)),
            "{field}: {error:?}"
        );
    }
    for error in [
        client
            .security()
            .patch_rule(RuleSelector::Id(""))
            .enabled(true)
            .send()
            .await
            .unwrap_err(),
        client
            .security()
            .get_rule(RuleSelector::RuleId(""))
            .send()
            .await
            .unwrap_err(),
        client
            .security()
            .delete_rule(RuleSelector::Id(""))
            .send()
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    mock.json(rule("a"));
    client
        .security()
        .patch_rule(RuleSelector::Id("a"))
        .schedule(RuleSchedule::every(Duration::from_secs(600)).unwrap())
        .unchecked_field("rule_id", "deliberate")
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "id": "a", "interval": "10m", "from": "now-11m", "rule_id": "deliberate"
    }));
}

#[tokio::test]
async fn alert_status_updates_send_ids_and_report_counts() {
    let mock = Mock::start().await;
    let client = mock.soc();
    mock.json(
        json!({"took": 35, "total": 2, "updated": 1, "version_conflicts": 0,
                     "failures": [], "batches": 1}),
    );
    let update = client
        .security()
        .set_alert_status(AlertStatus::Acknowledged, ["a1", "a2"])
        .send_json()
        .await
        .unwrap();
    assert_eq!((update.total, update.updated), (2, 1));
    assert_eq!(update.extra["took"], 35);
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/status", &[])
        .body(json!({"signal_ids": ["a1", "a2"], "status": "acknowledged"}));

    let empty: [&str; 0] = [];
    let error = client
        .security()
        .set_alert_status(AlertStatus::Closed, empty)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(error, crabana::Error::InvalidRequest(_)),
        "{error:?}"
    );
    assert_eq!(mock.request_count(), 0);
    assert_eq!(AlertStatus::InProgress.to_string(), "in-progress");
    assert_eq!(
        format!("[{:<8}]", Severity::High),
        "[high    ]",
        "Display honours width"
    );
}

#[tokio::test]
async fn decoded_rules_keep_integer_risk_scores_and_typed_severity() {
    let rule: crabana::security::DetectionRule = serde_json::from_value(json!({
        "id": "x", "rule_id": "r", "name": "n", "description": "d", "enabled": true,
        "severity": "critical", "risk_score": 73, "type": "query"
    }))
    .unwrap();
    assert_eq!(rule.severity, Severity::Critical);
    assert!(Severity::Critical > Severity::High);
    let back = serde_json::to_value(&rule).unwrap();
    assert_eq!(back["risk_score"], json!(73));
    assert_eq!(back["severity"], "critical");
}

#[tokio::test]
async fn rules_take_unmodeled_fields_but_not_a_second_value_for_a_modeled_one() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let rule = || {
        QueryRule::new(
            "Failed logins",
            "Repeated failures",
            "event.outcome: failure",
        )
    };

    mock.json(self::rule("r1"));
    let actions = json!([{"id": "slack", "action_type_id": ".slack", "params": {}}]);
    let extended = rule().field("actions", &actions).unwrap();
    assert_eq!(serde_json::to_value(&extended).unwrap()["actions"], actions);
    client
        .security()
        .create_rule(&extended)
        .send()
        .await
        .unwrap();
    assert_eq!(mock.take().json()["actions"], actions);

    let repeated = rule().field("name", "Another name").unwrap();
    let error = client
        .security()
        .create_rule(&repeated)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(&error, crabana::Error::InvalidRequest(message) if message.contains("\"name\"")),
        "{error:?}"
    );

    // `stable_id` would not report it.
    assert!(rule().field("rule_id", "failed-logins").is_err());

    // An optional field can be set this way until its setter is used.
    let note = rule().field("note", "Check the source.").unwrap();
    assert_eq!(
        serde_json::to_value(note).unwrap()["note"],
        "Check the source."
    );
    assert_eq!(mock.request_count(), 0);
}

#[tokio::test]
async fn a_retrieved_rule_becomes_a_replacement_without_response_fields() {
    let mock = Mock::start().await;
    let client = mock.soc();
    // A machine learning rule has no query, which decodes as `None`.
    let stored = json!({
        "id": "saved-object", "rule_id": "stable", "name": "Rare process", "description": "d",
        "enabled": true, "severity": "low", "risk_score": 21, "type": "machine_learning",
        "anomaly_threshold": 50, "machine_learning_job_id": ["job"], "tags": ["soc"],
        "exceptions_list": [], "immutable": false, "revision": 4, "version": 2,
        "rule_source": {"type": "internal"}, "created_at": "2026-01-01T00:00:00Z",
        "created_by": "soc", "updated_at": "2026-01-02T00:00:00Z", "updated_by": "soc",
        "execution_summary": {"last_execution": {"status": "succeeded", "date": "d", "message": "m"}}
    });
    mock.json(stored.clone());
    let rule = client
        .security()
        .get_rule(RuleSelector::RuleId("stable"))
        .send_json()
        .await
        .unwrap();
    mock.take();

    let mut body = rule.to_replacement().unwrap();
    body.insert("anomaly_threshold".into(), json!(75));
    mock.json(stored);
    client.security().update_rule(&body).send().await.unwrap();
    mock.take()
        .route("PUT", "/s/soc/api/detection_engine/rules", &[])
        .body(json!({
            "rule_id": "stable", "name": "Rare process", "description": "d", "enabled": true,
            "severity": "low", "risk_score": 21, "type": "machine_learning",
            "anomaly_threshold": 75, "machine_learning_job_id": ["job"], "tags": ["soc"],
            "exceptions_list": [], "version": 2
        }));

    let mut repeated = rule;
    repeated.extra.insert("name".into(), json!("Another name"));
    let error = repeated.to_replacement().unwrap_err();
    assert!(
        matches!(error, crabana::Error::InvalidRequest(_)),
        "{error:?}"
    );
}
