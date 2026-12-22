mod common;

use std::time::Duration;

use common::Mock;
use crabana::{
    Error,
    security::{
        AlertStatus, CloseReason, QueryRule, RuleEdit, RuleOperation, RuleSchedule, RuleSelection,
    },
};
use serde_json::{Value, json};

fn update_summary() -> Value {
    json!({"took": 5, "total": 2, "updated": 2, "version_conflicts": 0, "failures": []})
}

fn assert_invalid(error: &Error, text: &str) {
    assert!(
        matches!(error, Error::InvalidRequest(message) if message.contains(text)),
        "{error:?}"
    );
}

#[tokio::test]
async fn alerts_are_closed_with_a_reason_by_id_or_query() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let security = client.security();

    mock.json(update_summary());
    security
        .set_alert_status(AlertStatus::Closed, ["a1"])
        .reason(&CloseReason::Custom("known scanner".into()))
        .send()
        .await
        .unwrap();
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/status", &[])
        .body(json!({"signal_ids": ["a1"], "status": "closed", "reason": "known scanner"}));

    mock.json(update_summary());
    let query = json!({"term": {"kibana.alert.rule.rule_id": "failed-logins"}});
    let update = security
        .set_alert_status_by_query(AlertStatus::Closed, &query)
        .reason(&CloseReason::BenignPositive)
        .proceed_on_conflict(true)
        .runtime_mappings(json!({"day": {"type": "keyword"}}))
        .send_json()
        .await
        .unwrap();
    assert_eq!((update.total, update.updated), (2, 2));
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/status", &[])
        .body(json!({
            "query": query, "status": "closed", "reason": "benign_positive",
            "conflicts": "proceed", "runtime_mappings": {"day": {"type": "keyword"}}
        }));
}

#[tokio::test]
async fn alert_tags_and_assignees_always_send_both_lists() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let security = client.security();

    mock.json(update_summary());
    let update = security
        .update_alert_tags(["a1", "a2"])
        .add_tags(["phishing"])
        .send_json()
        .await
        .unwrap();
    assert_eq!(update.updated, 2);
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/tags", &[])
        .body(json!({
            "ids": ["a1", "a2"], "tags": {"tags_to_add": ["phishing"], "tags_to_remove": []}
        }));

    mock.json(update_summary());
    security
        .update_alert_tags(["a1"])
        .add_tags(["new"])
        .remove_tags(["old"])
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "ids": ["a1"], "tags": {"tags_to_add": ["new"], "tags_to_remove": ["old"]}
    }));

    mock.json(update_summary());
    security
        .update_alert_assignees(["a1"])
        .assign(["u_analyst"])
        .unassign(["u_former"])
        .send()
        .await
        .unwrap();
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/signals/assignees", &[])
        .body(json!({"ids": ["a1"], "assignees": {"add": ["u_analyst"], "remove": ["u_former"]}}));

    let none: [&str; 0] = [];
    let error = security
        .update_alert_tags(none)
        .add_tags(["x"])
        .send()
        .await
        .unwrap_err();
    assert_invalid(&error, "at least one alert ID");
    let error = security
        .update_alert_assignees(none)
        .send()
        .await
        .unwrap_err();
    assert_invalid(&error, "at least one alert ID");
    assert_eq!(mock.request_count(), 0);
}

#[tokio::test]
async fn bulk_rule_actions_send_kibanas_shape_for_every_action() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let start = "2026-01-01T00:00:00Z".to_owned();
    let end = "2026-01-02T00:00:00Z".to_owned();
    let range = json!({"start_date": start, "end_date": end});

    for (action, expected) in [
        (RuleOperation::Enable, json!({"action": "enable"})),
        (RuleOperation::Disable, json!({"action": "disable"})),
        (RuleOperation::Delete, json!({"action": "delete"})),
        (
            RuleOperation::Duplicate {
                include_exceptions: true,
                include_expired_exceptions: false,
            },
            json!({"action": "duplicate", "duplicate": {
                "include_exceptions": true, "include_expired_exceptions": false}}),
        ),
        (
            RuleOperation::Run {
                start: start.clone(),
                end: end.clone(),
            },
            json!({"action": "run", "run": range}),
        ),
        (
            RuleOperation::FillGaps { start, end },
            json!({"action": "fill_gaps", "fill_gaps": range}),
        ),
        (
            RuleOperation::Edit(vec![
                RuleEdit::set_index_patterns(["logs-*"]).overwrite_data_views(true),
                RuleEdit::set_schedule(
                    RuleSchedule::new(Duration::from_secs(900), Duration::from_secs(120)).unwrap(),
                ),
            ]),
            json!({"action": "edit", "edit": [
                {"type": "set_index_patterns", "value": ["logs-*"], "overwrite_data_views": true},
                {"type": "set_schedule", "value": {"interval": "15m", "lookback": "2m"}},
            ]}),
        ),
    ] {
        mock.json(json!({"success": true, "rules_count": 0, "attributes": {
            "summary": {"total": 0, "succeeded": 0, "skipped": 0, "failed": 0},
            "results": {"updated": [], "created": [], "deleted": [], "skipped": []}}}));
        client
            .security()
            .bulk_rule_action(RuleSelection::Ids(vec!["r1".into()]), action)
            .send_json()
            .await
            .unwrap();

        let mut body = expected;
        body["ids"] = json!(["r1"]);
        mock.take()
            .route(
                "POST",
                "/s/soc/api/detection_engine/rules/_bulk_action",
                &[],
            )
            .body(body);
    }
}

#[tokio::test]
async fn a_bulk_edit_sets_one_schedule_and_keeps_values_out_of_debug_output() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let schedule = |interval: &str| {
        let value = json!({"interval": interval, "lookback": "1m"});
        RuleEdit::new("set_schedule", value)
    };
    let request = client.security().bulk_rule_action(
        RuleSelection::All,
        RuleOperation::Edit(vec![schedule("1h"), schedule("5m")]),
    );
    let error = request.send().await.unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert_eq!(mock.request_count(), 0);

    let actions = json!({"actions": [{"params": {"body": "do-not-log-this-key"}}]});
    let edit = RuleEdit::new("set_rule_actions", actions);
    for output in [
        format!("{edit:?}"),
        format!("{:?}", RuleOperation::Edit(vec![edit.clone()])),
    ] {
        assert!(output.contains("set_rule_actions"), "{output}");
        assert!(!output.contains("do-not-log-this-key"), "{output}");
    }
}

#[tokio::test]
async fn bulk_rule_actions_select_every_rule_only_on_request() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let security = client.security();

    for (rules, text) in [
        (RuleSelection::Query(String::new()), "every rule"),
        (RuleSelection::Query(" \t".into()), "every rule"),
        (RuleSelection::Query("\u{feff}".into()), "every rule"),
        (RuleSelection::Ids(vec![]), "at least one rule ID"),
    ] {
        let error = security
            .bulk_rule_action(rules, RuleOperation::Delete)
            .send()
            .await
            .unwrap_err();
        assert_invalid(&error, text);
    }
    assert_eq!(mock.request_count(), 0);

    // A dry run counts rules but returns none.
    mock.json(json!({"success": true, "rules_count": 2, "attributes": {
        "summary": {"total": 2, "succeeded": 2, "skipped": 0, "failed": 0},
        "results": {"updated": [], "created": [], "deleted": [], "skipped": []}}}));
    let preview = security
        .bulk_rule_action(RuleSelection::All, RuleOperation::Enable)
        .dry_run(true)
        .send_json()
        .await
        .unwrap();
    assert_eq!(preview.attributes.summary.succeeded, 2);
    assert_eq!(preview.extra["rules_count"], 2);
    mock.take()
        .route(
            "POST",
            "/s/soc/api/detection_engine/rules/_bulk_action",
            &[("dry_run", "true")],
        )
        .body(json!({"query": "", "action": "enable"}));

    let rule = json!({"id": "r1", "rule_id": "stable", "name": "n", "description": "d",
        "enabled": true, "severity": "low", "risk_score": 21, "type": "query"});
    mock.json(json!({"success": true, "rules_count": 2, "attributes": {
        "summary": {"total": 2, "succeeded": 1, "skipped": 1, "failed": 0},
        "results": {"updated": [rule], "created": [], "deleted": [],
            "skipped": [{"id": "r2", "name": "x", "skip_reason": "RULE_NOT_MODIFIED"}]}}}));
    let query = "alert.attributes.enabled: true";
    let result = security
        .bulk_rule_action(
            RuleSelection::Query(query.into()),
            RuleOperation::Edit(vec![RuleEdit::add_tags(["soc"])]),
        )
        .send_json()
        .await
        .unwrap();
    assert_eq!(result.attributes.results.updated[0].rule_id, "stable");
    assert_eq!(result.attributes.results.skipped[0]["id"], "r2");
    mock.take().body(json!({
        "query": query, "action": "edit", "edit": [{"type": "add_tags", "value": ["soc"]}]
    }));
}

#[tokio::test]
async fn partial_bulk_failures_keep_the_failed_rules_in_the_error() {
    let mock = Mock::start().await;
    mock.reply(
        500,
        json!({"message": "Bulk edit partially failed", "status_code": 500, "attributes": {
            "errors": [{"message": "Elastic rule can't be edited", "status_code": 400,
                "err_code": "IMMUTABLE", "rules": [{"id": "r2"}]}]}})
        .to_string(),
    );
    let error = mock
        .client()
        .security()
        .bulk_rule_action(
            RuleSelection::Query("alert.attributes.enabled: true".into()),
            RuleOperation::Edit(vec![RuleEdit::delete_tags(["old"])]),
        )
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        error.message().as_deref(),
        Some("Bulk edit partially failed")
    );
    let body: Value = serde_json::from_str(error.body().unwrap()).unwrap();
    assert_eq!(body["attributes"]["errors"][0]["rules"][0]["id"], "r2");
}

#[tokio::test]
async fn previews_add_the_time_range_to_a_rule_and_report_run_errors() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let rule = QueryRule::new(
        "Failed logins",
        "Repeated failures",
        "event.outcome: failure",
    );

    mock.json(json!({"previewId": "p1", "isAborted": false, "logs": [
        {"errors": ["index not found"], "warnings": [], "duration": 12, "startedAt": "now"}]}));
    let preview = client
        .security()
        .preview_rule(&rule, 3, "2026-01-02T00:00:00.000Z")
        .send_json()
        .await
        .unwrap();
    assert_eq!(preview.preview_id.as_deref(), Some("p1"));
    assert_eq!(preview.logs[0].errors, ["index not found"]);

    let mut expected = serde_json::to_value(&rule).unwrap();
    expected["invocationCount"] = json!(3);
    expected["timeframeEnd"] = json!("2026-01-02T00:00:00.000Z");
    mock.take()
        .route("POST", "/s/soc/api/detection_engine/rules/preview", &[])
        .body(expected);

    // Kibana wraps a failed preview's list of messages once more.
    mock.reply(
        400,
        json!({"message": {"errors": ["Invalid schedule"]}, "status_code": 400}).to_string(),
    );
    let error = client
        .security()
        .preview_rule(&rule, 1, "2026-01-02T00:00:00.000Z")
        .send()
        .await
        .unwrap_err();
    assert_eq!(error.message().as_deref(), Some("Invalid schedule"));
    mock.take();

    let error = client
        .security()
        .preview_rule(&rule, 0, "2026-01-02T00:00:00.000Z")
        .send()
        .await
        .unwrap_err();
    assert_invalid(&error, "at least one run");
    assert_eq!(mock.request_count(), 0);
}

#[tokio::test]
async fn rule_tags_and_prebuilt_rules() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let security = client.security();

    mock.json(json!(["linux", "soc"]));
    assert_eq!(
        security.rule_tags().send_json().await.unwrap(),
        ["linux", "soc"]
    );
    mock.take()
        .route("GET", "/s/soc/api/detection_engine/tags", &[])
        .no_body();

    mock.json(
        json!({"rules_installed": 5, "rules_updated": 1, "timelines_installed": 0,
        "timelines_updated": 0}),
    );
    let installed = security.install_prebuilt_rules().send_json().await.unwrap();
    assert_eq!((installed.rules_installed, installed.rules_updated), (5, 1));
    mock.take()
        .route("PUT", "/s/soc/api/detection_engine/rules/prepackaged", &[])
        .no_body();

    mock.json(
        json!({"rules_custom_installed": 2, "rules_installed": 5, "rules_not_installed": 0,
        "rules_not_updated": 1, "timelines_installed": 0, "timelines_not_installed": 0,
        "timelines_not_updated": 0}),
    );
    let status = security.prebuilt_rules_status().send_json().await.unwrap();
    assert_eq!(status.rules_not_updated, 1);
    assert_eq!(status.extra["timelines_installed"], 0);
    mock.take()
        .route(
            "GET",
            "/s/soc/api/detection_engine/rules/prepackaged/_status",
            &[],
        )
        .no_body();
}
