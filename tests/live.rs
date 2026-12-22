//! Run only against a disposable, dedicated Kibana deployment.
use std::{collections::HashSet, time::Duration};

use crabana::{
    Kibana, Result, Scope,
    cases::{AlertAttachment, CaseComment, CasePatch, CaseStatus, NewCase},
    exceptions::{
        Comment, Entry, ItemSelector, ListSelector, NamespaceType, NewItem, NewList, Operator,
        OsType,
    },
    fleet::{
        FleetPage, NewAgentDownloadSource, NewAgentPolicy, NewFleetServerHost, NewOutput,
        NewPackagePolicy, Output, PackageRef,
    },
    http::{Certificate, Credentials, Method, TransportBuilder, Url},
    pagination::TryStreamExt,
    poll::{self, PollOptions},
    roles::{ElasticsearchPrivileges, Feature, KibanaPrivilege, RoleDefinition},
    security::{
        AlertStatus, CloseReason, QueryRule, RuleEdit, RuleOperation, RuleSchedule, RuleSelection,
        RuleSelector, Threat, ThreatTechnique,
    },
    spaces::Space,
    value_lists::NewValueList,
};

fn client() -> Kibana {
    let url = std::env::var("KIBANA_URL").expect("KIBANA_URL is required");
    let mut builder = TransportBuilder::new(Url::parse(&url).unwrap())
        .auth(Credentials::Basic(
            std::env::var("KIBANA_USERNAME").unwrap_or("elastic".into()),
            std::env::var("KIBANA_PASSWORD").expect("KIBANA_PASSWORD is required"),
        ))
        .timeout(Duration::from_secs(180));
    if let Ok(path) = std::env::var("KIBANA_CA_CERT") {
        builder =
            builder.root_certificate(Certificate::from_pem(&std::fs::read(path).unwrap()).unwrap());
    }
    Kibana::new(builder.build().unwrap())
}

/// Whether the deployed Kibana is at least `major.minor`, for behaviour that
/// differs between supported minors.
fn kibana_at_least(major: u64, minor: u64) -> bool {
    let version = std::env::var("KIBANA_TEST_VERSION")
        .expect("KIBANA_TEST_VERSION must name the deployed version");
    let mut parts = version.split('.').map(|part| part.parse::<u64>().unwrap());
    (parts.next().unwrap(), parts.next().unwrap()) >= (major, minor)
}

async fn space(root: &Kibana) -> (String, Kibana) {
    let id = format!("krs-test-{}", uuid::Uuid::new_v4());
    let mut space = Space::new(&id, &id);
    space.description = Some("crabana integration test".into());
    root.spaces().create(&space).send().await.unwrap();
    let scoped = root.space(&id).unwrap();
    (id, scoped)
}

fn status<T>(result: Result<T>) -> u16 {
    match result {
        Ok(_) => panic!("expected an HTTP error"),
        Err(error) => error.status().expect("expected an HTTP error").as_u16(),
    }
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn exception_lists_items_roundtrip_conflicts_and_spaces() {
    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let exceptions = client.exceptions();
        let list_id = format!("scanner-{}", uuid::Uuid::new_v4());
        let list = exceptions
            .create_list(
                &NewList::detection("Known scanners", "Owned exception fixture").list_id(&list_id),
            )
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(
            exceptions
                .get_list(ListSelector::ListId(&list.list_id))
                .send()
                .await?
                .json()
                .await?
                .id,
            list.id
        );
        assert_eq!(
            status(
                root.exceptions()
                    .get_list(ListSelector::Id(&list.id))
                    .send()
                    .await
            ),
            404
        );

        let tagged = exceptions
            .update_list(&list.edit().tags(["network"]))
            .send()
            .await?
            .json()
            .await?;
        let renamed = tagged.edit().name("Approved scanners");
        let updated = exceptions
            .update_list(&renamed)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(updated.name, "Approved scanners");
        assert_eq!(updated.tags, ["network"], "edits keep unchanged fields");
        assert_eq!(updated.description, "Owned exception fixture");
        assert_eq!(
            status(exceptions.update_list(&renamed).send().await),
            409,
            "a stale edit conflicts"
        );

        let item_id = format!("scanner-item-{}", uuid::Uuid::new_v4());
        let entries = vec![Entry::Match {
            field: "host.name".into(),
            operator: Operator::Included,
            value: "scanner-1".into(),
        }];
        let item = exceptions
            .create_item(
                &NewItem::new(&list, "Scanner host", entries.clone())
                    .item_id(&item_id)
                    .description("Known scanner")
                    .tags(["network"])
                    .comments(vec![Comment::new("Approved by SOC")])
                    .os_types(vec![OsType::Linux]),
            )
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(
            exceptions
                .get_item(ItemSelector::ItemId(&item.item_id))
                .send()
                .await?
                .json()
                .await?
                .id,
            item.id
        );
        assert_eq!(
            status(
                root.exceptions()
                    .get_item(ItemSelector::Id(&item.id))
                    .send()
                    .await
            ),
            404
        );
        let renamed = item.edit().name("Renamed scanner");
        let updated = exceptions
            .update_item(&renamed)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(updated.name, "Renamed scanner");
        assert_eq!(
            updated.description, "Known scanner",
            "edits keep unchanged fields"
        );
        assert_eq!(updated.tags, ["network"]);
        assert_eq!(updated.os_types, [OsType::Linux]);
        assert_eq!(updated.entries, item.entries);
        assert_eq!(
            updated.comments.len(),
            1,
            "existing comments are not repeated"
        );
        assert_eq!(
            status(exceptions.update_item(&renamed).send().await),
            409,
            "a stale edit conflicts"
        );
        let commented = exceptions
            .update_item(&updated.edit().add_comment("Re-reviewed"))
            .send()
            .await?
            .json()
            .await?;
        let comments: Vec<_> = commented
            .comments
            .iter()
            .map(|c| c.comment.as_str())
            .collect();
        assert_eq!(comments, ["Approved by SOC", "Re-reviewed"]);

        let expiring = commented.edit().expire_time("2030-01-01T00:00:00.000Z");
        let expiring = exceptions.update_item(&expiring).send_json().await?;
        assert_eq!(
            expiring.expire_time.as_deref(),
            Some("2030-01-01T00:00:00.000Z")
        );
        let permanent = expiring.edit().clear_expire_time();
        let permanent = exceptions.update_item(&permanent).send_json().await?;
        assert_eq!(permanent.expire_time, None);

        let second = exceptions
            .create_item(&NewItem::new(
                &list,
                "Other scanner",
                vec![Entry::MatchAny {
                    field: "host.name".into(),
                    operator: Operator::Included,
                    value: vec!["scanner-2".into(), "scanner-3".into()],
                }],
            ))
            .send()
            .await?
            .json()
            .await?;
        let first_page = exceptions
            .find_items(&list.list_id)
            .per_page(1)
            .sort_field("name")
            .send()
            .await?
            .json()
            .await?;
        let second_page = exceptions
            .find_items(&list.list_id)
            .page(2)
            .per_page(1)
            .sort_field("name")
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(first_page.total, 2);
        assert_ne!(first_page.data[0].id, second_page.data[0].id);
        assert_eq!(
            exceptions
                .summary(ListSelector::Id(&list.id))
                .send()
                .await?
                .json()
                .await?["total"],
            2
        );

        let duplicate = exceptions
            .duplicate_list(&list.list_id, NamespaceType::Single, true)
            .send()
            .await?
            .json()
            .await?;
        assert_ne!(duplicate.list_id, list.list_id);
        assert_eq!(
            exceptions
                .find_items(&duplicate.list_id)
                .send()
                .await?
                .json()
                .await?
                .total,
            2
        );
        assert_eq!(
            exceptions
                .find_lists()
                .per_page(1)
                .send()
                .await?
                .json()
                .await?
                .total,
            2
        );
        exceptions
            .delete_list(ListSelector::Id(&duplicate.id))
            .send()
            .await?;

        let export = exceptions
            .export_list(&list.reference(), true)
            .send()
            .await?
            .bytes()
            .await?;
        let conflict = exceptions
            .import_lists(export.to_vec())
            .overwrite(false)
            .send()
            .await?
            .json()
            .await?;
        assert!(!conflict.success);
        assert!(!conflict.errors.is_empty());
        let overwrite = exceptions
            .import_lists(export.to_vec())
            .overwrite(true)
            .send()
            .await?
            .json()
            .await?;
        assert!(overwrite.success, "{overwrite:?}");
        let list = exceptions
            .get_list(ListSelector::ListId(&list.list_id))
            .send()
            .await?
            .json()
            .await?;
        let item = exceptions
            .get_item(ItemSelector::ItemId(&item.item_id))
            .send()
            .await?
            .json()
            .await?;

        let rule = QueryRule::new(
            "Rule with shared exceptions",
            "Exception association",
            "host.name: scanner-1",
        )
        .exceptions_list(vec![list.reference()]);
        let rule = client
            .security()
            .create_rule(&rule)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(rule.exceptions_list[0].list_id, list.list_id);
        let detached = client
            .security()
            .patch_rule(RuleSelector::Id(&rule.id))
            .exceptions_list(vec![])
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(detached.exceptions_list, []);
        client
            .security()
            .delete_rule(RuleSelector::Id(&rule.id))
            .send()
            .await?;

        exceptions
            .delete_item(ItemSelector::ItemId(&second.item_id))
            .send()
            .await?;
        exceptions
            .delete_item(ItemSelector::Id(&item.id))
            .send()
            .await?;
        exceptions
            .delete_list(ListSelector::Id(&list.id))
            .send()
            .await?;
        let imported = exceptions
            .import_lists(export.to_vec())
            .send()
            .await?
            .json()
            .await?;
        assert!(imported.success, "{imported:?}");
        assert_eq!(
            exceptions
                .find_items(&list.list_id)
                .send()
                .await?
                .json()
                .await?
                .total,
            2
        );
        exceptions
            .delete_list(ListSelector::ListId(&list.list_id))
            .send()
            .await?;

        let shared = exceptions
            .create_list(
                &NewList::detection("Cross-space exception fixture", "Shared namespace")
                    .namespace_type(NamespaceType::Agnostic),
            )
            .send()
            .await?
            .json()
            .await?;
        let visible = root
            .exceptions()
            .get_list(ListSelector::Id(&shared.id))
            .namespace_type(NamespaceType::Agnostic)
            .send()
            .await;
        let cleanup = exceptions
            .delete_list(ListSelector::Id(&shared.id))
            .namespace_type(NamespaceType::Agnostic)
            .send()
            .await;
        assert_eq!(visible?.json().await?.id, shared.id);
        cleanup?;
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn fleet_enrollment_key_lifecycle_and_pagination() {
    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let fleet = client.fleet();
        fleet.setup().send().await?;
        let policy = fleet
            .create_agent_policy(&NewAgentPolicy::new("Enrollment fixture", "fixture"))
            .send()
            .await?
            .json()
            .await?
            .item;
        let mut keys = vec![];
        for index in 0..2 {
            let key = fleet
                .create_enrollment_key(&policy.id)
                .name(&format!("krs-test-key-{index}"))
                .expiration("24h")
                .send()
                .await?
                .json()
                .await?
                .item;
            assert!(key.active);
            assert!(!key.api_key.is_empty(), "enrollment API key is empty");
            let reports_expiry = kibana_at_least(9, 4) || !kibana_at_least(9, 0);
            assert_eq!(key.expire_at.is_some(), reports_expiry);
            assert!(!format!("{key:?}").contains(&key.api_key));
            let fetched = fleet
                .get_enrollment_key(&key.id)
                .send()
                .await?
                .json()
                .await?
                .item;
            assert_eq!(fetched.policy_id.as_deref(), Some(policy.id.as_str()));
            keys.push(key);
        }
        let kuery = format!("policy_id:\"{}\" AND name:krs-test-key-*", policy.id);
        let first = fleet
            .find_enrollment_keys()
            .per_page(1)
            .kuery(&kuery)
            .send()
            .await?
            .json()
            .await?;
        let second = fleet
            .find_enrollment_keys()
            .page(2)
            .per_page(1)
            .kuery(&kuery)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(first.total, 2);
        assert_ne!(first.items[0].id, second.items[0].id);
        for key in keys {
            fleet.revoke_enrollment_key(&key.id).send().await?;
            assert!(
                !fleet
                    .get_enrollment_key(&key.id)
                    .send()
                    .await?
                    .json()
                    .await?
                    .item
                    .active
            );
        }
        fleet.delete_agent_policy(&policy.id).send().await?;
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn detection_rules_crud_export_import_and_space_isolation() {
    use serde_json::{Value, json};

    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let security = client.security();
        security.create_alerts_index().send().await?;
        security.privileges().send().await?;
        let request = QueryRule::new(
            "Test failed login",
            "Integration test",
            "event.category: authentication and event.outcome: failure",
        )
        .rule_id(format!("krs-test-{}", uuid::Uuid::new_v4()))
        .threat(
            [Threat::mitre("TA0006", "Credential Access").with_technique(
                ThreatTechnique::mitre("T1110", "Brute Force")
                    .with_subtechnique("T1110.001", "Password Guessing"),
            )],
        )
        .field("timestamp_override", "event.ingested")?;
        let rule = security.create_rule(&request).send().await?.json().await?;
        assert_eq!(rule.extra["timestamp_override"], "event.ingested");
        assert_eq!(
            rule.extra["threat"][0]["technique"][0]["subtechnique"][0]["id"],
            "T1110.001"
        );
        assert!(!rule.enabled);
        assert_eq!(
            security
                .get_rule(RuleSelector::RuleId(&rule.rule_id))
                .send()
                .await?
                .json()
                .await?
                .id,
            rule.id
        );
        assert_eq!(
            security
                .find_rules()
                .per_page(1)
                .send()
                .await?
                .json()
                .await?
                .total,
            1
        );
        assert_eq!(
            status(
                root.security()
                    .get_rule(RuleSelector::Id(&rule.id))
                    .send()
                    .await
            ),
            404
        );

        let updated = security
            .patch_rule(RuleSelector::Id(&rule.id))
            .name("Updated rule")
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(updated.name, "Updated rule");

        let preview = security
            .preview_rule(&request, 1, "2026-01-01T00:00:00.000Z")
            .send_json()
            .await?;
        assert!(preview.preview_id.is_some(), "{preview:?}");
        assert_eq!(preview.logs.len(), 1, "{preview:?}");

        // The deployment has no package with prebuilt rules to install.
        let prebuilt = security.prebuilt_rules_status().send_json().await?;
        assert_eq!(prebuilt.rules_custom_installed, 1, "{prebuilt:?}");

        let everything = security
            .bulk_rule_action(RuleSelection::All, RuleOperation::Delete)
            .dry_run(true)
            .send_json()
            .await?;
        assert_eq!(everything.attributes.summary.total, 1, "{everything:?}");

        let edits = vec![
            RuleEdit::add_tags(["krs-bulk"]),
            RuleEdit::set_schedule(RuleSchedule::every(Duration::from_secs(600))?),
        ];
        let edited = security
            .bulk_rule_action(
                RuleSelection::Ids(vec![rule.id.clone()]),
                RuleOperation::Edit(edits),
            )
            .send_json()
            .await?;
        assert_eq!(edited.attributes.summary.succeeded, 1, "{edited:?}");
        let stored = &edited.attributes.results.updated[0];
        assert_eq!(stored.tags, ["krs-bulk"]);
        assert_eq!(stored.extra["interval"], "10m");
        assert_eq!(stored.extra["from"], "now-660s");
        assert_eq!(security.rule_tags().send_json().await?, ["krs-bulk"]);

        let copied = security
            .bulk_rule_action(
                RuleSelection::Query(r#"alert.attributes.tags: "krs-bulk""#.into()),
                RuleOperation::Duplicate {
                    include_exceptions: false,
                    include_expired_exceptions: false,
                },
            )
            .send_json()
            .await?;
        let copy = &copied.attributes.results.created[0];
        assert_ne!(copy.rule_id, rule.rule_id);

        let removed = security
            .bulk_rule_action(
                RuleSelection::Ids(vec![copy.id.clone()]),
                RuleOperation::Delete,
            )
            .send_json()
            .await?;
        assert_eq!(removed.attributes.results.deleted.len(), 1);

        // One unknown rule turns the whole answer into HTTP 500.
        let unknown = security
            .bulk_rule_action(
                RuleSelection::Ids(vec![uuid::Uuid::new_v4().to_string()]),
                RuleOperation::Disable,
            )
            .send()
            .await
            .unwrap_err();
        assert_eq!(unknown.status().unwrap().as_u16(), 500);
        assert_eq!(unknown.message().as_deref(), Some("Bulk edit failed"));

        let missing = format!("unknown-{}", uuid::Uuid::new_v4());
        let export = security
            .export_rules()
            .rule_ids([&rule.rule_id, &missing])
            .send_export()
            .await?;
        assert_eq!(export.summary.exported_rules_count, 1);
        assert_eq!(export.summary.missing_rules[0].rule_id, missing);
        let bytes = export.ndjson;
        assert!(String::from_utf8_lossy(&bytes).contains(&rule.rule_id));
        let duplicate = security
            .import_rules(bytes.to_vec())
            .overwrite(false)
            .send()
            .await?
            .json()
            .await?;
        assert!(!duplicate.success);
        assert!(!duplicate.errors.is_empty());

        let fresh_id = format!("krs-import-{}", uuid::Uuid::new_v4());
        let mut fresh: Value = String::from_utf8_lossy(&bytes)
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|value| value["rule_id"] == rule.rule_id)
            .unwrap();
        fresh["rule_id"] = json!(fresh_id);
        fresh.as_object_mut().unwrap().remove("id");
        let mut mixed = format!("{fresh}\n").into_bytes();
        mixed.extend_from_slice(&bytes);
        let partial = security
            .import_rules(mixed)
            .overwrite(false)
            .send()
            .await?
            .json()
            .await?;
        assert!(!partial.success, "{partial:?}");
        assert_eq!(partial.success_count, 1, "{partial:?}");
        assert_eq!(partial.errors.len(), 1, "{partial:?}");
        assert_eq!(
            partial.errors[0].rule_id.as_deref(),
            Some(rule.rule_id.as_str())
        );
        assert_eq!(partial.errors[0].error.status_code, 409);
        assert_eq!(
            security
                .get_rule(RuleSelector::RuleId(&fresh_id))
                .send()
                .await?
                .json()
                .await?
                .rule_id,
            fresh_id
        );
        security
            .delete_rule(RuleSelector::RuleId(&fresh_id))
            .send()
            .await?;

        security
            .delete_rule(RuleSelector::Id(&rule.id))
            .send()
            .await?;
        let imported = security
            .import_rules(bytes.to_vec())
            .send()
            .await?
            .json()
            .await?;
        assert!(imported.success, "{imported:?}");
        assert_eq!(imported.success_count, 1);
        security
            .delete_rule(RuleSelector::RuleId(&rule.rule_id))
            .send()
            .await?;

        for definition in [
            QueryRule::new("Login failures", "Per source", "event.outcome: failure")
                .threshold(["source.ip"], 10)?,
            QueryRule::new("New login", "Per user", "event.outcome: success")
                .new_terms(["user.name", "source.ip"], "now-7d")?,
            QueryRule::eql(
                "Logins",
                "Successful logins",
                r#"authentication where event.outcome == "success""#,
            ),
        ] {
            let request = definition
                .rule_id(format!("krs-{}", uuid::Uuid::new_v4()))
                .field(
                    "required_fields",
                    json!([{"name": "event.outcome", "type": "keyword"}]),
                )?;
            let created = security.create_rule(&request).send_json().await?;
            assert_eq!(created.rule_type, request.rule_type());

            let retrieved = security
                .get_rule(RuleSelector::RuleId(&created.rule_id))
                .send_json()
                .await?;
            // The response adds to `required_fields`, and an update must accept that.
            let mut body = retrieved.to_replacement()?;
            body.insert("note".into(), json!("Sent back"));
            let sent_back = security.update_rule(&body).send_json().await?;
            assert_eq!(sent_back.id, created.id);
            assert_eq!(sent_back.query, created.query);
            assert_eq!(sent_back.extra["note"], "Sent back");

            let replacement = request.tags(["managed"]);
            let updated = security.update_rule(&replacement).send_json().await?;
            assert_eq!(updated.id, created.id);
            assert_eq!(updated.tags, ["managed"]);
            security
                .delete_rule(RuleSelector::Id(&created.id))
                .send()
                .await?;
        }
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn security_cases_comments_and_version_conflicts() {
    use serde_json::json;

    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let cases = client.cases();
        let case = cases
            .create(
                &NewCase::security("Authentication investigation", "Synthetic integration test")
                    .field("category", "Triage")?,
            )
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(case.owner, "securitySolution");
        assert_eq!(case.extra["category"], "Triage");
        assert_eq!(cases.find().send().await?.json().await?.total, 1);
        let change = || {
            CasePatch::new(&case.id, &case.version)
                .status(CaseStatus::InProgress)
                .field("category", "Authentication")
                .unwrap()
        };
        let changed = cases.update([change()]).send().await?.json().await?;
        assert_eq!(changed[0].status, CaseStatus::InProgress);
        assert_eq!(changed[0].extra["category"], "Authentication");
        assert_eq!(status(cases.update([change()]).send().await), 409);
        let commented = cases
            .add_comment(
                &case.id,
                &CaseComment::user(&case.owner, "Validated with a real Kibana API call."),
            )
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(commented.total_comments, 1);
        let comments = cases
            .find_comments(&case.id)
            .per_page(10)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(comments.total, 1);
        assert_eq!(
            cases.get(&case.id).send().await?.json().await?.title,
            case.title
        );
        assert!(cases.alerts(&case.id).send_json().await?.is_empty());

        let comment = &comments.comments[0];
        let (id, version) = (
            comment["id"].as_str().unwrap(),
            comment["version"].as_str().unwrap(),
        );
        let correction = CaseComment::user(&case.owner, "Corrected.");
        cases
            .update_comment(&case.id, id, version, &correction)
            .send()
            .await?;

        let stale = cases
            .update_comment(&case.id, id, version, &correction)
            .send()
            .await;
        assert_eq!(status(stale), 409);

        let comments = cases.find_comments(&case.id).send_json().await?;
        assert_eq!(comments.comments[0]["comment"], "Corrected.");

        cases.delete_comment(&case.id, id).send().await?;
        assert_eq!(cases.find_comments(&case.id).send_json().await?.total, 0);

        let alert_id = format!("krs-alert-{}", uuid::Uuid::new_v4());
        let alert = AlertAttachment::new(
            &case.owner,
            [(&alert_id, ".alerts-security.alerts-default")],
        );
        cases.add_comment(&case.id, &alert).send().await?;
        let related = cases
            .find_by_alert(&alert_id)
            .owner(&case.owner)
            .send_json()
            .await?;
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].id, case.id);

        let with_file = cases
            .attach_file(&case.id, "evidence.txt", "captured")
            .send_json()
            .await?;
        let attachments = with_file.extra["comments"].as_array().unwrap();
        let file = attachments
            .iter()
            .find(|attachment| attachment["type"] == "externalReference")
            .unwrap();
        // Kibana keeps the extension apart from the name.
        let metadata = &file["externalReferenceMetadata"]["files"][0];
        assert_eq!(metadata["name"], "evidence");
        assert_eq!(metadata["extension"], "txt");
        // Only a read counts the comments without the other attachments.
        let read = cases.get(&case.id).send_json().await?;
        assert_eq!(with_file.total_comments, 2, "the alert and the file");
        assert_eq!(read.total_comments, 0);
        assert_eq!((read.total_alerts, with_file.total_alerts), (1, 1));
        cases
            .delete_comment(&case.id, file["id"].as_str().unwrap())
            .send()
            .await?;

        let untyped = cases
            .attach_file(&case.id, "evidence", "captured")
            .send()
            .await;
        assert_eq!(status(untyped), 400, "a file needs an extension");

        // A Basic license has no connector a case can be pushed to.
        let unknown = cases
            .push(&case.id, "krs-no-such-connector")
            .send()
            .await
            .unwrap_err();
        assert!(unknown.is_not_found());
        assert!(unknown.message().unwrap().contains("krs-no-such-connector"));

        // An unknown alert ID is not an error; the summary shows nothing changed.
        let update = client
            .security()
            .set_alert_status(AlertStatus::Acknowledged, ["krs-test-no-such-alert"])
            .send_json()
            .await?;
        assert_eq!((update.total, update.updated), (0, 0));

        let update = client
            .security()
            .set_alert_status_by_query(
                AlertStatus::Closed,
                json!({"term": {"kibana.alert.uuid": "krs-test-no-such-alert"}}),
            )
            .reason(&CloseReason::FalsePositive)
            .proceed_on_conflict(true)
            .send_json()
            .await?;
        assert_eq!((update.total, update.updated), (0, 0));

        // No rule has run in this space, so it has no alerts index.
        let security = client.security();
        let tagged = security
            .update_alert_tags(["krs-test-no-such-alert"])
            .add_tags(["krs"])
            .send_json()
            .await;
        let assigned = security
            .update_alert_assignees(["krs-test-no-such-alert"])
            .assign(["u_krs"])
            .send_json()
            .await;
        for update in [tagged, assigned] {
            if kibana_at_least(9, 4) {
                let update = update?;
                assert_eq!((update.total, update.updated), (0, 0));
            } else {
                assert!(update.unwrap_err().is_not_found());
            }
        }

        cases.delete([&case.id]).send().await?;
        let error = cases.get(&case.id).send_json().await.unwrap_err();
        assert!(error.is_not_found(), "{error:?}");
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment and Elastic package registry access"]
async fn fleet_policy_and_integration_lifecycle() {
    use serde_json::{Value, json};

    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let fleet = client.fleet();
        let setup = fleet.setup().send().await?.json().await?;
        assert_eq!(setup["isInitialized"], true);
        let request = NewAgentPolicy::new("Test SOC endpoints", "default")
            .id(format!("krs-endpoints-{space_id}"))
            .description("Retain policy settings when renamed")
            .inactivity_timeout(3600)
            .monitoring_enabled(["logs"])
            .field("unenroll_timeout", 86400)?;
        let policy = fleet
            .create_agent_policy(&request)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(policy.id, format!("krs-endpoints-{space_id}"));
        let fetched = fleet
            .get_agent_policy(&policy.id)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(fetched.name, "Test SOC endpoints");
        assert_eq!(fetched.extra["unenroll_timeout"], 86400);
        let renamed = fetched
            .edit()?
            .name("Updated SOC endpoints")
            .field("unenroll_timeout", 172_800)?;
        let updated = fleet
            .edit_agent_policy(&renamed)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(updated.name, "Updated SOC endpoints");
        assert_eq!(updated.description, fetched.description);
        assert_eq!(updated.extra["inactivity_timeout"], 3600);
        assert_eq!(updated.extra["unenroll_timeout"], 172_800);
        assert_eq!(updated.extra["monitoring_enabled"], json!(["logs"]));
        let matching_id = json!({
            "id": updated.id,
            "name": updated.name,
            "namespace": updated.namespace,
            "inactivity_timeout": updated.extra["inactivity_timeout"],
        });
        let updated = fleet
            .update_agent_policy(&updated.id, &matching_id)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(updated.id, fetched.id);
        assert_eq!(updated.name, "Updated SOC endpoints");
        let outputs = fleet.list_outputs().send().await?.json().await?;
        let default_output = outputs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|output| output["is_default"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let select_output = updated.edit()?.data_output_id(default_output);
        let rejected = fleet
            .edit_agent_policy(&select_output)
            .send()
            .await
            .unwrap_err();
        assert_eq!(rejected.status().unwrap().as_u16(), 400);
        assert!(
            rejected
                .message()
                .is_some_and(|message| message.contains("platinum"))
        );
        let clear_output = updated.edit()?.clear_data_output_id();
        fleet.edit_agent_policy(&clear_output).send().await?;
        let cleared = fleet
            .get_agent_policy(&policy.id)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(cleared.extra.get("data_output_id"), Some(&Value::Null));
        assert_eq!(cleared.description, fetched.description);
        assert_eq!(cleared.extra["inactivity_timeout"], 3600);
        assert_eq!(cleared.extra["monitoring_enabled"], json!(["logs"]));
        assert!(
            fleet
                .find_agent_policies()
                .per_page(1)
                .send()
                .await?
                .json()
                .await?
                .total
                >= 1
        );
        let copy = fleet
            .copy_agent_policy(&policy.id, "SOC policy copy")
            .send()
            .await?
            .json()
            .await?
            .item;
        fleet.delete_agent_policy(&copy.id).send().await?;

        let packages = fleet.list_packages().send().await?.json().await?;
        assert!(packages.items.iter().any(|p| p.name == "system"));
        let version = std::env::var("KIBANA_TEST_SYSTEM_VERSION")
            .expect("KIBANA_TEST_SYSTEM_VERSION must pin the package version");
        let package = fleet
            .get_package("system", &version)
            .send()
            .await?
            .json()
            .await?
            .item;
        fleet
            .install_package(&package.name, &package.version)
            .send()
            .await?;
        assert_eq!(
            fleet
                .get_package(&package.name, &package.version)
                .send()
                .await?
                .json()
                .await?
                .item
                .name,
            "system"
        );
        let integration = |description: &str| {
            NewPackagePolicy::new(
                format!("krs-system-{space_id}"),
                "default",
                PackageRef::new(&package.name, &package.version),
            )
            .id(format!("krs-integration-{space_id}"))
            .policy_id(&policy.id)
            .description(description)
        };
        let mut definition = integration("Integration test");
        if kibana_at_least(9, 1) {
            let permissions = ["logs-krs.audit-*"];
            definition = definition.field("additional_datastreams_permissions", permissions)?;
        }
        let attached = fleet
            .create_package_policy(&definition)
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(attached.package.name, "system");
        assert_eq!(attached.id, format!("krs-integration-{space_id}"));
        assert!(attached.version.is_some());
        if kibana_at_least(9, 1) {
            assert_eq!(
                attached.extra["additional_datastreams_permissions"],
                json!(["logs-krs.audit-*"])
            );
        }

        let preview = fleet
            .preview_package_policy_upgrade([&attached.id])
            .send_json()
            .await?;
        assert!(!preview[0].has_errors, "{preview:?}");
        assert_eq!(preview[0].diff.len(), 2);
        let upgraded = fleet
            .upgrade_package_policies([&attached.id])
            .send_json()
            .await?;
        assert_eq!(upgraded[0].id, attached.id);
        assert!(upgraded[0].success, "{upgraded:?}");

        let simplified = fleet
            .get_package_policy(&attached.id)
            .simplified()
            .send_json()
            .await?
            .item;
        assert_eq!(simplified.id, attached.id);
        let populated = fleet.find_agent_policies().send().await?.json().await?;
        let listed = populated.items.iter().find(|p| p.id == policy.id).unwrap();
        assert_eq!(listed.package_policies.len(), 1);
        if kibana_at_least(9, 0) {
            let counted = fleet
                .find_agent_policies()
                .with_agent_count(true)
                .send()
                .await?
                .json()
                .await?;
            let listed = counted.items.iter().find(|p| p.id == policy.id).unwrap();
            assert_eq!(listed.agents, Some(0));
        }
        let replaced = integration("Updated integration test");
        fleet
            .update_package_policy(replaced.replacing(&attached.id))
            .send()
            .await?;
        let current = fleet
            .get_package_policy(&attached.id)
            .send()
            .await?
            .json()
            .await?
            .item;
        if kibana_at_least(9, 1) {
            let field = "additional_datastreams_permissions";
            assert_eq!(current.extra[field], json!(["logs-krs.audit-*"]));
            let cleared = integration("Updated integration test").field(field, json!([]))?;
            fleet
                .update_package_policy(cleared.replacing(&attached.id))
                .send()
                .await?;
            let cleared = fleet.get_package_policy(&attached.id).send_json().await?;
            assert_eq!(cleared.item.extra[field], json!([]));
        }
        let current = fleet
            .get_package_policy(&attached.id)
            .send_json()
            .await?
            .item;
        let renamed = format!("krs-system-edited-{space_id}");
        let edited = fleet
            .update_package_policy(
                &current
                    .edit()
                    .name(&renamed)
                    .description("Edited integration test"),
            )
            .send()
            .await?
            .json()
            .await?
            .item;
        assert_eq!(
            edited.description.as_deref(),
            Some("Edited integration test")
        );
        assert_eq!(edited.name, renamed);
        assert_eq!(
            edited.inputs.len(),
            current.inputs.len(),
            "a full-format edit keeps the inputs"
        );
        assert_eq!(
            fleet
                .get_package_policy(&attached.id)
                .send()
                .await?
                .json()
                .await?
                .item
                .id,
            attached.id
        );
        assert!(
            fleet
                .find_package_policies()
                .send()
                .await?
                .json()
                .await?
                .total
                >= 1
        );
        let download = fleet
            .download_agent_policy(&policy.id)
            .send()
            .await?
            .text()
            .await?;
        assert!(download.contains(&policy.id));
        assert_eq!(fleet.find_agents().send().await?.json().await?.total, 0);
        let counts = fleet
            .agent_status()
            .policy_id(&policy.id)
            .send_json()
            .await?
            .results;
        assert_eq!(counts.all, 0);
        fleet.list_outputs().send().await?;
        fleet.delete_package_policy(&attached.id).send().await?;
        fleet.delete_agent_policy(&policy.id).send().await?;
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment with role administration privileges"]
async fn roles_are_global_and_roundtrip_space_privileges() {
    let root = client();
    let (space_id, scoped) = space(&root).await;
    let name = format!("krs-test-{}", uuid::Uuid::new_v4());
    let result: Result<()> = async {
        let mut updated_space = root.spaces().get(&space_id).send().await?.json().await?;
        updated_space.name = "Updated integration-test space".into();
        updated_space.description = None;
        scoped
            .spaces()
            .update(&space_id, &updated_space)
            .send()
            .await?;

        // Kibana merges space updates: a missing description is kept, and only
        // an empty one clears it.
        let stored = root.spaces().get(&space_id).send_json().await?;
        assert_eq!(
            stored.description.as_deref(),
            Some("crabana integration test")
        );
        updated_space.description = Some(String::new());
        root.spaces()
            .update(&space_id, &updated_space)
            .send()
            .await?;
        let stored = root.spaces().get(&space_id).send_json().await?;
        assert_eq!(stored.description.as_deref().unwrap_or_default(), "");

        let features: Vec<Feature> = root
            .request(Method::GET, Scope::Global, &["api", "features"])
            .send_json()
            .await?;
        assert!(
            features
                .iter()
                .any(|feature| feature.privilege_names().any(|name| name == "read")),
            "{} features, none with a read privilege",
            features.len()
        );
        assert!(
            scoped
                .spaces()
                .list()
                .send()
                .await?
                .json()
                .await?
                .iter()
                .any(|s| s.id == space_id && s.name == updated_space.name)
        );
        let mut definition = RoleDefinition::new(
            ElasticsearchPrivileges::default(),
            vec![KibanaPrivilege::new(
                vec![space_id.clone()],
                vec!["read".into()],
            )],
        );
        scoped.roles().put(&name, &definition).send().await?;
        let role = scoped.roles().get(&name).send().await?.json().await?;
        assert_eq!(role.name, name);
        assert_eq!(role.definition.kibana[0].spaces, vec![space_id.clone()]);
        definition.kibana[0].base = vec!["all".into()];
        scoped.roles().put(&name, &definition).send().await?;
        assert_eq!(
            root.roles()
                .get(&name)
                .send()
                .await?
                .json()
                .await?
                .definition
                .kibana[0]
                .base,
            vec!["all"]
        );
        assert!(
            root.roles()
                .list()
                .send()
                .await?
                .json()
                .await?
                .iter()
                .any(|r| r.name == name)
        );
        Ok(())
    }
    .await;
    let role_cleanup = root.roles().delete(&name).send().await;
    let space_cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    role_cleanup.unwrap();
    space_cleanup.unwrap();
}

/// Kibana writes imported items after it has answered the import.
async fn wait_for_items(client: &Kibana, list_id: &str, expected: u64) -> Result<()> {
    let count = || async {
        let items = client.value_lists().find_items(list_id);
        Ok(Some(items.count().await?))
    };
    let outcome = poll::wait(PollOptions::default(), count, |count| *count == expected).await?;
    assert_eq!(outcome.finished(), Some(expected), "items in {list_id}");
    Ok(())
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn value_lists_items_imports_and_exception_references() {
    let root = client();
    let (space_id, client) = space(&root).await;
    let result: Result<()> = async {
        let value_lists = client.value_lists();
        assert_eq!(status(value_lists.index_status().send().await), 404);
        value_lists.create_index().send().await?;
        let index = value_lists.index_status().send_json().await?;
        assert!(index.list_index && index.list_item_index);

        let hosts = value_lists
            .create(&NewValueList::new("Hosts", "Test hosts", "keyword").id("krs-hosts"))
            .send_json()
            .await?;
        value_lists
            .create(&NewValueList::new("Other", "Another list", "keyword").id("krs-other"))
            .send()
            .await?;

        // Kibana's own paging mixes lists up, so the space needs more than one.
        for id in ["krs-hosts", "krs-other"] {
            let lines: Vec<_> = (0..25).map(|n| format!("{id}-{n}")).collect();
            value_lists
                .import_items(id, lines.join("\n"))
                .send()
                .await?;
            wait_for_items(&client, id, 25).await?;
        }

        let items: Vec<_> = value_lists
            .find_items(&hosts.id)
            .per_page(10)
            .items()
            .try_collect()
            .await?;
        let values: HashSet<_> = items.iter().map(|item| item.value.as_str()).collect();
        assert_eq!((items.len(), values.len()), (25, 25));
        assert!(items.iter().all(|item| item.list_id == hosts.id));

        let lists: Vec<_> = value_lists
            .find()
            .per_page(1)
            .sort_field("created_at")
            .items()
            .try_collect()
            .await?;
        assert_eq!(lists.len(), 2);

        let networks = value_lists
            .import_new_list(
                "krs-networks.txt",
                "ip_range",
                "10.0.0.0/24\nnot a network\n",
            )
            .send_json()
            .await?;
        wait_for_items(&client, &networks.id, 1).await?;
        let exported = value_lists.export_items(&networks.id).send().await?;
        assert_eq!(exported.text().await?, "10.0.0.0/24\n");
        let covering = value_lists
            .get_value(&networks.id, "10.0.0.7")
            .send_json()
            .await?;
        assert_eq!(covering[0].value, "10.0.0.0/24");
        let by_range = value_lists
            .delete_value(&networks.id, "10.0.0.7")
            .send()
            .await;
        assert_eq!(status(by_range), 400, "ranges are deleted by item ID");

        let item = value_lists
            .create_item(&hosts.id, "web-1")
            .refresh(true)
            .send_json()
            .await?;
        let changed = value_lists
            .patch_item(&item.id)
            .value("web-2")
            .refresh(true)
            .send_json()
            .await?;
        assert_eq!(changed.value, "web-2");
        let ticket = serde_json::json!({"ticket": "SEC-1"})
            .as_object()
            .unwrap()
            .clone();
        value_lists
            .patch_item(&item.id)
            .meta(ticket)
            .refresh(true)
            .send()
            .await?;
        let read = value_lists.get_item(&item.id).send_json().await?;
        assert_eq!(read.value, "web-2");
        assert_eq!(read.extra["meta"]["ticket"], "SEC-1");
        value_lists
            .delete_item(&item.id)
            .refresh(true)
            .send()
            .await?;
        assert_eq!(status(value_lists.get_item(&item.id).send().await), 404);
        let filtered = value_lists
            .find_items(&hosts.id)
            .filter("keyword: krs-hosts-1*");
        assert_eq!(filtered.count().await?, 11);
        let removed = value_lists
            .delete_value(&hosts.id, "krs-hosts-3")
            .refresh(true)
            .send_json()
            .await?;
        assert_eq!(removed.len(), 1);

        let stale = hosts.revision.as_deref().unwrap();
        let renamed = value_lists
            .patch(&hosts.id)
            .name("Renamed")
            .revision(stale)
            .send_json()
            .await?;
        assert_eq!(
            (renamed.name.as_str(), renamed.description.as_str()),
            ("Renamed", "Test hosts")
        );
        assert_eq!(
            value_lists.get(&hosts.id).send_json().await?.name,
            "Renamed"
        );
        let conflict = value_lists
            .patch(&hosts.id)
            .name("Again")
            .revision(stale)
            .send()
            .await;
        assert_eq!(status(conflict), 409);

        let exceptions = client.exceptions();
        let allowed = exceptions
            .create_list(&NewList::detection("Allowed", "Test"))
            .send_json()
            .await?;
        let entry = Entry::List {
            field: "host.name".into(),
            operator: Operator::Included,
            list: hosts.reference(),
        };
        let exception = exceptions
            .create_item(&NewItem::new(&allowed, "Hosts", vec![entry]))
            .send_json()
            .await?;
        let referenced = value_lists.delete(&hosts.id).send().await.unwrap_err();
        assert!(referenced.is_conflict());
        assert!(referenced.message().unwrap().contains("is referenced"));
        value_lists
            .delete(&hosts.id)
            .delete_references(true)
            .send()
            .await?;
        assert_eq!(status(exceptions.get_item(&exception).send().await), 404);
        assert_eq!(status(value_lists.get(&hosts.id).send().await), 404);
        for id in ["krs-other", &networks.id] {
            value_lists.delete(id).send().await?;
        }
        Ok(())
    }
    .await;
    let cleanup = root.spaces().delete(&space_id).send().await;
    result.unwrap();
    cleanup.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated live Kibana deployment"]
async fn fleet_outputs_hosts_download_sources_and_uninstall_tokens() {
    let client = client();
    let fleet = client.fleet();
    fleet.setup().send().await.unwrap();
    // These resources are shared by every space, so each run needs its own IDs.
    let id = uuid::Uuid::new_v4().to_string();

    let result: Result<()> = async {
        let definition = NewOutput::elasticsearch(&id, ["https://output.example:9200"])
            .id(&id)
            .field("config_yaml", "bulk_max_size: 50")?
            .field("preset", "custom")?;
        let output = fleet.create_output(&definition).send_json().await?.item;
        fleet
            .update_output(&output)
            .hosts(["https://changed.example:9200"])
            .send()
            .await?;
        let output = fleet.get_output(&id).send_json().await?.item;
        assert_eq!(output.hosts, ["https://changed.example:9200"]);
        assert_eq!(
            output.extra["preset"], "custom",
            "left alone without a type"
        );

        let listed = fleet.list_outputs().send().await?;
        let listed: FleetPage<Output> = listed.json_as().await?;
        assert!(listed.items.iter().any(|output| output.id == id));
        assert_eq!(fleet.output_health(&id).send_json().await?.state, "UNKNOWN");

        let definition = NewFleetServerHost::new(&id, ["https://fleet.example:8220"]).id(&id);
        let host = fleet
            .create_fleet_server_host(&definition)
            .send_json()
            .await?
            .item;
        fleet
            .update_fleet_server_host(&host)
            .host_urls(["https://changed.example:8220"])
            .send()
            .await?;
        let host = fleet.get_fleet_server_host(&id).send_json().await?.item;
        assert_eq!(host.host_urls, ["https://changed.example:8220"]);
        assert_eq!(host.name, id);
        let hosts = fleet.list_fleet_server_hosts().send_json().await?;
        assert!(hosts.items.iter().any(|host| host.id == id));

        let definition = NewAgentDownloadSource::new(&id, "https://mirror.example/").id(&id);
        let mut source = fleet
            .create_agent_download_source(&definition)
            .send_json()
            .await?
            .item;
        source.host = "https://changed.example/".into();
        fleet.update_agent_download_source(&source).send().await?;
        let source = fleet.get_agent_download_source(&id).send_json().await?.item;
        assert_eq!(source.host, "https://changed.example/");
        let sources = fleet.list_agent_download_sources().send_json().await?;
        assert!(sources.items.iter().any(|source| source.id == id));

        let policy = NewAgentPolicy::new(&id, "default").id(&id);
        fleet.create_agent_policy(&policy).send().await?;
        let tokens = fleet
            .find_uninstall_tokens()
            .policy_id(&id)
            .per_page(5)
            .send_json()
            .await?;
        assert_eq!(tokens.items[0].policy_id, id);
        let token = fleet
            .get_uninstall_token(&tokens.items[0].id)
            .send_json()
            .await?
            .item;
        assert!(!token.token.is_empty(), "uninstall token is empty");
        Ok(())
    }
    .await;

    // Each deletion runs even if a request above failed, and all must succeed.
    let cleanup = [
        fleet.delete_agent_policy(&id).send().await.map(drop),
        fleet.delete_output(&id).send().await.map(drop),
        fleet.delete_fleet_server_host(&id).send().await.map(drop),
        fleet
            .delete_agent_download_source(&id)
            .send()
            .await
            .map(drop),
    ];
    result.unwrap();
    for deleted in cleanup {
        deleted.unwrap();
    }
}
