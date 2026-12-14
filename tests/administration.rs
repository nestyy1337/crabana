mod common;

use common::Mock;
use crabana::{
    Error, ResultExt, Scope,
    http::Method,
    roles::{ElasticsearchPrivileges, Feature, IndexPrivilege, KibanaPrivilege, RoleDefinition},
    spaces::Space,
};
use serde_json::{Map, json};

#[tokio::test]
async fn optional_only_swallows_missing_resources() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let lookup = client.spaces().get("soc");

    mock.reply(404, "Not found");
    assert!(
        lookup
            .clone()
            .send_json()
            .await
            .optional()
            .unwrap()
            .is_none()
    );
    mock.reply(403, "Forbidden");
    assert!(
        lookup
            .clone()
            .send_json()
            .await
            .optional()
            .unwrap_err()
            .is_forbidden()
    );
    mock.json(json!({"name": "missing id"}));
    assert!(matches!(
        lookup.clone().send_json().await.optional(),
        Err(Error::Decode { .. })
    ));

    mock.json(json!({"id": "soc", "name": "SOC"}));
    assert_eq!(
        lookup.send_json().await.optional().unwrap().unwrap().id,
        "soc"
    );
}

#[tokio::test]
async fn space_updates_require_a_body_id_matching_the_path() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let error = client
        .spaces()
        .update("soc", &Space::new("prod", "Production"))
        .send()
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)));
    for body in [
        json!({"id": "prod", "name": "Production"}),
        json!({"name": "Missing ID"}),
        json!({"id": null}),
        json!({"id": 1}),
        json!({"id": ""}),
        json!([{"id": "soc"}]),
        json!(null),
    ] {
        let error = client
            .spaces()
            .update("soc", &body)
            .send()
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    let body = json!({"id": "soc", "name": "Renamed", "color": "#aabbcc"});
    mock.json(body.clone());
    client.spaces().update("soc", &body).send().await.unwrap();
    mock.take()
        .route("PUT", "/api/spaces/space/soc", &[])
        .body(body);
}

#[tokio::test]
async fn spaces_are_global_even_on_a_scoped_client() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let stored = json!({"id": "soc", "name": "SOC", "description": "Analysts", "disabledFeatures": ["ml"],
                        "color": "#aabbcc", "initials": "SO", "solution": "security", "_reserved": false});

    mock.json(json!([stored]));
    let spaces = client
        .spaces()
        .list()
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(spaces[0].disabled_features, ["ml"]);
    assert_eq!(spaces[0].color.as_deref(), Some("#aabbcc"));
    assert_eq!(spaces[0].initials.as_deref(), Some("SO"));
    assert_eq!(spaces[0].extra["solution"], "security");
    mock.take().route("GET", "/api/spaces/space", &[]);

    mock.json(stored.clone());
    let mut space = client
        .spaces()
        .get("soc")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    mock.take().route("GET", "/api/spaces/space/soc", &[]);

    space.name = "Security operations".into();
    let mut expected = stored.clone();
    expected["name"] = json!("Security operations");
    mock.json(expected.clone());
    client
        .spaces()
        .update(&space.id, &space)
        .send()
        .await
        .unwrap();
    mock.take()
        .route("PUT", "/api/spaces/space/soc", &[])
        .body(expected);

    let mut new = Space::new("ir", "Incident response");
    new.description = Some("Temporary".into());
    mock.json(json!({"id": "ir", "name": "Incident response"}));
    let created = client
        .spaces()
        .create(&new)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created.description, None);
    mock.take()
        .route("POST", "/api/spaces/space", &[])
        .body(json!({"id": "ir", "name": "Incident response", "description": "Temporary", "disabledFeatures": []}));

    mock.reply(204, "");
    client.spaces().delete("ir").send().await.unwrap();
    mock.take()
        .route("DELETE", "/api/spaces/space/ir", &[])
        .no_body();
}

#[tokio::test]
async fn roles_roundtrip_kibana_privileges_and_metadata() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let stored = json!({
        "name": "analyst", "description": "Read alerts",
        "elasticsearch": {"cluster": [], "indices": [{"names": [".alerts-*"], "privileges": ["read"],
            "field_security": {"grant": ["host.*"]}}], "run_as": [], "remote_indices": []},
        "kibana": [{"spaces": ["soc"], "base": [], "feature": {"siemV2": ["all"]}}],
        "metadata": {"team": "soc"}, "transient_metadata": {"enabled": true}
    });

    mock.json(json!([stored]));
    let roles = client
        .roles()
        .list()
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roles[0].definition.kibana[0].feature["siemV2"], ["all"]);
    assert_eq!(
        roles[0].definition.elasticsearch.indices[0].names,
        [".alerts-*"]
    );
    assert_eq!(
        serde_json::to_value(&roles[0].definition.elasticsearch).unwrap(),
        stored["elasticsearch"]
    );
    assert_eq!(roles[0].extra["transient_metadata"]["enabled"], true);
    mock.take().route("GET", "/api/security/role", &[]);

    mock.json(stored);
    let role = client
        .roles()
        .get("analyst")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(role.definition.description.as_deref(), Some("Read alerts"));
    assert_eq!(role.definition.metadata.as_ref().unwrap()["team"], "soc");
    mock.take().route("GET", "/api/security/role/analyst", &[]);

    let mut privilege = KibanaPrivilege::new(vec!["soc".into()], vec!["read".into()]);
    privilege
        .feature
        .insert("fleetv2".into(), vec!["read".into()]);
    let mut grants = ElasticsearchPrivileges::default();
    grants.cluster.push("monitor".into());
    grants
        .indices
        .push(IndexPrivilege::new(["logs-*"], ["read"]));
    let mut definition = RoleDefinition::new(grants, vec![privilege]);
    definition.metadata = Some(Map::from_iter([("owner".into(), json!("krs"))]));
    mock.reply(204, "");
    client
        .roles()
        .put("soc reader", &definition)
        .create_only(true)
        .send()
        .await
        .unwrap();
    mock.take()
        .route(
            "PUT",
            "/api/security/role/soc%20reader",
            &[("createOnly", "true")],
        )
        .body(json!({
            "elasticsearch": {"cluster": ["monitor"], "indices": [{"names": ["logs-*"], "privileges": ["read"]}], "run_as": []},
            "kibana": [{"spaces": ["soc"], "base": ["read"], "feature": {"fleetv2": ["read"]}}],
            "metadata": {"owner": "krs"}
        }));

    mock.reply(204, "");
    client
        .roles()
        .put("copy", &role.definition)
        .send()
        .await
        .unwrap();
    let body = mock.take().json();
    assert!(
        body.get("transient_metadata").is_none(),
        "read-only fields are not sent back"
    );
    assert_eq!(body["description"], "Read alerts");

    mock.reply(204, "");
    client.roles().delete("analyst").send().await.unwrap();
    mock.take()
        .route("DELETE", "/api/security/role/analyst", &[])
        .no_body();
}

#[tokio::test]
async fn features_list_ids_and_privilege_names() {
    let mock = Mock::start().await;
    mock.json(json!([
        {"id": "siemV2", "name": "Security", "category": {"id": "security"},
         "privileges": {"all": {"app": []}, "read": {"app": []}},
         "subFeatures": [{"privilegeGroups": [{"privileges": [{"id": "view_alerts"}]},
                                              {"privileges": [{"id": "edit_alerts"}]}]}]},
        {"id": "monitoring", "name": "Stack Monitoring", "privileges": null}
    ]));
    let features: Vec<Feature> = mock
        .soc()
        .request(Method::GET, Scope::Global, &["api", "features"])
        .send_json()
        .await
        .unwrap();
    assert_eq!(
        features[0].privilege_names().collect::<Vec<_>>(),
        [
            "all",
            "read",
            "minimal_all",
            "minimal_read",
            "view_alerts",
            "edit_alerts"
        ]
    );
    assert_eq!(features[1].privilege_names().count(), 0);
    assert_eq!(features[0].extra["category"]["id"], "security");
    mock.take().route("GET", "/api/features", &[]).no_body();

    let privilege = KibanaPrivilege::new(vec!["red".into()], vec![]).grant("siemV2", ["read"]);
    assert_eq!(
        serde_json::to_value(privilege).unwrap(),
        json!({"spaces": ["red"], "base": [], "feature": {"siemV2": ["read"]}})
    );
}
