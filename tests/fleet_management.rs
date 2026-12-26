mod common;

use common::Mock;
use crabana::{
    Error,
    fleet::{FleetPage, NewAgentDownloadSource, NewFleetServerHost, NewOutput, Output},
    pagination::TryStreamExt,
};
use serde_json::{Map, Value, json};

const FLEET: &str = "/s/soc/api/fleet";

fn host(proxy: Option<&str>) -> Value {
    json!({"id": "edge", "name": "Edge", "host_urls": ["https://edge.example:8220"],
           "is_default": false, "is_preconfigured": false, "proxy_id": proxy,
           "ssl": {"certificate": "do-not-log-this-key"},
           "secrets": {"ssl": {"key": {"id": "stored-key"}}}})
}

fn output() -> Value {
    json!({"id": "cold", "name": "Cold", "type": "elasticsearch",
           "hosts": ["https://es.example:9200"], "is_default": false,
           "is_default_monitoring": true, "preset": "balanced", "proxy_id": null,
           "secrets": {"ssl": {"key": {"id": "stored-key"}}},
           "config_yaml": "password: do-not-log-this-key"})
}

#[tokio::test]
async fn kafka_updates_keep_the_login_and_tls_settings() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let kafka = |credentials: Value| -> Output {
        let mut output = json!({
            "id": "kafka", "name": "Kafka", "type": "kafka", "hosts": ["kafka.example:9092"],
            "is_default": false, "is_default_monitoring": false, "topic": "logs",
            "auth_type": "user_pass", "username": "shipper", "ssl": {"certificate": "cert"},
            "sasl": {"mechanism": "SCRAM-SHA-256"}
        });
        let credentials = credentials.as_object().unwrap().clone();
        output.as_object_mut().unwrap().extend(credentials);
        serde_json::from_value(output).unwrap()
    };
    let unchanged = json!({
        "name": "Kafka", "is_default": false, "is_default_monitoring": false,
        "auth_type": "user_pass", "username": "shipper", "ssl": {"certificate": "cert"},
        "sasl": {"mechanism": "SCRAM-SHA-256"}
    });
    let with = |fields: Value| {
        let mut body = unchanged.clone();
        let fields = fields.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(fields);
        body
    };

    // Kibana 9.0 to 9.4 would store null for a login that is left out.
    let plain = kafka(json!({"password": "plain", "secrets": null}));
    let secret = kafka(json!({"password": null, "secrets": {"password": {"id": "stored"}}}));
    for (output, credential) in [
        (&plain, json!({"password": "plain"})),
        (&secret, json!({"secrets": {"password": {"id": "stored"}}})),
    ] {
        mock.json(json!({"item": output}));
        let update = fleet.update_output(output).field("topic", "changed");
        update.send().await.unwrap();
        let mut expected = with(credential.clone());
        expected["topic"] = json!("changed");
        mock.take().body(expected);

        // Since 9.5 a partial update can add a login without changing auth_type.
        let mut mixed = output.clone();
        let mut expected = with(credential);
        expected["name"] = json!("Renamed");
        expected.as_object_mut().unwrap().remove("auth_type");
        for auth_type in ["ssl", "none"] {
            mixed.extra.insert("auth_type".into(), json!(auth_type));
            mock.json(json!({"item": mixed}));
            let update = fleet.update_output(&mixed).name("Renamed");
            update.send().await.unwrap();
            mock.take().body(expected.clone());
        }
    }

    // Older Kibana versions clear the stored login only if they receive the type.
    mock.json(json!({"item": plain}));
    let update = fleet
        .update_output(&plain)
        .field("sasl", json!({"mechanism": "PLAIN"}))
        .auth_type("ssl");
    update.send().await.unwrap();
    let mut expected = with(json!({"auth_type": "ssl", "type": "kafka"}));
    expected.as_object_mut().unwrap().remove("username");
    expected.as_object_mut().unwrap().remove("sasl");
    mock.take().body(expected);

    let both = kafka(json!({"auth_type": "ssl", "password": "plain"}));
    let update = fleet
        .update_output(&both)
        .field("secrets", json!({"password": "new"}));
    let error = update.send().await.unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert_eq!(mock.request_count(), 0);

    // The agent can get its credentials from YAML and its mechanism from Fleet.
    let yaml = kafka(json!({
        "auth_type": "none", "username": null, "config_yaml": "username: shipper\npassword: plain"
    }));
    mock.json(json!({"item": yaml}));
    let update = fleet.update_output(&yaml).name("Renamed");
    update.send().await.unwrap();
    mock.take().body(json!({
        "name": "Renamed", "is_default": false, "is_default_monitoring": false,
        "ssl": {"certificate": "cert"}, "sasl": {"mechanism": "SCRAM-SHA-256"}
    }));

    // Kibana still lists the secret of an output that used to be a remote cluster,
    // but rejects it.
    let old = json!({"id": "old"});
    let changed = kafka(json!({
        "password": "both", "secrets": {"password": {"id": "stored"}, "service_token": old}
    }));
    mock.json(json!({"item": changed}));
    fleet.update_output(&changed).send().await.unwrap();
    mock.take()
        .body(with(json!({"secrets": {"password": {"id": "stored"}}})));
    let changed = kafka(json!({"auth_type": "none", "secrets": {"service_token": old}}));
    mock.json(json!({"item": changed}));
    fleet.update_output(&changed).send().await.unwrap();
    mock.take().body(json!({
        "name": "Kafka", "is_default": false, "is_default_monitoring": false,
        "ssl": {"certificate": "cert"}, "username": "shipper",
        "sasl": {"mechanism": "SCRAM-SHA-256"}
    }));

    // Up to 9.1 Kibana keeps the token of an output that used to be a remote
    // cluster, and rejects it for the new type.
    let logstash = kafka(json!({
        "type": "logstash", "hosts": ["logstash.example:5044"], "service_token": "leftover",
        "auth_type": null, "username": null, "sasl": null
    }));
    mock.json(json!({"item": logstash}));
    fleet.update_output(&logstash).send().await.unwrap();
    mock.take().body(json!({
        "name": "Kafka", "is_default": false, "is_default_monitoring": false,
        "ssl": {"certificate": "cert"}
    }));
    for name in ["type", "auth_type"] {
        let update = fleet.update_output(&logstash).field(name, "ssl");
        let error = update.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    // A plain password moves into the secrets once it is removed.
    mock.json(json!({"item": plain}));
    let update = fleet
        .update_output(&plain)
        .field("password", Value::Null)
        .field("secrets", json!({"password": "secret"}));
    update.send().await.unwrap();
    let moved = json!({"password": null, "secrets": {"password": "secret"}});
    mock.take().body(with(moved));
}

#[tokio::test]
async fn fleet_server_hosts_keep_their_proxy_and_secrets_when_changed() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/fleet_server_hosts");

    mock.json(json!({"items": [host(None)], "page": 1, "perPage": 10000, "total": 1}));
    let hosts = fleet.list_fleet_server_hosts().send_json().await.unwrap();
    assert_eq!(hosts.items[0].proxy_id, None);
    mock.take().route("GET", &route, &[]).no_body();

    mock.json(json!({"item": host(Some("egress"))}));
    let definition = NewFleetServerHost::new("Edge", ["https://edge.example:8220"])
        .id("edge")
        .proxy_id("egress");
    assert!(!format!("{definition:?}").contains("edge.example"));
    fleet
        .create_fleet_server_host(&definition)
        .send()
        .await
        .unwrap();
    mock.take().route("POST", &route, &[]).body(json!({
        "name": "Edge", "host_urls": ["https://edge.example:8220"], "is_default": false,
        "id": "edge", "proxy_id": "egress"
    }));

    mock.json(json!({"item": host(Some("egress"))}));
    let edge = fleet
        .get_fleet_server_host("edge")
        .send_json()
        .await
        .unwrap()
        .item;
    assert!(!format!("{edge:?}").contains("do-not-log-this-key"));
    let route = format!("{route}/edge");
    mock.take().route("GET", &route, &[]).no_body();

    mock.json(json!({"item": host(Some("egress"))}));
    fleet
        .update_fleet_server_host(&edge)
        .host_urls(["https://new.example:8220"])
        .send()
        .await
        .unwrap();
    mock.take().route("PUT", &route, &[]).body(json!({
        "proxy_id": "egress", "secrets": {"ssl": {"key": {"id": "stored-key"}}},
        "host_urls": ["https://new.example:8220"]
    }));

    mock.json(json!({"item": host(None)}));
    fleet
        .update_fleet_server_host(&edge)
        .name("Renamed")
        .is_default(true)
        .proxy_id(None)
        .field("ssl", json!({"client_auth": "required"}))
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "proxy_id": null, "secrets": {"ssl": {"key": {"id": "stored-key"}}}, "name": "Renamed",
        "is_default": true, "ssl": {"client_auth": "required"}
    }));

    let update = fleet
        .update_fleet_server_host(&edge)
        .field("ssl", json!({"key": "new key"}));
    let error = update.send().await.unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert_eq!(mock.request_count(), 0);

    mock.json(json!({"id": "edge"}));
    fleet.delete_fleet_server_host("edge").send().await.unwrap();
    mock.take().route("DELETE", &route, &[]).no_body();
}

#[tokio::test]
async fn download_sources_are_replaced_as_a_whole() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/agent_download_sources");
    let source = json!({"id": "mirror", "name": "Mirror", "host": "https://mirror.example/",
        "is_default": true, "proxy_id": "egress", "auth": {"api_key": "do-not-log-this-key"}});

    mock.json(json!({"items": [source], "page": 1, "perPage": 10000, "total": 1}));
    let sources = fleet
        .list_agent_download_sources()
        .send_json()
        .await
        .unwrap();
    assert!(sources.items[0].is_default);
    mock.take().route("GET", &route, &[]).no_body();

    mock.json(json!({"item": source}));
    let definition = NewAgentDownloadSource::new("Mirror", "https://mirror.example/")
        .id("mirror")
        .is_default(true)
        .proxy_id("egress");
    fleet
        .create_agent_download_source(&definition)
        .send()
        .await
        .unwrap();
    mock.take().route("POST", &route, &[]).body(json!({
        "name": "Mirror", "host": "https://mirror.example/", "is_default": true, "id": "mirror",
        "proxy_id": "egress"
    }));

    mock.json(json!({"item": source}));
    let mut mirror = fleet
        .get_agent_download_source("mirror")
        .send_json()
        .await
        .unwrap()
        .item;
    assert!(!format!("{mirror:?}").contains("do-not-log-this-key"));
    let route = format!("{route}/mirror");
    mock.take().route("GET", &route, &[]).no_body();

    mock.json(json!({"item": source}));
    mirror.name = "Renamed".into();
    mirror.proxy_id = None;
    fleet
        .update_agent_download_source(&mirror)
        .send()
        .await
        .unwrap();
    let mut expected = source.clone();
    expected["name"] = json!("Renamed");
    // Kibana would keep the proxy if the field were left out.
    expected["proxy_id"] = json!(null);
    // Kibana 9.0 rejects an ID in the body.
    expected.as_object_mut().unwrap().remove("id");
    mock.take().route("PUT", &route, &[]).body(expected);

    mock.json(json!({"id": "mirror"}));
    fleet
        .delete_agent_download_source("mirror")
        .send()
        .await
        .unwrap();
    mock.take().route("DELETE", &route, &[]).no_body();
}

#[tokio::test]
async fn output_updates_keep_what_kibana_would_reset_or_delete() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/outputs");

    let definition = NewOutput::logstash("Pipeline", ["ls.example:5044"])
        .id("pipeline")
        .is_default_monitoring(true)
        .field("ssl", json!({"key": "do-not-log-this-key"}))
        .unwrap();
    assert!(!format!("{definition:?}").contains("do-not-log-this-key"));
    mock.json(json!({"item": output()}));
    let created = fleet.create_output(&definition).send_json().await.unwrap();
    assert!(!format!("{created:?}").contains("do-not-log-this-key"));
    mock.take().route("POST", &route, &[]).body(json!({
        "name": "Pipeline", "type": "logstash", "hosts": ["ls.example:5044"], "is_default": false,
        "is_default_monitoring": true, "id": "pipeline", "ssl": {"key": "do-not-log-this-key"}
    }));

    let repeated = NewOutput::elasticsearch("Cold", ["https://es.example:9200"])
        .field("hosts", json!([]))
        .unwrap();
    let error = fleet.create_output(&repeated).send().await.unwrap_err();
    assert!(
        matches!(&error, Error::InvalidRequest(message) if message.contains("\"hosts\"")),
        "{error:?}"
    );

    mock.json(json!({"items": [output()], "page": 1, "perPage": 1000, "total": 1}));
    let listed = fleet.list_outputs().send().await.unwrap();
    let listed: FleetPage<Output> = listed.json_as().await.unwrap();
    assert_eq!(listed.items[0].output_type, "elasticsearch");
    mock.take().route("GET", &route, &[]);

    let route = format!("{route}/cold");
    mock.json(json!({"item": output()}));
    let cold = fleet.get_output("cold").send_json().await.unwrap().item;
    assert_eq!(cold.extra["preset"], "balanced");
    mock.take().route("GET", &route, &[]).no_body();

    // What Kibana would reset or delete is sent along unchanged.
    let secrets = json!({"ssl": {"key": {"id": "stored-key"}}});
    mock.json(json!({"item": output()}));
    fleet
        .update_output(&cold)
        .hosts(["https://es2.example:9200"])
        .send()
        .await
        .unwrap();
    mock.take().route("PUT", &route, &[]).body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true, "secrets": secrets,
        "hosts": ["https://es2.example:9200"]
    }));

    // Kibana compares a preconfigured output's secrets, including their hash, with
    // the stored ones.
    let mut proxied = output();
    proxied["type"] = json!("kafka");
    proxied["proxy_id"] = json!("egress");
    proxied["secrets"] = json!({"password": {"id": "stored-password", "hash": "abc"}});
    let proxied: Output = serde_json::from_value(proxied).unwrap();
    mock.json(json!({"item": output()}));
    fleet.update_output(&proxied).send().await.unwrap();
    mock.take().body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true, "proxy_id": "egress",
        "secrets": {"password": {"id": "stored-password", "hash": "abc"}}
    }));

    mock.json(json!({"item": output()}));
    fleet
        .update_output(&proxied)
        .name("Colder")
        .is_default(true)
        .is_default_monitoring(false)
        .proxy_id(None)
        .field("config_yaml", "bulk_max_size: 50")
        .field("secrets", json!({"password": "new password"}))
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "name": "Colder", "is_default": true, "is_default_monitoring": false,
        "proxy_id": null, "secrets": {"password": "new password"},
        "config_yaml": "bulk_max_size: 50"
    }));

    // Kibana would store a plain credential next to the secret, or fail.
    let mut kafka = output();
    kafka["type"] = json!("kafka");
    kafka["secrets"] = json!({
        "password": {"id": "stored-password"}, "ssl": {"key": {"id": "stored-key"}}
    });
    let kafka: Output = serde_json::from_value(kafka).unwrap();
    for (name, value) in [("password", json!("new")), ("ssl", json!({"key": "new"}))] {
        let update = fleet.update_output(&kafka).field(name, value);
        let error = update.send().await.unwrap_err();
        assert!(
            matches!(&error, Error::InvalidRequest(message) if message.contains(name)),
            "{error:?}"
        );
    }
    assert_eq!(mock.request_count(), 0);

    mock.json(json!({"item": output()}));
    fleet
        .update_output(&kafka)
        .field("username", "shipper")
        .field("password", json!(null))
        .field("ssl", json!({"certificate": "new", "key": ""}))
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true,
        "secrets": kafka.extra["secrets"], "username": "shipper", "password": null,
        "ssl": {"certificate": "new", "key": ""}
    }));

    mock.json(json!({"item": output()}));
    fleet
        .update_output(&kafka)
        .field("secrets", json!({}))
        .field("password", "plain")
        .send()
        .await
        .unwrap();
    mock.take().body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true, "secrets": {},
        "password": "plain"
    }));

    // Kibana would delete a secret that is left out or empty, but keep its reference.
    mock.json(json!({"item": output()}));
    let update = fleet
        .update_output(&kafka)
        .field("secrets", json!({"password": "new"}));
    update.send().await.unwrap();
    mock.take().body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true,
        "secrets": {"password": "new", "ssl": {"key": {"id": "stored-key"}}}
    }));
    for empty in [json!({"ssl": {"key": ""}}), json!(null)] {
        let update = fleet.update_output(&kafka).field("secrets", empty);
        let error = update.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    // A plain token of a remote cluster has to be removed before it can move.
    let mut remote = output();
    remote["type"] = json!("remote_elasticsearch");
    remote["service_token"] = json!("plain");
    remote["secrets"] = json!(null);
    let remote: Output = serde_json::from_value(remote).unwrap();
    let moved = json!({"service_token": "secret"});
    let update = fleet.update_output(&remote).field("secrets", &moved);
    let error = update.send().await.unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert_eq!(mock.request_count(), 0);
    mock.json(json!({"item": output()}));
    let update = fleet
        .update_output(&remote)
        .field("service_token", Value::Null)
        .field("secrets", &moved);
    update.send().await.unwrap();
    mock.take().body(json!({
        "name": "Cold", "is_default": false, "is_default_monitoring": true,
        "service_token": null, "secrets": moved
    }));

    // The same credential is refused in either order.
    for update in [
        fleet
            .update_output(&cold)
            .field("password", "plain")
            .field("secrets", json!({"password": "secret"})),
        fleet
            .update_output(&cold)
            .field("secrets", json!({"password": "secret"}))
            .field("password", "plain"),
    ] {
        let error = update.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    mock.json(json!({"state": "UNKNOWN", "message": "", "timestamp": ""}));
    let health = fleet.output_health("cold").send_json().await.unwrap();
    assert_eq!(health.state, "UNKNOWN");
    mock.take()
        .route("GET", &format!("{route}/health"), &[])
        .no_body();

    mock.json(json!({"id": "cold"}));
    fleet.delete_output("cold").send().await.unwrap();
    mock.take().route("DELETE", &route, &[]).no_body();
}

#[tokio::test]
async fn uninstall_tokens_are_listed_without_and_read_with_their_secret() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/uninstall_tokens");
    let info = json!({"id": "t1", "policy_id": "linux", "policy_name": null,
        "created_at": "2026-01-01T00:00:00Z", "namespaces": ["default"]});

    mock.json(json!({"items": [info], "page": 1, "perPage": 5, "total": 1}));
    let tokens: Vec<_> = fleet
        .find_uninstall_tokens()
        .policy_id("linux")
        .per_page(5)
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(tokens[0].policy_name, None);
    mock.take()
        .route(
            "GET",
            &route,
            &[("policyId", "linux"), ("perPage", "5"), ("page", "1")],
        )
        .no_body();

    for unusable in ["", " \n", "prod eu", "prod\n"] {
        let request = fleet.find_uninstall_tokens().policy_id(unusable);
        let error = request.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    let mut secret = info.clone();
    secret["token"] = json!("do-not-log-this-key");
    mock.json(json!({"item": secret}));
    let token = fleet
        .get_uninstall_token("t1")
        .send_json()
        .await
        .unwrap()
        .item;
    assert_eq!(token.token, "do-not-log-this-key");
    assert!(!format!("{token:?}").contains("do-not-log-this-key"));
    mock.take()
        .route("GET", &format!("{route}/t1"), &[])
        .no_body();
}

#[tokio::test]
async fn agents_are_updated_deleted_and_their_tags_listed() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/agents/a1");

    mock.json(json!({"item": {"id": "a1", "tags": ["dmz"]}}));
    let metadata = Map::from_iter([("rack".into(), json!("7"))]);
    let agent = fleet
        .update_agent("a1")
        .tags(["dmz"])
        .user_provided_metadata(metadata)
        .send_json()
        .await
        .unwrap()
        .item;
    assert_eq!(agent.tag_list(), ["dmz"]);
    mock.take()
        .route("PUT", &route, &[])
        .body(json!({"tags": ["dmz"], "user_provided_metadata": {"rack": "7"}}));

    mock.json(json!({"action": "deleted"}));
    fleet.delete_agent("a1").send().await.unwrap();
    mock.take().route("DELETE", &route, &[]).no_body();

    mock.json(json!({"items": ["dmz", "linux"]}));
    let tags = fleet
        .agent_tags()
        .kuery("policy_id: linux")
        .show_inactive(true)
        .send_json()
        .await
        .unwrap();
    assert_eq!(tags.items, ["dmz", "linux"]);
    mock.take()
        .route(
            "GET",
            &format!("{FLEET}/agents/tags"),
            &[("kuery", "policy_id: linux"), ("showInactive", "true")],
        )
        .no_body();
}

#[tokio::test]
async fn package_policy_upgrades_are_previewed_and_applied_by_id() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let fleet = client.fleet();
    let route = format!("{FLEET}/package_policies/upgrade");

    mock.json(
        json!([{"name": "system-1", "hasErrors": true, "agent_diff": [[]],
        "diff": [{"vars": {"password": "do-not-log-this-key"}}, {"errors": [{"key": "vars"}]}]}]),
    );
    let preview = fleet
        .preview_package_policy_upgrade(["pp1"])
        .send_json()
        .await
        .unwrap();
    assert!(preview[0].has_errors);
    assert_eq!(preview[0].diff[1]["errors"][0]["key"], "vars");
    assert!(!format!("{preview:?}").contains("do-not-log-this-key"));
    mock.take()
        .route("POST", &format!("{route}/dryrun"), &[])
        .body(json!({"packagePolicyIds": ["pp1"]}));

    mock.json(json!([{"id": "pp1", "name": "system-1", "success": true}]));
    let upgraded = fleet
        .upgrade_package_policies(["pp1", "pp2"])
        .send_json()
        .await
        .unwrap();
    assert!(upgraded[0].success);
    mock.take()
        .route("POST", &route, &[])
        .body(json!({"packagePolicyIds": ["pp1", "pp2"]}));

    let none: [&str; 0] = [];
    for request in [
        fleet.upgrade_package_policies(none).into_request(),
        fleet.preview_package_policy_upgrade(none).into_request(),
    ] {
        let error = request.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);
}
