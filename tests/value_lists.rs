mod common;

use common::Mock;
use crabana::{
    Error, ResultExt, SortOrder, exceptions::Entry, exceptions::Operator, pagination::TryStreamExt,
    value_lists::NewValueList,
};
use serde_json::{Map, Value, json};

fn list(id: &str) -> Value {
    json!({"id": id, "name": "Scanners", "description": "Approved", "type": "ip", "version": 1,
           "_version": "WzEsMV0=", "immutable": false, "tie_breaker_id": "t",
           "created_at": "2026-01-01T00:00:00Z", "created_by": "soc",
           "updated_at": "2026-01-01T00:00:00Z", "updated_by": "soc"})
}

fn item(id: &str, value: &str) -> Value {
    json!({"id": id, "list_id": "scanners", "value": value, "type": "ip", "_version": "WzIsMV0=",
           "tie_breaker_id": "t", "created_at": "2026-01-01T00:00:00Z", "created_by": "soc",
           "updated_at": "2026-01-01T00:00:00Z", "updated_by": "soc"})
}

fn meta() -> Map<String, Value> {
    Map::from_iter([("owner".into(), json!("soc"))])
}

#[tokio::test]
async fn lists_are_created_read_changed_and_deleted() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let value_lists = client.value_lists();

    mock.json(json!({"acknowledged": true}));
    value_lists.create_index().send().await.unwrap();
    mock.take()
        .route("POST", "/s/soc/api/lists/index", &[])
        .no_body();

    mock.json(json!({"list_index": true, "list_item_index": true}));
    let index = value_lists.index_status().send_json().await.unwrap();
    assert!(index.list_index && index.list_item_index);
    mock.take()
        .route("GET", "/s/soc/api/lists/index", &[])
        .no_body();

    mock.json(list("scanners"));
    let definition = NewValueList::new("Scanners", "Approved", "ip")
        .id("scanners")
        .meta(meta());
    let created = value_lists.create(&definition).send_json().await.unwrap();
    assert_eq!(created.revision.as_deref(), Some("WzEsMV0="));
    assert_eq!(created.extra["created_by"], "soc");
    let entry = Entry::List {
        field: "source.ip".into(),
        operator: Operator::Included,
        list: created.reference(),
    };
    assert_eq!(
        serde_json::to_value(entry).unwrap()["list"],
        json!({"id": "scanners", "type": "ip"})
    );
    mock.take()
        .route("POST", "/s/soc/api/lists", &[])
        .body(json!({
            "name": "Scanners", "description": "Approved", "type": "ip", "id": "scanners",
            "meta": {"owner": "soc"}
        }));

    mock.json(list("scanners"));
    value_lists.get("scanners").send_json().await.unwrap();
    mock.take()
        .route("GET", "/s/soc/api/lists", &[("id", "scanners")])
        .no_body();

    mock.json(list("scanners"));
    value_lists
        .patch("scanners")
        .name("Renamed")
        .description("Changed")
        .meta(meta())
        .revision("WzEsMV0=")
        .send()
        .await
        .unwrap();
    mock.take()
        .route("PATCH", "/s/soc/api/lists", &[])
        .body(json!({
            "id": "scanners", "name": "Renamed", "description": "Changed", "meta": {"owner": "soc"},
            "_version": "WzEsMV0="
        }));

    mock.json(list("scanners"));
    value_lists
        .delete("scanners")
        .delete_references(true)
        .ignore_references(false)
        .send()
        .await
        .unwrap();
    mock.take()
        .route(
            "DELETE",
            "/s/soc/api/lists",
            &[
                ("id", "scanners"),
                ("deleteReferences", "true"),
                ("ignoreReferences", "false"),
            ],
        )
        .no_body();

    // Kibana nests this message twice.
    mock.reply(
        409,
        json!({"message": {"error": {"message": "Value list 'scanners' is referenced",
            "references": [], "value_list_id": "scanners"}}, "status_code": 409})
        .to_string(),
    );
    let error = value_lists.delete("scanners").send().await.unwrap_err();
    assert!(error.is_conflict());
    assert_eq!(
        error.message().as_deref(),
        Some("Value list 'scanners' is referenced")
    );
}

#[tokio::test]
async fn items_are_selected_by_id_or_by_list_and_value() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let value_lists = client.value_lists();
    let route = "/s/soc/api/lists/items";

    mock.json(item("i1", "10.0.0.5"));
    let created = value_lists
        .create_item("scanners", "10.0.0.5")
        .id("i1")
        .meta(meta())
        .refresh(true)
        .send_json()
        .await
        .unwrap();
    assert_eq!(created.value, "10.0.0.5");
    // Kibana takes `refresh` as a string in bodies too.
    mock.take().route("POST", route, &[]).body(json!({
        "list_id": "scanners", "value": "10.0.0.5", "id": "i1", "meta": {"owner": "soc"},
        "refresh": "true"
    }));

    mock.json(item("i1", "10.0.0.5"));
    value_lists.get_item("i1").send_json().await.unwrap();
    mock.take().route("GET", route, &[("id", "i1")]).no_body();

    mock.json(json!([item("i1", "10.0.0.5")]));
    let found = value_lists
        .get_value("scanners", "10.0.0.5")
        .send_json()
        .await
        .unwrap();
    assert_eq!(found[0].id, "i1");
    let selected = [("list_id", "scanners"), ("value", "10.0.0.5")];
    mock.take().route("GET", route, &selected).no_body();

    mock.reply(404, r#"{"message": "does not exist", "status_code": 404}"#);
    let absent = value_lists
        .get_value("scanners", "10.9.9.9")
        .send_json()
        .await
        .optional()
        .unwrap();
    assert!(absent.is_none());
    mock.take();

    mock.json(item("i1", "10.0.0.6"));
    value_lists
        .patch_item("i1")
        .value("10.0.0.6")
        .revision("WzIsMV0=")
        .refresh(false)
        .send()
        .await
        .unwrap();
    mock.take().route("PATCH", route, &[]).body(json!({
        "id": "i1", "value": "10.0.0.6", "_version": "WzIsMV0=", "refresh": "false"
    }));

    // Kibana keeps a value that is left out.
    mock.json(item("i1", "10.0.0.6"));
    let meta = json!({"ticket": "SEC-1"}).as_object().unwrap().clone();
    value_lists
        .patch_item("i1")
        .meta(meta)
        .send()
        .await
        .unwrap();
    mock.take()
        .route("PATCH", route, &[])
        .body(json!({"id": "i1", "meta": {"ticket": "SEC-1"}}));

    // Kibana would skip the conflict check.
    for unchecked in [
        value_lists.patch_item("i1").revision("").into_request(),
        value_lists.patch("scanners").revision("").into_request(),
    ] {
        let error = unchecked.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);

    mock.json(item("i1", "10.0.0.6"));
    value_lists.delete_item("i1").send_json().await.unwrap();
    mock.take()
        .route("DELETE", route, &[("id", "i1")])
        .no_body();

    mock.json(json!([item("i1", "10.0.0.5")]));
    let deleted = value_lists
        .delete_value("scanners", "10.0.0.5")
        .refresh(true)
        .send_json()
        .await
        .unwrap();
    assert_eq!(deleted.len(), 1);
    mock.take()
        .route(
            "DELETE",
            route,
            &[
                ("list_id", "scanners"),
                ("value", "10.0.0.5"),
                ("refresh", "true"),
            ],
        )
        .no_body();

    for request in [
        value_lists.get_item("").into_request(),
        value_lists.get_value("", "x").into_request(),
        value_lists.delete_value("scanners", "").into_request(),
        value_lists.delete("").into_request(),
        value_lists.patch("").into_request(),
    ] {
        let error = request.send().await.unwrap_err();
        assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    }
    assert_eq!(mock.request_count(), 0);
}

#[tokio::test]
async fn later_pages_are_requested_with_the_cursor_of_the_page_before() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let value_lists = client.value_lists();
    let page = |page: u32, data: Value, cursor: &str| json!({"data": data, "page": page, "per_page": 1, "total": 3, "cursor": cursor});

    for (number, cursor) in [(1, "c1"), (2, "c2"), (3, "c3")] {
        mock.json(page(number, json!([item("i", "10.0.0.5")]), cursor));
    }
    let items: Vec<_> = value_lists
        .find_items("scanners")
        .per_page(1)
        .filter("ip: 10*")
        .sort_field("created_at")
        .sort_order(SortOrder::Asc)
        .items()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(items.len(), 3);
    for (number, cursor) in [("1", None), ("2", Some("c1")), ("3", Some("c2"))] {
        let mut query = vec![
            ("list_id", "scanners"),
            ("per_page", "1"),
            ("filter", "ip: 10*"),
            ("sort_field", "created_at"),
            ("sort_order", "asc"),
        ];
        // The cursor keeps the place it was first set in, before the new page number.
        query.extend(cursor.map(|cursor| ("cursor", cursor)));
        query.push(("page", number));
        mock.take()
            .route("GET", "/s/soc/api/lists/items/_find", &query)
            .no_body();
    }

    mock.json(
        json!({"data": [list("scanners")], "page": 1, "per_page": 20, "total": 1, "cursor": "c"}),
    );
    let pages: Vec<_> = value_lists.find().pages().try_collect().await.unwrap();
    assert_eq!(pages[0].data[0].id, "scanners");
    mock.take()
        .route("GET", "/s/soc/api/lists/_find", &[("page", "1")])
        .no_body();

    mock.json(page(1, json!([]), "c1"));
    let count = value_lists.find_items("scanners").count().await.unwrap();
    assert_eq!(count, 3);
    mock.take()
        .route(
            "GET",
            "/s/soc/api/lists/items/_find",
            &[("list_id", "scanners"), ("page", "1")],
        )
        .no_body();
}

#[tokio::test]
async fn values_are_imported_and_exported_as_lines() {
    let mock = Mock::start().await;
    let client = mock.soc();
    let value_lists = client.value_lists();
    let lines = "10.0.0.5\n10.0.0.6\n";

    mock.json(list("scanners"));
    value_lists
        .import_items("scanners", lines)
        .send_json()
        .await
        .unwrap();
    let request = mock.take();
    request.route(
        "POST",
        "/s/soc/api/lists/items/_import",
        &[("list_id", "scanners")],
    );
    assert_eq!(request.multipart_file("items.txt", "text/plain"), lines);

    mock.json(list("scanners.txt"));
    let created = value_lists
        .import_new_list("scanners.txt", "ip", lines)
        .send_json()
        .await
        .unwrap();
    assert_eq!(created.id, "scanners.txt");
    let request = mock.take();
    request.route("POST", "/s/soc/api/lists/items/_import", &[("type", "ip")]);
    assert_eq!(request.multipart_file("scanners.txt", "text/plain"), lines);

    // Kibana decodes the name, so `%20` would become a space and `100%` fails.
    mock.json(list("100% a%20b.txt"));
    value_lists
        .import_new_list("100% a%20b.txt", "ip", lines)
        .send()
        .await
        .unwrap();
    mock.take()
        .multipart_file("100%25 a%2520b.txt", "text/plain");

    mock.reply(200, lines);
    let exported = value_lists
        .export_items("scanners")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(exported, lines);
    mock.take()
        .route(
            "POST",
            "/s/soc/api/lists/items/_export",
            &[("list_id", "scanners")],
        )
        .no_body();
}
