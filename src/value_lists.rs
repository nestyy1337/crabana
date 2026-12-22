//! Value lists: sets of values, such as addresses or hashes, that exception
//! items refer to with [`Entry::List`](crate::exceptions::Entry::List). Kibana
//! rejects an item that mixes such entries with entries of other types.
//!
//! Not every rule can use every list. Threshold, EQL, ES|QL and new terms rules,
//! and query rules with alert suppression, skip an exception, with a warning on
//! the rule, in these cases:
//!
//! - The list's type is not `ip`, `ip_range` or `keyword`.
//! - It has more than 65,536 items.
//! - It is an `ip_range` list with more than 200 ranges written as `a-b`. Ranges
//!   in CIDR notation do not count.
//!
//! A space stores its lists in data streams that do not exist at first. Until
//! they do, creating or importing a list fails with HTTP 400; see
//! [`ValueLists::create_index`].
//!
//! Kibana finds a later page of lists or items through a cursor from the page
//! before it. Given only a page number, it can fail or return the wrong items
//! when the space has several lists. The `find` builders therefore have no page
//! setter. Use their `pages()` and `items()`, which pass the cursor along and are
//! not limited to 10,000 results, or [`ValueLists::export_items`] for only the
//! values.
//!
//! Some Kibana versions, such as 9.0 and 9.1, let a list carry a `serializer`
//! and a `deserializer`, which change values when they are stored and read. They
//! show up in [`ValueList::extra`]. On such a list an item's value is not what is
//! stored, so two calls can go wrong:
//!
//! - [`ValueLists::patch_item`] converts the value once more even if only the
//!   metadata changes. `eu.example.com` can become `example.com`.
//! - [`ValueLists::delete_value`] can delete another item than the one it
//!   returns. Use [`ValueLists::delete_item`].
//!
//! ```no_run
//! use crabana::{
//!     exceptions::{Entry, NewItem, NewList, Operator},
//!     value_lists::NewValueList,
//! };
//!
//! # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
//! let lists = client.value_lists();
//! let scanners = lists
//!     .create(&NewValueList::new("Scanners", "Approved scanners", "ip").id("scanners"))
//!     .send_json()
//!     .await?;
//! lists.import_items(&scanners.id, "10.0.0.5\n10.0.0.6\n").send().await?;
//!
//! let exceptions = client.exceptions();
//! let list = exceptions
//!     .create_list(&NewList::detection("Allowed", "Approved sources"))
//!     .send_json()
//!     .await?;
//! let entry = Entry::List {
//!     field: "source.ip".into(),
//!     operator: Operator::Included,
//!     list: scanners.reference(),
//! };
//! exceptions.create_item(&NewItem::new(&list, "Scanners", vec![entry])).send().await?;
//! # Ok(())
//! # }
//! ```
use futures_util::future::BoxFuture;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    Kibana, Result, Scope, SortOrder,
    exceptions::ValueListReference,
    http::Method,
    pagination::{Page, Paged, paginated},
    request::endpoint,
};

/// Characters that would not survive Kibana's decoding of an import's file name,
/// or its search for the quotes around it.
const FILE_NAME: &AsciiSet = &CONTROLS.add(b'%').add(b'"').add(b'\\');

/// A value list, without its items.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ValueList {
    pub id: String,
    pub name: String,
    pub description: String,
    /// The Elasticsearch type of the values, such as `ip` or `keyword`.
    #[serde(rename = "type")]
    pub list_type: String,
    /// A counter that Kibana increments on each change.
    pub version: u64,
    /// Opaque concurrency token for [`PatchValueList::revision`].
    #[serde(rename = "_version", default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ValueList {
    /// This list as an exception entry refers to it.
    pub fn reference(&self) -> ValueListReference {
        ValueListReference::new(&self.id, &self.list_type)
    }
}

/// A list definition for [`ValueLists::create`].
#[derive(Clone, Debug, Serialize)]
pub struct NewValueList {
    name: String,
    description: String,
    #[serde(rename = "type")]
    list_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    meta: Option<Map<String, Value>>,
}

impl NewValueList {
    /// `list_type` is the Elasticsearch type of the values and cannot be
    /// changed later. Kibana's own forms offer `ip`, `ip_range`, `keyword` and
    /// `text`.
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        list_type: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            list_type: list_type.into(),
            id: None,
            meta: None,
        }
    }

    /// The ID exception entries refer to, generated by Kibana when omitted.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = Some(meta);
        self
    }
}

/// One value in a list.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ValueListItem {
    pub id: String,
    pub list_id: String,
    pub value: String,
    #[serde(rename = "type")]
    pub list_type: String,
    /// Opaque concurrency token for [`PatchValueListItem::revision`]. Kibana
    /// leaves it out of the items that [`ValueLists::get_value`] returns, so
    /// read the item with [`ValueLists::get_item`] before changing it.
    #[serde(rename = "_version", default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ValueListPage<T> {
    pub data: Vec<T>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
    /// Where this page ended, as Kibana needs it for the next one.
    pub cursor: String,
}

impl<T> Page for ValueListPage<T> {
    type Item = T;

    fn total(&self) -> u64 {
        self.total
    }

    fn number(&self) -> Option<u32> {
        Some(self.page)
    }

    fn items(&self) -> &[T] {
        &self.data
    }

    fn into_items(self) -> Vec<T> {
        self.data
    }
}

/// The space's data streams for value lists, from [`ValueLists::index_status`].
/// Kibana answers HTTP 404 unless both exist.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ValueListIndex {
    pub list_index: bool,
    pub list_item_index: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ValueLists<'a>(pub(crate) &'a Kibana);

impl<'a> ValueLists<'a> {
    /// Creates the space's data streams for value lists. Safe to repeat.
    ///
    /// Elastic deprecated this route. The Security app now creates the streams
    /// when someone opens it, through a route that Kibana 9.3 and older lack.
    pub fn create_index(&self) -> CreateValueListIndex<'a> {
        CreateValueListIndex(
            self.0
                .request(Method::POST, Scope::Space, &["api", "lists", "index"]),
        )
    }

    /// Fails with HTTP 404 unless both data streams exist.
    pub fn index_status(&self) -> ValueListIndexStatus<'a> {
        ValueListIndexStatus(
            self.0
                .request(Method::GET, Scope::Space, &["api", "lists", "index"]),
        )
    }

    /// Creates an empty list from a [`NewValueList`] or equivalent JSON.
    pub fn create<B: Serialize + ?Sized>(&self, list: &B) -> CreateValueList<'a> {
        CreateValueList(
            self.0
                .request(Method::POST, Scope::Space, &["api", "lists"])
                .json(list),
        )
    }

    pub fn get(&self, id: &str) -> GetValueList<'a> {
        GetValueList(
            self.0
                .request(Method::GET, Scope::Space, &["api", "lists"])
                .selector(("id", id)),
        )
    }

    /// Changes only the fields set on the returned builder. Kibana's PUT route,
    /// which resets omitted fields, has no builder.
    pub fn patch(&self, id: &str) -> PatchValueList<'a> {
        PatchValueList(
            self.0
                .request(Method::PATCH, Scope::Space, &["api", "lists"])
                .nonempty("id", id)
                .field("id", id),
        )
    }

    /// Deletes a list and its items. If exception items refer to it, Kibana
    /// answers HTTP 409 and deletes nothing, unless
    /// [`delete_references`](DeleteValueList::delete_references) or
    /// [`ignore_references`](DeleteValueList::ignore_references) is set.
    ///
    /// Kibana deletes only the items a search can see. An item that was just
    /// created with [`refresh(false)`](CreateValueListItem::refresh), or that an
    /// import has yet to write, stays behind without a list. A new list with the
    /// same ID then contains it. Wait until such writes are visible, as shown
    /// for [`Self::import_items`], before deleting the list.
    pub fn delete(&self, id: &str) -> DeleteValueList<'a> {
        DeleteValueList(
            self.0
                .request(Method::DELETE, Scope::Space, &["api", "lists"])
                .selector(("id", id)),
        )
    }

    pub fn find(&self) -> FindValueLists<'a> {
        FindValueLists(
            self.0
                .request(Method::GET, Scope::Space, &["api", "lists", "_find"]),
        )
    }

    /// Adds one value. Kibana does not reject a value the list already has.
    /// For many values, use [`Self::import_items`].
    ///
    /// Kibana stores the value without surrounding spaces and only up to its
    /// first line break. The answer still repeats it as it was sent.
    pub fn create_item(&self, list_id: &str, value: &str) -> CreateValueListItem<'a> {
        CreateValueListItem(
            self.0
                .request(Method::POST, Scope::Space, &["api", "lists", "items"])
                .nonempty("list_id", list_id)
                .field("list_id", list_id)
                .field("value", value),
        )
    }

    pub fn get_item(&self, id: &str) -> GetValueListItem<'a> {
        GetValueListItem(
            self.0
                .request(Method::GET, Scope::Space, &["api", "lists", "items"])
                .selector(("id", id)),
        )
    }

    /// The items matching one value, up to 10,000. What matches depends on the
    /// list's type:
    ///
    /// - In an `ip_range` list, an address matches the ranges that contain it.
    ///   A range is not accepted as the value.
    /// - In an `ip` list, a range in CIDR notation matches every address in it.
    /// - In a `text` list, words match: `web` also finds `web server`.
    ///
    /// Kibana answers HTTP 404 for no match, but also for a list that does not
    /// exist in the space. A mistyped list ID therefore looks like a value that
    /// is not listed; check the list with [`Self::get`] when that matters.
    ///
    /// ```no_run
    /// use crabana::ResultExt;
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let lists = client.value_lists();
    /// let known = lists.get_value("scanners", "10.0.0.5").send_json().await.optional()?.is_some();
    /// # let _ = known;
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_value(&self, list_id: &str, value: &str) -> GetListValue<'a> {
        GetListValue(
            self.0
                .request(Method::GET, Scope::Space, &["api", "lists", "items"])
                .selector(("list_id", list_id))
                .selector(("value", value)),
        )
    }

    /// Changes only the fields set on the returned builder, except on a list with
    /// a custom format; see the [module documentation](self).
    pub fn patch_item(&self, id: &str) -> PatchValueListItem<'a> {
        PatchValueListItem(
            self.0
                .request(Method::PATCH, Scope::Space, &["api", "lists", "items"])
                .nonempty("id", id)
                .field("id", id),
        )
    }

    pub fn delete_item(&self, id: &str) -> DeleteValueListItem<'a> {
        DeleteValueListItem(
            self.0
                .request(Method::DELETE, Scope::Space, &["api", "lists", "items"])
                .selector(("id", id)),
        )
    }

    /// Deletes the items matching one value and returns them, up to 10,000. No
    /// match is HTTP 404, and so is an unknown list. With more matches than that,
    /// some can remain.
    ///
    /// Items match as for [`Self::get_value`], so this can delete more than one
    /// value: `web` also deletes `web server` from a `text` list, and
    /// `10.0.0.0/24` every address of that network from an `ip` list. On an
    /// `ip_range` list Kibana fails with HTTP 400. To delete exactly one item,
    /// find it first and use [`Self::delete_item`]. Do so as well on a list with a
    /// custom format; see the [module documentation](self).
    pub fn delete_value(&self, list_id: &str, value: &str) -> DeleteListValue<'a> {
        DeleteListValue(
            self.0
                .request(Method::DELETE, Scope::Space, &["api", "lists", "items"])
                .selector(("list_id", list_id))
                .selector(("value", value)),
        )
    }

    pub fn find_items(&self, list_id: &str) -> FindValueListItems<'a> {
        FindValueListItems(
            self.0
                .request(
                    Method::GET,
                    Scope::Space,
                    &["api", "lists", "items", "_find"],
                )
                .selector(("list_id", list_id)),
        )
    }

    /// Adds values to an existing list, one per line. Kibana accepts up to 9 MB
    /// unless configured otherwise. The response is the list, not the items. An
    /// unknown list is HTTP 409, not 404.
    ///
    /// Kibana answers when it has read the file and writes the items afterwards,
    /// so a search or export right after an import can miss some or all of them.
    /// It reports neither lines that do not fit the list's type nor items it
    /// failed to write, and drops some repeated lines. When that matters, import
    /// distinct values and wait for the list to grow by their number. This works
    /// only while nothing else changes the list:
    ///
    /// ```no_run
    /// use crabana::poll::{self, PollOptions};
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let lists = client.value_lists();
    /// let before = lists.find_items("scanners").count().await?;
    /// lists.import_items("scanners", "10.0.0.5\n10.0.0.6\n").send().await?;
    ///
    /// let count = || async { Ok(Some(lists.find_items("scanners").count().await?)) };
    /// let grown = |count: &u64| *count >= before + 2;
    /// let imported = poll::wait(PollOptions::default(), count, grown).await?;
    /// assert!(imported.finished().is_some(), "some lines were not imported");
    /// # Ok(())
    /// # }
    /// ```
    pub fn import_items(&self, list_id: &str, lines: impl Into<Vec<u8>>) -> ImportValueList<'a> {
        ImportValueList(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "lists", "items", "_import"],
                )
                .selector(("list_id", list_id))
                .file("items.txt", "text/plain", lines.into()),
        )
    }

    /// Like [`Self::import_items`], for a list that does not exist yet. Its ID
    /// and name are both `file_name`, which must end in `.txt` or `.csv`.
    ///
    /// If the list does exist, Kibana adds the values to it without checking
    /// that `list_type` is its type, and lookups do not find values of another
    /// type. Use [`Self::import_items`] for a list you know.
    pub fn import_new_list(
        &self,
        file_name: &str,
        list_type: &str,
        lines: impl Into<Vec<u8>>,
    ) -> ImportValueList<'a> {
        ImportValueList(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "lists", "items", "_import"],
                )
                .selector(("type", list_type))
                // Kibana percent-decodes the name before using it as the ID.
                .file(
                    &utf8_percent_encode(file_name, FILE_NAME).to_string(),
                    "text/plain",
                    lines.into(),
                ),
        )
    }

    /// Exports the values, one per line, in the form [`Self::import_items`]
    /// reads. An unknown list is HTTP 400, not 404.
    pub fn export_items(&self, list_id: &str) -> ExportValueList<'a> {
        ExportValueList(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "lists", "items", "_export"],
                )
                .selector(("list_id", list_id)),
        )
    }
}

endpoint! {
    /// `POST /api/lists/index`
    CreateValueListIndex => Value
}

endpoint! {
    /// `GET /api/lists/index`
    ValueListIndexStatus => ValueListIndex
}

endpoint! {
    /// `POST /api/lists`
    CreateValueList => ValueList
}

endpoint! {
    /// `GET /api/lists`
    GetValueList => ValueList
}

endpoint! {
    /// `PATCH /api/lists`
    PatchValueList => ValueList
}

impl PatchValueList<'_> {
    pub fn name(self, name: &str) -> Self {
        Self(self.0.field("name", name))
    }

    pub fn description(self, description: &str) -> Self {
        Self(self.0.field("description", description))
    }

    pub fn meta(self, meta: Map<String, Value>) -> Self {
        Self(self.0.field("meta", meta))
    }

    /// Fails with HTTP 409 if the list changed since [`ValueList::revision`] was
    /// read. Kibana skips this check for an empty token, so an empty one fails
    /// before HTTP.
    pub fn revision(self, revision: &str) -> Self {
        Self(
            self.0
                .nonempty("_version", revision)
                .field("_version", revision),
        )
    }
}

endpoint! {
    /// `DELETE /api/lists`
    DeleteValueList => ValueList
}

impl DeleteValueList<'_> {
    /// Also removes the entries that refer to the list from exception items,
    /// and deletes items left without entries. An item's entries are combined
    /// with AND, so one that keeps entries for other lists matches more than
    /// before.
    ///
    /// This includes exception items shared by all spaces, even if the list they
    /// mean is one with the same ID in another space. Kibana changes the items
    /// before it looks for the list, so it does so even when it then answers
    /// HTTP 404. Check that the list exists with [`ValueLists::get`] first.
    pub fn delete_references(self, delete: bool) -> Self {
        Self(self.0.param("deleteReferences", delete))
    }

    /// Deletes the list without looking for references. Exception items keep
    /// referring to it.
    pub fn ignore_references(self, ignore: bool) -> Self {
        Self(self.0.param("ignoreReferences", ignore))
    }
}

endpoint! {
    /// `GET /api/lists/_find`
    FindValueLists => ValueListPage<ValueList>
}

endpoint! {
    /// `POST /api/lists/items`
    CreateValueListItem => ValueListItem
}

impl CreateValueListItem<'_> {
    /// The item's ID, generated by Kibana when omitted.
    pub fn id(self, id: &str) -> Self {
        Self(self.0.field("id", id))
    }

    pub fn meta(self, meta: Map<String, Value>) -> Self {
        Self(self.0.field("meta", meta))
    }

    /// Without this, Kibana answers once searches can see the item, which can
    /// take a second. `true` makes that immediate at a cost to the cluster, and
    /// `false` answers without waiting. Deleting the list before searches see
    /// the item leaves the item behind; see [`ValueLists::delete`].
    pub fn refresh(self, refresh: bool) -> Self {
        Self(self.0.field("refresh", refresh.to_string()))
    }
}

endpoint! {
    /// `GET /api/lists/items?id={id}`
    GetValueListItem => ValueListItem
}

endpoint! {
    /// `GET /api/lists/items?list_id={list_id}&value={value}`
    GetListValue => Vec<ValueListItem>
}

endpoint! {
    /// `PATCH /api/lists/items`
    PatchValueListItem => ValueListItem
}

impl PatchValueListItem<'_> {
    pub fn value(self, value: &str) -> Self {
        Self(self.0.field("value", value))
    }

    pub fn meta(self, meta: Map<String, Value>) -> Self {
        Self(self.0.field("meta", meta))
    }

    /// Fails with HTTP 409 if the item changed since [`ValueListItem::revision`]
    /// was read. Kibana skips this check for an empty token, so an empty one
    /// fails before HTTP.
    pub fn revision(self, revision: &str) -> Self {
        Self(
            self.0
                .nonempty("_version", revision)
                .field("_version", revision),
        )
    }

    /// Makes searches see the change at once. Kibana waits at least a second
    /// before it answers, whether this is set or not.
    pub fn refresh(self, refresh: bool) -> Self {
        Self(self.0.field("refresh", refresh.to_string()))
    }
}

endpoint! {
    /// `DELETE /api/lists/items?id={id}`
    DeleteValueListItem => ValueListItem
}

endpoint! {
    /// `DELETE /api/lists/items?list_id={list_id}&value={value}`
    DeleteListValue => Vec<ValueListItem>
}

endpoint! {
    /// `GET /api/lists/items/_find`
    FindValueListItems => ValueListPage<ValueListItem>
}

endpoint! {
    /// `POST /api/lists/items/_import`
    ImportValueList => ValueList
}

endpoint! {
    /// `POST /api/lists/items/_export`
    ExportValueList => Raw
}

macro_rules! refresh_param {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// Makes searches see the change at once. When an item is deleted by
            /// ID, Kibana waits at least a second before it answers either way.
            pub fn refresh(self, refresh: bool) -> Self {
                Self(self.0.param("refresh", refresh))
            }
        }
    )*};
}

refresh_param!(DeleteValueListItem, DeleteListValue);

macro_rules! find_builders {
    ($($name:ident => $item:ty),*) => {$(
        impl $name<'_> {
            pub fn per_page(self, per_page: u32) -> Self {
                Self(self.0.positive_param("per_page", per_page))
            }

            /// A KQL filter over the list or item fields. Kibana stores an
            /// item's value in a field named after the list's type, so use
            /// `keyword: web*` or `ip: "10.0.0.5"`. A filter on `value` matches
            /// nothing.
            pub fn filter(self, filter: &str) -> Self {
                Self(self.0.param("filter", filter))
            }

            /// Sort by a name or date, such as `name` for lists or `created_at`.
            /// `value` sorts the items of `ip` and `keyword` lists. Kibana fails
            /// with HTTP 400 for the values of `ip_range` and `text` lists, and
            /// on the second page for numbers such as `version`.
            pub fn sort_field(self, field: &str) -> Self {
                Self(self.0.param("sort_field", field))
            }

            pub fn sort_order(self, order: SortOrder) -> Self {
                Self(self.0.param("sort_order", order.as_str()))
            }

            /// How many lists or items match, in one request.
            pub async fn count(self) -> Result<u64> {
                Ok(self.fetch(1).await?.total)
            }
        }

        impl<'a> Paged<'a> for $name<'a> {
            type Page = ValueListPage<$item>;

            fn fetch(self, page: u32) -> BoxFuture<'a, Result<Self::Page>> {
                Box::pin(async move { Self(self.0.param("page", page)).send_json().await })
            }

            fn after(self, previous: &Self::Page) -> Self {
                Self(self.0.param("cursor", &previous.cursor))
            }
        }

        paginated!(@streams $name => ValueListPage<$item>);
    )*};
}

find_builders!(FindValueLists => ValueList, FindValueListItems => ValueListItem);
