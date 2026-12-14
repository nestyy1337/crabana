//! Kibana space administration. Space routes are global even on a scoped client.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{Kibana, Scope, http::Method, request::endpoint};

/// Space settings for administration. Selecting a client space with
/// [`Kibana::space`] does not create or change these settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Space {
    pub id: String,
    pub name: String,
    /// `None` is left out of requests, which keeps the stored description on
    /// [`Spaces::update`]. An empty string clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, rename = "disabledFeatures")]
    pub disabled_features: Vec<String>,
    /// Avatar color, for example `#36A2EF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initials: Option<String>,
    /// Fields such as `solution`, kept for round trips.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Space {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: None,
            disabled_features: Vec::new(),
            color: None,
            initials: None,
            extra: Map::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Spaces<'a>(pub(crate) &'a Kibana);

impl<'a> Spaces<'a> {
    pub fn list(&self) -> ListSpaces<'a> {
        ListSpaces(
            self.0
                .request(Method::GET, Scope::Global, &["api", "spaces", "space"]),
        )
    }

    pub fn get(&self, id: &str) -> GetSpace<'a> {
        GetSpace(
            self.0
                .request(Method::GET, Scope::Global, &["api", "spaces", "space", id]),
        )
    }

    /// Creates a space from a [`Space`] or any JSON object with `id` and `name`.
    pub fn create<B: Serialize + ?Sized>(&self, space: &B) -> CreateSpace<'a> {
        CreateSpace(
            self.0
                .request(Method::POST, Scope::Global, &["api", "spaces", "space"])
                .json(space),
        )
    }

    /// Updates the space. The JSON object body must contain a string `id`
    /// matching the path argument. Missing, non-string or conflicting IDs fail
    /// with [`crate::Error::InvalidRequest`] before HTTP.
    ///
    /// Despite the PUT, Kibana merges: a field left out of the body keeps its
    /// stored value, so a [`Space`] whose `description` is `None` does not
    /// clear it. Send `Some(String::new())` to clear the description; Kibana
    /// rejects `null`. The response echoes the request rather than the stored
    /// space, so read it back with [`Self::get`] when that matters.
    pub fn update<B: Serialize + ?Sized>(&self, id: &str, space: &B) -> UpdateSpace<'a> {
        UpdateSpace(
            self.0
                .request(Method::PUT, Scope::Global, &["api", "spaces", "space", id])
                .json(space)
                .check_body_id(id, true),
        )
    }

    /// Deletes the space and every saved object inside it.
    /// Detection alerts live in Elasticsearch, not saved objects. Reusing the
    /// same space ID can expose the previous space's alerts.
    pub fn delete(&self, id: &str) -> DeleteSpace<'a> {
        DeleteSpace(self.0.request(
            Method::DELETE,
            Scope::Global,
            &["api", "spaces", "space", id],
        ))
    }
}

endpoint! {
    /// `GET /api/spaces/space`
    ListSpaces => Vec<Space>
}

endpoint! {
    /// `GET /api/spaces/space/{id}`
    GetSpace => Space
}

endpoint! {
    /// `POST /api/spaces/space`
    CreateSpace => Space
}

endpoint! {
    /// `PUT /api/spaces/space/{id}`
    UpdateSpace => Space
}

endpoint! {
    /// `DELETE /api/spaces/space/{id}`
    DeleteSpace => Empty
}
