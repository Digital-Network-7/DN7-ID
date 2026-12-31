//! Page numbers stay available to ordinary pagers. Scrolling views continue
//! from the last *returned* sort key, independent of changes before that key.
use crate::{Json, Result, State, Value, bad, json};
use chrono::{DateTime, Utc};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

pub(super) type NumberKey = (DateTime<Utc>, i64);
pub(super) type JobKey = (DateTime<Utc>, Uuid);
pub(super) type AppealKey = (bool, bool, DateTime<Utc>, Uuid);

#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub(super) struct List {
    pub q: String,
    page: u32,
    pub view: String,
    page_size: u32,
    cursor: String,
}

const DEFAULT_SIZE: u32 = 30;

impl List {
    pub fn offset(&self) -> i64 {
        i64::from(self.page.saturating_sub(1)) * i64::from(DEFAULT_SIZE)
    }

    pub fn scroll<'a, K: DeserializeOwned>(
        &self,
        state: &'a State,
        viewer: i64,
        list: &str,
    ) -> Result<Scroll<'a, K>> {
        let size = if self.page_size == 20 {
            20
        } else {
            DEFAULT_SIZE
        };
        Scroll::new(
            state,
            self.page,
            size,
            &self.cursor,
            (viewer, list, &self.view, &self.q),
        )
    }
}

pub(super) fn page(mut rows: Vec<Value>, params: &List) -> Json<Value> {
    let more = rows.len() > DEFAULT_SIZE as usize;
    rows.truncate(DEFAULT_SIZE as usize);
    Json(json!({"items":rows,"page":params.page.max(1),"more":more}))
}

pub(super) struct Scroll<'a, K> {
    state: &'a State,
    page: u32,
    size: u32,
    context: Option<String>,
    pub after: Option<K>,
}

impl<'a, K> Scroll<'a, K> {
    pub fn new(
        state: &'a State,
        page: u32,
        size: u32,
        cursor: &str,
        filters: impl Serialize,
    ) -> Result<Self>
    where
        K: DeserializeOwned,
    {
        // Bind the position to the viewer, list and filters. The global audit
        // sequence is private, even when several rows have identical timestamps.
        // Clients using ordinary page numbers keep the original response shape.
        let context = if cursor.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&("scroll.v1", size, filters))?)
        };
        let invalid = || bad("数据格式有误");
        let after = match &context {
            None => None,
            Some(_) if cursor == "start" && page <= 1 => None,
            Some(_) if cursor.len() > 256 => return Err(invalid()),
            Some(scope) => {
                let key = state.open(scope, cursor).map_err(|_| invalid())?;
                Some(serde_json::from_slice(&key)?)
            }
        };
        Ok(Self {
            state,
            page: page.max(1),
            size,
            context,
            after,
        })
    }

    pub fn offset(&self) -> i64 {
        if self.after.is_some() {
            0
        } else {
            i64::from(self.page - 1) * i64::from(self.size)
        }
    }

    pub fn limit(&self) -> i64 {
        i64::from(self.size) + 1
    }

    pub fn response(&self, mut rows: Vec<(Value, K)>) -> Result<Json<Value>>
    where
        K: Serialize,
    {
        let more = rows.len() > self.size as usize;
        rows.truncate(self.size as usize);
        let mut result = json!({"page":self.page,"more":more});
        if more && let (Some(scope), Some((_, key))) = (&self.context, rows.last()) {
            result["next_cursor"] = json!(self.state.seal(scope, &serde_json::to_vec(key)?)?);
        }
        result["items"] = Value::Array(rows.into_iter().map(|(item, _)| item).collect());
        Ok(Json(result))
    }
}
