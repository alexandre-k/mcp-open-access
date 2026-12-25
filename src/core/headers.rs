//! Case-insensitive, multi-value HTTP header map.
//!
//! Unlike a plain `HashMap<String, String>`, this preserves multiple values for
//! the same header name (in particular multiple `WWW-Authenticate` headers).

use std::collections::BTreeMap;

/// Case-insensitive multi-value HTTP header map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderMap {
    entries: BTreeMap<String, Vec<String>>,
}

impl HeaderMap {
    /// Creates an empty `HeaderMap`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a header, replacing any existing values for `name`.
    pub fn insert(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().to_ascii_lowercase();
        self.entries.insert(key, vec![value.into()]);
    }

    /// Appends a header value without overwriting existing values for `name`.
    pub fn append(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().to_ascii_lowercase();
        self.entries.entry(key).or_default().push(value.into());
    }

    /// Returns the first value for `name`, if any.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .get(&name.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    /// Returns all values for `name` in insertion order.
    #[must_use]
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.entries
            .get(&name.to_ascii_lowercase())
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Returns `true` if `name` is present with at least one value.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.entries
            .get(&name.to_ascii_lowercase())
            .is_some_and(|v| !v.is_empty())
    }

    /// Removes all values for `name`.
    pub fn remove(&mut self, name: &str) -> Option<Vec<String>> {
        self.entries.remove(&name.to_ascii_lowercase())
    }

    /// Iterates over `(lowercase_name, value)` pairs, yielding one item per value.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .flat_map(|(k, vals)| vals.iter().map(move |v| (k.as_str(), v.as_str())))
    }

    /// Converts into `http::HeaderMap`, preserving multi-value headers.
    pub fn to_http_headers(&self) -> Result<http::HeaderMap, crate::core::CoreError> {
        let mut out = http::HeaderMap::new();
        for (k, v) in self.iter() {
            let name = http::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| crate::core::CoreError::InvalidHeader(e.to_string()))?;
            let val = http::header::HeaderValue::from_str(v)
                .map_err(|e| crate::core::CoreError::InvalidHeader(e.to_string()))?;
            out.append(name, val);
        }
        Ok(out)
    }

    /// Builds from an `http::HeaderMap`, preserving multi-value headers.
    #[must_use]
    pub fn from_http_headers(headers: &http::HeaderMap) -> Self {
        let mut map = Self::new();
        for (k, v) in headers {
            if let Ok(s) = v.to_str() {
                map.append(k.as_str(), s.to_string());
            }
        }
        map
    }
}

impl From<&http::HeaderMap> for HeaderMap {
    fn from(headers: &http::HeaderMap) -> Self {
        Self::from_http_headers(headers)
    }
}

impl From<http::HeaderMap> for HeaderMap {
    fn from(headers: http::HeaderMap) -> Self {
        Self::from_http_headers(&headers)
    }
}
