//! Pluggable storage for OAuth 2.1 registered clients and grants.

use crate::BoxFuture;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq)]
pub struct Client {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub secret_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub client_id: String,
    pub subject: String,
    pub generation: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GrantInfo {
    pub id: String,
    pub name: String,
    pub created: i64,
    pub used: i64,
}

/// Persistent backing store for [`super::Server`].
pub trait Store: Send + Sync {
    fn client_add<'a>(
        &'a self,
        id: &'a str,
        name: &'a str,
        redirect_uris: &'a Value,
        secret_hash: Option<&'a str>,
        now: i64,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn client<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Client>, String>>;
    fn prune<'a>(&'a self, now: i64) -> BoxFuture<'a, Result<(), String>>;
    fn grant_add<'a>(&'a self, id: &'a str, client_id: &'a str, subject: &'a str, now: i64, expires: i64) -> BoxFuture<'a, Result<(), String>>;
    fn grant<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, Result<Option<Grant>, String>>;
    fn grant_turn<'a>(&'a self, id: &'a str, generation: i32, now: i64, expires: i64) -> BoxFuture<'a, Result<bool, String>>;
    fn grant_delete<'a>(&'a self, id: &'a str, subject: Option<&'a str>) -> BoxFuture<'a, Result<bool, String>>;
    fn grants_of<'a>(&'a self, subject: &'a str, now: i64) -> BoxFuture<'a, Result<Vec<GrantInfo>, String>>;
}

#[derive(Default)]
struct State {
    clients: HashMap<String, (Client, i64)>,
    grants: HashMap<String, GrantRow>,
}

struct GrantRow {
    client_id: String,
    subject: String,
    generation: i32,
    created: i64,
    used: i64,
    expires: i64,
}

/// In-memory [`Store`] for tests and single-process servers.
#[derive(Default)]
pub struct MemoryStore(Mutex<State>);

impl MemoryStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Store for MemoryStore {
    fn client_add<'a>(
        &'a self,
        id: &'a str,
        name: &'a str,
        redirect_uris: &'a Value,
        secret_hash: Option<&'a str>,
        now: i64,
    ) -> BoxFuture<'a, Result<(), String>> {
        let uris = redirect_uris.as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)).collect();
        self.lock().clients.insert(id.into(), (Client { name: name.into(), redirect_uris: uris, secret_hash: secret_hash.map(String::from) }, now));
        Box::pin(async { Ok(()) })
    }

    fn client<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Client>, String>> {
        let c = self.lock().clients.get(id).map(|(c, _)| c.clone());
        Box::pin(async move { Ok(c) })
    }

    fn prune<'a>(&'a self, now: i64) -> BoxFuture<'a, Result<(), String>> {
        let mut s = self.lock();
        s.grants.retain(|_, g| g.expires >= now);
        let active_clients: std::collections::HashSet<String> = s.grants.values().map(|g| g.client_id.clone()).collect();
        s.clients.retain(|id, (_, created)| *created >= now - 30 * 86_400 || active_clients.contains(id));
        Box::pin(async { Ok(()) })
    }

    fn grant_add<'a>(&'a self, id: &'a str, client_id: &'a str, subject: &'a str, now: i64, expires: i64) -> BoxFuture<'a, Result<(), String>> {
        self.lock().grants.insert(
            id.into(),
            GrantRow { client_id: client_id.into(), subject: subject.into(), generation: 0, created: now, used: now, expires },
        );
        Box::pin(async { Ok(()) })
    }

    fn grant<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, Result<Option<Grant>, String>> {
        let g = self
            .lock()
            .grants
            .get(id)
            .filter(|g| g.expires > now)
            .map(|g| Grant { client_id: g.client_id.clone(), subject: g.subject.clone(), generation: g.generation });
        Box::pin(async move { Ok(g) })
    }

    fn grant_turn<'a>(&'a self, id: &'a str, generation: i32, now: i64, expires: i64) -> BoxFuture<'a, Result<bool, String>> {
        let ok = match self.lock().grants.get_mut(id) {
            Some(g) if g.generation == generation && g.expires > now => {
                g.generation += 1;
                g.used = now;
                g.expires = expires;
                true
            }
            _ => false,
        };
        Box::pin(async move { Ok(ok) })
    }

    fn grant_delete<'a>(&'a self, id: &'a str, subject: Option<&'a str>) -> BoxFuture<'a, Result<bool, String>> {
        let mut s = self.lock();
        let remove = s.grants.get(id).is_some_and(|g| subject.is_none_or(|sub| g.subject == sub));
        if remove {
            s.grants.remove(id);
        }
        Box::pin(async move { Ok(remove) })
    }

    fn grants_of<'a>(&'a self, subject: &'a str, now: i64) -> BoxFuture<'a, Result<Vec<GrantInfo>, String>> {
        let s = self.lock();
        let mut out: Vec<GrantInfo> = s
            .grants
            .iter()
            .filter(|(_, g)| g.subject == subject && g.expires > now)
            .map(|(id, g)| GrantInfo {
                id: id.clone(),
                name: s.clients.get(&g.client_id).map(|(c, _)| c.name.clone()).unwrap_or_default(),
                created: g.created,
                used: g.used,
            })
            .collect();
        out.sort_by_key(|g| g.created);
        Box::pin(async move { Ok(out) })
    }
}
