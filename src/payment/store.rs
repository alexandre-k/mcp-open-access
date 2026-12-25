//! Where charges are kept.

use super::{Charge, lock};
use crate::BoxFuture;
use std::collections::HashMap;
use std::sync::Mutex;

/// Where what was asked, what was paid and what is left of it are kept.
///
/// [`MemoryStore`] is enough for one server and for tests: a restart forgets what
/// agents paid for. Keep charges in your database for anything real. Two methods have
/// to be atomic there, or one payment counts twice: [`paid`](Store::paid) and
/// [`take`](Store::take).
///
/// An `Err` is for the log. Times are in seconds since 1970.
pub trait Store: Send + Sync {
    /// Keep a new charge, unpaid.
    fn add<'a>(&'a self, charge: &'a Charge, now: i64) -> BoxFuture<'a, Result<(), String>>;
    /// The charge with this payment hash.
    fn get<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<Option<Charge>, String>>;
    /// A caller's unpaid charges for this item, newest first: a few are enough.
    fn unpaid<'a>(&'a self, caller: &'a str, item: &'a str) -> BoxFuture<'a, Result<Vec<Charge>, String>>;
    /// Mark a charge paid, its uses good until `until`. False when it already was.
    fn paid<'a>(&'a self, hash: &'a str, now: i64, until: i64) -> BoxFuture<'a, Result<bool, String>>;
    /// Take one use of a paid charge for this item that is still good: the one `named`,
    /// whoever paid it, or else one of this caller's. Returns its payment hash.
    fn take<'a>(&'a self, caller: &'a str, item: &'a str, named: Option<&'a str>, now: i64) -> BoxFuture<'a, Result<Option<String>, String>>;
    /// Give one use back, after a call that failed.
    fn give_back<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<(), String>>;
}

/// Charges in memory, forgotten on a restart.
#[derive(Debug, Default)]
pub struct MemoryStore(Mutex<HashMap<String, Kept>>);

#[derive(Debug)]
struct Kept {
    charge: Charge,
    created: i64,
    until: i64,
}

/// An unpaid charge is forgotten after a week.
const UNPAID: i64 = 7 * 86_400;

impl Store for MemoryStore {
    fn add<'a>(&'a self, charge: &'a Charge, now: i64) -> BoxFuture<'a, Result<(), String>> {
        let mut all = lock(&self.0);
        all.retain(|_, k| if k.charge.paid { k.until > now } else { k.created > now - UNPAID });
        all.insert(charge.hash.clone(), Kept { charge: charge.clone(), created: now, until: 0 });
        Box::pin(async { Ok(()) })
    }

    fn get<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<Option<Charge>, String>> {
        let found = lock(&self.0).get(hash).map(|k| k.charge.clone());
        Box::pin(async { Ok(found) })
    }

    fn unpaid<'a>(&'a self, caller: &'a str, item: &'a str) -> BoxFuture<'a, Result<Vec<Charge>, String>> {
        let all = lock(&self.0);
        let mut found: Vec<&Kept> = all.values().filter(|k| !k.charge.paid && k.charge.caller == caller && k.charge.item == item).collect();
        found.sort_by_key(|k| std::cmp::Reverse(k.created));
        let found = found.into_iter().take(3).map(|k| k.charge.clone()).collect();
        Box::pin(async { Ok(found) })
    }

    fn paid<'a>(&'a self, hash: &'a str, _: i64, until: i64) -> BoxFuture<'a, Result<bool, String>> {
        let mut all = lock(&self.0);
        let new = all.get_mut(hash).filter(|k| !k.charge.paid).map(|k| {
            k.charge.paid = true;
            k.until = until;
        });
        Box::pin(async move { Ok(new.is_some()) })
    }

    fn take<'a>(&'a self, caller: &'a str, item: &'a str, named: Option<&'a str>, now: i64) -> BoxFuture<'a, Result<Option<String>, String>> {
        let mut all = lock(&self.0);
        let is_named = |k: &Kept| named == Some(k.charge.hash.as_str());
        // The one named first, then the one that ends first.
        let found = all
            .values_mut()
            .filter(|k| k.charge.paid && k.until > now && k.charge.uses > 0 && k.charge.item == item && (k.charge.caller == caller || is_named(k)))
            .min_by_key(|k| (!is_named(k), k.until))
            .map(|k| {
                k.charge.uses -= 1;
                k.charge.hash.clone()
            });
        Box::pin(async { Ok(found) })
    }

    fn give_back<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<(), String>> {
        if let Some(k) = lock(&self.0).get_mut(hash) {
            k.charge.uses += 1;
        }
        Box::pin(async { Ok(()) })
    }
}
