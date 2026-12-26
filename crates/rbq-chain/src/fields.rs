use crate::{Dag, Entry, Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

/// Generic LWW register. The tie-break is exclusively (lamport, author, digest).
#[derive(Clone, PartialEq, Eq)]
pub struct Lww<T> {
    pub lamport: u64,
    pub author: String,
    pub digest: String,
    pub value: T,
}
impl<T> fmt::Debug for Lww<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lww { contents: [REDACTED] }")
    }
}
impl<T> Lww<T> {
    pub fn key(&self) -> (u64, &str, &str) {
        (self.lamport, &self.author, &self.digest)
    }
    pub fn merge(&mut self, other: Self) {
        if other.key() > self.key() {
            *self = other;
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Permissions,
    ShareState,
    NdaState,
    ReviewSignal,
    Presence,
}
impl Field {
    fn security(self) -> bool {
        matches!(self, Self::Permissions | Self::ShareState | Self::NdaState)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub write: Lww<Value>,
    pub revoked: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub candidates: Vec<Candidate>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldValue {
    pub winner: Candidate,
    pub conflict: Option<Conflict>,
}
/// Derived observation only; never serialized as durable presence truth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presence {
    pub heartbeat: Lww<Value>,
    pub expires_at: DateTime<Utc>,
    pub active: bool,
}
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct FieldState {
    pub fields: BTreeMap<Field, FieldValue>,
    /// Per replica, so one writer cannot erase another writer's heartbeat.
    pub presence: BTreeMap<String, Presence>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    field: Field,
    value: Value,
    #[serde(default)]
    revoked: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    value: Value,
    ttl_ms: u64,
}
fn register(e: &Entry, value: Value) -> Lww<Value> {
    Lww {
        lamport: e.lamport,
        author: e.author.clone(),
        digest: e.digest.clone(),
        value,
    }
}
impl FieldState {
    /// Only complete, validated topic histories may produce projections.
    /// Unrelated topics do not prevent this topic's local projection.
    pub fn fold(dag: &Dag, topic: &str, now: DateTime<Utc>) -> Result<Self> {
        let mut selected = Dag::new();
        for e in dag.entries().filter(|e| e.topic == topic) {
            selected.insert(e.clone())?;
        }
        let mut writes: BTreeMap<Field, Vec<Candidate>> = BTreeMap::new();
        let mut hearts: BTreeMap<String, (&Entry, Heartbeat)> = BTreeMap::new();
        for e in selected.topological()? {
            match e.kind.as_str() {
                "field.set" => {
                    let w: Write =
                        serde_json::from_value(e.body.clone()).map_err(|_| Error::InvalidField)?;
                    if w.field == Field::Presence || (!w.field.security() && w.revoked) {
                        return Err(Error::InvalidField);
                    }
                    // NDA acceptance is monotone until an explicit revocation.
                    if w.field == Field::NdaState
                        && ((w.revoked && w.value != "revoked")
                            || (!w.revoked && w.value != "accepted"))
                    {
                        return Err(Error::InvalidField);
                    }
                    writes.entry(w.field).or_default().push(Candidate {
                        write: register(e, w.value),
                        revoked: w.revoked,
                    });
                }
                "presence.heartbeat" => {
                    let h: Heartbeat =
                        serde_json::from_value(e.body.clone()).map_err(|_| Error::InvalidField)?;
                    if h.ttl_ms > 86_400_000 {
                        return Err(Error::InvalidField);
                    }
                    let replace = hearts.get(&e.author).is_none_or(|(old, _)| {
                        (e.lamport, &e.author, &e.digest) > (old.lamport, &old.author, &old.digest)
                    });
                    if replace {
                        hearts.insert(e.author.clone(), (e, h));
                    }
                }
                _ => {} // Other event payloads belong to their owning workstream.
            }
        }
        let mut state = Self::default();
        for (field, candidates) in writes {
            let mut frontier: Vec<_> = if field.security() {
                candidates
                    .iter()
                    .filter(|a| {
                        !candidates
                            .iter()
                            .any(|b| selected.is_ancestor(&a.write.digest, &b.write.digest))
                    })
                    .cloned()
                    .collect()
            } else {
                candidates
            };
            frontier.sort_by(|a, b| a.write.key().cmp(&b.write.key()));
            let winner = frontier
                .iter()
                .max_by(|a, b| {
                    (field.security() && a.revoked, a.write.key())
                        .cmp(&(field.security() && b.revoked, b.write.key()))
                })
                .ok_or(Error::InvalidField)?
                .clone();
            let conflict = if field.security()
                && frontier
                    .iter()
                    .any(|a| a.revoked != winner.revoked || a.write.value != winner.write.value)
            {
                Some(Conflict {
                    candidates: frontier,
                })
            } else {
                None
            };
            state.fields.insert(field, FieldValue { winner, conflict });
        }
        for (author, (entry, heartbeat)) in hearts {
            let at = DateTime::parse_from_rfc3339(&entry.at)
                .map_err(|_| Error::InvalidField)?
                .with_timezone(&Utc);
            let expires_at = at
                .checked_add_signed(chrono::Duration::milliseconds(heartbeat.ttl_ms as i64))
                .ok_or(Error::InvalidField)?;
            state.presence.insert(
                author,
                Presence {
                    heartbeat: register(entry, heartbeat.value),
                    expires_at,
                    active: now >= at && now < expires_at,
                },
            );
        }
        Ok(state)
    }
}
