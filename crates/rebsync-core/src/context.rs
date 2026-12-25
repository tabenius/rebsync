//! Portable context values and precedence. Resolution is not an authority grant.
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize)]
pub struct Binding {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Serialize)]
pub struct Candidate {
    pub field: String,
    pub value: String,
    pub source: String,
    pub selected: bool,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Resolution {
    pub schema: &'static str,
    pub fields: BTreeMap<String, Binding>,
    pub unresolved: BTreeMap<String, String>,
    /// False until local validation has finished, even if all fields are bound.
    pub locally_resolved: bool,
    pub observed_at: String,
    pub observations: Vec<serde_json::Value>,
    pub dry_run: bool,
    pub candidates: Vec<Candidate>,
    pub limitations: Vec<String>,
}

impl Default for Resolution {
    fn default() -> Self {
        Self {
            schema: "rbq.context.v2",
            fields: BTreeMap::new(),
            unresolved: BTreeMap::new(),
            locally_resolved: false,
            observed_at: chrono::Utc::now().to_rfc3339(),
            observations: vec![],
            dry_run: false,
            candidates: vec![],
            limitations: vec![
                "Endpoint configuration is not endpoint health or a dispatch grant.".into(),
                "Frog may contact its model server; Forge placement is queried only with --online."
                    .into(),
                "Workflow inputs, remote commit availability and grants are not verified.".into(),
                "No dispatch, shell execution, persistence or authority grant.".into(),
            ],
        }
    }
}

impl Resolution {
    /// Call in highest-to-lowest priority order. Never silently replace a binding.
    pub fn offer(&mut self, field: &str, value: Option<&str>, source: &str) {
        if let Some(value) = value {
            let selected = !self.fields.contains_key(field);
            self.candidates.push(Candidate {
                field: field.into(),
                value: value.into(),
                source: source.into(),
                selected,
                reason: if selected {
                    "first binding in precedence order"
                } else {
                    "shadowed by a higher-priority binding"
                },
            });
            self.fields.entry(field.into()).or_insert_with(|| Binding {
                value: value.into(),
                source: source.into(),
            });
        }
    }

    pub fn value(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(|binding| binding.value.as_str())
    }

    pub fn require(&mut self, field: &str, reason: &str) {
        if self.value(field).is_none() {
            self.unresolved.insert(field.into(), reason.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_beats_context_and_fallback() {
        let mut r = Resolution::default();
        r.offer("repository", Some("/explicit"), "argument");
        r.offer("repository", Some("/session"), "context");
        r.offer("repository", Some("/cwd"), "fallback");
        assert_eq!(r.value("repository"), Some("/explicit"));
        assert_eq!(r.fields["repository"].source, "argument");
        r.require("ci", "no provider");
        assert_eq!(r.unresolved["ci"], "no provider");
        assert!(!r.locally_resolved);
    }
}
