//! Deterministic, read-only evacuation planning. A plan is not authorization,
//! a transfer, a retention decision, or evidence that data survived.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_UNITS: usize = 512;
const MAX_DEPS: usize = 32;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Lifeboat,
    Balanced,
    Continuity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Contract,
    Decision,
    Original,
    Evidence,
    Source,
    BuildRecipe,
    Derived,
    Cache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recoverability {
    Irreplaceable,
    Difficult,
    Reproducible,
    Disposable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    Exact,
    Lossless,
    Lossy,
    SemanticSummary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Utility {
    Standalone,
    Progressive,
    DependencyOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    PublicOnly,
    TrustedRecipient,
    SealedVerified,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    pub id: String,
    /// Expected original byte identity. Not a claim of semantic equivalence.
    pub original_sha256: String,
    /// Exact bytes scheduled for transfer, even for an approved lossy derivative.
    pub transfer_sha256: String,
    pub bytes: u64,
    pub class: Class,
    pub recoverability: Recoverability,
    pub fidelity: Fidelity,
    pub exact_required: bool,
    pub utility: Utility,
    pub private: bool,
    /// Owner-assigned ordinal importance, not an exchangeable monetary value.
    pub importance: u8,
    /// 0..3; time sensitivity of this particular unit.
    pub urgency: u8,
    pub rebuild_minutes: u64,
    /// Required units, not optional associations. Progressive prefixes require
    /// preceding semantic units; physical transport fragments are separate.
    pub requires: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub bytes_per_second: u64,
    pub max_fragment_bytes: u64,
    pub fragment_overhead_ms: u64,
    pub resumable_verified_fragments: bool,
    pub protection: Protection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verified {
    pub id: String,
    pub destination: String,
    pub original_sha256: String,
    pub transfer_sha256: String,
    /// Lossless representations additionally require verified decoding.
    pub original_verified: bool,
    /// Digest of external evidence, previously validated by the trusted caller.
    pub receipt_sha256: String,
}

/// A verified contiguous prefix of the representation. Caller authenticates
/// its session and receipt; the planner cannot inspect remote staged bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partial {
    pub id: String,
    pub destination: String,
    pub session: String,
    pub transfer_sha256: String,
    pub prefix_bytes: u64,
    pub prefix_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub destination: String,
    pub mode: Mode,
    pub available_bytes: u64,
    pub available_ms: u64,
    pub transport: Transport,
    pub units: Vec<Unit>,
    /// Explicit caller-approved IDs for this particular destination.
    pub authorized: Vec<String>,
    /// Exact destination-bound, verified delivery evidence. The planner only
    /// checks identity binding; the caller must authenticate receipts.
    pub verified: Vec<Verified>,
    pub partial: Vec<Partial>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferredReason {
    Unauthorized,
    Protection,
    Transport,
    Dependency,
    Budget,
    NotRequested,
}

#[derive(Clone, Debug, Serialize)]
pub struct Step {
    pub id: String,
    pub transfer_sha256: String,
    /// Remaining payload, not the size of the whole representation.
    pub bytes: u64,
    pub resume_offset: u64,
    pub resume_session: Option<String>,
    pub fragments: u64,
    pub estimated_ms: u64,
    pub cumulative_bytes: u64,
    pub cumulative_ms: u64,
    pub utility: Utility,
    /// Requested goal whose complete remaining closure selected this step.
    pub for_goal: String,
    /// Newly usable goals after this step, conditional on successful verification.
    pub completes_goals: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Deferred {
    pub id: String,
    pub reason: DeferredReason,
}

#[derive(Clone, Debug, Serialize)]
pub struct Plan {
    pub schema: String,
    pub destination: String,
    pub mode: Mode,
    pub steps: Vec<Step>,
    pub already_verified: Vec<String>,
    pub already_usable_goals: Vec<String>,
    /// These goals would be usable if all preceding scheduled bytes and their
    /// required closure arrive and verify. No actual delivery is asserted.
    pub planned_goals: Vec<String>,
    pub deferred: Vec<Deferred>,
    pub unfulfilled_goals: Vec<String>,
    pub estimated_bytes: u64,
    pub estimated_ms: u64,
}

#[derive(Clone, Copy)]
struct Cost {
    bytes: u64,
    ms: u64,
    fragments: u64,
}

impl Transport {
    fn cost(&self, unit: &Unit, prefix: u64) -> Option<Cost> {
        let bytes = unit.bytes.checked_sub(prefix)?;
        if bytes > self.max_fragment_bytes && !self.resumable_verified_fragments {
            return None;
        }
        let fragments = bytes.div_ceil(self.max_fragment_bytes).max(1);
        let ms = (u128::from(bytes) * 1000).div_ceil(u128::from(self.bytes_per_second))
            + u128::from(fragments) * u128::from(self.fragment_overhead_ms);
        if ms > u128::from(MAX_SAFE) {
            return None;
        }
        Some(Cost {
            bytes,
            ms: (ms as u64).max(1),
            fragments,
        })
    }
}

impl Unit {
    fn rank(&self, mode: Mode) -> (u8, u8, u128) {
        let class = match self.class {
            Class::Contract | Class::Decision => 4,
            Class::Original | Class::Evidence => 3,
            Class::Source | Class::BuildRecipe => 2,
            Class::Derived => 1,
            Class::Cache => 0,
        };
        let recovery = match self.recoverability {
            Recoverability::Irreplaceable => 4,
            Recoverability::Difficult => 3,
            Recoverability::Reproducible => 1,
            Recoverability::Disposable => 0,
        };
        let tier = class.max(recovery);
        // Keep values ordinal and explicit. Even continuity mode cannot make
        // a reproducible binary outrank irreplaceable contracts by cost alone.
        let rebuild = match mode {
            Mode::Lifeboat => 0,
            Mode::Balanced => self.rebuild_minutes.min(1440) / 60,
            Mode::Continuity => self.rebuild_minutes.min(525_600),
        };
        let value = u128::from(self.importance) * 100 + u128::from(rebuild);
        (tier, self.urgency, value)
    }
}

impl Request {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_REQUEST_BYTES,
            "evacuation request too large"
        );
        Ok(serde_json::from_slice(bytes)?)
    }

    pub fn plan(&self) -> Result<Plan> {
        ensure!(
            self.schema == "rbq.evacuation-request.v1",
            "unknown evacuation profile"
        );
        ensure!(hex(&self.destination, 32), "invalid destination ID");
        ensure!(self.units.len() <= MAX_UNITS, "too many evacuation units");
        ensure!(
            self.authorized.len() <= MAX_UNITS
                && self.verified.len() <= MAX_UNITS
                && self.partial.len() <= MAX_UNITS,
            "too many scope entries"
        );
        ensure!(
            self.available_bytes <= MAX_SAFE && self.available_ms <= MAX_SAFE,
            "budget exceeds wire range"
        );
        let t = &self.transport;
        ensure!(
            (1..=MAX_SAFE).contains(&t.bytes_per_second)
                && (1..=MAX_SAFE).contains(&t.max_fragment_bytes)
                && t.fragment_overhead_ms <= MAX_SAFE,
            "invalid transport estimate"
        );
        let mut units = BTreeMap::new();
        for unit in &self.units {
            ensure!(
                hex(&unit.id, 32)
                    && hex(&unit.original_sha256, 64)
                    && hex(&unit.transfer_sha256, 64),
                "invalid unit identity"
            );
            ensure!(
                unit.bytes <= MAX_SAFE && unit.rebuild_minutes <= MAX_SAFE,
                "unit exceeds wire range"
            );
            ensure!(
                (1..=100).contains(&unit.importance) && unit.urgency <= 3,
                "invalid owner ranking"
            );
            ensure!(
                unit.requires.len() <= MAX_DEPS,
                "too many required dependencies"
            );
            ensure!(
                unit.fidelity != Fidelity::Exact || unit.original_sha256 == unit.transfer_sha256,
                "exact transfer must preserve original identity"
            );
            ensure!(
                !unit.exact_required
                    || matches!(unit.fidelity, Fidelity::Exact | Fidelity::Lossless),
                "nonexact representation forbidden for this unit"
            );
            ensure!(
                unit.utility != Utility::Progressive || !unit.requires.is_empty(),
                "progressive unit must name preceding required units"
            );
            ensure!(
                units.insert(unit.id.as_str(), unit).is_none(),
                "duplicate unit ID"
            );
        }
        let authorized: BTreeSet<&str> = self.authorized.iter().map(String::as_str).collect();
        ensure!(
            authorized.len() == self.authorized.len()
                && authorized.iter().all(|id| units.contains_key(id)),
            "invalid authorization scope"
        );
        for unit in units.values() {
            let deps: BTreeSet<_> = unit.requires.iter().collect();
            ensure!(
                deps.len() == unit.requires.len()
                    && deps.iter().all(|id| units.contains_key(id.as_str())),
                "unknown or duplicate dependency"
            );
        }
        // Deterministic topological order, independent of input order.
        let mut remaining: BTreeSet<&str> = units.keys().copied().collect();
        let mut ordered = Vec::new();
        let mut visited = BTreeSet::new();
        while !remaining.is_empty() {
            let ready: Vec<_> = remaining
                .iter()
                .copied()
                .filter(|id| {
                    units[id]
                        .requires
                        .iter()
                        .all(|dep| visited.contains(dep.as_str()))
                })
                .collect();
            ensure!(!ready.is_empty(), "dependency cycle");
            for id in ready {
                remaining.remove(id);
                visited.insert(id);
                ordered.push(id);
            }
        }
        let mut delivered = BTreeSet::new();
        for v in &self.verified {
            ensure!(
                authorized.contains(v.id.as_str()),
                "verified unit outside authorized scope"
            );
            let unit = units[v.id.as_str()];
            ensure!(
                v.destination == self.destination
                    && hex(&v.receipt_sha256, 64)
                    && v.original_sha256 == unit.original_sha256
                    && v.transfer_sha256 == unit.transfer_sha256,
                "verified evidence identity mismatch"
            );
            ensure!(
                v.original_verified
                    == matches!(unit.fidelity, Fidelity::Exact | Fidelity::Lossless),
                "verified evidence fidelity mismatch"
            );
            ensure!(delivered.insert(v.id.as_str()), "duplicate verified unit");
        }
        let mut partial = BTreeMap::new();
        for p in &self.partial {
            ensure!(
                authorized.contains(p.id.as_str()),
                "partial unit outside authorized scope"
            );
            let unit = units[p.id.as_str()];
            ensure!(
                p.destination == self.destination
                    && p.transfer_sha256 == unit.transfer_sha256
                    && hex(&p.session, 32)
                    && hex(&p.prefix_sha256, 64)
                    && hex(&p.receipt_sha256, 64)
                    && p.prefix_bytes > 0
                    && p.prefix_bytes < unit.bytes
                    && !delivered.contains(p.id.as_str()),
                "partial evidence identity or range mismatch"
            );
            ensure!(
                partial.insert(p.id.as_str(), p).is_none(),
                "duplicate partial unit"
            );
        }
        // Physical byte receipt is not semantic completeness: a verified goal
        // still needs its required closure.
        let mut selected = delivered.clone();
        let mut steps = Vec::new();
        let mut total_bytes = 0;
        let mut total_ms = 0;
        let mut blocked = BTreeMap::new();
        let mut costs = BTreeMap::new();
        for (&id, unit) in &units {
            if !authorized.contains(id) {
                blocked.insert(id, DeferredReason::Unauthorized);
            } else if unit.private
                && t.protection == Protection::PublicOnly
                && !delivered.contains(id)
            {
                blocked.insert(id, DeferredReason::Protection);
            } else if !delivered.contains(id) {
                let prefix = if t.resumable_verified_fragments {
                    partial.get(id).map_or(0, |p| p.prefix_bytes)
                } else {
                    0
                };
                match t.cost(unit, prefix) {
                    Some(cost) => {
                        costs.insert(id, cost);
                    }
                    None => {
                        blocked.insert(id, DeferredReason::Transport);
                    }
                }
            }
        }
        // Transitive closure includes already-present nodes: their prerequisites
        // may not be present. Bounded by MAX_UNITS, no recursive stack.
        let mut closures: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for &id in &ordered {
            let mut closure = BTreeSet::from([id]);
            for dep in &units[id].requires {
                closure.extend(closures[dep.as_str()].iter().copied());
            }
            closures.insert(id, closure);
        }
        let goals: Vec<_> = ordered
            .iter()
            .copied()
            .filter(|id| units[id].utility != Utility::DependencyOnly)
            .collect();
        let already_usable: BTreeSet<&str> = goals
            .iter()
            .copied()
            .filter(|id| closures[id].iter().all(|dep| delivered.contains(dep)))
            .collect();
        let mut usable = already_usable.clone();
        // Recompute marginal closure cost after each choice. Pick a complete
        // feasible goal rather than spending the entire known window on a
        // dependency-only prefix that cannot become useful in that window.
        loop {
            let mut best: Option<(&str, u8, u8, u128, u128)> = None;
            for &goal in &goals {
                let closure = &closures[goal];
                if closure.iter().all(|id| selected.contains(id))
                    || closure.iter().any(|id| blocked.contains_key(id))
                {
                    continue;
                }
                let mut bytes = 0_u128;
                let mut ms = 0_u128;
                for id in closure.iter().filter(|id| !selected.contains(*id)) {
                    let cost = costs[id];
                    bytes += u128::from(cost.bytes);
                    ms += u128::from(cost.ms);
                }
                if bytes > u128::from(self.available_bytes - total_bytes)
                    || ms > u128::from(self.available_ms - total_ms)
                {
                    continue;
                }
                let (tier, urgency, value) = units[goal].rank(self.mode);
                // Same tier/urgency: prefer larger marginal value per second.
                // Compare exact integers, not floating point or guessed failure probabilities.
                let candidate = (goal, tier, urgency, value, ms.max(1));
                let better = best.is_none_or(|old| {
                    (tier, urgency) > (old.1, old.2)
                        || ((tier, urgency) == (old.1, old.2)
                            && (value * old.4 > old.3 * candidate.4
                                || (value * old.4 == old.3 * candidate.4 && goal < old.0)))
                });
                if better {
                    best = Some(candidate);
                }
            }
            let Some((goal, _, _, _, _)) = best else {
                break;
            };
            for &id in &ordered {
                if !closures[goal].contains(id) || !selected.insert(id) {
                    continue;
                }
                let cost = costs[id];
                total_bytes += cost.bytes;
                total_ms += cost.ms;
                let resume = partial.get(id).filter(|_| t.resumable_verified_fragments);
                let mut completes_goals = Vec::new();
                for &candidate in &goals {
                    if !usable.contains(candidate)
                        && closures[candidate].iter().all(|dep| selected.contains(dep))
                    {
                        usable.insert(candidate);
                        completes_goals.push(candidate.into());
                    }
                }
                steps.push(Step {
                    id: id.into(),
                    transfer_sha256: units[id].transfer_sha256.clone(),
                    bytes: cost.bytes,
                    resume_offset: resume.map_or(0, |p| p.prefix_bytes),
                    resume_session: resume.map(|p| p.session.clone()),
                    fragments: cost.fragments,
                    estimated_ms: cost.ms,
                    cumulative_bytes: total_bytes,
                    cumulative_ms: total_ms,
                    utility: units[id].utility,
                    for_goal: goal.into(),
                    completes_goals,
                });
            }
        }
        let planned_goals = usable
            .difference(&already_usable)
            .map(|id| (*id).into())
            .collect();
        let unfulfilled_goals = goals
            .iter()
            .filter(|id| !usable.contains(*id))
            .map(|id| (*id).into())
            .collect();
        let deferred = units
            .keys()
            .filter(|id| !selected.contains(*id))
            .map(|&id| {
                let reason = blocked.get(id).copied().unwrap_or_else(|| {
                    if closures[id].iter().any(|dep| blocked.contains_key(dep)) {
                        DeferredReason::Dependency
                    } else if units[id].utility == Utility::DependencyOnly
                        && !goals.iter().any(|g| closures[g].contains(id))
                    {
                        DeferredReason::NotRequested
                    } else {
                        DeferredReason::Budget
                    }
                });
                Deferred {
                    id: id.into(),
                    reason,
                }
            })
            .collect();
        Ok(Plan {
            schema: "rbq.evacuation-plan.v1".into(),
            destination: self.destination.clone(),
            mode: self.mode,
            steps,
            already_verified: delivered.into_iter().map(str::to_owned).collect(),
            already_usable_goals: already_usable.into_iter().map(str::to_owned).collect(),
            planned_goals,
            deferred,
            unfulfilled_goals,
            estimated_bytes: total_bytes,
            estimated_ms: total_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Request {
        Request::from_json(include_bytes!(
            "../../../contracts/evacuation-request.v1.example.json"
        ))
        .unwrap()
    }

    #[test]
    fn short_window_preserves_contract_before_binary() -> Result<()> {
        let mut r = fixture();
        let plan = r.plan()?;
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].id, "1".repeat(32));
        assert_eq!(plan.steps[1].id, "2".repeat(32));
        assert_eq!(plan.steps[2].id, "3".repeat(32));
        assert_eq!(plan.estimated_bytes, 4500);
        r.units.reverse();
        assert_eq!(
            serde_json::to_value(r.plan()?)?,
            serde_json::to_value(plan)?
        );
        Ok(())
    }

    #[test]
    fn replan_uses_verified_identity_not_optimistic_progress() -> Result<()> {
        let mut r = fixture();
        let first = &r.units[0];
        r.verified.push(Verified {
            id: first.id.clone(),
            destination: r.destination.clone(),
            original_sha256: first.original_sha256.clone(),
            original_verified: true,
            transfer_sha256: first.transfer_sha256.clone(),
            receipt_sha256: "c".repeat(64),
        });
        let plan = r.plan()?;
        assert_eq!(plan.steps[0].id, "2".repeat(32));
        assert_eq!(plan.already_verified, vec!["1".repeat(32)]);
        assert_eq!(plan.already_usable_goals, vec!["1".repeat(32)]);
        r.verified[0].destination = "f".repeat(32);
        assert!(r.plan().is_err());
        r.verified[0].destination = r.destination.clone();
        r.verified[0].transfer_sha256 = "f".repeat(64);
        assert!(r.plan().is_err());
        Ok(())
    }

    #[test]
    fn resume_is_not_semantic_delivery_and_prefix_completions_are_explicit() -> Result<()> {
        let mut r = fixture();
        let first = &r.units[0];
        r.partial.push(Partial {
            id: first.id.clone(),
            destination: r.destination.clone(),
            session: "e".repeat(32),
            transfer_sha256: first.transfer_sha256.clone(),
            prefix_bytes: 900,
            prefix_sha256: "d".repeat(64),
            receipt_sha256: "c".repeat(64),
        });
        let plan = r.plan()?;
        assert!(plan.already_usable_goals.is_empty());
        assert_eq!(plan.steps[0].resume_offset, 900);
        assert_eq!(plan.steps[0].bytes, 100);
        assert_eq!(plan.steps[0].completes_goals, vec!["1".repeat(32)]);
        assert_eq!(plan.steps[1].completes_goals, vec!["2".repeat(32)]);
        assert_eq!(plan.steps[2].completes_goals, vec!["3".repeat(32)]);
        r.transport.resumable_verified_fragments = false;
        assert_eq!(r.plan()?.steps[0].resume_offset, 0);
        r.partial[0].prefix_bytes = 1000;
        assert!(r.plan().is_err());
        Ok(())
    }

    #[test]
    fn privacy_and_dependencies_do_not_get_relaxed() -> Result<()> {
        let mut r = fixture();
        r.transport.protection = Protection::PublicOnly;
        assert!(r.plan()?.steps.is_empty());
        r.transport.protection = Protection::TrustedRecipient;
        r.authorized.retain(|id| id != &"1".repeat(32));
        assert!(r.plan()?.steps.is_empty());
        Ok(())
    }

    #[test]
    fn no_fragmentation_or_lossy_substitution_without_explicit_policy() -> Result<()> {
        let mut r = fixture();
        r.transport.max_fragment_bytes = 500;
        r.transport.resumable_verified_fragments = false;
        assert!(r.plan()?.steps.is_empty());
        r.units[0].fidelity = Fidelity::SemanticSummary;
        assert!(r.plan().is_err());
        r = fixture();
        r.units[0].requires.push("3".repeat(32));
        assert!(r.plan().is_err());
        Ok(())
    }
}
