//! CFG-aware, fail-closed ownership and effect verifier for a bounded Oreslang MIR slice.
//! The producer remains untrusted. No claim of hard-RT certification or universal
//! deadlock freedom. Only acyclic, explicit, finite, scalar-place CFGs are admitted.
use crate::safety::{Event, SafetyDiagnostic, SafetyProfile};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_FUNCTIONS: usize = 256;
const MAX_BLOCKS: usize = 512;
const MAX_EVENTS: usize = 8192;
const MAX_IDENTIFIER: usize = 128;
const MAX_MODULE_BLOCKS: usize = 4096;
const MAX_MODULE_EVENTS: usize = 100_000;
const MAX_HELD_LOCKS: usize = 64;
const MAX_LOCK_ORDER_WORK: usize = 16_384;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CfgProgram {
    pub schema_version: u32,
    pub effects_complete: bool,
    pub functions: Vec<CfgFunction>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CfgFunction {
    pub name: String,
    pub entry: String,
    pub max_uninterrupted_units: Option<u64>,
    pub allow_error_propagation: bool,
    pub blocks: Vec<CfgBlock>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CfgBlock {
    pub id: String,
    pub events: Vec<Event>,
    pub terminator: Terminator,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Terminator {
    Return,
    Jump {
        target: String,
    },
    Branch {
        condition: String,
        then_block: String,
        else_block: String,
    },
}
#[derive(Debug, Serialize)]
pub struct CfgReport {
    pub schema_version: u32,
    pub assurance_scope: &'static str,
    pub admitted_to_static_gate: bool,
    pub hard_realtime_certified: bool,
    pub diagnostics: Vec<SafetyDiagnostic>,
    pub lock_order_edges: BTreeMap<String, Vec<String>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Loan {
    place: String,
    mutable: bool,
}
#[derive(Clone, Debug, Default)]
struct Flow {
    /// A place is definitely usable only if owned on every incoming path.
    owned: BTreeMap<String, bool>,
    /// Defining block/event identity; branch-local definitions cannot be
    /// silently coalesced at a join without a validated phi/merge operation.
    origins: BTreeMap<String, String>,
    loans: BTreeMap<String, Loan>,
    held_locks: Vec<String>,
    pending_errors: BTreeSet<String>,
    uninterrupted: Option<u64>,
}
impl Flow {
    fn initial() -> Self {
        Self {
            uninterrupted: Some(0),
            ..Self::default()
        }
    }
    fn active_loans(&self, place: &str) -> (usize, usize) {
        self.loans.values().fold((0, 0), |(r, w), l| {
            if l.place == place {
                if l.mutable {
                    (r, w + 1)
                } else {
                    (r + 1, w)
                }
            } else {
                (r, w)
            }
        })
    }
    fn owned(&self, place: &str) -> bool {
        self.owned.get(place) == Some(&true)
    }
}
fn valid_identifier(s: &str) -> bool {
    s.len() <= MAX_IDENTIFIER
        && !s.is_empty()
        && s.as_bytes()
            .iter()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphabetic() || *b == b'_' || (i > 0 && b.is_ascii_digit()))
}
fn diagnostic(
    out: &mut Vec<SafetyDiagnostic>,
    code: &'static str,
    function: &str,
    event_index: Option<usize>,
    message: impl Into<String>,
) {
    out.push(SafetyDiagnostic {
        code,
        function: function.into(),
        event_index,
        message: message.into(),
        severity: "error",
    });
}
fn predecessors_and_order(
    function: &CfgFunction,
    output: &mut Vec<SafetyDiagnostic>,
) -> Option<(HashMap<String, usize>, Vec<String>)> {
    let name = &function.name;
    if function.blocks.is_empty()
        || function.blocks.len() > MAX_BLOCKS
        || function
            .blocks
            .iter()
            .map(|b| b.events.len())
            .sum::<usize>()
            > MAX_EVENTS
    {
        diagnostic(output, "ORES-CFG001", name, None, "empty or oversized CFG");
        return None;
    }
    let mut indexes = HashMap::new();
    for (i, block) in function.blocks.iter().enumerate() {
        if !valid_identifier(&block.id) || indexes.insert(block.id.clone(), i).is_some() {
            diagnostic(
                output,
                "ORES-CFG002",
                name,
                None,
                format!("invalid or duplicate block {}", block.id),
            );
            return None;
        }
    }
    if !indexes.contains_key(&function.entry) {
        diagnostic(
            output,
            "ORES-CFG003",
            name,
            None,
            "entry block does not exist",
        );
        return None;
    }
    let mut indegree = indexes
        .keys()
        .map(|k| (k.clone(), 0usize))
        .collect::<HashMap<_, _>>();
    let mut links: HashMap<String, Vec<String>> = HashMap::new();
    for block in &function.blocks {
        let targets: Vec<String> = match &block.terminator {
            Terminator::Return => Vec::new(),
            Terminator::Jump { target } => vec![target.clone()],
            Terminator::Branch {
                then_block,
                else_block,
                ..
            } => {
                if then_block == else_block {
                    diagnostic(
                        output,
                        "ORES-CFG004",
                        name,
                        None,
                        "duplicate branch successor",
                    );
                    return None;
                }
                vec![then_block.clone(), else_block.clone()]
            }
        };
        for target in &targets {
            if !indexes.contains_key(target) {
                diagnostic(
                    output,
                    "ORES-CFG005",
                    name,
                    None,
                    format!("missing successor {target}"),
                );
                return None;
            }
            *indegree.get_mut(target).expect("validated successor") += 1;
        }
        links.insert(block.id.clone(), targets);
    }
    if indegree.get(&function.entry) != Some(&0) {
        diagnostic(
            output,
            "ORES-CFG006",
            name,
            None,
            "entry has predecessor or cycle",
        );
        return None;
    }
    // Verify ALL blocks, not only those reachable from entry. Disconnected code
    // and unbounded/backward edges must never be silently omitted.
    let mut queue = BTreeSet::new();
    for (id, count) in &indegree {
        if *count == 0 {
            queue.insert(id.clone());
        }
    }
    let mut topological = Vec::new();
    while let Some(id) = queue.pop_first() {
        topological.push(id.clone());
        if let Some(next) = links.get(&id) {
            for target in next {
                let count = indegree.get_mut(target).expect("validated successor");
                *count -= 1;
                if *count == 0 {
                    queue.insert(target.clone());
                }
            }
        }
    }
    if topological.len() != function.blocks.len() {
        diagnostic(
            output,
            "ORES-CFG007",
            name,
            None,
            "cyclic CFG requires an independently proven loop bound",
        );
        return None;
    }
    if topological.first().map(String::as_str) != Some(function.entry.as_str()) {
        diagnostic(
            output,
            "ORES-CFG008",
            name,
            None,
            "unreachable or disconnected basic block",
        );
        return None;
    }
    // Reject any unreachable component, even if acyclic.
    let mut reached = HashSet::new();
    let mut stack = vec![function.entry.clone()];
    while let Some(id) = stack.pop() {
        if reached.insert(id.clone()) {
            if let Some(next) = links.get(&id) {
                stack.extend(next.iter().cloned());
            }
        }
    }
    if reached.len() != function.blocks.len() {
        diagnostic(
            output,
            "ORES-CFG008",
            name,
            None,
            "CFG has unreachable blocks",
        );
        return None;
    }
    Some((indexes, topological))
}
fn merge(
    old: &mut Flow,
    next: &Flow,
    name: &str,
    block: &str,
    diagnostics: &mut Vec<SafetyDiagnostic>,
) {
    let names: BTreeSet<String> = old.owned.keys().chain(next.owned.keys()).cloned().collect();
    let mut merged = BTreeMap::new();
    for place in names {
        merged.insert(place.clone(), old.owned(&place) && next.owned(&place));
    }
    for (place, usable) in &mut merged {
        if *usable && old.origins.get(place) != next.origins.get(place) {
            diagnostic(
                diagnostics, "ORES-CFG103", name, None,
                format!("incompatible defining sites for owned place {place} at join {block}; typed phi required"),
            );
            *usable = false;
        }
    }
    old.owned = merged;
    old.origins.retain(|place, origin| {
        old.owned.get(place) == Some(&true) && next.origins.get(place) == Some(origin)
    });
    if old.loans != next.loans {
        diagnostic(diagnostics, "ORES-CFG100", name, None,
            format!("incompatible live-loan sets at join {block}; require matched lifetimes on all paths"));
        // Remain conservative after detecting the error.
        old.loans.extend(next.loans.clone());
    }
    if old.held_locks != next.held_locks {
        diagnostic(
            diagnostics,
            "ORES-CFG101",
            name,
            None,
            format!("incompatible held-lock sets at join {block}"),
        );
    }
    if old.pending_errors != next.pending_errors {
        diagnostic(
            diagnostics,
            "ORES-CFG102",
            name,
            None,
            format!("incompatible unhandled-error sets at join {block}"),
        );
        old.pending_errors.extend(next.pending_errors.clone());
    }
    old.uninterrupted = match (old.uninterrupted, next.uninterrupted) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    };
}
// A long lock-order chain must not consume a Rust call stack frame per edge.
// Kahn's algorithm detects a cycle even if a target has no outgoing edges.
fn lock_cycle(edges: &BTreeMap<String, BTreeSet<String>>) -> bool {
    let mut incoming: BTreeMap<&str, usize> = BTreeMap::new();
    for (from, targets) in edges {
        incoming.entry(from.as_str()).or_insert(0);
        for target in targets {
            *incoming.entry(target.as_str()).or_insert(0) += 1;
        }
    }

    let mut ready: BTreeSet<&str> = incoming
        .iter()
        .filter_map(|(&name, &count)| (count == 0).then_some(name))
        .collect();
    let mut visited = 0usize;
    while let Some(name) = ready.pop_first() {
        visited += 1;
        if let Some(targets) = edges.get(name) {
            for target in targets {
                let count = incoming.get_mut(target.as_str()).expect("indexed edge");
                *count -= 1;
                if *count == 0 {
                    ready.insert(target.as_str());
                }
            }
        }
    }
    visited != incoming.len()
}
/// Project only possible suspension/wait effects from all supplied CFG blocks.
/// This is an overapproximation: never use a missing hazard as a complete
/// compositional ownership, termination, cleanup or lock-order proof.
fn call_wait_effects(program: &CfgProgram) -> Option<BTreeMap<String, u8>> {
    use crate::{Function, Operation, Program, SCHEMA_VERSION};

    // Direct library callers need the same identifier bound before cloning.
    if program.functions.iter().any(|f| !valid_identifier(&f.name)) {
        return None;
    }
    let functions = program
        .functions
        .iter()
        .map(|function| Function {
            name: function.name.clone(),
            operations: function
                .blocks
                .iter()
                .flat_map(|block| block.events.iter())
                .filter_map(|event| match event {
                    Event::Lock { .. } => Some(Operation::BlockingIo),
                    Event::Suspend | Event::Cooperate | Event::Wait { bounded: true } => {
                        Some(Operation::Suspend)
                    }
                    Event::Wait { bounded: false } => Some(Operation::UnboundedWait),
                    Event::UnsafeFfi => Some(Operation::UnsafeFfi),
                    Event::Call { target } if valid_identifier(target) => Some(Operation::Call {
                        target: target.clone(),
                    }),
                    Event::Call { .. } => Some(Operation::IndirectCall),
                    _ => None,
                })
                .collect(),
        })
        .collect();
    crate::may_effects::infer(&Program {
        schema_version: SCHEMA_VERSION,
        functions,
    })
    .ok()
}

pub fn analyze_cfg(program: &CfgProgram, profile: SafetyProfile) -> CfgReport {
    let mut diagnostics = Vec::new();
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut lock_order_work = 0usize;
    if program.schema_version != 2
        || !program.effects_complete
        || program.functions.is_empty()
        || program.functions.len() > MAX_FUNCTIONS
    {
        diagnostic(
            &mut diagnostics,
            "ORES-CFG000",
            "<module>",
            None,
            "invalid schema, empty/oversized module or incomplete effects",
        );
        return CfgReport {
            schema_version: 2,
            assurance_scope: "acyclic_declared_scalar_cfg_only; no source-proof, WCET, scheduler or complete borrow verification",
            admitted_to_static_gate: false,
            hard_realtime_certified: false,
            diagnostics,
            lock_order_edges: BTreeMap::new(),
        };
    }
    // The per-function limits are not sufficient for direct library callers:
    // check the entire module before constructing per-block ownership states.
    let total_blocks = program.functions.iter().fold(0usize, |count, function| {
        count.saturating_add(function.blocks.len())
    });
    let total_events = program.functions.iter().fold(0usize, |count, function| {
        function
            .blocks
            .iter()
            .fold(count, |sum, block| sum.saturating_add(block.events.len()))
    });
    if total_blocks > MAX_MODULE_BLOCKS || total_events > MAX_MODULE_EVENTS {
        diagnostic(
            &mut diagnostics,
            "ORES-CFG010",
            "<module>",
            None,
            "global CFG block/event work budget exceeded",
        );
        return CfgReport {
            schema_version: 2,
            assurance_scope: "acyclic_declared_scalar_cfg_only; no source-proof, WCET, scheduler or complete borrow verification",
            admitted_to_static_gate: false,
            hard_realtime_certified: false,
            diagnostics,
            lock_order_edges: BTreeMap::new(),
        };
    }
    let wait_effects = call_wait_effects(program);
    let mut names = HashSet::new();
    for f in &program.functions {
        if !valid_identifier(&f.name) || !names.insert(&f.name) {
            diagnostic(
                &mut diagnostics,
                "ORES-CFG009",
                &f.name,
                None,
                "invalid or repeated function",
            );
        }
        if profile != SafetyProfile::General && f.max_uninterrupted_units.is_none() {
            diagnostic(
                &mut diagnostics,
                "ORES-CFG300",
                &f.name,
                None,
                "missing cooperation budget",
            );
        }
        let Some((indexes, order)) = predecessors_and_order(f, &mut diagnostics) else {
            continue;
        };
        let mut incoming = HashMap::from([(f.entry.clone(), Flow::initial())]);
        for id in order {
            let Some(mut state) = incoming.remove(&id) else {
                diagnostic(
                    &mut diagnostics,
                    "ORES-CFG008",
                    &f.name,
                    None,
                    format!("no incoming state for block {id}"),
                );
                continue;
            };
            let block = &f.blocks[*indexes.get(&id).expect("validated block")];
            for (i, e) in block.events.iter().enumerate() {
                let at = Some(i);
                match e {
                    Event::Define { place } => {
                        if !valid_identifier(place) || state.owned.contains_key(place) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG110",
                                &f.name,
                                at,
                                "invalid/redefined place",
                            );
                        } else {
                            state.owned.insert(place.clone(), true);
                            state.origins.insert(place.clone(), format!("{id}:{i}"));
                        }
                    }
                    Event::Read { place } => {
                        if !state.owned(place) || state.active_loans(place).1 > 0 {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG111",
                                &f.name,
                                at,
                                format!("read while moved or exclusively loaned: {place}"),
                            );
                        }
                    }
                    Event::Write { place } => {
                        if !state.owned(place) || state.active_loans(place) != (0, 0) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG112",
                                &f.name,
                                at,
                                format!("write while moved/loaned: {place}"),
                            );
                        }
                    }
                    Event::Move { place } => {
                        if !state.owned(place) || state.active_loans(place) != (0, 0) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG113",
                                &f.name,
                                at,
                                format!("invalid move: {place}"),
                            );
                        } else {
                            state.owned.insert(place.clone(), false);
                        }
                    }
                    Event::Borrow {
                        place,
                        loan,
                        mutable,
                    } => {
                        let (shared, exclusive) = state.active_loans(place);
                        if !state.owned(place)
                            || !valid_identifier(loan)
                            || state.loans.contains_key(loan)
                            || (if *mutable {
                                shared + exclusive > 0
                            } else {
                                exclusive > 0
                            })
                        {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG114",
                                &f.name,
                                at,
                                "conflicting/invalid loan",
                            );
                        } else {
                            state.loans.insert(
                                loan.clone(),
                                Loan {
                                    place: place.clone(),
                                    mutable: *mutable,
                                },
                            );
                        }
                    }
                    Event::EndBorrow { loan } => {
                        if state.loans.remove(loan).is_none() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG115",
                                &f.name,
                                at,
                                "unknown/end-twice loan",
                            );
                        }
                    }
                    Event::ActorTransfer { .. } => diagnostic(
                        &mut diagnostics,
                        "ORES-CFG116",
                        &f.name,
                        at,
                        "actor transfer requires checked domain/freeze/capability proof",
                    ),
                    Event::Lock { id: lock } => {
                        if !valid_identifier(lock) || state.held_locks.contains(lock) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG200",
                                &f.name,
                                at,
                                "invalid/reentrant lock",
                            );
                        } else if state.held_locks.len() >= MAX_HELD_LOCKS
                            || lock_order_work.saturating_add(state.held_locks.len())
                                > MAX_LOCK_ORDER_WORK
                        {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG206",
                                &f.name,
                                at,
                                "lock nesting or global lock-order graph budget exceeded",
                            );
                        } else {
                            // Count attempted pairs even when deduplicated:
                            // the construction effort itself is security-bounded.
                            lock_order_work += state.held_locks.len();
                            for held in &state.held_locks {
                                edges.entry(held.clone()).or_default().insert(lock.clone());
                            }
                            state.held_locks.push(lock.clone());
                        }
                    }
                    Event::Unlock { id: lock } => {
                        if state.held_locks.last() != Some(lock) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG201",
                                &f.name,
                                at,
                                "non-LIFO or missing lock release",
                            );
                        } else {
                            state.held_locks.pop();
                        }
                    }
                    Event::Cooperate => {
                        // Without a verified pinned-continuation proof, a
                        // cooperative yield cannot cross live loans or locks.
                        if !state.held_locks.is_empty() || !state.loans.is_empty() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG202",
                                &f.name,
                                at,
                                "cooperate with live loans or held locks",
                            );
                        } else {
                            state.uninterrupted = Some(0);
                        }
                    }
                    Event::Suspend => {
                        if !state.loans.is_empty() || !state.held_locks.is_empty() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG203",
                                &f.name,
                                at,
                                "suspend with live loans/locks",
                            );
                        }
                        state.uninterrupted = Some(0);
                    }
                    Event::Compute { units } => {
                        if *units == Some(0) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG303",
                                &f.name,
                                at,
                                "zero-cost compute event cannot attest work",
                            );
                        }
                        state.uninterrupted = state
                            .uninterrupted
                            .and_then(|old| old.checked_add((*units)?));
                        if state.uninterrupted.is_none() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG301",
                                &f.name,
                                at,
                                "unknown/overflowed work bound",
                            );
                        } else if profile != SafetyProfile::General
                            && matches!((state.uninterrupted, f.max_uninterrupted_units), (Some(x), Some(y)) if x > y)
                        {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG302",
                                &f.name,
                                at,
                                "cooperation budget exceeded",
                            );
                        }
                    }
                    Event::Wait { bounded } => {
                        if !bounded || !state.held_locks.is_empty() || !state.loans.is_empty() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG204",
                                &f.name,
                                at,
                                "unbounded wait or wait with live loan/lock",
                            );
                        }
                    }
                    Event::Allocate { bytes } => {
                        if profile == SafetyProfile::Hard && *bytes != Some(0) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG400",
                                &f.name,
                                at,
                                "hard-RT allocation restriction",
                            );
                        } else if profile == SafetyProfile::Soft && bytes.is_none() {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG400",
                                &f.name,
                                at,
                                "unknown soft-RT allocation",
                            );
                        }
                    }
                    Event::UnsafeFfi => diagnostic(
                        &mut diagnostics,
                        "ORES-CFG401",
                        &f.name,
                        at,
                        "unchecked FFI contract",
                    ),
                    Event::Call { target } => {
                        use crate::may_effects::{
                            BLOCK, SUSPEND, UNBOUNDED_WAIT, UNKNOWN, UNSAFE_FFI,
                        };
                        let bits = wait_effects
                            .as_ref()
                            .and_then(|rows| rows.get(target))
                            .copied()
                            .unwrap_or(UNKNOWN);
                        if (!state.loans.is_empty() || !state.held_locks.is_empty())
                            && bits & (BLOCK | SUSPEND | UNBOUNDED_WAIT | UNKNOWN | UNSAFE_FFI) != 0
                        {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG403",
                                &f.name,
                                at,
                                "live loan/lock crosses possible transitive wait or unknown effect",
                            );
                        }
                        // A may-effect summary is not a compositional ownership,
                        // resource identity, cleanup or termination certificate.
                        diagnostic(
                            &mut diagnostics,
                            "ORES-CFG402",
                            &f.name,
                            at,
                            "call lacks compositional proof summary",
                        );
                    }
                    Event::MayFail { error } => {
                        if !valid_identifier(error) || !state.pending_errors.insert(error.clone()) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG500",
                                &f.name,
                                at,
                                "invalid/repeated fallible effect",
                            );
                        }
                    }
                    Event::Catch { error } => {
                        if !state.pending_errors.remove(error) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG501",
                                &f.name,
                                at,
                                "catch without active error",
                            );
                        }
                    }
                    Event::Propagate { error } => {
                        if !f.allow_error_propagation || !state.pending_errors.remove(error) {
                            diagnostic(
                                &mut diagnostics,
                                "ORES-CFG502",
                                &f.name,
                                at,
                                "unapproved propagation",
                            );
                        }
                    }
                    Event::Panic => diagnostic(
                        &mut diagnostics,
                        "ORES-CFG503",
                        &f.name,
                        at,
                        "unchecked panic/supervision path",
                    ),
                }
            }
            let targets = match &block.terminator {
                Terminator::Return => {
                    if !state.loans.is_empty()
                        || !state.held_locks.is_empty()
                        || !state.pending_errors.is_empty()
                    {
                        diagnostic(
                            &mut diagnostics,
                            "ORES-CFG510",
                            &f.name,
                            None,
                            format!("unreleased loan/lock/error at return of {id}"),
                        );
                    }
                    Vec::new()
                }
                Terminator::Jump { target } => vec![target],
                Terminator::Branch {
                    condition,
                    then_block,
                    else_block,
                } => {
                    if !state.owned(condition) || state.active_loans(condition).1 > 0 {
                        diagnostic(
                            &mut diagnostics,
                            "ORES-CFG120",
                            &f.name,
                            None,
                            format!("branch reads unavailable condition {condition}"),
                        );
                    }
                    vec![then_block, else_block]
                }
            };
            for target in targets {
                if let Some(existing) = incoming.get_mut(target) {
                    merge(existing, &state, &f.name, target, &mut diagnostics);
                } else {
                    incoming.insert(target.clone(), state.clone());
                }
            }
        }
    }
    if lock_cycle(&edges) {
        diagnostic(
            &mut diagnostics,
            "ORES-CFG205",
            "<module>",
            None,
            "global lock-order cycle",
        );
    }
    diagnostics.sort_by(|a, b| {
        (
            a.function.as_str(),
            a.event_index,
            a.code,
            a.message.as_str(),
        )
            .cmp(&(
                b.function.as_str(),
                b.event_index,
                b.code,
                b.message.as_str(),
            ))
    });
    CfgReport {
        schema_version: 2,
        assurance_scope: "acyclic_declared_scalar_cfg_only; no source-proof, WCET, scheduler or complete borrow verification",
        admitted_to_static_gate: diagnostics.is_empty(),
        hard_realtime_certified: false,
        diagnostics,
        lock_order_edges: edges.into_iter().map(|(k,v)| (k,v.into_iter().collect())).collect(),
    }
}

/// Upper bounds on explicitly declared compute units between a successful
/// exclusive acquisition and its matched release in the acyclic scalar CFG.
/// This is NOT a wall-clock bound, full work bound or compiler attestation.
/// No implicit cost is assigned to memory, cleanup or resource operations.
#[derive(Debug, PartialEq, Eq)]
pub enum HoldWorkError {
    InvalidCfg,
    UnsupportedHeldEffect,
    Overflow,
    InconsistentHold,
}

/// Restricted candidate analysis. A nested acquisition can itself block;
/// therefore it is rejected while any resource is held. Only explicit
/// positive-cost Compute events may occur inside a held interval.
/// Branch terminators and release are abstract model operations, not
/// measured or bounded real execution time. The existing CFG gate remains
/// authoritative for ownership, effects, ordering, and complete releases.
pub fn declared_hold_compute_bounds(
    program: &CfgProgram,
) -> Result<BTreeMap<String, u64>, HoldWorkError> {
    if !analyze_cfg(program, SafetyProfile::General).admitted_to_static_gate {
        return Err(HoldWorkError::InvalidCfg);
    }
    let mut bounds = BTreeMap::<String, u64>::new();
    for function in &program.functions {
        let (indexes, order) =
            predecessors_and_order(function, &mut Vec::new()).ok_or(HoldWorkError::InvalidCfg)?;
        // A join keeps the maximum cumulative cost for the same held identity.
        // None represents no live acquisition, not an unknown bound.
        let mut incoming = HashMap::<String, Option<(String, u64)>>::new();
        incoming.insert(function.entry.clone(), None);
        for id in order {
            let mut held = incoming.remove(&id).ok_or(HoldWorkError::InvalidCfg)?;
            let block = &function.blocks[*indexes.get(&id).ok_or(HoldWorkError::InvalidCfg)?];
            for event in &block.events {
                match event {
                    Event::Lock { id } if held.is_none() => held = Some((id.clone(), 0)),
                    Event::Unlock { id } => {
                        let (lock, cost) = held.take().ok_or(HoldWorkError::InconsistentHold)?;
                        if lock != *id {
                            return Err(HoldWorkError::InconsistentHold);
                        }
                        bounds
                            .entry(lock)
                            .and_modify(|v| *v = (*v).max(cost))
                            .or_insert(cost);
                    }
                    Event::Compute { units: Some(units) } if held.is_some() && *units > 0 => {
                        let (_, cost) = held.as_mut().ok_or(HoldWorkError::InconsistentHold)?;
                        *cost = cost.checked_add(*units).ok_or(HoldWorkError::Overflow)?;
                    }
                    _ if held.is_some() => return Err(HoldWorkError::UnsupportedHeldEffect),
                    _ => {}
                }
            }
            let targets = match &block.terminator {
                Terminator::Return => {
                    if held.is_some() {
                        return Err(HoldWorkError::InconsistentHold);
                    }
                    Vec::new()
                }
                Terminator::Jump { target } => vec![target],
                Terminator::Branch {
                    then_block,
                    else_block,
                    ..
                } => vec![then_block, else_block],
            };
            for target in targets {
                match incoming.entry(target.clone()) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(held.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        match (entry.get_mut(), &held) {
                            (None, None) => {}
                            (Some((old_id, old)), Some((new_id, new))) if old_id == new_id => {
                                *old = (*old).max(*new);
                            }
                            _ => return Err(HoldWorkError::InconsistentHold),
                        }
                    }
                }
            }
        }
    }
    Ok(bounds)
}

/// Positive abstract cost for each event and the block terminator.
/// The acquisition cost includes its entire bounded post-admission tail;
/// the release cost includes cleanup through physical release.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockCost {
    pub function: String,
    pub block: String,
    pub event_units: Vec<u64>,
    pub terminator_units: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HoldCostError {
    InvalidCfg,
    InvalidInventory,
    UnsupportedHeldEffect,
    Overflow,
    InconsistentHold,
    EvidenceDenied,
}

/// A trusted independent verifier must bind this exact CFG and cost inventory
/// to the compiler-produced typed source, lowering, artifact and target.
/// A caller-supplied allow-all closure is NOT authentication.
pub trait HoldCostEvidence {
    fn attest(&mut self, program: &CfgProgram, costs: &[BlockCost]) -> bool;
}

/// Conditional per-lock abstract-work estimate for a closed acyclic scalar
/// profile. Every event and terminator requires a positive cost. The verifier
/// must establish completeness, including implicit effects and physical release.
/// Not a WCET or scheduler certificate; no nested resource acquisition,
/// suspension, opaque call, allocation, or unchecked cleanup while held.
pub fn verified_hold_cost_bounds(
    program: &CfgProgram,
    costs: &[BlockCost],
    evidence: &mut dyn HoldCostEvidence,
) -> Result<BTreeMap<String, u64>, HoldCostError> {
    if !analyze_cfg(program, SafetyProfile::General).admitted_to_static_gate {
        return Err(HoldCostError::InvalidCfg);
    }
    let expected = program
        .functions
        .iter()
        .map(|f| f.blocks.len())
        .sum::<usize>();
    if costs.len() != expected {
        return Err(HoldCostError::InvalidInventory);
    }
    let mut rows = BTreeMap::new();
    for row in costs {
        if !valid_identifier(&row.function)
            || !valid_identifier(&row.block)
            || row.terminator_units == 0
            || rows
                .insert((row.function.as_str(), row.block.as_str()), row)
                .is_some()
        {
            return Err(HoldCostError::InvalidInventory);
        }
    }
    // Validate every row before computing or invoking the external verifier.
    for function in &program.functions {
        for block in &function.blocks {
            let row = rows
                .get(&(function.name.as_str(), block.id.as_str()))
                .ok_or(HoldCostError::InvalidInventory)?;
            if row.event_units.len() != block.events.len() || row.event_units.contains(&0) {
                return Err(HoldCostError::InvalidInventory);
            }
            for (event, cost) in block.events.iter().zip(&row.event_units) {
                if matches!(event, Event::Compute { units: Some(u) } if u > cost) {
                    return Err(HoldCostError::InvalidInventory);
                }
            }
        }
    }
    let mut bounds = BTreeMap::<String, u64>::new();
    for function in &program.functions {
        let (indexes, order) =
            predecessors_and_order(function, &mut Vec::new()).ok_or(HoldCostError::InvalidCfg)?;
        let mut incoming = HashMap::<String, Option<(String, u64)>>::new();
        incoming.insert(function.entry.clone(), None);
        for id in order {
            let mut held = incoming.remove(&id).ok_or(HoldCostError::InvalidCfg)?;
            let block = &function.blocks[*indexes.get(&id).ok_or(HoldCostError::InvalidCfg)?];
            let row = rows[&(function.name.as_str(), id.as_str())];
            for (event, cost) in block.events.iter().zip(&row.event_units) {
                match event {
                    Event::Lock { id } if held.is_none() => held = Some((id.clone(), *cost)),
                    Event::Unlock { id } => {
                        let (lock, work) = held.take().ok_or(HoldCostError::InconsistentHold)?;
                        if lock != *id {
                            return Err(HoldCostError::InconsistentHold);
                        }
                        let total = work.checked_add(*cost).ok_or(HoldCostError::Overflow)?;
                        bounds
                            .entry(lock)
                            .and_modify(|v| *v = (*v).max(total))
                            .or_insert(total);
                    }
                    Event::Compute { .. }
                    | Event::Read { .. }
                    | Event::Write { .. }
                    | Event::Borrow { .. }
                    | Event::EndBorrow { .. }
                    | Event::Define { .. }
                    | Event::Move { .. }
                        if held.is_some() =>
                    {
                        let (_, work) = held.as_mut().ok_or(HoldCostError::InconsistentHold)?;
                        *work = work.checked_add(*cost).ok_or(HoldCostError::Overflow)?;
                    }
                    _ if held.is_some() => return Err(HoldCostError::UnsupportedHeldEffect),
                    _ => {}
                }
            }
            if let Some((_, work)) = held.as_mut() {
                *work = work
                    .checked_add(row.terminator_units)
                    .ok_or(HoldCostError::Overflow)?;
            }
            let targets = match &block.terminator {
                Terminator::Return => {
                    if held.is_some() {
                        return Err(HoldCostError::InconsistentHold);
                    }
                    Vec::new()
                }
                Terminator::Jump { target } => vec![target],
                Terminator::Branch {
                    then_block,
                    else_block,
                    ..
                } => vec![then_block, else_block],
            };
            for target in targets {
                match incoming.entry(target.clone()) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(held.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        match (entry.get_mut(), &held) {
                            (None, None) => {}
                            (Some((old_id, old)), Some((new_id, new))) if old_id == new_id => {
                                *old = (*old).max(*new);
                            }
                            _ => return Err(HoldCostError::InconsistentHold),
                        }
                    }
                }
            }
        }
    }
    if !evidence.attest(program, costs) {
        return Err(HoldCostError::EvidenceDenied);
    }
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    #[test]
    fn complete_hold_cost_counts_acquire_branch_memory_and_release() {
        struct Evidence {
            allowed: bool,
            calls: usize,
        }
        impl HoldCostEvidence for Evidence {
            fn attest(&mut self, _: &CfgProgram, _: &[BlockCost]) -> bool {
                self.calls += 1;
                self.allowed
            }
        }
        let p: CfgProgram = serde_json::from_str(&base(r#"[
          {"id":"a","events":[{"kind":"define","place":"cond"},{"kind":"lock","id":"L"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"write","place":"cond"}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[{"kind":"compute","units":3}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"unlock","id":"L"}],"terminator":{"kind":"return"}}
        ]"#)).unwrap();
        let mut costs = vec![
            BlockCost {
                function: "f".into(),
                block: "a".into(),
                event_units: vec![100, 2],
                terminator_units: 3,
            },
            BlockCost {
                function: "f".into(),
                block: "b".into(),
                event_units: vec![7],
                terminator_units: 4,
            },
            BlockCost {
                function: "f".into(),
                block: "c".into(),
                event_units: vec![3],
                terminator_units: 2,
            },
            BlockCost {
                function: "f".into(),
                block: "d".into(),
                event_units: vec![5],
                terminator_units: 100,
            },
        ];
        let mut e = Evidence {
            allowed: true,
            calls: 0,
        };
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e).unwrap()["L"],
            21
        );
        assert_eq!(e.calls, 1);
        costs.swap(0, 3);
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e).unwrap()["L"],
            21
        );
        e.allowed = false;
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e),
            Err(HoldCostError::EvidenceDenied)
        );
        assert_eq!(e.calls, 3);
        costs[0].terminator_units = 0;
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e),
            Err(HoldCostError::InvalidInventory)
        );
        costs[0].terminator_units = 100;
        costs[2].event_units[0] = 2;
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e),
            Err(HoldCostError::InvalidInventory)
        );
        costs[2].event_units[0] = 3;
        costs[0].event_units[0] = u64::MAX;
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e),
            Err(HoldCostError::Overflow)
        );
        costs[0].event_units[0] = 5;
        costs[0].block = "b".into();
        assert_eq!(
            verified_hold_cost_bounds(&p, &costs, &mut e),
            Err(HoldCostError::InvalidInventory)
        );
        assert_eq!(e.calls, 3);
    }

    #[test]
    fn hold_cost_matches_wide_integer_path_oracle() {
        struct Evidence(usize);
        impl HoldCostEvidence for Evidence {
            fn attest(&mut self, _: &CfgProgram, _: &[BlockCost]) -> bool {
                self.0 += 1;
                true
            }
        }
        let p: CfgProgram = serde_json::from_str(&base(r#"[
          {"id":"a","events":[{"kind":"define","place":"cond"},{"kind":"lock","id":"L"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"compute","units":1}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[{"kind":"compute","units":1}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"unlock","id":"L"}],"terminator":{"kind":"return"}}
        ]"#)).unwrap();
        let values = [1_u64, 2, 64, u64::MAX];
        let mut accepted = 0;
        let mut rejected = 0;
        let mut e = Evidence(0);
        for code in 0..4_usize.pow(7) {
            let mut x = code;
            let w = std::array::from_fn::<_, 7, _>(|_| {
                let v = values[x % 4];
                x /= 4;
                v
            });
            let costs = vec![
                BlockCost {
                    function: "f".into(),
                    block: "a".into(),
                    event_units: vec![1, w[0]],
                    terminator_units: w[1],
                },
                BlockCost {
                    function: "f".into(),
                    block: "b".into(),
                    event_units: vec![w[2]],
                    terminator_units: w[3],
                },
                BlockCost {
                    function: "f".into(),
                    block: "c".into(),
                    event_units: vec![w[4]],
                    terminator_units: w[5],
                },
                BlockCost {
                    function: "f".into(),
                    block: "d".into(),
                    event_units: vec![w[6]],
                    terminator_units: 1,
                },
            ];
            let wide = w.map(u128::from);
            let oracle = (wide[0] + wide[1] + wide[2] + wide[3] + wide[6])
                .max(wide[0] + wide[1] + wide[4] + wide[5] + wide[6]);
            let result = verified_hold_cost_bounds(&p, &costs, &mut e);
            match u64::try_from(oracle) {
                Ok(expected) => {
                    assert_eq!(result.unwrap()["L"], expected);
                    accepted += 1;
                }
                Err(_) => {
                    assert_eq!(result, Err(HoldCostError::Overflow));
                    rejected += 1;
                }
            }
        }
        assert_eq!((accepted, rejected, e.0), (2187, 14197, 2187));
    }

    #[test]
    fn hold_work_uses_worst_branch_and_excludes_outside_compute() {
        let p: CfgProgram = serde_json::from_str(&base(r#"[
          {"id":"a","events":[{"kind":"define","place":"cond"},{"kind":"compute","units":100},{"kind":"lock","id":"L"},{"kind":"compute","units":2}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"compute","units":7}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[{"kind":"compute","units":3}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"compute","units":4},{"kind":"unlock","id":"L"},{"kind":"compute","units":100},{"kind":"lock","id":"L"},{"kind":"compute","units":1},{"kind":"unlock","id":"L"}],"terminator":{"kind":"return"}}
        ]"#)).unwrap();
        assert_eq!(declared_hold_compute_bounds(&p).unwrap()["L"], 13);
    }

    #[test]
    fn hold_work_rejects_unsupported_effects_and_unbalanced_paths() {
        for events in [
            r#"{"kind":"lock","id":"inner"},{"kind":"unlock","id":"inner"}"#,
            r#"{"kind":"allocate","bytes":0}"#,
            r#"{"kind":"define","place":"x"}"#,
            r#"{"kind":"compute","units":null}"#,
            r#"{"kind":"compute","units":18446744073709551615},{"kind":"compute","units":1}"#,
            r#"{"kind":"wait","bounded":true}"#,
            r#"{"kind":"call","target":"f"}"#,
        ] {
            let blocks = format!(
                r#"[{{"id":"a","events":[{{"kind":"lock","id":"L"}},{events},{{"kind":"unlock","id":"L"}}],"terminator":{{"kind":"return"}}}}]"#
            );
            let p: CfgProgram = serde_json::from_str(&base(&blocks)).unwrap();
            assert!(declared_hold_compute_bounds(&p).is_err(), "{events}");
        }
        let p: CfgProgram = serde_json::from_str(&base(
            r#"[{"id":"a","events":[{"kind":"lock","id":"L"}],"terminator":{"kind":"return"}}]"#,
        ))
        .unwrap();
        assert_eq!(
            declared_hold_compute_bounds(&p),
            Err(HoldWorkError::InvalidCfg)
        );
    }

    use super::*;
    fn run(body: &str, mode: SafetyProfile) -> CfgReport {
        let program: CfgProgram = serde_json::from_str(body).unwrap();
        analyze_cfg(&program, mode)
    }
    fn base(blocks: &str) -> String {
        format!(
            r#"{{"schema_version":2,"effects_complete":true,"functions":[{{"name":"f","entry":"a","max_uninterrupted_units":10,"allow_error_propagation":false,"blocks":{blocks}}}]}}"#
        )
    }
    fn has(r: &CfgReport, code: &str) -> bool {
        r.diagnostics.iter().any(|d| d.code == code)
    }
    #[test]
    fn oversized_function_manifest_exits_before_cfg_traversal() {
        let mut program: CfgProgram = serde_json::from_str(&base(
            r#"[{"id":"a","events":[],"terminator":{"kind":"return"}}]"#,
        ))
        .unwrap();
        while program.functions.len() <= MAX_FUNCTIONS {
            program.functions.push(CfgFunction {
                name: format!("f{}", program.functions.len()),
                entry: "a".into(),
                max_uninterrupted_units: Some(10),
                allow_error_propagation: false,
                blocks: Vec::new(),
            });
        }
        let report = analyze_cfg(&program, SafetyProfile::General);
        assert!(!report.admitted_to_static_gate);
        assert!(has(&report, "ORES-CFG000"));
        assert_eq!(report.diagnostics.len(), 1);
    }

    #[test]
    fn global_event_budget_is_enforced_for_library_callers() {
        let mut p: CfgProgram = serde_json::from_str(&base(
            r#"[{"id":"a","events":[],"terminator":{"kind":"return"}}]"#,
        ))
        .unwrap();
        p.functions[0].blocks[0].events = std::iter::repeat_with(|| Event::Cooperate)
            .take(MAX_MODULE_EVENTS + 1)
            .collect();
        let r = analyze_cfg(&p, SafetyProfile::General);
        assert!(!r.admitted_to_static_gate);
        assert!(has(&r, "ORES-CFG010"));
        assert!(!r.hard_realtime_certified);
    }

    #[test]
    fn transitive_call_wait_hazards_preserve_existing_fail_closed_gate() {
        fn function(name: &str, events: Vec<Event>) -> CfgFunction {
            CfgFunction {
                name: name.into(),
                entry: "a".into(),
                max_uninterrupted_units: Some(10),
                allow_error_propagation: false,
                blocks: vec![CfgBlock {
                    id: "a".into(),
                    events,
                    terminator: Terminator::Return,
                }],
            }
        }
        for held in [0, 1, 2] {
            for (leaf, hazard) in [
                (vec![Event::Wait { bounded: true }], true),
                (vec![Event::Suspend], true),
                (vec![Event::Cooperate], true),
                (vec![Event::Wait { bounded: false }], true),
                (vec![Event::UnsafeFfi], true),
                (
                    vec![Event::Call {
                        target: "external".into(),
                    }],
                    true,
                ),
                (
                    vec![
                        Event::Lock { id: "L".into() },
                        Event::Unlock { id: "L".into() },
                    ],
                    true,
                ),
                (vec![Event::Compute { units: Some(1) }], false),
            ] {
                let mut events = vec![Event::Define { place: "x".into() }];
                if held == 1 {
                    events.push(Event::Borrow {
                        place: "x".into(),
                        loan: "loan".into(),
                        mutable: true,
                    });
                } else if held == 2 {
                    events.push(Event::Lock { id: "outer".into() });
                }
                events.push(Event::Call {
                    target: "middle".into(),
                });
                if held == 1 {
                    events.push(Event::EndBorrow {
                        loan: "loan".into(),
                    });
                } else if held == 2 {
                    events.push(Event::Unlock { id: "outer".into() });
                }
                let program = CfgProgram {
                    schema_version: 2,
                    effects_complete: true,
                    functions: vec![
                        function("root", events),
                        function(
                            "middle",
                            vec![Event::Call {
                                target: "leaf".into(),
                            }],
                        ),
                        function("leaf", leaf),
                    ],
                };
                let r = analyze_cfg(&program, SafetyProfile::General);
                assert_eq!(
                    r.diagnostics
                        .iter()
                        .any(|d| d.function == "root" && d.code == "ORES-CFG403"),
                    held != 0 && hazard
                );
                assert!(r
                    .diagnostics
                    .iter()
                    .any(|d| d.function == "root" && d.code == "ORES-CFG402"));
                assert!(!r.admitted_to_static_gate);
            }
        }
    }
    #[test]
    fn bounded_wait_requires_all_loans_ended_on_cfg_paths() {
        for mutable in [false, true] {
            for release_first in [false, true] {
                let borrow =
                    format!(r#"{{"kind":"borrow","place":"x","loan":"a","mutable":{mutable}}}"#);
                let end = r#"{"kind":"end_borrow","loan":"a"}"#;
                let wait = r#"{"kind":"wait","bounded":true}"#;
                let events = if release_first {
                    format!("{borrow},{end},{wait}")
                } else {
                    format!("{borrow},{wait},{end}")
                };
                let blocks = format!(
                    r#"[{{"id":"a","events":[{{"kind":"define","place":"x"}}],"terminator":{{"kind":"jump","target":"b"}}}},{{"id":"b","events":[{events}],"terminator":{{"kind":"return"}}}}]"#
                );
                let r = run(&base(&blocks), SafetyProfile::General);
                assert_eq!(has(&r, "ORES-CFG204"), !release_first);
                assert_eq!(
                    r.admitted_to_static_gate, release_first,
                    "{:?}",
                    r.diagnostics
                );
            }
        }
    }
    #[test]
    fn straight_line_valid() {
        let r = run(
            &base(
                r#"[{"id":"a","events":[{"kind":"define","place":"x"},{"kind":"read","place":"x"}],"terminator":{"kind":"return"}}]"#,
            ),
            SafetyProfile::Hard,
        );
        assert!(r.admitted_to_static_gate, "{:?}", r.diagnostics);
        assert!(!r.hard_realtime_certified);
    }
    #[test]
    fn valid_diamond_with_balanced_borrows() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[{"kind":"define","place":"x"},{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"borrow","place":"x","loan":"r","mutable":false},{"kind":"end_borrow","loan":"r"}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[{"kind":"read","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"read","place":"x"}],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::Hard,
        );
        assert!(r.admitted_to_static_gate, "{:?}", r.diagnostics);
    }
    #[test]
    fn use_after_move_across_branch_rejected() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[{"kind":"define","place":"x"},{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"move","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"read","place":"x"}],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG111"), "{:?}", r.diagnostics);
    }
    #[test]
    fn different_branch_definitions_require_validated_phi() {
        let r = run(
            &base(
                r#"[
              {"id":"a","events":[{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
              {"id":"b","events":[{"kind":"define","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
              {"id":"c","events":[{"kind":"define","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
              {"id":"d","events":[{"kind":"read","place":"x"}],"terminator":{"kind":"return"}}
            ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG103"), "{:?}", r.diagnostics);
        assert!(has(&r, "ORES-CFG111"), "{:?}", r.diagnostics);
    }
    #[test]
    fn different_branch_definitions_are_not_reconciled_by_join_order() {
        let r = run(
            &base(
                r#"[
              {"id":"a","events":[{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"z","else_block":"b"}},
              {"id":"z","events":[{"kind":"define","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
              {"id":"b","events":[{"kind":"define","place":"x"}],"terminator":{"kind":"jump","target":"d"}},
              {"id":"d","events":[{"kind":"read","place":"x"}],"terminator":{"kind":"return"}}
            ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG103"), "{:?}", r.diagnostics);
    }
    #[test]
    fn live_loan_disagreement_at_join_rejected() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[{"kind":"define","place":"x"},{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"borrow","place":"x","loan":"r","mutable":false}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG100"));
    }
    #[test]
    fn max_path_cost_not_sum_and_cooperation_budget() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"compute","units":7}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[{"kind":"compute","units":9}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[{"kind":"compute","units":2}],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::Hard,
        );
        assert!(has(&r, "ORES-CFG302"), "{:?}", r.diagnostics);
    }
    #[test]
    fn cycles_rejected_not_assumed_bounded() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[],"terminator":{"kind":"jump","target":"b"}},
          {"id":"b","events":[{"kind":"cooperate"}],"terminator":{"kind":"jump","target":"b"}}
        ]"#,
            ),
            SafetyProfile::Hard,
        );
        assert!(has(&r, "ORES-CFG007"));
    }
    #[test]
    fn unreachable_and_missing_block_rejected() {
        let x = run(
            &base(
                r#"[
          {"id":"a","events":[],"terminator":{"kind":"return"}},
          {"id":"b","events":[],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&x, "ORES-CFG008"));
        let y = run(
            &base(r#"[{"id":"a","events":[],"terminator":{"kind":"jump","target":"z"}}]"#),
            SafetyProfile::General,
        );
        assert!(has(&y, "ORES-CFG005"));
    }
    #[test]
    fn loan_across_suspend_and_conflicts_rejected() {
        let r = run(
            &base(
                r#"[{"id":"a","events":[
          {"kind":"define","place":"x"},
          {"kind":"borrow","place":"x","loan":"r","mutable":false},
          {"kind":"borrow","place":"x","loan":"w","mutable":true},
          {"kind":"suspend"},
          {"kind":"end_borrow","loan":"r"}
        ],"terminator":{"kind":"return"}}]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG114"));
        assert!(has(&r, "ORES-CFG203"));
    }
    #[test]
    fn zero_cost_compute_is_rejected_by_every_profile() {
        let fixture = base(
            r#"[{"id":"a","events":[{"kind":"compute","units":0}],"terminator":{"kind":"return"}}]"#,
        );
        for profile in [
            SafetyProfile::General,
            SafetyProfile::Soft,
            SafetyProfile::Hard,
        ] {
            let report = run(&fixture, profile);
            assert!(has(&report, "ORES-CFG303"));
            assert!(!report.admitted_to_static_gate);
        }
    }

    #[test]
    fn unknown_call_does_not_get_safety_certificate() {
        let r = run(
            &base(
                r#"[{"id":"a","events":[{"kind":"call","target":"callee"}],"terminator":{"kind":"return"}}]"#,
            ),
            SafetyProfile::Hard,
        );
        assert!(has(&r, "ORES-CFG402"));
        assert!(!r.hard_realtime_certified);
    }
    #[test]
    fn lock_depth_limit_rejects_quadratic_graph_growth() {
        let mut p: CfgProgram = serde_json::from_str(&base(
            r#"[{"id":"a","events":[],"terminator":{"kind":"return"}}]"#,
        ))
        .unwrap();
        p.functions[0].blocks[0].events = (0..=MAX_HELD_LOCKS)
            .map(|i| Event::Lock {
                id: format!("L{i}"),
            })
            .collect();
        let r = analyze_cfg(&p, SafetyProfile::General);
        assert!(has(&r, "ORES-CFG206"));
        assert!(!r.admitted_to_static_gate);
    }

    #[test]
    fn global_lock_order_work_limit_rejects_repeated_acquisitions() {
        let mut p: CfgProgram = serde_json::from_str(&base(
            r#"[{"id":"a","events":[],"terminator":{"kind":"return"}}]"#,
        ))
        .unwrap();
        let mut events = Vec::new();
        for repeat in 0..10 {
            for level in 0..MAX_HELD_LOCKS {
                events.push(Event::Lock {
                    id: format!("L{repeat}_{level}"),
                });
            }
            for level in (0..MAX_HELD_LOCKS).rev() {
                events.push(Event::Unlock {
                    id: format!("L{repeat}_{level}"),
                });
            }
        }
        p.functions[0].blocks[0].events = events;
        let report = analyze_cfg(&p, SafetyProfile::General);
        assert!(has(&report, "ORES-CFG206"));
        assert!(!report.admitted_to_static_gate);
    }

    #[test]
    fn deep_lock_order_graph_is_checked_without_recursive_dfs() {
        let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for i in 0..10_000 {
            edges
                .entry(format!("L{i}"))
                .or_default()
                .insert(format!("L{}", i + 1));
        }
        assert!(!lock_cycle(&edges), "a long path is not a cycle");
        edges
            .entry("L10000".into())
            .or_default()
            .insert("L0".into());
        assert!(lock_cycle(&edges), "the closing edge creates a cycle");
    }

    #[test]
    fn lock_cycle_across_functions_rejected() {
        let x = r#"{"schema_version":2,"effects_complete":true,"functions":[
          {"name":"f","entry":"a","max_uninterrupted_units":10,"allow_error_propagation":false,
          "blocks":[{"id":"a","events":[{"kind":"lock","id":"X"},{"kind":"lock","id":"Y"},{"kind":"unlock","id":"Y"},{"kind":"unlock","id":"X"}],"terminator":{"kind":"return"}}]},
          {"name":"g","entry":"a","max_uninterrupted_units":10,"allow_error_propagation":false,
          "blocks":[{"id":"a","events":[{"kind":"lock","id":"Y"},{"kind":"lock","id":"X"},{"kind":"unlock","id":"X"},{"kind":"unlock","id":"Y"}],"terminator":{"kind":"return"}}]}
        ]}"#;
        assert!(has(&run(x, SafetyProfile::General), "ORES-CFG205"));
    }
    #[test]
    fn cooperative_yield_rejects_live_loan_even_when_later_released() {
        let r = run(
            &base(
                r#"[{"id":"a","events":[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"l","mutable":false},{"kind":"cooperate"},{"kind":"end_borrow","loan":"l"}],"terminator":{"kind":"return"}}]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG202"));
        assert!(!r.admitted_to_static_gate);
    }

    #[test]
    fn cooperative_yield_after_end_borrow_is_valid() {
        let r = run(
            &base(
                r#"[{"id":"a","events":[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"l","mutable":false},{"kind":"end_borrow","loan":"l"},{"kind":"cooperate"}],"terminator":{"kind":"return"}}]"#,
            ),
            SafetyProfile::General,
        );
        assert!(r.admitted_to_static_gate, "{:?}", r.diagnostics);
    }

    #[test]
    fn error_paths_must_balance() {
        let r = run(
            &base(
                r#"[
          {"id":"a","events":[{"kind":"define","place":"cond"}],"terminator":{"kind":"branch","condition":"cond","then_block":"b","else_block":"c"}},
          {"id":"b","events":[{"kind":"may_fail","error":"e"}],"terminator":{"kind":"jump","target":"d"}},
          {"id":"c","events":[],"terminator":{"kind":"jump","target":"d"}},
          {"id":"d","events":[],"terminator":{"kind":"return"}}
        ]"#,
            ),
            SafetyProfile::General,
        );
        assert!(has(&r, "ORES-CFG102"));
    }
}
