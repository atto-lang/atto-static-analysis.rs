//! Conservative safety admission for complete, *straight-line* MIR event traces.
//! This is not a full CFG borrow checker or a global deadlock/WCET proof.
//! Unknown calls, paths and lock identities are rejected, never assumed safe.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_SAFETY_FUNCTIONS: usize = 4096;
const MAX_SAFETY_EVENTS: usize = 100_000;
const MAX_SAFETY_NAME_BYTES: usize = 256;
const MAX_HELD_LOCKS: usize = 64;
const MAX_LOCK_ORDER_WORK: usize = 16_384;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyProgram {
    pub schema_version: u32,
    /// Caller attests that the IR enumerates all relevant effects. Input alone
    /// cannot independently verify this claim; the compiler must prove it.
    pub effects_complete: bool,
    pub functions: Vec<SafetyFunction>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyFunction {
    pub name: String,
    /// Only a validated straight-line CFG is admissible in this prototype.
    pub control_flow: String,
    /// Maximum allowed abstract compute units without a cooperative checkpoint.
    pub max_uninterrupted_units: Option<u64>,
    pub allow_error_propagation: bool,
    pub events: Vec<Event>,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Define {
        place: String,
    },
    Read {
        place: String,
    },
    Write {
        place: String,
    },
    Move {
        place: String,
    },
    Borrow {
        place: String,
        loan: String,
        mutable: bool,
    },
    EndBorrow {
        loan: String,
    },
    ActorTransfer {
        place: String,
        mutable: bool,
    },
    Lock {
        id: String,
    },
    Unlock {
        id: String,
    },
    Compute {
        units: Option<u64>,
    },
    Cooperate,
    Suspend,
    /// Potential suspension, even when completion has a declared bound.
    /// This schema has no pinned-loan or non-suspending wait witness.
    Wait {
        bounded: bool,
    },
    Allocate {
        bytes: Option<u64>,
    },
    UnsafeFfi,
    /// Calls without a validated interprocedural summary are a proof gap.
    Call {
        target: String,
    },
    /// A named, fallible effect must be handled or explicitly propagated.
    MayFail {
        error: String,
    },
    Catch {
        error: String,
    },
    Propagate {
        error: String,
    },
    Panic,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SafetyProfile {
    General,
    Soft,
    Hard,
}
#[derive(Debug, Serialize)]
pub struct SafetyDiagnostic {
    pub code: &'static str,
    pub function: String,
    pub event_index: Option<usize>,
    pub message: String,
    pub severity: &'static str,
}
#[derive(Debug, Serialize)]
pub struct SafetyReport {
    pub schema_version: u32,
    pub assurance_scope: &'static str,
    /// This refers to modeled static admission only, never hard-RT certification.
    pub admitted_to_static_gate: bool,
    pub hard_realtime_certified: bool,
    pub diagnostics: Vec<SafetyDiagnostic>,
    pub lock_order_edges: BTreeMap<String, Vec<String>>,
}
#[derive(Default)]
struct State {
    values: HashMap<String, bool>, // true means still owned, false means moved
    loans: HashMap<String, (String, bool)>,
    held_locks: Vec<String>,
    failures: HashSet<String>,
    compute_since_checkpoint: Option<u64>,
}
fn report(
    diags: &mut Vec<SafetyDiagnostic>,
    code: &'static str,
    name: &str,
    index: Option<usize>,
    severity: &'static str,
    message: impl Into<String>,
) {
    diags.push(SafetyDiagnostic {
        code,
        function: name.to_owned(),
        event_index: index,
        severity,
        message: message.into(),
    });
}
fn active_loans(state: &State, place: &str) -> (usize, usize) {
    state
        .loans
        .values()
        .fold((0, 0), |(shared, mutable), (p, m)| {
            if p == place {
                if *m {
                    (shared, mutable + 1)
                } else {
                    (shared + 1, mutable)
                }
            } else {
                (shared, mutable)
            }
        })
}
fn check_owned(state: &State, place: &str) -> bool {
    state.values.get(place) == Some(&true)
}
// Keep the counterexample path while avoiding recursive DFS on untrusted IR.
fn cycle(edges: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    struct Frame<'a> {
        node: &'a str,
        targets: Vec<&'a str>,
        next: usize,
    }
    fn successors<'a>(edges: &'a BTreeMap<String, BTreeSet<String>>, node: &str) -> Vec<&'a str> {
        edges
            .get(node)
            .map(|targets| targets.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    let mut marks: HashMap<&str, u8> = HashMap::new();
    for root in edges.keys().map(String::as_str) {
        if marks.contains_key(root) {
            continue;
        }
        marks.insert(root, 1);
        let mut stack = vec![Frame {
            node: root,
            targets: successors(edges, root),
            next: 0,
        }];
        while let Some(frame) = stack.last_mut() {
            if frame.next == frame.targets.len() {
                marks.insert(frame.node, 2);
                stack.pop();
                continue;
            }
            let target = frame.targets[frame.next];
            frame.next += 1;
            match marks.get(target).copied() {
                Some(1) => {
                    let at = stack.iter().position(|f| f.node == target).unwrap_or(0);
                    let mut chain: Vec<String> =
                        stack[at..].iter().map(|f| f.node.to_owned()).collect();
                    chain.push(target.to_owned());
                    return Some(chain);
                }
                Some(2) => {}
                _ => {
                    marks.insert(target, 1);
                    stack.push(Frame {
                        node: target,
                        targets: successors(edges, target),
                        next: 0,
                    });
                }
            }
        }
    }
    None
}
pub fn analyze_safety(program: &SafetyProgram, profile: SafetyProfile) -> SafetyReport {
    let mut diagnostics = Vec::new();
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut lock_order_work = 0usize;
    if program.schema_version != 1 || !program.effects_complete {
        report(
            &mut diagnostics,
            "ORES-SAF001",
            "<module>",
            None,
            "error",
            "unsupported schema or effect manifest is not marked complete",
        );
    }
    // A manifest with no functions is not a whole-program safety proof.
    // Apply global bounds before per-event analysis to avoid unbounded work
    // from callers that invoke the library directly rather than via the CLI.
    let event_count = program.functions.iter().fold(0usize, |total, function| {
        total.saturating_add(function.events.len())
    });
    if program.functions.is_empty()
        || program.functions.len() > MAX_SAFETY_FUNCTIONS
        || event_count > MAX_SAFETY_EVENTS
    {
        report(
            &mut diagnostics,
            "ORES-SAF004",
            "<module>",
            None,
            "error",
            "empty or oversized safety IR function/event manifest",
        );
        return SafetyReport {
            schema_version: 1,
            assurance_scope:
                "checked_linear_effect_ir_only; no CFG, WCET, scheduler, runtime or dynamic wait proof",
            admitted_to_static_gate: false,
            hard_realtime_certified: false,
            diagnostics,
            lock_order_edges: BTreeMap::new(),
        };
    }
    let mut function_names = HashSet::new();
    for function in &program.functions {
        if function.name.trim().is_empty()
            || function.name.len() > MAX_SAFETY_NAME_BYTES
            || !function_names.insert(&function.name)
        {
            report(
                &mut diagnostics,
                "ORES-SAF002",
                &function.name,
                None,
                "error",
                "duplicate, blank or oversized function name",
            );
        }
        if function.control_flow != "linear" {
            report(
                &mut diagnostics,
                "ORES-SAF003",
                &function.name,
                None,
                "error",
                "control flow requires CFG-sensitive analysis; only checked linear IR is accepted",
            );
            continue;
        }
        let mut state = State {
            compute_since_checkpoint: Some(0),
            ..State::default()
        };
        for (i, event) in function.events.iter().enumerate() {
            let err = |diags: &mut Vec<SafetyDiagnostic>, code, reason: String| {
                report(diags, code, &function.name, Some(i), "error", reason)
            };
            match event {
                Event::Define { place } => {
                    if place.is_empty() || state.values.contains_key(place) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF100",
                            format!("invalid or redeclared owned place '{place}'"),
                        );
                    } else {
                        state.values.insert(place.clone(), true);
                    }
                }
                Event::Read { place } => {
                    if !check_owned(&state, place) || active_loans(&state, place).1 > 0 {
                        err(
                            &mut diagnostics,
                            "ORES-SAF101",
                            format!("read of unavailable or mutably loaned place '{place}'"),
                        );
                    }
                }
                Event::Write { place } => {
                    if !check_owned(&state, place) || active_loans(&state, place) != (0, 0) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF102",
                            format!("write while moved or borrowed: '{place}'"),
                        );
                    }
                }
                Event::Move { place } => {
                    if !check_owned(&state, place) || active_loans(&state, place) != (0, 0) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF103",
                            format!("move while unavailable or borrowed: '{place}'"),
                        );
                    } else {
                        state.values.insert(place.clone(), false);
                    }
                }
                Event::Borrow {
                    place,
                    loan,
                    mutable,
                } => {
                    let (shared, exclusive) = active_loans(&state, place);
                    if loan.is_empty()
                        || state.loans.contains_key(loan)
                        || !check_owned(&state, place)
                        || (if *mutable {
                            shared > 0 || exclusive > 0
                        } else {
                            exclusive > 0
                        })
                    {
                        err(
                            &mut diagnostics,
                            "ORES-SAF104",
                            format!("conflicting or invalid loan '{loan}' on '{place}'"),
                        );
                    } else {
                        state.loans.insert(loan.clone(), (place.clone(), *mutable));
                    }
                }
                Event::EndBorrow { loan } => {
                    if state.loans.remove(loan).is_none() {
                        err(
                            &mut diagnostics,
                            "ORES-SAF105",
                            format!("ending unknown or already ended loan '{loan}'"),
                        );
                    }
                }
                Event::ActorTransfer { place, mutable } => {
                    if !check_owned(&state, place)
                        || *mutable
                        || active_loans(&state, place) != (0, 0)
                    {
                        err(&mut diagnostics, "ORES-SAF106", format!("actor boundary transfer requires a valid, independently proven immutable share: '{place}'"));
                    } else {
                        // An immutable transfer is *not* automatically safe: the domain
                        // and freeze proofs are unavailable in v1.
                        err(
                            &mut diagnostics,
                            "ORES-SAF107",
                            format!("share domain/freeze proof missing for '{place}'"),
                        );
                    }
                }
                Event::Lock { id } => {
                    if id.trim().is_empty() || state.held_locks.contains(id) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF200",
                            format!("invalid/reentrant lock acquisition '{id}'"),
                        );
                    } else if state.held_locks.len() >= MAX_HELD_LOCKS
                        || lock_order_work.saturating_add(state.held_locks.len())
                            > MAX_LOCK_ORDER_WORK
                    {
                        err(
                            &mut diagnostics,
                            "ORES-SAF205",
                            "lock nesting or global lock-order graph budget exceeded".into(),
                        );
                    } else {
                        // Account for attempted pairs, including duplicates, to
                        // bound the construction work before allocating graph edges.
                        lock_order_work += state.held_locks.len();
                        for prior in &state.held_locks {
                            edges.entry(prior.clone()).or_default().insert(id.clone());
                        }
                        state.held_locks.push(id.clone());
                    }
                }
                Event::Unlock { id } => {
                    if state.held_locks.last() != Some(id) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF201",
                            format!("unbalanced or non-LIFO lock release '{id}'"),
                        );
                    } else {
                        state.held_locks.pop();
                    }
                }
                Event::Compute { units } => {
                    if *units == Some(0) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF304",
                            "zero-cost compute event cannot attest completed work".into(),
                        );
                    }
                    state.compute_since_checkpoint = state
                        .compute_since_checkpoint
                        .and_then(|x| x.checked_add(units.as_ref().copied()?));
                    if state.compute_since_checkpoint.is_none() {
                        err(
                            &mut diagnostics,
                            "ORES-SAF300",
                            "compute bound unknown or overflowed".into(),
                        );
                    }
                    if profile != SafetyProfile::General {
                        if let (Some(actual), Some(max)) = (
                            state.compute_since_checkpoint,
                            function.max_uninterrupted_units,
                        ) {
                            if actual > max {
                                err(&mut diagnostics, "ORES-SAF301", format!("cooperation bound exceeded: {actual} > {max} abstract units"));
                            }
                        }
                    }
                }
                Event::Cooperate => {
                    // A scheduler checkpoint may park. An active loan or held
                    // lock needs a proven pinned-frame/critical contract that
                    // linear v1 does not carry. Do not credit an invalid yield.
                    if !state.loans.is_empty() || !state.held_locks.is_empty() {
                        err(
                            &mut diagnostics,
                            "ORES-SAF303",
                            "cooperation with live loans or locks lacks a verified suspension contract".into(),
                        );
                    } else {
                        state.compute_since_checkpoint = Some(0);
                    }
                }
                Event::Suspend => {
                    if !state.loans.is_empty() || !state.held_locks.is_empty() {
                        err(&mut diagnostics, "ORES-SAF302", "suspension with live loans or acquired locks; pinned/actor state exceptions unproven".into());
                    }
                    state.compute_since_checkpoint = Some(0);
                }
                Event::Wait { bounded } => {
                    if !*bounded || !state.held_locks.is_empty() || !state.loans.is_empty() {
                        err(
                            &mut diagnostics,
                            "ORES-SAF202",
                            "unbounded wait or wait with live loan/lock".into(),
                        );
                    }
                }
                Event::Allocate { bytes } => {
                    if profile == SafetyProfile::Hard && *bytes != Some(0) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF400",
                            "hard-RT allocation-free requirement not established".into(),
                        );
                    } else if profile == SafetyProfile::Soft && bytes.is_none() {
                        err(
                            &mut diagnostics,
                            "ORES-SAF401",
                            "soft-RT allocation bound is unknown".into(),
                        );
                    }
                }
                Event::UnsafeFfi => {
                    if profile != SafetyProfile::General {
                        err(
                            &mut diagnostics,
                            "ORES-SAF402",
                            "FFI has no independently checked timing/ownership contract".into(),
                        );
                    }
                }
                Event::Call { target } => {
                    err(&mut diagnostics, "ORES-SAF500", format!("call to '{target}' lacks compositional ownership/lock/cooperation summary"));
                }
                Event::MayFail { error } => {
                    if error.is_empty() || !state.failures.insert(error.clone()) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF600",
                            format!("invalid/reused error effect id '{error}'"),
                        );
                    }
                }
                Event::Catch { error } => {
                    if !state.failures.remove(error) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF601",
                            format!("catch without pending error effect '{error}'"),
                        );
                    }
                }
                Event::Propagate { error } => {
                    if !function.allow_error_propagation || !state.failures.remove(error) {
                        err(
                            &mut diagnostics,
                            "ORES-SAF602",
                            format!("unapproved error propagation '{error}'"),
                        );
                    }
                }
                Event::Panic => {
                    err(
                        &mut diagnostics,
                        "ORES-SAF603",
                        "panic requires an explicitly modeled supervisor/fatal boundary".into(),
                    );
                }
            }
        }
        if !state.loans.is_empty() {
            report(
                &mut diagnostics,
                "ORES-SAF108",
                &function.name,
                None,
                "error",
                "live loans at function exit",
            );
        }
        if !state.held_locks.is_empty() {
            report(
                &mut diagnostics,
                "ORES-SAF203",
                &function.name,
                None,
                "error",
                "locks held at function exit",
            );
        }
        if !state.failures.is_empty() {
            report(
                &mut diagnostics,
                "ORES-SAF604",
                &function.name,
                None,
                "error",
                "unhandled fallible effects",
            );
        }
        if profile != SafetyProfile::General && function.max_uninterrupted_units.is_none() {
            report(
                &mut diagnostics,
                "ORES-SAF303",
                &function.name,
                None,
                "error",
                "cooperation budget not provided",
            );
        }
    }
    if let Some(chain) = cycle(&edges) {
        report(
            &mut diagnostics,
            "ORES-SAF204",
            "<module>",
            None,
            "error",
            format!("potential lock-order cycle: {}", chain.join(" -> ")),
        );
    }
    diagnostics.sort_by(|a, b| {
        (a.function.as_str(), a.event_index, a.code).cmp(&(
            b.function.as_str(),
            b.event_index,
            b.code,
        ))
    });
    SafetyReport {
        schema_version: 1,
        assurance_scope:
            "checked_linear_effect_ir_only; no CFG, WCET, scheduler, runtime or dynamic wait proof",
        admitted_to_static_gate: diagnostics.iter().all(|d| d.severity != "error"),
        hard_realtime_certified: false,
        diagnostics,
        lock_order_edges: edges
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn case(events: &str, budget: Option<u64>) -> SafetyProgram {
        let budget_str = budget.map_or("null".to_owned(), |v| v.to_string());
        serde_json::from_str(&format!(r#"{{"schema_version":1,"effects_complete":true,"functions":[{{"name":"work","control_flow":"linear","max_uninterrupted_units":{budget_str},"allow_error_propagation":false,"events":{events}}}]}}"#)).unwrap()
    }
    fn codes(program: &SafetyProgram, profile: SafetyProfile) -> Vec<&'static str> {
        analyze_safety(program, profile)
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect()
    }
    #[test]
    fn empty_manifest_cannot_pass_static_admission() {
        let p: SafetyProgram =
            serde_json::from_str(r#"{"schema_version":1,"effects_complete":true,"functions":[]}"#)
                .unwrap();
        let r = analyze_safety(&p, SafetyProfile::Hard);
        assert!(!r.admitted_to_static_gate);
        assert!(r.diagnostics.iter().any(|d| d.code == "ORES-SAF004"));
        assert!(!r.hard_realtime_certified);
        assert!(r.lock_order_edges.is_empty());
    }

    #[test]
    fn global_event_budget_rejects_oversized_library_input() {
        let mut p = case("[]", Some(10));
        p.functions[0].events = std::iter::repeat_with(|| Event::Cooperate)
            .take(MAX_SAFETY_EVENTS + 1)
            .collect();
        let r = analyze_safety(&p, SafetyProfile::General);
        assert!(!r.admitted_to_static_gate);
        assert!(r.diagnostics.iter().any(|d| d.code == "ORES-SAF004"));
    }

    #[test]
    fn overlong_function_name_is_rejected() {
        let mut p = case("[]", Some(10));
        p.functions[0].name = "x".repeat(MAX_SAFETY_NAME_BYTES + 1);
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF002"));
    }

    #[test]
    fn valid_loan_and_cooperation_admitted() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"a","mutable":false},{"kind":"end_borrow","loan":"a"},{"kind":"compute","units":2},{"kind":"cooperate"},{"kind":"compute","units":3}]"#,
            Some(3),
        );
        let r = analyze_safety(&p, SafetyProfile::Hard);
        assert!(r.admitted_to_static_gate, "{:?}", r.diagnostics);
        assert!(!r.hard_realtime_certified);
    }
    #[test]
    fn exclusive_loan_conflict_rejected() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"a","mutable":false},{"kind":"borrow","place":"x","loan":"b","mutable":true}]"#,
            Some(50),
        );
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF104"));
    }
    #[test]
    fn moved_place_rejected() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"move","place":"x"},{"kind":"read","place":"x"}]"#,
            None,
        );
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF101"));
    }
    #[test]
    fn bounded_wait_requires_all_loans_ended_in_linear_trace() {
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
                let p = case(
                    &format!(r#"[{{"kind":"define","place":"x"}},{events}]"#),
                    Some(10),
                );
                let r = analyze_safety(&p, SafetyProfile::General);
                assert_eq!(
                    r.diagnostics.iter().any(|d| d.code == "ORES-SAF202"),
                    !release_first
                );
                assert_eq!(
                    r.admitted_to_static_gate, release_first,
                    "{:?}",
                    r.diagnostics
                );
            }
        }
    }
    #[test]
    fn suspension_with_live_loan_rejected() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"a","mutable":false},{"kind":"suspend"}]"#,
            Some(10),
        );
        assert!(codes(&p, SafetyProfile::Hard).contains(&"ORES-SAF302"));
    }
    #[test]
    fn nested_lock_depth_is_bounded_before_quadratic_edges() {
        let mut program = case("[]", Some(10));
        program.functions[0].events = (0..=MAX_HELD_LOCKS)
            .map(|i| Event::Lock {
                id: format!("L{i}"),
            })
            .collect();
        let report = analyze_safety(&program, SafetyProfile::General);
        assert!(!report.admitted_to_static_gate);
        assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF205"));
    }

    #[test]
    fn global_lock_order_work_budget_denies_repeated_deep_locking() {
        let mut program = case("[]", Some(10));
        let mut events = Vec::new();
        for repeat in 0..(MAX_LOCK_ORDER_WORK / MAX_HELD_LOCKS + 1) {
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
        program.functions[0].events = events;
        let report = analyze_safety(&program, SafetyProfile::General);
        assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF205"));
        assert!(!report.admitted_to_static_gate);
    }

    #[test]
    fn long_lock_order_chain_is_iterative_and_cycle_path_is_exact() {
        let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for i in 0..10_000 {
            edges
                .entry(format!("L{i}"))
                .or_default()
                .insert(format!("L{}", i + 1));
        }
        assert!(
            cycle(&edges).is_none(),
            "long acyclic lock orders are valid"
        );
        edges
            .entry("L10000".into())
            .or_default()
            .insert("L0".into());
        let path = cycle(&edges).expect("closing edge must form a cycle");
        assert_eq!(path.first().map(String::as_str), Some("L0"));
        assert_eq!(path.last().map(String::as_str), Some("L0"));
        assert_eq!(path.len(), 10_002);
    }

    #[test]
    fn deadlock_lock_order_cycle_detected_globally() {
        let p: SafetyProgram = serde_json::from_str(r#"{"schema_version":1,"effects_complete":true,"functions":[
        {"name":"a","control_flow":"linear","max_uninterrupted_units":10,"allow_error_propagation":false,"events":[{"kind":"lock","id":"X"},{"kind":"lock","id":"Y"},{"kind":"unlock","id":"Y"},{"kind":"unlock","id":"X"}]},
        {"name":"b","control_flow":"linear","max_uninterrupted_units":10,"allow_error_propagation":false,"events":[{"kind":"lock","id":"Y"},{"kind":"lock","id":"X"},{"kind":"unlock","id":"X"},{"kind":"unlock","id":"Y"}]}]}"#).unwrap();
        let report = analyze_safety(&p, SafetyProfile::Hard);
        assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF204"));
        assert_eq!(report.lock_order_edges["X"], vec!["Y".to_owned()]);
        assert_eq!(report.lock_order_edges["Y"], vec!["X".to_owned()]);
    }
    #[test]
    fn cooperate_with_live_lock_is_rejected_in_linear_safety() {
        let p = case(
            r#"[{"kind":"lock","id":"L"},{"kind":"cooperate"},{"kind":"unlock","id":"L"}]"#,
            Some(10),
        );
        let report = analyze_safety(&p, SafetyProfile::General);
        assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF303"));
        assert!(!report.admitted_to_static_gate);
    }

    #[test]
    fn cooperate_with_live_loan_is_rejected_in_linear_safety() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"l","mutable":false},{"kind":"cooperate"},{"kind":"end_borrow","loan":"l"}]"#,
            Some(10),
        );
        let report = analyze_safety(&p, SafetyProfile::Hard);
        assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF303"));
        assert!(!report.admitted_to_static_gate);
    }

    #[test]
    fn cooperation_after_borrow_end_remains_admissible() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"borrow","place":"x","loan":"l","mutable":false},{"kind":"end_borrow","loan":"l"},{"kind":"cooperate"}]"#,
            Some(10),
        );
        assert!(analyze_safety(&p, SafetyProfile::Hard).admitted_to_static_gate);
    }

    #[test]
    fn lock_held_across_wait_rejected() {
        let p = case(
            r#"[{"kind":"lock","id":"X"},{"kind":"wait","bounded":true},{"kind":"unlock","id":"X"}]"#,
            Some(10),
        );
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF202"));
    }
    #[test]
    fn cooperative_budget_is_enforced() {
        let p = case(
            r#"[{"kind":"compute","units":5},{"kind":"compute","units":6}]"#,
            Some(10),
        );
        assert!(codes(&p, SafetyProfile::Soft).contains(&"ORES-SAF301"));
    }
    #[test]
    fn zero_cost_compute_cannot_be_admitted_as_work_evidence() {
        let p = case(r#"[{"kind":"compute","units":0}]"#, Some(10));
        for profile in [
            SafetyProfile::General,
            SafetyProfile::Soft,
            SafetyProfile::Hard,
        ] {
            let report = analyze_safety(&p, profile);
            assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SAF304"));
            assert!(!report.admitted_to_static_gate);
        }
    }

    #[test]
    fn unknown_compute_cost_rejected() {
        let p = case(r#"[{"kind":"compute","units":null}]"#, Some(10));
        assert!(codes(&p, SafetyProfile::Hard).contains(&"ORES-SAF300"));
    }
    #[test]
    fn unhandled_error_rejected() {
        let p = case(r#"[{"kind":"may_fail","error":"e1"}]"#, None);
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF604"));
    }
    #[test]
    fn caught_error_admitted() {
        let p = case(
            r#"[{"kind":"may_fail","error":"e1"},{"kind":"catch","error":"e1"}]"#,
            Some(10),
        );
        assert!(analyze_safety(&p, SafetyProfile::Hard).admitted_to_static_gate);
    }
    #[test]
    fn unknown_call_fails_closed() {
        let p = case(r#"[{"kind":"call","target":"untrusted"}]"#, Some(10));
        assert!(codes(&p, SafetyProfile::Hard).contains(&"ORES-SAF500"));
    }
    #[test]
    fn unsupported_cfg_and_mutable_actor_export_rejected() {
        let p = case(
            r#"[{"kind":"define","place":"x"},{"kind":"actor_transfer","place":"x","mutable":true}]"#,
            Some(10),
        );
        assert!(codes(&p, SafetyProfile::General).contains(&"ORES-SAF106"));
        let mut bad = p;
        bad.functions[0].control_flow = "branch".to_owned();
        assert!(codes(&bad, SafetyProfile::General).contains(&"ORES-SAF003"));
    }
}
