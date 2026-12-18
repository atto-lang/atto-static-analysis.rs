//! Checked-in producer fixture plus deliberate mutations; no new producer run.
use ores_analysis::{analyze, Operation, Profile, Program, ASSURANCE_LEVEL};

const FIXTURE: &str = include_str!("../../../fixtures/rust-forward.effects.json");

fn fixture() -> Program {
    serde_json::from_str(FIXTURE).expect("checked-in v1 compiler fixture")
}

#[test]
fn repeated_call_counts_work_twice_not_once_per_cached_callee() {
    let mut program = fixture();
    let main = program
        .functions
        .iter_mut()
        .find(|f| f.name == "main")
        .unwrap();
    main.operations.push(Operation::Call {
        target: "times".into(),
    });
    let report = analyze(&program, Profile::HardRealtime);
    assert!(!report.has_errors(), "{:?}", report.diagnostics);
    assert_eq!(report.functions["main"].operations_upper_bound, Some(10));
    assert_eq!(report.functions["times"].operations_upper_bound, Some(3));
    assert_eq!(report.assurance_level, ASSURANCE_LEVEL);
}

#[test]
fn zero_trip_and_nonzero_trip_calls_distinguish_unreachable_effects() {
    for iterations in [0, 1, 2] {
        let mut program = fixture();
        program
            .functions
            .iter_mut()
            .find(|f| f.name == "times")
            .unwrap()
            .operations
            .push(Operation::Loop {
                iterations: Some(iterations),
                operations: vec![Operation::BlockingIo],
            });
        let report = analyze(&program, Profile::HardRealtime);
        assert_eq!(report.functions["main"].may_block, iterations != 0);
        assert_eq!(report.has_errors(), iterations != 0);
        assert_eq!(
            report.functions["main"].operations_upper_bound,
            Some(7 + iterations)
        );
    }
}

#[test]
fn resource_overflow_and_recursion_are_never_finite_certificates() {
    let mut overflow = fixture();
    overflow
        .functions
        .iter_mut()
        .find(|f| f.name == "times")
        .unwrap()
        .operations
        .push(Operation::Compute {
            units: Some(u64::MAX),
        });
    let report = analyze(&overflow, Profile::HardRealtime);
    assert!(report.has_errors());
    assert_eq!(report.functions["main"].operations_upper_bound, None);
    assert_eq!(report.assurance_level, ASSURANCE_LEVEL);

    let mut recursion = fixture();
    recursion
        .functions
        .iter_mut()
        .find(|f| f.name == "times")
        .unwrap()
        .operations
        .push(Operation::Call {
            target: "main".into(),
        });
    let report = analyze(&recursion, Profile::HardRealtime);
    assert!(report.has_errors());
    assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SA102"));
    assert_eq!(report.functions["main"].operations_upper_bound, None);
    assert_eq!(report.assurance_level, ASSURANCE_LEVEL);
}
