//! Differential tests of the existing effect-IR v1 consumer.
//! A finite effect union does not prove finite work on recursive graphs.
use ores_analysis::{analyze, Function, Operation, Profile, Program, ASSURANCE_LEVEL};

const N: usize = 3;
const EDGES: u16 = 1 << (N * N);

fn edges(mask: u16, from: usize, to: usize) -> bool {
    mask & (1 << (from * N + to)) != 0
}

fn closure(mask: u16) -> [[bool; N]; N] {
    // Independent transitive closure, including nonempty paths to self.
    let mut reach = [[false; N]; N];
    for (from, row) in reach.iter_mut().enumerate() {
        for (to, cell) in row.iter_mut().enumerate() {
            *cell = edges(mask, from, to);
        }
    }
    for k in 0..N {
        let through = reach[k];
        for row in &mut reach {
            if row[k] {
                for (cell, &via) in row.iter_mut().zip(&through) {
                    *cell |= via;
                }
            }
        }
    }
    reach
}

fn program(mask: u16, assignment: u8, reverse: bool) -> Program {
    let mut functions = Vec::new();
    for node in 0..N {
        let local = (assignment >> (node * 2)) & 3;
        let mut operations = vec![Operation::Compute {
            units: Some(node as u64 + 1),
        }];
        match local {
            1 => operations.push(Operation::BlockingIo),
            2 => operations.push(Operation::Suspend),
            3 => operations.push(Operation::ShareMutable {
                crosses_actor_boundary: true,
            }),
            _ => {}
        }
        for target in 0..N {
            if edges(mask, node, target) {
                operations.push(Operation::Call {
                    target: format!("f{target}"),
                });
            }
        }
        functions.push(Function {
            name: format!("f{node}"),
            operations,
        });
    }
    if reverse {
        functions.reverse();
    }
    Program {
        schema_version: 1,
        functions,
    }
}

fn reference_work(mask: u16, assignment: u8, root: usize) -> u64 {
    // Enumerate all call paths in the acyclic graph. Every path contributes
    // the callee's local work, and every non-root path contributes call cost.
    let mut pending = vec![(root, false)];
    let mut total = 0;
    while let Some((node, called)) = pending.pop() {
        total += node as u64 + 1;
        total += u64::from(((assignment >> (node * 2)) & 3) != 0);
        total += u64::from(called);
        for target in 0..N {
            if edges(mask, node, target) {
                pending.push((target, true));
            }
        }
    }
    total
}

#[test]
fn acyclic_effect_graphs_refine_independent_reachability_and_path_counting() {
    let mut graphs = 0;
    let mut programs = 0;
    for mask in 0..EDGES {
        let reach = closure(mask);
        if (0..N).any(|i| reach[i][i]) {
            continue;
        }
        graphs += 1;
        for assignment in 0..64 {
            let report = analyze(&program(mask, assignment, false), Profile::General);
            let reversed = analyze(&program(mask, assignment, true), Profile::General);
            assert_eq!(report.assurance_level, ASSURANCE_LEVEL);
            assert_eq!(report.functions, reversed.functions);
            assert_eq!(report.functions.len(), N);
            let mut foreign = false;
            for (root, reachable) in reach.iter().enumerate() {
                let summary = &report.functions[&format!("f{root}")];
                let effect = |wanted| {
                    (0..N).any(|node| {
                        (node == root || reachable[node])
                            && ((assignment >> (node * 2)) & 3) == wanted
                    })
                };
                assert_eq!(summary.may_block, effect(1));
                assert_eq!(summary.may_suspend, effect(2));
                assert_eq!(summary.may_mutate_foreign_actor, effect(3));
                assert!(!summary.may_use_unsafe_ffi);
                assert!(!summary.may_wait_unbounded);
                assert!(!summary.unresolved_control_flow);
                assert_eq!(summary.allocations_upper_bound, Some(0));
                assert_eq!(summary.copies_upper_bound, Some(0));
                assert_eq!(
                    summary.operations_upper_bound,
                    Some(reference_work(mask, assignment, root))
                );
                foreign |= effect(3);
            }
            assert_eq!(report.has_errors(), foreign);
            assert_eq!(reversed.has_errors(), foreign);
            programs += 1;
        }
    }
    assert_eq!(graphs, 25);
    assert_eq!(programs, 1600);
}

#[test]
fn all_cyclic_graphs_reject_unproven_recursive_work_in_both_orders() {
    let mut graphs = 0;
    for mask in 0..EDGES {
        let reach = closure(mask);
        if !(0..N).any(|i| reach[i][i]) {
            continue;
        }
        graphs += 1;
        for reverse in [false, true] {
            let report = analyze(&program(mask, 0, reverse), Profile::General);
            assert!(report.has_errors(), "cycle mask={mask}");
            assert!(report.diagnostics.iter().any(|d| d.code == "ORES-SA102"));
            assert_eq!(report.assurance_level, ASSURANCE_LEVEL);
        }
    }
    assert_eq!(graphs, 487);
}

#[test]
fn recursive_may_effects_match_independent_transitive_closure() {
    use ores_analysis::may_effects::{infer, BLOCK, FOREIGN_MUTATION, SUSPEND};
    for mask in 0..EDGES {
        let reach = closure(mask);
        for assignment in 0..64 {
            let got = infer(&program(mask, assignment, false)).unwrap();
            let reversed = infer(&program(mask, assignment, true)).unwrap();
            assert_eq!(got, reversed);
            for (root, reachable) in reach.iter().enumerate() {
                let mut expected = 0;
                for (node, &via) in reachable.iter().enumerate() {
                    if node == root || via {
                        expected |= match (assignment >> (node * 2)) & 3 {
                            1 => BLOCK,
                            2 => SUSPEND,
                            3 => FOREIGN_MUTATION,
                            _ => 0,
                        };
                    }
                }
                assert_eq!(got[&format!("f{root}")], expected);
            }
        }
    }
}

#[test]
fn unknown_propagates_but_zero_trip_bodies_do_not() {
    use ores_analysis::may_effects::{infer, ALLOCATE, UNKNOWN};
    let program = Program {
        schema_version: 1,
        functions: vec![
            Function {
                name: "a".into(),
                operations: vec![Operation::Call { target: "b".into() }],
            },
            Function {
                name: "b".into(),
                operations: vec![
                    Operation::Allocate { bytes: None },
                    Operation::IndirectCall,
                    Operation::Loop {
                        iterations: Some(0),
                        operations: vec![Operation::BlockingIo],
                    },
                ],
            },
        ],
    };
    let rows = infer(&program).unwrap();
    assert_eq!(rows["a"], ALLOCATE | UNKNOWN);
    assert_eq!(rows["b"], ALLOCATE | UNKNOWN);
}
