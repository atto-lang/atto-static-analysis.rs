//! Finite compositional may-effect summaries for the existing MIR fact input.
//! This does not prove termination, finite resource use, or source completeness.
use crate::{Operation, Program, MAX_FUNCTIONS, MAX_NESTING, MAX_OPERATIONS, SCHEMA_VERSION};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const BLOCK: u8 = 1;
pub const UNBOUNDED_WAIT: u8 = 2;
pub const UNSAFE_FFI: u8 = 4;
pub const SUSPEND: u8 = 8;
pub const FOREIGN_MUTATION: u8 = 16;
pub const ALLOCATE: u8 = 32;
pub const UNKNOWN: u8 = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Schema,
    Budget,
    Identity,
}

/// Unresolved calls propagate UNKNOWN rather than a claim of purity.
/// The bitset lattice has seven bits; each bit enters each summary at most once.
/// Unknown is separate from known possible effects. A consumer must not use
/// a missing specific effect as a safety guarantee when UNKNOWN is present.
pub fn infer(program: &Program) -> Result<BTreeMap<String, u8>, Error> {
    if program.schema_version != SCHEMA_VERSION {
        return Err(Error::Schema);
    }
    if program.functions.is_empty() || program.functions.len() > MAX_FUNCTIONS {
        return Err(Error::Budget);
    }
    let mut summaries = BTreeMap::new();
    for f in &program.functions {
        if f.name.trim().is_empty()
            || f.name.len() > 256
            || summaries.insert(f.name.clone(), 0).is_some()
        {
            return Err(Error::Identity);
        }
    }
    let mut callers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut count = 0usize;
    for f in &program.functions {
        let mut bits = 0;
        // Check all nested nodes against the budget, even dead loop bodies.
        if f.operations.len() > MAX_OPERATIONS.saturating_sub(count) {
            return Err(Error::Budget);
        }
        let mut stack: Vec<_> = f.operations.iter().map(|op| (op, 1, true)).collect();
        while let Some((op, depth, reachable)) = stack.pop() {
            count += 1;
            if count > MAX_OPERATIONS || depth > MAX_NESTING {
                return Err(Error::Budget);
            }
            if let Operation::Loop {
                iterations,
                operations,
            } = op
            {
                if operations.len() > MAX_OPERATIONS.saturating_sub(count + stack.len()) {
                    return Err(Error::Budget);
                }
                stack.extend(
                    operations
                        .iter()
                        .map(|op| (op, depth + 1, reachable && *iterations != Some(0))),
                );
            }
            if !reachable {
                continue;
            }
            bits |= match op {
                Operation::BlockingIo => BLOCK,
                Operation::UnboundedWait => UNBOUNDED_WAIT,
                Operation::UnsafeFfi => UNSAFE_FFI,
                Operation::Suspend => SUSPEND,
                Operation::ShareMutable {
                    crosses_actor_boundary: true,
                } => FOREIGN_MUTATION,
                Operation::Allocate { .. } => ALLOCATE,
                Operation::IndirectCall => UNKNOWN,
                Operation::Call { target } => {
                    if summaries.contains_key(target) {
                        callers.entry(target).or_default().insert(&f.name);
                        0
                    } else {
                        UNKNOWN
                    }
                }
                _ => 0,
            };
        }
        *summaries.get_mut(&f.name).ok_or(Error::Identity)? = bits;
    }
    let mut pending: VecDeque<String> = summaries
        .iter()
        .filter(|(_, bits)| **bits != 0)
        .map(|(name, _)| name.clone())
        .collect();
    while let Some(callee) = pending.pop_front() {
        let inherited = summaries[&callee];
        if let Some(previous) = callers.get(callee.as_str()) {
            for &caller in previous {
                let bits = summaries.get_mut(caller).ok_or(Error::Identity)?;
                let next = *bits | inherited;
                if next != *bits {
                    *bits = next;
                    pending.push_back(caller.to_owned());
                }
            }
        }
    }
    Ok(summaries)
}
