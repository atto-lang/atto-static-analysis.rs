; Research model: finite effect sets represented as 16-bit masks.
; No runtime authority, effect removal, handlers or source-level integration.
; Run: z3 -smt2 effect-join-obligations.smt2
(set-logic QF_BV)
(declare-const a (_ BitVec 16))
(declare-const b (_ BitVec 16))
(declare-const c (_ BitVec 16))
(define-fun subset ((x (_ BitVec 16)) (y (_ BitVec 16))) Bool (= (bvand x y) x))
(define-fun join ((x (_ BitVec 16)) (y (_ BitVec 16))) (_ BitVec 16) (bvor x y))
; Join contains both inputs.
(push)
(assert (not (and (subset a (join a b)) (subset b (join a b)))))
(check-sat)
(pop)
; Join is least upper bound.
(push)
(assert (and (subset a c) (subset b c) (not (subset (join a b) c))))
(check-sat)
(pop)
; Propagating additional effects cannot shrink the result.
(push)
(assert (and (subset a b) (not (subset (join a c) (join b c)))))
(check-sat)
(pop)
; Negative control: intersection is not a sound union of caller and callee effects.
(push)
(assert (not (subset b (bvand a b))))
(check-sat)
(get-value (a b))
(pop)
; Nonvacuity: a strict increase exists.
(push)
(assert (and (subset a b) (distinct a b)))
(check-sat)
(pop)
