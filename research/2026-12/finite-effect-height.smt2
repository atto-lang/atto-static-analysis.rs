; Research only: 3 nodes, 4 effects per node, monotone bit-set growth.
; General finite-lattice height argument: each strict increase adds at least one bit.
; This model does not establish fairness or worklist termination of real code.
; Expected: unsat unsat sat sat.
(set-logic QF_BV)
(declare-const a (_ BitVec 12))
(declare-const b (_ BitVec 12))
(define-fun subset ((x (_ BitVec 12)) (y (_ BitVec 12))) Bool (= (bvand x y) x))
(define-fun bit ((x (_ BitVec 12)) (i (_ BitVec 12))) (_ BitVec 4)
  ((_ zero_extend 3) ((_ extract 0 0) (bvlshr x i))))
(define-fun count ((x (_ BitVec 12))) (_ BitVec 4)
  (bvadd (bit x (_ bv0 12)) (bit x (_ bv1 12)) (bit x (_ bv2 12))
    (bit x (_ bv3 12)) (bit x (_ bv4 12)) (bit x (_ bv5 12))
    (bit x (_ bv6 12)) (bit x (_ bv7 12)) (bit x (_ bv8 12))
    (bit x (_ bv9 12)) (bit x (_ bv10 12)) (bit x (_ bv11 12))))
(push)
(assert (bvugt (count a) (_ bv12 4)))
(check-sat)
(pop)
(push)
(assert (and (subset a b) (distinct a b) (not (bvult (count a) (count b)))))
(check-sat)
(pop)
; Nonvacuity: strict extension exists.
(push)
(assert (and (subset a b) (distinct a b)))
(check-sat)
(pop)
; Negative control: dropping an effect can decrease rank.
(push)
(assert (and (not (subset a b)) (bvugt (count a) (count b))))
(check-sat)
(pop)
