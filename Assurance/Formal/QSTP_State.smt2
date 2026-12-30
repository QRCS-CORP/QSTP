; /* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
;  * All Rights Reserved.
;  *
;  * NOTICE:
;  * This software and all accompanying materials are the exclusive property of
;  * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
;  * and technical concepts contained herein are proprietary to QRCS and are
;  * protected under applicable Canadian, U.S., and international copyright,
;  * patent, and trade secret laws.
;  *
;  * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
;  * - This software includes implementations of cryptographic primitives and
;  *   algorithms that are standardized or in the public domain, such as AES
;  *   and SHA-3, which are not proprietary to QRCS.
;  * - This software also includes cryptographic primitives, constructions, and
;  *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
;  *   related components, which are proprietary to QRCS.
;  * - All source code, implementations, protocol compositions, optimizations,
;  *   parameter selections, and engineering work contained in this software are
;  *   original works of QRCS and are protected under this license.
;  *
;  * LICENSE AND USE RESTRICTIONS:
;  * - This software is licensed under the Quantum Resistant Cryptographic Solutions
;  *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
;  * - Permission is granted solely for non-commercial evaluation, academic research,
;  *   cryptographic analysis, interoperability testing, and feasibility assessment.
;  * - Commercial use, production deployment, commercial redistribution, or
;  *   integration into products or services is strictly prohibited without a
;  *   separate written license agreement executed with QRCS.
;  * - Licensing and authorized distribution are solely at the discretion of QRCS.
;  *
;  * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
;  * Portions of this software may include experimental, novel, or evolving
;  * cryptographic designs. Use of this software is entirely at the user's risk.
;  *
;  * DISCLAIMER:
;  * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
;  * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
;  * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
;  * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
;  * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
;  *
;  * FULL LICENSE:
;  * This software is subject to the Quantum Resistant Cryptographic Solutions
;  * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
;  * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
;  *
;  * Written by: John G. Underhill
;  * Contact: contact@qrcscorp.ca
;  */

; Profile 03. One direction, arbitrary successful prefixes, no restart,
; no simultaneous key updates. Integers with explicit uint64 guards.
; Each block first establishes feasibility and then checks the negation
; of its induction obligation. Wire checks and authentication are inputs.
(set-logic QF_UFLIA)
(define-fun limit () Int 18446744073709551615)
(declare-const tx Int)
(declare-const rx Int)
(declare-const n Int)
(declare-const epoch Int)
(declare-const delivered Int)
(declare-const auth Bool)
(declare-const packet_ok Bool)
(declare-const exact_send Bool)
(define-fun prefix () Bool (and (<= 2 rx) (<= rx tx) (<= tx limit)))
(define-fun may_send () Bool (and (< tx limit) auth packet_ok))
(define-fun accept () Bool
  (and (< rx limit) (= n (+ rx 1)) auth packet_ok))
(define-fun tx_next () Int (ite may_send (+ tx 1) tx))
(define-fun ratchet_tx_next () Int (ite (and may_send exact_send) (+ tx 1) tx))
(define-fun rx_next () Int (ite accept (+ rx 1) rx))

(echo "fp16_base")
(push 1)
(assert (and (= tx 2) (= rx 2) (= n 3) packet_ok auth))
(check-sat)
(assert (not (and prefix may_send accept (= rx_next 3) (= rx_next tx_next))))
(check-sat)
(pop 1)

(echo "fp06_unique_delivery")
(push 1)
(assert (and prefix accept (<= n tx) (<= rx_next delivered) (<= delivered limit)))
(check-sat)
; Every later successful prefix has a receive counter >= the committed one.
(assert (or (<= rx_next rx) (> rx_next tx) (= n (+ delivered 1))))
(check-sat)
(pop 1)

(echo "fp16_receive_commit")
(push 1)
(assert (and prefix (<= 0 n) (<= n limit) (=> accept (<= n tx))))
(check-sat)
(assert (not (and (<= rx rx_next) (<= rx_next tx)
  (=> (not accept) (= rx_next rx))
  (=> (> rx_next rx) (and auth packet_ok (= rx_next n))))))
(check-sat)
(pop 1)

(echo "fp20_transmit_progress")
(push 1)
(assert (and prefix may_send))
(check-sat)
; An ordinary send consumes the transform even before transport completion.
(assert (not (and (< tx tx_next) (<= tx_next limit) (<= rx tx_next))))
(check-sat)
(pop 1)

(echo "fp20_exhaustion")
(push 1)
(assert (and prefix (or (= tx limit) (= rx limit)) auth packet_ok))
(check-sat)
(assert (or (and (= tx limit) may_send) (and (= rx limit) accept)))
(check-sat)
(pop 1)

; At a synchronized boundary both parties use the same old state, label
; and authenticated token. Role true means client. Slot 0 is first.
(declare-const state_c Int)
(declare-const state_s Int)
(declare-const token_c Int)
(declare-const token_s Int)
(declare-fun update (Int Int) Int)
(define-fun tx_slot ((client Bool) (rotated Bool)) Int
  (ite rotated (ite client 1 0) (ite client 0 1)))
(define-fun rx_slot ((client Bool) (rotated Bool)) Int
  (ite rotated (ite client 0 1) (ite client 1 0)))
(declare-const advanced Bool)
(echo "fp14_role_assignment")
(push 1)
(check-sat)
(assert (not (and (= (tx_slot true advanced) (rx_slot false advanced))
                  (= (tx_slot false advanced) (rx_slot true advanced))
                  (distinct (tx_slot true advanced) (tx_slot false advanced)))))
(check-sat)
(pop 1)

(echo "fp15_paired_update")
(push 1)
(assert (and prefix (= tx rx) may_send exact_send (= n (+ tx 1)) accept
             (= state_c state_s) (= token_c token_s) (>= epoch 0)))
(check-sat)
(assert (not (and (= (update state_c token_c) (update state_s token_s))
                  (= rx_next ratchet_tx_next) (< epoch (+ epoch 1)))))
(check-sat)
(pop 1)

; Knowledge induction for the conditional post-erasure model. No path
; from a later seed to its predecessor. Epoch n exposes seed n. Generating
; a traffic key from seed i and a token gives a key of epoch i+1.
; Tokens may be known. There is no conversion from a key to a seed.
(declare-const exposed Int)
(declare-const known Int)
(declare-const result Int)
(declare-const from_seed Bool)
(declare-const derive_key Bool)
(echo "fp15_exposure_base")
(push 1)
(assert (and (>= exposed 1) (= known exposed)))
(check-sat)
(assert (< known exposed))
(check-sat)
(pop 1)
(echo "fp15_exposure_step")
(push 1)
(assert (and (>= exposed 1) (>= known exposed)
  (or (and from_seed (= result (+ known 1)))
      (and (not from_seed) (not derive_key) (= result known)))))
(check-sat)
(assert (or (< result exposed) (and derive_key (<= result exposed))))
(check-sat)
(pop 1)

; The channel index is (session, direction, epoch, ordinal).
; Successful ratchets preserve the sequence counter. Failed terminal I/O
; permits no retry using the consumed state in this transition system.
(declare-const later Int)
(declare-const next_epoch Int)
(echo "fp20_serialized_use")
(push 1)
(assert (and prefix may_send (<= 0 epoch) (<= epoch next_epoch)
             (<= tx_next later) (< later limit)))
(check-sat)
(assert (and (= epoch next_epoch) (= (+ tx 1) (+ later 1))))
(check-sat)
(pop 1)
(exit)
