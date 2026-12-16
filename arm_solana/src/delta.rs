//! Delta proof verification for Solana on-chain programs.
//!
//! The delta proof is a recoverable ECDSA signature. The delta message is the
//! concatenation of the action-tree roots in transaction order. The signed
//! hash is `Keccak-256(delta message ‖ x ‖ y)`, where x and y are the
//! coordinates of the sum of the action deltas.
//! The verifier compares the recovered key with that sum.
//! On Solana, it uses the `hashv` and `secp256k1_recover` syscalls and
//! `solana-secp256k1` (>= 0.2.1 for its ecadd modular-subtraction fix)
//! for point addition. k256's curve arithmetic exceeds the SBF stack-frame
//! limits at runtime. The k256 cross-check tests compare the two engines.

use arm_core::aggregation_instance::{ActionAggregated, AggregationInstance};
use arm_core::delta_proof::DeltaProof;
use arm_core::transaction::{Delta, Transaction};
use arm_core::utils::words_to_bytes;
use solana_keccak_hasher::hashv;
use solana_secp256k1::{Secp256k1, Secp256k1Point, UncompressedPoint};
use solana_secp256k1_recover::secp256k1_recover;

use crate::error::SolanaArmError;

/// Scalar value 2 as a big-endian 32-byte array, used for EC point doubling.
const SCALAR_TWO: [u8; 32] = {
    let mut b = [0u8; 32];
    b[31] = 2;
    b
};

/// Collect the action-tree roots of the aggregation instance as 32-byte
/// arrays, in action order.
///
/// The roots are the bytes of [`AggregationInstance::delta_msg`] as separate
/// 32-byte chunks for the `hashv` syscall, which concatenates its inputs
/// before hashing.
pub fn collect_roots(instance: &AggregationInstance) -> Vec<[u8; 32]> {
    instance
        .actions
        .iter()
        .map(|action| action.action_tree_root.into())
        .collect()
}

/// Compute the hash that the delta proof signs:
/// `Keccak-256(root_0 ‖ … ‖ root_n ‖ x ‖ y)`, where x and y are the
/// coordinates of the verifying key. The hash holds the verifying key, so that
/// it fixes the key that the signature is verified against.
pub fn compute_signed_hash(roots: &[[u8; 32]], verifying_key: &[u8; 64]) -> [u8; 32] {
    let mut refs: Vec<&[u8]> = roots.iter().map(|r| r.as_slice()).collect();
    refs.push(verifying_key.as_slice());
    hashv(&refs).to_bytes()
}

/// Parse an action's delta coordinates and return them as an UncompressedPoint.
///
/// Delta coordinates are secp256k1 field elements stored as `[u32; 8]` in the
/// aggregation instance, created from big-endian `[u8; 32]` bytes by core's
/// native-endian `words_to_bytes`/`bytes_to_words` pair; reading them back the
/// same way recovers the original big-endian bytes the curve arithmetic wants.
///
/// The curve equation check (y² = x³ + 7 mod p) is intentionally omitted here.
/// The delta coordinates come from a Groth16-verified aggregation instance —
/// the compliance circuit guarantees they are valid secp256k1 points.
fn parse_delta_point(action: &ActionAggregated) -> UncompressedPoint {
    let mut point_bytes = [0u8; 64];
    point_bytes[..32].copy_from_slice(words_to_bytes(&action.delta_x));
    point_bytes[32..].copy_from_slice(words_to_bytes(&action.delta_y));
    UncompressedPoint(point_bytes)
}

/// Accumulate the per-action delta points using EC point addition.
/// Returns the accumulated point, or None if the result is the identity.
pub fn accumulate_deltas(
    instance: &AggregationInstance,
) -> Result<Option<UncompressedPoint>, SolanaArmError> {
    let mut accumulated: Option<UncompressedPoint> = None;

    for action in &instance.actions {
        let point = parse_delta_point(action);

        accumulated = match accumulated {
            None => Some(point),
            Some(acc) => {
                let x_acc = acc.x();
                let x_pt = point.x();

                if x_acc == x_pt {
                    if acc.y() == point.y() {
                        // Point doubling: P + P
                        Some(
                            Secp256k1::ecmul(&acc, &SCALAR_TWO)
                                .map_err(|_| SolanaArmError::DeltaPointNotOnCurve)?,
                        )
                    } else {
                        // Inverse points: P + (-P) = identity
                        None
                    }
                } else {
                    Some(acc + point)
                }
            }
        };
    }

    Ok(accumulated)
}

/// Verify a transaction's delta proof against its aggregation instance using
/// Solana syscalls.
///
/// Accepts and rejects exactly the transactions the host engine accepts
/// and rejects (error variants are finer-grained here): the recovered
/// public key must equal the accumulated delta point (all 64 uncompressed
/// bytes — the EVM adapter's 20-byte address truncation is deliberately
/// not replicated), the signature must be canonical low-s, and an identity
/// delta (no actions, or points cancelling to the identity) is rejected
/// just as the host's `DeltaInstance::new` rejects it.
pub fn verify_delta_proof(tx: &Transaction) -> Result<(), SolanaArmError> {
    let instance = crate::journal::require_aggregation(tx)?;

    let proof = match &tx.delta_proof {
        Delta::Proof(proof) => proof,
        Delta::Witness(_) => return Err(SolanaArmError::ExpectedDeltaProof),
    };

    verify_delta_proof_with_instance(proof, instance)
}

/// [`verify_delta_proof`] over an already-extracted instance.
pub fn verify_delta_proof_with_instance(
    proof: &DeltaProof,
    instance: &AggregationInstance,
) -> Result<(), SolanaArmError> {
    // Reject malleable signatures. Construction already bounds the recovery
    // id and the scalar ranges; the low-s rule is core's shared byte logic.
    proof
        .check_low_s()
        .map_err(|_| SolanaArmError::InvalidDeltaProof)?;

    // Accumulate the per-action delta points. The identity has no public
    // key, so it is rejected here just as the host's `DeltaInstance::new`
    // rejects it.
    let expected_pubkey = match accumulate_deltas(instance)? {
        Some(point) => point.0,
        None => return Err(SolanaArmError::DeltaProofVerificationFailed),
    };

    // Signed hash: keccak over the action-tree roots and the accumulated delta.
    let signed_hash = compute_signed_hash(&collect_roots(instance), &expected_pubkey);

    // Recover the public key from the signature.
    let recovered_pubkey = secp256k1_recover(&signed_hash, proof.recovery_id, &proof.signature)
        .map_err(|_| SolanaArmError::DeltaProofVerificationFailed)?;

    // Compare full 64-byte uncompressed public keys directly.
    if recovered_pubkey.0 != expected_pubkey {
        return Err(SolanaArmError::DeltaMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anoma_rm_risc0::transaction::Aggregation;
    use anoma_rm_risc0::Digest;
    use k256::ecdsa::SigningKey;
    use k256::elliptic_curve::rand_core::OsRng;
    use k256::elliptic_curve::sec1::ToEncodedPoint;

    /// Convert a 32-byte array to [u32; 8] — the inverse of the
    /// `words_to_bytes` this module parses delta coordinates with.
    fn words_from_bytes(bytes: [u8; 32]) -> [u32; 8] {
        arm_core::utils::bytes_to_words(&bytes)
            .try_into()
            .expect("32 bytes are 8 words")
    }

    fn point_words(p: &k256::ProjectivePoint) -> ([u32; 8], [u32; 8]) {
        let encoded = p.to_affine().to_encoded_point(false);
        let x: [u8; 32] = encoded.x().unwrap().as_slice().try_into().unwrap();
        let y: [u8; 32] = encoded.y().unwrap().as_slice().try_into().unwrap();
        (words_from_bytes(x), words_from_bytes(y))
    }

    fn action_with_delta(root: Digest, delta_x: [u32; 8], delta_y: [u32; 8]) -> ActionAggregated {
        ActionAggregated {
            resource_instances: vec![],
            delta_x,
            delta_y,
            action_tree_root: root,
        }
    }

    fn instance_with_actions(actions: Vec<ActionAggregated>) -> AggregationInstance {
        AggregationInstance {
            compliance_vk: Digest::default(),
            kind_tree_root: Digest::default(),
            actions,
        }
    }

    /// The hash that a signer signs: the action-tree roots and the signer's
    /// own public key, which is the delta of a balanced transaction.
    fn signed_hash_of_signer(instance: &AggregationInstance, signing_key: &SigningKey) -> [u8; 32] {
        let encoded = signing_key.verifying_key().to_encoded_point(false);
        let public_key: [u8; 64] = encoded.as_bytes()[1..].try_into().unwrap();
        compute_signed_hash(&collect_roots(instance), &public_key)
    }

    /// Build an aggregated transaction whose single action's delta point is
    /// signing_key's public key, signed by that key.
    fn make_signed_transaction(signing_key: &SigningKey) -> Transaction {
        let vk_point = k256::ProjectivePoint::from(signing_key.verifying_key().as_affine());
        let (delta_x, delta_y) = point_words(&vk_point);

        let root = Digest::from_bytes([0x11; 32]);
        let instance = instance_with_actions(vec![action_with_delta(root, delta_x, delta_y)]);

        // Sign with k256 (RFC6979; low-s by construction).
        let (sig, recid) = signing_key
            .sign_prehash_recoverable(&signed_hash_of_signer(&instance, signing_key))
            .unwrap();

        let mut proof_bytes = [0u8; 65];
        proof_bytes[..64].copy_from_slice(&sig.to_bytes());
        proof_bytes[64] = recid.to_byte() + 27;

        Transaction {
            actions: None,
            delta_proof: Delta::Proof(DeltaProof::from_bytes(&proof_bytes).unwrap()),
            expected_balance: None,
            aggregation: Some(Aggregation {
                proof: vec![],
                instance,
            }),
        }
    }

    #[test]
    fn test_delta_proof() {
        let signing_key = SigningKey::random(&mut OsRng);
        let tx = make_signed_transaction(&signing_key);
        verify_delta_proof(&tx).unwrap();
    }

    #[test]
    fn a_proof_over_the_pre_fix_hash_is_rejected() {
        let scalar = k256::Scalar::from(3u64);
        let control = exec_case_transaction(&[scalar], scalar, false);
        verify_delta_proof(&control).unwrap();
        let legacy = with_pre_fix_hash_proof(control, scalar);
        assert_eq!(
            verify_delta_proof(&legacy),
            Err(SolanaArmError::DeltaMismatch)
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let signing_key = SigningKey::random(&mut OsRng);
        let mut tx = make_signed_transaction(&signing_key);
        // Replace the instance's delta point with a different key's point.
        let other = SigningKey::random(&mut OsRng);
        let (dx, dy) = point_words(&k256::ProjectivePoint::from(
            other.verifying_key().as_affine(),
        ));
        let agg = tx.aggregation.as_mut().unwrap();
        agg.instance.actions[0].delta_x = dx;
        agg.instance.actions[0].delta_y = dy;
        assert_eq!(verify_delta_proof(&tx), Err(SolanaArmError::DeltaMismatch));
    }

    #[test]
    fn tampered_root_is_rejected() {
        let signing_key = SigningKey::random(&mut OsRng);
        let mut tx = make_signed_transaction(&signing_key);
        tx.aggregation.as_mut().unwrap().instance.actions[0].action_tree_root =
            Digest::from_bytes([0x99; 32]);
        // The recovered key changes with the message, so it no longer matches.
        assert_eq!(verify_delta_proof(&tx), Err(SolanaArmError::DeltaMismatch));
    }

    #[test]
    fn empty_instance_is_rejected() {
        let signing_key = SigningKey::random(&mut OsRng);
        let mut tx = make_signed_transaction(&signing_key);
        tx.aggregation.as_mut().unwrap().instance.actions.clear();
        // No actions => identity delta, rejected exactly as the host engine
        // rejects constructing a DeltaInstance from the identity.
        assert_eq!(
            verify_delta_proof(&tx),
            Err(SolanaArmError::DeltaProofVerificationFailed)
        );
    }

    /// The forgery needs a hash fixed before the randomness; the signed hash holds the delta.
    #[test]
    fn a_delta_fitted_to_a_signature_is_rejected() {
        use k256::elliptic_curve::ops::Reduce;
        use k256::elliptic_curve::point::AffineCoordinates;
        use k256::elliptic_curve::Field;
        use k256::{Scalar, U256};

        let root = Digest::from_bytes([0x11; 32]);

        // The imbalance V. The signer uses it only as a point.
        let imbalance = g() * Scalar::random(&mut OsRng);
        let instance_of = |randomness: Scalar| {
            let (delta_x, delta_y) = point_words(&(imbalance + g() * randomness));
            instance_with_actions(vec![action_with_delta(root, delta_x, delta_y)])
        };
        let delta_of =
            |instance: &AggregationInstance| accumulate_deltas(instance).unwrap().unwrap().0;

        // The forger fixes the hash before the randomness, so it hashes the delta of randomness 0.
        let fitted_instance = instance_of(Scalar::ZERO);
        let fitted_hash = compute_signed_hash(
            &collect_roots(&fitted_instance),
            &delta_of(&fitted_instance),
        );
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&fitted_hash.into());

        // The signature point R = a * V + b * G, and s = r / a.
        let a = Scalar::random(&mut OsRng);
        let b = Scalar::random(&mut OsRng);
        let signature_point = (imbalance * a + g() * b).to_affine();
        let r = <Scalar as Reduce<U256>>::reduce_bytes(&signature_point.x());
        let s = r * a.invert().unwrap();
        let y_is_odd: bool = signature_point.y_is_odd().into();

        // The randomness b / a - e / r makes the signature recover to V + randomness * G.
        let randomness = b * a.invert().unwrap() - e * r.invert().unwrap();
        let unbalanced_instance = instance_of(randomness);

        let signature = k256::ecdsa::Signature::from_scalars(r, s).unwrap();
        let (signature, recovery_id) = match signature.normalize_s() {
            Some(normalized) => (normalized, u8::from(!y_is_odd)),
            None => (signature, u8::from(y_is_odd)),
        };
        let proof = DeltaProof {
            signature: signature.to_bytes().into(),
            recovery_id,
        };
        assert_eq!(
            secp256k1_recover(&fitted_hash, proof.recovery_id, &proof.signature)
                .unwrap()
                .0,
            delta_of(&unbalanced_instance),
            "the signature over the fitted hash must recover to the unbalanced delta"
        );

        assert_eq!(
            verify_delta_proof_with_instance(&proof, &unbalanced_instance),
            Err(SolanaArmError::DeltaMismatch)
        );
    }

    /// The signed hash of four action-tree roots and the generator as the
    /// verifying key, checked against an independent Keccak-256.
    #[test]
    fn signed_hash_matches_protocol_keccak_golden() {
        // Root i is SHA-256 of `golden-delta` followed by i as a little-endian `u64`.
        let roots: [[u8; 32]; 4] = std::array::from_fn(|index| {
            let index = (index as u64).to_le_bytes();
            solana_sha256_hasher::hashv(&[b"golden-delta", &index]).to_bytes()
        });
        let generator = g().to_affine().to_encoded_point(false);
        let verifying_key: [u8; 64] = generator.as_bytes()[1..].try_into().unwrap();

        // Keccak-256 of root0 || root1 || root2 || root3 || x(G) || y(G).
        let expected = [
            0x32, 0xd9, 0x5c, 0x0d, 0x15, 0x64, 0x47, 0xc2, 0xb0, 0xcf, 0x0b, 0x70, 0x18, 0x3f,
            0x75, 0x30, 0xca, 0xa9, 0xa7, 0xf3, 0xb7, 0x8b, 0x77, 0x36, 0xef, 0x92, 0xda, 0x32,
            0xba, 0x78, 0xed, 0x7e,
        ];
        assert_eq!(compute_signed_hash(&roots, &verifying_key), expected);
    }

    /// The syscall path and the host engine must agree end-to-end: a proof
    /// the host engine verifies, this engine verifies, over the same instance.
    #[test]
    fn agrees_with_host_engine() {
        let signing_key = SigningKey::random(&mut OsRng);
        let tx = make_signed_transaction(&signing_key);

        // Host engine (k256): DeltaInstance from the same points and message.
        let instance = tx.aggregation.as_ref().unwrap().instance.clone();
        let points = instance
            .actions
            .iter()
            .map(anoma_rm_risc0::aggregation_instance::delta_projective)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let host_instance =
            anoma_rm_risc0::delta_proof::DeltaInstance::new(&points, instance.delta_msg()).unwrap();
        let Delta::Proof(proof) = &tx.delta_proof else {
            unreachable!()
        };
        anoma_rm_risc0::delta_proof::verify(proof, &host_instance).unwrap();

        // Solana engine (syscalls): same verdict.
        verify_delta_proof(&tx).unwrap();
    }

    #[test]
    fn high_s_malleation_is_rejected() {
        use k256::elliptic_curve::PrimeField;

        let signing_key = SigningKey::random(&mut OsRng);
        let tx = make_signed_transaction(&signing_key);
        let Delta::Proof(proof) = &tx.delta_proof else {
            unreachable!()
        };

        // Negate s and flip the recovery bit: the malleated signature still
        // recovers the same key, so only the low-s rule rejects it.
        let mut bytes = proof.to_bytes();
        let s_bytes: [u8; 32] = bytes[32..64].try_into().unwrap();
        let s = k256::Scalar::from_repr(s_bytes.into()).unwrap();
        bytes[32..64].copy_from_slice(&(-s).to_bytes());
        bytes[64] = ((bytes[64] - 27) ^ 1) + 27;
        let malleated = DeltaProof::from_bytes(&bytes).unwrap();

        let instance = &tx.aggregation.as_ref().unwrap().instance;
        assert_eq!(
            verify_delta_proof_with_instance(&malleated, instance),
            Err(SolanaArmError::InvalidDeltaProof)
        );
    }

    // =========================================================================
    // Point arithmetic (accumulate_deltas) cross-checked against k256
    // =========================================================================

    fn g() -> k256::ProjectivePoint {
        k256::ProjectivePoint::GENERATOR
    }

    fn instance_with_delta_points(points: &[k256::ProjectivePoint]) -> AggregationInstance {
        instance_with_actions(
            points
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let (dx, dy) = point_words(p);
                    action_with_delta(Digest::from_bytes([i as u8; 32]), dx, dy)
                })
                .collect(),
        )
    }

    #[test]
    fn test_valid_generator_point() {
        let result = accumulate_deltas(&instance_with_delta_points(&[g()]));
        assert!(result.is_ok(), "G must be accepted: {:?}", result.err());
        assert!(result.unwrap().is_some(), "G is not identity");
    }

    #[test]
    fn test_negated_y_is_valid() {
        let result = accumulate_deltas(&instance_with_delta_points(&[-g()]));
        assert!(result.is_ok(), "-G must be accepted: {:?}", result.err());
        assert!(result.unwrap().is_some(), "-G is not identity");
    }

    #[test]
    fn test_point_doubling() {
        let g_point = accumulate_deltas(&instance_with_delta_points(&[g()]))
            .unwrap()
            .unwrap();
        let two_g_point = accumulate_deltas(&instance_with_delta_points(&[g(), g()]))
            .unwrap()
            .unwrap();
        assert_ne!(
            g_point.0, two_g_point.0,
            "2G must have different coordinates than G"
        );
        // Cross-check against k256's 2G.
        let (x2, y2) = point_words(&(g() + g()));
        let expected = parse_delta_point(&action_with_delta(Digest::default(), x2, y2));
        assert_eq!(two_g_point.0, expected.0, "doubling must match k256");
    }

    #[test]
    fn test_inverse_points_cancel() {
        let result = accumulate_deltas(&instance_with_delta_points(&[g(), -g()]));
        assert!(
            result.is_ok(),
            "G + (-G) should succeed: {:?}",
            result.err()
        );
        assert!(
            result.unwrap().is_none(),
            "G + (-G) should equal identity (None)"
        );
    }

    /// The accumulation must produce the same result as k256 for a chain of
    /// distinct points: G + 2G + 3G = 6G.
    #[test]
    fn test_accumulation_matches_k256() {
        let two_g = g() + g();
        let three_g = two_g + g();
        let six_g = g() + two_g + three_g;

        let accumulated = accumulate_deltas(&instance_with_delta_points(&[g(), two_g, three_g]))
            .unwrap()
            .unwrap();

        let (x6, y6) = point_words(&six_g);
        let expected = parse_delta_point(&action_with_delta(Digest::default(), x6, y6));
        assert_eq!(accumulated.0, expected.0, "accumulation must match k256");
    }

    /// A transaction whose actions carry `scalars`·G, its delta proof signed
    /// by the key `signer` (deterministic RFC 6979 nonces), with the
    /// signature's s negated when `high_s`.
    fn exec_case_transaction(
        scalars: &[k256::Scalar],
        signer: k256::Scalar,
        high_s: bool,
    ) -> Transaction {
        use k256::elliptic_curve::PrimeField;
        let actions = scalars
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let (x, y) = point_words(&(g() * s));
                action_with_delta(Digest::from_bytes([i as u8 + 1; 32]), x, y)
            })
            .collect();
        let instance = instance_with_actions(actions);
        let key = SigningKey::from_bytes(&signer.to_repr()).unwrap();
        let (sig, recid) = key
            .sign_prehash_recoverable(&signed_hash_of_signer(&instance, &key))
            .unwrap();
        let mut proof = [0u8; 65];
        proof[..64].copy_from_slice(&sig.to_bytes());
        proof[64] = recid.to_byte() + 27;
        if high_s {
            let s = k256::Scalar::from_repr(*k256::FieldBytes::from_slice(&proof[32..64])).unwrap();
            proof[32..64].copy_from_slice(&(-s).to_bytes());
            proof[64] = ((proof[64] - 27) ^ 1) + 27;
        }
        Transaction {
            actions: None,
            delta_proof: Delta::Proof(DeltaProof::from_bytes(&proof).unwrap()),
            expected_balance: None,
            aggregation: Some(Aggregation {
                proof: vec![],
                instance,
            }),
        }
    }

    fn with_pre_fix_hash_proof(mut tx: Transaction, signer: k256::Scalar) -> Transaction {
        use k256::elliptic_curve::PrimeField;
        let key = SigningKey::from_bytes(&signer.to_repr()).unwrap();
        let roots = collect_roots(&tx.aggregation.as_ref().unwrap().instance);
        let slices: Vec<&[u8]> = roots.iter().map(|r| r.as_slice()).collect();
        let (sig, recid) = key
            .sign_prehash_recoverable(&hashv(&slices).to_bytes())
            .unwrap();
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&sig.to_bytes());
        bytes[64] = recid.to_byte() + 27;
        tx.delta_proof = Delta::Proof(DeltaProof::from_bytes(&bytes).unwrap());
        tx
    }

    /// The cases CI executes on the deployed SBF link-check programs
    /// (sbf_link_check/exec_cases.txt, read by sbf_link_check/exec_check.py):
    /// one line per case, `name expected instruction-data-hex`, where
    /// `expected` is `ok` or the error code the program returns as a custom
    /// program error. Each case's verdict is checked here on the host.
    #[test]
    fn link_check_exec_cases_are_current() {
        let [a, b, c] = [3u64, 5, 7].map(k256::Scalar::from);
        let cases: [(&str, Transaction, Result<(), SolanaArmError>); 8] = [
            ("one-action", exec_case_transaction(&[a], a, false), Ok(())),
            (
                "three-distinct-actions",
                exec_case_transaction(&[a, b, c], a + b + c, false),
                Ok(()),
            ),
            (
                "doubling",
                exec_case_transaction(&[a, a], a + a, false),
                Ok(()),
            ),
            (
                "doubling-then-addition",
                exec_case_transaction(&[a, a, b], a + a + b, false),
                Ok(()),
            ),
            (
                "wrong-key",
                exec_case_transaction(&[a, b], c, false),
                Err(SolanaArmError::DeltaMismatch),
            ),
            (
                "high-s",
                exec_case_transaction(&[a], a, true),
                Err(SolanaArmError::InvalidDeltaProof),
            ),
            (
                "pre-fix-hash",
                with_pre_fix_hash_proof(exec_case_transaction(&[a], a, false), a),
                Err(SolanaArmError::DeltaMismatch),
            ),
            (
                "identity",
                exec_case_transaction(&[a, -a], b, false),
                Err(SolanaArmError::DeltaProofVerificationFailed),
            ),
        ];
        let mut generated = String::new();
        for (name, tx, verdict) in cases {
            assert_eq!(verify_delta_proof(&tx), verdict, "{name}");
            let expected = match verdict {
                Ok(()) => "ok".to_string(),
                Err(e) => (e as u32).to_string(),
            };
            let data: String = borsh::to_vec(&tx)
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            generated.push_str(&format!("{name} {expected} {data}\n"));
        }

        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/sbf_link_check/exec_cases.txt");
        if std::env::var_os("WRITE_EXEC_CASES").is_some() {
            std::fs::write(path, &generated).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            generated,
            "{path} is stale; regenerate with: WRITE_EXEC_CASES=1 cargo test -p anoma-rm-solana link_check_exec_cases_are_current"
        );
    }
}
