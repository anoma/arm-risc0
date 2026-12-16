//! Host-engine delta operations: k256 signing, recovery-based verification,
//! and witness composition. The proof and witness types themselves are
//! structured bytes in `anoma-rm-core` (re-exported here unchanged); this
//! module converts them to k256 working values at its boundary.

pub use arm_core::delta_proof::*;

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::{
    elliptic_curve::{PublicKey, ScalarPrimitive},
    ProjectivePoint, Scalar, SecretKey,
};

use crate::error::ArmError;
use sha3::{Digest, Keccak256};

/// The delta instance contains the verifying key and the message used to
/// verify the delta proof. A host-side working value — never on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaInstance {
    /// The verifying key.
    pub verifying_key: VerifyingKey,
    /// The message that was signed.
    pub message: Vec<u8>,
}

impl DeltaInstance {
    /// Creates a delta instance from a list of projective points and the signed message.
    pub fn new(deltas: &[ProjectivePoint], message: Vec<u8>) -> Result<DeltaInstance, ArmError> {
        let sum = deltas
            .iter()
            .fold(ProjectivePoint::IDENTITY, |acc, x| acc + x);
        let pk = PublicKey::from_affine(sum.to_affine()).map_err(|_| ArmError::InvalidPublicKey)?;
        let vk = VerifyingKey::from(&pk);
        Ok(DeltaInstance {
            verifying_key: vk,
            message,
        })
    }
}

/// The witness's signing key as a k256 working value.
fn signing_key(witness: &DeltaWitness) -> Result<SigningKey, ArmError> {
    SigningKey::from_slice(witness.as_bytes()).map_err(|_| ArmError::InvalidSigningKey)
}

/// The digest that the delta proof signs: the Keccak-256 hash of one byte
/// string, the message, then the x and the y coordinate of the verifying key
/// (32 bytes each, big-endian). The digest holds the verifying key, so that it
/// fixes the key that the signature is verified against.
fn message_digest(message: &[u8], verifying_key: &VerifyingKey) -> Result<Keccak256, ArmError> {
    let point = verifying_key.to_encoded_point(false);
    let x = point.x().ok_or(ArmError::InvalidPublicKey)?;
    let y = point.y().ok_or(ArmError::InvalidPublicKey)?;

    let mut digest = Keccak256::new();
    digest.update(message);
    digest.update(x);
    digest.update(y);
    Ok(digest)
}

/// Generates a delta proof by signing the given message with the provided witness.
/// The verifying key in the signed digest is the public key of the witness,
/// which is the transaction delta of a balanced transaction.
pub fn prove(message: &[u8], witness: &DeltaWitness) -> Result<DeltaProof, ArmError> {
    let signing_key = signing_key(witness)?;
    let digest = message_digest(message, signing_key.verifying_key())?;

    // Sign the digest using RFC6979
    let (signature, recid) = signing_key
        .sign_digest_recoverable(digest)
        .map_err(|_| ArmError::DeltaProofGenerationFailed)?;

    // On-chain signatures are not supported when recid is 2 or 3.
    if recid.to_byte() > 1 {
        return Err(ArmError::InvalidDeltaProof);
    }

    Ok(DeltaProof {
        signature: signature.to_bytes().into(),
        recovery_id: recid.to_byte(),
    })
}

/// Verifies the delta proof against the instance (which carries the message).
pub fn verify(proof: &DeltaProof, instance: &DeltaInstance) -> Result<(), ArmError> {
    // Construction already bounds the recovery id, and the low-s check is
    // the shared byte logic in core.
    proof.check_low_s()?;

    let signature =
        Signature::from_bytes((&proof.signature).into()).map_err(|_| ArmError::InvalidSignature)?;
    let recid = RecoveryId::from_byte(proof.recovery_id).ok_or(ArmError::InvalidDeltaProof)?;

    let digest = message_digest(&instance.message, &instance.verifying_key)?;

    // Verify the signature
    let vk = VerifyingKey::recover_from_digest(digest, &signature, recid)
        .map_err(|_| ArmError::DeltaProofVerificationFailed)?;
    if vk != instance.verifying_key {
        return Err(ArmError::DeltaProofVerificationFailed);
    }
    Ok(())
}

/// Creates a delta witness from a list of secret-key scalars by summing them up.
pub fn from_scalars(secret_keys: &[Scalar]) -> Result<DeltaWitness, ArmError> {
    if secret_keys.is_empty() {
        return Err(ArmError::EmptyDeltaWitnesses);
    }
    let sum = secret_keys.iter().fold(Scalar::ZERO, |acc, x| acc + x);
    witness_from_scalar(sum)
}

/// Creates a delta witness from a list of byte vectors representing secret keys.
pub fn from_bytes_vec(keys: &[Vec<u8>]) -> Result<DeltaWitness, ArmError> {
    let witnesses: Vec<DeltaWitness> = keys
        .iter()
        .map(|key| DeltaWitness::from_bytes(key))
        .collect::<Result<_, _>>()?;
    compress(&witnesses)
}

/// Composes two delta witnesses by summing their signing-key scalars.
pub fn compose(a: &DeltaWitness, b: &DeltaWitness) -> Result<DeltaWitness, ArmError> {
    let sum = *signing_key(a)?.as_nonzero_scalar().as_ref()
        + *signing_key(b)?.as_nonzero_scalar().as_ref();
    witness_from_scalar(sum)
}

/// Compresses a list of delta witnesses into a single delta witness by summing them up.
pub fn compress(witnesses: &[DeltaWitness]) -> Result<DeltaWitness, ArmError> {
    let (first, rest) = witnesses
        .split_first()
        .ok_or(ArmError::EmptyDeltaWitnesses)?;
    rest.iter()
        .try_fold(first.clone(), |acc, w| compose(&acc, w))
}

fn witness_from_scalar(scalar: Scalar) -> Result<DeltaWitness, ArmError> {
    let primitive: ScalarPrimitive<_> = scalar.into();
    // Round-trip through SecretKey so a zero sum is rejected the same way
    // the k256-typed predecessor rejected it.
    let sk =
        SecretKey::from_slice(&primitive.to_bytes()).map_err(|_| ArmError::InvalidSigningKey)?;
    DeltaWitness::from_bytes(&sk.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::rand_core::OsRng;

    fn random_witness() -> DeltaWitness {
        let signing_key = SigningKey::random(&mut OsRng);
        DeltaWitness::from_bytes(&signing_key.to_bytes()).unwrap()
    }

    #[test]
    fn test_delta_proof() {
        let witness = random_witness();
        let verifying_key = *signing_key(&witness).unwrap().verifying_key();

        let message = b"Hello, world!".to_vec();
        let proof = prove(&message, &witness).unwrap();
        let instance = DeltaInstance {
            verifying_key,
            message,
        };

        verify(&proof, &instance).unwrap();
    }

    /// A signature over the hash of the message alone must not verify: the
    /// signed digest also holds the verifying key.
    #[test]
    fn verify_rejects_a_signature_over_the_message_hash_alone() {
        let witness = random_witness();
        let signing_key = signing_key(&witness).unwrap();
        let message = b"Hello, world!".to_vec();

        let mut digest = Keccak256::new();
        digest.update(&message);
        let (signature, recid) = signing_key.sign_digest_recoverable(digest).unwrap();
        let proof = DeltaProof {
            signature: signature.to_bytes().into(),
            recovery_id: recid.to_byte(),
        };
        let instance = DeltaInstance {
            verifying_key: *signing_key.verifying_key(),
            message,
        };

        assert_eq!(
            verify(&proof, &instance),
            Err(ArmError::DeltaProofVerificationFailed)
        );
    }

    /// The signer knows no discrete log of the delta. It picks the signature
    /// first and then the randomness that makes the signature recover to the
    /// delta. This gives a valid proof only for a digest that is fixed before
    /// the randomness, so not for the signed digest, which holds the delta.
    #[test]
    fn verify_rejects_a_delta_fitted_to_a_signature() {
        use k256::elliptic_curve::ops::Reduce;
        use k256::elliptic_curve::point::AffineCoordinates;
        use k256::elliptic_curve::Field;
        use k256::{FieldBytes, U256};

        let message = b"Hello, world!".to_vec();
        let generator = ProjectivePoint::GENERATOR;

        // The imbalance V. The signer uses it only as a point.
        let imbalance = generator * Scalar::random(&mut OsRng);
        let delta_of = |randomness: Scalar| {
            let delta = imbalance + generator * randomness;
            VerifyingKey::from(&PublicKey::from_affine(delta.to_affine()).unwrap())
        };

        // The digest must be fixed before the randomness, so it holds the delta without it.
        let fitted_digest = message_digest(&message, &delta_of(Scalar::ZERO)).unwrap();
        let fitted_hash: FieldBytes = fitted_digest.clone().finalize();
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&fitted_hash);

        // The signature point R = a * V + b * G, and s = r / a.
        let a = Scalar::random(&mut OsRng);
        let b = Scalar::random(&mut OsRng);
        let signature_point = (imbalance * a + generator * b).to_affine();
        let r = <Scalar as Reduce<U256>>::reduce_bytes(&signature_point.x());
        let s = r * a.invert().unwrap();
        let y_is_odd: bool = signature_point.y_is_odd().into();

        // The randomness b / a - e / r makes the signature recover to V + randomness * G.
        let randomness = b * a.invert().unwrap() - e * r.invert().unwrap();
        let unbalanced_delta = delta_of(randomness);

        let signature = Signature::from_scalars(r, s).unwrap();
        let (signature, recid) = match signature.normalize_s() {
            Some(normalized) => (normalized, RecoveryId::new(!y_is_odd, false)),
            None => (signature, RecoveryId::new(y_is_odd, false)),
        };
        assert_eq!(
            VerifyingKey::recover_from_digest(fitted_digest, &signature, recid).unwrap(),
            unbalanced_delta,
            "the signature over the fitted digest must recover to the unbalanced delta"
        );

        let proof = DeltaProof {
            signature: signature.to_bytes().into(),
            recovery_id: recid.to_byte(),
        };
        let instance = DeltaInstance {
            verifying_key: unbalanced_delta,
            message,
        };

        assert_eq!(
            verify(&proof, &instance),
            Err(ArmError::DeltaProofVerificationFailed)
        );
    }

    /// DeltaProof: serialize then deserialize via bincode must round-trip.
    #[test]
    fn delta_proof_bincode_roundtrip() {
        let proof = prove(b"roundtrip", &random_witness()).unwrap();

        let encoded = bincode::serialize(&proof).unwrap();
        let decoded: DeltaProof = bincode::deserialize(&encoded).unwrap();
        assert_eq!(proof, decoded);
    }

    #[test]
    fn empty_delta_witness_inputs_are_rejected() {
        assert_eq!(from_scalars(&[]), Err(ArmError::EmptyDeltaWitnesses));
        assert_eq!(from_bytes_vec(&[]), Err(ArmError::EmptyDeltaWitnesses));
        assert_eq!(compress(&[]), Err(ArmError::EmptyDeltaWitnesses));
    }

    /// DeltaWitness: serialize then deserialize via bincode must round-trip.
    #[test]
    fn delta_witness_bincode_roundtrip() {
        let witness = random_witness();

        let encoded = bincode::serialize(&witness).unwrap();
        let decoded: DeltaWitness = bincode::deserialize(&encoded).unwrap();
        assert_eq!(witness, decoded);
    }

    /// The core byte checks and k256 must agree on validity: any witness
    /// bytes core accepts, k256 parses, and vice versa (spot boundaries).
    #[test]
    fn core_scalar_range_matches_k256() {
        let cases: [[u8; 32]; 4] = [[0u8; 32], [0x11u8; 32], SECP256K1_ORDER, [0xffu8; 32]];
        for bytes in cases {
            let core_ok = DeltaWitness::from_bytes(&bytes).is_ok();
            let k256_ok = SigningKey::from_slice(&bytes).is_ok();
            assert_eq!(core_ok, k256_ok, "disagreement on {bytes:02x?}");
        }
        let mut n_minus_one = SECP256K1_ORDER;
        n_minus_one[31] -= 1;
        assert_eq!(
            DeltaWitness::from_bytes(&n_minus_one).is_ok(),
            SigningKey::from_slice(&n_minus_one).is_ok()
        );
    }

    /// The core low-s boundary and k256's IsHigh must agree.
    #[test]
    fn core_low_s_matches_k256() {
        use k256::elliptic_curve::scalar::IsHigh;
        for _ in 0..64 {
            let proof = prove(b"low-s agreement", &random_witness()).unwrap();
            let signature = Signature::from_bytes((&proof.signature).into()).unwrap();
            let k256_high: bool = signature.s().is_high().into();
            let core_high = proof.check_low_s().is_err();
            assert_eq!(core_high, k256_high);
            // prove() normalizes via RFC6979 + recid<=1, so both must be low.
            assert!(!core_high);
        }
    }

    #[test]
    fn verify_matches_the_golden_digest() {
        let roots = hex::decode(
            "36c5bee0890fa34476676ebaf91a4ae8b197aeb2cb4a7f2a4e853ecaaf465ad2\
             1e111c13128ed8f7e4fc01dd8e9a87b443717cb61a9f10d107196763822e6b73\
             12c028999cf428aedb48d0835c95c3d7d2b93cbe03c9fb9d74a70249b9eafa8d\
             ec828d21dbbda51be685b8d0753444a317af63a2de21c120e7a5f42320f86688",
        )
        .unwrap();
        let golden: [u8; 32] =
            hex::decode("32d95c0d156447c2b0cf0b70183f7530caa9a7f3b78b7736ef92da32ba78ed7e")
                .unwrap()
                .try_into()
                .unwrap();
        let mut one = [0u8; 32];
        one[31] = 1;
        let signing_key = SigningKey::from_slice(&one).unwrap();
        let (signature, recovery_id) = signing_key.sign_prehash_recoverable(&golden).unwrap();
        let proof = DeltaProof {
            signature: signature.to_bytes().into(),
            recovery_id: recovery_id.to_byte(),
        };
        let instance = DeltaInstance {
            verifying_key: *signing_key.verifying_key(),
            message: roots.clone(),
        };
        verify(&proof, &instance).unwrap();

        let mut swapped = roots;
        let (first, rest) = swapped.split_at_mut(32);
        first.swap_with_slice(&mut rest[..32]);
        let swapped_instance = DeltaInstance {
            verifying_key: *signing_key.verifying_key(),
            message: swapped,
        };
        assert!(verify(&proof, &swapped_instance).is_err());
    }

    #[test]
    fn verify_rejects_high_s_with_flipped_recovery_id() {
        use k256::elliptic_curve::PrimeField;

        let witness = DeltaWitness::from_bytes(&[0x11; 32]).unwrap();
        let message = [[0xaa; 32], [0xbb; 32]].concat();
        let proof = prove(&message, &witness).unwrap();
        let instance = DeltaInstance {
            verifying_key: *signing_key(&witness).unwrap().verifying_key(),
            message,
        };
        verify(&proof, &instance).unwrap();

        let s = Option::<Scalar>::from(Scalar::from_repr(
            <[u8; 32]>::try_from(&proof.signature[32..]).unwrap().into(),
        ))
        .unwrap();
        let mut signature = proof.signature;
        signature[32..].copy_from_slice(&(-s).to_bytes());
        let flipped = DeltaProof {
            signature,
            recovery_id: 1 - proof.recovery_id,
        };
        assert_eq!(
            verify(&flipped, &instance),
            Err(ArmError::InvalidDeltaProof)
        );
    }
}
