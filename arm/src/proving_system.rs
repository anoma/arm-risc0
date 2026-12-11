//! Proving system interface for generating and verifying proofs.

use crate::{error::ArmError, utils::words_to_bytes, Digest};
use risc0_zkvm::{InnerReceipt, Receipt, VerifierContext};
use serde::{de::DeserializeOwned, Serialize};

#[cfg(feature = "prove")]
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};

/// Types of proofs supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofType {
    /// Succinct(STARK) proof type.
    Succinct,
    /// Groth16 proof type.
    Groth16,
}

/// Encoding used for the batch aggregation circuit's journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalEncoding {
    /// EVM ABI encoding, consumed by EVM verifiers.
    Abi,
    /// RISC Zero's native serde encoding (`risc0_zkvm::serde`).
    /// This is the default encoding for RISC Zero guest circuits and is also
    /// consumed by the Solana verifier.
    Risc0Serde,
}

/// Proves a statement given a proving key and a witness, returning the proof and the instance.
#[cfg(feature = "prove")]
pub fn prove<T: Serialize>(
    proving_key: &[u8],
    witness: &T,
    proof_type: ProofType,
) -> Result<(Vec<u8>, Vec<u8>), ArmError> {
    let receipt = prove_inner(witness, proving_key, proof_type)?;

    let proof = bincode::serialize(&receipt.inner).map_err(|_| ArmError::SerializationFailed)?;
    let instance = receipt.journal.bytes;
    Ok((proof, instance))
}

/// Verifies a proof against the given verifying key and instance.
pub fn verify(verifying_key: &Digest, instance: &[u8], proof: &[u8]) -> Result<(), ArmError> {
    let inner: InnerReceipt =
        bincode::deserialize(proof).map_err(|_| ArmError::InnerReceiptDeserializationFailed)?;
    let receipt = Receipt::new(inner, instance.to_vec());

    receipt
        .verify_with_context(&verifier_context(), *verifying_key)
        .map_err(|err| {
            ArmError::ProofVerificationFailed(format!("Proof verification failed: {}", err))
        })
}

/// Builds the context that every receipt is verified with. It accepts the same
/// real receipts as `VerifierContext::default()` and rejects fake receipts
/// unless the `dev-mode` feature is enabled and `RISC0_DEV_MODE` is set.
pub(crate) fn verifier_context() -> VerifierContext {
    let context = VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_segment_verifier_parameters(Default::default())
        .with_succinct_verifier_parameters(Default::default())
        .with_groth16_verifier_parameters(Default::default());
    #[cfg(any(test, feature = "dev-mode"))]
    let context = context.with_dev_mode(VerifierContext::default().dev_mode());
    context
}

/// Serializes an instance into journal bytes (the inverse of `journal_to_instance`).
pub fn instance_to_journal<T: Serialize>(instance: &T) -> Result<Vec<u8>, ArmError> {
    let words =
        risc0_zkvm::serde::to_vec(instance).map_err(|_| ArmError::InstanceSerializationFailed)?;
    Ok(words_to_bytes(&words).to_vec())
}

/// Converts a serialized journal into an instance of the specified type.
pub fn journal_to_instance<T: DeserializeOwned>(journal: &[u8]) -> Result<T, ArmError> {
    let journal = risc0_zkvm::Journal {
        bytes: journal.to_vec(),
    };
    journal
        .decode()
        .map_err(|_| ArmError::JournalDecodingFailed)
}

/// Encode the seal of the given proof for use with EVM smart contract verifiers.
pub fn encode_seal(proof: &[u8]) -> Result<Vec<u8>, ArmError> {
    let inner: InnerReceipt =
        bincode::deserialize(proof).map_err(|_| ArmError::InnerReceiptDeserializationFailed)?;
    let seal = match inner {
        InnerReceipt::Groth16(receipt) => {
            let selector = &receipt.verifier_parameters.as_bytes()[..4];
            // Create a new vector with the capacity to hold both selector and seal
            let mut selector_seal = Vec::with_capacity(selector.len() + receipt.seal.len());
            selector_seal.extend_from_slice(selector);
            selector_seal.extend_from_slice(receipt.seal.as_ref());
            selector_seal
        }
        _ => Err(ArmError::UnsupportedProofType)?,
    };
    Ok(seal)
}

/// Internal function to prove a statement using the given witness and proving key.
#[cfg(feature = "prove")]
fn prove_inner<T: Serialize>(
    witness: &T,
    proving_key: &[u8],
    proof_type: ProofType,
) -> Result<Receipt, ArmError> {
    let env = ExecutorEnv::builder()
        .write(witness)
        .map_err(|_| ArmError::WriteWitnessFailed)?
        .build()
        .map_err(|_| ArmError::BuildProverEnvFailed)?;

    let prover_opts = match proof_type {
        ProofType::Succinct => {
            ProverOpts::succinct() // Succinct receipts, constant size.
        }
        ProofType::Groth16 => {
            ProverOpts::groth16() // Groth16 receipts, constant size, blockchain-friendly.
        }
    };

    let prove_info = default_prover()
        .prove_with_ctx(env, &VerifierContext::default(), proving_key, &prover_opts)
        .map_err(|err| ArmError::ProveFailed(format!("Proof generation failed: {}", err)))?;
    Ok(prove_info.receipt)
}
