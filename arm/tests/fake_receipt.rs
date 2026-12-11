use anoma_rm_risc0::{constants::COMPLIANCE_VK, error::ArmError, proving_system, Digest};
use risc0_zkvm::{FakeReceipt, InnerReceipt, ReceiptClaim};

const REJECTED: &str = "Proof verification failed: verification indicates proof is invalid";

fn enable_dev_mode() {
    std::env::set_var("RISC0_DEV_MODE", "1");
}

fn fake_proof(image_id: Digest, journal: &[u8]) -> Vec<u8> {
    let claim = ReceiptClaim::ok(image_id, journal.to_vec());
    bincode::serialize(&InnerReceipt::Fake(FakeReceipt::new(claim))).unwrap()
}

#[test]
fn verify_rejects_fake_receipt_in_dev_mode() {
    enable_dev_mode();
    let journal = b"attacker chosen journal".to_vec();
    let proof = fake_proof(COMPLIANCE_VK, &journal);

    let result = proving_system::verify(&COMPLIANCE_VK, &journal, &proof);

    assert_eq!(
        result,
        Err(ArmError::ProofVerificationFailed(REJECTED.to_string()))
    );
}

#[cfg(feature = "aggregation")]
#[test]
fn verify_aggregation_rejects_fake_receipt_in_dev_mode() {
    use anoma_rm_risc0::{
        aggregation_instance::AggregationInstance,
        constants::BATCH_AGGREGATION_VK,
        proving_system::JournalEncoding,
        transaction::{verify_aggregation, Aggregation, Delta, Transaction},
        utils::words_to_bytes,
    };

    enable_dev_mode();
    let instance = AggregationInstance {
        compliance_vk: COMPLIANCE_VK,
        kind_tree_root: Digest::from_bytes([0xC1; 32]),
        actions: vec![],
    };
    let words = risc0_zkvm::serde::to_vec(&instance).unwrap();
    let proof = fake_proof(BATCH_AGGREGATION_VK, words_to_bytes(&words));
    let tx = Transaction {
        actions: None,
        delta_proof: Delta::Witness(
            anoma_rm_risc0::delta_proof::DeltaWitness::from_bytes(&[0x11; 32]).unwrap(),
        ),
        expected_balance: None,
        aggregation: Some(Aggregation { proof, instance }),
    };

    let result = verify_aggregation(&tx, JournalEncoding::Risc0Serde);

    assert_eq!(
        result,
        Err(ArmError::ProofVerificationFailed(REJECTED.to_string()))
    );
}
