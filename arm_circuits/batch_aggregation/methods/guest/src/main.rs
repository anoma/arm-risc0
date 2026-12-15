use anoma_rm_risc0::aggregation_witness::{aggregation_instance, logic_claims, AggregationWitness};
use risc0_zkvm::{guest::env, serde::to_vec};

fn main() {
    let witness: AggregationWitness = env::read();
    let claims = logic_claims(&witness).expect("invalid aggregation witness");

    for (action, logic_instances) in witness.actions.iter().zip(&claims.logic_instances) {
        let compliance_instance = &action.compliance_instance;

        // Serialize the typed compliance instance and verify the proof.
        let ci_words = to_vec(compliance_instance).expect("failed to serialize ComplianceInstance");
        env::verify(witness.compliance_vk, &ci_words)
            .expect("compliance proof verification failed");

        // For each resource, construct the LogicInstance from context and the provided app_data,
        // serialize it, then verify the logic proof. Constraints A/B/C are enforced structurally:
        //   A – tag  comes from the compliance nullifier/commitment
        //   B – root comes from the in-circuit recomputed action_tree_root
        //   C – VK   comes from logic_ref in the compliance instance
        for (resource, logic_instance) in compliance_instance
            .resource_instances
            .iter()
            .zip(logic_instances)
        {
            let li_words = to_vec(logic_instance).expect("failed to serialize LogicInstance");
            env::verify(resource.logic_ref(), &li_words)
                .expect("logic proof verification failed");
        }
    }

    let instance = aggregation_instance(&witness, claims);

    #[cfg(feature = "abi_encoding")]
    {
        use anoma_rm_risc0::aggregation_instance::abi_encode_instance;
        env::commit_slice(&abi_encode_instance(instance));
    }

    #[cfg(not(feature = "abi_encoding"))]
    env::commit(&instance);
}
