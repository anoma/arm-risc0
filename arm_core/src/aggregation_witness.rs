//! Witness types passed from the host to the aggregation guest.
//!
//! The aggregation guest receives a single [`AggregationWitness`] value and
//! uses it to verify every compliance and logic proof in a transaction.
//!
//! # Design
//!
//! Only data that is not already present in the compliance instance is included
//! here.  Specifically, each [`ActionWitness`] carries the typed
//! [`ComplianceInstance`] (from which the guest derives tags,
//! `logic_ref` values, and the action-tree root in-circuit) together
//! with the per-resource [`AppData`] values — the only information that the
//! compliance instance does not contain.
//!
//! The guest reconstructs each [`LogicInstance`](crate::logic_instance::LogicInstance)
//! from context alone and calls `env::verify` with the result, so constraints
//! A/B/C are enforced structurally rather than via explicit assertions:
//!
//! | Constraint | Enforced by |
//! |---|---|
//! | A – tag matches nullifier/commitment | tag comes from the compliance instance |
//! | B – root matches action-tree root    | root recomputed in-circuit from compliance tags |
//! | C – VK matches `logic_ref`  | `logic_ref` used directly as the `env::verify` key |

use crate::{
    action_tree::ActionTree,
    aggregation_instance::{ActionAggregated, AggregationInstance, AggregationResourceInstance},
    compliance::ComplianceInstance,
    error::ArmError,
    logic_instance::{AppData, LogicInstance},
    merkle_path::PADDING_LEAF,
    resource::ComplianceResourceInstance,
};
use risc0_zkp::core::digest::Digest;
use serde::{Deserialize, Serialize};

/// All witness data consumed by the aggregation guest in a single read.
#[derive(Serialize, Deserialize)]
pub struct AggregationWitness {
    /// Verification key of the compliance circuit.
    pub compliance_vk: Digest,
    /// One witness per action, in the order they appear in the transaction.
    pub actions: Vec<ActionWitness>,
}

/// Aggregation witness for a single action.
///
/// The compliance instance carries the tags and the `logic_ref` values that the guest uses
/// to reconstruct each `LogicInstance` in-circuit.  Only the `app_data` fields
/// — the only information not already present in the compliance instance — are
/// supplied separately.
#[derive(Serialize, Deserialize)]
pub struct ActionWitness {
    /// Typed compliance instance for this action.
    pub compliance_instance: ComplianceInstance,
    /// `app_data` for each resource, in the same order as
    /// `compliance_instance.resource_instances`.
    pub app_data: Vec<AppData>,
}

/// The logic instances that the aggregation guest verifies, one list per
/// action, and the kind tree root that the actions share.
pub struct LogicClaims {
    /// The kind tree root of the first action that has one, or `PADDING_LEAF`.
    pub kind_tree_root: Digest,
    /// The action tree root of each action, in witness order.
    pub action_tree_roots: Vec<Digest>,
    /// The logic instance of each resource, per action, in witness order.
    pub logic_instances: Vec<Vec<LogicInstance>>,
}

/// Checks the witness and builds the logic instance of each resource.
///
/// Every action must share one kind tree root, apart from `PADDING_LEAF`, and
/// must give one `app_data` per resource.
pub fn logic_claims(witness: &AggregationWitness) -> Result<LogicClaims, ArmError> {
    if witness.actions.is_empty() {
        return Err(ArmError::NoActions);
    }
    let mut claims = LogicClaims {
        kind_tree_root: PADDING_LEAF,
        action_tree_roots: Vec::with_capacity(witness.actions.len()),
        logic_instances: Vec::with_capacity(witness.actions.len()),
    };
    // The aggregated kind_tree_root is the shared root across all actions that
    // committed a real kind tree (i.e. any root other than PADDING_LEAF). All
    // such roots must be identical; actions that committed PADDING_LEAF (no kind
    // tree used) are compatible with any root. If every action committed
    // PADDING_LEAF, the aggregated root is also PADDING_LEAF.
    let mut shared_root = None;
    action_claims(witness, 0, &mut shared_root, &mut claims)?;
    if let Some(root) = shared_root {
        claims.kind_tree_root = root;
    }
    Ok(claims)
}

fn action_claims(
    witness: &AggregationWitness,
    position: usize,
    shared_root: &mut Option<Digest>,
    claims: &mut LogicClaims,
) -> Result<(), ArmError> {
    if position < witness.actions.len() {
        let action = &witness.actions[position];
        // Actions that used a kind tree commit a non-PADDING_LEAF root; all
        // such roots must agree. Actions that committed PADDING_LEAF are
        // compatible with any root and do not constrain kind_tree_root.
        check_kind_tree_root(&action.compliance_instance, shared_root)?;
        let resources = &action.compliance_instance.resource_instances;
        // Recompute the action tree root from the compliance tags — never trusted from the prover.
        let action_tree_root = ActionTree::new(tags(resources)).root()?;
        claims
            .logic_instances
            .push(action_logic_instances(action, action_tree_root)?);
        claims.action_tree_roots.push(action_tree_root);
        action_claims(witness, position + 1, shared_root, claims)
    } else {
        Ok(())
    }
}

fn check_kind_tree_root(
    instance: &ComplianceInstance,
    shared_root: &mut Option<Digest>,
) -> Result<(), ArmError> {
    if instance.kind_tree_root == PADDING_LEAF {
        return Ok(());
    }
    match *shared_root {
        None => {
            *shared_root = Some(instance.kind_tree_root);
            Ok(())
        }
        Some(root) if root != instance.kind_tree_root => Err(ArmError::KindTreeRootMismatch),
        Some(_) => Ok(()),
    }
}

fn action_logic_instances(
    action: &ActionWitness,
    action_tree_root: Digest,
) -> Result<Vec<LogicInstance>, ArmError> {
    let resources = &action.compliance_instance.resource_instances;
    if action.app_data.len() != resources.len() {
        return Err(ArmError::LogicVerifierInputCountMismatch {
            expected: resources.len(),
            found: action.app_data.len(),
        });
    }
    let mut instances = Vec::with_capacity(resources.len());
    let mut i = 0;
    while i < resources.len() {
        instances.push(LogicInstance {
            tag: resources[i].tag(),
            is_consumed: resources[i].is_consumed(),
            action_tree_root,
            app_data: action.app_data[i].clone(),
        });
        i += 1;
    }
    Ok(instances)
}

fn tags(resources: &[ComplianceResourceInstance]) -> Vec<Digest> {
    let mut tags = Vec::with_capacity(resources.len());
    let mut i = 0;
    while i < resources.len() {
        tags.push(resources[i].tag());
        i += 1;
    }
    tags
}

/// Builds the aggregation instance from the witness and its verified logic
/// claims, moving each `app_data` out of the claims.
pub fn aggregation_instance(
    witness: &AggregationWitness,
    claims: LogicClaims,
) -> AggregationInstance {
    let mut logic_instances = claims.logic_instances;
    let mut actions = Vec::with_capacity(witness.actions.len());
    let mut position = 0;
    while position < witness.actions.len()
        && position < logic_instances.len()
        && position < claims.action_tree_roots.len()
    {
        let instance = &witness.actions[position].compliance_instance;
        actions.push(ActionAggregated {
            resource_instances: aggregated_resources(
                &instance.resource_instances,
                core::mem::take(&mut logic_instances[position]),
            ),
            delta_x: instance.delta_x,
            delta_y: instance.delta_y,
            action_tree_root: claims.action_tree_roots[position],
        });
        position += 1;
    }
    AggregationInstance {
        compliance_vk: witness.compliance_vk,
        kind_tree_root: claims.kind_tree_root,
        actions,
    }
}

fn aggregated_resources(
    resources: &[ComplianceResourceInstance],
    mut logic_instances: Vec<LogicInstance>,
) -> Vec<AggregationResourceInstance> {
    let mut aggregated = Vec::with_capacity(resources.len());
    let mut i = 0;
    while i < resources.len() && i < logic_instances.len() {
        aggregated.push(aggregated_resource(
            &resources[i],
            core::mem::take(&mut logic_instances[i].app_data),
        ));
        i += 1;
    }
    aggregated
}

fn aggregated_resource(
    resource: &ComplianceResourceInstance,
    app_data: AppData,
) -> AggregationResourceInstance {
    match resource {
        ComplianceResourceInstance::Consumed {
            nullifier,
            logic_ref,
            commitment_tree_root,
        } => AggregationResourceInstance::Consumed {
            nullifier: *nullifier,
            logic_ref: *logic_ref,
            commitment_tree_root: *commitment_tree_root,
            app_data,
        },
        ComplianceResourceInstance::Created {
            commitment,
            logic_ref,
        } => AggregationResourceInstance::Created {
            commitment: *commitment,
            logic_ref: *logic_ref,
            app_data,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logic_instance::ExpirableBlob;

    fn digest(byte: u8) -> Digest {
        Digest::from([byte; 32])
    }

    fn app_data(word: u32) -> AppData {
        AppData {
            resource_payload: vec![ExpirableBlob {
                blob: vec![word],
                deletion_criterion: 0,
            }],
            ..AppData::default()
        }
    }

    fn action(kind_tree_root: Digest, app_data_count: usize) -> ActionWitness {
        ActionWitness {
            compliance_instance: ComplianceInstance {
                resource_instances: vec![
                    ComplianceResourceInstance::Consumed {
                        nullifier: digest(1),
                        logic_ref: digest(2),
                        commitment_tree_root: digest(3),
                    },
                    ComplianceResourceInstance::Created {
                        commitment: digest(4),
                        logic_ref: digest(5),
                    },
                ],
                delta_x: [6; 8],
                delta_y: [7; 8],
                kind_tree_root,
            },
            app_data: (0..app_data_count).map(|i| app_data(i as u32)).collect(),
        }
    }

    fn witness(actions: Vec<ActionWitness>) -> AggregationWitness {
        AggregationWitness {
            compliance_vk: digest(9),
            actions,
        }
    }

    #[test]
    fn builds_the_logic_instances_and_the_instance() {
        let witness = witness(vec![action(PADDING_LEAF, 2), action(digest(8), 2)]);
        let claims = logic_claims(&witness).unwrap();
        let root = ActionTree::new(vec![digest(1), digest(4)]).root().unwrap();
        assert_eq!(claims.kind_tree_root, digest(8));
        assert_eq!(claims.action_tree_roots, vec![root, root]);
        let first = &claims.logic_instances[0];
        assert_eq!((first[0].tag, first[0].is_consumed), (digest(1), true));
        assert_eq!((first[1].tag, first[1].is_consumed), (digest(4), false));
        assert_eq!(first[1].action_tree_root, root);
        assert_eq!(first[1].app_data, app_data(1));

        let instance = aggregation_instance(&witness, claims);
        assert_eq!(instance.compliance_vk, digest(9));
        assert_eq!(instance.kind_tree_root, digest(8));
        assert_eq!(instance.actions.len(), 2);
        assert_eq!(instance.actions[1].action_tree_root, root);
        assert_eq!(instance.actions[1].delta_x, [6; 8]);
        assert_eq!(
            instance.actions[1].resource_instances,
            vec![
                AggregationResourceInstance::Consumed {
                    nullifier: digest(1),
                    logic_ref: digest(2),
                    commitment_tree_root: digest(3),
                    app_data: app_data(0),
                },
                AggregationResourceInstance::Created {
                    commitment: digest(4),
                    logic_ref: digest(5),
                    app_data: app_data(1),
                },
            ]
        );
    }

    #[test]
    fn padding_roots_give_a_padding_root() {
        let witness = witness(vec![action(PADDING_LEAF, 2)]);
        assert_eq!(logic_claims(&witness).unwrap().kind_tree_root, PADDING_LEAF);
    }

    #[test]
    fn rejects_bad_witnesses() {
        assert_eq!(
            logic_claims(&witness(vec![])).err(),
            Some(ArmError::NoActions)
        );
        assert_eq!(
            logic_claims(&witness(vec![action(digest(8), 2), action(digest(10), 2)])).err(),
            Some(ArmError::KindTreeRootMismatch)
        );
        assert_eq!(
            logic_claims(&witness(vec![action(PADDING_LEAF, 1)])).err(),
            Some(ArmError::LogicVerifierInputCountMismatch {
                expected: 2,
                found: 1
            })
        );
    }
}
