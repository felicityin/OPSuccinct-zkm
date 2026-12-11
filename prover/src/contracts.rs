//! Bindings for the Metis L1 contracts the service reads and calls
//! (`contracts/contracts/l1`: `L1Settlement`, `SettlementRange`,
//! `HistoryRegistry`), and the checks the service makes against them before
//! it proves and before it submits.
use alloy::sol;
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use anyhow::{Result, ensure};

sol! {
    /// `SettlementRange.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct OutboxCheckpoint {
        bool present;
        bytes32 identity;
        bytes32 root;
        uint64 count;
    }

    /// `SettlementRange.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct StateAnchor {
        uint64 consensusHeight;
        bytes32 consensusBlockID;
        bytes32 consensusStateRoot;
        uint64 executionHeight;
        bytes32 executionBlockHash;
        bytes32 executionStateRoot;
        OutboxCheckpoint outbox;
    }

    /// `SettlementRange.sol`: what a prover claims in `acceptRange`, the
    /// settlement public values `L1Settlement` cannot derive from its own
    /// state. The contract fills in its network, instance, address and
    /// profile, its current anchor as the parent, and the values of the
    /// named proof configuration. It folds `batches`, the IDs of the settled
    /// Batches in height order, into the commitment the proof carries.
    #[derive(Debug, PartialEq, Eq)]
    struct SettlementClaim {
        bytes32[] batches;
        bytes32 replay;
        bytes32 historyCheckpointID;
        StateAnchor post;
    }

    /// `SettlementRange.sol`: the programs and the rollup configuration of
    /// a range proof. `L1Settlement` keeps them under names its upgrade path
    /// approves (`proofConfigs`); `acceptRange` names the one the proof was
    /// made under.
    #[derive(Debug, PartialEq, Eq)]
    struct ProofConfig {
        bytes32 aggregationVkey;
        bytes32 rangeVkeyCommitment;
        bytes32 daVkeyCommitment;
        bytes32 signatureVkeyCommitment;
        bytes32 rollupConfigHash;
    }

    #[sol(rpc)]
    interface IL1Settlement {
        event BatchRegistered(bytes32 indexed batchID, bytes manifest);
        event DAPublished(bytes32 indexed batchID, uint32 offset, uint32 count);

        function latestAcceptedHeight() external view returns (uint64);
        function currentAnchor() external view returns (StateAnchor memory anchor);
        function network() external view returns (bytes32);
        function settlementInstance() external view returns (bytes32);
        function settlementProfile() external view returns (bytes32);
        function historyRegistry() external view returns (address);
        function rangeVerifier() external view returns (address);
        function publishedBitmap(bytes32 batchID) external view returns (uint256);
        function PUBLISHED_BITMAP_SLOT() external view returns (uint256);
        function proofPublicValues(bytes32 configName, SettlementClaim calldata claim) external view returns (bytes memory);
        function proofConfigs(bytes32 configName) external view returns (ProofConfig memory);
        function proofConfigRetiresAt(bytes32 configName) external view returns (uint64);
        function currentProofConfig() external view returns (bytes32);
        function previousProofConfig() external view returns (bytes32);
        function approveProofConfig(bytes32 configName, ProofConfig calldata config, uint64 previousRetiresAt) external;
        function outboxDomain() external view returns (bytes32);
        function successorOutboxDomain() external view returns (bytes32);
        function outboxActivationE() external view returns (uint64);
        function acceptRange(bytes32 configName, SettlementClaim calldata claim, bytes calldata proof) external;
    }

    #[sol(rpc)]
    interface IHistoryRegistry {
        event CheckpointRegistered(bytes32 indexed id, uint64 epoch, uint64 slot, bytes32 blockRoot, bytes32 stateRoot);
        function registered(bytes32 id) external view returns (bool);
        function network() external view returns (bytes32);
        function instance() external view returns (bytes32);
        function historyProfile() external view returns (bytes32);
    }

    /// Metis `contracts/dev/l1/DevelopmentProofFixtures.sol`: as a Ziren
    /// verifier it accepts exactly the `(values, proof)` pairs its deployer
    /// pinned, whatever the program key. Used in mock mode.
    #[sol(rpc)]
    interface IDevelopmentProofFixtures {
        function pin(bytes calldata values, bytes calldata proof) external;
        function verify(bytes calldata values, bytes calldata proof) external view returns (bool);
    }
}

impl From<StateAnchor> for metis_aggregation::StateAnchor {
    fn from(a: StateAnchor) -> Self {
        Self {
            consensusHeight: a.consensusHeight,
            consensusBlockID: a.consensusBlockID,
            consensusStateRoot: a.consensusStateRoot,
            executionHeight: a.executionHeight,
            executionBlockHash: a.executionBlockHash,
            executionStateRoot: a.executionStateRoot,
            outbox: metis_aggregation::OutboxCheckpoint {
                present: a.outbox.present,
                identity: a.outbox.identity,
                root: a.outbox.root,
                count: a.outbox.count,
            },
        }
    }
}

impl From<metis_aggregation::StateAnchor> for StateAnchor {
    fn from(a: metis_aggregation::StateAnchor) -> Self {
        Self {
            consensusHeight: a.consensusHeight,
            consensusBlockID: a.consensusBlockID,
            consensusStateRoot: a.consensusStateRoot,
            executionHeight: a.executionHeight,
            executionBlockHash: a.executionBlockHash,
            executionStateRoot: a.executionStateRoot,
            outbox: OutboxCheckpoint {
                present: a.outbox.present,
                identity: a.outbox.identity,
                root: a.outbox.root,
                count: a.outbox.count,
            },
        }
    }
}

/// The claim `acceptRange` takes for the aggregation guest's output over
/// `batches`, the IDs of the Batches it aggregated, in height order. The
/// guest commits their fold; the settlement folds the IDs again and verifies
/// the proof over the result, so a list that is not the guest's is rejected.
/// The rest of what the guest commits is not submitted: `L1Settlement` builds
/// it from its own state and the named proof configuration.
pub fn settlement_claim(
    guest: &metis_aggregation::SettlementPublicValues,
    batches: Vec<B256>,
) -> SettlementClaim {
    SettlementClaim {
        batches,
        replay: guest.replay,
        historyCheckpointID: guest.historyCheckpointID,
        post: guest.post.clone().into(),
    }
}

/// What the service proves under, or what a proof configuration holds: the
/// program keys and the rollup configuration hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Programs {
    /// On-chain key of the aggregation program (`aggregationVkey`).
    pub aggregation_vkey: B256,
    pub range_vkey: B256,
    pub da_vkey: B256,
    pub signature_vkey: B256,
    pub rollup_config_hash: B256,
}

impl From<&ProofConfig> for Programs {
    fn from(c: &ProofConfig) -> Self {
        Self {
            aggregation_vkey: c.aggregationVkey,
            range_vkey: c.rangeVkeyCommitment,
            da_vkey: c.daVkeyCommitment,
            signature_vkey: c.signatureVkeyCommitment,
            rollup_config_hash: c.rollupConfigHash,
        }
    }
}

/// Startup check: the settlement accepts proofs under the configuration
/// named `name` (`stored`, what `proofConfigs(name)` returned), and, with
/// `exact`, that configuration holds exactly the service's programs (`own`)
/// and rollup configuration. A proof made under anything else would be
/// rejected by `acceptRange`, so the service does not start.
///
/// `proofConfigs` returns zero values for a name that was never approved and
/// for one that has retired. Mock mode makes no proof and its development
/// verifier accepts pinned pairs whatever the configuration holds, so there
/// only the name must be accepted (`exact` false).
pub fn check_proof_config(
    own: &Programs,
    stored: &ProofConfig,
    name: B256,
    exact: bool,
) -> Result<()> {
    let stored = Programs::from(stored);
    ensure!(
        stored.aggregation_vkey != B256::ZERO,
        "the settlement accepts no proof configuration named {name}: it was never approved, or has retired"
    );
    if !exact {
        return Ok(());
    }
    ensure!(
        stored.rollup_config_hash == own.rollup_config_hash,
        "rollup config hash {} differs from the proof configuration's {}",
        own.rollup_config_hash,
        stored.rollup_config_hash
    );
    for (program, own, stored) in [
        ("aggregation", own.aggregation_vkey, stored.aggregation_vkey),
        ("range", own.range_vkey, stored.range_vkey),
        ("DA", own.da_vkey, stored.da_vkey),
        ("signature", own.signature_vkey, stored.signature_vkey),
    ] {
        ensure!(
            own == stored,
            "{program} program key {own} differs from the proof configuration's {stored}: \
             the ELF is not the one the configuration was approved for"
        );
    }
    Ok(())
}

/// Pre-submission check. `guest` are the bytes the aggregation proof commits
/// (`abi.encode` of its thirteen fields) and `values` what
/// `L1Settlement.proofPublicValues(configName, claim)` returned for the claim
/// built from them: the bytes the settlement will verify the proof over.
///
/// A real proof verifies only over the bytes it commits, so the two must be
/// equal: the settlement's network, instance, address, profile and current
/// anchor as the parent, the claim, and the named configuration's rollup
/// config hash and three program key commitments. Otherwise `acceptRange`
/// would revert.
///
/// Mock mode (`exact` false) makes no proof and pins `values`. The
/// configuration of a development settlement holds placeholders, so its four
/// values are not compared; everything else is.
pub fn check_submission(guest: &[u8], values: &[u8], exact: bool) -> Result<()> {
    type Values = metis_aggregation::SettlementPublicValues;
    let committed =
        Values::abi_decode(guest).map_err(|e| anyhow::anyhow!("aggregation public values: {e}"))?;
    let settlement =
        Values::abi_decode(values).map_err(|e| anyhow::anyhow!("settlement public values: {e}"))?;
    let same_configuration = |v: &Values| Values {
        rollupConfigHash: committed.rollupConfigHash,
        rangeVkeyCommitment: committed.rangeVkeyCommitment,
        daVkeyCommitment: committed.daVkeyCommitment,
        signatureVkeyCommitment: committed.signatureVkeyCommitment,
        ..v.clone()
    };
    ensure!(
        same_configuration(&settlement) == committed,
        "the settlement would verify other public values than the proof is about: \
         another network, instance, settlement, profile or parent anchor"
    );
    if exact {
        ensure!(
            values == guest,
            "the settlement would verify other values than the proof commits: \
             another rollup config hash or program key in the proof configuration"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy_primitives::{Address, keccak256};
    use alloy_sol_types::{SolCall, SolEvent};

    pub(crate) fn anchor(h: u64) -> metis_aggregation::StateAnchor {
        metis_aggregation::StateAnchor {
            consensusHeight: h,
            consensusBlockID: B256::repeat_byte(h as u8),
            consensusStateRoot: B256::repeat_byte(2),
            executionHeight: h,
            executionBlockHash: B256::repeat_byte(3),
            executionStateRoot: B256::repeat_byte(4),
            outbox: metis_aggregation::OutboxCheckpoint {
                present: true,
                identity: B256::repeat_byte(5),
                root: B256::repeat_byte(6),
                count: 7,
            },
        }
    }

    pub(crate) fn guest() -> metis_aggregation::SettlementPublicValues {
        metis_aggregation::SettlementPublicValues {
            network: B256::repeat_byte(0x10),
            instance: B256::repeat_byte(0x11),
            settlement: Address::repeat_byte(0x19),
            profile: B256::repeat_byte(0x12),
            batch: B256::repeat_byte(0x13),
            replay: B256::repeat_byte(0x14),
            historyCheckpointID: B256::repeat_byte(0x15),
            rollupConfigHash: B256::repeat_byte(0x16),
            rangeVkeyCommitment: B256::repeat_byte(0x17),
            daVkeyCommitment: B256::repeat_byte(0x18),
            signatureVkeyCommitment: B256::repeat_byte(0x1a),
            parent: anchor(9),
            post: anchor(20),
        }
    }

    #[test]
    fn claim_is_what_the_settlement_cannot_derive() {
        let guest = guest();
        let ids = vec![B256::repeat_byte(0x21), B256::repeat_byte(0x22)];
        let claim = settlement_claim(&guest, ids.clone());
        // Same encoding as Metis's `SettlementClaim` built field by field.
        let expected = (
            ids.clone(),
            guest.replay,
            guest.historyCheckpointID,
            StateAnchor::from(guest.post.clone()),
        )
            .abi_encode_params();
        assert_eq!(claim.abi_encode_params(), expected);
        // 13 words, the length of the list and one word for each Batch.
        assert_eq!(claim.abi_encode_params().len(), (13 + 1 + ids.len()) * 32);
        assert_eq!(claim.batches, ids);
        assert_eq!(metis_aggregation::StateAnchor::from(claim.post), guest.post);
        // The guest's: 11 words and two anchors.
        assert_eq!(guest.abi_encode().len(), 31 * 32);
    }

    #[test]
    fn submission_needs_the_values_the_proof_commits() {
        type Change = fn(&mut metis_aggregation::SettlementPublicValues);
        let guest = guest();
        let committed = guest.abi_encode();
        check_submission(&committed, &committed, true).unwrap();
        check_submission(&committed, &committed, false).unwrap();

        // The settlement moved on, or is another one: rejected in both modes.
        let settlement: [Change; 5] = [
            |v| v.parent.consensusHeight += 1,
            |v| v.network = B256::ZERO,
            |v| v.instance = B256::ZERO,
            |v| v.profile = B256::ZERO,
            |v| v.settlement = Address::ZERO,
        ];
        for change in settlement {
            let mut other = guest.clone();
            change(&mut other);
            for exact in [true, false] {
                let error = check_submission(&committed, &other.abi_encode(), exact)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("is about"), "{error}");
            }
        }

        // The named configuration holds another key or configuration hash: a
        // real proof would be rejected. Mock mode pins the settlement's
        // values, whose configuration is a placeholder.
        let configuration: [Change; 4] = [
            |v| v.rollupConfigHash = B256::ZERO,
            |v| v.rangeVkeyCommitment = B256::ZERO,
            |v| v.daVkeyCommitment = B256::ZERO,
            |v| v.signatureVkeyCommitment = B256::ZERO,
        ];
        for change in configuration {
            let mut other = guest.clone();
            change(&mut other);
            let error = check_submission(&committed, &other.abi_encode(), true)
                .unwrap_err()
                .to_string();
            assert!(error.contains("than the proof commits"), "{error}");
            check_submission(&committed, &other.abi_encode(), false).unwrap();
        }
        // Bytes that are not the encoding.
        assert!(check_submission(&committed[1..], &committed, true).is_err());
        assert!(check_submission(&committed, &committed[1..], false).is_err());
    }

    #[test]
    fn proof_configuration_must_hold_the_service_programs() {
        let own = Programs {
            aggregation_vkey: B256::repeat_byte(1),
            range_vkey: B256::repeat_byte(2),
            da_vkey: B256::repeat_byte(3),
            signature_vkey: B256::repeat_byte(4),
            rollup_config_hash: B256::repeat_byte(5),
        };
        let stored = ProofConfig {
            aggregationVkey: own.aggregation_vkey,
            rangeVkeyCommitment: own.range_vkey,
            daVkeyCommitment: own.da_vkey,
            signatureVkeyCommitment: own.signature_vkey,
            rollupConfigHash: own.rollup_config_hash,
        };
        assert_eq!(Programs::from(&stored), own);
        let name = B256::repeat_byte(8);
        check_proof_config(&own, &stored, name, true).unwrap();

        let other = B256::repeat_byte(9);
        type Change = fn(&mut ProofConfig, B256);
        let cases: [(Change, &str); 5] = [
            (|c, v| c.aggregationVkey = v, "aggregation program key"),
            (|c, v| c.rangeVkeyCommitment = v, "range program key"),
            (|c, v| c.daVkeyCommitment = v, "DA program key"),
            (
                |c, v| c.signatureVkeyCommitment = v,
                "signature program key",
            ),
            (|c, v| c.rollupConfigHash = v, "rollup config hash"),
        ];
        for (change, start) in cases {
            let mut c = stored.clone();
            change(&mut c, other);
            let error = check_proof_config(&own, &c, name, true)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with(start), "{error}");
            // Mock mode proves nothing under the configuration.
            check_proof_config(&own, &c, name, false).unwrap();
        }

        // A name that was never approved, or has retired, reads as zeros.
        let unset = ProofConfig {
            aggregationVkey: B256::ZERO,
            rangeVkeyCommitment: B256::ZERO,
            daVkeyCommitment: B256::ZERO,
            signatureVkeyCommitment: B256::ZERO,
            rollupConfigHash: B256::ZERO,
        };
        for exact in [true, false] {
            let error = check_proof_config(&own, &unset, name, exact)
                .unwrap_err()
                .to_string();
            assert!(error.contains("accepts no proof configuration"), "{error}");
        }
    }

    /// Directory of Metis's compiled contracts (`forge build`), if built.
    pub(crate) fn artifacts() -> Option<std::path::PathBuf> {
        let out =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../metis/contracts/out");
        if out.join("L1Settlement.sol/L1Settlement.json").exists() {
            Some(out)
        } else {
            eprintln!("skipped: {} is not built", out.display());
            None
        }
    }

    /// The bindings name functions and events of Metis's compiled contracts:
    /// every selector and event topic used here is in their ABI. Skipped
    /// when the artifacts are not built.
    #[test]
    fn bindings_match_the_compiled_contracts() {
        let Some(out) = artifacts() else { return };
        fn kind(input: &serde_json::Value) -> String {
            let t = input["type"].as_str().unwrap();
            match t.strip_prefix("tuple") {
                Some(suffix) => {
                    let inner: Vec<String> = input["components"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(kind)
                        .collect();
                    format!("({}){suffix}", inner.join(","))
                }
                None => t.to_owned(),
            }
        }
        let signatures = |artifact: &str| -> Vec<String> {
            let json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(out.join(artifact)).unwrap()).unwrap();
            json["abi"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|item| item["type"] == "function" || item["type"] == "event")
                .map(|item| {
                    let inputs: Vec<String> = item["inputs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(kind)
                        .collect();
                    format!("{}({})", item["name"].as_str().unwrap(), inputs.join(","))
                })
                .collect()
        };
        // The binding's selector is the hash of its signature, so finding
        // the signature in the ABI is enough.
        macro_rules! has {
            ($abi:expr, $($item:ty),+ $(,)?) => {$(
                assert!(
                    $abi.iter().any(|s| s == <$item>::SIGNATURE),
                    "{} is not in the ABI",
                    <$item>::SIGNATURE
                );
            )+};
        }
        assert_eq!(
            IL1Settlement::acceptRangeCall::SELECTOR,
            keccak256(IL1Settlement::acceptRangeCall::SIGNATURE)[..4]
        );

        let abi = signatures("L1Settlement.sol/L1Settlement.json");
        use IL1Settlement::*;
        has!(
            abi,
            acceptRangeCall,
            proofPublicValuesCall,
            proofConfigsCall,
            proofConfigRetiresAtCall,
            currentProofConfigCall,
            previousProofConfigCall,
            approveProofConfigCall,
            currentAnchorCall,
            publishedBitmapCall,
            PUBLISHED_BITMAP_SLOTCall,
            rangeVerifierCall,
            historyRegistryCall,
            IL1Settlement::networkCall,
            settlementInstanceCall,
            settlementProfileCall,
            outboxDomainCall,
            successorOutboxDomainCall,
            outboxActivationECall,
            latestAcceptedHeightCall,
            BatchRegistered,
            DAPublished,
        );
        let abi = signatures("HistoryRegistry.sol/HistoryRegistry.json");
        use IHistoryRegistry::*;
        has!(
            abi,
            registeredCall,
            instanceCall,
            historyProfileCall,
            IHistoryRegistry::networkCall,
            CheckpointRegistered,
        );
        let abi = signatures("DevelopmentProofFixtures.sol/DevelopmentProofFixtures.json");
        has!(
            abi,
            IDevelopmentProofFixtures::pinCall,
            IDevelopmentProofFixtures::verifyCall
        );
    }
}
