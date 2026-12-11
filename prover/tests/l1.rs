//! The service against the real L1 contracts on a local `anvil`: the named
//! proof configurations, the bytes checked before a submission, the L1 index
//! and the published-bitmap witness.
//!
//! Needs `anvil` and `cast` (Foundry) and Metis's compiled contracts
//! (`contracts/out` of the Metis checkout beside this repository); the test
//! says so and passes when one is missing. The index part also needs
//! `TEST_DATABASE_URL`.
use alloy::{
    eips::BlockNumberOrTag,
    network::{EthereumWallet, TransactionBuilder},
    providers::{DynProvider, Provider, ProviderBuilder},
    rpc::types::TransactionRequest,
    signers::local::PrivateKeySigner,
    sol,
};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use metis_aggregation::{
    SettlementPublicValues, authenticate_publications,
    publication::{full_bitmap, state_root},
};
use metis_prover::{
    contracts::{
        IL1Settlement, Programs, ProofConfig, check_proof_config, check_submission,
        settlement_claim,
    },
    db::Db,
    l1::{Indexer, blob_count, published, published_bitmap},
    publications, service,
};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

sol! {
    struct SourceProfileRange {
        uint64 start;
        bytes32 profile;
    }

    struct GenesisAnchor {
        bytes32 consensusBlockID;
        bytes32 consensusStateRoot;
        bytes32 executionBlockHash;
        bytes32 executionStateRoot;
    }

    /// `ProofConfig` of `SettlementRange.sol`, as `initialize` takes it.
    struct GenesisProofConfig {
        bytes32 aggregationVkey;
        bytes32 rangeVkeyCommitment;
        bytes32 daVkeyCommitment;
        bytes32 signatureVkeyCommitment;
        bytes32 rollupConfigHash;
    }

    function initialize(
        address owner,
        bytes32 network,
        bytes32 instance,
        bytes32 settlementProfile,
        SourceProfileRange[] profiles,
        GenesisAnchor anchor,
        GenesisProofConfig genesisProofConfig
    );

    /// OpenZeppelin `ProxyAdmin`: the only caller the proxy takes upgrades
    /// from, and with them the calls of the settlement's upgrade path.
    function upgradeAndCall(address proxy, address implementation, bytes data) payable;

    function setDAPublisher(address publisher, bool authorized);
}

/// ERC-1967 storage slots of a proxy: its implementation and its admin.
const IMPLEMENTATION_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const ADMIN_SLOT: &str = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

async fn slot_address(l1: &DynProvider, contract: Address, slot: &str) -> Address {
    let word = l1
        .get_storage_at(contract, slot.parse().unwrap())
        .await
        .unwrap();
    Address::from_word(B256::from(word))
}

fn proof_config(p: &Programs) -> ProofConfig {
    ProofConfig {
        aggregationVkey: p.aggregation_vkey,
        rangeVkeyCommitment: p.range_vkey,
        daVkeyCommitment: p.da_vkey,
        signatureVkeyCommitment: p.signature_vkey,
        rollupConfigHash: p.rollup_config_hash,
    }
}

/// anvil's first development account.
const KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PUBLISH_DA: &str = "publishDA((bytes32,uint32,bytes32,uint64,uint64,bytes32,bytes32,bytes32,uint64,bytes32),uint32,bytes32[])";

fn tool(name: &str) -> Option<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    [format!("{home}/.foundry/bin/{name}"), name.to_owned()]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| {
            Command::new(path)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
}

fn artifacts() -> Option<PathBuf> {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../metis/contracts/out");
    out.join("L1Settlement.sol/L1Settlement.json")
        .exists()
        .then_some(out)
}

/// Stops the node it started when dropped.
struct Anvil {
    child: Child,
    url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn anvil(binary: &Path) -> Anvil {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(binary)
        .args([
            "--port",
            &port.to_string(),
            "--hardfork",
            "osaka",
            "--silent",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start anvil");
    let node = Anvil {
        child,
        url: format!("http://127.0.0.1:{port}"),
    };
    let probe = ProviderBuilder::new().connect_http(node.url.parse().unwrap());
    for _ in 0..100 {
        if probe.get_chain_id().await.is_ok() {
            return node;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("anvil did not start");
}

fn bytecode(out: &Path, artifact: &str) -> Vec<u8> {
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(artifact)).unwrap()).unwrap();
    alloy_primitives::hex::decode(json["bytecode"]["object"].as_str().unwrap()).unwrap()
}

async fn send(l1: &DynProvider, tx: TransactionRequest) -> alloy::rpc::types::TransactionReceipt {
    let receipt = l1
        .send_transaction(tx)
        .await
        .expect("send")
        .get_receipt()
        .await
        .expect("receipt");
    assert!(receipt.status(), "transaction reverted");
    receipt
}

async fn deploy(l1: &DynProvider, out: &Path, artifact: &str, args: Vec<u8>) -> Address {
    let mut code = bytecode(out, artifact);
    code.extend(args);
    send(l1, TransactionRequest::default().with_deploy_code(code))
        .await
        .contract_address
        .expect("deployed")
}

/// `cast send --blob`: a transaction with the blob `cast` makes of `file`.
/// Returns the transaction hash.
fn blob_transaction(cast: &Path, url: &str, file: &Path, to: Address, call: &[String]) -> B256 {
    let output = Command::new(cast)
        .args(["send", "--rpc-url", url, "--private-key", KEY, "--json"])
        .args(["--blob", "--path"])
        .arg(file)
        .arg(to.to_string())
        .args(call)
        .output()
        .expect("cast send");
    assert!(
        output.status.success(),
        "cast send: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["status"], "0x1", "blob transaction reverted");
    receipt["transactionHash"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// The versioned hash of the one blob of transaction `hash`.
async fn blob_hash(l1: &DynProvider, hash: B256) -> B256 {
    let tx: serde_json::Value = l1
        .raw_request("eth_getTransactionByHash".into(), (hash,))
        .await
        .unwrap();
    let hashes: Vec<B256> = serde_json::from_value(tx["blobVersionedHashes"].clone())
        .unwrap_or_else(|e| panic!("blob hashes of {tx}: {e}"));
    assert_eq!(hashes.len(), 1, "one blob per transaction");
    hashes[0]
}

/// `keccak256(abi.encode(METIS_BLOB_LEAF_V1, index, hash))`: a leaf of the
/// Manifest's blob hash tree, which a publication of the other blob of a
/// two-blob Batch gives as its range proof.
fn leaf(index: u32, hash: B256) -> B256 {
    keccak256((keccak256(b"METIS_BLOB_LEAF_V1"), index, hash).abi_encode_params())
}

struct Header {
    number: u64,
    state_root: B256,
}

/// The state root of block `number`, from its header as the guest takes it.
async fn header(l1: &DynProvider, number: u64) -> Header {
    let block: serde_json::Value = l1
        .raw_request(
            "eth_getBlockByNumber".into(),
            (format!("{number:#x}"), false),
        )
        .await
        .unwrap();
    let rlp = metis_aggregation::witness::execution_header_rlp(&block).unwrap();
    assert_eq!(
        keccak256(&rlp).to_string(),
        block["hash"].as_str().unwrap(),
        "header does not hash to the block"
    );
    Header {
        number,
        state_root: state_root(&rlp).unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn settlement_on_anvil() {
    let (Some(anvil_bin), Some(cast), Some(out)) = (tool("anvil"), tool("cast"), artifacts())
    else {
        eprintln!("skipped: needs anvil, cast and ../metis/contracts/out");
        return;
    };
    let node = anvil(&anvil_bin).await;
    let signer: PrivateKeySigner = KEY.parse().unwrap();
    let owner = signer.address();
    let l1 = ProviderBuilder::new()
        .wallet(EthereumWallet::from(signer))
        .connect_http(node.url.parse().unwrap())
        .erased();

    // What the settlement is initialized to accept proofs of.
    let own = Programs {
        aggregation_vkey: keccak256(b"aggregation vkey"),
        range_vkey: B256::with_last_byte(9),
        da_vkey: B256::with_last_byte(10),
        signature_vkey: B256::with_last_byte(11),
        rollup_config_hash: B256::with_last_byte(8),
    };
    let (network, instance, profile) = (
        keccak256(b"network"),
        keccak256(b"instance"),
        keccak256(b"settlement profile"),
    );
    let source_profile = keccak256(b"source profile");
    let genesis_name = keccak256(b"metis_genesis_proof_config");

    // The development verifier: a Ziren verifier that accepts pinned pairs.
    let verifier = deploy(
        &l1,
        &out,
        "DevelopmentProofFixtures.sol/DevelopmentProofFixtures.json",
        vec![],
    )
    .await;
    let registry = deploy(
        &l1,
        &out,
        "HistoryRegistry.sol/HistoryRegistry.json",
        (
            network,
            keccak256(b"history"),
            keccak256(b"history profile"),
            u64::MAX,
            32u64,
        )
            .abi_encode_params(),
    )
    .await;
    let implementation = deploy(
        &l1,
        &out,
        "L1Settlement.sol/L1Settlement.json",
        (registry, verifier, B256::ZERO, B256::ZERO, 0u64, B256::ZERO).abi_encode_params(),
    )
    .await;
    let genesis = GenesisAnchor {
        consensusBlockID: keccak256(b"genesis block"),
        consensusStateRoot: keccak256(b"genesis cl"),
        executionBlockHash: keccak256(b"genesis el"),
        executionStateRoot: keccak256(b"genesis state"),
    };
    let initialize = initializeCall {
        owner,
        network,
        instance,
        settlementProfile: profile,
        profiles: vec![SourceProfileRange {
            start: 1,
            profile: source_profile,
        }],
        anchor: genesis.clone(),
        genesisProofConfig: GenesisProofConfig {
            aggregationVkey: own.aggregation_vkey,
            rangeVkeyCommitment: own.range_vkey,
            daVkeyCommitment: own.da_vkey,
            signatureVkeyCommitment: own.signature_vkey,
            rollupConfigHash: own.rollup_config_hash,
        },
    }
    .abi_encode();
    // A transparent proxy: its admin contract, owned by `owner`, is the
    // settlement's upgrade authority.
    let settlement = deploy(
        &l1,
        &out,
        "TransparentUpgradeableProxy.sol/TransparentUpgradeableProxy.default.json",
        (implementation, owner, Bytes::from(initialize)).abi_encode_params(),
    )
    .await;
    let admin = slot_address(&l1, settlement, ADMIN_SLOT).await;
    assert_ne!(admin, Address::ZERO);
    let contract = IL1Settlement::new(settlement, &l1);

    // Startup: the settlement holds the configuration it was initialized
    // with under the genesis name, which is the service's default.
    assert_eq!(contract.rangeVerifier().call().await.unwrap(), verifier);
    assert_eq!(contract.historyRegistry().call().await.unwrap(), registry);
    assert_eq!(
        contract.currentProofConfig().call().await.unwrap(),
        genesis_name
    );
    assert_eq!(
        contract.previousProofConfig().call().await.unwrap(),
        B256::ZERO
    );
    let (stored, retires_at) = service::proof_config(&l1, settlement, genesis_name)
        .await
        .unwrap();
    assert_eq!(Programs::from(&stored), own);
    assert_eq!(retires_at, 0);
    check_proof_config(&own, &stored, genesis_name, true).unwrap();
    for other in [
        Programs {
            signature_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            da_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            range_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            aggregation_vkey: B256::with_last_byte(12),
            ..own
        },
        Programs {
            rollup_config_hash: B256::with_last_byte(12),
            ..own
        },
    ] {
        assert!(check_proof_config(&other, &stored, genesis_name, true).is_err());
    }
    // A name the settlement never approved reads as no configuration.
    let unknown = keccak256(b"no such configuration");
    let (none, _) = service::proof_config(&l1, settlement, unknown)
        .await
        .unwrap();
    for exact in [true, false] {
        let error = check_proof_config(&own, &none, unknown, exact)
            .unwrap_err()
            .to_string();
        assert!(error.contains("accepts no proof configuration"), "{error}");
    }
    // A contract that is no settlement has no configurations.
    assert!(
        service::proof_config(&l1, registry, genesis_name)
            .await
            .is_err()
    );

    // Before a submission: the settlement builds the bytes it verifies the
    // proof over from the claim, its own state and the named configuration.
    // They are the guest's for a proof of this settlement, these programs
    // and the current anchor, and of no other.
    let anchor = contract.currentAnchor().call().await.unwrap();
    assert_eq!(anchor.consensusHeight, 0);
    assert_eq!(anchor.consensusBlockID, genesis.consensusBlockID);
    let mut post: metis_aggregation::StateAnchor = anchor.clone().into();
    post.consensusHeight = 39;
    post.consensusBlockID = keccak256(b"block 39");
    post.executionHeight = 39;
    // Two Batches: the guest commits the fold of their IDs, and the claim
    // names them.
    let ids = vec![keccak256(b"first batch"), keccak256(b"second batch")];
    let guest = SettlementPublicValues {
        network,
        instance,
        profile,
        settlement,
        batch: metis_da_blob::settlement::chain_digest(
            metis_da_blob::settlement::BATCHES_TAG,
            &ids,
        )
        .unwrap(),
        replay: keccak256(b"replays"),
        rollupConfigHash: own.rollup_config_hash,
        rangeVkeyCommitment: own.range_vkey,
        daVkeyCommitment: own.da_vkey,
        signatureVkeyCommitment: own.signature_vkey,
        historyCheckpointID: keccak256(b"checkpoint"),
        parent: anchor.clone().into(),
        post,
    };
    let claim = settlement_claim(&guest, ids.clone());
    let values = contract
        .proofPublicValues(genesis_name, claim.clone())
        .call()
        .await
        .unwrap();
    let committed = guest.abi_encode();
    assert_eq!(committed.len(), 31 * 32);
    assert_eq!(values.to_vec(), committed);
    // The settlement folds the IDs in the order given, and takes no empty list.
    let reordered = settlement_claim(&guest, vec![ids[1], ids[0]]);
    let other = contract
        .proofPublicValues(genesis_name, reordered)
        .call()
        .await
        .unwrap();
    assert!(check_submission(&committed, &other, true).is_err());
    assert!(
        contract
            .proofPublicValues(genesis_name, settlement_claim(&guest, vec![]))
            .call()
            .await
            .is_err()
    );
    check_submission(&committed, &values, true).unwrap();
    check_submission(&committed, &values, false).unwrap();
    // A proof for another settlement, or made under other programs or from
    // another anchor, does not pass.
    let changed = |change: &dyn Fn(&mut SettlementPublicValues)| {
        let mut other = guest.clone();
        change(&mut other);
        other.abi_encode()
    };
    for other in [
        changed(&|g| g.settlement = registry),
        changed(&|g| g.signatureVkeyCommitment = B256::with_last_byte(12)),
        changed(&|g| g.rollupConfigHash = B256::with_last_byte(12)),
        changed(&|g| g.parent.consensusBlockID = keccak256(b"another parent")),
        changed(&|g| g.instance = keccak256(b"another instance")),
    ] {
        assert!(check_submission(&other, &values, true).is_err());
    }

    // A second configuration, for programs of other keys. Only the proxy's
    // admin may approve one, and it does so with the implementation the proxy
    // already has: neither the implementation nor the profile changes.
    let next = Programs {
        aggregation_vkey: keccak256(b"next aggregation vkey"),
        range_vkey: B256::with_last_byte(19),
        da_vkey: B256::with_last_byte(20),
        signature_vkey: B256::with_last_byte(21),
        rollup_config_hash: own.rollup_config_hash,
    };
    let next_name = keccak256(b"next programs");
    let now = l1
        .get_block_by_number(BlockNumberOrTag::Latest)
        .await
        .unwrap()
        .unwrap()
        .header
        .timestamp;
    let overlap_ends = now + 3600;
    let approve = |name: B256, programs: &Programs, previous_retires_at: u64| {
        IL1Settlement::approveProofConfigCall {
            configName: name,
            config: proof_config(programs),
            previousRetiresAt: previous_retires_at,
        }
        .abi_encode()
    };
    // Not the upgrade authority: the owner's direct call reverts.
    assert!(
        contract
            .approveProofConfig(next_name, proof_config(&next), overlap_ends)
            .call()
            .await
            .is_err()
    );
    let through_admin = |call: Vec<u8>| {
        TransactionRequest::default().with_to(admin).with_input(
            upgradeAndCallCall {
                proxy: settlement,
                implementation,
                data: call.into(),
            }
            .abi_encode(),
        )
    };
    send(&l1, through_admin(approve(next_name, &next, overlap_ends))).await;
    assert_eq!(
        slot_address(&l1, settlement, IMPLEMENTATION_SLOT).await,
        implementation
    );
    assert_eq!(contract.settlementProfile().call().await.unwrap(), profile);
    assert_eq!(
        contract.currentProofConfig().call().await.unwrap(),
        next_name
    );
    assert_eq!(
        contract.previousProofConfig().call().await.unwrap(),
        genesis_name
    );
    // A service of the new programs starts under the new name, and not
    // under the old one.
    let (stored, retires_at) = service::proof_config(&l1, settlement, next_name)
        .await
        .unwrap();
    assert_eq!(Programs::from(&stored), next);
    assert_eq!(retires_at, 0);
    check_proof_config(&next, &stored, next_name, true).unwrap();
    assert!(check_proof_config(&own, &stored, next_name, true).is_err());
    // Until the overlap ends, a service of the replaced programs keeps
    // running under the genesis name.
    let (stored, retires_at) = service::proof_config(&l1, settlement, genesis_name)
        .await
        .unwrap();
    assert_eq!(retires_at, overlap_ends);
    check_proof_config(&own, &stored, genesis_name, true).unwrap();
    assert!(check_proof_config(&next, &stored, genesis_name, true).is_err());
    assert_eq!(
        contract
            .proofPublicValues(genesis_name, claim.clone())
            .call()
            .await
            .unwrap()
            .to_vec(),
        committed
    );
    // Under the new name the settlement verifies over the new programs'
    // values: a proof of the old ones would be rejected. Mock mode pins what
    // the settlement asks for.
    let values = contract
        .proofPublicValues(next_name, claim.clone())
        .call()
        .await
        .unwrap();
    assert_ne!(values.to_vec(), committed);
    let error = check_submission(&committed, &values, true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("than the proof commits"), "{error}");
    check_submission(&committed, &values, false).unwrap();
    let next_guest = changed(&|g| {
        g.rangeVkeyCommitment = next.range_vkey;
        g.daVkeyCommitment = next.da_vkey;
        g.signatureVkeyCommitment = next.signature_vkey;
    });
    assert_eq!(values.to_vec(), next_guest);

    // A third configuration that retires the second at once also ends the
    // overlap of the first: at most two are accepted at a time.
    let third_name = keccak256(b"third programs");
    send(&l1, through_admin(approve(third_name, &own, 1))).await;
    for retired in [genesis_name, next_name] {
        let (stored, _) = service::proof_config(&l1, settlement, retired)
            .await
            .unwrap();
        let error = check_proof_config(&own, &stored, retired, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("accepts no proof configuration"), "{error}");
    }
    let (stored, _) = service::proof_config(&l1, settlement, third_name)
        .await
        .unwrap();
    check_proof_config(&own, &stored, third_name, true).unwrap();

    // Publications: a Batch of two blobs, published one blob at a time, the
    // second position first.
    assert_eq!(
        contract.PUBLISHED_BITMAP_SLOT().call().await.unwrap(),
        U256::from(metis_aggregation::publication::PUBLISHED_BITMAP_SLOT)
    );
    send(
        &l1,
        TransactionRequest::default()
            .with_to(settlement)
            .with_input(
                setDAPublisherCall {
                    publisher: owner,
                    authorized: true,
                }
                .abi_encode(),
            ),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("metis-prover-l1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let files = [dir.join("blob0"), dir.join("blob1")];
    std::fs::write(&files[0], b"the first blob of the Batch").unwrap();
    std::fs::write(&files[1], b"the second blob of the Batch").unwrap();
    // The hashes `cast` gives these files, from transactions to nobody.
    let nobody = Address::repeat_byte(0xee);
    let mut hashes = Vec::new();
    for file in &files {
        let tx = blob_transaction(&cast, &node.url, file, nobody, &[]);
        hashes.push(blob_hash(&l1, tx).await);
    }
    assert_ne!(hashes[0], hashes[1]);
    let manifest = metis_da::Manifest {
        networkInstanceId: network,
        daCodecVersion: 1,
        authListCommitment: keccak256(b"obligations"),
        startHeight: 1,
        endHeight: 39,
        parentBlockId: genesis.consensusBlockID,
        lastBlockId: keccak256(b"block 39"),
        replayCommitment: keccak256(b"replay"),
        encodedLength: metis_da::BLOB_CAPACITY as u64 + 1,
        blobHashesRoot: metis_da_blob::manifest::blob_hash_root(&hashes),
    };
    manifest.verify_blob_hashes(&hashes).unwrap();
    assert_eq!(blob_count(&manifest).unwrap(), 2);
    let id = manifest.id();
    let tuple = format!(
        "({},{},{},{},{},{},{},{},{},{})",
        manifest.networkInstanceId,
        manifest.daCodecVersion,
        manifest.authListCommitment,
        manifest.startHeight,
        manifest.endHeight,
        manifest.parentBlockId,
        manifest.lastBlockId,
        manifest.replayCommitment,
        manifest.encodedLength,
        manifest.blobHashesRoot,
    );
    let publish = |position: u32| {
        let other = 1 - position;
        let call = [
            PUBLISH_DA.to_owned(),
            tuple.clone(),
            position.to_string(),
            format!("[{}]", leaf(other, hashes[other as usize])),
        ];
        blob_transaction(
            &cast,
            &node.url,
            &files[position as usize],
            settlement,
            &call,
        )
    };
    let bitmap = || async { contract.publishedBitmap(id).call().await.unwrap() };
    let batches = [(id, 2u32)];
    let ids = [id];
    let witness_at = |number: u64| publications::witness(&l1, settlement, number, &ids);

    assert_eq!(bitmap().await, U256::ZERO);
    let tx = publish(1);
    assert_eq!(blob_hash(&l1, tx).await, hashes[1]);
    assert_eq!(bitmap().await, U256::from(0b10));
    let partial = header(&l1, l1.get_block_number().await.unwrap()).await;
    let tx = publish(0);
    assert_eq!(blob_hash(&l1, tx).await, hashes[0]);
    assert_eq!(bitmap().await, full_bitmap(2).unwrap());
    let full = header(&l1, l1.get_block_number().await.unwrap()).await;
    assert!(partial.number < full.number);

    // The witness the aggregation guest checks: the bitmap is full in the
    // state of the block that published the last position, and in no earlier
    // one.
    let witness = witness_at(full.number).await.unwrap();
    assert_eq!(witness.bitmaps.len(), 1);
    authenticate_publications(&witness, full.state_root, settlement, &batches).unwrap();
    let error =
        authenticate_publications(&witness, partial.state_root, settlement, &batches).unwrap_err();
    assert!(!error.to_string().is_empty());
    let earlier = witness_at(partial.number).await.unwrap();
    let error = authenticate_publications(&earlier, partial.state_root, settlement, &batches)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is not published in full"), "{error}");
    // A Batch the settlement never saw has no bitmap.
    let unknown = [(keccak256(b"unknown"), 1u32)];
    let absent = publications::witness(&l1, settlement, full.number, &[unknown[0].0])
        .await
        .unwrap();
    assert!(authenticate_publications(&absent, full.state_root, settlement, &unknown).is_err());

    // The index: the Batch from `BatchRegistered`, its publications from
    // `DAPublished` and the transactions' blob hashes.
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("index not checked: TEST_DATABASE_URL is not set");
        return;
    };
    let db = Db::connect(&url, l1.get_chain_id().await.unwrap(), settlement)
        .await
        .unwrap();
    let indexer = Indexer {
        provider: l1.clone(),
        settlement,
        registry,
        start_block: 0,
        tag: BlockNumberOrTag::Latest,
    };
    assert_eq!(indexer.sync(&db).await.unwrap(), full.number);
    // A second pass finds nothing new.
    indexer.sync(&db).await.unwrap();
    let batch = db.batch(id).await.unwrap();
    assert_eq!(batch.manifest, manifest.abi_encode());
    assert_eq!(
        (batch.start_height, batch.end_height, batch.blob_count),
        (1, 39, 2)
    );
    let found = db.batches_at(1, genesis.consensusBlockID).await.unwrap();
    assert_eq!(found.len(), 1);
    let pubs = db.publications(id).await.unwrap();
    assert_eq!(pubs.len(), 2);
    assert_eq!((pubs[0].blob_offset, pubs[1].blob_offset), (1, 0));
    assert_eq!(pubs[0].l1_block_number as u64, partial.number);
    assert_eq!(pubs[1].l1_block_number as u64, full.number);
    assert_eq!(published(2, &pubs[..1]).unwrap(), None);
    let done = published(2, &pubs).unwrap().unwrap();
    assert_eq!(done.hashes, hashes);
    assert_eq!(done.completed_by, 1);
    assert_eq!(published_bitmap(&pubs).unwrap(), bitmap().await);
    assert_eq!(published_bitmap(&pubs[..1]).unwrap(), U256::from(0b10));
    let _ = std::fs::remove_dir_all(&dir);
}
