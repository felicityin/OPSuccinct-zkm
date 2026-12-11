# Metis settlement proof

Metis settles on Ethereum through its `L1Settlement` contract: Batches of Metis history are published in blobs, and a range of them is accepted once a Ziren proof shows that the published data is the history the network signed and that replaying it gives the claimed state. This page describes that path as it is implemented, and what this repository contributes to it.

| Part | Where |
| --- | --- |
| `L1Settlement`, `HistoryRegistry`, the Metis node, the Batch format, the bridge | The [Metis repository](https://github.com/metisl2/metis) |
| The four programs a settlement proof is made of | [`guest/`](../guest/), with their checks in [`crates/`](../crates/) |
| The service that indexes L1, makes the proofs and submits them | [`prover/`](../prover/) |
| An on-chain verifier of Ziren compact shrink proofs | [`contracts/ziren-shrink-verifier/`](../contracts/ziren-shrink-verifier/) |

Deposits and withdrawals are not described here: the bridge is Metis's, and its documentation covers it ([assets](https://github.com/metisl2/metis/blob/main/docs/design/contracts/assets.md), [messages](https://github.com/metisl2/metis/blob/main/docs/design/contracts/messages.md)). A settlement proof touches the bridge in one place, the Outbox checkpoint of the anchors it commits ([Public values](#public-values)).

Metis pages this one refers to:

| Topic | Metis |
| --- | --- |
| Settlement contract, verifiers, proof configurations | [`L1Settlement.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/L1Settlement.sol), [`SettlementRange.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/SettlementRange.sol), [design](https://github.com/metisl2/metis/blob/main/docs/design/contracts/settlement.md) |
| Manifest, blob binding, publication | [`BatchManifest.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/BatchManifest.sol), [design](https://github.com/metisl2/metis/blob/main/docs/design/da-settlement/publication.md) |
| What the proof must show, Ethereum history | [design](https://github.com/metisl2/metis/blob/main/docs/design/da-settlement/proof.md), [`HistoryRegistry.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/HistoryRegistry.sol) |
| Acceptance, finality and recovery | [design](https://github.com/metisl2/metis/blob/main/docs/design/da-settlement/finality.md) |
| Deploying the contracts, running publication and settlement | [L1 deployment](https://github.com/metisl2/metis/blob/main/docs/guides/l1-deployment.md), [DA and settlement guide](https://github.com/metisl2/metis/blob/main/docs/guides/da-settlement.md) |

## Overview

```mermaid
sequenceDiagram
    autonumber
    participant D as DA publisher
    participant S as L1Settlement
    participant H as HistoryRegistry
    participant P as Prover service
    participant N as Metis node
    participant V as Ziren verifier

    D->>S: publishDA(manifest, offset, rangeProof), blobs in the transaction
    Note over S: authenticate the blobs against blobHashesRoot,<br/>set their positions in publishedBitmap[batchID]
    H-->>H: a finalized Beacon block is registered as a checkpoint
    P->>S: index BatchRegistered, DAPublished, the Accepted cursor
    P->>N: records, witnesses, parent openings (replay RPC)
    P->>P: per Batch: DA proof, signature proof, range proofs
    P->>P: one aggregation proof for the settlement
    P->>S: acceptRange(configName, claim, proof)
    S->>V: verifyProof(aggregationVkey, publicValues, proof)
    Note over S: store the post anchor, emit RangeAccepted and BatchesAccepted
```

| Location | State |
| --- | --- |
| Ethereum blobs | The encoded records of each Batch: the data availability |
| `L1Settlement` | Per BatchID the bitmap of published blob positions; the accepted anchor; the approved proof configurations |
| `HistoryRegistry` | Registered checkpoints: finalized Beacon blocks, taken from EIP-4788 |
| Prover database | The L1 index and one row per proof request; nothing that cannot be rebuilt from L1 |

## Publication

A Batch is described by its Manifest ([`BatchManifest.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/BatchManifest.sol)), and its BatchID is the hash of the Manifest:

| Manifest field | Meaning |
| --- | --- |
| `networkInstanceId`, `daCodecVersion` | The network and the codec of the stream |
| `startHeight`, `endHeight`, `parentBlockId`, `lastBlockId` | The consensus heights carried, and the BlockIDs before and at the end of them |
| `replayCommitment` | Rolling commitment to the ordered unsigned records |
| `authListCommitment` | Commitment to the ordered signature obligations of those heights |
| `encodedLength` | Length of the encoded stream; the Batch has `ceil(encodedLength / 126976)` blobs |
| `blobHashesRoot` | Position-bound Merkle root of the blobs' versioned hashes |

`publishDA` is called in the transaction that carries the blobs, by an authorized publisher. The contract reads `BLOBHASH` of every blob of the transaction, checks them against `blobHashesRoot` at positions `offset..offset + count` with the supplied Merkle proof, and sets those positions in `publishedBitmap[batchID]`. The first publication of a Batch emits `BatchRegistered(batchID, manifest)`; each one emits `DAPublished(batchID, offset, count)`. A Batch of more blobs than one transaction can carry is published in several.

The contract checks the form of a Manifest (network, codec version, heights, length, source profile schedule) and that the blobs are the ones it names. It does not read the blobs. A Batch whose blobs do not decode, or decode to other records, can therefore be registered and published; it can never be settled, because no proof of it can be made. Several Batches can be registered at one height on one parent, and the first one settled decides.

A Batch holds at most 16 MiB, which is 133 blobs.

## Acceptance

```solidity
struct SettlementClaim {
    bytes32[] batches;            // IDs of the settled Batches, in height order
    bytes32 replay;               // replay commitment after the last of them
    bytes32 historyCheckpointID;  // registered checkpoint the proof read L1 under
    StateAnchor post;             // the state after the last height
}

function acceptRange(bytes32 configName, SettlementClaim calldata claim, bytes calldata proof) external;
```

`acceptRange` ([`L1Settlement.sol`](https://github.com/metisl2/metis/blob/main/contracts/contracts/l1/L1Settlement.sol)) is called by an authorized prover. It:

1. Requires every listed BatchID to be registered (`publishedBitmap[id] != 0`).
2. Folds the IDs into one commitment: the ID itself for one Batch, and for several `chainDigest(BATCHES_TAG, previous, next)` from left to right.
3. Builds the public values from its own state and the claim ([below](#public-values)).
4. Calls `verifyProof(aggregationVkey, publicValues, proof)` on the verifier it was deployed with.
5. Stores `claim.post` as the accepted anchor and emits `RangeAccepted` and `BatchesAccepted(accepted, batches)`.

The first step is needed because the fold alone does not fix the list: `[a, b, c]`, `[H(a, b), c]` and `[H(H(a, b), c)]` give the same commitment. Only the list of registered IDs passes, so the list in `BatchesAccepted` is the one the proof was made for, and a node reads the settled Batches from the event instead of searching for them.

That every listed Batch is published in full is not checked by the transaction. The aggregation program proves it, from `publishedBitmap` in the settlement's storage at the checkpoint's L1 block.

### Public values

The proof commits the ABI encoding of 13 fields. The prover supplies four of them, in the claim; the contract takes the rest from its own state, so a proof made for another deployment, another parent or other programs commits other bytes and is rejected.

| Field | From |
| --- | --- |
| `network`, `instance`, `settlement`, `profile` | The contract: its network, settlement instance, address and settlement profile |
| `batch` | The fold of `claim.batches` |
| `replay`, `historyCheckpointID`, `post` | The claim |
| `parent` | The contract's current anchor |
| `rollupConfigHash`, `rangeVkeyCommitment`, `daVkeyCommitment`, `signatureVkeyCommitment` | The proof configuration named by `configName` |

An anchor (`StateAnchor`) is the consensus height, BlockID and state root, the execution height, block hash and state root, and the Outbox checkpoint at that height.

### Proof configurations

A proof configuration is five values: the key of the aggregation program, the key commitments of the range, DA and signature programs it verifies, and the rollup configuration hash. The contract stores configurations by name. Only its upgrade authority approves one (`approveProofConfig`, through the proxy admin) and gives the current one a retirement time; at most two are accepted at a time. A rebuilt program, a new Ziren version or a changed network configuration needs a new configuration. [The prover's README](../prover/README.md#changing-the-proof-configuration) gives the steps.

The rollup configuration hash is `keccak256` over the ABI encoding of a domain tag and 12 values: the network instance, the chain ID, the execution profile, the two Hub upgrade heights, the execution height of Genesis, whether there is an Outbox and its initial domain, whether a successor domain is scheduled with its activation height and domain, and the hash of the exact text of the L1 authority. Absent values are zero. The range program takes the configuration as input and commits this hash ([`crates/range`](../crates/range/src/lib.rs)).

## Programs

| Program | Per | Shows |
| --- | --- | --- |
| [DA](../guest/da/) | Batch | The blobs are the ones `blobHashesRoot` commits to, each bound to its versioned hash by a KZG opening, and they decode to exactly the records and signature obligations the Manifest commits to |
| [Signature](../guest/signature/) | Batch | The heights the Manifest names were signed by the network: every signature of the signed records verifies, and the obligations fold to `authListCommitment` |
| [Range](../guest/range/) | Some consecutive heights of one Batch | Replaying the records with the Metis state transition, from Genesis or the parent's state, gives the post anchor; the L1 sources the replay read are committed as History Facts |
| [Aggregation](../guest/aggregation/) | Settlement | The proofs above verify under the committed keys and join: the Batches are contiguous from the parent anchor, the range proofs of each Batch chain to its commitments, every Batch is published in full, and every History Fact is finalized L1 history under the named checkpoint |

DA, signature and range proofs are compressed Ziren proofs; the aggregation proof verifies them recursively and is the one L1 checks. [How a settlement proof authenticates L1 anchors](l1-anchor.md) describes the last check of the aggregation program.

The DA and range programs read the same records by commitment, not by content: the DA proof commits the replay commitment of the records its blobs decode to, and the range proofs of the Batch must chain to it. Published data and proven execution therefore cannot differ.

### Blob authentication

Production rollups bind blob contents in one of three ways (research date 2026-10-28):

| Family | Projects | L1 cost per proof |
| --- | --- | --- |
| Circuit evaluates the blob at a hash-derived point; L1 calls the point-evaluation precompile per blob | Scroll v1 to v6, zkSync Era, Linea, Starknet | 50,000 gas per blob |
| Guest or circuit verifies the KZG opening itself | Scroll v7, Taiko, ZKsync OS | None |
| Batched equivalence, one precompile call per proof | Aztec | 50,000 gas |

The DA program is of the second family. Per blob it derives a point from the whole blob and its position, evaluates the blob polynomial there, and checks that the KZG proof opens the commitment of the versioned hash to that value; all openings of a Batch are checked with one batched pairing check. Per-blob precompile calls would grow with a Batch of up to 133 blobs, and with the number of Batches of a settlement. Ziren provides BLS12-381 G1 and field syscalls but no pairing chip; patched [`kzg-rs`](https://github.com/ziren-patches/kzg-rs) and [`bls12_381`](https://github.com/ziren-patches/bls12_381) build the pairing from those.

## Verifier

`L1Settlement` calls an `IZKMVerifier` of [zkm-contracts](https://github.com/ProjectZKM/zkm-contracts), normally a `ZKMVerifierGateway` that routes a proof by its selector.

| Terminal | Verifier | Trusted setup |
| --- | --- | --- |
| Groth16, PLONK | The released Ziren v2.1.0 verifiers of zkm-contracts | Groth16: circuit-specific. PLONK: universal |
| Compact shrink | [`contracts/ziren-shrink-verifier/`](../contracts/ziren-shrink-verifier/), behind the `ZirenShrinkZKMVerifier` adapter | None |

The prover service makes Groth16 or PLONK aggregation proofs (`AGGREGATION_PROOF_MODE`).

### Verification cost

Settlements on a local devnet (Osaka, 2026-12-11), with Batches of one or two heights and no Outbox:

| Settlement | Verifier | Gas | Calldata |
| --- | --- | --- | --- |
| 1 Batch | Groth16 (`ZKMVerifierGroth16`, called directly) | 1,296,983 | 900 bytes |
| 3 Batches, one `acceptRange` | Groth16 | 1,219,760 | 964 bytes |
| 1 Batch | Development fixture, no proof verified | 1,090,547 | 644 bytes |
| 3 Batches, one `acceptRange` | Development fixture | 1,013,325 | 708 bytes |

The gas is that of the whole transaction. Each further Batch adds 32 bytes of calldata and one storage read; the proof does not grow.

The compact shrink verifier used **15,817,400 gas** for a small test program, including the 3,433,032 calldata gas of its 219 KB packet, on a local Osaka node enforcing the 16,777,216-gas transaction cap. It has not been measured on a settlement proof. [Its README](../contracts/ziren-shrink-verifier/README.md) breaks the figure down.

Not measured: publication (`publishDA`) at representative Batch sizes, proving time and cost of full Batches, and a settlement on a network with an Outbox.

## Settling several Batches

Publication continues with every Batch; acceptance need not follow each one. One `acceptRange` settles any number of contiguous Batches, at the proving cost of all of them and the L1 cost of one verification. The service settles once `MIN_SETTLEMENT_BATCHES` leading Batches have their proofs, or the oldest has waited `MAX_SETTLEMENT_DELAY`, and takes at most `MAX_SETTLEMENT_BATCHES`.

The contract sets no limit on the number of Batches. Two things bound it in practice: proving capacity, since every Batch needs its own DA, signature and range proofs, and the Metis node, which serves the Manifests of one settlement to its peers in a single reply of about 204 at most.
