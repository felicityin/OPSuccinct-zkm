# End-to-end run with real proofs

A record of settling Metis Batches on a local L1 devnet with real Ziren
proofs, made on a GPU and verified on chain by the Groth16 verifier.

[Result](#result) is the run of 2026-12-10: four programs (DA, signature,
range, aggregation), a settlement that takes a claim and the name of a proof
configuration, and Blob coverage checked in the proof. Where a case was run
more than once, only the latest run is recorded.
[A full Batch](#a-full-batch) is of an earlier devnet of the same day, and
[Earlier measurements](#earlier-measurements) of 2026-12-09.

## Result

Three settlements on one devnet, each through
`L1Settlement.acceptRange(configName, claim, proof)`. Three proof
configurations were approved in turn, all with the same five values and the
same implementation:

| | Settlement A | Settlement B | Settlement C |
| --- | --- | --- | --- |
| Batches | 1 (heights 1..=2) | 1 (height 3) | 2 (heights 4 and 5) |
| Proof configuration | 1, the current one | 2, the previous one, in its overlap | 3, the current one |
| Transaction status | Success | Success | Success |
| Gas used | 1,290,897 | 1,207,019 | 1,206,146 |
| Calldata | 804 bytes | 804 bytes | 804 bytes |
| `latestAcceptedHeight` after | 2 | 3 | 5 |

The calldata does not depend on the number of Batches: selector 4,
configuration name 32, claim 416, offset and length of the proof 64, Groth16
proof 260, padded to 288. The signed transaction (type 2) is 912 bytes.
Settlements B and C start their state proofs from the accepted height
(`metis_getReplayParent`).

The gas is that of the devnet's fork, which is past Osaka; see
[Gas under Osaka](#gas-under-osaka).

What was checked, in the order of the run:

| Case | Outcome |
| --- | --- |
| The node has no signed record of height 2 (`metis_getReplayInput` answered through a proxy that removes it), `MAX_ATTEMPTS=2` | The signature request fails twice with `the Metis node has no signed record of height 2 (it recovered the height without signatures), so the signatures of the Batch cannot be proven from this node`, then `request failed too often; not retrying`. Nothing is sent; `latestAcceptedHeight` stays 0 |
| Settlement A's call with one byte of the proof changed | Reverts with `InvalidRange` |
| Configuration 2 approved, configuration 1 to retire an hour later | Implementation and `settlementProfile()` unchanged |
| The service started under configuration 1 after that hour | Stops at start: `the settlement accepts no proof configuration named …: it was never approved, or has retired` |
| Configuration 3 approved, configuration 2 to retire two hours later; the service under configuration 2 | Warns `the proof configuration is being replaced: the settlement rejects proofs under it from this L1 timestamp`, and settles B |
| `retireProofConfig(configuration 2, now)`; the service started under it | Stops at start with the message above |
| Settlement C's call under configuration 2, under configuration 1, and under a name never approved | Each reverts with `InvalidRange` |
| The Accepted records of A, B and C given to Metis's `tools/da/accepted-evidence.mjs` (`accepted-demand`) with the route file of step 4 | `L1AcceptedFinalityVerifier.isAcceptedFinalized` goes from false to true for each |

The three calls of the last but one row, and the changed proof, are the
settlement's own calldata sent again as `eth_call` at the block before it,
from the prover's address, with the name or one proof byte replaced. The
unchanged calldata succeeds there.

Proving on one RTX 5090. Times are measured by the service, cycles are the
GPU server's. Its log does not name the request, so each cycle count was
matched to a proof by the order the service finished them, one at a time:

| Proof | Kind | Cycles | Time |
| --- | --- | --- | --- |
| DA, 1..=2 | compressed | 6,421,656 | 8 s |
| Signature, 1..=2 | compressed | 42,422,242 | 8 s |
| State, 1..=2 | compressed | 74,154,941 | 10 s |
| Aggregation, A | Groth16 | 3,481,763 | 136 s |
| DA, 3, 4, 5 | compressed | 266,988,642, 6,029,359, 50,380,933 | 18 s, 6 s, 8 s |
| Signature, 3, 4, 5 | compressed | 35,794,866, 17,054,793, 48,724,533 | 6 s, 6 s, 8 s |
| State, 3, 4, 5 | compressed | 522,427,783, 41,247,064, 150,127,616 | 30 s, 8 s, 16 s |
| Aggregation, B | Groth16 | 60,320,498 | 128 s |
| Aggregation, C | Groth16 | 63,786,652 | 80 s |

These Batches are small, one blob each; for a Batch filled to capacity see
[A full Batch](#a-full-batch). The aggregations of B and C took about twenty
times the cycles of A, with no longer proving time. They were made when the L1
chain was about 4,700 blocks long, against a few hundred for the others;
whether that is the cause was not looked into.

What differed from the plan:

- **The overlap ran out.** Settlement B was meant to be made under
  configuration 1 in its overlap. The service was stopped and started again
  within two minutes, the second one stopped with `another prover holds the
  lock for this settlement contract` (a stopped service leaves its lock for
  120 seconds), and the hour passed before this was noticed. Configuration 3
  was approved instead, which made configuration 2 the previous one.
- **Failures counted across a restart were not checked.** The restart meant
  to show it met the same lock.
- **The evidence tool needs the record's height.** Its demand file takes
  `height` next to `acceptedID`, `settlement`, `instance`, `network` and
  `blockNumber`.

## Setup

| Part | What ran |
| --- | --- |
| L1 | geth v1.17.11 and Prysm (`develop-minimal-6272efe`), two nodes each, minimal preset, 2 s slots, Gloas at slot 128 |
| Metis | Contracts and node of the branch this repository's `[patch]` points to; a standalone node serving the replay RPC, with the signed records |
| Prover service | `prover`, release build, `PROVER_BACKEND=spool`, `AGGREGATION_PROOF_MODE=groth16`, `L1_BLOCK_TAG=finalized` |
| Proofs | Ziren SDK v2.1.0, `spool-prove --backend cuda --watch`, in a container of `ghcr.io/projectzkm/ziren-gpu:6e9bdda-6dfbec03` with one RTX 5090 and 10 CPUs |
| Verifier | `ZKMVerifierGroth16` of zkm-contracts v2.1.0, `VERIFIER_HASH` `0x54ee6d74…958f` |
| Database | Postgres 16 |

The machine gives its GPUs only to scheduled jobs whose containers have no
network. The service therefore ran on the host, where it reaches the nodes
and the database, and wrote each proof request to a directory shared with
the job ([Run](../prover/README.md#run), `spool`).

Program values of this run, as the service logs them at start
(`programs set up`). The first four depend only on the guest ELFs, which
were built against a Metis tree that derives the DA gas price from the
parent state:

| | |
| --- | --- |
| DA key commitment | `0x768edfe65598f6e42b76a263663b5b4a7e48cff8370aa7544b908512148a6e09` |
| Signature key commitment | `0x7097c828701d56ae05b310a46769be20772e5747540d79e716016da37671f7a7` |
| Range key commitment | `0x673e06b34b227e85529983fb60fc8ab97d91dacd661efa326d05ddd64fb92df0` |
| Aggregation key | `0x00da92fcfa67a57bdfa53c8ee9d993b0c70d9a458459960ec6e82f3b7c916010` |

The fifth, the rollup configuration hash, is the devnet's.

## Steps

1. **Devnet and first Batch.** Start the L1 devnet, deploy the Metis L1
   contracts in the development configuration, produce Metis heights 1..=5
   and publish the Batch of heights 1..=2.
2. **Metis node.** Replay the same history into a standalone node and serve
   `eth,net,web3,metis` over HTTP for the prover (`METIS_RPC`).
3. **Keys.** Start the service once with the name the configuration will
   get. It sets the four programs up, logs the five values, and stops
   because the settlement accepts no configuration of that name yet.
4. **Real verifier and first configuration.** The development deployment
   verifies with a fixture, and `rangeVerifier` is an immutable of the
   implementation. So, from the upgrade owner:
   - deploy `ZKMVerifierGroth16` (solc 0.8.20);
   - deploy a new `L1Settlement` implementation with the constructor
     arguments of the current one and the new verifier;
   - `ProxyAdmin.upgradeAndCall(proxy, implementation,
     approveProofConfig(name1, (aggregation key, range, DA and signature
     key commitments, rollup configuration hash), previousRetiresAt))`.

   After it `rangeVerifier()` is the new verifier, `currentProofConfig()` is
   `name1`, `previousProofConfig()` is the genesis one, and
   `settlementProfile()` and `settlementInstance()` are unchanged.
5. **Checkpoint.** Register a history checkpoint not older than the Batch's
   publications.
6. **GPU job.** In the job's container, start `zkm-gpu-server`, wait for its
   port, and run `spool-prove --backend cuda --watch <spool>` with
   `CUDA_RUN_DOCKER=0` and `CUDA_ENDPOINT=http://localhost:30000/twirp/`.
   The job mounts the spool directory and `~/.zkm/circuits`.
7. **Settlement A.** Start the service with `PROOF_CONFIG_NAME=name1` and
   `MIN_SETTLEMENT_BATCHES=1`. It proves DA, signature and state,
   aggregates, and sends `acceptRange`.
8. **Next configuration.** Stop the service and call
   `ProxyAdmin.upgradeAndCall(proxy, implementation,
   approveProofConfig(name2, the same five values, previousRetiresAt))` with
   the **same** implementation address. After it the implementation slot and
   `settlementProfile()` are unchanged, `currentProofConfig()` is `name2`,
   and `previousProofConfig()` is `name1` with that retirement time. The
   third configuration was approved the same way.
9. **Settlement B.** Publish the Batch of height 3 and start the service
   under the previous configuration. It warns that the configuration is
   being replaced, proves, and settles.
10. **Retirement and settlement C.**
    `upgradeAndCall(proxy, implementation, retireProofConfig(name, now))`
    for the previous configuration, publish the Batches of heights 4 and 5,
    and start the service under the current configuration with
    `MIN_SETTLEMENT_BATCHES=2`. It waits for a checkpoint not older than the
    last publication, aggregates the two and sends one `acceptRange`.
11. **Finality.** Register a checkpoint past each settlement and run
    `node tools/da/accepted-evidence.mjs <work> accepted-demand <acceptedID>`
    in the Metis tree for each Accepted record.

## A full Batch

An earlier devnet of the same day held one Batch filled to capacity: heights
1..=39, 133 blobs, published in full. The four programs were the same. The
settlement of that devnet took its program values from a separate contract
in front of the verifier and no configuration name, which changes the
`acceptRange` call but no proof. The service split the Batch into one DA
proof, one signature proof and four state proofs, the last three resuming
inside the Batch (`STATE_PROOF_HEIGHTS=10`), and settled it:

| Proof | Kind | Cycles | Time |
| --- | --- | --- | --- |
| DA, heights 1..=39, 133 blobs | compressed | 568,964,207 | 108 s, the first proof after the GPU server started |
| Signature, 1..=39 | compressed | 1,370,926,321 | 70 s |
| State, 1..=10 | compressed | 396,470,171 | 32 s |
| State, 11..=20, resumed after 10 | compressed | 399,195,501 | 32 s |
| State, 21..=30, resumed after 20 | compressed | 1,172,214,893 | 90 s |
| State, 31..=39, resumed after 30 | compressed | 1,020,685,555 | 80 s |
| Aggregation of 1 Batch in 4 ranges | Groth16 | 11,044,318 | 138 s |

`acceptRange` succeeded with 1,284,461 gas and 772 bytes of calldata, without
the configuration name, and `latestAcceptedHeight` moved to 39. The cycle
counts were matched to the proofs as in [Result](#result); the times agree
with that order.

- **The signature proof is the largest.** It is one proof for the Batch and
  cannot be split across cards: the aggregation takes one signature proof per
  Batch.
- **The DA proof costs more than the earlier program's.** That one took 142
  to 179 million cycles for a full Batch, proven alone on 2026-12-09. Where
  the difference comes from was not looked into.
- **Device memory.** The highest memory in use the GPU server logged was
  about 24 GB of the card's 32 GB. It logged `CUDA Error out of memory`
  twice, in one second, each followed by a 4608 MiB block served as two of
  2304 MiB; every proof completed.
- **Checkpoints.** The aggregation's input was unavailable three times: the
  devnet's geth no longer served `eth_getProof` at the checkpoint's block.
  A later checkpoint was registered each time, and the fourth was used.

## What the run needed

- **The route file after the verifier upgrade.** Metis's submitter checks the
  settlement's implementation address and code hash against its route file.
  After step 4 the file needs the new implementation, its code hash and the
  new verifier, or no further Batch can be prepared. Steps 8 and 10 change
  none of them.
- **A bucket made by hand.** Metis's archive fixture creates the DA archive
  bucket with `curl --aws-sigv4`. curl 7.81 does not send the
  `x-amz-content-sha256` header the archive server requires, so the fixture
  timed out; the bucket was made with the AWS CLI and
  `METIS_DA_ARCHIVE_CONFIG` set.

- **Groth16 artifacts of the SDK version.** The directory
  `~/.zkm/circuits/groth16/v2.1.0` of the machine held artifacts of another
  build. The wrap then fails with `invalid witness size, got 38725, expected
  40338`, and a verifier contract generated from them has another
  `VERIFIER_HASH`. The official archive
  (`v2.1.0-groth16.tar.gz`, 11 GB) fixed it. A job without network cannot
  download it, so it must be there beforehand.
- **Port of the GPU server.** In this image `zkm-gpu-server` listens on
  30000, not on the 3000 the SDK assumes without `CUDA_ENDPOINT`.
- **L1 state at the checkpoint.** The service reads the Batch's publications
  with `eth_getProof` at the checkpoint's execution block. The devnet's geth
  serves state for about the last 128 blocks, here about four minutes. A
  checkpoint older than that makes the aggregation's input unavailable; the
  service keeps asking and goes on when a later checkpoint is registered.
  Production needs an archive node, or `--rpc.eth-proof-window` on reth, or
  checkpoints registered often enough.

## Not covered

By the run of 2026-12-10:

- A full Batch through `acceptRange` with a configuration name.
- The bridges after a configuration is approved; of
  `L1AcceptedFinalityVerifier` only the authentication of Accepted records.
- A proof under a configuration that is still in its overlap when the next
  one is approved. Metis's contract tests cover the configurations.
- The count of a request's failures kept across a restart of the service.

By any run:

- Several Batches of several ranges each in one settlement.
- A PLONK aggregation proof.
- A multisig or timelock as upgrade owner with the real verifier.
- reth as the L1 execution node.
- The proving network backend.

## Earlier measurements

The two sections below are of 2026-12-09, with three programs (no signature
program) and signed records in the Blobs. They use the settlement of a full
Batch made then, which took 1,288,193 gas on the devnet. They were not
measured again.

## Gas under Osaka

The devnet's execution chain is past Osaka: its blocks carry a block access
list (`blockAccessListHash`). The gas figures of this record are that fork's
and are not what the same transactions cost under Osaka's schedule.

The full Batch's settlement was sent again on a local Osaka node (Anvil,
with the 16,777,216-gas transaction cap) holding the settlement's state of
the block before it: the same claim and Groth16 proof, with a
`ZKMVerifierGateway` as `rangeVerifier` routing to the same
`ZKMVerifierGroth16`. It used **507,750 gas**, against 1,288,193 on the
devnet. The contract built the same 960 bytes of public values as the proof
commits.

## Settling with the shrink verifier

The same settlement was tried with the native shrink verifier in place of
Groth16, on the local Osaka node of the section above:

- The aggregation's input was proven again as a compressed proof on the GPU,
  shrunk on a CPU (22 minutes) and exported as a packet of 256,030 bytes.
- The native verifier was built for the aggregation program, which it pins,
  and deployed (147,627,146 gas). Called directly, it verifies the packet in
  16,006,765 gas.
- `ZirenShrinkZKMVerifier` was deployed over it with the aggregation key, and
  added to the `ZKMVerifierGateway` as a second route, next to Groth16.
- `acceptRange` was sent with the selector and the packet as the proof.

| Proof passed to `acceptRange` | Calldata | Gas used | Smallest gas limit that succeeds |
| --- | --- | --- | --- |
| Groth16 | 804 B | 507,750 | |
| Shrink, zero-run transport | 222,500 B | 16,654,174 | about 17,383,000 |
| Shrink, raw packet | 256,580 B | 16,984,929 | about 17,699,000 |

**Under the 16,777,216-gas transaction cap both shrink settlements fail**:
the node accepts the transaction and it reverts with about 15.9 million gas
used. Without the cap both succeed and move `latestAcceptedHeight` to 39. The
zero-run one uses less gas than the cap, but needs a limit above it: every
call on the way to the verifier (`L1Settlement`, gateway, adapter, terminal)
keeps a 64th of the gas back, and each copies the packet.

So the shrink verifier fits the cap only when called directly. Behind the
gateway and the adapter, as `L1Settlement` reaches it, it is about 0.6
million gas over.
