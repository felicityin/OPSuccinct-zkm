# OPSuccinct

OPSuccinct contains the proposed Metis validity bridge and the Solidity verifier for
Ziren compact shrink proofs. Ziren supplies the proof system through a pinned
Cargo dependency; OPSuccinct supplies the exporter, on-chain verifier and bridge design.

| Read | Purpose |
| --- | --- |
| [Settlement proof](docs/settlement.md) | How Metis settles on L1 as implemented: publication, `acceptRange` and its public values, the four programs, the verifier and measured costs |
| [Solidity verifier](contracts/ziren-shrink-verifier/) | Shrink proof verification, encoding, deployment and its `IZKMVerifier` adapter |
| [Metis DA guest](guest/da/) | Ziren guest proving a Batch's blobs are the ones its versioned hashes commit to (KZG) and decode to its Manifest's records |
| [Metis range guest](guest/range/) | Ziren guest replaying consecutive heights of one Batch with the Metis STF, from Genesis or an accepted parent |
| [Metis aggregation guest](guest/aggregation/) | Ziren guest joining the DA and range proofs of contiguous Batches into one settlement proof and authenticating the L1 history they used under a registered checkpoint |
| [Metis prover service](prover/) | Indexes L1Settlement, proves Batches with the three guests and settles them with `acceptRange` (Postgres state machine) |
| [L1 anchor authentication](docs/l1-anchor.md) | How a settlement proof authenticates the L1 anchors of its replay without a light client: the registered checkpoint, the execution chain, and what changes from Gloas on |
| [Reproduction](docs/development.md) | Generate a Ziren proof, export, build and verify on a local EVM |

The Solidity backend verifies `CompactShrink<Keccak256Suite>` proofs of
Ziren 2.1, the revision Cargo pins, whose challenges are in the quintic
extension (wire format v2). It does not verify proofs of earlier revisions,
whose challenges are in the quartic extension.
Metis `L1Settlement` calls an `IZKMVerifier` of [zkm-contracts](https://github.com/ProjectZKM/zkm-contracts),
which Metis takes as its own dependency: `verifyProof(aggregationVkey, publicValues, proof)`
on the verifier address it was deployed with, normally a `ZKMVerifierGateway` that
routes Groth16 and PLONK proofs to the released Ziren v2.1.0 verifiers.
The submodule `contracts/lib/zkm-contracts` here serves only `ZirenShrinkZKMVerifier`,
the adapter that lets the gateway route shrink proofs to the Solidity backend.
Clone with `--recurse-submodules`, or run `git submodule update --init --recursive`.
Settlement itself (DA publication, history checkpoints, the proof's public values
and program keys, the Accepted cursor) is Metis `L1Settlement`; that the
publications cover each Batch is part of the proof; OPSuccinct
supplies the guests and the prover that make the proof, and the shrink verifier.
The Metis guests remain proposals. Cargo defines the
Ziren revision; all generated proofs, verifier builds and measurements stay
outside the repository.

Derived code retains [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) licensing.
