# Ziren shrink Solidity verifier

This component verifies `CompactShrink<Keccak256Suite>` proofs directly on an
EVM chain. Ziren owns the Rust shrinker; OPSuccinct owns the Solidity backend, codec,
trusted machine exporter and Python/Yul generator.

| Part | Role |
| --- | --- |
| `src/` | Solidity verifier, WHIR, transcript, arithmetic and transport libraries |
| `compile-machine.py` | Compile independently approved machine metadata to verifier IR |
| `native/compile.py` | Generate immutable Yul kernels and the complete Solidity entry |
| `parameters/` | WHIR model inputs; not runtime Ziren configuration |

The complete generated entry exposes
`verify(bytes proofPacket, bytes32 expectedOutputDigest)`. It checks the approved
profile, canonical fields, application/output binding, AIR/GKR reductions and
complete WHIR proof. The shrink AIR constrains only the Poseidon2 digest of its
public values, so the verifier recomputes the root digest (application key,
committed-value digest, exit code and recursion root) that the compact shrink
commits. `KeccakWireReader` only checks transport decoding; it is not
a proof verifier. See [design](#design) for the trust boundary.

Deploy all approved immutable modules before approving the entry address.
Deployment can span transactions. Each proof verification supplies the complete
packet in one transaction; partial upload or intermediate verification state is
not part of this design.

Measured on 2026-12-09 for a complete shrink proof (256,030-byte raw packet) on a
local Osaka Anvil node that enforces the 16,777,216-gas transaction cap:

| Cost | Gas |
| --- | --- |
| Verification transaction | 16,018,083 |
| of which calldata (256 KB packet) | 3,938,140 |
| Deployment, all modules | 147,627,122 |

The transaction leaves 759,133 gas below the cap. These figures have not been
repeated on a public-network fork.

With the lossless field zero-run and full-hash dictionary transport
(`measure.py --zero-runs`, same build and proof), the packet shrinks to 219,286
bytes and the verification transaction is cheaper; deployment is unchanged:

| Cost | Gas |
| --- | --- |
| Verification transaction | 15,817,400 |
| of which calldata (219 KB packet) | 3,433,032 |
| Deployment, all modules | 147,627,122 |

Depth-first packets (mode 4, `measure.py --dfs-merkle`) replace the per-query
Merkle paths with one multiproof per WHIR tree, so a sibling shared by several
queries is sent once. Mode 5 (`measure.py --dfs-merkle --zero-runs`) is a
mode-4 packet whose fields are the field runs of mode 3. Measured with a build
that accepts every mode, on a proof from Ziren 2.2.0 whose raw packet also has
256,030 bytes:

| Packet | Bytes | Verification transaction | of which calldata |
| --- | --- | --- | --- |
| Raw | 256,030 | 16,006,768 | 3,938,020 |
| Zero runs and hash dictionary | 221,926 | 15,827,347 | 3,474,892 |
| Depth-first | 213,374 | 15,461,339 | 3,257,396 |
| Depth-first with field runs | 206,456 | 15,443,627 | 3,230,864 |

Deployment of all modules is 148,508,893 gas. Accepting modes 4 and 5 adds
881,783 of it (a 20,373-byte WHIR tail instead of 17,364 and a 9,814-byte entry
instead of 8,739) and 2,331 gas to the verification of a raw packet. Field runs
save little on top of mode 4 because zero calldata bytes already cost 4 gas.

The measurements above call the terminal's `verify` directly. On chain, Metis
settlement (`L1Settlement.acceptRange`) reaches it through `ZKMVerifierGateway` and
`ZirenShrinkZKMVerifier` (`src/`). The adapter implements `IZKMVerifierWithHash` from
[zkm-contracts](https://github.com/ProjectZKM/zkm-contracts) so that
`ZKMVerifierGateway` can route shrink proofs next to the released Groth16 and
PLONK verifiers. The adapter adds a selector check, a program-key check and the
`sha256(publicValues)` digest; it is not included in the figures above.

| Adapter | Behaviour |
| --- | --- |
| `proofBytes` | 4-byte selector (first 4 bytes of `VERIFIER_HASH() = keccak256("ZIREN_COMPACT_SHRINK_KECCAK256_V1")`), then the shrink wire packet |
| Output digest | `sha256(publicValues)`, unmasked, passed to the terminal |
| `programVKey` | Must equal the key the adapter was deployed for; the terminal itself pins the application key and recursion root |
| Failure | Reverts (`WrongVerifierSelector`, `WrongProgramVKey`, `InvalidProof`) |

The gateway holds one route per selector, so a new shrink profile or application
key needs a new selector constant and adapter. Groth16 and PLONK proofs use the
released Ziren v2.1.0 verifiers in zkm-contracts; this repository no longer
carries its own Groth16 verifier.

For a fixed approved profile, proof geometry does not grow with the guest
workload. Exact gas still depends on the build and encoded packet; the Ethereum
fixture above is not a complete Metis settlement measurement. Rerun for each approved
build and representative proof. See the [cost model](../../docs/bridge.md#cost-model) for
publication costs and explicitly estimated proof-submission budgets.

Follow [reproduction](../../docs/development.md) to produce a shrink proof with
Ziren, export it with OPSuccinct, compile the Solidity verifier and run verification
on a local EVM. Compiler plans, proof packets and deployment records stay external.

## Design

### Approved computation

Ziren's compact shrinker proves verification of the native compressed recursion
proof. The child verifier still computes Poseidon2; the output proof's commitments
and transcript use the selected suite. This backend supports Keccak256.

The trusted `ShrinkVerifierData` binds suite domains, transcript absorb boundary,
parameters, child profile and canonical key geometry. Application key, recursion
root, complete successful execution and every public-output digest byte must
remain bound through native export and on-chain verification. The shrink AIR's
public-values chip constrains only the eight Poseidon2 digest elements; every
other public value is bound to the proof solely by recomputing that digest. The
compact shrink is terminal, so its wrap program commits the root digest, as the
Groth16/PLONK wrap does: Poseidon2 over the application key, committed-value
digest, exit code and recursion root (49 elements, 7 permutations instead of
28 for the full reduce digest). The circuit still checks the child's full
digest and completeness, including the execution-shard flag. The verifier
recomputes the root digest, as Ziren's `verify_shrink_with` does; the recursion
circuit has no byte-hash gadget, so the suite hash cannot replace it. A submitted proof
cannot choose its key, verifier program or approved module addresses.

### Export, encoding and compilation

`ziren_shrink_export::machine::export` verifies an approved reference and emits
`machine.json`, `marker.json` and `marker_shift.json`. The compiler specializes
fixed metadata and AIR while retaining proof values as runtime inputs. Unsupported
AIR or suites reject. Marker values identify inputs; they are not proof witnesses.
The metadata lists the root-digest input positions (`digest_inputs`); the
Poseidon2 program operation carries that explicit field list rather than a
contiguous range.

The separate `wire::Profile` codec pins shape and canonical field/hash traversal.
Its Raw/Shared/Dag modes preserve the full proof. The generated entry also supports
lossless hash dictionaries, zero-field runs and depth-first Merkle multiproofs
before full verification. Those transport mode namespaces are different.

A depth-first packet keeps the raw header, every field and the hash slots
outside the Merkle paths. Then come, per round, the sorted order of its queries
(two bytes each: the query number and the level where its path meets the next
one's) and the siblings in the order the walk reads them. The entry copies this
stream into the path region of the unchanged context, with its word count in
the first path slot, and keeps mode byte 4, which selects the depth-first walk
in the tail. The tail checks the order against the indices it samples: strictly
increasing indices, each level the highest bit in which neighbouring indices
differ, the last reaching the root, every query exactly once, a repeated index
only with an equal leaf, and zero padding. It then hashes each tree up from its
leaves and requires every stream word to be read exactly once.
`native/dfs_transport.py` writes the packet: it runs the approved program in the
reference model, replays the tail's transcript to get the query indices and
recomputes every root before writing. For a mode-5 packet the entry expands the
field runs and checks the fields before the proof cache, as for mode 3, and
writes mode byte 4 into the context, so the tail sees the mode-4 context. Full 256-bit hashes and proof equations
are retained. The protocol domain `ziren-keccak-wire-profile-v1` is unchanged by
the directory rename; approved profiles still depend on the key descriptor.

### On-chain execution

The entry validates packet/profile/canonicality, binds the expected output,
recomputes the root public-values digest and compares it with the committed one,
executes every authenticated kernel, propagates the live transcript and verifies
the complete WHIR tail: commitments, Merkle paths, grinding, sumchecks, OOD
relations and final polynomial identities. Transport or arithmetic helpers do
not independently establish proof validity.

The reference interpreter refuses to enter the WHIR tail until op 17 has
bound all 32 output-digest bytes, and the native compiler asserts the same of
the approved program at build time; the program hash is not the only guard.

Ziren's host verifier evaluates the jagged weight in closed form, one
branching program per column, and only replays the jagged-eval sumcheck.
Current Ziren leaves chip heights unpadded, which makes every column interval
unaligned, so the compiler instead verifies that sumcheck as Ziren's recursion
verifier does. It checks every round, then checks one branching program and
the equality terms of each column's prefix sums at the final point. The
claimed sum then becomes the bound weight. Prefix-sum products share their
common bits through the compiler's operation cache. Padded, power-of-two
layouts keep the cheaper closed form with a transcript-only replay.

The LogUp-GKR output check `Σ n_i/d_i = 0` is evaluated as a fraction tree. The
combined numerator must vanish and the combined denominator must be invertible,
which rejects any zero denominator as the native verifier does, with one
inversion instead of one per fraction. The chip-height masks use the height
bits as constants, because the program separately asserts that the opened
degree bits equal them.

With `derived_sumchecks`, the wire omits each sumcheck polynomial's linear
coefficient and final evaluation. The verifier reconstructs the linear
coefficient from `p(0) + p(1) = claim`, which replaces that equality check,
and carries the final evaluation forward as the reduced claim. The jagged PCS
evaluation claims (`y_per_chip`) are omitted too: each equals a zerocheck
opening already on the wire, or zero for a padding column. The decoder
restores them and the encoder rejects a proof where they differ, so the
on-chain verifier checks exactly the native proof that decoding produces.

Transport is not canonical on chain. The native entry accepts raw,
dictionary-encoded and depth-first packets under one profile and never reads some schema
slots, while the Rust decoder accepts exactly one packet per proof.
Verification is over decoded values; key replay protection on the statement,
never on a packet hash.

Fresh builds generate the WHIR tail as straight-line Yul (`--aot-whir-tail`).
It is a port of the patched `StackedWhir.verify` path with every shape fixed by
the authenticated program tail: rounds, query counts, leaf geometry, path
heights and packet offsets are constants, while proof values are read from the
context calldata. It keeps the Solidity tail's ABI, checks, error stages and
calls into the pinned query and closing module. `native/differential.py`
compares a candidate build against the Solidity tail on the honest proof and
on random mutations of every proof section. A small set of proof fields
(per-chip cumulative sums and the original-commitment digests) is read by
neither the on-chain verifier nor Ziren's native verifier.

Kernel, WHIR, math and constructor-created helper code is pinned. Calls use
`STATICCALL`; frame bounds restrict register updates and prevent replacing proof
bytes or the expected statement. Partial installation does not authorize proof
acceptance. Metis `L1Settlement` builds the public values from its authenticated
state and accepted predecessor; the digest is `sha256` of those exact bytes.

### Compiler tuning

Register promotion, bounded linear deferral and identity-product branches are
build choices recorded in the external build plan. Optional tuning applies to
one symbolic program. Lazy linear lanes remain bounded below `2*p`, and strict
uses/exported results reduce canonically. Identity-branch intervals cannot select
a lazy-linear kernel. The compiler checks range order, bounds and prerequisites.

Kernels and the generated tail hold a quintic extension element with coefficient
`i` at bit `51*i` of one word and multiply two of them with two `MULMOD`s modulo
`2^255 + 2^102 - 1`, which folds `X^5 = 1 - X^2` into the integer product.
Registers cross kernel boundaries in the packed 32-bit form, and the proof
cache holds one 32-byte word per operand. The first factor may have coefficients
up to `2^32`; the second must be below `1.25*p`.

A frozen external `native.json` records kernel boundaries, options and tuning.
Reconstruction must match the approved sources/bytecode. Approving a new build
requires its full profile, module hashes, output statement and transaction/code
limits; copying interval numbers does not approve another computation.
