# Metis DA guest

One Ziren proof per Metis Batch, independent of how the Batch is split into
range proofs. It proves that the Batch's blobs are the blobs its Manifest's
`blobHashesRoot` commits to, and that they decode to exactly the unsigned
records the Manifest commits to, with the signature obligations the Manifest
commits to.

| Part | Where |
| --- | --- |
| Checks and public values | [`crates/da`](../../crates/da/src/lib.rs), on Metis `metis-da-blob` `BatchManifest::bind_replay` |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_da.rs) `execute-da` |

## What it checks

- The Manifest decodes from its canonical ABI encoding; BatchID is
  `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`; the codec is
  the development version 1.
- The ordered versioned hashes of the input fold to the Manifest's
  `blobHashesRoot` (Metis `blob_hash_root`), and there are exactly
  `ceil(encodedLength / 126976)` of them, one per blob (version byte `0x01`).
- Every field element has a zero high byte; only the last blob is partly used,
  and its padding is zero.
- Per blob: `z = HashToField(METIS_KZG_BINDING_V1, network, settlement instance,
  BatchID, index, versioned hash, keccak256(blob))` and `y`, the blob
  polynomial at `z` (barycentric, bit-reversed roots of unity).
- Per blob: the KZG commitment is the one its versioned hash commits to
  (`0x01 ‖ sha256(commitment)[1..]`; the point must be on the curve and in the
  subgroup), and the KZG proof opens it to `y` at `z`. All openings of the
  Batch are checked with one batched pairing check (the equation and
  challenge of `kzg-rs` `verify_kzg_proof_batch`, Ethereum trusted setup).
  Since `z` depends on the whole blob, a proof for other data fails.
- The BatchStream is `LE32(length) ‖ Segments ‖ public keys`, the length
  being that of the Segments. They each decode exactly (NONE or Zstd, no
  compression dictionary, bounded window), within the 4 MiB Segment and
  16 MiB Batch limits, with exact record counts.
- The public keys are `LE32(count)`, then per key
  `LE16(algorithm) ‖ KeyID ‖ LE32(length) ‖ key`, in strictly ascending
  KeyID order, with nothing after the last. Every key a NORMAL record's key
  reveals name is among them with the algorithm the record expects, which
  the source profile allows; each is a well-formed key of that algorithm
  whose KeyID is the one it is listed under; and none is listed that no
  record names. Their bytes count towards the Batch limit.
- Each record is a canonical SSZ `ReplayInputs` (a record without its
  signatures) whose Open, Selection and body are the ones its header commits
  to, at heights `startHeight..=endHeight` in order, of the Manifest's network,
  with one source protocol profile and one execution profile across the Batch,
  the child of the previous BlockID starting at `parentBlockId`; the last
  BlockID is `lastBlockId` and the accumulator equals `replayCommitment`.
- The signature obligations of the records (Metis `ReplayInputs::auth_roots`),
  folded from `initial_auth_list_commitment(network, source profile, start,
  end, parentBlockId)` with `append_auth_height` per height, equal
  `authListCommitment`.

`L1Settlement.acceptRange` does not open blobs. The BatchID commits to
`blobHashesRoot`, `publishDA` sets a bit of `publishedBitmap[BatchID]` for
every blob it checked against that root, and the aggregation guest requires
all `blobCount` bits.

## Input and output

Read in this order (`ZKMStdin`):

| # | Call | Value |
| --- | --- | --- |
| 1 | `write(&[u8; 32])` | Settlement instance ID (public) |
| 2 | `write(&[u8; 32])` | BlockID domain of the source profile (public) |
| 3 | `write_vec` | `abi.encode(BatchManifest)` |
| 4 | `write_vec` | The versioned hash of every blob, 32 bytes each, in Batch order |
| 5 | `write_vec` | All blobs, 131072 bytes each, in the same order |
| 6 | `write_vec` | Per blob, its 48-byte KZG commitment and the 48-byte proof at its `z` |

Committed: `abi.encode(DaPublicValues)`, 13 words:

| Field | Value |
| --- | --- |
| `network` | The Manifest's network instance ID |
| `instance` | Settlement instance ID, as given; the KZG challenges bind it |
| `sourceProtocolProfile` | The protocol profile every record names |
| `daCodecVersion` | 1 |
| `blockIdDomain` | As given |
| `batch` | BatchID |
| `startHeight`, `endHeight`, `parentBlockId`, `lastBlockId` | The Manifest's |
| `replay` | `replayCommitment` |
| `authListCommitment` | The Manifest's, equal to the fold of the records' obligations |
| `blobCount` | Number of blobs, `ceil(encodedLength / 126976)` |

The aggregation guest ([`guest/aggregation`](../aggregation/)) checks them
against the signature proof, the range proofs, the adjacent Batches and the
settlement's `publishedBitmap`. The settlement profile is not part of them:
nothing here depends on it. The BlockID domain needs no separate check: the
Manifest fixes `parentBlockId` and `lastBlockId`, and another domain derives
other BlockIDs, so the chain would not end at `lastBlockId`.

## Build and run

Needs the `zkm` Rust toolchain and clang (for `blst`, a C dependency of
`metis-protocol`):

```sh
guest/build.sh da
cargo run --release -p metis-host --bin execute-da -- \
    guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program [archive [dense]]
```

`execute-da` checks the committed bytes against `metis_da::verify`. Without an
archive it runs the Metis `spec/testvectors/da/segment` vector (one record, one
Zstd Segment, one blob), with KZG proofs from `c-kzg`. With Metis
`spec/testvectors/settlement-capacity/history.tar.gz` it runs that archive's
Batch (39 heights, 133 blobs, the 16 MiB maximum) with the commitments and
proofs Metis's Go publisher computed. That Batch's records are mostly zero
bytes (2232 of its 544768 field elements are not zero); with `dense` as a
third argument, `execute-da` replaces every record's `original_input` with
pseudo-random bytes and recomputes the commitments and proofs with `c-kzg`.
Native tests: `cargo test -p metis-da`; they also reject a changed commitment
or proof, and proofs made for another settlement instance.

Patches in this workspace (`Cargo.toml`):

- `ethereum_hashing` ([`../patches/ethereum_hashing`](../patches/ethereum_hashing)):
  upstream needs `ring` on every CPU but x86_64, and `ring` does not build for
  the zkVM. The patch has the same API and always uses `sha2`.
- KZG verification uses Ziren's patched `kzg-rs` (0.2.7) and `bls12_381`
  (0.8.0), which run on the BLS12-381 precompiles. They pull `zkm-lib` from
  Ziren's default branch, beside this workspace's pin; it only wraps syscalls.
- Ziren precompile patches. `sha2` (0.10.9) and `k256` (0.13.4) apply. `bn`
  and `p256` are not in the dependency graph. The `alloy-primitives` 1.4.1
  patch cannot apply: `metis-protocol` needs `alloy-eips` 2, which needs
  `alloy-primitives` 1.6 or later (1.7.3 is locked); keccak goes through the
  `native-keccak` hook instead.

## Cost

The figures below were measured before records lost their signatures and
gained the obligations commitment; they have not been measured again. The
blob and KZG parts are unchanged. Replay now also derives each record's
obligation roots, which hashes the candidate once more per height.

In the Ziren executor:

| Batch | Blobs | Cycles | Blob checks | KZG batch check | Decode and replay |
| --- | --- | --- | --- | --- | --- |
| Metis `spec/testvectors/da/segment` | 1 | 5.8M | 0.5M | 4.2M | 0.2M |
| Metis `settlement-capacity` | 133 | 142.1M | 65.3M | 12.0M | 64.0M |
| Metis `settlement-capacity`, `dense` | 133 | 179.4M | 102.1M | 12.5M | 64.0M |

Blob checks are the challenge, the 4096-point evaluation, `keccak256(blob)`,
the payload, the versioned hash and point decoding. The rest of the one-blob
run is mostly the evaluation domain (1.0M, once per Batch). Per part, on the
`dense` Batch:

| Part | Cycles |
| --- | --- |
| Blob evaluation (100 per field element) | 54.4M |
| Element checks and payload (47 per field element) | 25.6M |
| `keccak256(blob)` | 14.4M |
| Decoding and subgroup check of 266 points | 7.2M |
| KZG: two pairings | 4.1M |
| KZG: challenge powers (`kzg-rs` `compute_r_powers`) | 2.5M |
| KZG: both linear combinations | 5.9M |
| Segment decoding | 16.8M |
| Record hashes | 27.5M |
| Record SSZ decoding | 18.1M |
| Record canonical-SSZ check | 0.5M |

On the Batch as recorded, the evaluation is 18.9M (zero elements are skipped)
and the linear combinations 5.4M; the other parts are the same.

With the previous evaluation (batch inversion, five `uint256_mulmod` calls
per element, software addition), `kzg-rs` `verify_kzg_proof_batch` and
`as_ssz_bytes() == bytes` as the canonical check, the recorded Batch cost
1218.8M cycles, the `dense` one 1316.9M and the one-blob vector 22.7M. Unchanged Metis `bind_replay` with software keccak and ark-ff
costs 130.8M on the one-blob vector.

What makes the difference:

- Blob evaluation is reimplemented in [`crates/da`](../../crates/da/src/fr.rs).
  A blob element costs four `uint256_mulmod` calls and one addition, which is a
  call of the BLS12-381 base field addition precompile (the sum of two scalars
  does not reach that modulus). The terms `v_i/(z/ω_i - 1)` are summed as one
  fraction, so there is one inversion per blob and no batch inversion. Blob
  elements, whose high byte is zero, are used without reduction; roots of unity
  are computed once per Batch; zero elements are skipped. The 512-bit challenge
  is reduced with three multiplications. `tests/equivalence.rs` checks the
  results equal Metis `Position::bind` and `bind_replay` byte for byte, and
  ark-ff.
- `alloy_primitives::keccak256` runs on the keccak sponge precompile
  (`native-keccak` feature, `native_keccak256` in `src/main.rs`). The challenge
  transcript is hashed with two such calls rather than the streaming hasher,
  which stays in software (about 0.3M cycles per blob).
- The KZG batch check is reimplemented in
  [`crates/da`](../../crates/da/src/kzg.rs) with the challenge powers and the
  pairing equation of `kzg-rs`. `Σ r^i·y_i` multiplies the generator once, and
  both sides of the equation are accumulated in one pass over the scalar bits
  on affine points, one G1 precompile call per addition or doubling, where
  `kzg-rs` runs three bucketed multi-scalar multiplications in projective
  coordinates over field precompile calls (307M cycles on the recorded Batch).
  Commitments and proofs are checked to be in the subgroup by multiplying by
  the group order on the same precompiles (15.5M before, in the 7.2M now).
  `tests/kzg.rs` checks the decisions and the decoding against `kzg-rs` and
  `bls12_381`.
- The replay commitment is reimplemented in
  [`crates/da`](../../crates/da/src/replay.rs): each record is hashed with one
  `keccak256` call, on the precompile. Metis `ReplayAccumulator` uses the
  streaming `Keccak256`; with it the maximum Batch cost 4.91B cycles, 4.14B of
  them for decoding and replay. `tests/equivalence.rs` checks the digests equal
  Metis's.
- The canonical-SSZ check of a record encodes it without `original_input`
  and compares the fixed part and the body with the input around that field,
  instead of encoding the whole record again (376M cycles before: `as_ssz_bytes` appends `original_input` a byte per
  call, 232M, and the comparison of unaligned buffers is bytewise, 144M).
  `original_input` is not compared: with equal offsets, decoding took it from
  the range the encoding puts it in, and a byte list decodes and encodes
  unchanged. `tests/equivalence.rs` checks the result equals
  `as_ssz_bytes() == bytes`.

Precompile calls on the `dense` Batch: 2.23M `uint256_mulmod`, 0.57M base
field operations and 97 thousand G1 additions and doublings, where the
previous implementation made 2.78M, 5.11M and 36 thousand.
