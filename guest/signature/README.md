# Metis signature guest

One Ziren proof per Metis Batch. The records a Batch carries on L1 are
unsigned; this program proves that every signature obligation of the Batch's
heights is met, and commits the Batch's 208-byte journal for the
[aggregation guest](../aggregation/).

| Part | Where |
| --- | --- |
| Input, checks and journal | [`crates/signature`](../../crates/signature/src/lib.rs), on Metis `metis-protocol` `SignatureBatchVerifier` |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_signature.rs) `execute-signature` |

## What it checks

Per height, in order:

- the record is of the journal's network and source protocol profile, at the
  next height, the child of the previous BlockID starting at `parentBlockID`;
- its Open, Selection and body are the ones its header commits to;
- the winning Bid is signed by the given sequencer key and the result by the
  given validator key. A key must have the KeyID its obligation names, and
  the algorithms are those the source profile allows;
- every key-reveal sidecar opens the reveal the candidate commits to, with
  the outcome the record claims.

At the end the last BlockID is `lastBlockID`, and the fold of the obligations
(Metis `initial_auth_list_commitment`, `append_auth_height`) is
`authListCommitment`.

The program does not know who the validator and the sequencer of a height
are. The range guest derives the same obligations from the roles the parent
state binds, and aggregation requires its fold, the DA proof's and this
journal's to be equal.

## Pinned configuration

Two constants of `crates/signature` are compiled into the program:

- `SIGNATURE_PROFILE_ID`, the signature profile the program is approved as:
  `keccak256("METIS_SIGNATURE_PROFILE_ZIREN_V1")`. The protocol leaves the
  value to the approved program. A journal naming another is rejected.
- `BLOCK_ID_DOMAIN`, the tag `METIS_BLOCK_ID` right-padded with zeros.

The program key commits to both, and the settlement proof commits that key
as `signatureVkeyCommitment`.

## Input and output

`write(&SignatureInput)`: the journal to prove, and per height the unsigned
record (SSZ `ReplayInputs`), the sequencer's and the validator's SSZ
`SigningKey`, the signatures (Bid, then result) and the
SSZ `KeyRevealSidecar`s in candidate order.
`HeightInput::from_signed_record` builds a height from the signed record a
node archives.

Committed raw, 208 bytes (Metis `SignaturePublicValues`): `networkInstanceID`,
`sourceProfileID`, `signatureProfileID`, `startHeight` and `endHeight` as 8
big-endian bytes each, `parentBlockID`, `lastBlockID`, `authListCommitment`.

## Build

```sh
guest/build.sh signature
cargo run --release -p metis-host --bin execute-signature -- \
    guest/signature/target/mipsel-zkm-zkvm-elf/release/metis-signature-program \
    [archive first last]
```

`execute-signature` runs the ELF in the Ziren executor and checks the
committed journal against `metis_signature::verify`. Without an archive it
runs Metis's six-height history under its journal with this program's
signature profile; with a Metis history archive, the heights `first..=last`
of its signed records as a Batch of their own.

Native tests: `cargo test -p metis-signature`, on Metis's six-height history
with key reveals, whose journal is Metis's vector, and
on a height with an invalid key-reveal proof of possession.
