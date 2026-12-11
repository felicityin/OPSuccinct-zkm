# Metis range guest

Ziren proof that replaying the unsigned records of consecutive heights of one
Batch, from an accepted state, gives a post-state.
It runs the Metis state transition (`metis-execution-stf` `RangeReplay`): the
consensus transition, the EVM execution of NORMAL blocks, and the L1 source
updates. It checks no signature: it commits the signature obligations of the
heights it replayed, which the [signature guest](../signature/) proves signed.
It commits `RangePublicValues` for the [aggregation guest](../aggregation/).

> **Not production-ready.**
>
> - Both `Cargo.toml` files patch the Metis crates to a local `../metis`
>   checkout of the multi-Batch settlement branch.
> - A range proof does not show that its L1 sources are finalized, nor that
>   its records are signed. It is sound only with the aggregation guest, which
>   authenticates the sources under a registered checkpoint (see
>   [L1 anchor authentication](../../docs/l1-anchor.md)) and requires a
>   signature proof of the same obligations.

| Part | Where |
| --- | --- |
| Input, replay and public values | [`crates/range`](../../crates/range/src/lib.rs) |
| Inputs from a Metis history archive | [`crates/range/src/archive.rs`](../../crates/range/src/archive.rs) (feature `archive`) |
| Guest entrypoint | [`src/main.rs`](src/main.rs) |
| Execution in the Ziren executor | [`host`](../../host/bin/execute_range.rs) `execute-range` |

## Where a range starts

- **Genesis.** `RangeReplay::from_genesis` checks the Genesis head against the
  network identity and takes the first L1 source from its evidence.
- **An accepted parent H > 0.** `RangeReplay::from_parent` rebuilds the replay
  cursor and authenticates it against the parent:
  - the head, from the parent's SSZ result header; its BlockID is committed in
    `parent`, which aggregation links to the Batch's `parentBlockId`;
  - the execution height and state root, from the execution header that the
    parent header names by hash;
  - the published L1 source, from the `L1_ANCHOR` leaf of the parent CL state
    (an SMT opening against the parent consensus root);
  - whether that source is already projected, from the latest `L1Origin`
    record in the parent execution state (an MPT opening against the parent
    execution root);
  - the Outbox checkpoint, taken as given and committed in `parent`, where
    aggregation checks it against the previous range proof's `post`.

  A pending L1 source (supplied but not yet published) is not carried over.
  The first height that needs it gets its History again.

Each record and witness is checked against the parent head
(`RangeReplay::advance_unsigned`): height, parent, network and profiles, the
validator and the winning sequencer as the parent state binds them, the
auction, the selection and the result. What remains are the signatures. The
replay returns the roots of the obligations it derived from those roles: the
winning Bid by the sequencer's key, the result by the validator's key, and
the key-reveal proofs of possession.
The guest folds them with Metis `append_auth_height(auth, height, roots)`,
from the `authBefore` it is given.

The source protocol profile is pinned by the replay: it computes the protocol
and execution profiles of a height from the profile definition compiled into
`metis-execution-stf` and the upgrade heights of the rollup configuration, and
rejects a record that names another.

The replay runs no L1 light client (Metis `Finality::External`). Of an L1
source's evidence it checks that the finalized Beacon header proves the
execution header's hash, and that the source's number, state root, time and
fees are that header's. It does not check that the source is finalized: it
commits every source it used as a History Fact, and the aggregation guest
authenticates them. The evidence is the finalized light-client header and the
execution header (`metis_range::bare_evidence`).

So the replay trusts its parent, its rollup configuration, the finality of
its L1 sources and that its obligations are signed, and it commits each of
them.

## Output

`abi.encode(RangePublicValues)`:

| Field | Value |
| --- | --- |
| `network` | Metis network instance ID of the configuration |
| `instance`, `profile`, `batch` | Settlement instance, settlement profile and BatchID, as given. Aggregation checks them against the Batch's DA proof |
| `rollupConfigHash` | `keccak256(abi.encode(keccak256("METIS_ROLLUP_CONFIG_V1"), instance, chainId, executionProfile, upgrades[0], upgrades[1], executionGenesis, hasOutbox, outboxInitial, hasSuccessor, successorHeight, successorDomain, keccak256(authority JSON)))` (draft) |
| `startHeight`, `endHeight` | Parent height + 1, last replayed height |
| `accumulatorBefore`, `accumulatorAfter` | The Batch replay accumulator before the first and after the last height, stepped per record as Metis `ReplayAccumulator::push_replay` |
| `authBefore`, `authAfter` | The commitment to the Batch's signature obligations before the first height, as given, and after the last. Aggregation requires the chain of a Batch to run from Metis `initial_auth_list_commitment` to the Batch's `authListCommitment` |
| `historyFactsDigest` | `history_facts_digest` of the L1 sources the replay used. Each is `slot ‖ Beacon block root ‖ execution block hash`, the slot big-endian, sorted. Aggregation authenticates them under a checkpoint registered on L1 |
| `gloasSlot` | First Gloas slot of L1 under the authority (`gloasEpoch` times the preset's slots per epoch), `type(uint64).max` if Gloas is not scheduled. Aggregation reads the checkpoint block as a block of its fork, and authenticates the Beacon block of a fact along the execution headers before it and along Beacon headers from it on |
| `parent`, `post` | `StateAnchor` of the parent and of the last height: consensus height, BlockID and state root; execution height, block hash and state root; Outbox checkpoint |

## Input

`write(&RangeInput)`: the rollup configuration, the settlement context, the
accumulator and the obligations commitment before the first height, the start
(Genesis head and evidence, or the parent's header, execution header and
openings), and per height its unsigned record (SSZ `ReplayInputs`), witness, execution or
candidate header, requests, release code and optional History.

## Build and run

```sh
guest/build.sh range
cargo run --release -p metis-host --bin execute-range -- \
    guest/range/target/mipsel-zkm-zkvm-elf/release/metis-range-program \
    crates/range/tests/data/source-history.tar.gz 0 5
```

`execute-range <elf> <archive> <parent> <last>` replays `parent + 1..=last`
of a Metis history archive and checks the committed bytes against
`metis_range::replay`. From Genesis when `parent` is 0, else resumed after
`parent`; the witness of `parent + 1` must then open the parent's L1 source.

Native tests: `cargo test -p metis-range`. They use Metis
`spec/testvectors/source-history.tar.gz` and `gloas-history.tar.gz`
(metis fcc4a12) and check:

- a range over the whole Batch ends at the archive head, Metis
  `ReplayAccumulator` gives the same replay and obligations commitments over
  the same records, and the signature program proves the archive's signatures
  for exactly that obligations commitment;
- a record naming another network, source protocol profile or execution
  profile fails;
- a range from Genesis to height 3 plus a range resumed at 3 chain into the
  whole range, and the aggregation accepts them with the Batch's DA values
  and signature journal, but not if the second does not continue the first's
  obligations;
- a resume fails without the pending source's History, with a wrong L1
  source, a wrong parent header or a wrong parent execution header;
- a resume after every height works with the openings a Metis node serves
  (`metis_getReplayParent`, in `tests/data/source-history-resume.json`);
- heights out of order fail;
- the facts of both replays are authenticated by aggregation along the
  archives' real L1 execution headers: under a Fulu checkpoint, and over an L1
  that activates Gloas under a Gloas checkpoint, which proves the parent of
  its bid's block.

## Cost

Measured when the replay still verified the records' signatures; not measured
again since.

In the Ziren executor, on `source-history.tar.gz`:

| Range | Record bytes | Cycles |
| --- | --- | --- |
| 1..=5 from Genesis | 1.99M | 0.74B |
| 4..=5 resumed after 3 | 0.94M | 0.17B |

A height costs 0.04 to 0.27B cycles. The most expensive is height 3, whose
1 MB record is hashed in software (see below).

With Metis's L1 light client these ranges cost 13.5B and 4.41B: about 4.24B
per authentication, for the Genesis evidence and every height with a History.
The replay no longer runs it.

Ziren's keccak sponge precompile returns wrong digests for inputs of more than
2^18 sponge words (990216 bytes or more). The `native_keccak256` hook of every
guest hashes those inputs in software.
