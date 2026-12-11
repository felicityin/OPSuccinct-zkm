//! Aggregation checks on a two-Batch settlement whose first Batch is split
//! into two range proofs, and vectors shared with Metis and Solidity.
use alloy_primitives::{Address, B256, U256, address, b256, keccak256};
use alloy_sol_types::SolValue;
use metis_aggregation::{
    AggregationInput, BATCHES_TAG, Fact, HistoryWitness, OutboxCheckpoint, REPLAYS_TAG,
    RangePublicValues, SettlementPublicValues, SignatureJournal, StateAnchor, aggregate, auth_init,
    authenticate_history, chain_digest, check_anchors,
    history::checkpoint_id,
    history_facts_digest,
    publication::full_bitmap,
    replay_init, vkey_commitment,
    witness::{SyntheticL1, SyntheticSettlement},
};
use metis_da::{BLOB_CAPACITY, DaPublicValues, Manifest};
use std::sync::OnceLock;

/// Slot of the checkpoint the scenario's facts are authenticated under.
const CHECKPOINT: u64 = 8;

fn l1() -> &'static SyntheticL1 {
    static L1: OnceLock<SyntheticL1> = OnceLock::new();
    L1.get_or_init(|| SyntheticL1::with_state(12, u64::MAX, &[], state().witness(&[]).0))
}

const SETTLEMENT: Address = address!("00000000000000000000000000000000005e771e");
/// The Batches the settlement published, each with its blob count, and one
/// it published in part: positions 0, 1 and 3 of 4.
const PUBLISHED: [(u64, u64, u32); 3] = [(10, 19, 3), (20, 25, 1), (26, 30, 5)];
const PARTIAL: (u64, u64, u32) = (31, 35, 4);

fn blobs(start: u64, end: u64) -> u32 {
    PUBLISHED
        .iter()
        .chain([&PARTIAL])
        .find(|(s, e, _)| (*s, *e) == (start, end))
        .map_or(1, |(_, _, blobs)| *blobs)
}

fn manifest(start: u64, end: u64) -> Manifest {
    Manifest {
        networkInstanceId: h("network", 0),
        daCodecVersion: 1,
        authListCommitment: h("auth", start),
        startHeight: start,
        endHeight: end,
        parentBlockId: h("block", start - 1),
        lastBlockId: h("block", end),
        replayCommitment: h("replay", start),
        // The last blob is partly used.
        encodedLength: u64::from(blobs(start, end)) * BLOB_CAPACITY as u64 - 5,
        blobHashesRoot: h("blobs", start),
    }
}

/// The L1 state: the settlement among 500 other accounts, its bitmaps among
/// 500 other slots.
fn state() -> &'static SyntheticSettlement {
    static STATE: OnceLock<SyntheticSettlement> = OnceLock::new();
    STATE.get_or_init(|| {
        let mut batches: Vec<(B256, U256)> = PUBLISHED
            .iter()
            .map(|(start, end, blobs)| (manifest(*start, *end).id(), full_bitmap(*blobs).unwrap()))
            .collect();
        batches.push((manifest(PARTIAL.0, PARTIAL.1).id(), U256::from(0b1011)));
        SyntheticSettlement::new(SETTLEMENT, batches, 500, 500)
    })
}

const DA_VKEY: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const RANGE_VKEY: [u32; 8] = [9, 10, 11, 12, 13, 14, 15, 16];
const SIGNATURE_VKEY: [u32; 8] = [17, 18, 19, 20, 21, 22, 23, 24];

fn h(label: &str, i: u64) -> B256 {
    keccak256((label, i).abi_encode())
}

fn anchor(height: u64) -> StateAnchor {
    StateAnchor {
        consensusHeight: height,
        consensusBlockID: h("block", height),
        consensusStateRoot: h("cl", height),
        executionHeight: height,
        executionBlockHash: h("el", height),
        executionStateRoot: h("state", height),
        outbox: OutboxCheckpoint {
            present: true,
            identity: h("outbox", 0),
            root: h("outbox root", height),
            count: height,
        },
    }
}

fn da(start: u64, end: u64) -> DaPublicValues {
    let m = manifest(start, end);
    DaPublicValues {
        network: h("network", 0),
        instance: h("instance", 0),
        sourceProtocolProfile: h("source", 0),
        daCodecVersion: 1,
        blockIdDomain: h("domain", 0),
        batch: m.id(),
        startHeight: start,
        endHeight: end,
        parentBlockId: m.parentBlockId,
        lastBlockId: m.lastBlockId,
        replay: m.replayCommitment,
        authListCommitment: m.authListCommitment,
        blobCount: blobs(start, end),
    }
}

/// The journal of the signature proof of `batch`.
fn signature(batch: &DaPublicValues) -> SignatureJournal {
    SignatureJournal {
        network: batch.network,
        source_profile: batch.sourceProtocolProfile,
        signature_profile: h("signature profile", 0),
        start_height: batch.startHeight,
        end_height: batch.endHeight,
        parent_block_id: batch.parentBlockId,
        last_block_id: batch.lastBlockId,
        auth_list_commitment: batch.authListCommitment,
    }
}

/// A range proof of `start..=end` inside `batch`, its accumulator running
/// from `before.0` to `after.0` and its obligations commitment from
/// `before.1` to `after.1`.
fn range(
    batch: &DaPublicValues,
    start: u64,
    end: u64,
    before: (B256, B256),
    after: (B256, B256),
) -> RangePublicValues {
    RangePublicValues {
        network: batch.network,
        instance: batch.instance,
        profile: h("profile", 0),
        batch: batch.batch,
        rollupConfigHash: h("rollup", 0),
        startHeight: start,
        endHeight: end,
        accumulatorBefore: before.0,
        accumulatorAfter: after.0,
        authBefore: before.1,
        authAfter: after.1,
        historyFactsDigest: history_facts_digest(&facts(start)),
        gloasSlot: u64::MAX,
        parent: anchor(start - 1),
        post: anchor(end),
    }
}

fn facts(start: u64) -> Vec<Vec<u8>> {
    // Every range starts from the source of slot 2 and switches to one of its
    // own: slot 3, 4, 5 or 6. The lists are ascending.
    vec![l1().fact(2).encode(), l1().fact(start / 5 + 1).encode()]
}

/// The slots of the merged facts, ascending.
fn slots(facts: &[Vec<Vec<u8>>]) -> Vec<u64> {
    let mut slots: Vec<u64> = facts
        .iter()
        .flatten()
        .filter_map(|f| Fact::decode(f).ok())
        .map(|f| f.slot)
        .collect();
    slots.sort_unstable();
    slots.dedup();
    slots
}

/// The replay accumulator and the obligations commitment a Batch starts from.
fn a0(d: &DaPublicValues) -> (B256, B256) {
    (
        replay_init(d.network, d.startHeight, d.endHeight, d.parentBlockId),
        auth_init(
            d.network,
            d.sourceProtocolProfile,
            d.startHeight,
            d.endHeight,
            d.parentBlockId,
        ),
    )
}

/// The replay accumulator and the obligations commitment a Batch ends at.
fn an(d: &DaPublicValues) -> (B256, B256) {
    (d.replay, d.authListCommitment)
}

/// Batches H10..=19 (ranges 10..=14, 15..=19) and H20..=25 (one range).
struct Scenario {
    das: Vec<DaPublicValues>,
    signatures: Vec<SignatureJournal>,
    ranges: Vec<RangePublicValues>,
    facts: Vec<Vec<Vec<u8>>>,
}

fn scenario() -> Scenario {
    let (b1, b2) = (da(10, 19), da(20, 25));
    let mid = (h("accumulator", 14), h("obligations", 14));
    let ranges = vec![
        range(&b1, 10, 14, a0(&b1), mid),
        range(&b1, 15, 19, mid, an(&b1)),
        range(&b2, 20, 25, a0(&b2), an(&b2)),
    ];
    Scenario {
        signatures: vec![signature(&b1), signature(&b2)],
        das: vec![b1, b2],
        ranges,
        facts: vec![facts(10), facts(15), facts(20)],
    }
}

impl Scenario {
    fn input(&self) -> AggregationInput {
        AggregationInput {
            da_vkey: DA_VKEY,
            signature_vkey: SIGNATURE_VKEY,
            range_vkey: RANGE_VKEY,
            da: self.das.iter().map(DaPublicValues::encode).collect(),
            signatures: self
                .signatures
                .iter()
                .map(SignatureJournal::encode)
                .collect(),
            ranges: self.ranges.iter().map(RangePublicValues::encode).collect(),
            facts: self.facts.clone(),
            history: l1().witness(CHECKPOINT, &slots(&self.facts)),
            settlement: SETTLEMENT.into(),
            publications: state().witness(&self.published()).1,
        }
    }

    /// Indices in the state's Batches of the scenario's Batches that are in it.
    fn published(&self) -> Vec<usize> {
        self.das
            .iter()
            .filter_map(|d| {
                PUBLISHED
                    .iter()
                    .chain([&PARTIAL])
                    .position(|(start, end, _)| manifest(*start, *end).id() == d.batch)
            })
            .collect()
    }

    fn run(&self) -> anyhow::Result<SettlementPublicValues> {
        aggregate(&self.input(), |_, _| {})
    }

    fn rejects(&self, what: &str) {
        assert!(self.run().is_err(), "accepted: {what}");
    }
}

/// The registered ID of a witness's checkpoint.
fn id(history: &HistoryWitness) -> B256 {
    let c = &history.checkpoint;
    checkpoint_id(
        c.network.into(),
        c.instance.into(),
        c.epoch,
        c.header.slot,
        c.header.root(),
        c.header.state_root.into(),
        c.profile.into(),
    )
}

#[test]
fn aggregates_two_batches() {
    let s = scenario();
    let mut verified = Vec::new();
    let input = s.input();
    let out = aggregate(&input, |vkey, bytes| verified.push((*vkey, bytes.to_vec()))).unwrap();

    // Every sub-proof is verified under its program's key, with its exact
    // bytes: the DA proofs, then the signature proofs, then the range proofs.
    let expected: Vec<_> = input
        .da
        .iter()
        .map(|b| (DA_VKEY, b.clone()))
        .chain(input.signatures.iter().map(|b| (SIGNATURE_VKEY, b.clone())))
        .chain(input.ranges.iter().map(|b| (RANGE_VKEY, b.clone())))
        .collect();
    assert_eq!(expected.len(), 2 + 2 + 3);
    assert_eq!(verified, expected);

    let (b1, b2) = (&s.das[0], &s.das[1]);
    assert_eq!(
        out,
        SettlementPublicValues {
            network: b1.network,
            instance: b1.instance,
            settlement: SETTLEMENT,
            profile: h("profile", 0),
            batch: chain_digest(BATCHES_TAG, &[b1.batch, b2.batch]).unwrap(),
            replay: chain_digest(REPLAYS_TAG, &[b1.replay, b2.replay]).unwrap(),
            historyCheckpointID: id(&input.history),
            rollupConfigHash: h("rollup", 0),
            rangeVkeyCommitment: vkey_commitment(&RANGE_VKEY),
            daVkeyCommitment: vkey_commitment(&DA_VKEY),
            signatureVkeyCommitment: vkey_commitment(&SIGNATURE_VKEY),
            parent: anchor(9),
            post: anchor(25),
        }
    );
}

#[test]
fn one_batch_keeps_its_own_values() {
    let mut s = scenario();
    s.das.truncate(1);
    s.signatures.truncate(1);
    s.ranges.truncate(2);
    s.facts.truncate(2);
    let out = s.run().unwrap();
    let b1 = &s.das[0];
    assert_eq!((out.batch, out.replay), (b1.batch, b1.replay));
    assert_eq!(out.post, anchor(19));
}

/// A change that must make aggregation fail.
type Change = Box<dyn Fn(&mut Scenario)>;

#[test]
fn rejects_broken_links() {
    let base = scenario();
    let cases: Vec<(&str, Change)> = vec![
        (
            "no Batch",
            Box::new(|s| {
                s.das.clear();
                s.signatures.clear();
            }),
        ),
        (
            "a Batch without signature proof",
            Box::new(|s| {
                s.signatures.pop();
            }),
        ),
        (
            "a signature proof without Batch",
            Box::new(|s| s.signatures.push(s.signatures[1])),
        ),
        (
            "signature proofs in another order",
            Box::new(|s| s.signatures.swap(0, 1)),
        ),
        (
            "signature proof of another network",
            Box::new(|s| s.signatures[0].network = h("other", 0)),
        ),
        (
            "signature proof under another source profile",
            Box::new(|s| s.signatures[1].source_profile = h("other", 0)),
        ),
        (
            "signature proof starting late",
            Box::new(|s| s.signatures[0].start_height += 1),
        ),
        (
            "signature proof ending early",
            Box::new(|s| s.signatures[0].end_height -= 1),
        ),
        (
            "signature proof from another parent",
            Box::new(|s| s.signatures[1].parent_block_id = h("other", 0)),
        ),
        (
            "signature proof to another last BlockID",
            Box::new(|s| s.signatures[1].last_block_id = h("other", 0)),
        ),
        (
            "signature proof of other obligations",
            Box::new(|s| s.signatures[0].auth_list_commitment = h("other", 0)),
        ),
        (
            // The DA and the range proofs agree on obligations nobody signed.
            "obligations the signature proof does not cover",
            Box::new(|s| {
                s.das[1].authListCommitment = h("other", 0);
                s.ranges[2].authAfter = h("other", 0);
            }),
        ),
        (
            "obligations start off the initial commitment",
            Box::new(|s| s.ranges[0].authBefore = h("other", 0)),
        ),
        (
            "obligations of the second Batch start at the first's end",
            Box::new(|s| s.ranges[2].authBefore = s.ranges[1].authAfter),
        ),
        (
            "obligations gap inside a Batch",
            Box::new(|s| s.ranges[1].authBefore = h("other", 0)),
        ),
        (
            "obligations end off the Batch's commitment",
            Box::new(|s| s.ranges[1].authAfter = h("other", 0)),
        ),
        (
            // The initial commitment names the source profile.
            "range proofs replayed under another source profile",
            Box::new(|s| {
                for d in &mut s.das {
                    d.sourceProtocolProfile = h("other", 0);
                }
                for j in &mut s.signatures {
                    j.source_profile = h("other", 0);
                }
            }),
        ),
        (
            "other profile in a range",
            Box::new(|s| s.ranges[1].profile = h("other", 0)),
        ),
        (
            "no range proof",
            Box::new(|s| {
                s.ranges.clear();
                s.facts.clear();
            }),
        ),
        (
            "missing facts list",
            Box::new(|s| {
                s.facts.pop();
            }),
        ),
        ("Batch height gap", Box::new(|s| s.das[1].startHeight = 21)),
        (
            "Batch BlockID link",
            Box::new(|s| s.das[1].parentBlockId = h("other", 0)),
        ),
        (
            "other source profile",
            Box::new(|s| s.das[1].sourceProtocolProfile = h("other", 0)),
        ),
        (
            "other network",
            Box::new(|s| s.das[1].network = h("other", 0)),
        ),
        (
            "other instance in a range",
            Box::new(|s| s.ranges[2].instance = h("other", 0)),
        ),
        (
            "other rollup config",
            Box::new(|s| s.ranges[1].rollupConfigHash = h("other", 0)),
        ),
        (
            "range starts after A0",
            Box::new(|s| s.ranges[0].accumulatorBefore = h("other", 0)),
        ),
        (
            "range starts late",
            Box::new(|s| {
                s.ranges[0].startHeight = 11;
                s.ranges[0].parent = anchor(10);
            }),
        ),
        (
            "range parent off the Batch parent",
            Box::new(|s| s.ranges[0].parent.consensusBlockID = h("other", 0)),
        ),
        (
            "accumulator gap inside a Batch",
            Box::new(|s| s.ranges[1].accumulatorBefore = h("other", 0)),
        ),
        (
            "range ends before the Batch",
            Box::new(|s| s.ranges[1].accumulatorAfter = h("other", 0)),
        ),
        (
            "last BlockID",
            Box::new(|s| {
                s.ranges[1].post.consensusBlockID = h("other", 0);
                s.ranges[2].parent.consensusBlockID = h("other", 0);
            }),
        ),
        (
            "last BlockID of the last Batch",
            Box::new(|s| s.ranges[2].post.consensusBlockID = h("other", 0)),
        ),
        (
            "state differs across the Batch boundary",
            Box::new(|s| s.ranges[2].parent.executionStateRoot = h("other", 0)),
        ),
        (
            "state differs inside a Batch",
            Box::new(|s| s.ranges[1].parent.outbox.count += 1),
        ),
        (
            "range of another Batch",
            Box::new(|s| s.ranges[1].batch = s.das[1].batch),
        ),
        (
            "Batch without range proofs",
            Box::new(|s| {
                s.ranges.truncate(2);
                s.facts.truncate(2);
            }),
        ),
        (
            "range proof beyond the last Batch",
            Box::new(|s| {
                // Continues the last state, so only the coverage check rejects it.
                let next = da(26, 30);
                s.ranges.push(range(&next, 26, 30, a0(&next), an(&next)));
                s.facts.push(facts(26));
            }),
        ),
        (
            "range heights against its anchors",
            Box::new(|s| s.ranges[2].post.consensusHeight = 24),
        ),
        ("facts digest", Box::new(|s| s.facts[0].push(vec![9]))),
        (
            "unsorted facts",
            Box::new(|s| {
                s.facts[0].reverse();
                s.ranges[0].historyFactsDigest = history_facts_digest(&s.facts[0]);
            }),
        ),
        (
            "Gloas slot differs",
            Box::new(|s| s.ranges[1].gloasSlot = u64::MAX - 1),
        ),
        (
            // The checkpoint's branch then has the wrong depth.
            "Gloas slot below a Fulu checkpoint",
            Box::new(|s| s.ranges.iter_mut().for_each(|r| r.gloasSlot = CHECKPOINT)),
        ),
        (
            "two facts of one slot",
            Box::new(|s| {
                let mut other = l1().fact(3);
                other.execution = l1().fact(4).execution;
                s.facts[1].insert(1, other.encode());
                s.ranges[1].historyFactsDigest = history_facts_digest(&s.facts[1]);
            }),
        ),
    ];
    for (what, change) in cases {
        let mut s = scenario();
        change(&mut s);
        s.rejects(what);
    }
    base.run().unwrap();

    // Noncanonical public values bytes.
    let mut input = base.input();
    input.ranges[0].push(0);
    assert!(aggregate(&input, |_, _| {}).is_err());
    let mut input = base.input();
    input.da[0].push(0);
    assert!(aggregate(&input, |_, _| {}).is_err());
    let mut input = base.input();
    input.signatures[0].push(0);
    assert!(aggregate(&input, |_, _| {}).is_err());
    let mut input = base.input();
    input.signatures[1].pop();
    assert!(aggregate(&input, |_, _| {}).is_err());

    // The settlement profile is the range proofs', as given.
    let mut s = scenario();
    for r in &mut s.ranges {
        r.profile = h("other", 0);
    }
    assert_eq!(s.run().unwrap().profile, h("other", 0));
    // The signature profile is the signature program's to pin: its key is
    // committed, and the journals' value is not compared.
    let mut s = scenario();
    s.signatures[0].signature_profile = h("other", 0);
    s.run().unwrap();
}

/// A change to a history witness.
type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);

/// The merged facts are authenticated under the witness's checkpoint, whose
/// ID is committed.
#[test]
fn history_is_authenticated() {
    let s = scenario();
    let run = |change: Tamper| {
        let mut input = s.input();
        change(&mut input.history);
        aggregate(&input, |_, _| {}).map(|out| (out.historyCheckpointID, id(&input.history)))
    };
    let (committed, expected) = run(&|_| {}).unwrap();
    assert_eq!(committed, expected);

    // The guest does not know which checkpoints are registered: a changed
    // preimage gives another ID, which `L1Settlement` finds unregistered.
    for change in [
        (&|w: &mut HistoryWitness| w.checkpoint.network[0] ^= 1) as Tamper,
        &|w| w.checkpoint.instance[0] ^= 1,
        &|w| w.checkpoint.profile[0] ^= 1,
        &|w| w.checkpoint.epoch += 1,
        &|w| w.checkpoint.header.slot += 1,
        &|w| w.checkpoint.header.state_root[0] ^= 1,
    ] {
        let (committed, expected) = run(change).unwrap();
        assert_eq!(committed, expected);
        assert_ne!(committed, run(&|_| {}).unwrap().0);
    }

    // The newest fact's own block as the checkpoint, and a much later one.
    let merged = slots(&s.facts);
    for checkpoint in [5, 11] {
        run(&|w| *w = l1().witness(checkpoint, &merged)).unwrap();
    }
    // A checkpoint older than a fact.
    assert!(run(&|w| *w = l1().witness(4, &merged)).is_err());

    let rejected: [(&str, Tamper); 9] = [
        ("checkpoint block body", &|w| {
            w.checkpoint.header.body_root[0] ^= 1
        }),
        ("checkpoint execution block", &|w| {
            w.checkpoint.execution[0] ^= 1
        }),
        ("execution branch", &|w| {
            w.checkpoint.execution_branch[3][0] ^= 1
        }),
        ("header bytes", &|w| w.headers[2][40] ^= 1),
        ("missing header", &|w| {
            w.headers.remove(1);
        }),
        ("headers below the oldest fact", &|w| {
            *w = l1().witness(CHECKPOINT, &[1, 2, 3, 4, 5]);
            w.beacons.remove(0);
        }),
        ("missing Beacon header", &|w| {
            w.beacons.pop();
        }),
        ("another Beacon header", &|w| w.beacons.swap(0, 1)),
        ("Beacon header of another slot", &|w| w.beacons[1].slot += 1),
    ];
    for (what, change) in rejected {
        assert!(run(change).is_err(), "accepted: {what}");
    }
}

/// Every blob position of every Batch must be published: the settlement's
/// `publishedBitmap` holds all bits of the Batch, in its storage under the
/// checkpoint L1 block's state root.
#[test]
fn publications_are_authenticated() {
    let s = scenario();
    let run = |change: &dyn Fn(&mut AggregationInput)| {
        let mut input = s.input();
        change(&mut input);
        aggregate(&input, |_, _| {}).map(|out| out.settlement)
    };
    // Each case is rejected by the check it is about.
    let rejects = |what: &str, why: &str, change: &dyn Fn(&mut AggregationInput)| {
        let error = format!("{:#}", run(change).expect_err(what));
        assert!(error.contains(why), "{what}: {error}");
    };
    assert_eq!(run(&|_| {}).unwrap(), SETTLEMENT);
    assert_eq!(s.input().publications.bitmaps.len(), 2);

    // The account: another address, another account, a proof under another
    // state root.
    rejects("another settlement", "settlement account proof", &|i| {
        i.settlement[19] ^= 1
    });
    rejects("another storage root", "settlement account proof", &|i| {
        let at = i.publications.account.len() - 40;
        i.publications.account[at] ^= 1;
    });
    rejects(
        "an account proof node changed",
        "settlement account proof",
        &|i| i.publications.account_proof[0][5] ^= 1,
    );
    rejects("no account proof", "settlement account proof", &|i| {
        i.publications.account_proof.clear()
    });
    // The state root is the one of the checkpoint L1 block's header.
    let (root, witness) = state().witness(&[0, 1]);
    let batches = [(s.das[0].batch, 3), (s.das[1].batch, 1)];
    let under =
        |root| metis_aggregation::authenticate_publications(&witness, root, SETTLEMENT, &batches);
    let header = &s.input().history.headers[0];
    assert_eq!(
        metis_aggregation::publication::state_root(header).unwrap(),
        root
    );
    under(root).unwrap();
    let error = format!("{:#}", under(h("state", 0)).unwrap_err());
    assert!(error.contains("settlement account proof"), "{error}");

    // The Batches: one proof each, in order, of the Batch's own bitmap.
    rejects(
        "a Batch without witness",
        "one publication witness per Batch",
        &|i| {
            i.publications.bitmaps.pop();
        },
    );
    rejects(
        "a witness without Batch",
        "one publication witness per Batch",
        &|i| {
            let extra = i.publications.bitmaps[0].clone();
            i.publications.bitmaps.push(extra);
        },
    );
    rejects(
        "witnesses in another order",
        "not published in full",
        &|i| i.publications.bitmaps.swap(0, 1),
    );
    rejects(
        "the bitmap proof of another Batch",
        "not published in full",
        &|i| i.publications.bitmaps[0] = i.publications.bitmaps[1].clone(),
    );
    rejects("no bitmap proof", "not published in full", &|i| {
        i.publications.bitmaps[0].clear()
    });
    rejects(
        "a bitmap proof node changed",
        "not published in full",
        &|i| {
            let node = i.publications.bitmaps[0].last_mut().unwrap();
            *node.last_mut().unwrap() ^= 1;
        },
    );
    rejects(
        "a Batch the settlement never published",
        "not published in full",
        &|i| {
            // The second Batch replaced by one of the same heights and another
            // replay commitment: its bitmap is zero, an absent slot, and the
            // witness can only prove that absence.
            let mut other = manifest(20, 25);
            other.replayCommitment = h("replay", 99);
            let d = &mut s.das.clone()[1];
            d.batch = other.id();
            d.replay = other.replayCommitment;
            i.da[1] = d.encode();
            let mut range = s.ranges[2].clone();
            range.batch = d.batch;
            range.accumulatorAfter = d.replay;
            i.ranges[2] = range.encode();
            let absent = SyntheticSettlement::new(SETTLEMENT, vec![(d.batch, U256::ZERO)], 500, 0);
            i.publications.bitmaps[1] = absent.witness(&[0]).1.bitmaps.remove(0);
        },
    );

    // The bitmap: exactly the bits of the Batch's blob count.
    let das = &s.das;
    let with_blobs = |index: usize, blobs: u32| {
        move |i: &mut AggregationInput| {
            let mut d = das[index].clone();
            d.blobCount = blobs;
            i.da[index] = d.encode();
        }
    };
    rejects(
        "a Batch of one blob more than published",
        "not published in full",
        &with_blobs(0, 4),
    );
    rejects(
        "a Batch of one blob less than published",
        "not published in full",
        &with_blobs(0, 2),
    );
    rejects(
        "a Batch without blobs",
        "blob count outside the bitmap",
        &with_blobs(1, 0),
    );
    rejects(
        "a Batch of more blobs than the bitmap has bits",
        "blob count outside the bitmap",
        &with_blobs(1, 257),
    );

    // A Batch published in part: positions 0, 1 and 3 of 4. No blob count
    // makes its bitmap full.
    let partial = da(PARTIAL.0, PARTIAL.1);
    let (root, witness) = state().witness(&[3]);
    for blobs in [1, 2, 3, 4, 5] {
        let error = metis_aggregation::authenticate_publications(
            &witness,
            root,
            SETTLEMENT,
            &[(partial.batch, blobs)],
        );
        let error = format!("{:#}", error.unwrap_err());
        assert!(error.contains("not published in full"), "{blobs}: {error}");
    }
    // The same slot once position 2 is published too.
    let full = SyntheticSettlement::new(
        SETTLEMENT,
        vec![(partial.batch, full_bitmap(4).unwrap())],
        500,
        500,
    );
    let (root, witness) = full.witness(&[0]);
    metis_aggregation::authenticate_publications(&witness, root, SETTLEMENT, &[(partial.batch, 4)])
        .unwrap();
    // The widest bitmap, and the protocol's most blobs.
    assert_eq!(full_bitmap(256).unwrap(), U256::MAX);
    assert_eq!(
        full_bitmap(133).unwrap(),
        (U256::from(1) << 133) - U256::from(1)
    );
    assert_eq!(full_bitmap(1).unwrap(), U256::from(1));

    // Without the check the same inputs aggregate: nothing else rejects them.
    let mut input = s.input();
    input.publications = Default::default();
    assert!(aggregate(&input, |_, _| {}).is_err());
    assert!(metis_aggregation::aggregate_proofs(&input, |_, _| {}).is_ok());
}

#[test]
fn gloas_history() {
    const GLOAS: u64 = 6;
    let l1 = SyntheticL1::with_gloas(12, GLOAS);
    let run = |checkpoint: u64, facts: &[Fact], gloas: u64| {
        let slots: Vec<u64> = facts.iter().map(|f| f.slot).collect();
        let encoded: Vec<Vec<u8>> = facts.iter().map(Fact::encode).collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        authenticate_history(&l1.witness(checkpoint, &slots), &refs, gloas)
    };
    let facts: Vec<Fact> = [2, 4, 7, 9].map(|slot| l1.fact(slot)).to_vec();
    // A Gloas fact names the block below its slot's: the first Gloas block
    // and the last Fulu block share one.
    assert_eq!(l1.fact(GLOAS).execution, l1.fact(GLOAS - 1).execution);

    // Under a Gloas checkpoint, and the Fulu facts under a Fulu one.
    run(10, &facts, GLOAS).unwrap();
    run(9, &facts, GLOAS).unwrap();
    run(5, &facts[..2], GLOAS).unwrap();
    // The branch of a checkpoint is read at its fork's index.
    assert!(run(10, &facts, u64::MAX).is_err());
    assert!(run(5, &facts[..2], 5).is_err());

    let with = |at: usize, change: &dyn Fn(&mut Fact)| {
        let mut facts = facts.clone();
        change(&mut facts[at]);
        run(10, &facts, GLOAS)
    };
    // A Fulu fact is authenticated whole.
    assert!(with(1, &|f| f.beacon.0[0] ^= 1).is_err());
    assert!(with(1, &|f| f.execution.0[0] ^= 1).is_err());
    // A Gloas fact too: its Beacon block and slot along the Beacon headers
    // below the checkpoint, its execution block along the execution headers.
    assert!(with(2, &|f| f.execution.0[0] ^= 1).is_err());
    assert!(with(3, &|f| f.execution = l1.fact(3).execution).is_err());
    assert!(with(2, &|f| f.beacon.0[0] ^= 1).is_err());
    assert!(with(2, &|f| f.slot += 1).is_err());
    assert!(with(3, &|f| f.beacon = l1.fact(8).beacon).is_err());
    // A fact cannot change fork to get the other check.
    assert!(with(1, &|f| f.slot = GLOAS).is_err());
    assert!(with(2, &|f| f.slot = GLOAS - 1).is_err());
    // Which execution block a Gloas Beacon block builds on is not told here:
    // Gloas blocks can share one, and the range guest checks the pairing.
    with(3, &|f| f.execution = facts[2].execution).unwrap();

    // The Beacon headers run from the checkpoint block's parent down to the
    // oldest Gloas fact, here slots 9 to 7 under the checkpoint of slot 10.
    let slots = [2, 4, 7, 9];
    let encoded: Vec<Vec<u8>> = facts.iter().map(Fact::encode).collect();
    let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let full = l1.witness(10, &slots);
    assert_eq!(full.ancestors.len(), 3);
    type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);
    let cases: [(&str, Tamper); 5] = [
        ("no Beacon ancestors", &|w| w.ancestors.clear()),
        ("ancestors short of the oldest fact", &|w| {
            w.ancestors.pop();
        }),
        ("ancestors past the oldest fact", &|w| {
            w.ancestors = l1.witness(10, &[6]).ancestors
        }),
        ("ancestors out of order", &|w| w.ancestors.swap(0, 1)),
        ("changed ancestor", &|w| w.ancestors[2].slot += 1),
    ];
    for (what, tamper) in cases {
        let mut w = full.clone();
        tamper(&mut w);
        assert!(
            authenticate_history(&w, &refs, GLOAS).is_err(),
            "accepted: {what}"
        );
    }
    // A fact of the checkpoint block itself needs none.
    assert!(l1.witness(9, &[9]).ancestors.is_empty());
    run(9, &[l1.fact(9)], GLOAS).unwrap();

    // The last payload before Gloas is the checkpoint L1 block of the first
    // Gloas checkpoint:
    // that block's parent is the Beacon block carrying it.
    let last = [l1.fact(GLOAS - 1)];
    run(GLOAS, &last, GLOAS).unwrap();
    run(GLOAS + 1, &last, GLOAS).unwrap();
    // Not another Fulu block for that payload, as an older fact would be.
    let mut other = l1.fact(GLOAS - 2);
    other.execution = last[0].execution;
    assert!(run(GLOAS, &[other], GLOAS).is_err());
}

/// Gloas slots that withhold their payload have a Beacon block and no
/// execution block.
#[test]
fn withheld_payloads() {
    const GLOAS: u64 = 6;
    let run = |l1: &SyntheticL1, checkpoint: u64, slots: &[u64]| {
        let encoded: Vec<Vec<u8>> = slots.iter().map(|s| l1.fact(*s).encode()).collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        authenticate_history(&l1.witness(checkpoint, slots), &refs, GLOAS)
    };

    // Slots 8 and 9 withhold: the blocks of 8, 9 and 10 all build on the
    // payload of slot 7, and so do their sources.
    let l1 = SyntheticL1::with_withheld(14, GLOAS, &[8, 9]);
    assert_eq!(l1.fact(8).execution, l1.fact(10).execution);
    assert_ne!(l1.fact(8).execution, l1.fact(11).execution);
    run(&l1, 13, &[2, 4, 8, 9, 10, 12]).unwrap();
    // A checkpoint whose own payload is withheld, or that builds on a
    // withheld slot.
    run(&l1, 9, &[2, 4, 8]).unwrap();
    run(&l1, 10, &[2, 4, 8, 9]).unwrap();
    // The witness holds one header per payload, not per slot: those of
    // slots 12, 11, 10 and 7.
    assert_eq!(l1.witness(13, &[8]).headers.len(), 4);

    // The first Gloas slots withhold: the first payload after the fork names
    // the Beacon block before its own, not the last Fulu block. The Beacon
    // headers of slots 7 and 6 link it down to that block.
    let l1 = SyntheticL1::with_withheld(14, GLOAS, &[GLOAS, GLOAS + 1]);
    run(&l1, 13, &[2, 4, GLOAS, 9]).unwrap();
    let last = [GLOAS - 1];
    let facts = [l1.fact(GLOAS - 1).encode()];
    let refs = [facts[0].as_slice()];
    let full = l1.witness(13, &last);
    assert_eq!(full.bridge.len(), 2);
    authenticate_history(&full, &refs, GLOAS).unwrap();
    // Under a checkpoint below the first payload after the fork, the bridge
    // starts at the checkpoint block's parent.
    assert_eq!(l1.witness(GLOAS + 1, &last).bridge.len(), 1);
    run(&l1, GLOAS + 1, &last).unwrap();
    run(&l1, GLOAS + 2, &last).unwrap();

    type Tamper<'a> = &'a dyn Fn(&mut HistoryWitness);
    let cases: [(&str, Tamper); 5] = [
        ("no bridge", &|w| w.bridge.clear()),
        ("short bridge", &|w| {
            w.bridge.pop();
        }),
        ("bridge out of order", &|w| w.bridge.swap(0, 1)),
        ("changed bridge header", &|w| {
            w.bridge[1].proposer_index += 1
        }),
        ("bridge past the fact", &|w| {
            let below = w.beacons[0].clone();
            w.bridge.push(below)
        }),
    ];
    for (what, tamper) in cases {
        let mut w = full.clone();
        tamper(&mut w);
        assert!(
            authenticate_history(&w, &refs, GLOAS).is_err(),
            "accepted: {what}"
        );
    }
    // The bridge cannot give that payload to an older Fulu block: it is not
    // the block the payload names as its parent's child.
    let mut older = l1.fact(GLOAS - 2);
    older.execution = l1.fact(GLOAS - 1).execution;
    let mut w = full.clone();
    w.bridge.push(w.beacons[0].clone());
    w.beacons = l1.witness(13, &[GLOAS - 2]).beacons;
    let encoded = older.encode();
    assert!(authenticate_history(&w, &[encoded.as_slice()], GLOAS).is_err());
}

/// Same ID as Metis `HistoryRegistry` registered on a devnet
/// (`tools/genesis/register-checkpoint.mjs`).
#[test]
fn checkpoint_id_vector() {
    assert_eq!(
        checkpoint_id(
            b256!("d01bbaac48bfe663008ec5882d3bec8c8ebab0f1f9199684386dcb222a40d43c"),
            b256!("3d9dbdb26608ad84a87d29b894edf203909fae598e92074f5ce709f7479ea9bd"),
            9,
            72,
            b256!("70e07224e1002d4f6d515132c1f60487f8d348b3ae2035f5a51d475f27356d0e"),
            b256!("ba874bf2bac62a5367f47f42b071b28d03c29ab81d45be9b23617e33d035e7dc"),
            b256!("7981d0abe0d2a852d114acc5e500ba6297e2345e380bf448a0dbd27f1a8f1cb4"),
        ),
        b256!("a119db26a9d3c45e343704d4b09c2cde92e17c34309e259b3d3b8a4081f3660a")
    );
}

/// The anchor checks of `L1Settlement.acceptRange` hold for the settled
/// transition, here from H9 to H25.
#[test]
fn settled_transition_checks() {
    let (parent, post) = (anchor(9), anchor(25));
    check_anchors(&parent, &post).unwrap();
    let absent = OutboxCheckpoint {
        present: false,
        identity: B256::ZERO,
        root: B256::ZERO,
        count: 0,
    };
    type Edit = Box<dyn Fn(&mut StateAnchor, &mut StateAnchor)>;
    let rejected: Vec<(&str, Edit)> = vec![
        (
            "consensus height does not advance",
            Box::new(|parent, post| post.consensusHeight = parent.consensusHeight),
        ),
        (
            "execution height goes back or outruns the consensus height",
            Box::new(|parent, post| post.executionHeight = parent.executionHeight - 1),
        ),
        (
            "execution height goes back or outruns the consensus height",
            Box::new(|parent, post| post.executionHeight = parent.executionHeight + 17),
        ),
        (
            "execution state changes at an unchanged execution height",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.outbox = parent.outbox.clone();
            }),
        ),
        (
            "execution state changes at an unchanged execution height",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.executionStateRoot = parent.executionStateRoot;
            }),
        ),
        (
            "absent Outbox is not zero",
            Box::new(|parent, post| {
                parent.outbox.present = false;
                post.outbox.present = false;
            }),
        ),
        (
            "Outbox disappears",
            Box::new(move |_, post| post.outbox = absent.clone()),
        ),
        (
            "Outbox loses messages",
            Box::new(|parent, post| post.outbox.count = parent.outbox.count - 1),
        ),
        (
            "Outbox root changes without a message",
            Box::new(|parent, post| post.outbox.count = parent.outbox.count),
        ),
    ];
    for (error, edit) in rejected {
        let (mut parent, mut post) = (parent.clone(), post.clone());
        edit(&mut parent, &mut post);
        assert_eq!(
            check_anchors(&parent, &post).unwrap_err().to_string(),
            error
        );
    }

    type Keep = Box<dyn Fn(&mut StateAnchor, &mut StateAnchor)>;
    let accepted: Vec<(&str, Keep)> = vec![
        (
            "no execution block",
            Box::new(|parent, post| {
                post.executionHeight = parent.executionHeight;
                post.executionBlockHash = parent.executionBlockHash;
                post.executionStateRoot = parent.executionStateRoot;
                post.outbox = parent.outbox.clone();
            }),
        ),
        (
            "Outbox appears",
            Box::new(|parent, _| {
                parent.outbox = OutboxCheckpoint {
                    present: false,
                    identity: B256::ZERO,
                    root: B256::ZERO,
                    count: 0,
                }
            }),
        ),
        (
            "successor Outbox domain restarts its count",
            Box::new(|_, post| {
                post.outbox.identity = h("outbox", 1);
                post.outbox.count = 0;
            }),
        ),
    ];
    for (what, edit) in accepted {
        let (mut parent, mut post) = (parent.clone(), post.clone());
        edit(&mut parent, &mut post);
        check_anchors(&parent, &post).unwrap_or_else(|e| panic!("{what}: {e}"));
    }

    // The aggregation applies them to the first parent and the last post.
    let mut s = scenario();
    s.ranges[2].post.outbox.count = 1;
    assert_eq!(s.run().unwrap_err().to_string(), "Outbox loses messages");
    let mut s = scenario();
    s.ranges[2].post.executionHeight = 100;
    assert_eq!(
        s.run().unwrap_err().to_string(),
        "execution height goes back or outruns the consensus height"
    );
}

#[test]
#[should_panic(expected = "rejected proof")]
fn a_failed_sub_proof_aborts() {
    let s = scenario();
    let bad = s.input().ranges[1].clone();
    let _ = aggregate(&s.input(), |_, bytes| {
        if bytes == bad.as_slice() {
            panic!("rejected proof");
        }
    });
}

/// The Rust struct encodes as `abi.encode` of metis `SettlementProofValues`
/// (`SettlementRange.sol`); the same vector and hash are pinned in metis
/// `testProofValuesMatchAggregationProgram`.
#[test]
fn settlement_public_values_abi() {
    let word = |i: u64| B256::from(U256::from(i));
    let anchor = |height: u64, base: u64, count: u64| StateAnchor {
        consensusHeight: height,
        consensusBlockID: word(base),
        consensusStateRoot: word(base + 1),
        executionHeight: height - 1,
        executionBlockHash: word(base + 2),
        executionStateRoot: word(base + 3),
        outbox: OutboxCheckpoint {
            present: true,
            identity: word(base + 4),
            root: word(base + 5),
            count,
        },
    };
    let v = SettlementPublicValues {
        network: word(1),
        instance: word(2),
        settlement: Address::left_padding_from(&[6]),
        profile: word(3),
        batch: word(4),
        replay: word(5),
        historyCheckpointID: word(7),
        rollupConfigHash: word(8),
        rangeVkeyCommitment: word(9),
        daVkeyCommitment: word(10),
        signatureVkeyCommitment: word(11),
        parent: anchor(100, 17, 7),
        post: anchor(130, 33, 9),
    };
    let encoded = v.encode();
    assert_eq!(encoded.len(), 992);
    // The signature key commitment is the eleventh word, after the DA one.
    assert_eq!(encoded[9 * 32..10 * 32], word(10).0);
    assert_eq!(encoded[10 * 32..11 * 32], word(11).0);
    println!(
        "keccak256(abi.encode(SettlementProofValues)) = {}",
        keccak256(&encoded)
    );
    assert_eq!(
        keccak256(&encoded),
        b256!("61d0513c90e093246341a279151f3d33e4135df6bd9f7d07b9b2f2c4115778af")
    );
}

/// Same vectors as metis `testChainDigestVector` and `chain_digest_matches_solidity`.
#[test]
fn chain_digest_vectors() {
    let (a, b) = (keccak256(b"a"), keccak256(b"b"));
    assert_eq!(chain_digest(BATCHES_TAG, &[]), None);
    assert_eq!(chain_digest(BATCHES_TAG, &[a]), Some(a));
    for (tag, expected) in [
        (
            BATCHES_TAG,
            b256!("b3fcca22893900f3105818da6f3f3bd5d9870650ab79b6370735ea50116663d1"),
        ),
        (
            REPLAYS_TAG,
            b256!("56ffcc711787e70fa38f1f9209aeda3b140a085b24ffecfd7fc8e4ab1adabc41"),
        ),
    ] {
        assert_eq!(chain_digest(tag, &[a, b]), Some(expected));
    }
}

/// `replay_init` and `auth_init` are Metis's initial commitments: on the
/// one-record segment vector, each stepped over the record gives the
/// Manifest's `replayCommitment` and `authListCommitment`, and the same record
/// pushed into Metis's `ReplayAccumulator` gives the same values.
#[test]
fn replay_and_auth_init_are_metis() {
    use metis_da_blob::{
        BLOB_BYTES, Position, decode_segment,
        manifest::{BatchManifest, ReplayAccumulator},
    };
    use metis_protocol::{
        BlockIDDomain, Hash,
        normal::ReplayInputs,
        signature_batch::{append_auth_height, initial_auth_list_commitment},
    };
    use ssz::Decode;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../da/tests/data/manifest.json")).unwrap();
    let hash = |name: &str| -> B256 { v[name].as_str().unwrap().parse().unwrap() };
    let m: BatchManifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let hashes: Vec<B256> = serde_json::from_value(v["BlobVersionedHashes"].clone()).unwrap();
    let blob: &[u8; BLOB_BYTES] = include_bytes!("../../da/tests/data/blob.bin");
    let position = Position {
        network: m.networkInstanceId.0,
        settlement: hash("Settlement").0,
        batch: hash("Batch").0,
        index: 0,
    };
    let payload = position
        .bind(blob, hashes[0].0, m.encodedLength as usize)
        .unwrap()
        .payload;
    // `LE32(length) ‖ segment ‖ public key dictionary`.
    let segment = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
    let raw = decode_segment(&payload[4..4 + segment], 4 << 20).unwrap();
    let len = u32::from_le_bytes(raw[..4].try_into().unwrap());
    let record = &raw[4..];
    assert_eq!(record.len(), len as usize);
    assert_eq!(m.startHeight, m.endHeight);

    let a0 = replay_init(
        m.networkInstanceId,
        m.startHeight,
        m.endHeight,
        m.parentBlockId,
    );
    let mut record_hash = keccak256(b"METIS_REPLAY_RECORD_V1").to_vec();
    record_hash.extend_from_slice(&m.startHeight.to_be_bytes());
    record_hash.extend_from_slice(&len.to_be_bytes());
    record_hash.extend_from_slice(record);
    let mut step = keccak256(b"METIS_REPLAY_STEP_V1").to_vec();
    step.extend_from_slice(a0.as_slice());
    step.extend_from_slice(keccak256(record_hash).as_slice());
    assert_eq!(keccak256(step), m.replayCommitment);

    let domain = BlockIDDomain(Hash(hash("BlockDomain").0));
    let inputs = ReplayInputs::from_ssz_bytes(record).unwrap();
    let source = B256::from(inputs.open.protocol_profile);
    let initial = auth_init(
        m.networkInstanceId,
        source,
        m.startHeight,
        m.endHeight,
        m.parentBlockId,
    );
    assert_eq!(
        initial,
        initial_auth_list_commitment(
            m.networkInstanceId,
            source,
            m.startHeight,
            m.endHeight,
            m.parentBlockId
        )
    );
    assert_eq!(
        append_auth_height(initial, m.startHeight, &inputs.auth_roots(domain).unwrap()).unwrap(),
        m.authListCommitment
    );

    let mut metis = ReplayAccumulator::new(&m, domain).unwrap();
    assert_eq!(metis.push_replay(&inputs).unwrap(), m.replayCommitment);
    // Its end checks the obligations commitment too.
    metis.finish().unwrap();
}

/// `SignatureJournal` is Metis `SignaturePublicValues`: the journal vector
/// decodes to the same fields and encodes back to the same bytes.
#[test]
fn signature_journal_is_metis() {
    use alloy_primitives::hex;
    use metis_protocol::signature_batch::SignaturePublicValues;
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../da/tests/data/signature-public-values.json"
    ))
    .unwrap();
    let raw = hex::decode(v["journal"].as_str().unwrap()).unwrap();
    assert_eq!(raw.len(), 208);
    let ours = SignatureJournal::decode(&raw).unwrap();
    let metis = SignaturePublicValues::decode(&raw).unwrap();
    assert_eq!(
        ours,
        SignatureJournal {
            network: metis.network_instance_id,
            source_profile: metis.source_profile_id,
            signature_profile: metis.signature_profile_id,
            start_height: metis.start_height,
            end_height: metis.end_height,
            parent_block_id: metis.parent_block_id,
            last_block_id: metis.last_block_id,
            auth_list_commitment: metis.auth_list_commitment,
        }
    );
    assert_eq!((ours.start_height, ours.end_height), (1, 6));
    assert_eq!(ours.encode(), raw);
    assert_eq!(ours.encode(), metis.encode());
    // Only the exact length is a journal.
    assert!(SignatureJournal::decode(&raw[..207]).is_err());
    let mut longer = raw.clone();
    longer.push(0);
    assert!(SignatureJournal::decode(&longer).is_err());
    assert!(SignatureJournal::decode(&[]).is_err());
    // Every byte is a field's: no two journals decode alike.
    for at in 0..raw.len() {
        let mut changed = raw.clone();
        changed[at] ^= 1;
        assert_ne!(
            SignatureJournal::decode(&changed).unwrap(),
            ours,
            "byte {at}"
        );
    }
}

/// The word decoders equal alloy's `abi_decode` and reject what it would not
/// produce: other lengths, nonzero integer padding, bools other than 0 and 1.
#[test]
fn word_decoders_are_strict_abi() {
    use alloy_sol_types::SolType;
    use metis_aggregation::{decode_da, decode_range};
    let s = scenario();
    for da in &s.das {
        let bytes = da.encode();
        assert_eq!(&decode_da(&bytes).unwrap(), da);
        assert_eq!(
            &<DaPublicValues as SolType>::abi_decode(&bytes).unwrap(),
            da
        );
    }
    for range in &s.ranges {
        let bytes = range.encode();
        assert_eq!(&decode_range(&bytes).unwrap(), range);
        assert_eq!(
            &<RangePublicValues as SolType>::abi_decode(&bytes).unwrap(),
            range
        );
    }
    let da = s.das[0].encode();
    let range = s.ranges[0].encode();
    let mut longer = da.clone();
    longer.extend([0; 32]);
    assert!(decode_da(&longer).is_err());
    assert!(decode_da(&da[..da.len() - 1]).is_err());
    assert!(decode_range(&da).is_err());
    assert_eq!(da.len(), 13 * 32);
    assert_eq!(range.len(), 33 * 32);
    // daCodecVersion is word 3 and blobCount word 12 (uint32); their padding
    // must be zero.
    for word in [3, 12] {
        let mut padded = da.clone();
        padded[word * 32] = 1;
        assert!(decode_da(&padded).is_err());
        let mut padded = da.clone();
        padded[word * 32 + 27] = 1;
        assert!(decode_da(&padded).is_err());
    }
    // startHeight is word 5 (uint64).
    let mut padded = range.clone();
    padded[5 * 32 + 23] = 1;
    assert!(decode_range(&padded).is_err());
    // gloasSlot is word 12 (uint64).
    let mut padded = range.clone();
    padded[12 * 32] = 1;
    assert!(decode_range(&padded).is_err());
    // parent.outbox.present is word 19 (bool).
    let mut flag = range.clone();
    flag[19 * 32 + 31] = 2;
    assert!(decode_range(&flag).is_err());
    flag[19 * 32 + 31] = 0;
    assert!(!decode_range(&flag).unwrap().parent.outbox.present);
}

/// Proofs of a node (`eth_getProof` of anvil) for a contract holding
/// `publishedBitmap` at the slot of `L1Settlement`, written with `batchId` of
/// Metis `BatchManifest.sol` and the bit arithmetic of `publishDA`: three
/// Batches of 3, 1 and 133 blobs published in 2, 1 and 23 transactions, and
/// one of 5 blobs whose position 2 was never published.
#[test]
fn node_proofs_authenticate() {
    use alloy_primitives::hex;
    use alloy_sol_types::SolType;
    use metis_aggregation::{
        PublicationWitness, authenticate_publications, publication::state_root,
        witness::account_rlp,
    };
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/publications.json")).unwrap();
    let bytes = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let word = |v: &serde_json::Value| B256::from_slice(&bytes(v));
    let nodes = |v: &serde_json::Value| -> Vec<Vec<u8>> {
        v.as_array().unwrap().iter().map(bytes).collect()
    };
    let number = |v: &serde_json::Value| -> U256 { v.as_str().unwrap().parse().unwrap() };

    // The state root is the header's, and the header the block's.
    let header = bytes(&v["header"]);
    assert_eq!(keccak256(&header), word(&v["blockHash"]));
    let root = state_root(&header).unwrap();
    assert_eq!(root, word(&v["stateRoot"]));

    let account = &v["account"];
    let all = v["batches"].as_array().unwrap();
    // The IDs are the Manifests', and the blob counts follow from them as in
    // the DA guest.
    let batches: Vec<(B256, u32)> = all
        .iter()
        .map(|b| {
            let manifest = <Manifest as SolType>::abi_decode(&bytes(&b["manifest"])).unwrap();
            assert_eq!(manifest.id(), word(&b["id"]));
            let blobs = (manifest.encodedLength as usize).div_ceil(BLOB_CAPACITY) as u32;
            assert_eq!(u64::from(blobs), b["blobs"].as_u64().unwrap());
            (manifest.id(), blobs)
        })
        .collect();
    assert_eq!(
        batches.iter().map(|b| b.1).collect::<Vec<_>>(),
        [3, 1, 133, 5]
    );
    let witness = |indices: &[usize]| PublicationWitness {
        account: account_rlp(
            number(&account["nonce"]).to(),
            number(&account["balance"]),
            word(&account["storageHash"]),
            word(&account["codeHash"]),
        ),
        account_proof: nodes(&v["accountProof"]),
        bitmaps: indices.iter().map(|i| nodes(&all[*i]["proof"])).collect(),
    };
    let settlement: Address = v["address"].as_str().unwrap().parse().unwrap();
    authenticate_publications(&witness(&[0, 1, 2]), root, settlement, &batches[..3]).unwrap();
    assert_eq!(number(&all[2]["bitmap"]), full_bitmap(133).unwrap());

    // The Batch published in part holds 0b11011.
    assert_eq!(number(&all[3]["bitmap"]), U256::from(0b11011));
    let partial = authenticate_publications(&witness(&[3]), root, settlement, &batches[3..]);
    assert!(format!("{:#}", partial.unwrap_err()).contains("not published in full"));
    // Under another blob count a Batch's bitmap is not full.
    let fewer = authenticate_publications(&witness(&[2]), root, settlement, &[(batches[2].0, 132)]);
    assert!(format!("{:#}", fewer.unwrap_err()).contains("not published in full"));
    // Another contract has no such storage.
    let other = authenticate_publications(&witness(&[0]), root, Address::ZERO, &batches[..1]);
    assert!(format!("{:#}", other.unwrap_err()).contains("settlement account proof"));
}
