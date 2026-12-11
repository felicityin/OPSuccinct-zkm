//! The signature program on Metis's signed histories
//! `spec/testvectors/requests/TestMaximumRecoveryRecords.json.gz` (six
//! heights with key reveals, whose journal is Metis's
//! vector `spec/testvectors/da/signature-public-values.json`) and
//! `TestInvalidKeyReveal.json.gz` (a height whose candidate has a key reveal
//! with an invalid proof of possession), both of metis fcc4a12.
use alloy_primitives::{B256, hex};
use metis_protocol::{
    BlockIDDomain, Hash, HeaderRoot, derive_block_id,
    key_reveal::KeyRevealSidecar,
    normal::ReplayRecord,
    signature_batch::{SignaturePublicValues, append_auth_height, initial_auth_list_commitment},
};
use metis_signature::{
    BLOCK_ID_DOMAIN, HeightInput, JOURNAL_BYTES, SIGNATURE_PROFILE_ID, SignatureInput, verify,
};
use serde_json::Value;
use ssz::{Decode, Encode};
use std::io::Read;
use tree_hash::TreeHash;

fn gz(bytes: &[u8]) -> Value {
    let mut json = String::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_string(&mut json)
        .unwrap();
    serde_json::from_str(&json).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// The signed records of the six-height history.
fn records() -> Vec<Vec<u8>> {
    let history = gz(include_bytes!(
        "../../da/tests/data/recovery-records.json.gz"
    ));
    history["Steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| bytes(&step["Record"]))
        .collect()
}

/// Metis's journal for those heights. Its signature profile is the vector's
/// own, not this program's.
fn vector_journal() -> Vec<u8> {
    let v: Value = serde_json::from_str(include_str!(
        "../../da/tests/data/signature-public-values.json"
    ))
    .unwrap();
    bytes(&v["journal"])
}

/// Metis's journal for those heights under this program's signature profile.
fn journal() -> Vec<u8> {
    let mut journal = vector_journal();
    journal[64..96].copy_from_slice(SIGNATURE_PROFILE_ID.as_slice());
    journal
}

fn input() -> SignatureInput {
    SignatureInput {
        journal: journal(),
        heights: records()
            .iter()
            .map(|record| HeightInput::from_signed_record(record).unwrap())
            .collect(),
    }
}

/// The journal of `heights`, a sub-range of the history, as a Batch of its own.
fn journal_of(heights: &[HeightInput]) -> SignaturePublicValues {
    use metis_protocol::normal::ReplayInputs;
    let domain = BlockIDDomain(Hash(BLOCK_ID_DOMAIN));
    let records: Vec<ReplayInputs> = heights
        .iter()
        .map(|h| ReplayInputs::from_ssz_bytes(&h.record).unwrap())
        .collect();
    let (first, last) = (&records[0], &records[records.len() - 1]);
    let network = B256::from(first.open.instance);
    let source = B256::from(first.open.protocol_profile);
    let parent = B256::from(first.header.parent_id);
    let (start, end) = (first.header.height, last.header.height);
    let mut auth = initial_auth_list_commitment(network, source, start, end, parent);
    for record in &records {
        auth = append_auth_height(
            auth,
            record.header.height,
            &record.auth_roots(domain).unwrap(),
        )
        .unwrap();
    }
    SignaturePublicValues {
        network_instance_id: network,
        source_profile_id: source,
        signature_profile_id: SIGNATURE_PROFILE_ID,
        start_height: start,
        end_height: end,
        parent_block_id: parent,
        last_block_id: derive_block_id(HeaderRoot(Hash(last.header.tree_hash_root().0)), domain)
            .0
            .0
            .into(),
        auth_list_commitment: auth,
    }
}

/// The program proves Metis's journal for the six heights: every signature
/// and key-reveal proof verifies, and the fold of the obligations is the
/// vector's `authListCommitment`.
#[test]
fn proves_metis_journal() {
    let input = input();
    assert_eq!(input.journal.len(), JOURNAL_BYTES);
    let expected = SignaturePublicValues::decode(&input.journal).unwrap();
    // The pinned profile is this program's own tag. The vector's journal,
    // which names another profile, is rejected.
    assert_eq!(
        SIGNATURE_PROFILE_ID,
        alloy_primitives::keccak256(b"METIS_SIGNATURE_PROFILE_ZIREN_V1")
    );
    assert_eq!(expected.signature_profile_id, SIGNATURE_PROFILE_ID);
    let mut other = input.clone();
    other.journal = vector_journal();
    assert_ne!(other.journal, input.journal);
    assert!(verify(&other).is_err());
    // The domain is the vector's.
    let da: Value =
        serde_json::from_str(include_str!("../../da/tests/data/manifest.json")).unwrap();
    assert_eq!(bytes(&da["BlockDomain"]), BLOCK_ID_DOMAIN);
    assert_eq!(&BLOCK_ID_DOMAIN[..14], b"METIS_BLOCK_ID");

    assert_eq!(verify(&input).unwrap().as_slice(), input.journal);
    // Every height has the Bid's and the result's signature, and the history
    // has heights with key reveals.
    assert!(input.heights.iter().all(|h| h.signatures.len() == 2));
    assert!(input.heights.iter().any(|h| h.reveals.len() == 14));
    // The journal recomputed from the records is the vector's, under this
    // program's profile.
    assert_eq!(journal_of(&input.heights), expected);
}

/// A sub-range is a Batch of its own, with its own initial commitment.
#[test]
fn proves_sub_ranges() {
    let all = input().heights;
    for (from, to) in [(0, 1), (0, 3), (3, 6), (5, 6)] {
        let heights = all[from..to].to_vec();
        let journal = journal_of(&heights).encode().to_vec();
        let out = verify(&SignatureInput {
            journal: journal.clone(),
            heights,
        })
        .unwrap();
        assert_eq!(out.as_slice(), journal);
    }
}

#[test]
fn rejects_wrong_witnesses() {
    let base = input();
    verify(&base).unwrap();
    let rejects = |what: &str, why: &str, change: &dyn Fn(&mut SignatureInput)| {
        let mut input = base.clone();
        change(&mut input);
        let error = format!("{:#}", verify(&input).expect_err(what));
        assert!(error.contains(why), "{what}: {error}");
    };
    // A height with key reveals.
    let revealing = base
        .heights
        .iter()
        .position(|h| !h.reveals.is_empty())
        .unwrap();

    // Signatures: each of them, at every height.
    for at in 0..base.heights.len() {
        for i in 0..base.heights[at].signatures.len() {
            rejects(
                "a changed signature",
                "invalid native signature",
                &|input| input.heights[at].signatures[i][7] ^= 1,
            );
        }
    }
    rejects(
        "the result's signature left out",
        "incomplete signature witness",
        &|input| {
            input.heights[0].signatures.remove(1);
        },
    );
    rejects(
        "one signature more",
        "incomplete signature witness",
        &|input| {
            let extra = input.heights[0].signatures[1].clone();
            input.heights[0].signatures.push(extra);
        },
    );
    rejects("no signature", "height without signatures", &|input| {
        input.heights[0].signatures.clear()
    });
    rejects(
        "the Bid's and the result's signatures swapped",
        "invalid native signature",
        &|input| input.heights[0].signatures.swap(0, 1),
    );
    rejects(
        "the signatures of another height",
        "invalid native signature",
        &|input| input.heights[0].signatures = input.heights[4].signatures.clone(),
    );

    // Keys: the ones the obligations name.
    rejects(
        "the validator's key as the sequencer's",
        "signature witness KeyID mismatch",
        &|input| input.heights[0].bid_key = input.heights[0].validator_key.clone(),
    );
    rejects(
        "the sequencer's key as the validator's",
        "signature witness KeyID mismatch",
        &|input| input.heights[0].validator_key = input.heights[0].bid_key.clone(),
    );
    rejects(
        "a changed key",
        "signature witness KeyID mismatch",
        &|input| {
            let at = input.heights[0].validator_key.len() - 1;
            input.heights[0].validator_key[at] ^= 1;
        },
    );
    rejects("not a key", "signing key SSZ", &|input| {
        input.heights[0].bid_key.truncate(3)
    });

    // Key reveals: every sidecar, in order.
    rejects(
        "a key-reveal sidecar left out",
        "incomplete key reveal witness",
        &|input| {
            input.heights[revealing].reveals.pop();
        },
    );
    rejects(
        "a sidecar for a height without reveals",
        "incomplete key reveal witness",
        &|input| {
            let extra = input.heights[revealing].reveals[0].clone();
            input.heights[0].reveals.push(extra);
        },
    );
    rejects(
        "sidecars in another order",
        "key reveal preimage unavailable",
        &|input| input.heights[revealing].reveals.swap(0, 1),
    );
    rejects(
        "a sidecar with another proof",
        "key reveal preimage unavailable",
        &|input| {
            let reveal = &mut input.heights[revealing].reveals[0];
            let mut sidecar = KeyRevealSidecar::from_ssz_bytes(reveal).unwrap();
            sidecar.proof[0] ^= 1;
            *reveal = sidecar.as_ssz_bytes();
        },
    );

    // Records: the Batch's, all of them, in order.
    rejects(
        "a height left out",
        "record outside signature context",
        &|input| {
            input.heights.remove(2);
        },
    );
    rejects(
        "the last height left out",
        "signature range endpoint or commitment mismatch",
        &|input| {
            input.heights.pop();
        },
    );
    rejects(
        "a height twice",
        "record outside signature context",
        &|input| {
            let again = input.heights[5].clone();
            input.heights.push(again);
        },
    );
    rejects(
        "heights swapped",
        "record outside signature context",
        &|input| input.heights.swap(1, 2),
    );
    rejects("no height", "signature range endpoint", &|input| {
        input.heights.clear()
    });
    rejects("not a record", "record SSZ", &|input| {
        input.heights[0].record.truncate(100)
    });
    rejects(
        "a record whose body is not its header's",
        "record differs from committed Open, Selection or body",
        &|input| {
            let mut signed = ReplayRecord::decode_canonical(&records()[0]).unwrap();
            signed.selection.signed_time += 1;
            input.heights[0].record = signed.replay_inputs().as_ssz_bytes();
        },
    );
}

#[test]
fn rejects_another_journal() {
    let base = input();
    let expected = SignaturePublicValues::decode(&base.journal).unwrap();
    let rejects = |what: &str, why: &str, change: &dyn Fn(&mut SignaturePublicValues)| {
        let mut journal = expected;
        change(&mut journal);
        let error = verify(&SignatureInput {
            journal: journal.encode().to_vec(),
            heights: base.heights.clone(),
        });
        let error = format!("{:#}", error.expect_err(what));
        assert!(error.contains(why), "{what}: {error}");
    };
    let other = B256::repeat_byte(1);
    let outside = "record outside signature context";
    let end = "signature range endpoint or commitment mismatch";
    rejects(
        "another signature profile",
        "unexpected signature profile",
        &|j| j.signature_profile_id = other,
    );
    rejects("an unknown source profile", "", &|j| {
        j.source_profile_id = other
    });
    rejects("another network", outside, &|j| {
        j.network_instance_id = other
    });
    rejects("another parent", outside, &|j| j.parent_block_id = other);
    rejects("a later start", outside, &|j| j.start_height += 1);
    rejects("a later end", end, &|j| j.end_height += 1);
    rejects("an earlier end", outside, &|j| j.end_height -= 1);
    rejects("another last BlockID", end, &|j| j.last_block_id = other);
    rejects("another obligations commitment", end, &|j| {
        j.auth_list_commitment = other
    });
    rejects("a reversed range", "invalid signature context", &|j| {
        j.start_height = j.end_height + 1
    });
    rejects("a zero field", "invalid signature context", &|j| {
        j.auth_list_commitment = B256::ZERO
    });

    // Only 208 bytes are a journal.
    let mut longer = base.clone();
    longer.journal.push(0);
    assert!(verify(&longer).is_err());
    let mut shorter = base.clone();
    shorter.journal.pop();
    assert!(verify(&shorter).is_err());
}

/// A height whose candidate reveals sixteen keys, the last with an invalid
/// proof of possession: the sidecars prove the outcome the record claims,
/// the negative one included, and no other.
#[test]
fn negative_key_reveal_outcome() {
    let history = gz(include_bytes!("data/invalid-key-reveal.json.gz"));
    let step = &history["Steps"][2];
    let height = HeightInput::from_signed_record(&bytes(&step["Record"])).unwrap();
    assert_eq!(height.reveals.len(), 16);
    let journal = journal_of(std::slice::from_ref(&height));
    // The fold is over the roots Metis's Go node derived.
    let roots: Vec<[u8; 32]> = step["AuthStatementRoots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| bytes(v).try_into().unwrap())
        .collect();
    assert_eq!(roots.len(), 2 + 16);
    assert_eq!(
        journal.auth_list_commitment,
        append_auth_height(
            initial_auth_list_commitment(
                journal.network_instance_id,
                journal.source_profile_id,
                journal.start_height,
                journal.end_height,
                journal.parent_block_id,
            ),
            journal.start_height,
            &roots,
        )
        .unwrap()
    );
    let run = |height: &HeightInput| {
        verify(&SignatureInput {
            journal: journal.encode().to_vec(),
            heights: vec![height.clone()],
        })
    };
    assert_eq!(run(&height).unwrap(), journal.encode());

    // The failing proof replaced: the sidecar no longer opens the commitment.
    let mut unbound = height.clone();
    let mut sidecar = KeyRevealSidecar::from_ssz_bytes(&unbound.reveals[15]).unwrap();
    sidecar.proof[0] ^= 1;
    unbound.reveals[15] = sidecar.as_ssz_bytes();
    assert_eq!(
        run(&unbound).unwrap_err().to_string(),
        "key reveal preimage unavailable"
    );
    // A record that locates the fault at an earlier, valid reveal.
    let wrong = ReplayRecord::decode_canonical(&bytes(&step["WrongKeyRevealFault"])).unwrap();
    let mut claimed = HeightInput::from_signed_record(&wrong.as_ssz_bytes()).unwrap();
    claimed.reveals.truncate(15);
    assert_eq!(
        run(&claimed).unwrap_err().to_string(),
        "key reveal authentication outcome mismatch"
    );
}
