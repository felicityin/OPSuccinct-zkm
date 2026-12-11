//! The reimplemented blob binding, record chain and `verify` equal Metis
//! `metis-da-blob`.
use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use ark_ff::{FftField, Field, PrimeField, Zero};
use metis_da::{
    BLOB_CAPACITY, DaInput, Manifest, bind,
    fr::{Domain, Fr},
    replay::Replay,
    verify,
};
use metis_da_blob::{BLOB_BYTES, Position, decode_segment, manifest::ReplayAccumulator};
use metis_protocol::{
    BlockIDDomain, Hash,
    normal::{ReplayInputs, ReplayRecord},
    signature_batch::{append_auth_height, initial_auth_list_commitment},
};
use ssz::{Decode, Encode};

fn hash(v: &serde_json::Value, name: &str) -> [u8; 32] {
    v[name].as_str().unwrap().parse::<B256>().unwrap().0
}

fn position(index: u32) -> Position {
    Position {
        network: [1; 32],
        settlement: [2; 32],
        batch: [3; 32],
        index,
    }
}

/// A blob carrying `used` pseudo-random payload bytes.
fn blob(seed: u64, used: usize) -> Box<[u8; BLOB_BYTES]> {
    let mut state = seed;
    let mut payload = vec![0u8; used];
    for byte in &mut payload {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *byte = (state >> 56) as u8;
    }
    let mut blob = Box::new([0u8; BLOB_BYTES]);
    for (element, chunk) in blob
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip(payload.chunks(31))
    {
        element[1..1 + chunk.len()].copy_from_slice(chunk);
    }
    blob
}

fn assert_same(position: &Position, blob: &[u8; BLOB_BYTES], hash: [u8; 32], used: usize) {
    let domain = Domain::new();
    let ours = bind(position, blob, hash, used, &domain).unwrap();
    let metis = position.bind(blob, hash, used).unwrap();
    assert_eq!(ours.point, metis.point);
    assert_eq!(ours.claim, metis.claim);
    assert_eq!(ours.payload, metis.payload);
}

#[test]
fn bind_equals_metis() {
    let versioned_hash = [1; 32];
    for (seed, used) in [
        (1, BLOB_CAPACITY),
        (2, 1),
        (3, 1000),
        (4, BLOB_CAPACITY - 30),
    ] {
        assert_same(
            &position(seed as u32),
            &blob(seed, used),
            versioned_hash,
            used,
        );
    }
    // All-zero blob.
    assert_same(&position(9), &blob(0, 0), versioned_hash, BLOB_CAPACITY);
    // The Metis segment vector's blob.
    let mut vector = Box::new([0u8; BLOB_BYTES]);
    vector.copy_from_slice(include_bytes!("data/blob.bin"));
    assert_same(&position(0), &vector, versioned_hash, 1438);
}

#[test]
fn bind_rejects_what_metis_rejects() {
    let domain = Domain::new();
    let mut nonzero_high = blob(5, 100);
    nonzero_high[32] = 1;
    let mut nonzero_padding = blob(5, 100);
    nonzero_padding[BLOB_BYTES - 1] = 1;
    for (b, used) in [
        (&nonzero_high, 100),
        (&nonzero_padding, 100),
        (&blob(5, 100), 99),
        (&blob(5, 100), 0),
    ] {
        assert!(bind(&position(0), b, [1; 32], used, &domain).is_err());
        assert!(position(0).bind(b, [1; 32], used).is_err());
    }
}

/// Metis `spec/testvectors/da/blob-position.json`: a sparse blob whose
/// element 3 holds 7, and its Go-computed z and y.
#[test]
fn sparse_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/blob-position.json")).unwrap();
    let position = Position {
        network: hash(&v, "network"),
        settlement: hash(&v, "settlement"),
        batch: hash(&v, "batch"),
        index: v["index"].as_u64().unwrap() as u32,
    };
    let mut blob = Box::new([0u8; BLOB_BYTES]);
    blob[127] = 7;
    let bound = bind(
        &position,
        &blob,
        hash(&v, "versionedHash"),
        124,
        &Domain::new(),
    )
    .unwrap();
    assert_eq!(bound.point, hash(&v, "z"));
    assert_eq!(bound.claim, hash(&v, "y"));
}

/// A point on the domain returns the matching value, as in Metis.
#[test]
fn evaluation_at_a_root() {
    let domain = Domain::new();
    let mut values = vec![Fr::ZERO; 4096];
    values[3] = Fr::from_ark(ark_bls12_381::Fr::from(7u64));
    let omega = ark_bls12_381::Fr::get_root_of_unity(4096).unwrap();
    let point = Fr::from_ark(omega.pow([3072]));
    assert_eq!(domain.evaluate(&values, point), values[3]);
}

/// Both evaluations equal the barycentric formula in ark-ff, at zero and
/// other points off the domain, for dense, sparse and zero values.
#[test]
fn evaluation_matches_ark() {
    use ark_bls12_381::Fr as Ark;
    let domain = Domain::new();
    for (seed, used) in [(1, BLOB_CAPACITY), (2, 40), (0, 0)] {
        let blob = blob(seed, used);
        let elements = blob.as_chunks::<32>().0;
        let values: Vec<Fr> = elements.iter().map(Fr::from_element).collect();
        for z in [
            Ark::zero(),
            Ark::from(3u64),
            -Ark::from(2u64),
            Ark::from(u64::MAX).square(),
        ] {
            let sum: Ark = values
                .iter()
                .zip(&domain.roots)
                .map(|(v, root)| v.to_ark() * root.to_ark() / (z - root.to_ark()))
                .sum();
            let expected = sum * (z.pow([4096]) - Ark::from(1u64)) / Ark::from(4096u64);
            let point = Fr::from_ark(z);
            assert_eq!(domain.evaluate(&values, point).to_ark(), expected);
            assert_eq!(domain.evaluate_elements(elements, point).to_ark(), expected);
        }
    }
    // The wide reduction of the challenge.
    let wide: [u8; 64] = core::array::from_fn(|i| 255 - 3 * i as u8);
    assert_eq!(
        Fr::from_be_bytes_wide(&wide).to_ark(),
        ark_bls12_381::Fr::from_be_bytes_mod_order(&wide)
    );
    assert_eq!(
        Fr::from_be_bytes_wide(&[0xff; 64]).to_ark(),
        ark_bls12_381::Fr::from_be_bytes_mod_order(&[0xff; 64])
    );
}

#[test]
fn field_arithmetic_matches_ark() {
    let mut x = ark_bls12_381::Fr::from(3u64);
    let y = ark_bls12_381::Fr::get_root_of_unity(4096).unwrap();
    for _ in 0..50 {
        let (a, b) = (Fr::from_ark(x), Fr::from_ark(y));
        assert_eq!((a * b).to_ark(), x * y);
        assert_eq!((a + b).to_ark(), x + y);
        assert_eq!((a - b).to_ark(), x - y);
        assert_eq!((b - a).to_ark(), y - x);
        assert_eq!(a.inverse().to_ark(), x.inverse().unwrap());
        x = x * x + y;
    }
    assert_eq!(Fr::ZERO.inverse(), Fr::ZERO);
}

/// `verify` derives the challenges Metis `bind_replay` derives: it accepts KZG
/// proofs made at Metis's challenges, and the evaluations there are Metis's.
#[test]
fn verify_equals_metis_bind_replay() {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let hashes: Vec<B256> = serde_json::from_value(v["BlobVersionedHashes"].clone()).unwrap();
    let blob: &[u8; BLOB_BYTES] = include_bytes!("data/blob.bin");
    let mut visited = Vec::new();
    let points = manifest
        .bind_replay(
            hash(&v, "Batch").into(),
            hash(&v, "Settlement").into(),
            BlockIDDomain(Hash(hash(&v, "BlockDomain"))),
            (&hashes, std::slice::from_ref(blob)),
            usize::MAX,
            |record| {
                visited.push(record.as_ssz_bytes());
                Ok(())
            },
        )
        .unwrap();
    // The records Metis visits are the ones `verify` reads.
    assert_eq!(visited, vector_records(&manifest, &v));
    let settings = c_kzg::ethereum_kzg_settings(0);
    let carrier = c_kzg::Blob::from_bytes(blob).unwrap();
    let mut kzg = settings
        .blob_to_kzg_commitment(&carrier)
        .unwrap()
        .as_slice()
        .to_vec();
    let (proof, y) = settings
        .compute_kzg_proof(&carrier, &c_kzg::Bytes32::new(points[0].0.0))
        .unwrap();
    assert_eq!(*y, points[0].1.0);
    kzg.extend_from_slice(proof.as_slice());
    let ours = verify(&DaInput {
        manifest: manifest.abi_encode(),
        blob_hashes: hashes[0].to_vec(),
        settlement_instance: hash(&v, "Settlement"),
        block_id_domain: hash(&v, "BlockDomain"),
        blobs: blob.to_vec(),
        kzg,
    })
    .unwrap();
    assert_eq!(ours.batch, manifest.id());
    assert_eq!(ours.authListCommitment, manifest.authListCommitment);
    assert_eq!(
        ours.sourceProtocolProfile.0,
        ReplayInputs::from_ssz_bytes(&visited[0])
            .unwrap()
            .open
            .protocol_profile
    );
}

/// The records of the segment vector, as `verify` reads them from its blob.
fn vector_records(manifest: &Manifest, v: &serde_json::Value) -> Vec<Vec<u8>> {
    let blob: &[u8; BLOB_BYTES] = include_bytes!("data/blob.bin");
    let position = Position {
        network: manifest.networkInstanceId.0,
        settlement: hash(v, "Settlement"),
        batch: hash(v, "Batch"),
        index: 0,
    };
    let used = usize::try_from(manifest.encodedLength).unwrap();
    let hashes: Vec<B256> = serde_json::from_value(v["BlobVersionedHashes"].clone()).unwrap();
    let stream = bind(&position, blob, hashes[0].0, used, &Domain::new())
        .unwrap()
        .payload;
    // `LE32(length) ‖ segments ‖ public key dictionary`, here one segment.
    let segments = u32::from_le_bytes(stream[..4].try_into().unwrap()) as usize;
    assert!(segments <= stream.len() - 8);
    let raw = decode_segment(&stream[4..4 + segments], 4 << 20).unwrap();
    let mut records = Vec::new();
    let mut rest = raw.as_slice();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        records.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    records
}

/// The signed records of Metis `spec/testvectors/requests/
/// TestMaximumRecoveryRecords.json.gz`: six heights with key
/// reveals, and per height the obligation roots Metis's Go node
/// derived.
fn recovery_history() -> Vec<(ReplayRecord, Vec<[u8; 32]>)> {
    use std::io::Read;
    let mut json = String::new();
    flate2::read::GzDecoder::new(&include_bytes!("data/recovery-records.json.gz")[..])
        .read_to_string(&mut json)
        .unwrap();
    let history: serde_json::Value = serde_json::from_str(&json).unwrap();
    let bytes = |v: &serde_json::Value| alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap();
    history["Steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            let record = ReplayRecord::decode_canonical(&bytes(&step["Record"])).unwrap();
            let roots = step["AuthStatementRoots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|root| bytes(root).try_into().unwrap())
                .collect();
            (record, roots)
        })
        .collect()
}

/// Both accumulators over `records`: whether they accept, and then the same
/// digest after every record and at the end.
fn run(manifest: &Manifest, domain: BlockIDDomain, records: &[Vec<u8>]) -> bool {
    let ours = Replay::new(manifest, domain).and_then(|mut replay| {
        let mut digests = Vec::new();
        for record in records {
            replay.push(record)?;
            digests.push(replay.digest());
        }
        Ok((digests, replay.finish()?))
    });
    // As Metis reads a record of the stream (`visit_proven_stream`).
    let metis = ReplayAccumulator::new(manifest, domain).and_then(|mut replay| {
        let mut digests = Vec::new();
        for record in records {
            let inputs = ReplayInputs::from_ssz_bytes(record)
                .map_err(|e| anyhow::anyhow!("invalid replay inputs: {e:?}"))?;
            anyhow::ensure!(
                inputs.as_ssz_bytes() == *record,
                "noncanonical replay inputs"
            );
            digests.push(replay.push_replay(&inputs)?);
        }
        Ok((digests, replay.finish()?))
    });
    match (ours, metis) {
        (Ok(ours), Ok(metis)) => {
            assert_eq!(ours, metis);
            true
        }
        (Err(_), Err(_)) => false,
        (ours, metis) => panic!("ours {:?}, Metis {:?}", ours.is_ok(), metis.is_ok()),
    }
}

/// `Replay` reaches the digests of Metis's accumulator and accepts and rejects
/// the same records and Manifests.
#[test]
fn replay_equals_metis_accumulator() {
    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let domain = BlockIDDomain(Hash(hash(&v, "BlockDomain")));
    let records = vector_records(&manifest, &v);
    assert!(!records.is_empty());
    let run = |manifest: &Manifest, records: &[Vec<u8>]| run(manifest, domain, records);
    assert!(run(&manifest, &records));

    // A changed record byte, in the header and in the body.
    for at in [0, records[0].len() / 2, records[0].len() - 1] {
        let mut changed = records.clone();
        changed[0][at] ^= 1;
        assert!(!run(&manifest, &changed), "record byte {at}");
    }
    // A missing, a repeated and a truncated record.
    assert!(!run(&manifest, &[]));
    assert!(!run(&manifest, &[records[0].clone(), records[0].clone()]));
    assert!(!run(
        &manifest,
        &[records[0][..records[0].len() - 1].to_vec()]
    ));
    // A Manifest that names another history.
    let with = |change: &dyn Fn(&mut Manifest)| {
        let mut m = manifest.clone();
        change(&mut m);
        m
    };
    for changed in [
        with(&|m| m.replayCommitment = B256::repeat_byte(1)),
        with(&|m| m.authListCommitment = B256::repeat_byte(1)),
        with(&|m| m.parentBlockId = B256::repeat_byte(1)),
        with(&|m| m.lastBlockId = B256::repeat_byte(1)),
        with(&|m| m.networkInstanceId = B256::repeat_byte(1)),
        with(&|m| m.startHeight += 1),
        with(&|m| m.endHeight += 1),
        with(&|m| m.startHeight = 0),
    ] {
        assert!(!run(&changed, &records));
    }
    // Under another BlockID domain the chain and the obligations differ.
    assert!(!self::run(
        &manifest,
        BlockIDDomain(Hash([1; 32])),
        &records
    ));
}

/// The same over six heights with key reveals, where
/// the obligation fold takes several steps of two to sixteen roots. The fold
/// is the `authListCommitment` of Metis's signature journal vector for these
/// heights, and its steps are over the roots Metis's Go node derived.
#[test]
fn replay_chains_obligations_as_metis() {
    let history = recovery_history();
    let journal: serde_json::Value =
        serde_json::from_str(include_str!("data/signature-public-values.json")).unwrap();
    let values = &journal["values"];
    let domain = BlockIDDomain(Hash(hash(
        &serde_json::from_str(include_str!("data/manifest.json")).unwrap(),
        "BlockDomain",
    )));
    let network = B256::from(hash(values, "NetworkInstanceID"));
    let parent = B256::from(hash(values, "ParentBlockID"));
    let (start, end) = (1, history.len() as u64);
    assert_eq!(values["EndHeight"].as_u64(), Some(end));

    let records: Vec<Vec<u8>> = history
        .iter()
        .map(|(record, _)| record.replay_inputs().as_ssz_bytes())
        .collect();
    let mut manifest = Manifest {
        networkInstanceId: network,
        daCodecVersion: 1,
        authListCommitment: B256::ZERO,
        startHeight: start,
        endHeight: end,
        parentBlockId: parent,
        lastBlockId: hash(values, "LastBlockID").into(),
        replayCommitment: B256::ZERO,
        encodedLength: 1,
        blobHashesRoot: B256::ZERO,
    };
    // The fold over the Go roots, from the initial commitment.
    let source = B256::from(history[0].0.open.protocol_profile);
    assert_eq!(source.0, hash(values, "SourceProfileID"));
    let mut auth = initial_auth_list_commitment(network, source, start, end, parent);
    let mut ours = Replay::new(&manifest, domain).unwrap();
    for (height, (record, (_, roots))) in (start..).zip(records.iter().zip(&history)) {
        auth = append_auth_height(auth, height, roots).unwrap();
        ours.push(record).unwrap();
        assert_eq!(ours.auth(), auth, "height {height}");
        assert_eq!(ours.source_profile(), Some(source));
    }
    assert_eq!(auth.0, hash(values, "AuthListCommitment"));
    assert!(history.iter().any(|(_, roots)| roots.len() > 3));
    let digest = ours.digest();
    // Not the Manifest's commitments yet.
    assert!(ours.finish().is_err());
    assert!(!run(&manifest, domain, &records));
    manifest.replayCommitment = digest;
    assert!(!run(&manifest, domain, &records));
    manifest.authListCommitment = auth;
    assert!(run(&manifest, domain, &records));

    // Every record is bound: a changed, dropped, swapped or foreign one.
    for at in 0..records.len() {
        let mut changed = records.clone();
        let middle = changed[at].len() / 2;
        changed[at][middle] ^= 1;
        assert!(!run(&manifest, domain, &changed), "record {at} changed");
        let mut dropped = records.clone();
        dropped.remove(at);
        assert!(!run(&manifest, domain, &dropped), "record {at} dropped");
    }
    let mut swapped = records.clone();
    swapped.swap(2, 3);
    assert!(!run(&manifest, domain, &swapped));
    // A record whose body no longer matches its header's commitment.
    let mut tampered = ReplayRecord::decode_canonical(&history[0].0.as_ssz_bytes()).unwrap();
    tampered.selection.signed_time += 1;
    let mut changed = records.clone();
    changed[0] = tampered.replay_inputs().as_ssz_bytes();
    assert!(!run(&manifest, domain, &changed));
    // The fold names the range: the same records under another end height.
    let mut longer = manifest.clone();
    longer.endHeight += 1;
    let mut replay = Replay::new(&longer, domain).unwrap();
    replay.push(&records[0]).unwrap();
    assert_ne!(
        replay.auth(),
        append_auth_height(
            initial_auth_list_commitment(network, source, start, end, parent),
            start,
            &history[0].1
        )
        .unwrap()
    );
}

/// `is_canonical` is `as_ssz_bytes() == bytes` on every input that decodes:
/// the vector's record, the same record with a long and with no candidate,
/// records with key reveals, and each with a
/// changed byte at every position of its fixed part and around every
/// variable-length field, a changed length, and offsets moved. Changed inputs
/// that decode are canonical encodings of another record, so the negative
/// case is checked against the unchanged record.
#[test]
fn canonical_check_equals_reencoding() {
    use metis_da::replay::is_canonical;
    use metis_protocol::normal::OriginalBytes;

    let v: serde_json::Value = serde_json::from_str(include_str!("data/manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_value(v["Manifest"].clone()).unwrap();
    let vector = vector_records(&manifest, &v).remove(0);
    let record = || ReplayInputs::from_ssz_bytes(&vector).unwrap();
    let mut long = record();
    long.original_input = OriginalBytes::new((0..5000).map(|i| (i * 7) as u8).collect()).unwrap();
    let mut empty = record();
    empty.original_input = OriginalBytes::default();
    // Heights of the recovery history, with key reveals. The largest
    // candidates are cut short to
    // keep the test fast; the encoding around them is the same.
    let history = recovery_history();
    let mut encodings = vec![vector.clone(), long.as_ssz_bytes(), empty.as_ssz_bytes()];
    assert!(history.iter().any(|(_, roots)| roots.len() > 2));
    for (signed, _) in &history[..4] {
        let mut inputs = signed.replay_inputs();
        if inputs.original_input.len() > 100_000 {
            inputs.original_input =
                OriginalBytes::new(inputs.original_input[..3000].to_vec()).unwrap();
        }
        encodings.push(inputs.as_ssz_bytes());
    }

    let mut decoded = 0;
    let mut check = |bytes: &[u8]| {
        if let Ok(mut r) = ReplayInputs::from_ssz_bytes(bytes) {
            let expected = r.as_ssz_bytes() == bytes;
            assert_eq!(is_canonical(&mut r, bytes), expected);
            // The record is left as it was decoded.
            assert_eq!(r.as_ssz_bytes() == bytes, expected);
            decoded += 1;
        }
    };
    for encoded in encodings {
        check(&encoded);
        // The fixed part, then `original_input` and `body`. Change every
        // byte of the fixed part and the bytes around each end.
        let mut r = ReplayInputs::from_ssz_bytes(&encoded).unwrap();
        assert!(is_canonical(&mut r, &encoded));
        let body = encoded.len() - r.body.as_ssz_bytes().len();
        let input = body - r.original_input.len();
        let fixed = input;
        let mut positions: Vec<usize> = (0..fixed).collect();
        for edge in [input, body, encoded.len()] {
            positions.extend(edge.saturating_sub(40)..(edge + 40).min(encoded.len()));
        }
        for at in positions {
            for mask in [0x01, 0x80, 0xff] {
                let mut changed = encoded.clone();
                changed[at] ^= mask;
                check(&changed);
                // Against the unchanged record, any difference outside
                // `original_input` (taken from `bytes` by decoding) is found.
                assert!(
                    (input..body).contains(&at) || !is_canonical(&mut r, &changed),
                    "byte {at}"
                );
            }
        }
        // Bytes added and removed at the end and at each field boundary.
        for at in [input, body, encoded.len()] {
            let mut changed = encoded.clone();
            changed.insert(at, 0);
            check(&changed);
            assert!(!is_canonical(&mut r, &changed));
            let mut changed = encoded.clone();
            changed.remove(at - 1);
            check(&changed);
            assert!(!is_canonical(&mut r, &changed));
        }
        // Each four bytes of the fixed part that may be an offset, moved.
        for at in 0..fixed - 3 {
            let offset = u32::from_le_bytes(encoded[at..at + 4].try_into().unwrap()) as usize;
            if offset < fixed || offset > encoded.len() {
                continue;
            }
            for delta in [-1i32, 1, 4] {
                let mut changed = encoded.clone();
                changed[at..at + 4]
                    .copy_from_slice(&((offset as i32 + delta) as u32).to_le_bytes());
                check(&changed);
            }
        }
    }
    assert!(decoded > 1000, "{decoded} changed records decode");
}
