//! The Metis DA guest: proves that the blobs of one Batch are the blobs its
//! Manifest's `blobHashesRoot` commits to, and that they decode to the
//! unsigned replay inputs the Manifest commits to.
//!
//! The checks are Metis's (`metis-da-blob`, `BatchManifest::bind_replay`); the
//! blob evaluation, the record chain and the KZG batch check are
//! reimplemented here for the zkVM precompiles and tested for equality with
//! Metis's and `kzg-rs`'s:
//!
//! - the Manifest is the canonical encoding of its ten words and has the
//!   development codec version;
//! - there are exactly `N = ceil(encodedLength / 126976)` blobs and as many
//!   versioned hashes, and the position-bound Merkle root of the ordered
//!   hashes is the Manifest's `blobHashesRoot` (`blob_hash_root`, the same
//!   root `publishDA` authenticates transaction blobs against);
//! - every field element starts with a zero byte, and only the last blob is
//!   partly used, with zero padding;
//! - per blob, the challenge `z = HashToField(METIS_KZG_BINDING_V1, network,
//!   settlement instance, BatchID, index, versioned hash, keccak256(blob))`
//!   and the evaluation `y` of the blob polynomial at `z`;
//! - per blob, the KZG commitment is the one its versioned hash commits to
//!   (`0x01 ‖ sha256(commitment)[1..]`), and the KZG proof shows that the
//!   committed polynomial is `y` at `z`. All openings of the Batch are checked
//!   with one batched pairing check (`kzg-rs`'s, computed in [`kzg`]). Since
//!   `z` is derived from the blob itself, this binds the decoded blob to the
//!   versioned hash;
//! - the BatchStream is `LE32(length) ‖ segments` with an exact length, and
//!   the Segments decode exactly (NONE or Zstd), within the Segment and Batch
//!   size limits;
//! - the records are canonical SSZ `ReplayInputs` whose Open, Selection and
//!   body are the ones their header commits to, at consecutive heights from
//!   `startHeight` to `endHeight`, of the Manifest's network and of one
//!   source protocol profile, each the child of the previous BlockID starting
//!   from `parentBlockId` and ending at `lastBlockId`; their accumulator
//!   equals `replayCommitment`, and the fold of their signature obligations
//!   equals `authListCommitment` (see [`replay`]).
//!
//! The records carry no signatures. The signature program checks them against
//! the same `authListCommitment`, and the aggregation guest requires both to
//! agree with the range proofs.
//!
//! The Manifest no longer names the settlement profile or the source protocol
//! profile. The source profile committed here is the one the records carry
//! (`open.protocol_profile`, the same in every record of the Batch); the range
//! guest replays the same records and rejects a profile other than the one its
//! pinned configuration schedules. `blobCount` is committed so that the
//! aggregation guest can require every blob position to be published
//! (`publishedBitmap[BatchID] == 2^N - 1`).
use alloy_primitives::{B256, keccak256};
use alloy_sol_types::{SolType, SolValue, sol};
use anyhow::{Result, anyhow, ensure};
use kzg_rs::{Bytes32, kzg_proof};
#[cfg(feature = "prove")]
use metis_da_blob::manifest::blob_hash_root;
use metis_da_blob::{BLOB_BYTES, Position, decode_segment, manifest::BatchManifest};
use metis_protocol::{BlockIDDomain, Hash, SignaturePolicy, public_key_size};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub mod fr;
pub mod kzg;
pub mod replay;

pub use metis_da_blob::{
    CAPACITY as BLOB_CAPACITY,
    manifest::{BatchManifest as Manifest, MAX_BATCH_BYTES},
};

/// Input of the DA guest. Nothing in it is trusted: every field either is
/// checked here or appears in the public values.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaInput {
    /// `abi.encode(BatchManifest)`, as registered by `publishDA`.
    pub manifest: Vec<u8>,
    /// The versioned hashes of the Batch's blobs, 32 bytes each, concatenated
    /// in blob order. Checked against the Manifest's `blobHashesRoot`.
    pub blob_hashes: Vec<u8>,
    /// Settlement instance ID; part of every blob's KZG challenge. Public.
    pub settlement_instance: [u8; 32],
    /// BlockID domain of the source profile, used to chain BlockIDs. Public.
    pub block_id_domain: [u8; 32],
    /// The Batch's blobs, 131072 bytes each, concatenated in blob order.
    pub blobs: Vec<u8>,
    /// Per blob, in blob order, its 48-byte KZG commitment and then the
    /// 48-byte KZG proof of its evaluation at the blob's challenge `z`.
    pub kzg: Vec<u8>,
}

/// Bytes of one blob's commitment and proof in [`DaInput::kzg`].
pub const KZG_BYTES_PER_BLOB: usize = 96;

sol! {
    /// Public values of the DA guest, committed as `abi.encode(DaPublicValues)`:
    /// thirteen static words.
    #[derive(Debug, PartialEq, Eq)]
    struct DaPublicValues {
        /// Manifest `networkInstanceId`.
        bytes32 network;
        /// Settlement instance the KZG challenges were bound to.
        bytes32 instance;
        /// Source protocol profile of the records (`open.protocol_profile`),
        /// the same in every record of the Batch.
        bytes32 sourceProtocolProfile;
        /// Manifest `daCodecVersion`.
        uint32 daCodecVersion;
        /// BlockID domain the records were chained under.
        bytes32 blockIdDomain;
        /// BatchID, `keccak256(abi.encode(keccak256("METIS_BATCH_V1"), manifest))`.
        bytes32 batch;
        /// First record height.
        uint64 startHeight;
        /// Last record height.
        uint64 endHeight;
        /// BlockID of the parent of the first record.
        bytes32 parentBlockId;
        /// BlockID of the last record.
        bytes32 lastBlockId;
        /// Manifest `replayCommitment`, recomputed from the decoded records.
        bytes32 replay;
        /// Manifest `authListCommitment`, recomputed from the decoded records.
        bytes32 authListCommitment;
        /// Number of blobs of the Batch, `ceil(encodedLength / 126976)`.
        uint32 blobCount;
    }
}

impl DaPublicValues {
    /// The bytes the guest commits.
    pub fn encode(&self) -> Vec<u8> {
        self.abi_encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        <Self as SolType>::abi_decode(bytes).map_err(|e| anyhow!("invalid DA public values: {e}"))
    }
}

/// Development codec version (Metis `metis-da-blob`).
const DEVELOPMENT_CODEC_VERSION: u32 = 1;
/// Bytes of the BatchStream length prefix (Metis `metis-da-blob`).
const STREAM_EXTENT_BYTES: usize = 4;
/// Bytes of the count that starts the public key dictionary.
const DICTIONARY_COUNT_BYTES: usize = 4;
/// Bytes of a dictionary entry before its key: `(algorithm u16, KeyID, length u32)`.
const DICTIONARY_ENTRY_HEADER_BYTES: usize = 2 + 32 + 4;
/// Segment raw byte limit (Metis `metis-da-blob`).
const MAX_SEGMENT_BYTES: usize = 4 << 20;
/// Bytes of the Segment header `(codec u16, count u32, raw u64, encoded u64)`.
const SEGMENT_HEADER_BYTES: usize = 22;

/// Runs every DA check and returns the public values. Fails, so the guest
/// panics and no proof exists, if any check fails.
///
/// This is Metis `BatchManifest::bind_replay` with the blob binding of
/// [`bind`]; `tests/equivalence.rs` checks both against Metis.
pub fn verify(input: &DaInput) -> Result<DaPublicValues> {
    let manifest = <BatchManifest as SolType>::abi_decode(&input.manifest)
        .map_err(|e| anyhow!("invalid manifest encoding: {e}"))?;
    ensure!(
        manifest.abi_encode() == input.manifest,
        "noncanonical manifest encoding"
    );
    let (blobs, rest) = input.blobs.as_chunks::<BLOB_BYTES>();
    ensure!(rest.is_empty(), "blob bytes are not whole blobs");
    let (hashes, rest) = input.blob_hashes.as_chunks::<32>();
    ensure!(rest.is_empty(), "blob hash bytes are not whole hashes");
    let hashes: Vec<B256> = hashes.iter().copied().map(B256::from).collect();

    let batch = manifest.id();
    let instance = B256::from(input.settlement_instance);
    ensure!(
        manifest.daCodecVersion == DEVELOPMENT_CODEC_VERSION,
        "unexpected batch or codec"
    );
    // The encoded length is in range, there is one hash per blob position and
    // the ordered hashes have the Manifest's root.
    manifest.verify_blob_hashes(&hashes)?;
    ensure!(blobs.len() == hashes.len(), "invalid carrier length");
    let mut replay = replay::Replay::new(&manifest, BlockIDDomain(Hash(input.block_id_domain)))?;
    let length = usize::try_from(manifest.encodedLength)?;
    let (kzg, rest) = input.kzg.as_chunks::<KZG_BYTES_PER_BLOB>();
    ensure!(
        rest.is_empty() && kzg.len() == blobs.len(),
        "one KZG commitment and proof per blob"
    );

    let domain = fr::Domain::new();
    let mut stream = Vec::with_capacity(length);
    let mut commitments = Vec::with_capacity(blobs.len());
    let mut proofs = Vec::with_capacity(blobs.len());
    let mut points = Vec::with_capacity(blobs.len());
    let mut claims = Vec::with_capacity(blobs.len());
    for (index, ((blob, hash), kzg)) in blobs.iter().zip(&hashes).zip(kzg).enumerate() {
        let (commitment, proof) = kzg.split_at(48);
        ensure!(
            *hash == versioned_hash(commitment),
            "KZG commitment of blob {index} does not match its versioned hash"
        );
        let position = Position {
            network: manifest.networkInstanceId.0,
            settlement: instance.0,
            batch: batch.0,
            index: index.try_into()?,
        };
        let used = (length - stream.len()).min(BLOB_CAPACITY);
        let (point, claim) = bind_into(&position, blob, hash.0, used, &domain, &mut stream)?;
        commitments.push(g1(commitment)?);
        proofs.push(g1(proof)?);
        points.push(scalar(point)?);
        claims.push(scalar(claim)?);
    }
    ensure!(
        kzg::verify_batch(&commitments, &points, &claims, &proofs)?,
        "KZG proofs do not open the blobs' commitments"
    );

    // BatchStream: `LE32(segment stream length) ‖ segment stream ‖ public key dictionary`.
    ensure!(
        (STREAM_EXTENT_BYTES + 1..=MAX_BATCH_BYTES).contains(&stream.len()),
        "invalid Proven Replay stream extent"
    );
    let (extent, rest) = stream.split_at(STREAM_EXTENT_BYTES);
    let (mut segments, dictionary) = rest
        .split_at_checked(u32::from_le_bytes(extent.try_into()?) as usize)
        .ok_or_else(|| anyhow!("invalid segment extent"))?;
    ensure!(
        !segments.is_empty() && dictionary.len() >= DICTIONARY_COUNT_BYTES,
        "invalid dictionary extent"
    );
    // The expanded budget charges the length prefix and the dictionary too.
    let mut budget = MAX_BATCH_BYTES - STREAM_EXTENT_BYTES - dictionary.len();
    let keys = public_keys(dictionary)?;
    // The dictionary entries a NORMAL record's key reveals have named so far.
    let mut seen = BTreeSet::new();
    while !segments.is_empty() {
        let header = segments
            .get(..SEGMENT_HEADER_BYTES)
            .ok_or_else(|| anyhow!("short segment header"))?;
        let encoded = usize::try_from(u64::from_le_bytes(header[14..22].try_into()?))?;
        let size = encoded
            .checked_add(header.len())
            .ok_or_else(|| anyhow!("segment size overflow"))?;
        let (segment, tail) = segments
            .split_at_checked(size)
            .ok_or_else(|| anyhow!("short segment"))?;
        let declared = usize::try_from(u64::from_le_bytes(header[6..14].try_into()?))?;
        ensure!(declared <= budget, "batch raw byte budget exceeded");
        let raw = decode_segment(segment, MAX_SEGMENT_BYTES)?;
        budget -= raw.len();
        // decode_segment has already checked every record extent and the count.
        let mut records = raw.as_slice();
        while !records.is_empty() {
            let len = u32::from_le_bytes(records[..4].try_into()?) as usize;
            let (bytes, rest) = records[4..].split_at(len);
            let record = replay.push(bytes)?;
            if record.header.kind == 1 {
                let policy = SignaturePolicy::for_profile(record.open.protocol_profile)?;
                for (expected, id) in record.normal_reveal_keys()? {
                    let &(algorithm, key) = keys
                        .get(&id)
                        .ok_or_else(|| anyhow!("missing public key dictionary entry"))?;
                    ensure!(algorithm == expected, "dictionary algorithm differs");
                    ensure!(policy.allows(algorithm), "algorithm outside source profile");
                    if seen.insert(id) {
                        ensure!(
                            policy.validate_public_key(record.open.instance, algorithm, id, key),
                            "invalid dictionary public key"
                        );
                    }
                }
            }
            records = rest;
        }
        segments = tail;
    }
    ensure!(seen.len() == keys.len(), "unreferenced dictionary entry");
    let source_profile = replay
        .source_profile()
        .ok_or_else(|| anyhow!("batch without records"))?;
    replay.finish()?;

    Ok(DaPublicValues {
        network: manifest.networkInstanceId,
        instance,
        sourceProtocolProfile: source_profile,
        daCodecVersion: manifest.daCodecVersion,
        blockIdDomain: B256::from(input.block_id_domain),
        batch,
        startHeight: manifest.startHeight,
        endHeight: manifest.endHeight,
        parentBlockId: manifest.parentBlockId,
        lastBlockId: manifest.lastBlockId,
        replay: manifest.replayCommitment,
        authListCommitment: manifest.authListCommitment,
        blobCount: u32::try_from(blobs.len())?,
    })
}

/// Algorithm and bytes of the public keys of a Batch stream, by KeyID.
type PublicKeys<'a> = BTreeMap<[u8; 32], (u16, &'a [u8])>;

/// The public key dictionary that follows the segments of a Batch stream:
/// `LE32(count)`, then per key `LE16(algorithm) ‖ KeyID ‖ LE32(length) ‖ key`,
/// in strictly ascending KeyID order with nothing after the last. The keys
/// are indexed by KeyID. Metis `visit_proven_stream`, its dictionary part.
fn public_keys(dictionary: &[u8]) -> Result<PublicKeys<'_>> {
    let count = u32::from_le_bytes(dictionary[..DICTIONARY_COUNT_BYTES].try_into()?) as usize;
    let mut rest = &dictionary[DICTIONARY_COUNT_BYTES..];
    ensure!(
        count <= rest.len() / DICTIONARY_ENTRY_HEADER_BYTES,
        "invalid dictionary count"
    );
    let mut keys = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let (header, tail) = rest
            .split_at_checked(DICTIONARY_ENTRY_HEADER_BYTES)
            .ok_or_else(|| anyhow!("short dictionary entry"))?;
        let algorithm = u16::from_le_bytes(header[..2].try_into()?);
        let id: [u8; 32] = header[2..34].try_into()?;
        let len = u32::from_le_bytes(header[34..].try_into()?) as usize;
        ensure!(
            public_key_size(algorithm) == Some(len) && previous.is_none_or(|p| p < id),
            "invalid dictionary entry"
        );
        let (key, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| anyhow!("short dictionary public key"))?;
        keys.insert(id, (algorithm, key));
        previous = Some(id);
        rest = tail;
    }
    ensure!(rest.is_empty(), "trailing dictionary bytes");
    Ok(keys)
}

/// EIP-4844 versioned hash of a KZG commitment: `0x01 ‖ sha256(commitment)[1..]`.
pub fn versioned_hash(commitment: &[u8]) -> B256 {
    let mut hash: [u8; 32] = Sha256::digest(commitment).into();
    hash[0] = 1;
    hash.into()
}

/// A compressed G1 point, on the curve and in the prime-order subgroup.
fn g1(bytes: &[u8]) -> Result<kzg::G1> {
    bytes
        .try_into()
        .ok()
        .and_then(kzg::G1::from_compressed)
        .ok_or_else(|| anyhow!("invalid G1 point"))
}

/// A canonical big-endian scalar.
fn scalar(bytes: [u8; 32]) -> Result<bls12_381::Scalar> {
    kzg_proof::safe_scalar_affine_from_bytes(
        &Bytes32::from_slice(&bytes).map_err(|e| anyhow!("invalid scalar bytes: {e:?}"))?,
    )
    .map_err(|e| anyhow!("invalid scalar: {e:?}"))
}

/// Host side: [`DaInput::kzg`] for a Batch, computed with `c-kzg` from the
/// blobs and the challenges [`bind`] derives. Also checks that `c-kzg`'s
/// evaluation equals [`bind`]'s and that the blobs' versioned hashes have the
/// Manifest's `blobHashesRoot`. [`blob_hashes`] gives [`DaInput::blob_hashes`]
/// from the result.
#[cfg(feature = "prove")]
pub fn kzg_witness(
    manifest: &[u8],
    settlement_instance: [u8; 32],
    blobs: &[u8],
) -> Result<Vec<u8>> {
    let manifest = <BatchManifest as SolType>::abi_decode(manifest)
        .map_err(|e| anyhow!("invalid manifest encoding: {e}"))?;
    let (blobs, rest) = blobs.as_chunks::<BLOB_BYTES>();
    ensure!(rest.is_empty(), "blob bytes are not whole blobs");
    let settings = c_kzg::ethereum_kzg_settings(0);
    let domain = fr::Domain::new();
    let length = usize::try_from(manifest.encodedLength)?;
    let batch = manifest.id();
    let mut out = Vec::with_capacity(blobs.len() * KZG_BYTES_PER_BLOB);
    let mut hashes = Vec::with_capacity(blobs.len());
    for (index, blob) in blobs.iter().enumerate() {
        let carrier = c_kzg::Blob::from_bytes(blob)?;
        let commitment = settings.blob_to_kzg_commitment(&carrier)?;
        let hash = versioned_hash(commitment.as_slice());
        let position = Position {
            network: manifest.networkInstanceId.0,
            settlement: settlement_instance,
            batch: batch.0,
            index: index.try_into()?,
        };
        let used = length
            .saturating_sub(index * BLOB_CAPACITY)
            .min(BLOB_CAPACITY);
        let bound = bind(&position, blob, hash.0, used, &domain)?;
        let (proof, y) = settings.compute_kzg_proof(&carrier, &c_kzg::Bytes32::new(bound.point))?;
        ensure!(
            *y == bound.claim,
            "c-kzg evaluation of blob {index} differs"
        );
        out.extend_from_slice(commitment.as_slice());
        out.extend_from_slice(proof.as_slice());
        hashes.push(hash);
    }
    ensure!(
        blob_hash_root(&hashes) == manifest.blobHashesRoot,
        "blobs do not match the Manifest's blob hashes root"
    );
    Ok(out)
}

/// Host side: [`DaInput::blob_hashes`] of the blobs whose commitments
/// [`DaInput::kzg`] holds.
pub fn blob_hashes(kzg: &[u8]) -> Vec<u8> {
    kzg.as_chunks::<KZG_BYTES_PER_BLOB>()
        .0
        .iter()
        .flat_map(|opening| versioned_hash(&opening[..48]).0)
        .collect()
}

/// Host side: the Batch of `input` with the transactions of every record's
/// candidate replaced by pseudo-random bytes of the same length, and the
/// Manifest's commitments, the versioned hashes and the KZG commitments and
/// proofs recomputed. For measuring: records of test archives are mostly zero
/// bytes, and [`fr::Domain::evaluate`] skips zero field elements. A candidate
/// that is not a canonical SSZ `Input` is replaced whole. Needs NONE segments,
/// and records without key reveals, whose winning bid commits to the
/// candidate bytes.
#[cfg(feature = "prove")]
pub fn dense_batch(input: &DaInput) -> Result<DaInput> {
    use metis_protocol::normal::{Input, OriginalBytes, ReplayInputs};
    use ssz::{Decode, Encode};

    let mut manifest = <BatchManifest as SolType>::abi_decode(&input.manifest)
        .map_err(|e| anyhow!("invalid manifest encoding: {e}"))?;
    let length = usize::try_from(manifest.encodedLength)?;
    let mut stream: Vec<u8> = input
        .blobs
        .as_chunks::<32>()
        .0
        .iter()
        .flat_map(|element| &element[1..])
        .copied()
        .collect();
    ensure!(
        (STREAM_EXTENT_BYTES..=stream.len()).contains(&length),
        "blobs shorter than the stream"
    );
    stream.truncate(length);

    let mut replay = replay::Replay::new(&manifest, BlockIDDomain(Hash(input.block_id_domain)))?;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut fill = |bytes: &mut [u8]| {
        for byte in bytes {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 56) as u8;
        }
    };
    let mut at = STREAM_EXTENT_BYTES;
    // The public key dictionary follows the segments and is kept as it is.
    let segments_end = at + u32::from_le_bytes(stream[..STREAM_EXTENT_BYTES].try_into()?) as usize;
    ensure!(segments_end <= stream.len(), "invalid segment extent");
    while at < segments_end {
        let header = &stream[at..at + SEGMENT_HEADER_BYTES];
        ensure!(header[..2] == [0, 0], "segment is not NONE-coded");
        let end = at
            + SEGMENT_HEADER_BYTES
            + usize::try_from(u64::from_le_bytes(header[14..22].try_into()?))?;
        at += SEGMENT_HEADER_BYTES;
        while at < end {
            let len = u32::from_le_bytes(stream[at..at + 4].try_into()?) as usize;
            let bytes = &mut stream[at + 4..at + 4 + len];
            let mut record = ReplayInputs::from_ssz_bytes(bytes)
                .map_err(|e| anyhow!("invalid record SSZ: {e:?}"))?;
            let mut candidate = record.original_input.to_vec();
            match Input::from_ssz_bytes(&candidate) {
                Ok(mut parsed) if parsed.as_ssz_bytes() == candidate => {
                    for transaction in parsed.transactions.iter_mut() {
                        let mut random = transaction.to_vec();
                        fill(&mut random);
                        *transaction = OriginalBytes::new(random)
                            .map_err(|e| anyhow!("record transaction: {e:?}"))?;
                    }
                    candidate = parsed.as_ssz_bytes();
                }
                _ => fill(&mut candidate),
            }
            record.original_input =
                OriginalBytes::new(candidate).map_err(|e| anyhow!("record input: {e:?}"))?;
            bytes.copy_from_slice(&record.as_ssz_bytes());
            replay.push(bytes)?;
            at += 4 + len;
        }
    }
    let (digest, auth) = (replay.digest(), replay.auth());
    manifest.replayCommitment = digest;
    manifest.authListCommitment = auth;

    let settings = c_kzg::ethereum_kzg_settings(0);
    let mut blobs = vec![0u8; input.blobs.len()];
    for (element, chunk) in blobs
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip(stream.chunks(31))
    {
        element[1..1 + chunk.len()].copy_from_slice(chunk);
    }
    let mut hashes = Vec::new();
    for blob in blobs.as_chunks::<BLOB_BYTES>().0 {
        let commitment = settings.blob_to_kzg_commitment(&c_kzg::Blob::from_bytes(blob)?)?;
        hashes.push(versioned_hash(commitment.as_slice()));
    }
    manifest.blobHashesRoot = blob_hash_root(&hashes);
    let manifest = manifest.abi_encode();
    let kzg = kzg_witness(&manifest, input.settlement_instance, &blobs)?;
    Ok(DaInput {
        blob_hashes: blob_hashes(&kzg),
        kzg,
        manifest,
        settlement_instance: input.settlement_instance,
        block_id_domain: input.block_id_domain,
        blobs,
    })
}

/// One blob's KZG challenge, evaluation and payload.
pub struct BoundBlob {
    pub point: [u8; 32],
    pub claim: [u8; 32],
    pub payload: Vec<u8>,
}

/// Metis `Position::bind`: the challenge `z` from the binding transcript, the
/// blob polynomial at `z`, and the payload, checking element high bytes and
/// zero padding. Evaluates over a precomputed [`fr::Domain`], with
/// precompile-backed multiplication in the zkVM.
pub fn bind(
    position: &Position,
    blob: &[u8; BLOB_BYTES],
    versioned_hash: [u8; 32],
    used: usize,
    domain: &fr::Domain,
) -> Result<BoundBlob> {
    let mut payload = Vec::new();
    let (point, claim) = bind_into(position, blob, versioned_hash, used, domain, &mut payload)?;
    Ok(BoundBlob {
        point,
        claim,
        payload,
    })
}

/// [`bind`], appending the payload to `payload` and returning `z` and the
/// evaluation.
fn bind_into(
    position: &Position,
    blob: &[u8; BLOB_BYTES],
    versioned_hash: [u8; 32],
    used: usize,
    domain: &fr::Domain,
    payload: &mut Vec<u8>,
) -> Result<([u8; 32], [u8; 32])> {
    ensure!(
        (1..=BLOB_CAPACITY).contains(&used),
        "invalid blob payload length"
    );
    // The transcript, then a counter byte: one `keccak256` call per half of
    // the wide challenge, which the zkVM runs on the precompile.
    let mut transcript = [0; 197];
    transcript[..32].copy_from_slice(keccak256(b"METIS_KZG_BINDING_V1").as_slice());
    transcript[32..64].copy_from_slice(&position.network);
    transcript[64..96].copy_from_slice(&position.settlement);
    transcript[96..128].copy_from_slice(&position.batch);
    transcript[128..132].copy_from_slice(&position.index.to_be_bytes());
    transcript[132..164].copy_from_slice(&versioned_hash);
    transcript[164..196].copy_from_slice(keccak256(blob).as_slice());
    let mut wide = [0; 64];
    for (counter, half) in wide.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        transcript[196] = counter as u8;
        *half = keccak256(transcript).0;
    }
    let point = fr::Fr::from_be_bytes_wide(&wide);

    // Elements that are all payload, then at most one that is partly payload,
    // then padding.
    let elements = blob.as_chunks::<32>().0;
    let (full, rest) = elements.split_at(used / 31);
    payload.reserve(used);
    for element in full {
        ensure!(element[0] == 0, "invalid blob element or padding");
        payload.extend_from_slice(&element[1..]);
    }
    let left = used % 31;
    for (i, element) in rest.iter().enumerate() {
        let n = if i == 0 { left } else { 0 };
        // Zero from byte 1 + n on, and byte 0; compared a word at a time.
        let mut padding = *element;
        padding[1..1 + n].fill(0);
        let any = padding
            .as_chunks::<4>()
            .0
            .iter()
            .fold(0, |any, word| any | u32::from_ne_bytes(*word));
        ensure!(any == 0, "invalid blob element or padding");
        payload.extend_from_slice(&element[1..1 + n]);
    }
    Ok((
        point.to_be_bytes(),
        domain.evaluate_elements(elements, point).to_be_bytes(),
    ))
}
