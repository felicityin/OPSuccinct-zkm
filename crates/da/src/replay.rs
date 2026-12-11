//! The record chain of a Batch: its replay commitment, its BlockID chain and
//! the commitment to its signature obligations.
//!
//! This is Metis's `ReplayAccumulator` (`metis-da-blob`) over the unsigned
//! `ReplayInputs` a Batch carries, with two differences in how it is computed:
//!
//! - each record is hashed with a single `keccak256` call. In the Ziren zkVM
//!   that call runs on the keccak precompile, while the incremental hasher
//!   Metis uses runs in software, at about 250 cycles per record byte;
//! - the canonical encoding check does not encode the record's candidate
//!   bytes again (see [`is_canonical`]).
//!
//! The checks and the three results are the same; `tests/equivalence.rs`
//! compares them with Metis's accumulator record by record.
//!
//! The obligations of a record are the roots Metis's
//! `ReplayInputs::auth_roots` derives from it: the winning Bid, the recovery
//! notice if there is one, the result, and the key-reveal proofs of
//! possession. Their fold starts at
//! `initial_auth_list_commitment(network, sourceProfile, start, end, parent)`
//! and takes one `append_auth_height` step per record. The range guest folds
//! the roots its replay derives the same way, and the signature program
//! proves the signatures behind the same fold.

use alloy_primitives::{B256, keccak256};
use anyhow::{Result, anyhow, ensure};
use metis_da_blob::manifest::BatchManifest;
use metis_protocol::{
    BlockIDDomain, Hash, HeaderRoot, derive_block_id,
    normal::{MAX_RECORD_BYTES, Open, ReplayBid, ReplayInputs, Selection},
    signature_batch::{append_auth_height, initial_auth_list_commitment},
};
use ssz::{BYTES_PER_LENGTH_OFFSET, Decode, Encode};
use tree_hash::TreeHash;

/// Bytes hashed before a record: its domain, height and length.
const RECORD_PREFIX_BYTES: usize = 32 + 8 + 4;

/// Whether `bytes`, which decoded to `record`, is the SSZ encoding of
/// `record`: `record.as_ssz_bytes() == bytes`, without encoding
/// `original_input`, which is nearly all of a record and which the derived
/// encoder appends one byte per call.
///
/// A record is a container of the fixed-size `open`, `winner` and
/// `selection`, the offsets of the variable-size `original_input` and `body`,
/// and the fixed-size `header`; the bytes of `original_input` and then of
/// `body` follow that fixed part. This encodes the record with an empty
/// `original_input` and compares everything but the candidate bytes with
/// `bytes`: the fixed part, where only the offset of `body` differs, by the
/// length of the candidate, and the bytes of `body`.
///
/// `original_input` itself needs no comparison. When the fixed parts agree,
/// the offsets in `bytes` are the encoding's, so the decoder took
/// `original_input` from the very range the encoding puts it in, and a byte
/// list decodes from and encodes to its bytes unchanged.
///
/// `record` is restored before returning. If the record does not have the
/// layout above, the whole encoding is compared.
pub fn is_canonical(record: &mut ReplayInputs, bytes: &[u8]) -> bool {
    let input = core::mem::take(&mut record.original_input);
    let canonical = canonical_around(record, input.len(), bytes);
    record.original_input = input;
    canonical.unwrap_or_else(|| record.as_ssz_bytes() == bytes)
}

/// [`is_canonical`] for `record` with its `original_input`, of `input` bytes,
/// taken out. `None` if the record's layout is not the expected one.
fn canonical_around(record: &ReplayInputs, input: usize, bytes: &[u8]) -> Option<bool> {
    if !(<Open as Encode>::is_ssz_fixed_len()
        && <ReplayBid as Encode>::is_ssz_fixed_len()
        && <Selection as Encode>::is_ssz_fixed_len())
    {
        return None;
    }
    // Where the two offsets are in the fixed part.
    let at = <Open as Encode>::ssz_fixed_len()
        + <ReplayBid as Encode>::ssz_fixed_len()
        + <Selection as Encode>::ssz_fixed_len();
    let body_at = at + BYTES_PER_LENGTH_OFFSET;
    let after = body_at + BYTES_PER_LENGTH_OFFSET;
    let empty = record.as_ssz_bytes();
    let offset = |encoded: &[u8], at: usize| -> Option<usize> {
        let word = encoded.get(at..at + BYTES_PER_LENGTH_OFFSET)?;
        Some(u32::from_le_bytes(word.try_into().ok()?) as usize)
    };
    // With no candidate bytes both offsets are the length of the fixed part.
    let fixed = offset(&empty, at)?;
    if offset(&empty, body_at)? != fixed || fixed < after || fixed > empty.len() {
        return None;
    }
    let Some(body) = fixed.checked_add(input) else {
        return Some(false);
    };
    Some(
        bytes.len() == empty.len() + input
            && bytes[..body_at] == empty[..body_at]
            && offset(bytes, body_at) == Some(body)
            && bytes[after..fixed] == empty[after..fixed]
            && bytes[body..] == empty[fixed..],
    )
}

/// Accumulates the records of one Batch in order, checking each against the
/// Manifest and the record before it.
pub struct Replay<'a> {
    manifest: &'a BatchManifest,
    domain: BlockIDDomain,
    digest: B256,
    parent: B256,
    /// Fold of the signature obligations; set from the first record on.
    auth: B256,
    count: u64,
    /// Source protocol profile and execution profile of the records so far.
    profiles: Option<([u8; 32], [u8; 32])>,
    step_domain: B256,
    /// The record preimage, reused across records; starts with the record domain.
    preimage: Vec<u8>,
}

impl<'a> Replay<'a> {
    pub fn new(manifest: &'a BatchManifest, domain: BlockIDDomain) -> Result<Self> {
        ensure!(
            manifest.startHeight > 0 && manifest.endHeight >= manifest.startHeight,
            "invalid batch range"
        );
        let mut initial = Vec::with_capacity(32 * 3 + 8 * 2);
        initial.extend_from_slice(keccak256(b"METIS_REPLAY_INIT_V1").as_slice());
        initial.extend_from_slice(manifest.networkInstanceId.as_slice());
        initial.extend_from_slice(&manifest.startHeight.to_be_bytes());
        initial.extend_from_slice(&manifest.endHeight.to_be_bytes());
        initial.extend_from_slice(manifest.parentBlockId.as_slice());
        Ok(Self {
            manifest,
            domain,
            digest: keccak256(&initial),
            parent: manifest.parentBlockId,
            auth: B256::ZERO,
            count: 0,
            profiles: None,
            step_domain: keccak256(b"METIS_REPLAY_STEP_V1"),
            preimage: keccak256(b"METIS_REPLAY_RECORD_V1").to_vec(),
        })
    }

    /// Checks one record's encoding, commitments, height, profiles and
    /// parent, then adds it and returns it decoded. `bytes` is the SSZ
    /// `ReplayInputs` of the record.
    pub fn push(&mut self, bytes: &[u8]) -> Result<ReplayInputs> {
        ensure!(
            bytes.len() <= MAX_RECORD_BYTES,
            "replay inputs exceed record size limit"
        );
        let len = u32::try_from(bytes.len())?;
        let mut r = ReplayInputs::from_ssz_bytes(bytes)
            .map_err(|e| anyhow!("invalid replay inputs: {e:?}"))?;
        ensure!(is_canonical(&mut r, bytes), "noncanonical replay inputs");
        r.verify_body_commitments()?;
        let h = &r.header;
        let height = self
            .manifest
            .startHeight
            .checked_add(self.count)
            .ok_or_else(|| anyhow!("height overflow"))?;
        ensure!(
            height <= self.manifest.endHeight
                && h.height == height
                && h.network_id == self.manifest.networkInstanceId.0
                && h.parent_id == self.parent.0,
            "record outside manifest history"
        );
        let profiles = (r.open.protocol_profile, r.open.execution_profile);
        ensure!(
            self.profiles.is_none_or(|p| p == profiles)
                && r.open.height == height
                && r.open.instance == h.network_id
                && r.open.parent.block_id == h.parent_id,
            "record context differs from batch profile or header"
        );

        self.preimage.truncate(32);
        self.preimage
            .reserve(RECORD_PREFIX_BYTES - 32 + bytes.len());
        self.preimage.extend_from_slice(&height.to_be_bytes());
        self.preimage.extend_from_slice(&len.to_be_bytes());
        self.preimage.extend_from_slice(bytes);
        let record = keccak256(&self.preimage);

        let mut step = [0; 96];
        step[..32].copy_from_slice(self.step_domain.as_slice());
        step[32..64].copy_from_slice(self.digest.as_slice());
        step[64..].copy_from_slice(record.as_slice());

        // The obligations fold starts at the first record, whose source
        // profile it names.
        let roots = r.auth_roots(self.domain)?;
        let before = if self.profiles.is_some() {
            self.auth
        } else {
            initial_auth_list_commitment(
                self.manifest.networkInstanceId,
                r.open.protocol_profile.into(),
                self.manifest.startHeight,
                self.manifest.endHeight,
                self.manifest.parentBlockId,
            )
        };
        self.auth = append_auth_height(before, height, &roots)?;
        self.digest = keccak256(step);
        self.profiles = Some(profiles);
        self.parent = B256::from(
            derive_block_id(HeaderRoot(Hash(h.tree_hash_root().0)), self.domain)
                .0
                .0,
        );
        self.count += 1;
        Ok(r)
    }

    /// The replay commitment so far.
    pub fn digest(&self) -> B256 {
        self.digest
    }

    /// The fold of the signature obligations so far; zero before the first record.
    pub fn auth(&self) -> B256 {
        self.auth
    }

    /// The source protocol profile of the records so far, `None` before the first.
    pub fn source_profile(&self) -> Option<B256> {
        self.profiles.map(|(protocol, _)| protocol.into())
    }

    /// Checks that the records are exactly the Manifest's: their count, the
    /// last BlockID, the obligations fold and the replay commitment.
    pub fn finish(self) -> Result<B256> {
        ensure!(
            self.count == self.manifest.endHeight - self.manifest.startHeight + 1
                && self.parent == self.manifest.lastBlockId
                && self.auth == self.manifest.authListCommitment
                && self.digest == self.manifest.replayCommitment,
            "batch replay commitment or terminal identity mismatch"
        );
        Ok(self.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The layout [`is_canonical`] relies on is the records' layout: the
    /// comparison around the candidate bytes applies, and decides as the
    /// whole encoding does.
    #[test]
    fn canonical_check_knows_the_record_layout() {
        let signed = metis_protocol::normal::ReplayRecord::decode_canonical(include_bytes!(
            "../tests/data/normal.ssz"
        ))
        .unwrap();
        let mut record = signed.replay_inputs();
        let bytes = record.as_ssz_bytes();
        let input = core::mem::take(&mut record.original_input);
        assert!(!input.is_empty());
        assert_eq!(canonical_around(&record, input.len(), &bytes), Some(true));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(canonical_around(&record, input.len(), &longer), Some(false));
    }
}
