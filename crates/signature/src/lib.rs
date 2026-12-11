//! Inputs, verification and journal of the Metis signature guest.
//!
//! The records a Batch carries on L1 are unsigned. The DA guest and the range
//! guest each derive, from those records, the ordered list of signature
//! obligations of the Batch and commit its fold, the `authListCommitment`.
//! This program discharges them: for the heights of one Batch it checks
//! every native signature and key-reveal proof of possession with Metis
//! `SignatureBatchVerifier` and commits the 208-byte journal of the Batch
//! (Metis `SignaturePublicValues`):
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 0..32 | `networkInstanceID` |
//! | 32..64 | `sourceProfileID`, the source protocol profile of the records |
//! | 64..96 | `signatureProfileID`, [`SIGNATURE_PROFILE_ID`] |
//! | 96..104 | `startHeight`, big-endian |
//! | 104..112 | `endHeight`, big-endian |
//! | 112..144 | `parentBlockID` |
//! | 144..176 | `lastBlockID` |
//! | 176..208 | `authListCommitment` |
//!
//! Per height, in the order of the obligations, it checks that:
//!
//! - the record is of the journal's network and source profile, at the next
//!   height, and the child of the previous BlockID, from `parentBlockID` on;
//! - the record's Open, Selection and body are the ones its header commits to;
//! - the winning Bid is signed by the supplied sequencer key and the result
//!   by the supplied validator key, under the algorithms the source profile
//!   allows. A key is
//!   bound to its obligation by its KeyID, which the obligation names;
//! - every key-reveal sidecar opens the reveal the candidate commits to, with
//!   the outcome the record claims.
//!
//! and at the end that the last BlockID and the fold of the obligations are
//! the journal's. The journal to prove is an input: a wrong one fails.
//!
//! The program does not know who the validator and the sequencer of a height
//! are. The obligations name the KeyIDs, and the range guest derives the same
//! obligations from the roles the parent state binds; aggregation requires
//! the two folds, and the DA proof's, to be equal.
//!
//! # Pinned configuration
//!
//! The approved signature profile and the BlockID domain are constants of
//! this crate, [`SIGNATURE_PROFILE_ID`] and [`BLOCK_ID_DOMAIN`]. They are
//! compiled into the guest, so the program's key commits to them, and the
//! settlement pins that key (`signatureVkeyCommitment`). Nothing else has to
//! carry or compare them. A journal naming another signature profile is
//! rejected.
use alloy_primitives::{B256, b256};
use anyhow::{Result, anyhow, ensure};
use metis_protocol::{
    BlockIDDomain, Hash, SigningKey,
    key_reveal::KeyRevealSidecar,
    normal::{ReplayInputs, ReplayRecord},
    signature_batch::{SignatureBatchVerifier, SignaturePublicValues},
};
use serde::{Deserialize, Serialize};
use ssz::{Decode, Encode};

pub use metis_protocol::signature_batch::SIGNATURE_PUBLIC_VALUES_BYTES as JOURNAL_BYTES;

/// The signature profile this program is approved as:
/// `keccak256("METIS_SIGNATURE_PROFILE_ZIREN_V1")`. The protocol leaves the
/// value to the approved program. Any change to what the program accepts as a
/// valid signature takes a new tag.
pub const SIGNATURE_PROFILE_ID: B256 =
    b256!("e45f7ae092d6c83da95e1f46a2fd074cf88bdbe26cae9416dc972670d496e952");

/// The BlockID domain of the source profiles: the tag `METIS_BLOCK_ID`,
/// right-padded with zeros (`BlockIDDomain` of Metis `genesis/profile.json`).
pub const BLOCK_ID_DOMAIN: [u8; 32] = *b"METIS_BLOCK_ID\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// The witnesses of one height.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HeightInput {
    /// SSZ `ReplayInputs`: the unsigned record, as the Batch's blobs carry it.
    pub record: Vec<u8>,
    /// SSZ `SigningKey` of the sequencer that signed the winning Bid.
    pub bid_key: Vec<u8>,
    /// SSZ `SigningKey` of the validator that signed the result.
    pub validator_key: Vec<u8>,
    /// The native signatures: the winning Bid's, then the result's.
    pub signatures: Vec<Vec<u8>>,
    /// SSZ `KeyRevealSidecar`s, one per key-reveal obligation of the record,
    /// in candidate order.
    pub reveals: Vec<Vec<u8>>,
}

impl HeightInput {
    /// Host side: the witnesses a signed record holds. `record` is the SSZ
    /// `ReplayRecord` of a height, as a node archives it.
    pub fn from_signed_record(record: &[u8]) -> Result<Self> {
        let signed = ReplayRecord::decode_canonical(record)?;
        let [bid_key, validator_key] = &signed.signer_keys[..] else {
            anyhow::bail!("signed record without its two signer keys");
        };
        Ok(Self {
            record: signed.replay_inputs().as_ssz_bytes(),
            bid_key: bid_key.as_ssz_bytes(),
            validator_key: validator_key.as_ssz_bytes(),
            signatures: signed
                .signatures()
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect(),
            reveals: signed
                .key_reveal_witnesses
                .iter()
                .map(Encode::as_ssz_bytes)
                .collect(),
        })
    }
}

/// The signature guest's input. Nothing in it is trusted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SignatureInput {
    /// The journal to prove, [`JOURNAL_BYTES`] bytes.
    pub journal: Vec<u8>,
    /// One per height of the Batch, from `startHeight` to `endHeight`.
    pub heights: Vec<HeightInput>,
}

/// Check every signature of the Batch and return the journal, which is
/// `input.journal`. Any failed check is an error, so the guest panics and no
/// proof exists.
pub fn verify(input: &SignatureInput) -> Result<[u8; JOURNAL_BYTES]> {
    let expected = SignaturePublicValues::decode(&input.journal)?;
    let mut verifier = SignatureBatchVerifier::new(
        expected,
        SIGNATURE_PROFILE_ID,
        BlockIDDomain(Hash(BLOCK_ID_DOMAIN)),
    )?;
    for height in &input.heights {
        let record = ReplayInputs::from_ssz_bytes(&height.record)
            .map_err(|e| anyhow!("record SSZ: {e:?}"))?;
        let key = |bytes: &[u8]| {
            SigningKey::from_ssz_bytes(bytes).map_err(|e| anyhow!("signing key SSZ: {e:?}"))
        };
        let (bid_key, validator_key) = (key(&height.bid_key)?, key(&height.validator_key)?);
        ensure!(!height.signatures.is_empty(), "height without signatures");
        // The first obligation is the winning Bid's; the others are the
        // validator's.
        let keys: Vec<&SigningKey> = core::iter::once(&bid_key)
            .chain(core::iter::repeat_n(
                &validator_key,
                height.signatures.len() - 1,
            ))
            .collect();
        let signatures: Vec<&[u8]> = height.signatures.iter().map(Vec::as_slice).collect();
        let reveals = height
            .reveals
            .iter()
            .map(|bytes| {
                KeyRevealSidecar::from_ssz_bytes(bytes)
                    .map_err(|e| anyhow!("key reveal sidecar SSZ: {e:?}"))
            })
            .collect::<Result<Vec<_>>>()?;
        verifier.push(&record, &keys, &signatures, &reveals)?;
    }
    Ok(verifier.finish()?.encode())
}
