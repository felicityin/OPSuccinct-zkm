//! The main loop: Postgres holds every
//! request, and each iteration derives from L1 what is still missing.
//!
//! 1. Index new L1 events (Batches, publications, checkpoints).
//! 2. Read the Accepted cursor; cancel requests it has settled.
//! 3. Plan the frontier: contiguous registered Batches from the cursor whose
//!    blob positions are all published, at most the settlement cap.
//! 4. Ask for a DA proof and a signature proof per frontier Batch, and range
//!    proofs over its heights.
//! 5. When enough leading Batches are proven, ask for an aggregation proof.
//! 6. Start queued requests while proving slots are free.
//! 7. Submit a finished aggregation with `acceptRange`.
use crate::{
    blobs::Beacon,
    config::Config,
    contracts::{
        IDevelopmentProofFixtures, IL1Settlement, Programs, ProofConfig, StateAnchor,
        check_proof_config, check_submission, settlement_claim,
    },
    db::{Batch, Commitments, Db, Request, RequestMode, RequestStatus, RequestType},
    inputs::{
        self, BatchInfo, BatchProofs, ChildKeys, Proven, Settlement, SignedRecordUnavailable,
    },
    l1::{Indexer, published},
    metis_rpc::{MetisRpc, ReplayConfig},
    proving::{Backend, Elfs, Prover, Sub, onchain_proof},
};
use alloy::{
    network::EthereumWallet,
    providers::{DynProvider, Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
};
use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_sol_types::SolValue;
use anyhow::{Context, Result, bail, ensure};
use metis_aggregation::aggregate;
use metis_range::{RollupConfig, Schedule};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use zkm_sdk::ZKMStdin;

/// `METIS_BLOCK_ID`, right-padded: the BlockID domain Metis derives BlockIDs
/// under (`genesis/profile.json` `BlockIDDomain`, `normal::Header::head`),
/// which the signature program pins.
pub const BLOCK_ID_DOMAIN: B256 = B256::new(metis_signature::BLOCK_ID_DOMAIN);

/// Everything a proving task needs; shared by all tasks.
struct Shared {
    config: Config,
    db: Db,
    rpc: MetisRpc,
    beacon: Beacon,
    replay_config: ReplayConfig,
    rollup: RollupConfig,
    settlement: Settlement,
    prover: Arc<Prover>,
    l1: DynProvider,
    settlement_address: Address,
    registry: Address,
    /// `L1Settlement.rangeVerifier()`: the Ziren verifier, or in mock mode
    /// Metis's development fixtures.
    verifier: Address,
    commitments: Commitments,
}

pub struct Service {
    ctx: Arc<Shared>,
    indexer: Indexer,
    sender: DynProvider,
    pinner: Option<DynProvider>,
    commitments: Commitments,
    mode: RequestMode,
    tasks: HashMap<i64, JoinHandle<Result<()>>>,
}

/// The keys and configuration hash requests are made under.
fn commitments(prover: &Prover, rollup: &RollupConfig) -> Commitments {
    Commitments {
        da_vkey: metis_aggregation::vkey_commitment(&prover.da.vkey_words()),
        signature_vkey: metis_aggregation::vkey_commitment(&prover.signature.vkey_words()),
        range_vkey: metis_aggregation::vkey_commitment(&prover.range.vkey_words()),
        aggregation_vkey: prover.aggregation.vkey_bytes32(),
        rollup_config_hash: rollup.hash(),
    }
}

impl From<&Commitments> for Programs {
    fn from(c: &Commitments) -> Self {
        Self {
            aggregation_vkey: c.aggregation_vkey,
            range_vkey: c.range_vkey,
            da_vkey: c.da_vkey,
            signature_vkey: c.signature_vkey,
            rollup_config_hash: c.rollup_config_hash,
        }
    }
}

/// The proof configuration the settlement accepts under `name`, zero values
/// if none, and the L1 timestamp from which it stops accepting it, zero for
/// no retirement time.
pub async fn proof_config(
    l1: &DynProvider,
    settlement: Address,
    name: B256,
) -> Result<(ProofConfig, u64)> {
    let contract = IL1Settlement::new(settlement, l1);
    let read = async {
        anyhow::Ok((
            contract.proofConfigs(name).call().await?,
            contract.proofConfigRetiresAt(name).call().await?,
        ))
    };
    read.await
        .with_context(|| format!("reading proof configuration {name} of settlement {settlement}"))
}

impl Service {
    pub async fn new(config: Config) -> Result<Self> {
        let network = crate::proving::Network {
            endpoint: config.network_endpoint.clone(),
            token_file: config.network_token_file.clone(),
            timeout: config
                .network_proof_timeout_secs
                .map(std::time::Duration::from_secs),
        };
        // Before any connection: a network backend that cannot start.
        if config.backend == Backend::Network {
            network.check(config.aggregation_mode)?;
        }
        if config.backend == Backend::Spool {
            anyhow::ensure!(
                config.spool_dir.is_some(),
                "the spool backend needs SPOOL_DIR"
            );
        }
        let l1 = ProviderBuilder::new()
            .connect(&config.l1_rpc)
            .await?
            .erased();
        let chain_id = l1.get_chain_id().await?;
        let contract = IL1Settlement::new(config.settlement_address, &l1);
        let registry = contract.historyRegistry().call().await?;
        let verifier = contract.rangeVerifier().call().await?;
        let outbox_domain = contract.outboxDomain().call().await?;
        let successor = contract.successorOutboxDomain().call().await?;
        let activation = contract.outboxActivationE().call().await?;
        let settlement = Settlement {
            network: contract.network().call().await?,
            instance: contract.settlementInstance().call().await?,
            profile: contract.settlementProfile().call().await?,
            execution_genesis: config.execution_genesis,
            outbox: (outbox_domain != B256::ZERO).then_some(Schedule {
                initial: outbox_domain,
                successor: (activation != 0).then_some((activation, successor)),
            }),
        };
        ensure!(
            config.max_settlement_batches >= 1,
            "MAX_SETTLEMENT_BATCHES must be at least 1"
        );

        let rpc = MetisRpc::new(&config.metis_rpc);
        let replay_config = rpc.replay_config().await?;
        let rollup = inputs::rollup_config(&replay_config, &settlement)?;
        ensure!(
            rollup.instance == settlement.network,
            "Metis node serves another network than the settlement"
        );
        let beacon = Beacon::connect(&config.l1_beacon_rpc).await?;

        let prover = {
            let c = config.clone();
            tokio::task::spawn_blocking(move || {
                Prover::new(
                    c.backend,
                    c.aggregation_mode,
                    &network,
                    c.spool_dir.as_deref(),
                    Elfs {
                        da: &c.da_elf,
                        signature: &c.signature_elf,
                        range: &c.range_elf,
                        aggregation: &c.aggregation_elf,
                    },
                )
            })
            .await??
        };
        let commitments = commitments(&prover, &rollup);
        info!(
            da_vkey = %commitments.da_vkey,
            signature_vkey = %commitments.signature_vkey,
            range_vkey = %commitments.range_vkey,
            aggregation_vkey = %commitments.aggregation_vkey,
            rollup_config_hash = %commitments.rollup_config_hash,
            range_verifier = %verifier,
            proof_config = %config.proof_config_name,
            "programs set up"
        );
        // L1Settlement verifies a proof of the named configuration's
        // aggregation key over that configuration's rollup config hash and
        // three child key commitments, so a proof under any other would be
        // rejected. Mock mode makes no proof: its settlement's verifier is the
        // development fixtures contract, which accepts pinned pairs whatever
        // the configuration holds, as long as the name is accepted.
        let (stored, retires_at) =
            proof_config(&l1, config.settlement_address, config.proof_config_name).await?;
        check_proof_config(
            &(&commitments).into(),
            &stored,
            config.proof_config_name,
            config.backend != Backend::Mock,
        )?;
        if retires_at != 0 {
            warn!(
                proof_config = %config.proof_config_name,
                retires_at,
                "the proof configuration is being replaced: the settlement rejects proofs under it from this L1 timestamp"
            );
        }

        let db = Db::connect(&config.database_url, chain_id, config.settlement_address).await?;
        db.lock().await?;
        let cancelled = db.cancel_interrupted().await?;
        if cancelled > 0 {
            warn!(
                cancelled,
                "requests interrupted by the last shutdown; they will be asked again"
            );
        }

        let signer = |key: &str| -> Result<EthereumWallet> {
            Ok(EthereumWallet::from(key.parse::<PrivateKeySigner>()?))
        };
        let sender = ProviderBuilder::new()
            .wallet(signer(&config.prover_private_key)?)
            .connect(&config.l1_rpc)
            .await?
            .erased();
        let pinner = match (&config.pin_private_key, config.backend) {
            (Some(key), Backend::Mock) => Some(
                ProviderBuilder::new()
                    .wallet(signer(key)?)
                    .connect(&config.l1_rpc)
                    .await?
                    .erased(),
            ),
            (None, Backend::Mock) => {
                bail!("mock mode needs PIN_PRIVATE_KEY for the development verifier")
            }
            _ => None,
        };
        let mode = if config.backend == Backend::Mock {
            RequestMode::Mock
        } else {
            RequestMode::Real
        };

        Ok(Self {
            indexer: Indexer {
                provider: l1.clone(),
                settlement: config.settlement_address,
                registry,
                start_block: config.l1_start_block,
                tag: config.l1_block_tag,
            },
            ctx: Arc::new(Shared {
                settlement_address: config.settlement_address,
                registry,
                verifier,
                commitments,
                config,
                db,
                rpc,
                beacon,
                replay_config,
                rollup,
                settlement,
                prover: Arc::new(prover),
                l1,
            }),
            sender,
            pinner,
            commitments,
            mode,
            tasks: HashMap::new(),
        })
    }

    pub async fn run(&mut self) -> Result<()> {
        loop {
            if let Err(e) = self.iteration().await {
                error!("loop iteration failed: {e:#}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            tokio::time::sleep(Duration::from_secs(self.ctx.config.loop_interval)).await;
        }
    }

    async fn iteration(&mut self) -> Result<()> {
        let ctx = self.ctx.clone();
        let l1_head = self.indexer.sync(&ctx.db).await?;
        let contract = IL1Settlement::new(ctx.settlement_address, &ctx.l1);
        let anchor = contract.currentAnchor().call().await?;
        let accepted = anchor.consensusHeight;
        let cancelled = ctx.db.cancel_settled(accepted).await?;
        if cancelled > 0 {
            info!(cancelled, accepted, "requests settled elsewhere cancelled");
        }
        self.reap().await?;

        let frontier = self.frontier(&anchor).await?;
        info!(l1_head, accepted, frontier = frontier.len(), "loop");
        self.ask_batch_proofs(&frontier).await?;
        self.ask_aggregation(&anchor, &frontier).await?;
        self.start_queued().await?;
        self.relay(&anchor).await?;
        ctx.db.refresh_lock().await?;
        Ok(())
    }

    /// Contiguous registered Batches from the Accepted cursor whose blob
    /// positions are all published: `publishedBitmap[batchID]` is
    /// `(1 << blobs) - 1` in the L1 block scanned up to.
    ///
    /// Several Batches can be registered at one height on one parent. One
    /// that was refused `MAX_ATTEMPTS` times because of what it published
    /// ([`BatchRejected`]) is passed over for the next of them, so that
    /// another publication of the same heights can be settled. A failure of
    /// any other cause does not pass a Batch over.
    async fn frontier(&self, anchor: &StateAnchor) -> Result<Vec<Batch>> {
        let mut out = Vec::new();
        let mut start = anchor.consensusHeight + 1;
        let mut parent = anchor.consensusBlockID;
        while out.len() < self.ctx.config.max_settlement_batches {
            let mut next = None;
            for b in self.ctx.db.batches_at(start, parent).await? {
                let id = B256::from_slice(&b.batch_id);
                if self.ctx.db.batch_rejections(id).await? >= self.ctx.config.max_attempts {
                    warn!(batch = %id, start, "the Batch was rejected too often; passing it over");
                    continue;
                }
                let pubs = self.ctx.db.publications(id).await?;
                match published(b.blob_count as u32, &pubs) {
                    Ok(Some(_)) => {
                        next = Some(b);
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => warn!(batch = %id, "publications unusable: {e:#}"),
                }
            }
            let Some(b) = next else { break };
            start = b.end_height as u64 + 1;
            parent = B256::from_slice(&b.last_block_id);
            out.push(b);
        }
        Ok(out)
    }

    fn state_ranges(&self, b: &Batch) -> Vec<(u64, u64)> {
        state_ranges(
            b.start_height as u64,
            b.end_height as u64,
            self.ctx.config.state_proof_heights,
        )
    }

    async fn ask(
        &self,
        t: RequestType,
        start: u64,
        end: u64,
        batches: &[B256],
        checkpoint: Option<B256>,
    ) -> Result<()> {
        let db = &self.ctx.db;
        if db.failures(t, start, end, batches, checkpoint).await? >= self.ctx.config.max_attempts {
            warn!(?t, start, end, "request failed too often; not retrying");
            return Ok(());
        }
        db.insert_request(
            t,
            self.mode,
            start,
            end,
            batches,
            checkpoint,
            &self.commitments,
        )
        .await?;
        info!(?t, start, end, "request added");
        Ok(())
    }

    async fn ask_batch_proofs(&self, frontier: &[Batch]) -> Result<()> {
        let Some(first) = frontier.first() else {
            return Ok(());
        };
        let after = first.start_height as u64 - 1;
        let db = &self.ctx.db;
        let live = |t| db.live_requests(t, after, &self.commitments);
        let da = live(RequestType::Da).await?;
        let signature = live(RequestType::Signature).await?;
        let state = live(RequestType::State).await?;
        for b in frontier {
            let id = B256::from_slice(&b.batch_id);
            let ids = [id];
            let (start, end) = (b.start_height as u64, b.end_height as u64);
            // One DA proof and one signature proof per Batch.
            for (t, have) in [(RequestType::Da, &da), (RequestType::Signature, &signature)] {
                if !have.iter().any(|r| r.batch_ids() == ids) {
                    self.ask(t, start, end, &ids, None).await?;
                }
            }
            for (s, e) in self.state_ranges(b) {
                let have = state.iter().any(|r| {
                    r.batch_ids() == ids && r.start_height as u64 == s && r.end_height as u64 == e
                });
                if !have {
                    self.ask(RequestType::State, s, e, &ids, None).await?;
                }
            }
        }
        Ok(())
    }

    /// The leading frontier Batches whose DA, signature and range proofs are
    /// complete, each with the source protocol profile its DA proof commits,
    /// and when the first of them was asked for.
    async fn proven_prefix(
        &self,
        frontier: &[Batch],
    ) -> Result<(Vec<(Batch, B256)>, Option<chrono::NaiveDateTime>)> {
        let Some(first) = frontier.first() else {
            return Ok((vec![], None));
        };
        let after = first.start_height as u64 - 1;
        let db = &self.ctx.db;
        let done = |r: &Request| r.status == RequestStatus::Complete;
        let live = |t| db.live_requests(t, after, &self.commitments);
        let da = live(RequestType::Da).await?;
        let signature = live(RequestType::Signature).await?;
        let state = live(RequestType::State).await?;
        let mut out = Vec::new();
        let mut oldest = None;
        for b in frontier {
            let ids = [B256::from_slice(&b.batch_id)];
            let Some(d) = da.iter().find(|r| r.batch_ids() == ids && done(r)) else {
                break;
            };
            if !signature.iter().any(|r| r.batch_ids() == ids && done(r)) {
                break;
            }
            let complete = self.state_ranges(b).iter().all(|(s, e)| {
                state.iter().any(|r| {
                    r.batch_ids() == ids
                        && r.start_height as u64 == *s
                        && r.end_height as u64 == *e
                        && done(r)
                })
            });
            if !complete {
                break;
            }
            let values = metis_da::DaPublicValues::decode(
                d.public_values
                    .as_deref()
                    .context("DA proof without public values")?,
            )?;
            oldest = oldest.or(Some(d.created_at));
            out.push((b.clone(), values.sourceProtocolProfile));
        }
        Ok((out, oldest))
    }

    async fn ask_aggregation(&self, anchor: &StateAnchor, frontier: &[Batch]) -> Result<()> {
        let start = anchor.consensusHeight + 1;
        let db = &self.ctx.db;
        let live = db
            .live_requests(RequestType::Aggregation, start - 1, &self.commitments)
            .await?;
        if live.iter().any(|r| r.start_height as u64 == start) {
            return Ok(());
        }
        let (proven, oldest) = self.proven_prefix(frontier).await?;
        // One settlement holds Batches of one source protocol profile only;
        // the aggregation guest rejects any other. The Manifest does not
        // name the profile: it is the one a Batch's DA proof commits.
        let profiles: Vec<B256> = proven.iter().map(|(_, profile)| *profile).collect();
        let group = &proven[..same_source_prefix(&profiles)];
        if group.is_empty() {
            return Ok(());
        }
        // A group that ends at a source profile change cannot grow.
        let closed = group.len() < proven.len();
        let waited = oldest
            .map(|t| (chrono::Utc::now().naive_utc() - t).num_seconds() as u64)
            .unwrap_or_default();
        if !closed
            && group.len() < self.ctx.config.min_settlement_batches
            && waited < self.ctx.config.max_settlement_delay
        {
            return Ok(());
        }
        let ids: Vec<B256> = group
            .iter()
            .map(|(b, _)| B256::from_slice(&b.batch_id))
            .collect();
        let registry = self.indexer.registry;
        let checkpoint = match self.ctx.config.history_checkpoint_id {
            Some(id) => db
                .checkpoint(registry, id)
                .await?
                .with_context(|| format!("HISTORY_CHECKPOINT_ID {id} is not registered"))?,
            None => match db.latest_checkpoint(registry).await? {
                Some(c) => c,
                None => {
                    warn!("no history checkpoint registered yet; waiting");
                    return Ok(());
                }
            },
        };
        // The checkpoint must not be older than any L1 source the range
        // proofs used: the facts are authenticated below its block.
        let state = db
            .live_requests(RequestType::State, start - 1, &self.commitments)
            .await?;
        let mut newest = None;
        for r in state.iter().filter(|r| {
            r.status == RequestStatus::Complete && r.batch_ids().iter().all(|id| ids.contains(id))
        }) {
            let facts = request_facts(r)?;
            newest = newest.max(crate::history::newest_slot(
                facts.iter().map(Vec::as_slice),
            )?);
        }
        if newest.is_some_and(|slot| slot > checkpoint.slot) {
            warn!(
                checkpoint = %checkpoint.id,
                slot = checkpoint.slot,
                newest,
                "history checkpoint is older than the newest L1 source; waiting for a later one"
            );
            return Ok(());
        }
        // Nor older than the publication that set the last bit of a Batch's
        // bitmap: the proof reads the bitmaps in the state the checkpoint
        // proves. From Gloas on that is the block below the checkpoint's.
        let authority =
            serde_json::from_str(&self.ctx.rollup.authority).context("authority JSON")?;
        let gloas = metis_range::gloas_slot(&authority)?;
        let mut completed = None;
        for (b, _) in group {
            let pubs = db.publications(B256::from_slice(&b.batch_id)).await?;
            let done = published(b.blob_count as u32, &pubs)?
                .context("the Batch is no longer published in full")?;
            let time = pubs[done.completed_by].l1_block_time as u64;
            completed = completed.max(Some(self.ctx.beacon.slot_at(time)));
        }
        if completed.is_some_and(|slot| !state_includes(checkpoint.slot, slot, gloas)) {
            warn!(
                checkpoint = %checkpoint.id,
                slot = checkpoint.slot,
                completed,
                "history checkpoint is older than the last publication; waiting for a later one"
            );
            return Ok(());
        }
        let end = group.last().expect("non-empty").0.end_height as u64;
        self.ask(
            RequestType::Aggregation,
            start,
            end,
            &ids,
            Some(checkpoint.id),
        )
        .await
    }

    /// Collect finished tasks; a task error fails its request.
    async fn reap(&mut self) -> Result<()> {
        let finished: Vec<i64> = self
            .tasks
            .iter()
            .filter(|(_, h)| h.is_finished())
            .map(|(id, _)| *id)
            .collect();
        for id in finished {
            let handle = self.tasks.remove(&id).expect("listed");
            let outcome = match handle.await {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("task panicked: {e}")),
            };
            if let Err(e) = outcome {
                error!(id, "request failed: {e:#}");
                if e.is::<BatchRejected>() {
                    self.ctx.db.reject(id, &format!("{e:#}")).await?;
                } else if e.is::<InputUnavailable>() {
                    self.ctx.db.fail_input(id, &format!("{e:#}")).await?;
                } else {
                    self.ctx.db.fail(id, &format!("{e:#}")).await?;
                }
            }
        }
        Ok(())
    }

    async fn start_queued(&mut self) -> Result<()> {
        while (self.ctx.db.in_progress().await? as usize) < self.ctx.config.max_concurrent_proofs {
            let Some(request) = self.ctx.db.next_unrequested(&self.commitments).await? else {
                break;
            };
            if !self
                .ctx
                .db
                .transition(
                    request.id,
                    RequestStatus::Unrequested,
                    RequestStatus::WitnessGeneration,
                )
                .await?
            {
                continue;
            }
            info!(id = request.id, ?request.req_type, request.start_height, request.end_height, "proving");
            let ctx = self.ctx.clone();
            let id = request.id;
            self.tasks
                .insert(id, tokio::spawn(async move { prove(ctx, request).await }));
        }
        Ok(())
    }

    /// Submit the finished aggregation that starts at the Accepted cursor.
    async fn relay(&self, anchor: &StateAnchor) -> Result<()> {
        let ctx = &self.ctx;
        let start = anchor.consensusHeight + 1;
        let live = ctx
            .db
            .live_requests(RequestType::Aggregation, start - 1, &self.commitments)
            .await?;
        let Some(request) = live
            .into_iter()
            .find(|r| r.start_height as u64 == start && r.status == RequestStatus::Complete)
        else {
            return Ok(());
        };
        let committed = request
            .public_values
            .as_deref()
            .context("aggregation without public values")?;
        let guest = metis_aggregation::SettlementPublicValues::abi_decode(committed)?;
        // The Batches the aggregation covers, in the order it folded their IDs.
        let claim = settlement_claim(&guest, request.batch_ids());
        if StateAnchor::from(guest.parent.clone()) != *anchor {
            warn!(
                id = request.id,
                "aggregation does not start at the current anchor; cancelling"
            );
            ctx.db
                .transition(
                    request.id,
                    RequestStatus::Complete,
                    RequestStatus::Cancelled,
                )
                .await?;
            return Ok(());
        }

        // The bytes the settlement will verify the proof over: its own
        // identity and current anchor, the claim and the named configuration's
        // values.
        let name = ctx.config.proof_config_name;
        let values = IL1Settlement::new(ctx.settlement_address, &ctx.l1)
            .proofPublicValues(name, claim.clone())
            .call()
            .await?;
        let proof = match &self.pinner {
            // Mock: there is no proof. The development verifier accepts
            // pinned pairs only, whatever the configuration holds.
            Some(pinner) => {
                check_submission(committed, &values, false)?;
                let proof = Bytes::from(keccak256(&values).to_vec());
                let fixtures = IDevelopmentProofFixtures::new(ctx.verifier, pinner);
                if !fixtures
                    .verify(values.clone(), proof.clone())
                    .call()
                    .await?
                {
                    let receipt = fixtures
                        .pin(values.clone(), proof.clone())
                        .send()
                        .await?
                        .get_receipt()
                        .await?;
                    ensure!(receipt.status(), "pin reverted");
                }
                proof
            }
            // A real proof verifies only over the bytes the guest committed.
            None => {
                check_submission(committed, &values, true)?;
                Bytes::from(onchain_proof(
                    request
                        .proof
                        .as_deref()
                        .context("aggregation without proof")?,
                )?)
            }
        };
        let contract = IL1Settlement::new(ctx.settlement_address, &self.sender);
        let call = contract.acceptRange(name, claim, proof);
        call.call().await.context("acceptRange would revert")?;
        let receipt = call.send().await?.get_receipt().await?;
        ensure!(
            receipt.status(),
            "acceptRange reverted: {}",
            receipt.transaction_hash
        );
        ctx.db.relayed(request.id, receipt.transaction_hash).await?;
        info!(id = request.id, tx = %receipt.transaction_hash, start, end = request.end_height, "settled");
        Ok(())
    }
}

/// Length of the leading run of `profiles` (the source protocol profiles of
/// Batches in height order) equal to the first: the Batches one settlement
/// can hold, by the boundary the aggregation guest enforces.
pub fn same_source_prefix(profiles: &[B256]) -> usize {
    profiles
        .iter()
        .position(|profile| *profile != profiles[0])
        .unwrap_or(profiles.len())
}

/// Whether the L1 state the checkpoint at slot `checkpoint` proves holds what
/// the block of slot `slot` wrote. Before Gloas a checkpoint proves its own
/// block's execution state; from Gloas on, that of the last block executed
/// before it.
pub fn state_includes(checkpoint: u64, slot: u64, gloas_slot: u64) -> bool {
    if checkpoint >= gloas_slot {
        slot < checkpoint
    } else {
        slot <= checkpoint
    }
}

/// Split heights `start..=end` of a Batch into range proofs of at most `size` heights.
pub fn state_ranges(start: u64, end: u64, size: u64) -> Vec<(u64, u64)> {
    let size = size.max(1);
    let mut out = Vec::new();
    let mut s = start;
    while s <= end {
        let e = s.saturating_add(size - 1).min(end);
        out.push((s, e));
        s = e + 1;
    }
    out
}

/// The encoded History Facts a completed range request stored.
fn request_facts(r: &Request) -> Result<Vec<Vec<u8>>> {
    let facts: Vec<String> = serde_json::from_value(r.facts.clone().unwrap_or_default())?;
    Ok(facts
        .iter()
        .map(alloy_primitives::hex::decode)
        .collect::<Result<Vec<_>, _>>()?)
}

/// Marks an error of building a proof's input: the L1 or Metis node did not
/// serve what the input needs, for example state it has pruned. Such a
/// failure is retried without counting against `MAX_ATTEMPTS`, and the next
/// request may name a later checkpoint.
#[derive(Debug)]
struct InputUnavailable;

impl std::fmt::Display for InputUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("proof input unavailable")
    }
}

impl std::error::Error for InputUnavailable {}

/// Marks a failure that is the Batch's own: what it published on L1 does not
/// pass the check its proof makes. Only two failures are: the Blobs L1 holds
/// for the Batch fail the DA check against its Manifest, and the heights the
/// network signed are not the ones its Manifest names. Both give the same
/// answer when asked again. A failure while proving, a node that did not
/// answer or holds no signed record, and a replay the node's own records
/// fail are not the Batch's and are never marked.
#[derive(Debug)]
struct BatchRejected;

impl std::fmt::Display for BatchRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the Batch is rejected")
    }
}

impl std::error::Error for BatchRejected {}

/// Whether a failure to build an input is retried without being counted.
/// A height the node holds without signatures stays so, and a rejected Batch
/// stays rejected: those failures count, and the request stops being asked
/// after `MAX_ATTEMPTS`.
fn retried_uncounted(e: &anyhow::Error) -> bool {
    e.downcast_ref::<SignedRecordUnavailable>().is_none() && !e.is::<BatchRejected>()
}

/// Build the input of `request`, prove it and store the result.
async fn prove(ctx: Arc<Shared>, request: Request) -> Result<()> {
    let started = std::time::Instant::now();
    let (stdin, facts, subproofs) = input(&ctx, &request).await.map_err(|e| {
        if retried_uncounted(&e) {
            e.context(InputUnavailable)
        } else {
            e
        }
    })?;
    prove_input(ctx, request, started, stdin, facts, subproofs).await
}

async fn input(ctx: &Shared, request: &Request) -> Result<Input> {
    Ok(match request.req_type {
        RequestType::Da => (da_stdin(ctx, request).await?, None, vec![]),
        RequestType::Signature => (signature_stdin(ctx, request).await?, None, vec![]),
        RequestType::State => {
            let (stdin, facts) = state_stdin(ctx, request).await?;
            (stdin, Some(facts), vec![])
        }
        RequestType::Aggregation => {
            let (stdin, subproofs) = aggregation_stdin(ctx, request).await?;
            (stdin, None, subproofs)
        }
    })
}

/// A proof's stdin, the facts a range proof stores, and an aggregation's
/// sub-proofs.
type Input = (ZKMStdin, Option<serde_json::Value>, Vec<(Vec<u8>, Sub)>);

async fn prove_input(
    ctx: Arc<Shared>,
    request: Request,
    started: std::time::Instant,
    stdin: ZKMStdin,
    facts: Option<serde_json::Value>,
    subproofs: Vec<(Vec<u8>, Sub)>,
) -> Result<()> {
    ctx.db
        .set_witnessgen_duration(request.id, started.elapsed().as_millis() as u64)
        .await?;
    if !ctx
        .db
        .transition(
            request.id,
            RequestStatus::WitnessGeneration,
            RequestStatus::Prove,
        )
        .await?
    {
        return Ok(()); // cancelled meanwhile
    }
    let prover = ctx.prover.clone();
    let req_type = request.req_type;
    let proved = tokio::task::spawn_blocking(move || match req_type {
        RequestType::Da => prover.prove_compressed(&prover.da, stdin),
        RequestType::Signature => prover.prove_compressed(&prover.signature, stdin),
        RequestType::State => prover.prove_compressed(&prover.range, stdin),
        RequestType::Aggregation => prover.prove_aggregation(stdin, &subproofs),
    })
    .await??;
    ctx.db
        .complete(
            request.id,
            &proved.public_values,
            facts,
            &proved.proof,
            proved.cycles,
            proved.duration_ms,
        )
        .await?;
    info!(id = request.id, ?req_type, cycles = ?proved.cycles, ms = proved.duration_ms, "proved");
    Ok(())
}

async fn da_stdin(ctx: &Shared, request: &Request) -> Result<ZKMStdin> {
    let id = request.batch_ids()[0];
    let b = ctx.db.batch(id).await?;
    let pubs = ctx.db.publications(id).await?;
    let done =
        published(b.blob_count as u32, &pubs)?.context("the Batch is not published in full")?;
    let blobs = ctx.beacon.batch_blobs(&done.hashes, &pubs).await?;
    let instance = ctx.settlement.instance;
    let input = tokio::task::spawn_blocking(move || {
        // The blobs are now known to be the ones L1 holds for the Batch.
        let input = inputs::da_input(b.manifest, instance, &done.hashes, blobs)?;
        // Admission: the Batch must verify natively before proving. What
        // fails here is on L1 and fails again: the Batch's own failure.
        metis_da::verify(&input)
            .context("Batch rejected by the native DA check")
            .context(BatchRejected)?;
        anyhow::Ok(input)
    })
    .await??;
    Ok(inputs::da_stdin(input))
}

async fn signature_stdin(ctx: &Shared, request: &Request) -> Result<ZKMStdin> {
    let id = request.batch_ids()[0];
    let b = ctx.db.batch(id).await?;
    let manifest = metis_da::Manifest::abi_decode(&b.manifest)?;
    let records = inputs::batch_records(&ctx.rpc, &manifest).await?;
    let input = inputs::signature_input(&manifest, &records)?;
    // Admission: every signature must verify natively, for the journal the
    // Manifest gives.
    let journal = tokio::task::spawn_blocking({
        let input = input.clone();
        move || metis_signature::verify(&input)
    })
    .await?
    .context("signatures rejected by the native check")?;
    // The journal on the left is of the heights the network signed, the one
    // on the right of the Batch's Manifest: the Batch names other heights.
    if journal[..] != input.journal[..] {
        return Err(
            anyhow::anyhow!("signature journal differs from the Batch's").context(BatchRejected),
        );
    }
    let mut stdin = ZKMStdin::new();
    stdin.write(&input);
    Ok(stdin)
}

async fn state_stdin(ctx: &Shared, request: &Request) -> Result<(ZKMStdin, serde_json::Value)> {
    let id = request.batch_ids()[0];
    let b = ctx.db.batch(id).await?;
    let anchor = IL1Settlement::new(ctx.settlement_address, &ctx.l1)
        .currentAnchor()
        .call()
        .await?;
    let batch = BatchInfo {
        id,
        start: b.start_height as u64,
        end: b.end_height as u64,
        parent_block_id: B256::from_slice(&b.parent_block_id),
    };
    let input = inputs::state_input(
        &ctx.rpc,
        &ctx.replay_config,
        &ctx.rollup,
        &ctx.settlement,
        &anchor.into(),
        &batch,
        request.start_height as u64,
        request.end_height as u64,
    )
    .await?;
    let output = tokio::task::spawn_blocking({
        let input = input.clone();
        move || metis_range::replay(&input)
    })
    .await?
    .context("heights rejected by the native replay")?;
    let facts = serde_json::to_value(
        output
            .facts
            .iter()
            .map(alloy_primitives::hex::encode_prefixed)
            .collect::<Vec<_>>(),
    )?;
    let mut stdin = ZKMStdin::new();
    stdin.write(&input);
    Ok((stdin, facts))
}

/// The aggregation input and, in the guest's order, the sub-proofs: every
/// DA proof, then every signature proof, then every range proof.
async fn aggregation_stdin(
    ctx: &Shared,
    request: &Request,
) -> Result<(ZKMStdin, Vec<(Vec<u8>, Sub)>)> {
    let c = &ctx.prover;
    let after = request.start_height as u64 - 1;
    let live = |t| ctx.db.live_requests(t, after, &ctx.commitments);
    let da = live(RequestType::Da).await?;
    let signature = live(RequestType::Signature).await?;
    let state = live(RequestType::State).await?;
    let complete = |r: &&Request| r.status == RequestStatus::Complete;
    let proven = |r: &Request, what: &str| -> Result<Proven> {
        Ok(Proven {
            public_values: r
                .public_values
                .clone()
                .with_context(|| format!("{what} proof without public values"))?,
            proof: r
                .proof
                .clone()
                .with_context(|| format!("{what} proof missing"))?,
            facts: vec![],
        })
    };
    let checkpoint = B256::from(
        request
            .history_checkpoint_id
            .as_deref()
            .map(<[u8; 32]>::try_from)
            .transpose()?
            .context("aggregation without checkpoint")?,
    );
    let mut batches = Vec::new();
    for id in request.batch_ids() {
        let ids = [id];
        let of = |requests: &[Request], what: &str| -> Result<Proven> {
            let r = requests
                .iter()
                .filter(complete)
                .find(|r| r.batch_ids() == ids)
                .with_context(|| format!("missing {what} proof"))?;
            proven(r, what)
        };
        let mut ranges: Vec<&Request> = state
            .iter()
            .filter(complete)
            .filter(|r| r.batch_ids() == ids)
            .collect();
        ranges.sort_by_key(|r| r.start_height);
        batches.push(BatchProofs {
            da: of(&da, "DA")?,
            signature: of(&signature, "signature")?,
            ranges: ranges
                .into_iter()
                .map(|r| {
                    Ok(Proven {
                        facts: request_facts(r)?,
                        ..proven(r, "range")?
                    })
                })
                .collect::<Result<_>>()?,
        });
    }
    let keys = ChildKeys {
        da: c.da.vkey_words(),
        signature: c.signature.vkey_words(),
        range: c.range.vkey_words(),
    };
    let (mut input, subproofs) =
        inputs::aggregation_parts(&keys, ctx.config.settlement_address, batches);

    // The L1 history the facts are authenticated with, under the checkpoint.
    let mut merged: Vec<&[u8]> = input.facts.iter().flatten().map(Vec::as_slice).collect();
    merged.sort_unstable();
    merged.dedup();
    let registered = ctx
        .db
        .checkpoint(ctx.registry, checkpoint)
        .await?
        .with_context(|| format!("checkpoint {checkpoint} is not indexed"))?;
    let authority = serde_json::from_str(&ctx.rollup.authority).context("authority JSON")?;
    input.history = crate::history::witness(
        &ctx.l1,
        &ctx.beacon,
        ctx.registry,
        registered,
        &merged,
        metis_range::gloas_slot(&authority)?,
    )
    .await
    .context("history witness")?;
    // The published bitmaps of the Batches, in the state of the checkpoint's
    // execution block.
    let number =
        crate::history::block_number(&ctx.l1, input.history.checkpoint.execution.into()).await?;
    input.publications = crate::publications::witness(
        &ctx.l1,
        ctx.config.settlement_address,
        number,
        &request.batch_ids(),
    )
    .await
    .context("publication witness")?;
    // Admission: the sub-proofs must join up, and every Batch be published
    // in full in that state, before the expensive proof.
    let expected = aggregate(&input, |_, _| {}).context("sub-proofs do not aggregate")?;
    ensure!(
        expected.historyCheckpointID == checkpoint,
        "aggregation names another checkpoint"
    );
    let mut stdin = ZKMStdin::new();
    stdin.write(&input);
    Ok((stdin, subproofs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_batch_into_state_ranges() {
        assert_eq!(
            state_ranges(1, 39, 10),
            vec![(1, 10), (11, 20), (21, 30), (31, 39)]
        );
        assert_eq!(state_ranges(40, 40, 10), vec![(40, 40)]);
        assert_eq!(
            state_ranges(5, 9, 0),
            vec![(5, 5), (6, 6), (7, 7), (8, 8), (9, 9)]
        );
    }

    #[test]
    fn a_settlement_group_ends_at_a_source_profile_change() {
        let of = |sources: &[u8]| {
            let profiles: Vec<B256> = sources.iter().map(|s| B256::repeat_byte(*s)).collect();
            same_source_prefix(&profiles)
        };
        assert_eq!(of(&[]), 0);
        assert_eq!(of(&[1]), 1);
        assert_eq!(of(&[1, 1, 1]), 3);
        assert_eq!(of(&[1, 1, 2, 2]), 2);
        assert_eq!(of(&[1, 2, 1]), 1);
    }

    #[test]
    fn a_checkpoint_state_holds_publications_up_to_its_executed_block() {
        const GLOAS: u64 = 100;
        // Before Gloas: the checkpoint's own block.
        assert!(state_includes(50, 49, GLOAS));
        assert!(state_includes(50, 50, GLOAS));
        assert!(!state_includes(50, 51, GLOAS));
        // From Gloas on: the block before the checkpoint's.
        assert!(state_includes(100, 99, GLOAS));
        assert!(!state_includes(100, 100, GLOAS));
        assert!(state_includes(120, 119, GLOAS));
        assert!(!state_includes(120, 120, GLOAS));
    }

    #[test]
    fn block_id_domain_is_the_profile_value() {
        // Metis genesis/profile.json "BlockIDDomain".
        let profile: B256 = "0x4d455449535f424c4f434b5f4944000000000000000000000000000000000000"
            .parse()
            .unwrap();
        assert_eq!(BLOCK_ID_DOMAIN, profile);
    }

    /// A height without a signed record is a counted failure; anything else
    /// that keeps an input from being built is retried.
    #[test]
    fn a_missing_signed_record_is_not_retried_forever() {
        let missing = anyhow::Error::new(SignedRecordUnavailable { height: 7 })
            .context("building the signature input");
        assert!(!retried_uncounted(&missing));
        assert!(missing.root_cause().to_string().contains("height 7"));
        assert!(retried_uncounted(&anyhow::anyhow!("connection refused")));
        let rejected = anyhow::anyhow!("blobs do not decode")
            .context(BatchRejected)
            .context("request 7");
        assert!(!retried_uncounted(&rejected));
        assert!(rejected.is::<BatchRejected>());
        assert!(!anyhow::anyhow!("connection refused").is::<BatchRejected>());
    }
}
