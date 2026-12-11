use super::types::*;
use crate::history::Registered;
use alloy_primitives::{Address, B256};
use anyhow::{Result, ensure};
use sqlx::{PgPool, postgres::PgPoolOptions};

/// Postgres access, scoped to one L1 chain and settlement contract.
#[derive(Clone)]
pub struct Db {
    pool: PgPool,
    chain_id: i64,
    settlement: Vec<u8>,
}

const REQUEST_COLUMNS: &str = "id, req_type, status, mode, start_height, end_height, batch_ids, \
     history_checkpoint_id, public_values, facts, proof, attempts, created_at";

/// A chain lock older than this is taken over: its holder stopped refreshing it.
const LOCK_TIMEOUT_SECS: i64 = 120;

impl Db {
    pub async fn connect(url: &str, chain_id: u64, settlement: Address) -> Result<Self> {
        let pool = PgPoolOptions::new().max_connections(8).connect(url).await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self {
            pool,
            chain_id: chain_id as i64,
            settlement: settlement.to_vec(),
        })
    }

    /// Take the lock for this settlement contract, so that two services never
    /// prove and submit for it from one database.
    pub async fn lock(&self) -> Result<()> {
        let taken = sqlx::query(
            "INSERT INTO chain_locks (l1_chain_id, settlement_address, locked_at) VALUES ($1, $2, now())
             ON CONFLICT (l1_chain_id, settlement_address) DO UPDATE SET locked_at = now()
             WHERE chain_locks.locked_at < now() - make_interval(secs => $3)",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(LOCK_TIMEOUT_SECS as f64)
        .execute(&self.pool)
        .await?
        .rows_affected();
        ensure!(
            taken == 1,
            "another prover holds the lock for this settlement contract"
        );
        Ok(())
    }

    pub async fn refresh_lock(&self) -> Result<()> {
        sqlx::query("UPDATE chain_locks SET locked_at = now() WHERE l1_chain_id = $1 AND settlement_address = $2")
            .bind(self.chain_id)
            .bind(&self.settlement)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn unlock(&self) -> Result<()> {
        sqlx::query("DELETE FROM chain_locks WHERE l1_chain_id = $1 AND settlement_address = $2")
            .bind(self.chain_id)
            .bind(&self.settlement)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ----- L1 index -----

    pub async fn cursor(&self) -> Result<Option<u64>> {
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT l1_block_number FROM scan_cursor WHERE l1_chain_id = $1 AND settlement_address = $2",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| r.0 as u64))
    }

    pub async fn set_cursor(&self, block: u64) -> Result<()> {
        sqlx::query(
            "INSERT INTO scan_cursor (l1_chain_id, settlement_address, l1_block_number) VALUES ($1, $2, $3)
             ON CONFLICT (l1_chain_id, settlement_address) DO UPDATE SET l1_block_number = $3",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(block as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_batch(
        &self,
        batch_id: B256,
        manifest: &[u8],
        start: u64,
        end: u64,
        parent_block_id: B256,
        last_block_id: B256,
        blob_count: u32,
        l1_block: u64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO batches (l1_chain_id, settlement_address, batch_id, manifest, start_height, end_height,
                 parent_block_id, last_block_id, blob_count, l1_block_number)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(batch_id.as_slice())
        .bind(manifest)
        .bind(start as i64)
        .bind(end as i64)
        .bind(parent_block_id.as_slice())
        .bind(last_block_id.as_slice())
        .bind(blob_count as i32)
        .bind(l1_block as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_publication(
        &self,
        batch_id: B256,
        tx_hash: B256,
        log_index: u64,
        offset: u32,
        hashes: &[B256],
        l1_block: u64,
        l1_hash: B256,
        l1_time: u64,
    ) -> Result<()> {
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
        sqlx::query(
            "INSERT INTO publications (l1_chain_id, settlement_address, batch_id, tx_hash, log_index, blob_offset,
                 versioned_hashes, l1_block_number, l1_block_hash, l1_block_time)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(batch_id.as_slice())
        .bind(tx_hash.as_slice())
        .bind(log_index as i64)
        .bind(offset as i32)
        .bind(hashes)
        .bind(l1_block as i64)
        .bind(l1_hash.as_slice())
        .bind(l1_time as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn insert_checkpoint(
        &self,
        registry: Address,
        id: B256,
        epoch: u64,
        slot: u64,
        l1_block: u64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO checkpoints (l1_chain_id, registry_address, checkpoint_id, epoch, slot, l1_block_number)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(self.chain_id)
        .bind(registry.as_slice())
        .bind(id.as_slice())
        .bind(epoch as i64)
        .bind(slot as i64)
        .bind(l1_block as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The checkpoint registered last (by finalized slot).
    pub async fn latest_checkpoint(&self, registry: Address) -> Result<Option<Registered>> {
        let row: Option<(Vec<u8>, i64, i64)> = sqlx::query_as(
            "SELECT checkpoint_id, epoch, slot FROM checkpoints
             WHERE l1_chain_id = $1 AND registry_address = $2
             ORDER BY slot DESC LIMIT 1",
        )
        .bind(self.chain_id)
        .bind(registry.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(registered))
    }

    /// The registered checkpoint `id`, if indexed.
    pub async fn checkpoint(&self, registry: Address, id: B256) -> Result<Option<Registered>> {
        let row: Option<(Vec<u8>, i64, i64)> = sqlx::query_as(
            "SELECT checkpoint_id, epoch, slot FROM checkpoints
             WHERE l1_chain_id = $1 AND registry_address = $2 AND checkpoint_id = $3",
        )
        .bind(self.chain_id)
        .bind(registry.as_slice())
        .bind(id.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(registered))
    }

    /// Registered Batches that start at `start` and extend `parent_block_id`,
    /// fewest blobs first.
    pub async fn batches_at(&self, start: u64, parent_block_id: B256) -> Result<Vec<Batch>> {
        Ok(sqlx::query_as(
            "SELECT batch_id, manifest, start_height, end_height, parent_block_id, last_block_id, blob_count
             FROM batches WHERE l1_chain_id = $1 AND settlement_address = $2
                 AND start_height = $3 AND parent_block_id = $4
             ORDER BY blob_count, l1_block_number",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(start as i64)
        .bind(parent_block_id.as_slice())
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn batch(&self, batch_id: B256) -> Result<Batch> {
        Ok(sqlx::query_as(
            "SELECT batch_id, manifest, start_height, end_height, parent_block_id, last_block_id, blob_count
             FROM batches WHERE l1_chain_id = $1 AND settlement_address = $2 AND batch_id = $3",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(batch_id.as_slice())
        .fetch_one(&self.pool)
        .await?)
    }

    /// The publications of a Batch, in the order L1 included them.
    pub async fn publications(&self, batch_id: B256) -> Result<Vec<Publication>> {
        Ok(sqlx::query_as(
            "SELECT batch_id, tx_hash, log_index, blob_offset, versioned_hashes, l1_block_number, l1_block_hash,
                 l1_block_time
             FROM publications WHERE l1_chain_id = $1 AND settlement_address = $2 AND batch_id = $3
             ORDER BY l1_block_number, log_index",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(batch_id.as_slice())
        .fetch_all(&self.pool)
        .await?)
    }

    // ----- requests -----

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_request(
        &self,
        req_type: RequestType,
        mode: RequestMode,
        start: u64,
        end: u64,
        batch_ids: &[B256],
        checkpoint: Option<B256>,
        c: &Commitments,
    ) -> Result<i64> {
        let ids: Vec<Vec<u8>> = batch_ids.iter().map(|b| b.to_vec()).collect();
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO requests (req_type, status, mode, start_height, end_height, batch_ids,
                 history_checkpoint_id, da_vkey, range_vkey, aggregation_vkey, rollup_config_hash,
                 l1_chain_id, settlement_address, signature_vkey)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id",
        )
        .bind(req_type)
        .bind(RequestStatus::Unrequested)
        .bind(mode)
        .bind(start as i64)
        .bind(end as i64)
        .bind(ids)
        .bind(checkpoint.map(|c| c.to_vec()))
        .bind(c.da_vkey.as_slice())
        .bind(c.range_vkey.as_slice())
        .bind(c.aggregation_vkey.as_slice())
        .bind(c.rollup_config_hash.as_slice())
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(c.signature_vkey.as_slice())
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    /// Requests of `req_type` under the current commitments that are still
    /// useful (not failed or cancelled), ending after `after`.
    pub async fn live_requests(
        &self,
        req_type: RequestType,
        after: u64,
        c: &Commitments,
    ) -> Result<Vec<Request>> {
        Ok(sqlx::query_as(&format!(
            "SELECT {REQUEST_COLUMNS} FROM requests
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND req_type = $3 AND end_height > $4
                 AND status IN (0, 1, 2, 3, 4)
                 AND da_vkey = $5 AND range_vkey = $6 AND aggregation_vkey = $7 AND rollup_config_hash = $8
                 AND signature_vkey = $9
             ORDER BY start_height, id"
        ))
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(req_type)
        .bind(after as i64)
        .bind(c.da_vkey.as_slice())
        .bind(c.range_vkey.as_slice())
        .bind(c.aggregation_vkey.as_slice())
        .bind(c.rollup_config_hash.as_slice())
        .bind(c.signature_vkey.as_slice())
        .fetch_all(&self.pool)
        .await?)
    }

    /// How often a request for exactly these heights and Batches has failed.
    pub async fn failures(
        &self,
        req_type: RequestType,
        start: u64,
        end: u64,
        batch_ids: &[B256],
        checkpoint: Option<B256>,
    ) -> Result<i64> {
        let ids: Vec<Vec<u8>> = batch_ids.iter().map(|b| b.to_vec()).collect();
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM requests
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND req_type = $3
                 AND start_height = $4 AND end_height = $5 AND batch_ids = $6 AND status = 5
                 AND attempts > 0 AND history_checkpoint_id IS NOT DISTINCT FROM $7",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(req_type)
        .bind(start as i64)
        .bind(end as i64)
        .bind(ids)
        .bind(checkpoint.map(|c| c.to_vec()))
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// How often a proof of one Batch was refused because of the Batch
    /// itself ([`reject`](Self::reject)). No other failure is counted: not a
    /// proof that failed while proving, nor an input the nodes did not serve.
    pub async fn batch_rejections(&self, batch_id: B256) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM requests
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND batch_ids = $3
                 AND status = 5 AND batch_rejected",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(vec![batch_id.to_vec()])
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// The next request to prove: aggregations first, then the lowest heights.
    pub async fn next_unrequested(&self, c: &Commitments) -> Result<Option<Request>> {
        Ok(sqlx::query_as(&format!(
            "SELECT {REQUEST_COLUMNS} FROM requests
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND status = 0
                 AND da_vkey = $3 AND range_vkey = $4 AND aggregation_vkey = $5 AND rollup_config_hash = $6
                 AND signature_vkey = $7
             ORDER BY req_type = 2 DESC, start_height, req_type, id LIMIT 1"
        ))
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(c.da_vkey.as_slice())
        .bind(c.range_vkey.as_slice())
        .bind(c.aggregation_vkey.as_slice())
        .bind(c.rollup_config_hash.as_slice())
        .bind(c.signature_vkey.as_slice())
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn in_progress(&self) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM requests WHERE l1_chain_id = $1 AND settlement_address = $2 AND status IN (1, 2)",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// Move `id` from `from` to `to`; false if it was no longer in `from`.
    pub async fn transition(
        &self,
        id: i64,
        from: RequestStatus,
        to: RequestStatus,
    ) -> Result<bool> {
        Ok(sqlx::query(
            "UPDATE requests SET status = $3, updated_at = now() WHERE id = $1 AND status = $2",
        )
        .bind(id)
        .bind(from)
        .bind(to)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    pub async fn set_witnessgen_duration(&self, id: i64, ms: u64) -> Result<()> {
        sqlx::query("UPDATE requests SET witnessgen_duration_ms = $2 WHERE id = $1")
            .bind(id)
            .bind(ms as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn complete(
        &self,
        id: i64,
        public_values: &[u8],
        facts: Option<serde_json::Value>,
        proof: &[u8],
        cycles: Option<u64>,
        prove_ms: u64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE requests SET status = 3, public_values = $2, facts = $3, proof = $4, cycles = $5,
                 prove_duration_ms = $6, updated_at = now()
             WHERE id = $1 AND status = 2",
        )
        .bind(id)
        .bind(public_values)
        .bind(facts)
        .bind(proof)
        .bind(cycles.map(|c| c as i64))
        .bind(prove_ms as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn fail(&self, id: i64, error: &str) -> Result<()> {
        sqlx::query(
            "UPDATE requests SET status = 5, error = $2, attempts = attempts + 1, updated_at = now()
             WHERE id = $1 AND status IN (0, 1, 2, 3)",
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Fail a request of one Batch that the Batch itself rules out: what it
    /// published does not pass the check its proof makes. Asking again gives
    /// the same answer, so it is an attempt, and it is counted against the
    /// Batch ([`batch_rejections`](Self::batch_rejections)).
    pub async fn reject(&self, id: i64, error: &str) -> Result<()> {
        sqlx::query(
            "UPDATE requests SET status = 5, error = $2, attempts = attempts + 1,
                 batch_rejected = TRUE, updated_at = now()
             WHERE id = $1 AND status IN (0, 1, 2, 3)",
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Fail a request whose input could not be built. No proof was tried, so
    /// it is not an attempt: `failures` does not count it.
    pub async fn fail_input(&self, id: i64, error: &str) -> Result<()> {
        sqlx::query(
            "UPDATE requests SET status = 5, error = $2, updated_at = now()
             WHERE id = $1 AND status IN (0, 1, 2, 3)",
        )
        .bind(id)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn relayed(&self, id: i64, tx: B256) -> Result<()> {
        sqlx::query(
            "UPDATE requests SET status = 4, relay_tx_hash = $2, updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(tx.as_slice())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Cancel open requests that no longer matter: heights already settled.
    pub async fn cancel_settled(&self, accepted: u64) -> Result<u64> {
        Ok(sqlx::query(
            "UPDATE requests SET status = 6, updated_at = now()
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND status IN (0, 3) AND start_height <= $3",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .bind(accepted as i64)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }

    /// After a restart: work that was in this process is gone. Cancel it (a
    /// restart does not count against the retry limit) so the planner asks again.
    pub async fn cancel_interrupted(&self) -> Result<u64> {
        Ok(sqlx::query(
            "UPDATE requests SET status = 6, error = 'interrupted by restart', updated_at = now()
             WHERE l1_chain_id = $1 AND settlement_address = $2 AND status IN (1, 2)",
        )
        .bind(self.chain_id)
        .bind(&self.settlement)
        .execute(&self.pool)
        .await?
        .rows_affected())
    }
}

fn registered((id, epoch, slot): (Vec<u8>, i64, i64)) -> Registered {
    Registered {
        id: B256::from_slice(&id),
        epoch: epoch as u64,
        slot: slot as u64,
    }
}
