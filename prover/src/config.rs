use crate::proving::{AggregationMode, Backend};
use alloy::eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256};
use clap::Parser;
use std::path::PathBuf;

/// Prover service settings, from the environment (or a `.env` file) or flags.
#[derive(Parser, Debug, Clone)]
#[command(version, about)]
pub struct Config {
    /// Postgres connection string.
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: String,

    /// L1 execution JSON-RPC.
    #[arg(long, env = "L1_RPC")]
    pub l1_rpc: String,
    /// L1 beacon REST API, for blobs.
    #[arg(long, env = "L1_BEACON_RPC")]
    pub l1_beacon_rpc: String,
    /// Metis node JSON-RPC serving `metis_getReplayInput`.
    #[arg(long, env = "METIS_RPC")]
    pub metis_rpc: String,

    /// L1Settlement (proxy) address.
    #[arg(long, env = "SETTLEMENT_ADDRESS")]
    pub settlement_address: Address,
    /// Name of the L1Settlement proof configuration the proofs are made
    /// under (`proofConfigs`). Default: `keccak256("metis_genesis_proof_config")`,
    /// the one the settlement was initialized with.
    #[arg(
        long,
        env = "PROOF_CONFIG_NAME",
        default_value = "0x7b383cec87cdea6abe9be26a5b186c2e26b823b8cc0dcbf47c3b5e66480b3806"
    )]
    pub proof_config_name: B256,
    /// First L1 block to scan (the settlement deployment block).
    #[arg(long, env = "L1_START_BLOCK", default_value_t = 0)]
    pub l1_start_block: u64,
    /// Scan L1 up to this block tag: latest, safe or finalized.
    #[arg(long, env = "L1_BLOCK_TAG", default_value = "safe")]
    pub l1_block_tag: BlockNumberOrTag,

    /// Private key of an authorized prover (`acceptRange` sender).
    #[arg(long, env = "PROVER_PRIVATE_KEY", hide_env_values = true)]
    pub prover_private_key: String,
    /// Mock mode only: the key that may `pin` proofs on Metis's
    /// `DevelopmentProofFixtures` verifier (its deployer).
    #[arg(long, env = "PIN_PRIVATE_KEY", hide_env_values = true)]
    pub pin_private_key: Option<String>,

    /// Proving backend.
    #[arg(long, env = "PROVER_BACKEND", value_enum, default_value = "mock")]
    pub backend: Backend,
    /// Proof system of the aggregation proof.
    #[arg(
        long,
        env = "AGGREGATION_PROOF_MODE",
        value_enum,
        default_value = "groth16"
    )]
    pub aggregation_mode: AggregationMode,
    /// Network backend: gRPC endpoint of the proving network.
    #[arg(long = "network-endpoint", env = "ENDPOINT")]
    pub network_endpoint: Option<String>,
    /// Network backend: file holding the proving network's user token.
    #[arg(long = "network-token-file", env = "FLEET_TOKEN_FILE")]
    pub network_token_file: Option<String>,
    /// Network backend: give up on one proof after this many seconds, and
    /// request it again. Unset waits without limit.
    #[arg(long = "network-proof-timeout", env = "NETWORK_PROOF_TIMEOUT_SECS")]
    pub network_proof_timeout_secs: Option<u64>,
    /// Spool backend: directory the requests are written to and the proofs
    /// read from. `NETWORK_PROOF_TIMEOUT_SECS` bounds a spooled proof too.
    #[arg(long, env = "SPOOL_DIR")]
    pub spool_dir: Option<std::path::PathBuf>,
    /// Guest ELFs, as built by `guest/build.sh`.
    #[arg(
        long,
        env = "DA_ELF",
        default_value = "guest/da/target/mipsel-zkm-zkvm-elf/release/metis-da-program"
    )]
    pub da_elf: PathBuf,
    #[arg(
        long,
        env = "SIGNATURE_ELF",
        default_value = "guest/signature/target/mipsel-zkm-zkvm-elf/release/metis-signature-program"
    )]
    pub signature_elf: PathBuf,
    #[arg(
        long,
        env = "RANGE_ELF",
        default_value = "guest/range/target/mipsel-zkm-zkvm-elf/release/metis-range-program"
    )]
    pub range_elf: PathBuf,
    #[arg(
        long,
        env = "AGGREGATION_ELF",
        default_value = "guest/aggregation/target/mipsel-zkm-zkvm-elf/release/metis-aggregation-program"
    )]
    pub aggregation_elf: PathBuf,

    /// Heights per range proof; a Batch is split into proofs of at most this many.
    #[arg(long, env = "STATE_PROOF_HEIGHTS", default_value_t = 10)]
    pub state_proof_heights: u64,
    /// Settle once this many contiguous Batches are proven.
    #[arg(long, env = "MIN_SETTLEMENT_BATCHES", default_value_t = 1)]
    pub min_settlement_batches: usize,
    /// Most Batches per settlement. The contract sets no cap and the
    /// transaction does not grow with them: this bounds the aggregation proof.
    #[arg(long, env = "MAX_SETTLEMENT_BATCHES", default_value_t = 16)]
    pub max_settlement_batches: usize,
    /// Settle fewer than `MIN_SETTLEMENT_BATCHES` when the oldest unsettled
    /// Batch has waited this long (seconds) since its proofs were complete.
    #[arg(long, env = "MAX_SETTLEMENT_DELAY", default_value_t = 600)]
    pub max_settlement_delay: u64,
    /// Proofs generated at once.
    #[arg(long, env = "MAX_CONCURRENT_PROOFS", default_value_t = 1)]
    pub max_concurrent_proofs: usize,
    /// Attempts per request before the service stops retrying it.
    #[arg(long, env = "MAX_ATTEMPTS", default_value_t = 6)]
    pub max_attempts: i64,
    /// Seconds between loop iterations.
    #[arg(long, env = "LOOP_INTERVAL", default_value_t = 30)]
    pub loop_interval: u64,

    /// Execution height of Metis Genesis (part of the rollup configuration).
    #[arg(long, env = "EXECUTION_GENESIS", default_value_t = 0)]
    pub execution_genesis: u64,
    /// History checkpoint to authenticate settlements' L1 history under.
    /// Default: the latest registered one. It must be registered and not
    /// older than the newest L1 source of the settlement.
    #[arg(long, env = "HISTORY_CHECKPOINT_ID")]
    pub history_checkpoint_id: Option<B256>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: [&str; 7] = [
        "prover",
        "--l1-rpc=http://l1",
        "--l1-beacon-rpc=http://beacon",
        "--metis-rpc=http://metis",
        "--database-url=postgres://db",
        "--settlement-address=0x0000000000000000000000000000000000000001",
        "--prover-private-key=0x01",
    ];

    #[test]
    fn four_guest_elfs_have_default_paths() {
        let config = Config::try_parse_from(REQUIRED).unwrap();
        let elf = |program: &str| {
            PathBuf::from(format!(
                "guest/{program}/target/mipsel-zkm-zkvm-elf/release/metis-{program}-program"
            ))
        };
        assert_eq!(config.da_elf, elf("da"));
        assert_eq!(config.signature_elf, elf("signature"));
        assert_eq!(config.range_elf, elf("range"));
        assert_eq!(config.aggregation_elf, elf("aggregation"));

        let config = Config::try_parse_from(
            REQUIRED
                .into_iter()
                .chain(["--signature-elf=/elfs/signature"]),
        )
        .unwrap();
        assert_eq!(config.signature_elf, PathBuf::from("/elfs/signature"));
    }

    #[test]
    fn default_proof_config_name_is_the_genesis_one() {
        let config = Config::try_parse_from(REQUIRED).unwrap();
        assert_eq!(
            config.proof_config_name,
            alloy_primitives::keccak256("metis_genesis_proof_config")
        );
        let name = format!("--proof-config-name={}", B256::repeat_byte(7));
        let config = Config::try_parse_from(REQUIRED.into_iter().chain([name.as_str()])).unwrap();
        assert_eq!(config.proof_config_name, B256::repeat_byte(7));
    }

    #[test]
    fn network_backend_settings_parse() {
        let config = Config::try_parse_from(REQUIRED.into_iter().chain([
            "--backend=network",
            "--network-endpoint=https://prover.example",
            "--network-token-file=/run/secrets/token",
            "--network-proof-timeout=3600",
        ]))
        .unwrap();
        assert_eq!(config.backend, crate::proving::Backend::Network);
        assert_eq!(
            config.network_endpoint.as_deref(),
            Some("https://prover.example")
        );
        assert_eq!(
            config.network_token_file.as_deref(),
            Some("/run/secrets/token")
        );
        assert_eq!(config.network_proof_timeout_secs, Some(3600));
    }
}
