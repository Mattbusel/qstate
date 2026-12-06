//! `qstate-node`: run a coordinator, a node, or a whole lab network in one process.
//!
//! ```text
//! qstate-node lab --nodes 5 --threshold 3            # everything in one process, API on :8080
//! qstate-node coordinator                             # Docker: public API :8080, internal :9000
//! qstate-node node --coordinator http://coordinator:9000
//! qstate-node probe http://127.0.0.1:8080/api/v1/health   # container health check
//! ```
//!
//! Every configuration flag also reads a `QSTATE_*` environment variable (see `--help`), and
//! `--config file.json` loads a full configuration first. Nothing opens a browser.
//! Experimental research software. Not audited. Not production-certified.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use qstate::SignatureSuite;
use qstate_node::config::{AdversaryStrategy, Capability, LabConfig, SignFanout};
use qstate_node::coordinator::{Coordinator, Mode, NOTICE};
use qstate_node::evaljobs::EvalSettings;
use qstate_node::lab::{Lab, LabOptions};
use qstate_node::log::{LogSink, Logger};
use qstate_node::node::{NodeOptions, spawn_node};

#[derive(Parser)]
#[command(name = "qstate-node", version, about = "qstate lab network: coordinator, node and lab roles", long_about = NOTICE)]
struct Cli {
    /// CPU allocation: tokio workers, blocking pool and rayon pool sizes (0 = one per logical
    /// core). Recorded as resources.worker_threads.
    #[arg(long, global = true, env = "QSTATE_WORKER_THREADS", default_value_t = 0)]
    worker_threads: usize,
    /// Do not print log lines.
    #[arg(long, global = true, env = "QSTATE_QUIET")]
    quiet: bool,
    /// Directory for evaluation reports started through the API (one subdirectory per run).
    #[arg(long, global = true, env = "QSTATE_REPORTS_DIR", default_value = "eval-out")]
    reports_dir: PathBuf,
    /// The qstate-eval binary that /api/v1/sim/run and /api/v1/bench/run start (default: next to
    /// this executable, then on PATH).
    #[arg(long, global = true, env = "QSTATE_EVAL_BIN")]
    eval_bin: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Coordinator + n nodes in this process over localhost HTTP.
    Lab {
        /// Public API address.
        #[arg(long, env = "QSTATE_PUBLIC_ADDR", default_value = "127.0.0.1:8080")]
        public_addr: SocketAddr,
        #[command(flatten)]
        cfg: ConfigArgs,
    },
    /// Coordinator only: waits for `nodes` node processes to register.
    Coordinator {
        /// Public API address (no authentication: keep it on localhost unless the network is yours;
        /// the Docker image sets 0.0.0.0 inside the compose network).
        #[arg(long, env = "QSTATE_PUBLIC_ADDR", default_value = "127.0.0.1:8080")]
        public_addr: SocketAddr,
        /// Internal API address (node registration; never publish it). Unauthenticated control
        /// traffic: loopback by default; the Docker image sets 0.0.0.0 inside the compose network.
        #[arg(long, env = "QSTATE_INTERNAL_ADDR", default_value = "127.0.0.1:9000")]
        internal_addr: SocketAddr,
        #[command(flatten)]
        cfg: ConfigArgs,
    },
    /// One node: serves the internal API and registers with the coordinator.
    Node {
        /// Internal API address. Anyone who can reach it can send coordinator control messages
        /// (plaintext, unauthenticated lab transport): loopback by default; the Docker image sets
        /// 0.0.0.0 inside the compose network.
        #[arg(long, env = "QSTATE_LISTEN_ADDR", default_value = "127.0.0.1:9000")]
        listen: SocketAddr,
        /// Coordinator internal API base URL.
        #[arg(long, env = "QSTATE_COORDINATOR_URL", default_value = "http://coordinator:9000")]
        coordinator: String,
        /// Base URL other processes should use to reach this node (default: as seen by the coordinator).
        #[arg(long, env = "QSTATE_ADVERTISE_URL")]
        advertise: Option<String>,
    },
    /// Exit 0 if `url` answers 2xx within 5 s (container health checks).
    Probe {
        /// URL to GET.
        url: String,
    },
}

/// Configuration flags; unset flags keep the value from `--config` or the default.
#[derive(Args, Clone)]
struct ConfigArgs {
    /// JSON configuration file (same schema as GET /api/v1/config), applied before the flags.
    #[arg(long, env = "QSTATE_CONFIG")]
    config: Option<PathBuf>,
    /// Number of nodes n.
    #[arg(long, env = "QSTATE_NODES")]
    nodes: Option<u8>,
    /// Threshold t.
    #[arg(long, env = "QSTATE_THRESHOLD")]
    threshold: Option<u8>,
    /// Signature suite id (e.g. mldsa87+slh-shake-256f, mldsa65, slh-sha2-128s).
    #[arg(long, env = "QSTATE_SUITE", value_parser = parse_suite)]
    suite: Option<SignatureSuite>,
    /// Custody refresh period in ms (0 = manual only).
    #[arg(long, env = "QSTATE_REFRESH_INTERVAL_MS")]
    refresh_interval_ms: Option<u64>,
    /// Key-set rotation every this many refreshes (0 = never).
    #[arg(long, env = "QSTATE_ROTATION_EVERY_REFRESHES")]
    rotation_every_refreshes: Option<u64>,
    /// Ledger chain id.
    #[arg(long, env = "QSTATE_CHAIN_ID")]
    chain_id: Option<u64>,
    /// Signing fan-out: all | threshold.
    #[arg(long, env = "QSTATE_SIGN_FANOUT", value_parser = parse_fanout)]
    sign_fanout: Option<SignFanout>,
    /// Mean injected one-way latency per message leg, ms.
    #[arg(long, env = "QSTATE_LATENCY_MEAN_MS")]
    latency_mean_ms: Option<f64>,
    /// Uniform jitter around the mean, ms.
    #[arg(long, env = "QSTATE_LATENCY_JITTER_MS")]
    latency_jitter_ms: Option<f64>,
    /// Message drop probability (retried), 0..=0.9.
    #[arg(long, env = "QSTATE_LATENCY_LOSS")]
    latency_loss: Option<f64>,
    /// Attempts per message before it fails.
    #[arg(long, env = "QSTATE_LATENCY_MAX_ATTEMPTS")]
    latency_max_attempts: Option<u32>,
    /// Simulated timeout before a dropped message is resent, ms.
    #[arg(long, env = "QSTATE_LATENCY_RETRY_TIMEOUT_MS")]
    latency_retry_timeout_ms: Option<u64>,
    /// Automatic compromise every this many refreshes (0 = off).
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_EVERY_REFRESHES")]
    adversary_every_refreshes: Option<u64>,
    /// Nodes per automatic compromise.
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_NODES_PER_COMPROMISE")]
    adversary_nodes_per_compromise: Option<u8>,
    /// Automatic target strategy: random | sliding-window | fixed.
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_STRATEGY", value_parser = parse_strategy)]
    adversary_strategy: Option<AdversaryStrategy>,
    /// Targets of the fixed strategy, comma separated.
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_FIXED_NODES", value_delimiter = ',')]
    adversary_fixed_nodes: Option<Vec<u8>>,
    /// Capabilities, comma separated: read-shares, read-seed, memory-snapshot.
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_CAPABILITIES", value_delimiter = ',', value_parser = parse_capability)]
    adversary_capabilities: Option<Vec<Capability>>,
    /// Seed of the automatic target choice.
    #[arg(long, env = "QSTATE_LAB_ADVERSARY_SEED")]
    adversary_seed: Option<u64>,
    /// Memory limit in MiB (enforced by Docker; recorded otherwise).
    #[arg(long, env = "QSTATE_MEMORY_LIMIT_MB")]
    memory_limit_mb: Option<u64>,
}

fn parse_suite(s: &str) -> Result<SignatureSuite, String> {
    s.parse().map_err(|e: qstate::Error| e.to_string())
}

fn enum_from_str<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|e| e.to_string())
}

fn parse_fanout(s: &str) -> Result<SignFanout, String> {
    enum_from_str(s)
}

fn parse_strategy(s: &str) -> Result<AdversaryStrategy, String> {
    enum_from_str(s)
}

fn parse_capability(s: &str) -> Result<Capability, String> {
    enum_from_str(s.trim())
}

impl ConfigArgs {
    fn build(&self, worker_threads: usize) -> Result<LabConfig, String> {
        let mut c = match &self.config {
            Some(p) => {
                let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
                serde_json::from_str::<LabConfig>(&text).map_err(|e| format!("{}: {e}", p.display()))?
            }
            None => LabConfig::default(),
        };
        macro_rules! set {
            ($field:expr, $opt:expr) => {
                if let Some(v) = $opt.clone() {
                    $field = v;
                }
            };
        }
        set!(c.network.nodes, self.nodes);
        set!(c.network.threshold, self.threshold);
        set!(c.network.suite, self.suite);
        set!(c.network.refresh_interval_ms, self.refresh_interval_ms);
        set!(c.network.rotation_every_refreshes, self.rotation_every_refreshes);
        set!(c.network.chain_id, self.chain_id);
        set!(c.network.sign_fanout, self.sign_fanout);
        set!(c.latency.mean_ms, self.latency_mean_ms);
        set!(c.latency.jitter_ms, self.latency_jitter_ms);
        set!(c.latency.loss, self.latency_loss);
        set!(c.latency.max_attempts, self.latency_max_attempts);
        set!(c.latency.retry_timeout_ms, self.latency_retry_timeout_ms);
        set!(c.adversary.auto_every_refreshes, self.adversary_every_refreshes);
        set!(c.adversary.nodes_per_compromise, self.adversary_nodes_per_compromise);
        set!(c.adversary.strategy, self.adversary_strategy);
        set!(c.adversary.fixed_nodes, self.adversary_fixed_nodes);
        set!(c.adversary.capabilities, self.adversary_capabilities);
        set!(c.adversary.seed, self.adversary_seed);
        set!(c.resources.memory_limit_mb, self.memory_limit_mb);
        c.resources.worker_threads = worker_threads;
        c.validate()?;
        Ok(c)
    }
}

/// Ctrl-C everywhere; also SIGTERM on Unix (what `docker stop` sends).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let eval = EvalSettings {
        binary: cli.eval_bin.clone(),
        reports_dir: cli.reports_dir.clone(),
        max_run: EvalSettings::from_env().max_run,
    };
    match cli.cmd {
        Cmd::Lab { public_addr, cfg } => {
            let config = cfg.build(cli.worker_threads)?;
            eprintln!("qstate-node lab: {NOTICE}");
            let lab = Lab::start(LabOptions {
                public_addr,
                internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                config,
                echo_logs: !cli.quiet,
            })
            .await?;
            lab.coordinator.eval_jobs().configure(eval);
            eprintln!("API: {}/api/v1 (spec at /api/v1/openapi.yaml). Ctrl-C to stop.", lab.public_url());
            shutdown_signal().await;
            lab.shutdown().await;
            Ok(())
        }
        Cmd::Coordinator { public_addr, internal_addr, cfg } => {
            let config = cfg.build(cli.worker_threads)?;
            eprintln!("qstate-node coordinator: {NOTICE}");
            let log = Logger::new("coordinator", LogSink::new(!cli.quiet));
            let public =
                tokio::net::TcpListener::bind(public_addr).await.map_err(|e| format!("bind {public_addr}: {e}"))?;
            let internal =
                tokio::net::TcpListener::bind(internal_addr).await.map_err(|e| format!("bind {internal_addr}: {e}"))?;
            let c: Arc<Coordinator> = Coordinator::new(
                Mode::Distributed,
                config.clone(),
                log.clone(),
                None,
                format!("http://{internal_addr}"),
            );
            c.eval_jobs().configure(eval);
            let _tasks = c.clone().serve(public, internal);
            log.info(format!(
                "public API on {public_addr}, internal API on {internal_addr}; waiting for {} node processes",
                config.network.nodes
            ));
            shutdown_signal().await;
            c.stop_background();
            Ok(())
        }
        Cmd::Node { listen, coordinator, advertise } => {
            let log = Logger::new("node", LogSink::new(!cli.quiet));
            let h = spawn_node(NodeOptions { listen, coordinator_url: coordinator.clone(), advertise }, log.clone())
                .await
                .map_err(|e| format!("bind {listen}: {e}"))?;
            log.info(format!("internal API on {}; registering with {coordinator}", h.addr));
            shutdown_signal().await;
            h.shutdown();
            Ok(())
        }
        Cmd::Probe { url } => {
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())?;
            let r = client.get(&url).send().await.map_err(|e| e.to_string())?;
            if r.status().is_success() { Ok(()) } else { Err(format!("{url}: HTTP {}", r.status())) }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all();
    if cli.worker_threads > 0 {
        // Signing, key generation and reconstruction run on the blocking pool, and the ledger
        // verifies on rayon's global pool: bound both, so the setting is a CPU allocation.
        rt.worker_threads(cli.worker_threads).max_blocking_threads(cli.worker_threads);
        let _ = rayon::ThreadPoolBuilder::new().num_threads(cli.worker_threads).build_global();
    }
    let rt = match rt.build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("qstate-node: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qstate-node: {e}");
            ExitCode::FAILURE
        }
    }
}
