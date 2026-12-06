//! `qstate`: command-line client for the qstate lab REST API, plus offline commands.
//!
//! ```text
//! qstate status                              # network status (GET /api/v1/network)
//! qstate config set network.refresh_interval_ms=250 latency.mean_ms=5
//! qstate reset --nodes 7 --threshold 4 --suite mldsa65
//! qstate tx submit --amount 5 | --data-bytes 256 | --replay 3
//! qstate workload run --count 500 --rate 50 --payload data --payload-bytes 512 --wait
//! qstate compromise 2 --capabilities read-shares,read-seed
//! qstate events tail --replay 20
//! qstate keygen --suite mldsa65 --out key.json      # offline, synthetic test key
//! qstate sign --key key.json --message "hello" --out sig.hex
//! qstate verify --pubkey key.pub.json --message "hello" --sig sig.hex
//! qstate sim --config scenarios/baseline.toml        # security suite in this process (qstate-eval security)
//! qstate bench --set bench.iterations=20             # benchmarks in this process (qstate-eval bench)
//! qstate eval all --config scenarios/baseline.toml   # any qstate-eval command in this process
//! qstate bench --remote --kind network --wait        # run on the lab (POST /api/v1/bench/run)
//! qstate reports                                     # reports on the lab; `reports get <id>.html --out r.html`
//! qstate reports cancel <id>                         # stop a run started on the lab
//! ```
//!
//! The API base URL comes from `--api` or `QSTATE_API` (default `http://localhost:8080`). Exit code
//! 0 on success, 1 when the API answers an error (printed to stderr), a signature does not verify, or
//! an evaluation run has a FAIL check or a section that could not complete, 2 for usage errors.
//! Experimental research software. Not audited. Not production-certified.
#![forbid(unsafe_code)]

mod api;
mod keys;

use std::alloc::System;
use std::path::PathBuf;
use std::process::ExitCode;

use cap::Cap;

use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

use crate::api::{CliError, Client};

/// Counting allocator, so local evaluation runs can report heap figures (see qstate-eval).
#[global_allocator]
static ALLOC: Cap<System> = Cap::new(System, usize::MAX);

struct CapProbe;

impl qstate_eval::resources::HeapProbe for CapProbe {
    fn live_bytes(&self) -> u64 {
        ALLOC.allocated() as u64
    }
    fn peak_bytes(&self) -> u64 {
        ALLOC.max_allocated() as u64
    }
    fn total_allocated_bytes(&self) -> u64 {
        ALLOC.total_allocated() as u64
    }
    fn describe(&self) -> String {
        "cap 0.1.2 (stats) counting allocator over the system allocator".into()
    }
}

static PROBE: CapProbe = CapProbe;

#[derive(Parser)]
#[command(
    name = "qstate",
    version,
    about = "qstate lab client and offline synthetic-key tools",
    long_about = "qstate lab client and offline synthetic-key tools.\n\nExperimental research software. Not audited. Not production-certified."
)]
struct Cli {
    /// Base URL of the lab's public API.
    #[arg(long, global = true, env = "QSTATE_API", default_value = "http://localhost:8080")]
    api: String,
    /// Print compact JSON instead of pretty JSON.
    #[arg(long, global = true)]
    compact: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Network status.
    Status,
    /// Liveness of the API process.
    Health,
    /// All nodes, or one node with its live counters.
    Nodes {
        /// Node id.
        id: Option<u8>,
    },
    /// Read or change the live configuration.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Set up a new network (new keys, ledger, custody; metrics and adversary cleared).
    Reset(ResetArgs),
    /// Run one custody refresh round now.
    Refresh,
    /// Rotate the key set now.
    Rotate,
    /// Key and custody epochs with history.
    Epochs {
        /// History records to show.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Simulated crash of a node (memory wiped).
    Crash {
        /// Node id.
        id: u8,
    },
    /// Recover a crashed node from t helpers' custody shares.
    Recover {
        /// Node id.
        id: u8,
    },
    /// Simulated compromise (memory read) of a node.
    Compromise {
        /// Node id.
        id: u8,
        /// read-shares, read-seed, memory-snapshot (comma separated; default from the config).
        #[arg(long, value_delimiter = ',')]
        capabilities: Option<Vec<String>>,
    },
    /// Simulated adversary state (or clear it with --reset).
    Adversary {
        /// Forget every capture.
        #[arg(long)]
        reset: bool,
    },
    /// Transactions.
    Tx {
        #[command(subcommand)]
        cmd: TxCmd,
    },
    /// Synthetic workloads.
    Workload {
        #[command(subcommand)]
        cmd: WorkloadCmd,
    },
    /// Server-sent events.
    Events {
        #[command(subcommand)]
        cmd: EventsCmd,
    },
    /// Metrics (p50/p95/p99 from raw samples, bytes, CPU, memory), or the raw samples.
    Metrics {
        /// Print the raw samples instead of the summaries.
        #[arg(long)]
        samples: bool,
    },
    /// Ledger state.
    Ledger,
    /// OFFLINE: generate a synthetic key pair into a file.
    Keygen(keys::KeygenArgs),
    /// OFFLINE: sign a message with a synthetic key file.
    Sign(keys::SignArgs),
    /// OFFLINE: verify a signature.
    Verify(keys::VerifyArgs),
    /// OFFLINE: list every signature suite id.
    Suites,
    /// Security suite (qstate-eval security) in this process, or on the lab with --remote.
    ///
    /// Put --remote / --wait first; the remaining arguments are qstate-eval options
    /// (--config FILE, --set KEY=VALUE, --only ID,ID, --out DIR, --format F,F, --run-id ID, --quiet).
    Sim {
        /// Start the run on the lab (POST /api/v1/sim/run) instead of in this process.
        #[arg(long)]
        remote: bool,
        /// With --remote: wait until the run finishes and print its job record.
        #[arg(long)]
        wait: bool,
        /// qstate-eval options.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Performance runs (qstate-eval bench | network | tradeoff | all) in this process, or on the lab
    /// with --remote. Put --remote / --wait / --kind first; the rest are qstate-eval options.
    Bench {
        /// Start the run on the lab (POST /api/v1/bench/run) instead of in this process.
        #[arg(long)]
        remote: bool,
        /// With --remote: wait until the run finishes and print its job record.
        #[arg(long)]
        wait: bool,
        /// bench | network | tradeoff | all
        #[arg(long, default_value = "bench")]
        kind: String,
        /// qstate-eval options.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Any qstate-eval command in this process (default `all`), e.g.
    /// `qstate eval all --config scenarios/baseline.toml` or `qstate eval config --defaults`.
    Eval {
        /// qstate-eval command and options.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Evaluation reports on the lab (GET /api/v1/reports), or download one file.
    Reports {
        #[command(subcommand)]
        cmd: Option<ReportsCmd>,
    },
}

#[derive(Subcommand)]
enum ReportsCmd {
    /// Download `<id>.json`, `.md`, `.html`, `.toml` or `.csv` (index, or one table with --table).
    Get {
        /// File, e.g. all-20261206T080000Z.html
        file: String,
        /// CSV table name (with a .csv file).
        #[arg(long)]
        table: Option<String>,
        /// Write to this path instead of standard output.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Stop a running evaluation job (POST /api/v1/reports/{id}/cancel).
    Cancel {
        /// Run id, e.g. bench-20261206T080000Z
        id: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the configuration.
    Get,
    /// Change live settings: `dotted.key=value` pairs (values parsed as JSON, else strings).
    Set {
        /// e.g. network.refresh_interval_ms=250 latency.loss=0.01 adversary.strategy=sliding-window
        #[arg(required_unless_present = "json")]
        pairs: Vec<String>,
        /// A whole JSON merge patch instead of pairs.
        #[arg(long)]
        json: Option<String>,
    },
}

#[derive(Args)]
struct ResetArgs {
    /// Number of nodes.
    #[arg(long)]
    nodes: Option<u8>,
    /// Threshold.
    #[arg(long)]
    threshold: Option<u8>,
    /// Suite id.
    #[arg(long)]
    suite: Option<String>,
    /// Further `dotted.key=value` settings.
    #[arg(long = "set")]
    set: Vec<String>,
}

#[derive(Subcommand)]
enum TxCmd {
    /// Submit one synthetic transaction (default: transfer of 1).
    Submit {
        /// Transfer this amount.
        #[arg(long, conflicts_with_all = ["data_bytes", "data_hex", "replay"])]
        amount: Option<u64>,
        /// Record this many synthetic data bytes.
        #[arg(long, conflicts_with_all = ["data_hex", "replay"])]
        data_bytes: Option<usize>,
        /// Record exactly these bytes (hex).
        #[arg(long, conflicts_with = "replay")]
        data_hex: Option<String>,
        /// Resubmit the stored signed transaction with this sequence number (expect a rejection).
        #[arg(long)]
        replay: Option<u64>,
    },
    /// Recent verdicts.
    List {
        /// How many.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum WorkloadCmd {
    /// Start a workload.
    Run {
        /// Transactions to submit.
        #[arg(long, default_value_t = 100)]
        count: u64,
        /// Submissions per second (0 = unthrottled).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// transfer | data
        #[arg(long, default_value = "transfer")]
        payload: String,
        /// Data payload size.
        #[arg(long, default_value_t = 256)]
        payload_bytes: usize,
        /// Transfer amount.
        #[arg(long, default_value_t = 1)]
        amount: u64,
        /// Use the uploaded workload instead of generated items.
        #[arg(long)]
        uploaded: bool,
        /// Wait until it finishes and print the final status.
        #[arg(long)]
        wait: bool,
    },
    /// Stop the running workload.
    Stop,
    /// Progress.
    Status,
    /// Upload a JSON Lines workload file.
    Upload {
        /// File with one `{"type":"transfer","amount":N}` / `{"type":"data","bytes":N}` /
        /// `{"type":"data","hex":"..."}` per line.
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum EventsCmd {
    /// Print events as they happen.
    Tail {
        /// Replay this many past events first.
        #[arg(long, default_value_t = 0)]
        replay: usize,
        /// Stop after this many events.
        #[arg(long)]
        count: Option<usize>,
    },
}

/// Turn `a.b.c=value` pairs into a nested JSON object (values parsed as JSON, else strings).
fn pairs_to_patch(pairs: &[String]) -> Result<Value, CliError> {
    let mut root = json!({});
    for p in pairs {
        let (k, v) = p.split_once('=').ok_or_else(|| CliError::usage(format!("expected key=value, got {p:?}")))?;
        let value = serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.to_string()));
        let mut cur = &mut root;
        let parts: Vec<&str> = k.split('.').collect();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                return Err(CliError::usage(format!("empty key segment in {k:?}")));
            }
            if i + 1 == parts.len() {
                cur[*part] = value.clone();
            } else {
                if !cur[*part].is_object() {
                    cur[*part] = json!({});
                }
                cur = &mut cur[*part];
            }
        }
    }
    Ok(root)
}

fn run(cli: Cli) -> Result<(), CliError> {
    let c = Client::new(&cli.api, cli.compact)?;
    match cli.cmd {
        Cmd::Status => c.print(c.get("/api/v1/network")?),
        Cmd::Health => c.print(c.get("/api/v1/health")?),
        Cmd::Nodes { id: None } => c.print(c.get("/api/v1/nodes")?),
        Cmd::Nodes { id: Some(id) } => c.print(c.get(&format!("/api/v1/nodes/{id}"))?),
        Cmd::Config { cmd: ConfigCmd::Get } => c.print(c.get("/api/v1/config")?),
        Cmd::Config { cmd: ConfigCmd::Set { pairs, json } } => {
            let patch = match json {
                Some(j) => serde_json::from_str(&j).map_err(|e| CliError::usage(format!("--json: {e}")))?,
                None => pairs_to_patch(&pairs)?,
            };
            c.print(c.send("PUT", "/api/v1/config", Some(patch))?)
        }
        Cmd::Reset(r) => {
            let mut patch = pairs_to_patch(&r.set)?;
            if let Some(n) = r.nodes {
                patch["nodes"] = json!(n);
            }
            if let Some(t) = r.threshold {
                patch["threshold"] = json!(t);
            }
            if let Some(s) = r.suite {
                patch["suite"] = json!(s);
            }
            c.print(c.send("POST", "/api/v1/network/reset", Some(patch))?)
        }
        Cmd::Refresh => c.print(c.send("POST", "/api/v1/epochs/refresh", None)?),
        Cmd::Rotate => c.print(c.send("POST", "/api/v1/epochs/rotate", None)?),
        Cmd::Epochs { limit } => c.print(c.get(&format!("/api/v1/epochs?limit={limit}"))?),
        Cmd::Crash { id } => c.print(c.send("POST", &format!("/api/v1/nodes/{id}/crash"), None)?),
        Cmd::Recover { id } => c.print(c.send("POST", &format!("/api/v1/nodes/{id}/recover"), None)?),
        Cmd::Compromise { id, capabilities } => {
            let body = capabilities.map(|caps| json!({ "capabilities": caps }));
            c.print(c.send("POST", &format!("/api/v1/nodes/{id}/compromise"), body)?)
        }
        Cmd::Adversary { reset: true } => c.print(c.send("POST", "/api/v1/adversary/reset", None)?),
        Cmd::Adversary { reset: false } => c.print(c.get("/api/v1/adversary")?),
        Cmd::Tx { cmd: TxCmd::Submit { amount, data_bytes, data_hex, replay } } => {
            let body = match (amount, data_bytes, data_hex, replay) {
                (_, _, _, Some(seq)) => json!({"type": "replay", "seq": seq}),
                (_, _, Some(h), _) => json!({"type": "data", "hex": h}),
                (_, Some(n), _, _) => json!({"type": "data", "bytes": n}),
                (a, _, _, _) => json!({"type": "transfer", "amount": a.unwrap_or(1)}),
            };
            c.print(c.send("POST", "/api/v1/transactions", Some(body))?)
        }
        Cmd::Tx { cmd: TxCmd::List { limit } } => c.print(c.get(&format!("/api/v1/transactions?limit={limit}"))?),
        Cmd::Workload { cmd: WorkloadCmd::Run { count, rate, payload, payload_bytes, amount, uploaded, wait } } => {
            let body = json!({
                "source": if uploaded { "uploaded" } else { "synthetic" },
                "count": count,
                "rate_per_s": rate,
                "payload": payload,
                "payload_bytes": payload_bytes,
                "amount": amount,
            });
            let started = c.send("POST", "/api/v1/workload/start", Some(body))?;
            if !wait {
                return c.print(started);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let s = c.get("/api/v1/workload")?;
                if s["running"] == false {
                    return c.print(s);
                }
            }
        }
        Cmd::Workload { cmd: WorkloadCmd::Stop } => c.print(c.send("POST", "/api/v1/workload/stop", None)?),
        Cmd::Workload { cmd: WorkloadCmd::Status } => c.print(c.get("/api/v1/workload")?),
        Cmd::Workload { cmd: WorkloadCmd::Upload { file } } => {
            let text = std::fs::read(&file).map_err(|e| CliError::usage(format!("{}: {e}", file.display())))?;
            c.print(c.send_raw("POST", "/api/v1/workload/upload", text, "application/x-ndjson")?)
        }
        Cmd::Events { cmd: EventsCmd::Tail { replay, count } } => c.tail(replay, count),
        Cmd::Metrics { samples: false } => c.print(c.get("/api/v1/metrics")?),
        Cmd::Metrics { samples: true } => c.print(c.get("/api/v1/metrics/samples")?),
        Cmd::Ledger => c.print(c.get("/api/v1/ledger")?),
        Cmd::Keygen(a) => keys::keygen(a, &c),
        Cmd::Sign(a) => keys::sign(a),
        Cmd::Verify(a) => keys::verify(a),
        Cmd::Suites => keys::suites(&c),
        Cmd::Sim { remote: false, wait, args } => local_eval("security", &args, wait),
        Cmd::Bench { remote: false, wait, kind, args } => {
            check_kind(&kind)?;
            local_eval(&kind, &args, wait)
        }
        Cmd::Sim { remote: true, wait, args } => remote_eval(&c, "/api/v1/sim/run", "security", &args, wait),
        Cmd::Bench { remote: true, wait, kind, args } => {
            check_kind(&kind)?;
            remote_eval(&c, "/api/v1/bench/run", &kind, &args, wait)
        }
        Cmd::Eval { args } => {
            let mut a = args.clone();
            if a.first().is_none_or(|x| x.starts_with('-')) {
                a.insert(0, "all".into());
            }
            exit_of(qstate_eval::cli::run(&a, command_line()))
        }
        Cmd::Reports { cmd: None } => c.print(c.get("/api/v1/reports")?),
        Cmd::Reports { cmd: Some(ReportsCmd::Cancel { id }) } => {
            c.print(c.send("POST", &format!("/api/v1/reports/{id}/cancel"), None)?)
        }
        Cmd::Reports { cmd: Some(ReportsCmd::Get { file, table, out }) } => {
            let path = match &table {
                Some(t) => format!("/api/v1/reports/{file}?table={t}"),
                None => format!("/api/v1/reports/{file}"),
            };
            let bytes = c.get_bytes(&path)?;
            match out {
                Some(p) => std::fs::write(&p, &bytes).map_err(|e| CliError::failed(format!("{}: {e}", p.display()))),
                None => {
                    use std::io::Write as _;
                    std::io::stdout().write_all(&bytes).map_err(|e| CliError::failed(e.to_string()))
                }
            }
        }
    }
}

fn check_kind(kind: &str) -> Result<(), CliError> {
    if ["bench", "network", "tradeoff", "all"].contains(&kind) {
        Ok(())
    } else {
        Err(CliError::usage(format!("--kind must be bench, network, tradeoff or all, not {kind:?}")))
    }
}

/// This process's command line as typed (program name without its path).
fn command_line() -> Vec<String> {
    std::iter::once("qstate".to_string()).chain(std::env::args().skip(1)).collect()
}

/// Exit code of a qstate-eval run as a CLI result (the run printed its own messages).
fn exit_of(code: ExitCode) -> Result<(), CliError> {
    if code == ExitCode::SUCCESS {
        Ok(())
    } else if code == ExitCode::from(1) {
        Err(CliError {
            code: 1,
            message: "the evaluation run has a FAIL check or a section that could not complete (see its report)".into(),
        })
    } else {
        Err(CliError { code: 2, message: "the evaluation run did not start (see the message above)".into() })
    }
}

/// Run qstate-eval `kind` in this process with `args` (qstate-eval options).
fn local_eval(kind: &str, args: &[String], wait: bool) -> Result<(), CliError> {
    if wait {
        return Err(CliError::usage("--wait applies to --remote runs (local runs always wait)"));
    }
    if args.iter().any(|a| a == "--remote" || a == "--wait" || a == "--kind") {
        return Err(CliError::usage("put --remote, --wait and --kind before the qstate-eval options"));
    }
    let mut a = vec![kind.to_string()];
    a.extend(args.iter().cloned());
    exit_of(qstate_eval::cli::run(&a, command_line()))
}

/// The JSON body of a remote run from qstate-eval-style options (--config, --set, --only).
fn remote_body(kind: &str, args: &[String]) -> Result<Value, CliError> {
    let mut body = json!({ "kind": kind });
    let mut sets = Vec::new();
    let mut only = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |n: &str| it.next().cloned().ok_or_else(|| CliError::usage(format!("{n} needs a value")));
        match a.as_str() {
            "--set" | "-s" => sets.push(val("--set")?),
            "--only" => only.extend(val("--only")?.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty())),
            "--config" | "-c" => {
                let p = PathBuf::from(val("--config")?);
                let cfg = qstate_eval::ScenarioConfig::from_path(&p).map_err(|e| CliError::usage(e.to_string()))?;
                let mut v = serde_json::to_value(&cfg).map_err(|e| CliError::usage(e.to_string()))?;
                if let Some(o) = v.as_object_mut() {
                    o.remove("report");
                }
                body["config"] = v;
                body["from_lab"] = json!(false);
            }
            other => {
                return Err(CliError::usage(format!(
                    "{other}: remote runs take --config FILE, --set KEY=VALUE and --only ID,ID (the lab chooses the output)"
                )));
            }
        }
    }
    if !sets.is_empty() {
        body["set"] = json!(sets);
    }
    if !only.is_empty() {
        body["only"] = json!(only);
    }
    Ok(body)
}

/// Start a run on the lab; with `wait`, poll until it ends and print its job record.
fn remote_eval(c: &Client, path: &str, kind: &str, args: &[String], wait: bool) -> Result<(), CliError> {
    let started = c.send("POST", path, Some(remote_body(kind, args)?))?;
    if !wait {
        return c.print(started);
    }
    let id = started["job"]["id"].as_str().unwrap_or("").to_string();
    eprintln!("qstate: started run {id}; waiting (GET /api/v1/reports)");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(2));
        let v = c.get("/api/v1/reports")?;
        let job = v["jobs"].as_array().and_then(|a| a.iter().find(|j| j["id"] == id.as_str())).cloned();
        match job {
            Some(j) if j["status"] != "running" => {
                let ok = j["status"] == "succeeded";
                c.print(j)?;
                return if ok { Ok(()) } else { Err(CliError::failed(format!("run {id} did not succeed"))) };
            }
            Some(_) => {}
            None => return Err(CliError::failed(format!("run {id} is not listed by the lab any more"))),
        }
    }
}

fn main() -> ExitCode {
    qstate_eval::resources::register_heap_probe(&PROBE);
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qstate: {}", e.message);
            ExitCode::from(e.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn dotted_pairs_become_a_merge_patch() {
        let p = pairs_to_patch(&[
            "network.refresh_interval_ms=250".into(),
            "latency.loss=0.01".into(),
            "adversary.strategy=sliding-window".into(),
            "adversary.capabilities=[\"read-seed\"]".into(),
            "network.suite=mldsa65".into(),
        ])
        .unwrap();
        assert_eq!(
            p,
            json!({
                "network": {"refresh_interval_ms": 250, "suite": "mldsa65"},
                "latency": {"loss": 0.01},
                "adversary": {"strategy": "sliding-window", "capabilities": ["read-seed"]},
            })
        );
        assert!(pairs_to_patch(&["novalue".into()]).is_err());
        assert!(pairs_to_patch(&["a..b=1".into()]).is_err());
    }

    #[test]
    fn eval_commands_parse_and_reject_bad_input() {
        // Unknown qstate-eval option: usage error (2), nothing runs.
        let cli = Cli::try_parse_from(["qstate", "bench", "--threads", "4"]).unwrap();
        assert_eq!(run(cli).unwrap_err().code, 2);
        let cli = Cli::try_parse_from(["qstate", "bench", "--kind", "nope"]).unwrap();
        assert_eq!(run(cli).unwrap_err().code, 2);
        let cli = Cli::try_parse_from(["qstate", "sim", "--set", "network.nodes=0"]).unwrap();
        assert_eq!(run(cli).unwrap_err().code, 2);
        // Remote bodies.
        let b = remote_body("bench", &["--set".into(), "bench.iterations=5".into(), "--only".into(), "replay".into()])
            .unwrap();
        assert_eq!(b, json!({"kind": "bench", "set": ["bench.iterations=5"], "only": ["replay"]}));
        assert!(remote_body("bench", &["--out".into(), "x".into()]).is_err());
    }
}
