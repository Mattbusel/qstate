//! The `lab` role: a coordinator and `n` nodes in one process, talking over real localhost HTTP
//! through the same serialization and latency-injection layer as a distributed deployment.
//!
//! Lab mode is also where the simulated adversary can copy node memory in-process (lab proof), and
//! where tests reach the [`Lab::secret_snapshot`] hook.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::LabConfig;
use crate::coordinator::{Coordinator, Mode};
use crate::log::{LogSink, Logger};
use crate::node::{NodeHandle, NodeOptions, NodeShared, spawn_node};
use crate::util::lock;

/// In-process nodes of a lab, spawned on demand.
pub struct LabNodes {
    log: Logger,
    nodes: tokio::sync::Mutex<Vec<NodeHandle>>,
    by_url: Mutex<HashMap<String, Arc<NodeShared>>>,
    order: Mutex<Vec<String>>,
}

impl LabNodes {
    pub(crate) fn new(log: Logger) -> Self {
        LabNodes {
            log,
            nodes: tokio::sync::Mutex::new(Vec::new()),
            by_url: Mutex::new(HashMap::new()),
            order: Mutex::new(Vec::new()),
        }
    }

    /// Make sure at least `n` nodes run (they register with `coordinator_url` themselves).
    pub(crate) async fn ensure(&self, n: u8, coordinator_url: &str) -> Result<(), String> {
        let mut nodes = self.nodes.lock().await;
        while nodes.len() < n as usize {
            let i = nodes.len() + 1;
            let opts = NodeOptions {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                coordinator_url: coordinator_url.to_string(),
                advertise: None,
            };
            let h = spawn_node(opts, self.log.named(format!("lab-node-{i}")))
                .await
                .map_err(|e| format!("spawn lab node: {e}"))?;
            let url = format!("http://127.0.0.1:{}", h.addr.port());
            lock(&self.by_url).insert(url.clone(), h.shared.clone());
            lock(&self.order).push(url);
            nodes.push(h);
        }
        Ok(())
    }

    /// Sort registered URLs into spawn order (unknown URLs last, in their current order).
    pub(crate) fn order_by_spawn(&self, urls: &mut [String]) {
        let order = lock(&self.order);
        urls.sort_by_key(|u| order.iter().position(|o| o == u).unwrap_or(usize::MAX));
    }

    /// The in-process node behind `url` (for the adversary's memory reads).
    pub(crate) fn node(&self, url: &str) -> Option<Arc<NodeShared>> {
        lock(&self.by_url).get(url).cloned()
    }

    /// Every lab node.
    pub(crate) fn all(&self) -> Vec<Arc<NodeShared>> {
        lock(&self.by_url).values().cloned().collect()
    }

    pub(crate) async fn shutdown(&self) {
        for n in self.nodes.lock().await.iter() {
            n.shutdown();
        }
    }
}

/// How to start a lab.
#[derive(Clone, Debug)]
pub struct LabOptions {
    /// Public API address (port 0 = any free port).
    pub public_addr: SocketAddr,
    /// Coordinator internal API address (port 0 = any free port).
    pub internal_addr: SocketAddr,
    /// Initial configuration.
    pub config: LabConfig,
    /// Print log lines to stderr.
    pub echo_logs: bool,
}

impl Default for LabOptions {
    fn default() -> Self {
        LabOptions {
            public_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            internal_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            config: LabConfig::default(),
            echo_logs: true,
        }
    }
}

/// A running lab.
pub struct Lab {
    /// The coordinator.
    pub coordinator: Arc<Coordinator>,
    /// Bound public API address.
    pub public_addr: SocketAddr,
    /// Bound internal API address.
    pub internal_addr: SocketAddr,
    nodes: Arc<LabNodes>,
    sink: Arc<LogSink>,
    tasks: Vec<JoinHandle<()>>,
}

impl Lab {
    /// Bind both APIs, start the nodes and set the network up. Returns once the network is ready
    /// (or with the setup error).
    pub async fn start(opts: LabOptions) -> Result<Lab, String> {
        opts.config.validate()?;
        let sink = LogSink::new(opts.echo_logs);
        let log = Logger::new("coordinator", sink.clone());
        let nodes = Arc::new(LabNodes::new(log.named("lab-node")));
        let public =
            TcpListener::bind(opts.public_addr).await.map_err(|e| format!("bind {}: {e}", opts.public_addr))?;
        let internal =
            TcpListener::bind(opts.internal_addr).await.map_err(|e| format!("bind {}: {e}", opts.internal_addr))?;
        let public_addr = public.local_addr().map_err(|e| e.to_string())?;
        let internal_addr = internal.local_addr().map_err(|e| e.to_string())?;
        let internal_url = format!("http://{internal_addr}");
        let coordinator =
            Coordinator::new(Mode::Lab, opts.config.clone(), log.clone(), Some(nodes.clone()), internal_url);
        let tasks = coordinator.clone().serve(public, internal);
        coordinator.setup().await.map_err(|e| e.to_string())?;
        log.info(format!("lab ready: public API http://{public_addr}/api/v1 (internal {internal_addr})"));
        Ok(Lab { coordinator, public_addr, internal_addr, nodes, sink, tasks })
    }

    /// `http://addr` of the public API.
    pub fn public_url(&self) -> String {
        format!("http://{}", self.public_addr)
    }

    /// Log lines kept in memory (coordinator and nodes).
    pub fn log_lines(&self) -> Vec<String> {
        self.sink.lines()
    }

    /// TEST HOOK: every secret byte string held right now by any lab node, labelled (seeds,
    /// custody shares and their encodings, commitment salts, buffered deals and refresh
    /// contributions, recovery shares). In-process only; no API exposes it. Tests use it to prove
    /// that no secret ever appears in API output, events or logs.
    #[doc(hidden)]
    pub fn secret_snapshot(&self) -> Vec<(&'static str, Zeroizing<Vec<u8>>)> {
        self.nodes.all().iter().flat_map(|n| n.secret_snapshot()).collect()
    }

    /// Stop every server and background task.
    pub async fn shutdown(self) {
        for t in &self.tasks {
            t.abort();
        }
        self.coordinator.stop_background();
        self.nodes.shutdown().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
