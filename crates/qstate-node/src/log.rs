//! Minimal line logger: writes to stderr (unless quiet) and keeps the most recent lines in memory so
//! tests can check that no secret material is ever logged. Only public data is passed to it.

use std::collections::VecDeque;
use std::fmt::Display;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Lines kept in memory per sink.
const RING: usize = 4096;

/// Shared destination of log lines.
#[derive(Debug)]
pub struct LogSink {
    ring: Mutex<VecDeque<String>>,
    echo: bool,
}

impl LogSink {
    /// A sink; `echo` also prints every line to stderr.
    pub fn new(echo: bool) -> Arc<Self> {
        Arc::new(LogSink { ring: Mutex::new(VecDeque::with_capacity(256)), echo })
    }

    /// Copy of the lines currently held (oldest first).
    pub fn lines(&self) -> Vec<String> {
        crate::util::lock(&self.ring).iter().cloned().collect()
    }
}

/// A named handle on a sink.
#[derive(Clone, Debug)]
pub struct Logger {
    name: Arc<str>,
    sink: Arc<LogSink>,
}

impl Logger {
    /// Logger writing lines prefixed `[name]` to `sink`.
    pub fn new(name: impl Into<String>, sink: Arc<LogSink>) -> Self {
        Logger { name: name.into().into(), sink }
    }

    /// Same sink, another name.
    pub fn named(&self, name: impl Into<String>) -> Self {
        Logger { name: name.into().into(), sink: self.sink.clone() }
    }

    /// The sink.
    pub fn sink(&self) -> &Arc<LogSink> {
        &self.sink
    }

    /// Write one line.
    pub fn info(&self, msg: impl Display) {
        let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let line = format!("{ms} [{}] {msg}", self.name);
        if self.sink.echo {
            eprintln!("{line}");
        }
        let mut ring = crate::util::lock(&self.sink.ring);
        if ring.len() == RING {
            ring.pop_front();
        }
        ring.push_back(line);
    }
}
