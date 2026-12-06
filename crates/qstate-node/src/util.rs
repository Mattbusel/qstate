//! Small shared helpers.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Lock a mutex, recovering the data if a panicking thread poisoned it (every critical section in
/// this crate leaves its data consistent before anything can panic).
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read-lock, recovering from poison.
pub fn read<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(|e| e.into_inner())
}

/// Write-lock, recovering from poison.
pub fn write<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(|e| e.into_inner())
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Duration as fractional milliseconds.
pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Duration in whole microseconds (saturating).
pub fn us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// First 8 bytes of a fingerprint as hex, for log lines.
pub fn short(fp: &[u8]) -> String {
    qstate::hash::to_hex(&fp[..8.min(fp.len())])
}

/// Decode public hex (key sets, transactions, authorizations, fingerprints).
pub fn unhex(s: &str, what: &str) -> Result<Vec<u8>, String> {
    qstate::hash::from_hex(s).ok_or_else(|| format!("{what}: invalid hex"))
}
