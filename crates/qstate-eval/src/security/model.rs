//! What the design claims for a given simulator configuration, so the checks can tell a broken
//! claim (FAIL) from a configuration outside the claims (BOUNDARY).
//!
//! The claims (DESIGN.md "Two layers", sim module docs): with honest dealers and perfect erasure,
//!
//! * **custody confidentiality**: the adversary learns the custody secret only if it collects `t`
//!   shares of one share epoch;
//! * **signing**: the adversary can sign only while it holds `t` current keys of one key epoch, and a
//!   fresh-entropy rotation heals keys it stole before the rotation. Keys are reached two ways: by
//!   reading seeds, and (qstate's Layer B, `SimConfig::custody_of_seeds`) by rebuilding them from
//!   `t` custody shares of a sharing whose seeds are still current, so whenever custody is not
//!   guaranteed, signing is not either;
//! * **liveness**: the honest side can sign and refresh while at least `t` nodes are up;
//! * **custody integrity**: holds only with honest dealers (no post-quantum verifiable refresh, G2).
//!
//! The adversary corrupts `k` nodes per action and acts once every `c` epochs, so in any window of
//! `w` consecutive epochs it reaches at most `min(reach, k * ceil(w / c))` distinct nodes, where
//! `reach` is how many nodes its strategy can ever touch. If that budget is below `t` for the
//! window that matters (a share epoch, widened by stale shares it can read; a key epoch), the claim
//! is a guarantee for this configuration and any compromise is a FAIL. Otherwise the configuration
//! is at or beyond the boundary and the check reports what happened (BOUNDARY).

use qstate::sim::{RatchetMode, SimConfig};

use crate::results::Status;

/// A claim for one property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The design guarantees the property for this configuration (reason).
    Guaranteed(String),
    /// The configuration is outside what the design guarantees (reason).
    NotGuaranteed(String),
}

impl Claim {
    /// True for [`Claim::Guaranteed`].
    pub fn guaranteed(&self) -> bool {
        matches!(self, Claim::Guaranteed(_))
    }

    /// The reason text.
    pub fn reason(&self) -> &str {
        match self {
            Claim::Guaranteed(r) | Claim::NotGuaranteed(r) => r,
        }
    }

    /// Status given how many samples showed a compromise of the property.
    pub fn status(&self, compromised: u64) -> Status {
        match (self.guaranteed(), compromised) {
            (true, 0) => Status::Pass,
            (true, _) => Status::Fail,
            (false, _) => Status::Boundary,
        }
    }
}

/// Claims for one configuration.
#[derive(Clone, Debug)]
pub struct Prediction {
    /// The adversary does not learn the custody secret.
    pub custody: Claim,
    /// The adversary never holds `t` current signing keys.
    pub signing: Claim,
    /// At least `t` nodes stay up (honest signing and refresh possible).
    pub liveness: Claim,
    /// The shared custody value stays the secret.
    pub integrity: Claim,
}

/// Configured cadence of one sweep row: refreshes and key rotations per hour at refresh interval
/// `interval_ms` (0 = never) with a rotation every `rotation_every` refreshes (0 = never; none
/// either when the ratchet is off), and the rotation period in ms (`None` = keys never rotate).
///
/// Rates come from the configuration, not from event counts inside the short simulated horizon:
/// counting events in a 40 s run drops the boundary at the end of the run and every rotation whose
/// period exceeds the horizon (review finding: rotations per hour read 0 at 4000 ms).
pub fn configured_rates(interval_ms: u64, rotation_every: u64, ratchet: RatchetMode) -> (f64, f64, Option<u64>) {
    if interval_ms == 0 {
        return (0.0, 0.0, None);
    }
    let rph = 3_600_000.0 / interval_ms as f64;
    if rotation_every == 0 || ratchet == RatchetMode::Off {
        return (rph, 0.0, None);
    }
    (rph, rph / rotation_every as f64, Some(interval_ms.saturating_mul(rotation_every)))
}

/// Most distinct nodes reachable in a window of `window` epochs.
pub fn budget(k: u64, reach: u64, window: u64, every: u64) -> u64 {
    k.saturating_mul(window.div_ceil(every.max(1))).min(reach)
}

/// The claims for `c`.
pub fn predict(c: &SimConfig) -> Prediction {
    let (n, t, k) = (c.n as u64, c.t as u64, c.k as u64);
    let caps = c.capabilities;
    let reach = c.strategy.reach(c.n, c.t, c.k) as u64;
    let every = c.compromise_every.max(1);
    // Crashing k >= n - t + 1 nodes leaves fewer than t live: refresh and rotation stall.
    let stall_at = n - t + 1;
    let stalls = caps.crash && k >= stall_at;
    let acts = |w: u64| w.div_ceil(every);

    let custody = if !caps.read_shares && !(caps.memory_snapshot && c.retained_stale_epochs > 0) {
        Claim::Guaranteed("the adversary cannot read custody shares".into())
    } else if stalls && c.refresh_period > 0 {
        Claim::NotGuaranteed(format!(
            "crashing k = {k} >= n - t + 1 = {stall_at} nodes per action leaves fewer than t live nodes, so refreshes stall and share epochs last longer"
        ))
    } else {
        let stale = if caps.memory_snapshot { c.retained_stale_epochs } else { 0 };
        let w = if c.refresh_period == 0 { c.epochs } else { c.refresh_period.saturating_mul(1 + stale) };
        let b = budget(k, reach, w, every);
        let what = if c.refresh_period == 0 {
            format!("no refresh: one share epoch spans all {w} epochs")
        } else if stale > 0 {
            format!(
                "shares of one share epoch stay readable for {w} epochs (refresh period {} x (1 + {stale} retained stale epochs))",
                c.refresh_period
            )
        } else {
            format!("one share epoch lasts {w} epoch(s)")
        };
        let text = format!(
            "{what}; the adversary reaches at most min(reach {reach}, k {k} x {} action(s)) = {b} distinct shares of one share epoch",
            acts(w)
        );
        if b < t {
            Claim::Guaranteed(format!("{text} < t = {t}"))
        } else {
            Claim::NotGuaranteed(format!("{text} >= t = {t}"))
        }
    };

    let via_custody = c.custody_of_seeds && !custody.guaranteed();
    let signing = if via_custody {
        Claim::NotGuaranteed(format!(
            "custody shares are Shamir shares of every node's signing seed (DESIGN.md Layer B), and custody is not guaranteed ({}): rebuilding a sharing whose seeds are current gives every current key",
            custody.reason()
        ))
    } else if !caps.read_seed {
        Claim::Guaranteed(if c.custody_of_seeds {
            "the adversary cannot read node seeds (signing keys), and custody (which shares those seeds) is guaranteed"
                .into()
        } else {
            "the adversary cannot read node seeds (signing keys)".into()
        })
    } else if stalls && c.key_period().is_some() {
        Claim::NotGuaranteed(format!(
            "crashing k = {k} >= n - t + 1 = {stall_at} nodes per action stalls refreshes and with them key rotations"
        ))
    } else {
        let (w, what) = match (c.ratchet, c.key_period()) {
            (RatchetMode::FreshEntropy, Some(p)) => (p, format!("keys rotate with fresh entropy every {p} epoch(s)")),
            (RatchetMode::Deterministic, Some(_)) => (
                c.epochs,
                "a deterministic ratchet gives no healing: a stolen seed is followed forward, so keys act as static"
                    .into(),
            ),
            _ => (c.epochs, "keys never rotate (static keys)".into()),
        };
        let b = budget(k, reach, w, every);
        let text = format!(
            "{what}; the adversary reaches at most min(reach {reach}, k {k} x {} action(s)) = {b} keys of one key epoch",
            acts(w)
        );
        if b < t {
            Claim::Guaranteed(format!("{text} < t = {t}"))
        } else {
            Claim::NotGuaranteed(format!("{text} >= t = {t}"))
        }
    };

    let liveness = if !caps.crash {
        Claim::Guaranteed("the adversary cannot crash nodes".into())
    } else if n - k.min(n) >= t {
        Claim::Guaranteed(format!("at most k = {k} nodes are down at once, leaving {} >= t = {t} live", n - k.min(n)))
    } else {
        Claim::NotGuaranteed(format!("crashing k = {k} >= n - t + 1 = {stall_at} nodes leaves fewer than t = {t} live"))
    };

    let integrity = match caps.malicious_dealer {
        None => Claim::Guaranteed("dealers are honest (the design's assumption)".into()),
        Some(a) => Claim::NotGuaranteed(format!(
            "a malicious dealer ({}) violates the honest-dealer assumption: refresh is not verifiable post-quantum (gap G2)",
            a.label()
        )),
    };

    Prediction { custody, signing, liveness, integrity }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qstate::sim::{Capabilities, Strategy};

    #[test]
    fn budgets() {
        assert_eq!(budget(1, 5, 1, 1), 1);
        assert_eq!(budget(1, 5, 10, 1), 5);
        assert_eq!(budget(2, 5, 3, 2), 4);
        assert_eq!(budget(2, 2, 30, 1), 2);
    }

    #[test]
    fn defaults_predict_custody_safe_signing_not() {
        // 3-of-5, one node per epoch, refresh every epoch, rotation every 10 refreshes.
        let c = SimConfig::new(5, 3, 1, 40)
            .with_rotation_every_refreshes(10)
            .with_capabilities(Capabilities::from_names(&["read-shares", "read-seed"]).unwrap());
        let p = predict(&c);
        assert!(p.custody.guaranteed(), "{p:?}");
        assert!(!p.signing.guaranteed(), "{p:?}");
        assert!(p.liveness.guaranteed() && p.integrity.guaranteed());
        // Rotation every refresh: signing is guaranteed too.
        let p = predict(&c.clone().with_rotation_every_refreshes(1));
        assert!(p.signing.guaranteed());
        // A fixed set of 2 < t nodes is harmless even against static keys.
        let p = predict(&SimConfig::new(5, 3, 2, 40).with_strategy(Strategy::Fixed(vec![1, 2])).static_baseline());
        assert!(p.custody.guaranteed() && p.signing.guaranteed(), "{p:?}");
        assert_eq!(Claim::Guaranteed(String::new()).status(1), Status::Fail);
        // Review fix: share reads alone reach the signing keys when custody shares are of seeds.
        let shares_only = SimConfig::new(5, 3, 3, 4)
            .with_capabilities(Capabilities::from_names(&["read-shares"]).unwrap())
            .with_custody_of_seeds(true);
        let p = predict(&shares_only);
        assert!(!p.custody.guaranteed() && !p.signing.guaranteed(), "{p:?}");
        assert!(p.signing.reason().contains("Layer B"));
        // Without the coupling (abstract custody secret) the old claim stands.
        assert!(predict(&shares_only.clone().with_custody_of_seeds(false)).signing.guaranteed());
        assert_eq!(Claim::NotGuaranteed(String::new()).status(0), Status::Boundary);
    }
}
