//! Decides which peers have enough traffic to be worth a direct connection.
//!
//! Keeping a direct path open costs keepalives, and each of them wakes the modem of a mobile
//! device. Quiet peers are therefore better off on the relay, which needs no keepalives of its own
//! per peer.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use parking_lot::Mutex;
use telio_crypto::PublicKey;
use telio_model::{config::DirectMode, features::FeatureOnDemandDirect};
use telio_utils::{Instant, telio_log_debug, telio_log_warn};
use telio_wg::{DynamicWg, WireGuard, uapi::Peer};

/// Speed is averaged over this period
const SPEED_WINDOW: Duration = Duration::from_secs(10);
/// Samples closer together than this are merged
const SAMPLE_PERIOD: Duration = Duration::from_secs(1);
/// Relayed packets are ignored for this long after an upgrade, so going back earlier loses them
const MIN_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Tells whether hole punching towards a peer is wanted
#[cfg_attr(any(test, feature = "mockall"), mockall::automock)]
#[async_trait]
pub trait UpgradeGate: Send + Sync {
    /// Whether a relayed peer should be upgraded to a direct connection
    async fn is_upgrade_wanted(&self, public_key: &PublicKey) -> bool;
}

/// Traffic of every peer, and the decision based on it, unless the peer's mode makes it
pub struct OnDemandDirect {
    upgrade_bytes: u64,
    idle_bytes: u64,
    idle_timeout: Duration,
    meters: Mutex<Meters>,
    /// Only of the peers which don't depend on traffic
    modes: Mutex<HashMap<PublicKey, DirectMode>>,
}

#[derive(Default)]
struct Meters {
    sampled_at: Option<Instant>,
    peers: HashMap<PublicKey, Meter>,
}

struct Meter {
    /// Sum of rx and tx counters at the last sample
    total: u64,
    /// Bytes transferred since the previous sample, not older than `SPEED_WINDOW`
    samples: VecDeque<(Instant, u64)>,
    /// Last sample at which the peer was not idle
    busy_at: Option<Instant>,
}

impl OnDemandDirect {
    pub fn new(config: &FeatureOnDemandDirect) -> Self {
        let window = SPEED_WINDOW.as_secs();
        let mut idle_bytes_per_sec = config.idle_bytes_per_sec;
        if idle_bytes_per_sec > config.upgrade_bytes_per_sec {
            telio_log_warn!(
                "idle_bytes_per_sec is above upgrade_bytes_per_sec, using {} for both",
                config.upgrade_bytes_per_sec
            );
            idle_bytes_per_sec = config.upgrade_bytes_per_sec;
        }
        let mut idle_timeout = Duration::from_secs(config.idle_timeout_secs);
        if idle_timeout < MIN_IDLE_TIMEOUT {
            telio_log_warn!("idle_timeout_secs is too short, using {MIN_IDLE_TIMEOUT:?}");
            idle_timeout = MIN_IDLE_TIMEOUT;
        }
        Self {
            upgrade_bytes: config.upgrade_bytes_per_sec.saturating_mul(window),
            idle_bytes: idle_bytes_per_sec.saturating_mul(window),
            idle_timeout,
            meters: Default::default(),
            modes: Default::default(),
        }
    }

    /// Replace the modes of all peers
    pub fn set_modes(&self, modes: impl IntoIterator<Item = (PublicKey, DirectMode)>) {
        *self.modes.lock() = modes
            .into_iter()
            .filter(|(_, mode)| *mode != DirectMode::OnDemand)
            .collect();
    }

    /// The mode of a peer
    pub fn mode(&self, public_key: &PublicKey) -> DirectMode {
        self.modes
            .lock()
            .get(public_key)
            .copied()
            .unwrap_or_default()
    }

    /// Update the traffic of all peers from the counters reported by WireGuard
    pub fn sample(&self, peers: &BTreeMap<PublicKey, Peer>, now: Instant) {
        let mut meters = self.meters.lock();
        let gap = meters.sampled_at.map(|at| now.duration_since(at));
        let gap = gap.unwrap_or_default();
        meters.sampled_at = Some(now);
        meters.peers.retain(|pk, _| peers.contains_key(pk));
        for (pk, peer) in peers {
            let total = peer
                .rx_bytes
                .unwrap_or_default()
                .saturating_add(peer.tx_bytes.unwrap_or_default());
            let meter = meters.peers.entry(*pk).or_insert_with(|| Meter::new(total));
            let (previous, busy_at) = (meter.total, meter.busy_at);
            meter.sample(total, self.idle_bytes, now, gap);
            // This is what keeps a path direct, so tell which traffic it was
            let quiet = busy_at.map(|at| now.duration_since(at));
            if meter.busy_at == Some(now) && quiet.is_none_or(|q| q > SPEED_WINDOW) {
                telio_log_debug!(
                    "Peer {pk:?} is busy again after {quiet:?}: {} bytes in {SPEED_WINDOW:?}, \
                    total {previous} -> {total} in {gap:?}",
                    meter.window_bytes()
                );
            }
        }
    }

    /// Whether the peer should be directly connected, because of its mode or its traffic. The limit
    /// is lower for a peer which already is, so that it doesn't alternate between the paths.
    pub fn is_direct_wanted(&self, public_key: &PublicKey, is_direct: bool) -> bool {
        match self.mode(public_key) {
            DirectMode::Always => return true,
            DirectMode::Never => return false,
            DirectMode::OnDemand => {}
        }
        let meters = self.meters.lock();
        let (Some(now), Some(meter)) = (meters.sampled_at, meters.peers.get(public_key)) else {
            return false;
        };
        if is_direct {
            meter
                .busy_at
                .is_some_and(|at| now.duration_since(at) < self.idle_timeout)
        } else {
            meter.window_bytes() >= self.upgrade_bytes
        }
    }

    fn is_sample_due(&self, now: Instant) -> bool {
        self.meters
            .lock()
            .sampled_at
            .is_none_or(|at| now.duration_since(at) >= SAMPLE_PERIOD)
    }
}

impl Meter {
    fn new(total: u64) -> Self {
        Self {
            total,
            samples: VecDeque::new(),
            busy_at: None,
        }
    }

    /// `gap` is the time since the previous sample
    fn sample(&mut self, total: u64, idle_bytes: u64, now: Instant, gap: Duration) {
        // Counters start over when a peer is added again
        let bytes = total.checked_sub(self.total).unwrap_or(total);
        let bytes = recent_share(bytes, gap);
        self.total = total;

        if bytes > 0 {
            match self.samples.back_mut() {
                Some((at, sum)) if now.duration_since(*at) < SAMPLE_PERIOD => {
                    *sum = sum.saturating_add(bytes)
                }
                _ => self.samples.push_back((now, bytes)),
            }
        }
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= SPEED_WINDOW)
        {
            self.samples.pop_front();
        }

        if self.window_bytes() >= idle_bytes {
            self.busy_at = Some(now);
        }
    }

    fn window_bytes(&self) -> u64 {
        self.samples
            .iter()
            .fold(0, |sum, (_, bytes)| sum.saturating_add(*bytes))
    }
}

/// How much of what was transferred during `gap` belongs to the last `SPEED_WINDOW`. Nobody reads
/// the counters while a device sleeps, and the keepalives and pings of all that time would look
/// like traffic. When they arrived isn't known, so this takes them as spread evenly.
fn recent_share(bytes: u64, gap: Duration) -> u64 {
    if gap <= SPEED_WINDOW {
        return bytes;
    }
    let share = u128::from(bytes) * SPEED_WINDOW.as_millis() / gap.as_millis();
    share.try_into().unwrap_or(bytes)
}

/// `UpgradeGate` which keeps the traffic up to date between consolidations
pub struct WireGuardUpgradeGate {
    pub wg: Arc<DynamicWg>,
    pub on_demand: Arc<OnDemandDirect>,
}

#[async_trait]
impl UpgradeGate for WireGuardUpgradeGate {
    async fn is_upgrade_wanted(&self, public_key: &PublicKey) -> bool {
        if self.on_demand.is_sample_due(Instant::now()) {
            match self.wg.get_interface().await {
                Ok(interface) => self.on_demand.sample(&interface.peers, Instant::now()),
                Err(e) => telio_log_debug!("Cannot read traffic counters: {e:?}"),
            }
        }
        self.on_demand.is_direct_wanted(public_key, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telio_crypto::SecretKey;

    struct Fixture {
        on_demand: OnDemandDirect,
        pk: PublicKey,
        total: u64,
        now: Instant,
    }

    impl Fixture {
        fn new(
            upgrade_bytes_per_sec: u64,
            idle_bytes_per_sec: u64,
            idle_timeout_secs: u64,
        ) -> Self {
            let mut f = Self {
                on_demand: OnDemandDirect::new(&FeatureOnDemandDirect {
                    upgrade_bytes_per_sec,
                    idle_bytes_per_sec,
                    idle_timeout_secs,
                }),
                pk: SecretKey::r#gen().public(),
                total: 1_000_000,
                now: Instant::now(),
            };
            f.run(1, 0);
            f
        }

        /// Transfer `bytes` every second, for `secs` seconds
        fn run(&mut self, secs: u64, bytes: u64) {
            for _ in 0..secs {
                self.now += Duration::from_secs(1);
                self.total += bytes;
                self.sample();
            }
        }

        fn sample(&self) {
            let peer = Peer {
                public_key: self.pk,
                rx_bytes: Some(self.total / 2),
                tx_bytes: Some(self.total - self.total / 2),
                ..Default::default()
            };
            self.on_demand
                .sample(&BTreeMap::from([(self.pk, peer)]), self.now);
        }

        fn wanted(&self, is_direct: bool) -> bool {
            self.on_demand.is_direct_wanted(&self.pk, is_direct)
        }
    }

    #[test]
    fn unknown_and_new_peers_are_quiet() {
        let f = Fixture::new(500, 100, 60);
        // Traffic from before the first sample doesn't count
        assert!(!f.wanted(false));
        assert!(!f.wanted(true));
        let other = SecretKey::r#gen().public();
        assert!(!f.on_demand.is_direct_wanted(&other, true));
    }

    #[test]
    fn mode_wins_over_traffic() {
        let mut f = Fixture::new(500, 100, 60);
        f.on_demand.set_modes([(f.pk, DirectMode::Always)]);
        assert!(f.wanted(false) && f.wanted(true));

        f.run(1, 1_000_000);
        f.on_demand.set_modes([(f.pk, DirectMode::Never)]);
        assert!(!f.wanted(false) && !f.wanted(true));

        // The traffic was measured nevertheless
        for modes in [vec![(f.pk, DirectMode::OnDemand)], vec![]] {
            f.on_demand.set_modes([(f.pk, DirectMode::Never)]);
            f.on_demand.set_modes(modes);
            assert!(f.wanted(false) && f.wanted(true));
        }
    }

    #[test]
    fn mode_counts_for_unknown_peers() {
        let f = Fixture::new(500, 100, 60);
        let other = SecretKey::r#gen().public();
        f.on_demand.set_modes([(other, DirectMode::Always)]);
        assert!(f.on_demand.is_direct_wanted(&other, false));
        assert!(!f.wanted(false));
    }

    #[test]
    fn upgrade_needs_average_speed() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(1, 4999);
        assert!(!f.wanted(false));
        f.run(1, 1);
        assert!(f.wanted(false));

        // The burst leaves the window
        f.run(10, 0);
        assert!(!f.wanted(false));
    }

    #[test]
    fn slow_steady_traffic_does_not_upgrade() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(100, 499);
        assert!(!f.wanted(false));
        f.run(10, 500);
        assert!(f.wanted(false));
    }

    #[test]
    fn traffic_between_the_limits_keeps_the_current_path() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(300, 200);
        assert!(!f.wanted(false));
        assert!(f.wanted(true));
    }

    #[test]
    fn direct_peer_is_released_after_the_timeout() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(1, 1_000_000_000);
        // The transfer is visible in the average for 9 more seconds
        f.run(9 + 59, 0);
        assert!(f.wanted(true));
        f.run(1, 0);
        assert!(!f.wanted(true));
    }

    #[test]
    fn small_periodic_packets_do_not_keep_a_direct_path() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(10, 1000);
        for _ in 0..4 {
            f.run(29, 0);
            f.run(1, 200);
        }
        assert!(!f.wanted(true));
    }

    #[test]
    fn idle_overhead_is_not_traffic() {
        let mut f = Fixture::new(500, 100, 60);
        // Keepalive and ping each way every 5 s, and a handshake every 2 min
        for i in 0..60 {
            f.run(4, 0);
            f.run(1, 2 * (32 + 116) + if i % 24 == 0 { 148 + 92 } else { 0 });
        }
        assert!(!f.wanted(false));
        assert!(!f.wanted(true));
    }

    /// A device that sleeps doesn't read the counters, as seen on a phone
    #[test]
    fn overhead_of_a_long_gap_is_not_traffic() {
        let mut f = Fixture::new(120, 100, 300);
        f.run(1, 10_000);
        f.run(250, 0);
        // A ping from each side, a handshake and keepalives
        f.now += Duration::from_secs(21);
        f.total += 2 * (116 + 128) + 148 + 92 + 3 * 32;
        f.sample();
        assert!(!f.wanted(false));
        f.run(4, 0);
        f.run(1, 116 + 128);
        f.run(50, 0);
        assert!(!f.wanted(true));
    }

    #[test]
    fn a_transfer_during_a_long_gap_counts() {
        let mut f = Fixture::new(120, 100, 300);
        f.now += Duration::from_secs(60);
        f.total += 1_000_000;
        f.sample();
        assert!(f.wanted(false));
        assert!(f.wanted(true));
    }

    #[test]
    fn counters_may_start_over() {
        let mut f = Fixture::new(500, 100, 60);
        f.total = 100;
        f.run(1, 0);
        assert!(!f.wanted(false));
        f.total = 0;
        f.run(1, 6000);
        assert!(f.wanted(false));
    }

    #[test]
    fn removed_peers_are_forgotten() {
        let mut f = Fixture::new(500, 100, 60);
        f.run(1, 6000);
        f.on_demand.sample(&BTreeMap::new(), f.now);
        f.sample();
        assert!(!f.wanted(false));
        assert!(!f.wanted(true));
    }

    #[test]
    fn frequent_samples_are_merged() {
        let mut f = Fixture::new(500, 100, 60);
        for _ in 0..100 {
            f.now += Duration::from_millis(10);
            f.total += 100;
            f.sample();
        }
        assert!(f.wanted(false));
        assert!(f.on_demand.meters.lock().peers[&f.pk].samples.len() <= 2);
    }

    #[test]
    fn unusable_limits_are_corrected() {
        let f = Fixture::new(100, 500, 0);
        assert_eq!(f.on_demand.idle_bytes, f.on_demand.upgrade_bytes);
        assert_eq!(f.on_demand.idle_timeout, MIN_IDLE_TIMEOUT);
    }
}
