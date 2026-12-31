//! Transfer rates from cumulative byte counters.

use std::collections::VecDeque;
use std::time::{Duration, Instant};
use vpnsuite_backend::Stats;
use vpnsuite_protocol::Sample;

pub const INTERVAL: Duration = Duration::from_millis(250);
/// Five minutes.
const HISTORY: usize = 1200;
/// Rates are averaged over this many intervals, which hides packet bursts.
const WINDOW: usize = 4;

#[derive(Default)]
pub struct Telemetry {
    counters: (u64, u64),
    handshake: Option<u64>,
    recent: VecDeque<(Instant, u64, u64)>,
    history: VecDeque<Sample>,
}

impl Telemetry {
    pub fn update(&mut self, stats: Stats) {
        self.counters = (stats.rx_bytes, stats.tx_bytes);
        self.handshake = stats.last_handshake_secs;
    }

    /// Call every [`INTERVAL`], also when idle, so the graph keeps moving.
    pub fn sample(&mut self, now: Instant, unix_ms: u64) -> Sample {
        let (rx, tx) = self.counters;
        let (then, rx0, tx0) = *self.recent.front().unwrap_or(&(now, rx, tx));
        self.recent.push_back((now, rx, tx));
        if self.recent.len() > WINDOW {
            self.recent.pop_front();
        }
        let secs = now.duration_since(then).as_secs_f64();
        let rate = |new: u64, old: u64| if secs > 0.0 { new.saturating_sub(old) as f64 / secs } else { 0.0 };
        let sample = Sample {
            unix_ms,
            rx_bytes_per_sec: rate(rx, rx0),
            tx_bytes_per_sec: rate(tx, tx0),
            rx_total: rx,
            tx_total: tx,
            last_handshake_secs: self.handshake,
        };
        self.history.push_back(sample);
        if self.history.len() > HISTORY {
            self.history.pop_front();
        }
        sample
    }

    pub fn history(&self) -> Vec<Sample> {
        self.history.iter().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steady_transfer_gives_a_steady_rate() {
        let mut t = Telemetry::default();
        let start = Instant::now();
        let samples: Vec<_> = (0..20u32)
            .map(|i| {
                t.update(Stats {
                    rx_bytes: u64::from(i) * 250_000,
                    tx_bytes: u64::from(i) * 25_000,
                    ..Stats::default()
                });
                t.sample(start + INTERVAL * i, 0)
            })
            .collect();
        assert_eq!(samples[0].rx_bytes_per_sec, 0.0);
        for s in &samples[1..] {
            assert!((s.rx_bytes_per_sec - 1e6).abs() < 1.0 && (s.tx_bytes_per_sec - 1e5).abs() < 1.0);
        }
        // Idle: the rate falls to zero, totals stay.
        let last = (20..26).map(|i| t.sample(start + INTERVAL * i, 0)).last().unwrap();
        assert_eq!((last.rx_bytes_per_sec, last.rx_total), (0.0, 19 * 250_000));
    }

    #[test]
    fn history_is_bounded() {
        let mut t = Telemetry::default();
        let start = Instant::now();
        (0..HISTORY as u32 + 50).for_each(|i| {
            t.sample(start + INTERVAL * i, 0);
        });
        assert_eq!(t.history().len(), HISTORY);
    }
}
