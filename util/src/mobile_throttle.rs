//! Process-wide thermal and power throttling controls for mobile node execution.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

/// Normal mobile throughput: bounded multi-core verification and full mobile windows.
pub const THROTTLE_NORMAL: u8 = 0;
/// Moderate thermal pressure or Low Power Mode: single-worker crypto and halved windows.
pub const THROTTLE_MODERATE: u8 = 1;
/// Severe/critical thermal pressure: single-worker crypto, quartered windows, and brief batch cooldowns.
pub const THROTTLE_SEVERE: u8 = 2;

static LEVEL: AtomicU8 = AtomicU8::new(THROTTLE_NORMAL);

/// Sets the process-wide mobile throttle level, clamping to [`THROTTLE_SEVERE`].
pub fn set_level(level: u8) -> u8 {
	let clamped = level.min(THROTTLE_SEVERE);
	LEVEL.store(clamped, Ordering::Relaxed);
	clamped
}

/// Returns the current process-wide mobile throttle level.
pub fn level() -> u8 {
	LEVEL.load(Ordering::Relaxed).min(THROTTLE_SEVERE)
}

/// Returns the bounded crypto worker count for an explicit throttle level.
pub fn crypto_worker_limit_for(level: u8, default_cap: usize, cpu_count: usize, is_ios: bool) -> usize {
	let cap = default_cap.max(1);
	if level >= THROTTLE_MODERATE {
		return 1;
	}
	let available = cpu_count.max(1);
	if is_ios {
		available.clamp(1, 2).min(cap)
	} else {
		available.min(cap)
	}
}

/// Returns the bounded crypto worker count for the active throttle level.
pub fn crypto_worker_limit(default_cap: usize) -> usize {
	let cpu_count = std::thread::available_parallelism()
		.map(|n| n.get())
		.unwrap_or(1);
	crypto_worker_limit_for(level(), default_cap, cpu_count, cfg!(target_os = "ios"))
}

/// Scales a base mobile body request window for an explicit throttle level.
pub fn scale_mobile_window_for(level: u8, base: usize) -> usize {
	match level.min(THROTTLE_SEVERE) {
		THROTTLE_NORMAL => base,
		THROTTLE_MODERATE => (base / 2).max(16).min(base),
		_ => (base / 4).max(8).min(base),
	}
}

/// Scales the configured mobile body request window for the active throttle level.
pub fn scale_mobile_window(base: usize) -> usize {
	scale_mobile_window_for(level(), base)
}

/// Scales a base per-peer body request limit for an explicit throttle level.
pub fn scale_mobile_per_peer_for(level: u8, base: usize) -> usize {
	match level.min(THROTTLE_SEVERE) {
		THROTTLE_NORMAL => base,
		THROTTLE_MODERATE => (base / 2).max(4).min(base),
		_ => (base / 4).max(2).min(base),
	}
}

/// Scales the per-peer body request limit for the active throttle level.
pub fn scale_mobile_per_peer(base: usize) -> usize {
	scale_mobile_per_peer_for(level(), base)
}

/// Returns the post-batch cooldown duration for an explicit throttle level.
pub fn batch_cooldown_for(level: u8) -> Option<Duration> {
	if level >= THROTTLE_SEVERE {
		Some(Duration::from_millis(50))
	} else {
		None
	}
}

/// Returns the optional cooldown duration after a series batch commit under severe thermal pressure.
pub fn batch_cooldown() -> Option<Duration> {
	batch_cooldown_for(level())
}

#[cfg(test)]
mod tests {
	use super::*;

	struct ResetThrottle;
	impl Drop for ResetThrottle {
		fn drop(&mut self) {
			set_level(THROTTLE_NORMAL);
		}
	}

	#[test]
	fn pure_throttle_scaling_respects_levels_and_bounds() {
		assert_eq!(crypto_worker_limit_for(THROTTLE_NORMAL, 4, 6, true), 2);
		assert_eq!(crypto_worker_limit_for(THROTTLE_NORMAL, 4, 6, false), 4);
		assert_eq!(crypto_worker_limit_for(THROTTLE_MODERATE, 4, 6, true), 1);
		assert_eq!(crypto_worker_limit_for(THROTTLE_SEVERE, 4, 6, false), 1);

		assert_eq!(scale_mobile_window_for(THROTTLE_NORMAL, 128), 128);
		assert_eq!(scale_mobile_window_for(THROTTLE_MODERATE, 128), 64);
		assert_eq!(scale_mobile_window_for(THROTTLE_SEVERE, 128), 32);
		assert_eq!(scale_mobile_window_for(THROTTLE_SEVERE, 14), 8);
		assert_eq!(scale_mobile_window_for(THROTTLE_SEVERE, 4), 4);

		assert_eq!(scale_mobile_per_peer_for(THROTTLE_NORMAL, 24), 24);
		assert_eq!(scale_mobile_per_peer_for(THROTTLE_MODERATE, 24), 12);
		assert_eq!(scale_mobile_per_peer_for(THROTTLE_SEVERE, 24), 6);
		assert_eq!(scale_mobile_per_peer_for(THROTTLE_SEVERE, 1), 1);

		assert_eq!(batch_cooldown_for(THROTTLE_NORMAL), None);
		assert_eq!(batch_cooldown_for(THROTTLE_MODERATE), None);
		assert_eq!(
			batch_cooldown_for(THROTTLE_SEVERE),
			Some(Duration::from_millis(50))
		);
	}

	#[test]
	fn set_level_clamps_out_of_range_values() {
		let _reset = ResetThrottle;
		assert_eq!(set_level(THROTTLE_NORMAL), THROTTLE_NORMAL);
		assert_eq!(level(), THROTTLE_NORMAL);
		assert_eq!(set_level(THROTTLE_MODERATE), THROTTLE_MODERATE);
		assert_eq!(level(), THROTTLE_MODERATE);
		assert_eq!(set_level(99), THROTTLE_SEVERE);
		assert_eq!(level(), THROTTLE_SEVERE);
	}
}
