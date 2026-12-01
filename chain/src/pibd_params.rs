// Copyright 2019 The Grin Developers
// Copyright 2024 The MWC Developers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Set of static definitions for all parameters related to PIBD and Desegmentation
//! Note these are for experimentation via compilation, not meant to be exposed as
//! configuration parameters anywhere

use mwc_crates::log::{debug, warn};
use mwc_crates::num_cpus;
use mwc_crates::parking_lot::RecursiveRwLock;
use mwc_crates::sysinfo::{MemoryRefreshKind, RefreshKind, System};
use std::cmp;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Segment heights for Header Hashes. Note, this number is needs to be the same for all network
pub const PIBD_MESSAGE_SIZE_LIMIT: usize = 256 * 1034; // Let's use 256k messages max. I think we should be good to handle that

// Here are series for different available resources. Mem and CPU thresholds are allways the same.
const HEADERS_HASH_BUFFER_LEN: [usize; 4] = [10, 20, 30, 60];

const HEADERS_BUFFER_LEN: [usize; 4] = [50, 100, 250, 400];
const BITMAPS_BUFFER_LEN: [usize; 4] = [10, 20, 30, 40];

// segment size are from around 30-40 kB. Then double for every level
const SEGMENTS_BUFFER_LEN: [usize; 4] = [30, 40, 50, 60];

// One block can be up to 1.5Mb in size. We still need some to run the node
const BLOCKS_BUFFER_LEN: [usize; 4] = [15, 50, 125, 250];

const SEGMENTS_REQUEST_LIMIT: [usize; 4] = [20, 30, 40, 40];

/// How long the state sync should wait after requesting a segment from a peer before
/// deciding the segment isn't going to arrive. The syncer will then re-request the segment
pub const PIBD_REQUESTS_TIMEOUT_SECS: u32 = 30;

struct SysMemoryInfo {
	available_memory_mb: u64,
	update_time: Instant,
}

impl SysMemoryInfo {
	fn update() -> Self {
		let sys = System::new_with_specifics(
			RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
		);
		let available_memory_mb = match sys {
			Ok(sys) => sys.available_memory() / 1024 / 1024,
			Err(e) => {
				warn!(
					"Unable to query system memory, using minimum PIBD buffers: {}",
					e
				);
				0
			}
		};
		debug!("System Available Memory: {} mb", available_memory_mb);
		SysMemoryInfo {
			available_memory_mb,
			update_time: Instant::now(),
		}
	}
}

struct NetworkSpeed {
	last_network_speed_update: Instant,
	network_speed_multiplier: f64,
}

/// Byte budget cap for mobile buffered body inbox and in-flight received bodies.
pub const MOBILE_BODY_BUFFER_BYTES_LIMIT: usize = 32 * 1024 * 1024;

// Preserve a bounded, Tor-friendly iOS request policy without affecting desktop nodes.
fn mobile_body_request_limit(mobile: bool, diagnostic: Option<&str>) -> Option<usize> {
	if !mobile {
		return None;
	}
	Some(match diagnostic {
		Some("7") => 7,
		Some("14") => 14,
		Some("21") => 21,
		Some("48") => 48,
		Some("64") => 64,
		Some("96") => 96,
		Some("128") => 128,
		_ => 128,
	})
}

/// Pibd Sync related params. Note, most of settings are dynamic calculated to match available resources.
pub struct PibdParams {
	mobile_body_request_limit: Option<usize>,
	cpu_num: usize,
	sys_memory_info: Arc<RecursiveRwLock<SysMemoryInfo>>,
	network_speed: RecursiveRwLock<NetworkSpeed>,
}

impl PibdParams {
	/// Create new PibdParams instance. Expected one instance for at least whole sync session.
	pub fn new() -> Self {
		let num_cores = num_cpus::get();
		let mem_info = SysMemoryInfo::update();
		let diagnostic = std::env::var("MWC_DIAGNOSTIC_BODY_REQUESTS").ok();
		let mobile_limit =
			mobile_body_request_limit(cfg!(target_os = "ios"), diagnostic.as_deref());
		let res = PibdParams {
			mobile_body_request_limit: mobile_limit,
			cpu_num: num_cores,
			sys_memory_info: Arc::new(RecursiveRwLock::new(mem_info)),
			network_speed: RecursiveRwLock::new(NetworkSpeed {
				last_network_speed_update: Instant::now(),
				network_speed_multiplier: 1.0,
			}),
		};
		debug!(
			"PibdParams config: cpu_num={}, available_memory_mb={}",
			res.cpu_num,
			res.sys_memory_info.read().available_memory_mb
		);
		if let Some(limit) = mobile_limit {
			debug!(
				"body sync mobile request window={} inbox_limit={}",
				limit,
				res.get_blocks_inbox_limit()
			);
		}
		res
	}

	/// Use a fixed CPU count so capacity tests need not fill the host's largest buffers.
	#[cfg(feature = "test-support")]
	pub fn with_cpu_count_for_test(cpu_num: usize) -> Self {
		let mut params = Self::new();
		params.cpu_num = cpu_num;
		params
	}

	/// Buffer size for header hashes
	pub fn get_headers_hash_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&HEADERS_HASH_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for headers
	pub fn get_headers_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&HEADERS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for output bitmaps
	pub fn get_bitmaps_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&BITMAPS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Buffer size for outputs
	pub fn get_segments_buffer_len(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&SEGMENTS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Resource-based capacity for buffered and requested blocks.
	pub fn get_blocks_buffer_size(&self) -> usize {
		Self::calc_mem_adequate_val2(
			&BLOCKS_BUFFER_LEN,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty")
	}

	/// Number of simultaneous requests for blocks we should make per available peer.
	pub fn get_blocks_request_per_peer(&self) -> usize {
		if self.mobile_body_request_limit.is_some() {
			return mwc_util::mobile_throttle::scale_mobile_per_peer(24);
		}
		self.cpu_num.saturating_mul(2).min(8)
	}

	/// Byte budget for buffered mobile blocks so higher block-count windows stay memory-bounded.
	pub fn get_blocks_buffer_bytes_limit(&self) -> Option<usize> {
		self.mobile_body_request_limit
			.map(|_| MOBILE_BODY_BUFFER_BYTES_LIMIT)
	}

	/// Whether the mobile Tor-aware body scheduling policy is active.
	pub fn is_mobile_body_policy(&self) -> bool {
		self.mobile_body_request_limit.is_some()
	}

	/// Maximum body-sync tasks, including unanswered requests and buffered blocks.
	pub fn get_blocks_request_limit(&self, average_latency_ms: Option<u32>) -> usize {
		if let Some(limit) = self.mobile_body_request_limit {
			return mwc_util::mobile_throttle::scale_mobile_window(limit);
		}
		let req_limit = self.get_blocks_buffer_size() / 2;
		cmp::max(
			1,
			(req_limit as f64 * self.get_network_speed_multiplier(average_latency_ms)).round()
				as usize,
		)
	}

	/// Bounded receive inbox. iOS retains one extra slot beyond its request window.
	/// Upstream 7.2 queues responses here instead of the old orphan buffer.
	pub fn get_blocks_inbox_limit(&self) -> usize {
		self.get_blocks_inbox_limit_for_tasks(self.get_blocks_request_limit(None))
	}

	/// Preserve the mobile cap when the scheduler refreshes its adaptive window.
	pub fn get_blocks_inbox_limit_for_tasks(&self, task_limit: usize) -> usize {
		match self.mobile_body_request_limit {
			Some(limit) => limit.saturating_add(1),
			None => task_limit.saturating_mul(2),
		}
	}

	/// Exercise the mobile scheduler policy on host test fixtures.
	#[cfg(feature = "test-support")]
	pub fn with_mobile_window_for_test(window: usize) -> Self {
		assert!([7, 14, 21, 48, 64, 96, 128].contains(&window));
		let mut params = Self::new();
		params.mobile_body_request_limit = Some(window);
		params
	}

	/// Number of simultaneous requests for segments we should make per available peer. Note this is currently
	/// divisible by 3 to try and evenly spread requests amount the 3 main MMRs (Bitmap segments
	/// will always be requested first)
	pub fn get_segments_request_per_peer(&self) -> usize {
		self.cpu_num.saturating_mul(2).min(8)
	}

	/// Maximum number of simultaneous requests. Please note, the data will be processed in a single thread, so
	/// don't overload much
	pub fn get_segments_requests_limit(&self, average_latency_ms: Option<u32>) -> usize {
		let req_limit = Self::calc_mem_adequate_val2(
			&SEGMENTS_REQUEST_LIMIT,
			self.get_available_memory_mb(),
			self.cpu_num,
		)
		.expect("PIBD memory parameter values must not be empty");
		cmp::max(
			1,
			(req_limit as f64 * self.get_network_speed_multiplier(average_latency_ms)).round()
				as usize,
		)
	}

	fn get_network_speed_multiplier(&self, average_latency_ms: Option<u32>) -> f64 {
		let Some(average_latency_ms) = average_latency_ms else {
			return 1.0;
		};
		if average_latency_ms == 0 {
			return 1.0;
		}
		let update_interval = Duration::from_secs(5);
		{
			let network_speed = self.network_speed.read();
			if network_speed.last_network_speed_update.elapsed() <= update_interval {
				return network_speed.network_speed_multiplier;
			}
		}

		let mut network_speed = self.network_speed.write();
		if network_speed.last_network_speed_update.elapsed() <= update_interval {
			return network_speed.network_speed_multiplier;
		}

		network_speed.last_network_speed_update = Instant::now();
		let expected_latency_ms = PIBD_REQUESTS_TIMEOUT_SECS / 2 * 1000;
		if average_latency_ms < expected_latency_ms {
			let update_mul =
				(expected_latency_ms - average_latency_ms) as f64 / expected_latency_ms as f64;
			debug_assert!(update_mul >= 0.0 && update_mul <= 1.0);
			network_speed.network_speed_multiplier =
				1.0f64.min((network_speed.network_speed_multiplier) * (1.0 + 0.1 * update_mul));
		} else {
			let update_mul =
				(average_latency_ms - expected_latency_ms) as f64 / expected_latency_ms as f64;
			let update_mul = 1.0f64.min(update_mul);
			debug_assert!(update_mul >= 0.0 && update_mul <= 1.0);
			network_speed.network_speed_multiplier =
				0.05f64.max((network_speed.network_speed_multiplier) / (1.0 + 0.15 * update_mul));
		}
		debug!(
			"for current latency {} ms the new network speed multiplier is {}",
			average_latency_ms, network_speed.network_speed_multiplier
		);
		network_speed.network_speed_multiplier
	}

	fn get_available_memory_mb(&self) -> u64 {
		let mut sys_memory_info = self.sys_memory_info.write();
		if sys_memory_info.update_time.elapsed() > Duration::from_secs(2) {
			*sys_memory_info = SysMemoryInfo::update();
		}
		sys_memory_info.available_memory_mb
	}

	fn calc_mem_adequate_val2<T: Clone>(
		vals: &[T],
		available_memory_mb: u64,
		num_cores: usize,
	) -> Result<T, &'static str> {
		if vals.is_empty() {
			return Err("PIBD memory parameter values must not be empty");
		}

		// System-wide free RAM does not describe an iOS process's memory budget.
		if cfg!(target_os = "ios") {
			return Ok(vals[0].clone());
		}
		let max_idx = vals.len() - 1;
		let idx = if available_memory_mb < 500 || num_cores <= 1 {
			0
		} else if available_memory_mb < 1000 || num_cores <= 2 {
			cmp::min(1, max_idx)
		} else if available_memory_mb < 2000 {
			cmp::min(2, max_idx)
		} else {
			debug_assert!(vals.len() <= 4); // it is not true, add more ifs for memory checking
			cmp::min(3, max_idx)
		};

		Ok(vals[idx].clone())
	}
}

#[cfg(test)]
mod tests {
	use super::{mobile_body_request_limit, PibdParams, PIBD_REQUESTS_TIMEOUT_SECS};
	use mwc_crates::num_cpus;
	use mwc_crates::sysinfo::{MemoryRefreshKind, RefreshKind, System};
	use std::time::{Duration, Instant};

	#[test]
	fn calc_mem_adequate_val2_rejects_empty_values() {
		let vals: [usize; 0] = [];
		assert!(PibdParams::calc_mem_adequate_val2(&vals, 2000, 4).is_err());
	}

	#[test]
	fn missing_latency_uses_full_capacity_multiplier() {
		let params = PibdParams::new();
		params.network_speed.write().last_network_speed_update =
			Instant::now() - Duration::from_secs(6);

		assert_eq!(params.get_network_speed_multiplier(None), 1.0);
	}

	#[test]
	fn timeout_latency_is_treated_as_measured_latency() {
		let params = PibdParams::new();
		params.network_speed.write().last_network_speed_update =
			Instant::now() - Duration::from_secs(6);

		let multiplier =
			params.get_network_speed_multiplier(Some(PIBD_REQUESTS_TIMEOUT_SECS * 1000));

		assert!(multiplier < 1.0);
	}

	#[test]
	fn ios_shipping_window_and_inbox_remain_bounded_across_latencies() {
		let mut params = PibdParams::new();
		for diagnostic in [None, Some(""), Some("invalid"), Some("250"), Some("128")] {
			params.mobile_body_request_limit = mobile_body_request_limit(true, diagnostic);
			assert!(params.is_mobile_body_policy());
			assert_eq!(
				params.get_blocks_buffer_bytes_limit(),
				Some(super::MOBILE_BODY_BUFFER_BYTES_LIMIT)
			);
			assert_eq!(params.get_blocks_request_per_peer(), 24);
			for latency in [None, Some(0), Some(500), Some(30_000)] {
				assert_eq!(params.get_blocks_request_limit(latency), 128);
				assert_eq!(params.get_blocks_inbox_limit(), 129);
				assert_eq!(params.get_blocks_inbox_limit_for_tasks(128), 129);
			}
		}
		for (value, expected) in [
			("7", 7),
			("14", 14),
			("21", 21),
			("48", 48),
			("64", 64),
			("96", 96),
			("128", 128),
		] {
			params.mobile_body_request_limit = mobile_body_request_limit(true, Some(value));
			assert_eq!(params.get_blocks_request_limit(None), expected);
			assert_eq!(params.get_blocks_inbox_limit(), expected + 1);
		}
	}

	#[test]
	fn desktop_ignores_mobile_override_and_preserves_upstream_inbox() {
		let mut params = PibdParams::new();
		params.mobile_body_request_limit = mobile_body_request_limit(false, Some("48"));
		assert_eq!(params.mobile_body_request_limit, None);
		assert!(!params.is_mobile_body_policy());
		assert_eq!(params.get_blocks_buffer_bytes_limit(), None);
		for task_limit in [0, 1, 21, 128] {
			assert_eq!(
				params.get_blocks_inbox_limit_for_tasks(task_limit),
				task_limit * 2
			);
		}
		assert_eq!(
			params.get_blocks_inbox_limit(),
			params.get_blocks_request_limit(None) * 2
		);
	}

	#[test]
	fn check_sys_info() {
		// Please note that we use "new_all" to ensure that all lists of
		// CPUs and processes are filled!
		let mut sys = System::new_with_specifics(
			RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
		)
		.unwrap();

		sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());

		println!("=> system:");
		// RAM and swap information:
		println!("total memory: {} mb", sys.total_memory() / 1024 / 1024);
		println!("used memory : {} mb", sys.used_memory() / 1024 / 1024);
		println!("free memory : {} mb", sys.free_memory() / 1024 / 1024);
		println!(
			"available memory : {} mb",
			sys.available_memory() / 1024 / 1024
		);
		//println!("total swap  : {} bytes", sys.total_swap());
		//println!("used swap   : {} bytes", sys.used_swap());
		//println!("free swap   : {} bytes", sys.free_swap());

		let num_cores = num_cpus::get();
		println!("CPU Cores   : {} cores", num_cores);
	}
}
