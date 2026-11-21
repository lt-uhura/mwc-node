//! Complete legacy mobile repair activation before opening any chain database.
use super::*;
use std::io::Write;

fn failure(message: impl Into<String>) -> Error {
	Error::InvalidPersistedChainState(message.into())
}
fn io(error: std::io::Error) -> Error {
	failure(format!("local repair I/O: {}", error))
}
fn paths(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf), Error> {
	let name = root
		.file_name()
		.and_then(|s| s.to_str())
		.ok_or_else(|| failure("invalid repair directory"))?;
	Ok((
		root.with_file_name(format!("{}.local-repair", name)),
		root.with_file_name(format!("{}.before-local-repair", name)),
		root.with_file_name(format!("{}.local-repair-ready", name)),
	))
}
fn sync_parent(root: &Path) -> Result<(), Error> {
	fs::File::open(
		root.parent()
			.filter(|p| !p.as_os_str().is_empty())
			.unwrap_or(Path::new(".")),
	)
	.map_err(io)?
	.sync_all()
	.map_err(io)
}

// Keep the outer node directory, server lock, Tor state and peer store stable.
const COMPONENTS: [&str; 3] = ["lmdb", "header", "txhashset"];

/// The ready marker precedes every rename. Complete all component switches
/// before opening any database, so interrupted activation cannot expose mixed
/// old/new components to the chain or checkpoint-policy initialization.
pub(super) fn finish_activation(root: &Path) -> Result<(), Error> {
	let (work, backup, ready) = paths(root)?;
	if !ready.exists() {
		return Ok(());
	}
	if fs::read(&ready).map_err(io)? != b"validated-local-repair-v1\n" {
		return Err(failure(
			"invalid local repair activation marker; preserving all directories",
		));
	}
	if !root.is_dir() || !work.is_dir() {
		return Err(failure("missing local repair activation directory"));
	}
	// Validate every component before moving any of them. A malformed later
	// component must not partially activate otherwise valid earlier components.
	if backup.exists() && !backup.is_dir() {
		return Err(failure("invalid local repair backup directory"));
	}
	for name in COMPONENTS {
		let live = root.join(name);
		let candidate = work.join(name);
		let old = backup.join(name);
		for path in [&live, &candidate, &old] {
			match fs::symlink_metadata(path) {
				Ok(metadata) if metadata.file_type().is_dir() => (),
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
				_ => return Err(failure("invalid local repair component directory")),
			}
		}
		if !matches!(
			(live.exists(), candidate.exists(), old.exists()),
			(true, true, false) | (false, true, true) | (true, false, true)
		) {
			return Err(failure(format!(
				"ambiguous local repair component {}; preserving all directories",
				name
			)));
		}
	}
	if !backup.exists() {
		fs::create_dir(&backup).map_err(io)?;
		sync_parent(&backup)?;
	}
	for name in COMPONENTS {
		let live = root.join(name);
		let old = backup.join(name);
		let candidate = work.join(name);
		if live.exists() && candidate.exists() && !old.exists() {
			fs::rename(&live, &old).map_err(io)?;
			sync_parent(&live)?;
			sync_parent(&old)?;
		}
		if !live.exists() && candidate.exists() && old.exists() {
			fs::rename(&candidate, &live).map_err(io)?;
			sync_parent(&candidate)?;
			sync_parent(&live)?;
		}
		if !(live.is_dir() && !candidate.exists() && old.is_dir()) {
			return Err(failure(format!(
				"ambiguous local repair component {}; preserving all directories",
				name
			)));
		}
	}
	fs::remove_file(&ready).map_err(io)?;
	sync_parent(root)?;
	Ok(())
}

const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
const JOURNAL: &str = "ancestor-rewind.json";
use mwc_crates::serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(crate = "mwc_crates::serde")]
struct Journal(
	u32,
	String,
	String,
	String,
	String,
	Vec<(String, u64, Option<Vec<u8>>)>,
);

pub(super) fn has_pending(root: &Path) -> bool {
	fs::symlink_metadata(root.join(JOURNAL)).is_ok()
}
fn checksum(bytes: &[u8]) -> String {
	mwc_crates::hex::encode(mwc_crates::blake2_rfc::blake2b::blake2b(32, &[], bytes).as_bytes())
}
fn publish(root: &Path, journal: &Journal) -> Result<(), Error> {
	let bytes = mwc_crates::serde_json::to_vec(journal).map_err(|e| failure(e.to_string()))?;
	if bytes.len() as u64 > MAX_JOURNAL_BYTES {
		return Err(failure(
			"rewind journal exceeds 8 MiB limit; chain unchanged",
		));
	}
	// Atomic publication uses a uniquely-created metadata file, never a chain
	// file or a predictable temporary path that could alias one.
	mwc_store::save_via_temp_file(root.join(JOURNAL), ".rewind-pending", |file| {
		file.write_all(checksum(&bytes).as_bytes())?;
		file.write_all(b"\n")?;
		#[cfg(test)]
		if PUBLISH_FULL.with(|v| v.replace(false)) {
			return Err(std::io::Error::from_raw_os_error(28));
		}
		file.write_all(&bytes)
	})
	.map_err(io)
}
fn load(root: &Path) -> Result<Journal, Error> {
	let path = root.join(JOURNAL);
	if fs::symlink_metadata(&path).map_err(io)?.len() > MAX_JOURNAL_BYTES + 65 {
		return Err(failure("oversized rewind journal; chain preserved"));
	}
	if !fs::symlink_metadata(&path)
		.map_err(io)?
		.file_type()
		.is_file()
	{
		return Err(failure("rewind journal is not a regular file"));
	}
	let bytes = fs::read(path).map_err(io)?;
	if bytes.len() < 65 || bytes[64] != b'\n' || checksum(&bytes[65..]).as_bytes() != &bytes[..64] {
		return Err(failure("invalid rewind journal checksum; chain preserved"));
	}
	mwc_crates::serde_json::from_slice(&bytes[65..])
		.map_err(|e| failure(format!("invalid rewind journal: {}", e)))
}
fn regular(root: &Path, relative: &str) -> Result<PathBuf, Error> {
	let parts: Vec<_> = relative.split('/').collect();
	if parts.len() != 3
		|| parts[0] != "txhashset"
		|| !["output", "rangeproof", "kernel"].contains(&parts[1])
		|| ![
			"pmmr_hash.bin",
			"pmmr_data.bin",
			"pmmr_size.bin",
			"pmmr_leaf.bin",
		]
		.contains(&parts[2])
	{
		return Err(failure("invalid rewind journal file"));
	}
	let mut path = root.to_path_buf();
	for (i, part) in parts.iter().enumerate() {
		path.push(part);
		let metadata = fs::symlink_metadata(&path).map_err(io)?;
		if metadata.file_type().is_symlink()
			|| (i < 2 && !metadata.is_dir())
			|| (i == 2 && !metadata.is_file())
		{
			return Err(failure("rewind refuses symlink or nonregular file"));
		}
	}
	Ok(path)
}
fn apply(
	root: &Path,
	context_id: u32,
	genesis: &Block,
	journal: &Journal,
	verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	invalid_blocks: &HashSet<Hash>,
) -> Result<(), Error> {
	if journal.0 != 1 || journal.1 != genesis.hash(context_id)?.to_hex() {
		return Err(failure("rewind journal version or genesis mismatch"));
	}
	let store = ChainStore::new(
		context_id,
		root.to_str().ok_or_else(|| failure("invalid root"))?,
	)?;
	if store.pending_chain_operation()?.is_some() || root.join("local_checkpoint.conflict").exists()
	{
		return Err(failure(
			"rewind cannot bypass pending chain operation or checkpoint conflict",
		));
	}
	let target_hash = Hash::from_hex(&journal.3).map_err(|e| failure(e.to_string()))?;
	let header = crate::checked_header_by_hash(context_id, &target_hash, "rewind target", |h| {
		store.get_block_header(h)
	})?;
	if store.header_head()?.last_block_h.to_hex() != journal.4 {
		return Err(failure("rewind journal selected branch changed"));
	}
	let current = store.head()?.last_block_h.to_hex();
	if current != journal.2 && current != journal.3 {
		return Err(failure("rewind journal body head changed"));
	}
	authenticate_persisted_header_for_recovery(context_id, &genesis.header, &header, verifier)?;
	let mut cursor = header.clone();
	while !invalid_blocks.is_empty() {
		if invalid_blocks.contains(&cursor.hash(context_id)?) {
			return Err(failure("rewind journal ancestor includes a rejected block"));
		}
		if cursor.height == 0 {
			break;
		}
		cursor = crate::checked_previous_header(
			context_id,
			&cursor,
			&mut HashSet::new(),
			"rewind journal ancestry",
			|h| store.get_block_header(h),
		)?;
	}
	let target = Tip::try_from_header(&header)?;
	let mut seen = HashSet::new();
	// Check the whole plan before modifying any file, including restart after
	// partial application. A shortened file may equal, never precede, its target.
	for (name, length, bytes) in &journal.5 {
		let path = regular(root, name)?;
		if !seen.insert(name.clone()) {
			return Err(failure("duplicate rewind journal file"));
		}
		if let Some(bytes) = bytes {
			if !name.ends_with("/pmmr_leaf.bin") || bytes.len() as u64 != *length {
				return Err(failure("invalid rewind membership payload"));
			}
		} else if name.ends_with("/pmmr_leaf.bin")
			|| fs::metadata(path).map_err(io)?.len() < *length
		{
			return Err(failure("rewind would grow a file; chain preserved"));
		}
	}
	for group in ["output", "rangeproof", "kernel"] {
		if root
			.join(format!("txhashset/{}/pmmr_size.bin", group))
			.exists() && !seen.contains(&format!("txhashset/{}/pmmr_size.bin", group))
		{
			return Err(failure("missing rewind size metadata"));
		}
		for file in ["pmmr_hash.bin", "pmmr_data.bin"] {
			if !seen.contains(&format!("txhashset/{}/{}", group, file)) {
				return Err(failure("incomplete rewind journal"));
			}
		}
	}
	for group in ["output", "rangeproof"] {
		if !seen.contains(&format!("txhashset/{}/pmmr_leaf.bin", group)) {
			return Err(failure("missing rewind membership"));
		}
	}
	// Enforce any local checkpoint policy before first persistent mutation.
	{
		let batch = store.batch_read()?;
		batch.validate_checkpoint_header(&header)?;
	}
	step()?;
	for (name, length, bytes) in &journal.5 {
		let path = regular(root, name)?;
		if let Some(bytes) = bytes {
			mwc_store::save_via_temp_file(&path, ".rewind-tmp", |f| f.write_all(bytes))
				.map_err(io)?;
		} else {
			let file = fs::OpenOptions::new().write(true).open(&path).map_err(io)?;
			file.set_len(*length).map_err(io)?;
			file.sync_all().map_err(io)?;
		}
		step()?;
	}
	let batch = store.batch_write()?;
	batch.save_body_head(&target)?;
	batch.set_output_pos_index_complete(false)?;
	batch.set_kernel_pos_index_complete(false)?;
	batch.set_spent_commitment_record_index_complete(false)?;
	batch.commit()?;
	step()?;
	Ok(())
}
#[cfg(test)]
thread_local! {
	static INTERRUPT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
	static PUBLISH_FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn step() -> Result<(), Error> {
	#[cfg(test)]
	INTERRUPT.with(|n| match n.get() {
		Some(0) => {
			n.set(None);
			Err(Error::Stopped)
		}
		Some(v) => {
			n.set(Some(v - 1));
			Ok(())
		}
		None => Ok(()),
	})?;
	Ok(())
}

/// Resume only a previously published journal. New repair selection is not
/// triggered here; upstream operation markers retain their recovery authority.
pub(super) fn resume_pending(
	secp: &Secp256k1,
	context_id: u32,
	db_root: &str,
	genesis: &Block,
	verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	invalid_blocks: &HashSet<Hash>,
	status: Option<Arc<SyncState>>,
	stop: Option<Arc<StopState>>,
) -> Result<(), Error> {
	let root = Path::new(db_root);
	if !has_pending(root) {
		return Ok(());
	}
	if stop.as_ref().is_some_and(|s| s.is_stopped()) {
		return Err(Error::Stopped);
	}
	let journal = load(root)?;
	crate::validation::reset(context_id);
	apply(
		root,
		context_id,
		genesis,
		&journal,
		verifier,
		invalid_blocks,
	)?;
	// Validate the durable target and rebuild its derived index before retiring
	// the journal. Do not run normal startup/denylist operations while this
	// journal is active: those have their own durable operation markers.
	{
		let store = Arc::new(ChainStore::new(context_id, db_root)?);
		let mut trees = TxHashSet::open(db_root.to_owned(), store.clone(), None, secp)?;
		let mut headers = PMMRHandle::new(
			root.join("header/header_head"),
			false,
			ProtocolVersion(1),
			context_id,
			None,
			VariableSizeMetadataValidation::Full,
		)?;
		let header = store
			.get_block_header(&Hash::from_hex(&journal.3).map_err(|e| failure(e.to_string()))?)?;
		let target = Tip::try_from_header(&header)?;
		let mut batch = store.batch_write()?;
		let sums = txhashset::extending_with_head(
			&mut headers,
			&mut trees,
			&mut batch,
			target,
			|ext, _| {
				ext.extension.force_rollback();
				ext.extension.validate(
					&genesis.header,
					false,
					status.clone(),
					&header,
					stop.clone(),
					secp,
				)
			},
		)?;
		trees.init_output_pos_index(&batch, status.clone(), stop.clone())?;
		txhashset::extending_with_head(
			&mut headers,
			&mut trees,
			&mut batch,
			target,
			|ext, child| {
				ext.extension.force_rollback();
				ext.extension.validate_output_pos_index(child, &header)
			},
		)?;
		if let Some((utxo, kernels)) = sums {
			batch.save_block_sums(&target.last_block_h, BlockSums::new(utxo, kernels))?;
		}
		batch.commit()?;
	}
	step()?;
	// Remove only small journal metadata after the consistent ancestor is durable.
	fs::remove_file(root.join(JOURNAL)).map_err(io)?;
	sync_parent(&root.join(JOURNAL))?;
	Ok(())
}

fn load_header_at_height(
	context_id: u32,
	header_pmmr: &txhashset::PMMRHandle<BlockHeader>,
	batch: &store::Batch<'_>,
	height: u64,
) -> Result<BlockHeader, Error> {
	let hash = header_pmmr.get_header_hash_by_height(height)?;
	let header = batch
		.get_block_header(&hash)
		.map_err(|e| Error::StoreErr(e, format!("load header at height {}", height)))?;
	let actual = header.hash(context_id)?;
	if actual != hash || header.height != height {
		return Err(Error::InvalidPersistedChainState(format!(
			"header at height {} hash mismatch: expected {}, loaded {} at {}",
			height, hash, actual, header.height
		)));
	}
	Ok(header)
}

fn pmmr_matches_header(txhashset: &txhashset::TxHashSet, header: &BlockHeader) -> bool {
	txhashset.output_mmr_size() == header.output_mmr_size
		&& txhashset.kernel_mmr_size() == header.kernel_mmr_size
		&& txhashset.rangeproof_mmr_size() == header.output_mmr_size
}

/// iOS startup repair is limited to a stored head ahead of physically shorter
/// PMMRs, or an authenticated same-height selector repair. Intact competing
/// forks and other root-only inconsistencies remain under upstream recovery.
pub(super) fn repair_if_needed(
	secp: &Secp256k1,
	context_id: u32,
	db_root: &str,
	genesis: &Block,
	verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	invalid_blocks: &HashSet<Hash>,
	status: Option<Arc<SyncState>>,
	stop: Option<Arc<StopState>>,
) -> Result<(), Error> {
	let root = Path::new(db_root);
	if !root.join("lmdb").is_dir() {
		return Ok(());
	}
	if stop.as_ref().is_some_and(|s| s.is_stopped()) {
		return Err(Error::Stopped);
	}
	{
		let store = Arc::new(ChainStore::new(context_id, db_root)?);
		// Never steal authority from upstream's durable operation marker.
		if store.pending_chain_operation()?.is_some() {
			return Ok(());
		}
		let head = match store.head() {
			Ok(head) => head,
			Err(NotFoundErr(_)) => return Ok(()),
			Err(e) => return Err(e.into()),
		};
		let batch = store.batch_read()?;
		let (header, _) = canonical_tip_header("mobile repair HEAD", &head, &batch)?;
		authenticate_persisted_header_for_recovery(context_id, &genesis.header, &header, verifier)?;
		if store.get_block_header(&genesis.hash(context_id)?)? != genesis.header {
			return Err(failure(
				"mobile repair genesis does not match stored genesis",
			));
		}
		let mut trees = TxHashSet::open(db_root.to_owned(), store.clone(), None, secp)?;
		if pmmr_matches_header(&trees, &header) && trees.roots()?.validate(&header).is_ok() {
			return Ok(());
		}
		drop(batch);
		if root.join("local_checkpoint.conflict").exists() {
			return Err(failure("local checkpoint policy is paused"));
		}
		if adopt_same_height(
			secp,
			context_id,
			root,
			genesis,
			verifier,
			invalid_blocks,
			&store,
			&mut trees,
			&header,
			status.clone(),
			stop.clone(),
		)? {
			return Ok(());
		}
		if trees.output_mmr_size() >= header.output_mmr_size
			&& trees.rangeproof_mmr_size() >= header.output_mmr_size
			&& trees.kernel_mmr_size() >= header.kernel_mmr_size
		{
			return Ok(());
		}
	}
	if root.join("local_checkpoint.conflict").exists() {
		return Err(failure("local checkpoint policy is paused"));
	}
	let plan = prepare(
		secp,
		context_id,
		db_root,
		genesis,
		verifier,
		invalid_blocks.clone(),
		status.clone(),
		stop.clone(),
	)?;
	if stop.as_ref().is_some_and(|s| s.is_stopped()) {
		return Err(Error::Stopped);
	}
	publish(root, &plan)?;
	resume_pending(
		secp,
		context_id,
		db_root,
		genesis,
		verifier,
		invalid_blocks,
		status,
		stop,
	)
}

fn adopt_same_height(
	secp: &Secp256k1,
	context_id: u32,
	root: &Path,
	genesis: &Block,
	verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	invalid_blocks: &HashSet<Hash>,
	store: &ChainStore,
	trees: &mut TxHashSet,
	body: &BlockHeader,
	status: Option<Arc<SyncState>>,
	stop: Option<Arc<StopState>>,
) -> Result<bool, Error> {
	let mut batch = store.batch_write()?;
	let (mut selected, _) =
		canonical_tip_header("mobile repair HEADER_HEAD", &batch.header_head()?, &batch)?;
	if selected.height < body.height || selected.total_difficulty() < body.total_difficulty() {
		return Ok(false);
	}
	let mut visited = HashSet::new();
	while selected.height > body.height {
		if stop.as_ref().is_some_and(|s| s.is_stopped()) {
			return Err(Error::Stopped);
		}
		authenticate_persisted_header_for_recovery(
			context_id,
			&genesis.header,
			&selected,
			verifier,
		)?;
		selected = crate::checked_previous_header(
			context_id,
			&selected,
			&mut visited,
			"same-height selected ancestry",
			|h| batch.get_block_header(h),
		)?;
	}
	if selected.hash(context_id)? == body.hash(context_id)?
		|| !pmmr_matches_header(trees, &selected)
		|| trees.roots()?.validate(&selected).is_err()
	{
		return Ok(false);
	}
	authenticate_persisted_header_for_recovery(context_id, &genesis.header, &selected, verifier)?;
	crate::checked_block_for_header(context_id, &selected, "same-height mobile repair", |h| {
		batch.get_block(h)
	})?;
	batch.validate_checkpoint_header(&selected)?;
	let mut cursor = selected.clone();
	let mut visited = HashSet::new();
	while !invalid_blocks.is_empty() {
		if stop.as_ref().is_some_and(|s| s.is_stopped()) {
			return Err(Error::Stopped);
		}
		if invalid_blocks.contains(&cursor.hash(context_id)?) {
			return Err(failure("same-height repair includes a rejected block"));
		}
		if cursor.height == 0 {
			break;
		}
		cursor = crate::checked_previous_header(
			context_id,
			&cursor,
			&mut visited,
			"same-height rejected ancestry",
			|h| batch.get_block_header(h),
		)?;
	}
	let mut headers = PMMRHandle::new(
		root.join("header/header_head"),
		false,
		ProtocolVersion(1),
		context_id,
		None,
		VariableSizeMetadataValidation::Full,
	)?;
	let target = Tip::try_from_header(&selected)?;
	crate::validation::reset(context_id);
	let validated =
		txhashset::extending_with_head(&mut headers, trees, &mut batch, target, |ext, child| {
			ext.extension.force_rollback();
			// Roots alone do not authenticate spent membership. Require the existing
			// complete index to agree bidirectionally before accepting the selector.
			ext.extension.validate_output_pos_index(child, &selected)?;
			ext.extension
				.validate(&genesis.header, false, status, &selected, stop, secp)
		});
	crate::validation::reset(context_id);
	let sums = validated?;
	batch.save_body_head(&target)?;
	batch.set_kernel_pos_index_complete(false)?;
	batch.set_spent_commitment_record_index_complete(false)?;
	if let Some((utxo, kernels)) = sums {
		batch.save_block_sums(&target.last_block_h, BlockSums::new(utxo, kernels))?;
	}
	batch.commit()?;
	Ok(true)
}

fn prepare(
	secp: &Secp256k1,
	context_id: u32,
	root: &str,
	genesis: &Block,
	verifier: fn(u32, &BlockHeader) -> Result<(), pow::Error>,
	invalid_blocks: HashSet<Hash>,
	status: Option<Arc<SyncState>>,
	stop: Option<Arc<StopState>>,
) -> Result<Journal, Error> {
	let store = Arc::new(ChainStore::new(context_id, root)?);
	// Existing operation-journal recovery has its own authority. Do not turn
	// failures of that recovery into speculative legacy-state repair.
	if store.pending_chain_operation()?.is_some() {
		return Err(failure(
			"local ancestor repair cannot bypass a pending chain operation",
		));
	}
	let mut trees = TxHashSet::open(root.to_owned(), store.clone(), None, secp)?;
	let mut headers = PMMRHandle::new(
		Path::new(root).join("header/header_head"),
		false,
		ProtocolVersion(1),
		context_id,
		None,
		VariableSizeMetadataValidation::Full,
	)?;
	Chain::migrate_spent_index(&store, &trees, stop.clone())?;
	Chain::init_spent_commitment_index(&store, stop.clone())?;
	let batch = store.batch_read()?;
	let (body, body_tip) = canonical_tip_header("repair HEAD", &batch.head()?, &batch)?;
	let (best, _) = canonical_tip_header("repair HEADER_HEAD", &batch.header_head()?, &batch)?;
	if best.total_difficulty() < body.total_difficulty() {
		return Err(failure(
			"selected header branch has less accumulated work than the stored body branch",
		));
	}
	drop(batch);
	reconcile_header_pmmr_to_header(
		&genesis.header,
		&store,
		&mut headers,
		&best,
		verifier,
		stop.clone(),
	)?;
	let batch = store.batch_read()?;
	let selected =
		load_header_at_height(context_id, &headers, &batch, body.height.min(best.height))?;
	let selected_tip = Tip::try_from_header(&selected)?;
	let mut ancestor = body.clone();
	let floor = body
		.height
		.saturating_sub(u64::from(global::cut_through_horizon(context_id)))
		.max(batch.tail()?.height)
		.max(1);
	loop {
		if stop.as_ref().is_some_and(|s| s.is_stopped()) {
			return Err(Error::Stopped);
		}
		if ancestor.height <= selected.height
			&& load_header_at_height(context_id, &headers, &batch, ancestor.height)?
				.hash(context_id)?
				== ancestor.hash(context_id)?
		{
			break;
		}
		if ancestor.height <= floor {
			return Err(failure("no retained common ancestor for local repair"));
		}
		ancestor = crate::checked_previous_header(
			context_id,
			&ancestor,
			&mut HashSet::new(),
			"repair ancestor",
			|h| batch.get_block_header(h),
		)?;
	}
	// Always rewind at least one block. The exact-tip authentication path in
	// normal startup already handles valid state with only an incorrect selector.
	if ancestor.height == body.height {
		if ancestor.height <= floor {
			return Err(failure("no retained ancestor below inconsistent head"));
		}
		ancestor = crate::checked_previous_header(
			context_id,
			&ancestor,
			&mut HashSet::new(),
			"repair ancestor",
			|h| batch.get_block_header(h),
		)?;
	}
	drop(batch);
	let mut lookback_step = 1u64;
	let (repaired, files) = loop {
		if stop.as_ref().is_some_and(|s| s.is_stopped()) {
			return Err(Error::Stopped);
		}
		let mut accepted = None;
		for start in [body_tip, selected_tip] {
			let mut batch = store.batch_write()?;
			crate::validation::reset(context_id);
			let attempt = txhashset::preview_rewind(
				&mut headers,
				&mut trees,
				&mut batch,
				start,
				|ext, child| {
					authenticate_persisted_header_for_recovery(
						context_id,
						&genesis.header,
						&ancestor,
						verifier,
					)?;
					let mut cursor = crate::checked_header_by_hash(
						context_id,
						&start.last_block_h,
						"repair start",
						|h| child.get_block_header(h),
					)?;
					let mut visited = HashSet::new();
					while cursor.height > ancestor.height {
						if stop.as_ref().is_some_and(|s| s.is_stopped()) {
							return Err(Error::Stopped);
						}
						authenticate_persisted_header_for_recovery(
							context_id,
							&genesis.header,
							&cursor,
							verifier,
						)?;
						cursor = crate::checked_previous_header(
							context_id,
							&cursor,
							&mut visited,
							"repair undo ancestry",
							|h| child.get_block_header(h),
						)?;
					}
					if cursor != ancestor {
						return Err(failure("repair undo branch does not reach ancestor"));
					}
					let mut progress = |_: u64, _: u64| {
						if stop.as_ref().is_some_and(|s| s.is_stopped()) {
							Err(Error::Stopped)
						} else {
							Ok(())
						}
					};
					ext.rewind_for_local_repair(&ancestor, child, Some(&mut progress))?;
					// Full cryptographic state validation is independent of the
					// possibly incomplete legacy output-position cache.
					let sums = ext.validate(
						&genesis.header,
						false,
						status.clone(),
						&ancestor,
						stop.clone(),
						secp,
					)?;
					let _ = sums;
					child.validate_checkpoint_header(&ancestor)?;
					let mut check = ancestor.clone();
					while !invalid_blocks.is_empty() {
						if invalid_blocks.contains(&check.hash(context_id)?) {
							return Err(failure("rewind ancestor includes a rejected block"));
						}
						if check.height == 0 {
							break;
						}
						check = crate::checked_previous_header(
							context_id,
							&check,
							&mut HashSet::new(),
							"repair rejected ancestry",
							|h| child.get_block_header(h),
						)?;
					}
					Ok(())
				},
			);
			// Preview discarded its PMMR state; its validation cache must not escape.
			crate::validation::reset(context_id);
			match attempt {
				Ok(((), files)) => {
					accepted = Some(files);
					break;
				}
				Err(Error::Stopped) => return Err(Error::Stopped),
				// A failed discard leaves uncertain backend state. Never
				// attempt another candidate against uncertain backend state.
				Err(e) if e.requires_chain_recovery() => return Err(e),
				Err(e) => warn!(
					"Local repair candidate {} from {} rejected: {}",
					ancestor.height, start.last_block_h, e
				),
			}
		}
		if let Some(files) = accepted {
			break (ancestor, files);
		}
		if ancestor.height <= floor {
			return Err(failure(
				"no ancestor authenticated; original chain data preserved",
			));
		}
		// Exponential fallback bounds repeated full-state validation on a
		// phone while still reaching the retained rewind horizon. The first
		// candidate remains the closest common ancestor.
		let steps = lookback_step.min(ancestor.height - floor);
		let batch = store.batch_read()?;
		let mut visited = HashSet::new();
		for _ in 0..steps {
			if stop.as_ref().is_some_and(|s| s.is_stopped()) {
				return Err(Error::Stopped);
			}
			ancestor = crate::checked_previous_header(
				context_id,
				&ancestor,
				&mut visited,
				"repair earlier ancestor",
				|h| batch.get_block_header(h),
			)?;
		}
		lookback_step = lookback_step.saturating_mul(2);
	};
	let mut changes = Vec::new();
	for (path, length, bytes) in files {
		let relative = path
			.strip_prefix(root)
			.map_err(|_| failure("rewind file outside chain directory"))?;
		changes.push((
			relative
				.to_str()
				.ok_or_else(|| failure("invalid rewind path"))?
				.to_owned(),
			length,
			bytes,
		));
	}
	Ok(Journal(
		1,
		genesis.hash(context_id)?.to_hex(),
		body_tip.last_block_h.to_hex(),
		repaired.hash(context_id)?.to_hex(),
		best.hash(context_id)?.to_hex(),
		changes,
	))
}

#[cfg(test)]
mod tests {
	use super::*;

	use crate::tests::chain_test_helper::{build, genesis_block};
	use mwc_core::core::{KernelFeatures, Transaction};
	use mwc_core::{consensus, libtx};
	use mwc_keychain::{ExtKeychain, Keychain};
	fn add(chain: &Chain, secp: &mut Secp256k1, keys: &ExtKeychain, txs: &[Transaction]) -> Block {
		let prev = chain.head_header().unwrap();
		let next = consensus::next_difficulty(
			0,
			prev.height + 1,
			chain.difficulty_iter().unwrap(),
			&mut consensus::DifficultyCache::new(),
		)
		.unwrap();
		let key = ExtKeychain::derive_key_id(1, (prev.height + 1) as u32 + 100, 0, 0, 0).unwrap();
		let aggregate = mwc_core::core::transaction::aggregate(0, txs, secp).unwrap();
		let binding = chain
			.coinbase_binding_for_template(secp, &prev, &aggregate.body)
			.unwrap();
		let (output, kernel, opening) = libtx::reward::output_s2c(
			0,
			keys,
			&libtx::ProofBuilder::new(secp, keys).unwrap(),
			&key,
			txs.iter().map(|tx| tx.fee().unwrap()).sum(),
			prev.height + 1,
			secp,
			binding.digest().unwrap(),
		)
		.unwrap();
		let reward = (output, kernel);
		let mut block = Block::new(0, &prev, txs, next.difficulty, reward, secp).unwrap();
		block.header.timestamp = prev.timestamp + mwc_crates::chrono::Duration::seconds(60);
		block.header.pow.secondary_scaling = next.secondary_scaling;
		block.coinbase_opening =
			consensus::is_coinbase_binding_enabled(0, block.header.height).then_some(opening);
		chain.set_txhashset_roots(secp, &mut block).unwrap();
		block.header.pow.proof.edge_bits = global::min_edge_bits(0);
		pow::pow_size(
			0,
			&mut block.header,
			next.difficulty,
			global::proofsize(0),
			global::min_edge_bits(0),
		)
		.unwrap();
		chain
			.process_block(secp, block.clone(), Options::MINE, HashSet::new())
			.unwrap();
		block
	}

	#[test]
	fn pending_journal_restores_spent_output_then_replays_bound_block() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keys = ExtKeychain::from_seed(&secp, &[43; 32], false).unwrap();
		let genesis = genesis_block(&mut secp, &keys);
		let chain = open(&root, &genesis).unwrap();
		for _ in 0..3 {
			add(&chain, &mut secp, &keys, &[]);
		}
		let ancestor = chain.head_header().unwrap();
		let coinbase = ExtKeychain::derive_key_id(1, 101, 0, 0, 0).unwrap();
		let receive = ExtKeychain::derive_key_id(3, 0, 0, 500, 0).unwrap();
		let proof = libtx::ProofBuilder::new(&secp, &keys).unwrap();
		let tx = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					mwc_core::core::OutputFeatures::Coinbase,
					coinbase,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, receive, 4),
			],
			&keys,
			&proof,
		)
		.unwrap();
		let spent_block = add(&chain, &mut secp, &keys, &[tx]);

		let expected = chain.head().unwrap();
		let (_, _, journal) = plan_for_chain(&chain, &root, ancestor.height);
		drop(chain);
		publish(&root, &journal).unwrap();
		// Interrupt after the output leaf membership replacement.
		INTERRUPT.with(|v| v.set(Some(3)));
		assert!(matches!(open(&root, &genesis), Err(Error::Stopped)));
		let chain = open(&root, &genesis).unwrap();
		assert_eq!(chain.head().unwrap().height, ancestor.height);
		chain.validate(&secp, false).unwrap();
		chain
			.process_block(&mut secp, spent_block, Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(chain.head().unwrap(), expected);
		chain.validate(&secp, false).unwrap();
		drop(chain);
		assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), expected);
	}

	#[test]
	fn ancestor_selection_restores_interrupted_spend_then_replays() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keys = ExtKeychain::from_seed(&secp, &[43; 32], false).unwrap();
		let genesis = genesis_block(&mut secp, &keys);
		let chain = open(&root, &genesis).unwrap();
		for _ in 0..3 {
			add(&chain, &mut secp, &keys, &[]);
		}
		let ancestor = chain.head_header().unwrap();
		let coinbase = ExtKeychain::derive_key_id(1, 101, 0, 0, 0).unwrap();
		let receive = ExtKeychain::derive_key_id(3, 0, 0, 500, 0).unwrap();
		let proof = libtx::ProofBuilder::new(&secp, &keys).unwrap();
		let tx = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					mwc_core::core::OutputFeatures::Coinbase,
					coinbase,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, receive, 4),
			],
			&keys,
			&proof,
		)
		.unwrap();
		let spent_block = add(&chain, &mut secp, &keys, &[tx]);

		let expected = chain.head().unwrap();
		let (_, _, journal) = plan_for_chain(&chain, &root, ancestor.height);
		drop(chain);
		shorten_without_membership_or_head(&root, &journal);
		repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None,
		)
		.unwrap();
		let chain = open(&root, &genesis).unwrap();
		assert_eq!(chain.head().unwrap().height, ancestor.height);
		chain.validate(&secp, false).unwrap();
		chain
			.process_block(&mut secp, spent_block, Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(chain.head().unwrap(), expected);
		chain.validate(&secp, false).unwrap();
		drop(chain);
		assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), expected);
	}

	fn shorten_without_membership_or_head(root: &Path, journal: &Journal) {
		for (name, length, bytes) in &journal.5 {
			if bytes.is_none() {
				fs::OpenOptions::new()
					.write(true)
					.open(root.join(name))
					.unwrap()
					.set_len(*length)
					.unwrap();
			}
		}
	}
	#[test]
	fn ancestor_selection_uses_validated_lower_ancestor_and_reopens() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, journal) = fixture(&root);
		shorten_without_membership_or_head(&root, &journal);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None,
		)
		.unwrap();
		assert!(!has_pending(&root));
		let chain = open(&root, &genesis).unwrap();
		assert_eq!(chain.head().unwrap().height, 2);
		assert_eq!(chain.header_head().unwrap(), original);
		chain.validate(&secp, false).unwrap();
	}
	#[test]
	fn ancestor_selection_preserves_healthy_chain_and_upstream_recovery_authority() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, journal) = fixture(&root);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let before = snapshot(&root, &journal);
		repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None,
		)
		.unwrap();
		assert_eq!(snapshot(&root, &journal), before);
		assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), original);
		shorten_without_membership_or_head(&root, &journal);
		let shortened = snapshot(&root, &journal);
		{
			let store = ChainStore::new(0, root.to_str().unwrap()).unwrap();
			store
				.set_pending_chain_operation(&PendingChainOperation::ResetToGenesis)
				.unwrap();
		}
		repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None,
		)
		.unwrap();
		assert!(!has_pending(&root));
		assert_eq!(snapshot(&root, &journal), shortened);
	}
	#[test]
	fn ancestor_selection_cancelled_or_unrecoverable_state_preserves_head() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, journal) = fixture(&root);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		shorten_without_membership_or_head(&root, &journal);
		let before = snapshot(&root, &journal);
		let stop = Arc::new(StopState::new());
		stop.stop();
		assert!(matches!(
			repair_if_needed(
				&secp,
				0,
				root.to_str().unwrap(),
				&genesis,
				pow::verify_size,
				&HashSet::new(),
				None,
				Some(stop)
			),
			Err(Error::Stopped)
		));
		assert_eq!(snapshot(&root, &journal), before);
		// No retained authenticated ancestor can fit a zero-length output tree.
		fs::OpenOptions::new()
			.write(true)
			.open(root.join("txhashset/output/pmmr_hash.bin"))
			.unwrap()
			.set_len(0)
			.unwrap();
		let damaged = snapshot(&root, &journal);
		assert!(repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None
		)
		.is_err());
		assert!(!has_pending(&root));
		assert_eq!(snapshot(&root, &journal), damaged);
		assert_eq!(
			ChainStore::new(0, root.to_str().unwrap())
				.unwrap()
				.head()
				.unwrap(),
			original
		);
	}
	#[test]
	fn pending_journal_does_not_reuse_pre_rewind_validation_cache() {
		use mwc_crates::croaring::{Bitmap, Portable};
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, _, mut journal) = fixture(&root);
		crate::validation::reset(0);
		crate::validation::mark_done(0, |v| &mut v.kernel_sums);
		assert!(crate::validation::get(0).kernel_sums);
		for (name, length, bytes) in &mut journal.5 {
			if name.ends_with("pmmr_leaf.bin") {
				let empty = Bitmap::new().serialize::<Portable>();
				*length = empty.len() as u64;
				*bytes = Some(empty);
			}
		}
		publish(&root, &journal).unwrap();
		assert!(open(&root, &genesis).is_err());
		assert!(has_pending(&root));
		assert!(!crate::validation::get(0).kernel_sums);
	}

	#[test]
	fn same_height_selector_repair_authenticates_membership_and_preserves_intact_forks() {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		for mode in 0..5 {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let root = dir.path().join("chain");
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			let keys = ExtKeychain::from_seed(&secp, &[43; 32], false).unwrap();
			let genesis = genesis_block(&mut secp, &keys);
			let chain = open(&root, &genesis).unwrap();
			add(&chain, &mut secp, &keys, &[]);
			add(&chain, &mut secp, &keys, &[]);
			let parent = chain.head_header().unwrap();
			add(&chain, &mut secp, &keys, &[]);
			let a = chain.head().unwrap();
			chain
				.reset_chain_head(&secp, &parent, crate::types::ChainHeadReset::Both)
				.unwrap();
			let other = ExtKeychain::from_seed(&secp, &[44; 32], false).unwrap();
			let block_b = add(&chain, &mut secp, &other, &[]);
			let b = chain.head().unwrap();
			assert_ne!(a.last_block_h, b.last_block_h);
			{
				let batch = chain.store.batch_write().unwrap();
				if mode == 2 {
					// Intact B state with competing A headers must stay on B.
					batch.save_header_head(&a).unwrap();
				} else {
					// Selector A is stale; authenticated PMMRs and index describe B.
					batch.save_body_head(&a).unwrap();
				}
				if mode == 1 {
					batch
						.delete_output_pos_height(&block_b.outputs()[0].commitment())
						.unwrap();
				}
				batch.commit().unwrap();
			}
			drop(chain);
			if mode == 3 {
				fs::write(root.join("local_checkpoint.conflict"), b"paused").unwrap();
			}
			let rejected = if mode == 4 {
				HashSet::from([b.last_block_h])
			} else {
				HashSet::new()
			};
			let hash_file = root.join("txhashset/output/pmmr_hash.bin");
			let before = fs::read(&hash_file).unwrap();
			let result = repair_if_needed(
				&secp,
				0,
				root.to_str().unwrap(),
				&genesis,
				pow::verify_size,
				&rejected,
				None,
				None,
			);
			assert_eq!(fs::read(hash_file).unwrap(), before);
			assert!(!has_pending(&root));
			if matches!(mode, 1 | 3 | 4) {
				assert!(result.is_err());
				assert_eq!(
					ChainStore::new(0, root.to_str().unwrap())
						.unwrap()
						.head()
						.unwrap(),
					a
				);
			} else {
				result.unwrap();
				assert_eq!(
					ChainStore::new(0, root.to_str().unwrap())
						.unwrap()
						.head()
						.unwrap(),
					b
				);
				if mode == 0 {
					assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), b);
				}
			}
		}
	}

	fn compacted_fixture(root: &Path) -> (Block, Tip, Journal) {
		global::set_local_chain_type(global::ChainTypes::AutomatedTesting);
		global::set_local_nrd_enabled(false);
		let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let keys = ExtKeychain::from_seed(&secp, &[43; 32], false).unwrap();
		let genesis = genesis_block(&mut secp, &keys);
		let chain = open_mode(root, &genesis, false).unwrap();
		for _ in 0..3 {
			add(&chain, &mut secp, &keys, &[]);
		}
		let coinbase = ExtKeychain::derive_key_id(1, 101, 0, 0, 0).unwrap();
		let receive = ExtKeychain::derive_key_id(3, 0, 0, 500, 0).unwrap();
		let proof = libtx::ProofBuilder::new(&secp, &keys).unwrap();
		let tx = build::transaction(
			0,
			&mut secp,
			KernelFeatures::Plain {
				fee: 20000u32.try_into().unwrap(),
			},
			&[
				build::feature_input(
					consensus::MWC_FIRST_GROUP_REWARD,
					mwc_core::core::OutputFeatures::Coinbase,
					coinbase,
				),
				build::height_tagged_output(consensus::MWC_FIRST_GROUP_REWARD - 20000, receive, 4),
			],
			&keys,
			&proof,
		)
		.unwrap();
		let _spent_block = add(&chain, &mut secp, &keys, &[tx]);
		while chain.head().unwrap().height < 78 {
			add(&chain, &mut secp, &keys, &[]);
		}
		{
			let batch = chain.store.batch_write().unwrap();
			batch
				.save_body_tail(&Tip::try_from_header(&genesis.header).unwrap())
				.unwrap();
			batch.commit().unwrap();
		}
		assert!(chain.compact_eligibility().unwrap().0);
		chain.compact(None, Arc::new(StopState::new())).unwrap();
		assert_eq!(chain.store.tail().unwrap().height, 8);
		let old = chain.get_header_by_height(4).unwrap().hash(0).unwrap();
		assert!(
			!chain.block_exists(&old).unwrap(),
			"compaction must remove historical bodies"
		);
		chain.validate(&secp, false).unwrap();
		plan_for_chain(&chain, root, 77)
	}

	#[test]
	fn compacted_database_repairs_recent_short_tree_and_replays() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, journal) = compacted_fixture(&root);
		let prune = fs::read(root.join("txhashset/output/pmmr_prun.bin")).unwrap();
		shorten_without_membership_or_head(&root, &journal);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None,
		)
		.unwrap();
		let chain = open_mode(&root, &genesis, false).unwrap();
		assert_eq!(chain.head().unwrap().height, 77);
		assert_eq!(chain.store.tail().unwrap().height, 8);
		assert_eq!(
			fs::read(root.join("txhashset/output/pmmr_prun.bin")).unwrap(),
			prune
		);
		chain.validate(&secp, false).unwrap();
		let mut secp = secp;
		let block = chain
			.get_block_for_header(&chain.get_header_by_height(78).unwrap())
			.unwrap();
		chain
			.process_block(&mut secp, block, Options::NONE, HashSet::new())
			.unwrap();
		assert_eq!(chain.head().unwrap(), original);
		chain.validate(&secp, false).unwrap();
		drop(chain);
		assert_eq!(
			open_mode(&root, &genesis, false).unwrap().head().unwrap(),
			original
		);
	}

	#[test]
	fn compacted_database_missing_undo_refuses_repair_without_mutating_trees() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, journal) = compacted_fixture(&root);
		{
			let store = ChainStore::new(0, root.to_str().unwrap()).unwrap();
			let batch = store.batch_write().unwrap();
			batch.delete_block(&original.last_block_h).unwrap();
			batch.commit().unwrap();
		}
		shorten_without_membership_or_head(&root, &journal);
		let before = snapshot(&root, &journal);
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		assert!(repair_if_needed(
			&secp,
			0,
			root.to_str().unwrap(),
			&genesis,
			pow::verify_size,
			&HashSet::new(),
			None,
			None
		)
		.is_err());
		assert!(!has_pending(&root));
		assert_eq!(snapshot(&root, &journal), before);
		assert_eq!(
			ChainStore::new(0, root.to_str().unwrap())
				.unwrap()
				.head()
				.unwrap(),
			original
		);
	}

	fn fixture(root: &Path) -> (Block, Tip, Journal) {
		let chain = crate::tests::chain_test_helper::mine_chain(root.to_str().unwrap(), 5);
		plan_for_chain(&chain, root, 2)
	}

	fn plan_for_chain(chain: &Chain, root: &Path, height: u64) -> (Block, Tip, Journal) {
		let genesis = chain.genesis.clone();
		let original = chain.head().unwrap();
		let ancestor = chain.get_header_by_height(height).unwrap();
		let mut headers = chain.header_pmmr.write();
		let mut trees = chain.txhashset.write();
		let mut batch = chain.store.batch_write().unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let (_, files) = txhashset::preview_rewind(
			&mut headers,
			&mut trees,
			&mut batch,
			original,
			|ext, child| {
				ext.rewind(&ancestor, child, None)?;
				ext.validate(&genesis.header, false, None, &ancestor, None, &secp)?;
				Ok(())
			},
		)
		.unwrap();
		let plan = Journal(
			1,
			genesis.hash(0).unwrap().to_hex(),
			original.last_block_h.to_hex(),
			ancestor.hash(0).unwrap().to_hex(),
			chain.header_head().unwrap().last_block_h.to_hex(),
			files
				.into_iter()
				.map(|(p, n, b)| {
					(
						p.strip_prefix(root).unwrap().to_str().unwrap().to_owned(),
						n,
						b,
					)
				})
				.collect(),
		);
		(genesis, original, plan)
	}
	fn open(root: &Path, genesis: &Block) -> Result<Chain, Error> {
		open_mode(root, genesis, true)
	}
	fn open_mode(root: &Path, genesis: &Block, archive: bool) -> Result<Chain, Error> {
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		Chain::init(
			&secp,
			0,
			root.to_str().unwrap().to_owned(),
			Arc::new(crate::types::NoopAdapter {}),
			genesis.clone(),
			pow::verify_size,
			archive,
			HashSet::new(),
			None,
			None,
			false,
		)
	}
	fn snapshot(root: &Path, journal: &Journal) -> Vec<Vec<u8>> {
		journal
			.5
			.iter()
			.map(|(p, _, _)| fs::read(root.join(p)).unwrap())
			.collect()
	}
	#[test]
	fn pending_journal_resumes_each_persistent_boundary_and_replays_retained_blocks() {
		// Nine PMMR files (including size metadata), preflight, HEAD commit and validated target: cover
		// every step including the point immediately before journal retirement.
		for boundary in 0..=11 {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let root = dir.path().join("chain");
			let (genesis, original, journal) = fixture(&root);
			assert_eq!(journal.5.len(), 9);
			publish(&root, &journal).unwrap();
			INTERRUPT.with(|v| v.set(Some(boundary)));
			assert!(
				matches!(open(&root, &genesis), Err(Error::Stopped)),
				"boundary {}",
				boundary
			);
			assert!(has_pending(&root));
			let chain = open(&root, &genesis).unwrap();
			assert_eq!(chain.head().unwrap().height, 2);
			assert!(!has_pending(&root));
			let mut secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
			chain.validate(&secp, false).unwrap();
			for height in 3..=original.height {
				let header = chain.get_header_by_height(height).unwrap();
				let block = chain.get_block_for_header(&header).unwrap();
				chain
					.process_block(&mut secp, block, Options::NONE, HashSet::new())
					.unwrap();
			}
			assert_eq!(chain.head().unwrap(), original);
			drop(chain);
			assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), original);
		}
	}
	#[test]
	fn pending_journal_invalid_plans_preserve_all_pmmr_files() {
		for fault in 0..6 {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let root = dir.path().join("chain");
			let (genesis, original, mut journal) = fixture(&root);
			let before = snapshot(&root, &journal);
			let names: Vec<_> = journal.5.iter().map(|(p, _, _)| p.clone()).collect();
			match fault {
				0 => {
					journal.5.pop();
				}
				1 => {
					journal.5.push(journal.5[0].clone());
				}
				2 => {
					journal.5[0].1 = u64::MAX;
				}
				3 => {
					journal.1 = "wrong genesis".into();
				}
				4 => {
					journal.4 = "wrong selected branch".into();
				}
				_ => {
					journal.5[0].0 = "../lmdb/data.mdb".into();
				}
			}
			publish(&root, &journal).unwrap();
			assert!(open(&root, &genesis).is_err(), "fault {}", fault);
			assert!(has_pending(&root));
			for (name, bytes) in names.iter().zip(before) {
				assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
			}
			assert_eq!(
				ChainStore::new(0, root.to_str().unwrap())
					.unwrap()
					.head()
					.unwrap(),
				original
			);
		}
	}
	#[test]
	fn pending_journal_checksum_and_failed_publication_preserve_chain() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, original, mut journal) = fixture(&root);
		let before = snapshot(&root, &journal);
		PUBLISH_FULL.with(|v| v.set(true));
		assert!(publish(&root, &journal).is_err());
		assert!(!has_pending(&root));
		assert_eq!(open(&root, &genesis).unwrap().head().unwrap(), original);
		for contents in [b"".as_slice(), b"truncated", b"invalid checksum"] {
			fs::write(root.join(JOURNAL), contents).unwrap();
			assert!(open(&root, &genesis).is_err());
			assert_eq!(snapshot(&root, &journal), before);
		}
		fs::remove_file(root.join(JOURNAL)).unwrap();
		journal.5[0].2 = Some(vec![255; MAX_JOURNAL_BYTES as usize]);
		assert!(publish(&root, &journal).is_err());
		assert!(!has_pending(&root));
	}
	#[test]
	fn pending_journal_respects_stop_checkpoint_and_upstream_marker() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (genesis, _, journal) = fixture(&root);
		let before = snapshot(&root, &journal);
		publish(&root, &journal).unwrap();
		let secp = Secp256k1::with_caps(ContextFlag::Commit).unwrap();
		let stop = Arc::new(StopState::new());
		stop.stop();
		assert!(matches!(
			resume_pending(
				&secp,
				0,
				root.to_str().unwrap(),
				&genesis,
				pow::verify_size,
				&HashSet::new(),
				None,
				Some(stop)
			),
			Err(Error::Stopped)
		));
		fs::write(root.join("local_checkpoint.conflict"), b"paused").unwrap();
		assert!(open(&root, &genesis).is_err());
		fs::remove_file(root.join("local_checkpoint.conflict")).unwrap();
		{
			let store = ChainStore::new(0, root.to_str().unwrap()).unwrap();
			store
				.set_pending_chain_operation(&PendingChainOperation::ResetToGenesis)
				.unwrap();
		}
		assert!(open(&root, &genesis).is_err());
		assert_eq!(snapshot(&root, &journal), before);
		assert!(has_pending(&root));
		assert_eq!(
			ChainStore::new(0, root.to_str().unwrap())
				.unwrap()
				.pending_chain_operation()
				.unwrap(),
			Some(PendingChainOperation::ResetToGenesis)
		);
	}

	#[test]
	fn local_ancestor_legacy_activation_resumes_each_rename_boundary() {
		for boundary in 0..=6 {
			let dir = mwc_crates::tempfile::tempdir().unwrap();
			let root = dir.path().join("chain");
			let (work, backup, ready) = paths(&root).unwrap();
			fs::create_dir(&root).unwrap();
			fs::create_dir(&work).unwrap();
			fs::create_dir(&backup).unwrap();
			fs::write(root.join("mwc.lock"), b"same lock inode").unwrap();
			fs::write(root.join("tor-state"), b"live Tor state").unwrap();
			#[cfg(unix)]
			let lock_inode = {
				use std::os::unix::fs::MetadataExt;
				fs::metadata(root.join("mwc.lock")).unwrap().ino()
			};
			for name in COMPONENTS {
				fs::create_dir(root.join(name)).unwrap();
				fs::write(root.join(name).join("identity"), b"original").unwrap();
				fs::create_dir(work.join(name)).unwrap();
				fs::write(work.join(name).join("identity"), b"validated").unwrap();
			}
			fs::write(&ready, b"validated-local-repair-v1\n").unwrap();
			for step in 0..boundary {
				let name = COMPONENTS[step / 2];
				if step % 2 == 0 {
					fs::rename(root.join(name), backup.join(name)).unwrap();
				} else {
					fs::rename(work.join(name), root.join(name)).unwrap();
				}
			}
			finish_activation(&root).unwrap();
			finish_activation(&root).unwrap();
			for name in COMPONENTS {
				assert_eq!(
					fs::read(root.join(name).join("identity")).unwrap(),
					b"validated"
				);
				assert_eq!(
					fs::read(backup.join(name).join("identity")).unwrap(),
					b"original"
				);
			}
			assert_eq!(fs::read(root.join("tor-state")).unwrap(), b"live Tor state");
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				assert_eq!(
					fs::metadata(root.join("mwc.lock")).unwrap().ino(),
					lock_inode
				);
			}
		}
	}

	#[test]
	fn local_ancestor_activation_preflights_all_components_before_renaming() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (work, backup, ready) = paths(&root).unwrap();
		fs::create_dir(&root).unwrap();
		fs::create_dir(&work).unwrap();
		for name in ["lmdb", "header"] {
			fs::create_dir(root.join(name)).unwrap();
			fs::create_dir(work.join(name)).unwrap();
		}
		fs::write(&ready, b"validated-local-repair-v1\n").unwrap();
		assert!(finish_activation(&root).is_err());
		assert!(!backup.exists());
		assert!(ready.exists());
		for name in ["lmdb", "header"] {
			assert!(root.join(name).is_dir());
			assert!(work.join(name).is_dir());
		}
	}

	#[test]
	fn local_ancestor_activation_rejects_invalid_or_ambiguous_state() {
		let dir = mwc_crates::tempfile::tempdir().unwrap();
		let root = dir.path().join("chain");
		let (work, backup, ready) = paths(&root).unwrap();
		fs::create_dir(&root).unwrap();
		fs::create_dir(&work).unwrap();
		fs::write(root.join("sentinel"), b"preserve").unwrap();
		fs::write(&ready, b"incomplete").unwrap();
		assert!(finish_activation(&root).is_err());
		assert!(!backup.exists());
		fs::write(&ready, b"validated-local-repair-v1\n").unwrap();
		// None of the required component pairs exists. Do not guess or retire the marker.
		assert!(finish_activation(&root).is_err());
		assert!(ready.exists());
		assert_eq!(fs::read(root.join("sentinel")).unwrap(), b"preserve");
	}
}
