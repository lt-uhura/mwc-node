//! Complete legacy mobile repair activation before opening any chain database.
use super::*;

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

#[cfg(test)]
mod tests {
	use super::*;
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
