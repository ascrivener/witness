//! The account's key: 64 hex digits in a file only its owner can read. It's never printed, and no
//! error says what's in the file.

use crate::{
	config::parse_hash,
	files::{hex, random, read_private},
};
use ed25519_dalek::SigningKey;
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

pub fn load(path: &Path) -> Result<SigningKey, String> {
	let text = read_private(path).map_err(|e| format!("key file {}: {e}", path.display()))?;
	let key = std::str::from_utf8(&text).ok().and_then(|t| parse_hash(t.trim()));
	Ok(SigningKey::from_bytes(&key.ok_or_else(|| format!("key file {}: not a key (64 hex digits)", path.display()))?))
}

/// Make a key at `path`, where there must be nothing.
pub fn generate(path: &Path) -> Result<SigningKey, String> {
	let failed = |e| format!("cannot make key file {}: {e}", path.display());
	let key = random::<32>().map_err(failed)?;
	let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(failed)?;
	file.write_all(format!("{}\n", hex(&key)).as_bytes()).and_then(|()| file.sync_all()).map_err(failed)?;
	Ok(SigningKey::from_bytes(&key))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::files::testing::TempDir;

	#[test]
	fn makes_and_reads_a_key() {
		let dir = TempDir::new();
		let path = dir.join("key");
		let key = generate(&path).unwrap();
		assert_eq!(load(&path).unwrap().to_bytes(), key.to_bytes());
		assert!(generate(&path).is_err(), "never replaced");
	}

	#[test]
	fn a_bad_key_is_not_quoted() {
		let dir = TempDir::new();
		let path = dir.join("key");
		crate::files::write_atomic(&path, b"hunter2", 0o600).unwrap();
		assert!(!load(&path).unwrap_err().contains("hunter2"));
	}
}
