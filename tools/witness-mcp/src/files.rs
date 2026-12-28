//! Reading files others may have written, and writing ones that must survive a crash.

use crate::error::{Result, error};
use std::{
	fs::{self, File, OpenOptions},
	io::{self, Read, Write},
	os::unix::fs::{MetadataExt, OpenOptionsExt},
	path::{Component, Path, PathBuf},
};

/// The biggest file read: a check's blobs may be 16 MiB in all, and a claim file adds a little.
pub const MAX_FILE: u64 = 17 << 20;

/// Random bytes from the kernel.
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
	let mut out = [0; N];
	File::open("/dev/urandom")?.read_exact(&mut out)?;
	Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	bytes.iter().flat_map(|b| [DIGITS[(b >> 4) as usize] as char, DIGITS[(b & 15) as usize] as char]).collect()
}

/// Write `data` to `path` so that after a crash the file is either as it was or whole, and once
/// this returns, whole. Replaces a symlink at `path` rather than following it.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
	let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
	let temp = dir.join(format!("{TEMP}{}", hex(&random::<8>()?)));
	let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp)?;
	let written = file
		.write_all(data)
		.and_then(|()| file.sync_all())
		.and_then(|()| fs::rename(&temp, path))
		.and_then(|()| File::open(dir)?.sync_all());
	if written.is_err() {
		let _ = fs::remove_file(&temp);
	}
	written
}

/// What `write_atomic`'s unfinished files start with.
pub const TEMP: &str = ".tmp-";

/// Read the regular file at `path`, of at most `max` bytes. A symlink there isn't followed, and a
/// pipe doesn't block: whoever fills the directory may not be the operator.
pub fn read_regular(path: &Path, max: u64) -> io::Result<Vec<u8>> {
	read_open(open_untrusted(path)?, max)
}

fn open_untrusted(path: &Path) -> io::Result<File> {
	OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
}

fn read_open(file: File, max: u64) -> io::Result<Vec<u8>> {
	let meta = file.metadata()?;
	if !meta.is_file() {
		return Err(io::Error::other("not a regular file"));
	}
	if meta.len() > max {
		return Err(io::Error::other(format!("larger than {max} bytes")));
	}
	let mut data = Vec::with_capacity(meta.len() as usize);
	// It may grow while it's read.
	file.take(max + 1).read_to_end(&mut data)?;
	if data.len() as u64 > max {
		return Err(io::Error::other(format!("larger than {max} bytes")));
	}
	Ok(data)
}

/// Read a secret file: refused if anyone but its owner has any access to it.
pub fn read_private(path: &Path) -> io::Result<Vec<u8>> {
	let file = open_untrusted(path)?;
	let mode = file.metadata()?.mode();
	if mode & 0o077 != 0 {
		return Err(io::Error::other(format!("mode {:04o} lets others at it: make it 0600", mode & 0o7777)));
	}
	read_open(file, 4096)
}

/// Where `path` is, or will be once what's missing of it is made: some of these directories are
/// first made after they're looked at.
fn resolve(path: &Path) -> io::Result<PathBuf> {
	let mut real = PathBuf::new();
	for part in std::path::absolute(path)?.components() {
		match part {
			// `real` has no symlinks left, so this is its parent.
			Component::ParentDir => {
				real.pop();
			},
			part => {
				real.push(part);
				match real.symlink_metadata() {
					Err(e) if e.kind() == io::ErrorKind::NotFound => {},
					// An error for a symlink to nothing: it could come to lead anywhere.
					_ => real = fs::canonicalize(&real)?,
				}
			},
		}
	}
	Ok(real)
}

/// The directory tools may read files from.
pub struct Workspace(PathBuf);

impl Workspace {
	/// `dir`, which must exist and hold none of `private`: the agent may read whatever is in it.
	pub fn open(dir: &Path, private: &[&Path]) -> std::result::Result<Workspace, String> {
		let root = fs::canonicalize(dir).map_err(|e| format!("workspace {}: {e}", dir.display()))?;
		for path in private {
			if resolve(path).map_err(|e| format!("{}: {e}", path.display()))?.starts_with(&root) {
				return Err(format!("{} is inside the workspace, where the agent can read it", path.display()));
			}
		}
		Ok(Workspace(root))
	}

	/// Read the file at `path`, relative to the workspace. One that's outside, or isn't there, gets
	/// the same answer, so the agent can't use this to look around.
	pub fn read(&self, path: &str) -> Result<Vec<u8>> {
		let not_there = || error("no_such_file", "no such regular file in the workspace");
		let Ok(real) = fs::canonicalize(self.0.join(path)) else { return not_there() };
		if !real.starts_with(&self.0) {
			return not_there();
		}
		let Ok(file) = open_untrusted(&real) else { return not_there() };
		// A directory on the way may have become a symlink since: ask what was really opened.
		#[cfg(target_os = "linux")]
		{
			use std::os::fd::AsRawFd;
			let opened = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()));
			if !opened.is_ok_and(|p| p.starts_with(&self.0)) {
				return not_there();
			}
		}
		if !file.metadata().is_ok_and(|m| m.is_file()) {
			return not_there();
		}
		read_open(file, MAX_FILE).or_else(|e| error("bad_file", format!("cannot read the file: {e}")))
	}
}

#[cfg(test)]
pub mod testing {
	use std::path::{Path, PathBuf};

	/// A directory of a test's own, removed when it's done.
	pub struct TempDir(PathBuf);

	impl TempDir {
		pub fn new() -> TempDir {
			let dir = std::env::temp_dir().join(format!("witness-mcp-test-{}", super::hex(&super::random::<8>().unwrap())));
			std::fs::create_dir(&dir).unwrap();
			TempDir(dir)
		}
	}

	impl std::ops::Deref for TempDir {
		type Target = Path;
		fn deref(&self) -> &Path {
			&self.0
		}
	}

	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::{testing::TempDir, *};
	use std::os::unix::fs::{PermissionsExt, symlink};

	#[test]
	fn the_workspace_holds_its_readers() {
		let dir = TempDir::new();
		let (inside, outside) = (dir.join("in"), dir.join("in-not"));
		fs::create_dir_all(inside.join("sub")).unwrap();
		fs::create_dir(&outside).unwrap();
		fs::write(inside.join("sub/a"), b"a").unwrap();
		fs::write(outside.join("secret"), b"s").unwrap();
		symlink("sub/a", inside.join("good")).unwrap();
		symlink("../in-not/secret", inside.join("bad")).unwrap();
		symlink(&outside, inside.join("dir")).unwrap();
		let w = Workspace::open(&inside, &[&outside]).unwrap();
		for path in ["sub/a", "./sub/../sub/a", "good", inside.join("sub/a").to_str().unwrap()] {
			assert_eq!(w.read(path).unwrap(), b"a", "{path}");
		}
		let absent = w.read("nothing").unwrap_err();
		let secret = outside.join("secret");
		for path in ["../in-not/secret", "bad", "dir/secret", "sub", "", "/", "/etc/passwd", secret.to_str().unwrap(), "a\0b"] {
			assert_eq!(w.read(path).unwrap_err(), absent, "{path}");
		}
	}

	#[test]
	fn nothing_private_in_the_workspace() {
		let dir = TempDir::new();
		fs::create_dir(dir.join("in")).unwrap();
		assert!(Workspace::open(&dir.join("in"), &[&dir.join("in/key")]).is_err());
		assert!(Workspace::open(&dir, &[&dir.join("in")]).is_err());
		assert!(Workspace::open(&dir.join("in"), &[&dir.join("key")]).is_ok());
		// Nor what will be there, however it's reached.
		let open = |private: &str| Workspace::open(&dir.join("in"), &[&dir.join(private)]);
		symlink("in", dir.join("link")).unwrap();
		symlink("in/later", dir.join("dangling")).unwrap();
		for path in ["in/a/state", "in/a/b/c/state", "a/../in/state", "a/b/../../in/c/state", "link/a/state", "dangling", "dangling/a"] {
			assert!(open(path).is_err(), "{path}");
		}
		for path in ["a/b/state", "in/../state", "in/a/../../state", "in-not/a/state", "link/../a/state"] {
			assert!(open(path).is_ok(), "{path}");
		}
	}

	#[test]
	fn reads_only_regular_files_of_a_size() {
		let dir = TempDir::new();
		fs::write(dir.join("a"), [0; 10]).unwrap();
		symlink("a", dir.join("link")).unwrap();
		assert_eq!(read_regular(&dir.join("a"), 10).unwrap().len(), 10);
		assert!(read_regular(&dir.join("a"), 9).is_err());
		assert!(read_regular(&dir.join("link"), 10).is_err());
		assert!(read_regular(&dir, 10).is_err());
		assert!(read_regular(Path::new("/dev/zero"), 10).is_err());
	}

	#[test]
	fn a_secret_others_can_read_is_refused() {
		let dir = TempDir::new();
		let key = dir.join("key");
		write_atomic(&key, b"k", 0o600).unwrap();
		assert_eq!(read_private(&key).unwrap(), b"k");
		for mode in [0o640, 0o604, 0o620, 0o601] {
			fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
			assert!(read_private(&key).unwrap_err().to_string().contains("0600"));
		}
	}

	#[test]
	fn atomic_writes_replace_a_symlink() {
		let dir = TempDir::new();
		fs::write(dir.join("target"), b"old").unwrap();
		symlink("target", dir.join("link")).unwrap();
		write_atomic(&dir.join("link"), b"new", 0o600).unwrap();
		assert_eq!(fs::read(dir.join("target")).unwrap(), b"old");
		assert_eq!(fs::read(dir.join("link")).unwrap(), b"new");
		assert_eq!(fs::read_dir(&*dir).unwrap().count(), 2, "no temporary file left");
	}
}
