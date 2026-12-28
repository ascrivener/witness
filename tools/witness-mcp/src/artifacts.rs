//! Checks, blobs, witnesses and claims by hash: the chain names them, and holds none.
//!
//! They come from the operator's `checks`, the server's own store, and the exchange, a directory
//! shared with others: `blobs/HASH`, and `claims/ID` for an attestation's claim and subjects, as
//! `witness attest --claim-out` writes them. Every byte is checked against its name, so whoever
//! fills the exchange can only withhold.

use crate::{
	config::{CheckConfig, parse_hash},
	error::{Result, error},
	files::{MAX_FILE, hex, read_regular, write_atomic},
};
use codec::{DecodeAll, Encode};
use std::{
	collections::BTreeMap,
	fs::{self, File},
	io::{self, Read},
	os::unix::fs::OpenOptionsExt,
	path::{Path, PathBuf},
};
use witness_types::{AttestationClaim, AttestationId, Blobs, Hash, blake2b256, blobs_in, merkle};

/// An attestation's claim and its subjects.
pub type Cited = (AttestationClaim, Blobs);

/// The most the server's own store may hold: the agent adds to it.
const MAX_STORE: u64 = 1 << 30;
/// The most claim files looked at to list attestations.
const MAX_CLAIMS: usize = 10_000;
/// A claim's encoded length: four hashes and a count.
const CLAIM_LEN: usize = 4 * 32 + 4;

/// A check the operator knows.
pub struct Known {
	pub name: String,
	pub about: String,
	pub hash: Hash,
	file: PathBuf,
}

pub struct Artifacts {
	pub known: Vec<Known>,
	own: PathBuf,
	exchange: Option<PathBuf>,
}

fn read_checked(dir: &Path, hash: &Hash, max: u64) -> Option<Vec<u8>> {
	read_regular(&dir.join("blobs").join(hex(hash)), max).ok().filter(|data| blake2b256(data) == *hash)
}

/// The claim at the start of a claim file.
fn read_claim(path: &Path) -> Option<AttestationClaim> {
	let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
	if !file.metadata().ok()?.is_file() {
		return None;
	}
	let mut head = [0; CLAIM_LEN];
	File::take(file, CLAIM_LEN as u64).read_exact(&mut head).ok()?;
	AttestationClaim::decode_all(&mut &head[..]).ok()
}

/// Decode a claim file, and check its subjects are the claim's.
pub fn decode_claim(data: &[u8]) -> Option<Cited> {
	let (head, subjects) = data.split_at_checked(CLAIM_LEN)?;
	let claim = AttestationClaim::decode_all(&mut &head[..]).ok()?;
	let subjects = blobs_in(subjects)?;
	let leaves: Vec<Hash> = subjects.iter().map(|s| merkle::leaf(&blake2b256(s))).collect();
	if leaves.len() as u32 != claim.subject_count || merkle::root(&leaves) != claim.subjects_root {
		return None;
	}
	Some((claim, subjects.into_iter().map(<[u8]>::to_vec).collect()))
}

impl Artifacts {
	/// The store in `state_dir`, with the operator's `checks`, which must all be there.
	pub fn open(state_dir: &Path, exchange: Option<&Path>, checks: &[CheckConfig]) -> std::result::Result<Artifacts, String> {
		let known = checks
			.iter()
			.map(|c| {
				let data = fs::read(&c.file).map_err(|e| format!("check {}: {}: {e}", c.name, c.file.display()))?;
				Ok(Known { name: c.name.clone(), about: c.about.clone(), hash: blake2b256(&data), file: c.file.clone() })
			})
			.collect::<std::result::Result<_, String>>()?;
		Ok(Artifacts { known, own: state_dir.join("artifacts"), exchange: exchange.map(Path::to_path_buf) })
	}

	/// The operator's label for a check. The chain has none.
	pub fn label(&self, hash: &Hash) -> Option<&Known> {
		self.known.iter().find(|k| k.hash == *hash)
	}

	fn dirs(&self) -> impl Iterator<Item = &Path> {
		std::iter::once(&*self.own).chain(self.exchange.as_deref())
	}

	pub fn get(&self, hash: &Hash) -> Option<Vec<u8>> {
		let known = self.known.iter().filter(|k| k.hash == *hash);
		// The file may have been rebuilt since.
		known
			.filter_map(|k| fs::read(&k.file).ok())
			.find(|data| blake2b256(data) == *hash)
			.or_else(|| self.dirs().find_map(|dir| read_checked(dir, hash, MAX_FILE)))
	}

	/// Whether the `len` bytes hashing to `hash` are at hand. Reads no more than that of a file: a
	/// stranger may have put a big one there.
	pub fn has(&self, hash: &Hash, len: u32) -> bool {
		self.label(hash).is_some_and(|k| fs::read(&k.file).is_ok_and(|data| blake2b256(&data) == *hash))
			|| self.dirs().any(|dir| read_checked(dir, hash, len.into()).is_some())
	}

	/// Whether an attestation's claim and subjects are at hand, reading at most `budget` bytes to
	/// find out, and taking what it reads from it.
	pub fn has_claim(&self, id: &AttestationId, budget: &mut u64) -> bool {
		self.dirs().any(|dir| {
			let Ok(data) = read_regular(&dir.join("claims").join(hex(id)), MAX_FILE.min(*budget)) else { return false };
			*budget -= data.len() as u64;
			decode_claim(&data).is_some_and(|cited| cited.0.id() == *id)
		})
	}

	/// The bytes hashing to `hash`, or an error saying how to come by them.
	pub fn need(&self, hash: &Hash, what: &str) -> Result<Vec<u8>> {
		self.get(hash).map_or_else(
			|| {
				error(
					"artifact_missing",
					format!("{what} {} isn't at hand: get its bytes and add them with add_artifact", hex(hash)),
				)
			},
			Ok,
		)
	}

	pub fn claim(&self, id: &AttestationId) -> Option<Cited> {
		self.dirs().find_map(|dir| {
			let cited = decode_claim(&read_regular(&dir.join("claims").join(hex(id)), MAX_FILE).ok()?)?;
			(cited.0.id() == *id).then_some(cited)
		})
	}

	pub fn need_claim(&self, id: &AttestationId) -> Result<Cited> {
		self.claim(id).map_or_else(
			|| error("artifact_missing", format!("the claim and subjects of attestation {} aren't at hand", hex(id))),
			Ok,
		)
	}

	/// The claims at hand by id, without their subjects, and whether there were too many to look at.
	pub fn claims(&self) -> (BTreeMap<AttestationId, AttestationClaim>, bool) {
		let mut out = BTreeMap::new();
		let mut seen = 0;
		for dir in self.dirs() {
			let Ok(entries) = fs::read_dir(dir.join("claims")) else { continue };
			for entry in entries.flatten() {
				seen += 1;
				if seen > MAX_CLAIMS {
					return (out, true);
				}
				let Some(id) = entry.file_name().to_str().and_then(parse_hash) else { continue };
				if let Some(claim) = read_claim(&entry.path()).filter(|c| c.id() == id) {
					out.insert(id, claim);
				}
			}
		}
		(out, false)
	}

	/// Keep `data` in the server's own store.
	pub fn keep(&self, data: &[u8]) -> Result<Hash> {
		let hash = blake2b256(data);
		if read_checked(&self.own, &hash, MAX_FILE).is_none() {
			self.write_own("blobs", &hash, data)?;
		}
		Ok(hash)
	}

	/// Keep a claim and its subjects in the server's own store.
	pub fn keep_claim(&self, cited: &Cited) -> Result<AttestationId> {
		let id = cited.0.id();
		if !self.own.join("claims").join(hex(&id)).exists() {
			self.write_own("claims", &id, &cited.encode())?;
		}
		Ok(id)
	}

	fn write_own(&self, kind: &str, name: &Hash, data: &[u8]) -> Result<()> {
		if data.len() as u64 > MAX_FILE {
			return error("too_large", format!("an artifact is at most {MAX_FILE} bytes"));
		}
		let mut used = 0;
		for kind in ["blobs", "claims"] {
			for entry in fs::read_dir(self.own.join(kind)).into_iter().flatten() {
				used += entry?.metadata().map_or(0, |m| m.len());
			}
		}
		if used + data.len() as u64 > MAX_STORE {
			return error(
				"store_full",
				"the server's artifact store is full. The operator can clear state_dir/artifacts, but only once every commitment has been revealed: a reveal needs the artifacts kept there",
			);
		}
		write_into(&self.own, kind, name, data, 0o600)?;
		Ok(())
	}

	pub fn has_exchange(&self) -> bool {
		self.exchange.is_some()
	}

	/// Whether others can find `hash` in the exchange.
	pub fn published(&self, hash: &Hash) -> bool {
		self.exchange.as_deref().is_some_and(|dir| read_checked(dir, hash, MAX_FILE).is_some())
	}

	/// Put `data` in the exchange. `false` if there is none.
	pub fn publish(&self, data: &[u8]) -> io::Result<bool> {
		let hash = blake2b256(data);
		let Some(dir) = &self.exchange else { return Ok(false) };
		if read_checked(dir, &hash, MAX_FILE).is_none() {
			write_into(dir, "blobs", &hash, data, 0o644)?;
		}
		Ok(true)
	}

	/// Put a claim and its subjects in the exchange. `false` if there is none.
	pub fn publish_claim(&self, cited: &Cited) -> io::Result<bool> {
		let Some(dir) = &self.exchange else { return Ok(false) };
		write_into(dir, "claims", &cited.0.id(), &cited.encode(), 0o644)?;
		Ok(true)
	}
}

fn write_into(dir: &Path, kind: &str, name: &Hash, data: &[u8], mode: u32) -> io::Result<()> {
	fs::create_dir_all(dir.join(kind))?;
	write_atomic(&dir.join(kind).join(hex(name)), data, mode)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::files::testing::TempDir;

	fn store(dir: &Path) -> Artifacts {
		let checks = [CheckConfig { name: "c".into(), file: dir.join("check"), about: "a check".into() }];
		fs::write(dir.join("check"), b"check").unwrap();
		Artifacts::open(&dir.join("state"), Some(&dir.join("exchange")), &checks).unwrap()
	}

	fn cited(subjects: &[&[u8]]) -> Cited {
		let subjects: Blobs = subjects.iter().map(|s| s.to_vec()).collect();
		let leaves: Vec<Hash> = subjects.iter().map(|s| merkle::leaf(&blake2b256(s))).collect();
		let claim = AttestationClaim {
			check_hash: [1; 32],
			params_hash: [2; 32],
			subjects_root: merkle::root(&leaves),
			subject_count: subjects.len() as u32,
			parents_root: [3; 32],
		};
		(claim, subjects)
	}

	#[test]
	fn finds_artifacts_wherever_they_are() {
		let dir = TempDir::new();
		let a = store(&dir);
		assert_eq!(a.get(&blake2b256(b"check")).unwrap(), b"check");
		assert_eq!(a.label(&blake2b256(b"check")).unwrap().name, "c");
		let own = a.keep(b"own").unwrap();
		assert_eq!(a.get(&own).unwrap(), b"own");
		assert!(!a.published(&own));
		assert!(a.publish(b"shared").unwrap());
		assert!(a.published(&blake2b256(b"shared")));
		assert_eq!(a.get(&blake2b256(b"shared")).unwrap(), b"shared");
		assert_eq!(a.need(&[9; 32], "check").unwrap_err().code, "artifact_missing");
		// A known check rebuilt under the server isn't the one it was.
		fs::write(dir.join("check"), b"rebuilt").unwrap();
		assert_eq!(a.get(&blake2b256(b"check")), None);
	}

	#[test]
	fn bytes_that_do_not_match_their_name_are_not_there() {
		let dir = TempDir::new();
		let a = store(&dir);
		let hash = blake2b256(b"right");
		let path = dir.join("exchange/blobs").join(hex(&hash));
		fs::create_dir_all(dir.join("exchange/blobs")).unwrap();
		fs::write(&path, b"wrong").unwrap();
		assert_eq!(a.get(&hash), None);
		a.publish(b"right").unwrap();
		assert_eq!(a.get(&hash).unwrap(), b"right", "publishing puts it right");
		// Nor is the server led out of the exchange.
		fs::write(dir.join("elsewhere"), b"right").unwrap();
		fs::remove_file(&path).unwrap();
		std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
		assert_eq!(a.get(&hash), None);
	}

	#[test]
	fn looking_for_artifacts_reads_only_so_much() {
		let dir = TempDir::new();
		let a = store(&dir);
		a.publish(b"12345").unwrap();
		let hash = blake2b256(b"12345");
		assert!(a.has(&hash, 5) && !a.has(&hash, 4) && a.has(&blake2b256(b"check"), 5));
		let c = cited(&[&[7; 1000]]);
		a.publish_claim(&c).unwrap();
		let len = c.encode().len() as u64;
		let (id, mut budget) = (c.0.id(), 2 * len);
		assert!(a.has_claim(&id, &mut budget) && a.has_claim(&id, &mut budget) && !a.has_claim(&id, &mut budget));
		assert_eq!(budget, 0);
	}

	#[test]
	fn a_full_store_says_what_clearing_it_would_cost() {
		let dir = TempDir::new();
		let a = store(&dir);
		a.keep(b"one").unwrap();
		File::create(dir.join("state/artifacts/blobs/big")).unwrap().set_len(MAX_STORE).unwrap();
		let e = a.keep(b"two").unwrap_err();
		assert!(e.code == "store_full" && e.message.contains("only once every commitment has been revealed"));
		// What a reveal makes public doesn't need the room.
		assert!(a.publish(b"two").unwrap());
	}

	#[test]
	fn claims_come_with_their_own_subjects() {
		let dir = TempDir::new();
		let a = store(&dir);
		let c = cited(&[b"one", b"two"]);
		let id = a.keep_claim(&c).unwrap();
		assert!(a.claim(&id).unwrap() == c);
		assert_eq!(a.claims().0.keys().collect::<Vec<_>>(), [&id]);
		let other = cited(&[b"three"]);
		a.publish_claim(&other).unwrap();
		assert_eq!(a.claims().0.len(), 2);
		// Another's subjects, or another's name.
		let path = dir.join("exchange/claims").join(hex(&other.0.id()));
		fs::write(&path, (&other.0, &c.1).encode()).unwrap();
		assert!(a.claim(&other.0.id()).is_none());
		fs::write(&path, c.encode()).unwrap();
		assert!(a.claim(&other.0.id()).is_none());
		assert_eq!(a.claims().0.len(), 1);
	}
}
