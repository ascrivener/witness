//! The operations the agent has asked for: a file each, on disk before anything is submitted, so
//! that whatever happens, the server knows what it signed and can reveal what it committed to.
//!
//! The files hold unrevealed witnesses and salts. Nothing here prints them, so none of the types
//! that hold them are `Debug`.

use crate::{
	config::{asset_name, parse_asset, parse_hex},
	files::{self, TEMP, hex, write_atomic},
	policy::Cost,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::Value;
use std::{
	collections::BTreeMap,
	fs::{self, DirBuilder, File, OpenOptions},
	io,
	os::{
		fd::AsRawFd,
		unix::fs::{DirBuilderExt, OpenOptionsExt},
	},
	path::{Path, PathBuf},
	time::{SystemTime, UNIX_EPOCH},
};
use witness_types::{Amount, Asset, BountyId, Gas, Hash, Slot};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
	/// Recorded, not signed: it costs more than the agent may spend unasked.
	AwaitingApproval,
	Denied,
	/// Signed, and never handed to the chain.
	Prepared,
	/// Handed to the chain, or about to be: it may have landed.
	Submitted,
	Applied,
	/// It never applied, as far as the chain shows.
	Failed,
}

impl State {
	pub const ALL: [State; 6] =
		[State::AwaitingApproval, State::Denied, State::Prepared, State::Submitted, State::Applied, State::Failed];

	pub fn name(self) -> &'static str {
		match self {
			State::AwaitingApproval => "awaiting_approval",
			State::Denied => "denied",
			State::Prepared => "prepared",
			State::Submitted => "submitted",
			State::Applied => "applied",
			State::Failed => "failed",
		}
	}

	/// Signed, and its fate not known yet.
	pub fn in_flight(self) -> bool {
		matches!(self, State::Prepared | State::Submitted)
	}
}

/// Bytes, as hex in the files.
#[derive(Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&hex(&self.0))
	}
}

impl<'de> Deserialize<'de> for Bytes {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		parse_hex(&String::deserialize(d)?).map(Bytes).ok_or_else(|| D::Error::custom("not hex"))
	}
}

/// A hash, as hex in the files.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hex(pub Hash);

impl Serialize for Hex {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&hex(&self.0))
	}
}

impl<'de> Deserialize<'de> for Hex {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		Bytes::deserialize(d)?.0.try_into().map(Hex).map_err(|_| D::Error::custom("not a hash"))
	}
}

/// Subject `entry` of an attestation, as an operation trusts it.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trust {
	pub attestation: Hex,
	pub entry: u32,
}

/// What an operation does: enough to build it again with another nonce. The artifacts it names are
/// in the server's own store.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Action {
	/// `terms` is an encoded `BountyTerms`.
	CreateBounty { terms: Bytes },
	Commit { bounty: BountyId, witness: Bytes, salt: Hex, trust: Vec<Trust>, commitment: Hex },
	/// Reveal what operation `commit` committed to.
	Reveal { bounty: BountyId, commit: String, commitment: Hex },
	Finalize { bounty: BountyId },
	Reclaim { bounty: BountyId },
	/// Attest the subjects of claim `claim`.
	Attest { check: Hex, params: Bytes, claim: Hex, trust: Vec<Trust>, witness: Bytes, check_gas: Gas },
}

/// An operation as submitted: always the same bytes.
#[derive(Clone, Serialize, Deserialize)]
pub struct Signed {
	/// For an op with a signature. The others can be sent by anyone, any number of times.
	pub nonce: Option<u64>,
	pub payload: Bytes,
	/// The hashes of its extrinsics, which are in the journal's own directory.
	pub extrinsics: Vec<Hex>,
	/// What refine made of it, an encoded `Verified`: whether it could still apply is accumulate's to
	/// say, with no need to run a check again.
	pub verified: Bytes,
	/// The next bounty id when it was signed: one it creates has at least this.
	pub next_bounty: BountyId,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Operation {
	pub id: String,
	/// Its place among them all.
	pub seq: u64,
	pub tool: String,
	pub state: State,
	/// When it was recorded and when its state last changed, in Unix seconds.
	pub created: u64,
	pub changed: u64,
	/// The caller's key, and a digest of the arguments it came with.
	pub idempotency: Option<(String, Hex)>,
	pub action: Action,
	/// What it is, for the agent, and for the operator to approve: no secret is in it.
	pub terms: Value,
	#[serde(serialize_with = "write_cost", deserialize_with = "read_cost")]
	pub cost: Cost,
	pub signed: Option<Signed>,
	/// When it was last handed to the chain.
	pub sent: Option<u64>,
	/// It failed, and never can apply. Not so if the chain refused it for now, on its balance say:
	/// somebody could send the same bytes again, until another operation uses its nonce.
	pub settled: bool,
	/// Why it's in this state, if there's more to say.
	pub reason: Option<String>,
	/// The bounty it created, once applied.
	pub bounty: Option<BountyId>,
	/// The slot it was seen applied at.
	pub applied_at: Option<Slot>,
	/// When the witness was given out, for a commitment.
	#[serde(default)]
	pub disclosed: Option<u64>,
}

fn write_cost<S: Serializer>(cost: &Cost, s: S) -> Result<S::Ok, S::Error> {
	s.collect_map(cost.iter().map(|(asset, amount)| (asset_name(asset), amount.to_string())))
}

fn read_cost<'de, D: Deserializer<'de>>(d: D) -> Result<Cost, D::Error> {
	BTreeMap::<String, String>::deserialize(d)?
		.into_iter()
		.map(|(asset, amount)| Some((parse_asset(&asset)?, crate::config::parse_amount(&amount)?)))
		.collect::<Option<_>>()
		.ok_or_else(|| D::Error::custom("not a cost"))
}

pub fn now() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

const DAY: u64 = 24 * 60 * 60;

pub struct Journal {
	dir: PathBuf,
	operations: Vec<Operation>,
	/// Held for as long as this process may sign. `None` if it only reads.
	lock: Option<Lock>,
}

/// Make `dir` and those above it, letting others through but not letting them list it: approvals
/// may be made by another user, who needs the requests in it.
fn make_dir(dir: &Path, mode: u32) -> io::Result<()> {
	DirBuilder::new().recursive(true).mode(mode).create(dir)
}

impl Journal {
	/// Open the journal in `state_dir`, taking its lock.
	pub fn open(state_dir: &Path) -> Result<Journal, String> {
		let failed = |e: io::Error| format!("state_dir {}: {e}", state_dir.display());
		make_dir(state_dir, 0o711).map_err(failed)?;
		for dir in ["operations", "extrinsics"] {
			make_dir(&state_dir.join(dir), 0o700).map_err(failed)?;
		}
		let file = OpenOptions::new()
			.write(true)
			.create(true)
			.truncate(false)
			.mode(0o600)
			.open(state_dir.join("lock"))
			.map_err(failed)?;
		let lock = match Lock::take(file) {
			Ok(lock) => lock,
			Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
				return Err(format!("state_dir {}: another witness-mcp is using it", state_dir.display()));
			},
			Err(e) => return Err(failed(e)),
		};
		for entry in fs::read_dir(state_dir.join("operations")).map_err(failed)? {
			let entry = entry.map_err(failed)?;
			if entry.file_name().to_string_lossy().starts_with(TEMP) {
				fs::remove_file(entry.path()).map_err(failed)?;
			}
		}
		Ok(Journal { dir: state_dir.into(), operations: load(state_dir)?, lock: Some(lock) })
	}

	/// Read the journal in `state_dir` as it is now, if there is one, to write nothing.
	pub fn read(state_dir: &Path) -> Result<Journal, String> {
		Ok(Journal { dir: state_dir.into(), operations: load(state_dir)?, lock: None })
	}

	/// Oldest first.
	pub fn all(&self) -> &[Operation] {
		&self.operations
	}

	pub fn get(&self, id: &str) -> Option<&Operation> {
		self.operations.iter().find(|o| o.id == id)
	}

	pub fn with_key(&self, key: &str) -> Option<&Operation> {
		self.operations.iter().find(|o| o.idempotency.as_ref().is_some_and(|(k, _)| k == key))
	}

	/// The operation that committed to a witness for `bounty`, unless it came to nothing.
	pub fn commitment_to(&self, bounty: BountyId) -> Option<&Operation> {
		self.operations.iter().find(|o| {
			!matches!(o.state, State::Failed | State::Denied) && matches!(o.action, Action::Commit { bounty: b, .. } if b == bounty)
		})
	}

	pub fn next_seq(&self) -> u64 {
		self.operations.last().map_or(0, |o| o.seq + 1)
	}

	/// Put `operation` on disk, then in place of the one with its id, or after the others.
	pub fn save(&mut self, operation: Operation) -> io::Result<()> {
		// A journal that only reads keeps what it learns to itself.
		if self.lock.is_some() {
			let data = serde_json::to_vec(&operation)?;
			write_atomic(&self.dir.join("operations").join(&operation.id), &data, 0o600)?;
		}
		match self.operations.iter_mut().find(|o| o.id == operation.id) {
			Some(old) => *old = operation,
			None => self.operations.push(operation),
		}
		Ok(())
	}

	/// Keep extrinsics, to submit again after a restart. They may hold an unrevealed witness, so
	/// they're kept apart from the artifacts.
	pub fn keep_extrinsics(&self, extrinsics: &[Vec<u8>]) -> io::Result<Vec<Hex>> {
		let dir = self.dir.join("extrinsics");
		extrinsics
			.iter()
			.map(|x| {
				let hash = witness_types::blake2b256(x);
				write_atomic(&dir.join(hex(&hash)), x, 0o600)?;
				Ok(Hex(hash))
			})
			.collect()
	}

	pub fn extrinsics(&self, hashes: &[Hex]) -> io::Result<Vec<Vec<u8>>> {
		hashes
			.iter()
			.map(|Hex(hash)| {
				let data = fs::read(self.dir.join("extrinsics").join(hex(hash)))?;
				if witness_types::blake2b256(&data) != *hash {
					return Err(io::Error::other("a kept extrinsic has changed"));
				}
				Ok(data)
			})
			.collect()
	}

	/// Save `operation`, which is done, and forget its extrinsics unless another still needs them.
	pub fn save_done(&mut self, operation: Operation) -> io::Result<()> {
		let id = operation.id.clone();
		self.save(operation)?;
		if let (Some(_), Some(operation)) = (&self.lock, self.get(&id)) {
			self.drop_extrinsics(operation);
		}
		Ok(())
	}

	fn drop_extrinsics(&self, operation: &Operation) {
		for x in operation.signed.iter().flat_map(|s| &s.extrinsics) {
			let needed = |o: &Operation| o.state.in_flight() && o.signed.as_ref().is_some_and(|s| s.extrinsics.contains(x));
			if !self.operations.iter().any(needed) {
				let _ = fs::remove_file(self.dir.join("extrinsics").join(hex(&x.0)));
			}
		}
	}

	/// How much of `asset` counts against its daily limit at `now`, leaving operation `but` out:
	/// what's applied counts for a day from then, and what may yet apply counts until it's settled.
	pub fn spent(&self, asset: Asset, now: u64, but: Option<&str>) -> Amount {
		self.operations
			.iter()
			.filter(|o| Some(&o.id[..]) != but)
			.filter(|o| match o.state {
				State::AwaitingApproval | State::Prepared | State::Submitted => true,
				// A clock set back only makes it count for longer.
				State::Applied => o.changed.saturating_add(DAY) > now,
				State::Failed => !o.settled,
				State::Denied => false,
			})
			.filter_map(|o| o.cost.get(&asset))
			.fold(0, |sum: Amount, a| sum.saturating_add(*a))
	}
}

/// A lock on a file, until it's dropped. (Rust has these since 1.89, later than the README asks for.)
struct Lock(File);

impl Lock {
	fn take(file: File) -> io::Result<Lock> {
		// SAFETY: a plain system call, on a descriptor that's open.
		if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
			return Err(io::Error::last_os_error());
		}
		Ok(Lock(file))
	}
}

impl Drop for Lock {
	/// Closing it isn't enough: a child being started on another thread has a copy until it runs its
	/// program.
	fn drop(&mut self) {
		// SAFETY: as above.
		unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
	}
}

fn load(state_dir: &Path) -> Result<Vec<Operation>, String> {
	let dir = state_dir.join("operations");
	let entries = match fs::read_dir(&dir) {
		Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
		entries => entries.map_err(|e| format!("{}: {e}", dir.display()))?,
	};
	let mut operations = Vec::new();
	for entry in entries {
		let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
		if path.file_name().is_some_and(|n| n.to_string_lossy().starts_with(TEMP)) {
			continue;
		}
		// Going on without one could mean signing twice, or losing a witness. The error doesn't
		// quote the file: serde's would.
		let data = files::read_regular(&path, u64::MAX - 1).map_err(|e| format!("{}: {e}", path.display()))?;
		let operation: Operation = serde_json::from_slice(&data)
			.map_err(|e| format!("{}: not an operation (line {}, column {})", path.display(), e.line(), e.column()))?;
		operations.push(operation);
	}
	operations.sort_by_key(|o| o.seq);
	Ok(operations)
}

/// Kill this process at a named point, if a test asks: `WITNESS_MCP_CRASH=POINT`. Only debug builds
/// have it.
pub fn crash_point(name: &str) {
	#[cfg(debug_assertions)]
	if std::env::var("WITNESS_MCP_CRASH").is_ok_and(|point| point == name) {
		// SAFETY: a plain system call, on this process.
		unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
	}
	let _ = name;
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::files::testing::TempDir;
	use std::os::unix::fs::PermissionsExt;
	use witness_types::TEST_ASSET;

	fn operation(id: &str, seq: u64, state: State, cost: Amount, changed: u64) -> Operation {
		Operation {
			id: id.into(),
			seq,
			tool: "commit_witness".into(),
			state,
			created: 0,
			changed,
			idempotency: Some((format!("key-{id}"), Hex([1; 32]))),
			action: Action::Commit {
				bounty: seq,
				witness: Bytes(b"secret".to_vec()),
				salt: Hex([7; 32]),
				trust: vec![],
				commitment: Hex([2; 32]),
			},
			terms: Value::Null,
			cost: [(TEST_ASSET, cost)].into(),
			signed: None,
			sent: None,
			settled: false,
			reason: None,
			bounty: None,
			applied_at: None,
			disclosed: None,
		}
	}

	#[test]
	fn operations_survive_a_restart_in_order() {
		let dir = TempDir::new();
		let mut j = Journal::open(&dir).unwrap();
		j.save(operation("b", 0, State::Prepared, Amount::MAX, 5)).unwrap();
		j.save(operation("a", 1, State::Applied, 2, 5)).unwrap();
		j.save(operation("b", 0, State::Submitted, Amount::MAX, 6)).unwrap();
		let x = vec![vec![1, 2], vec![]];
		let kept = j.keep_extrinsics(&x).unwrap();
		drop(j);
		fs::write(dir.join("operations").join(format!("{TEMP}0")), b"{").unwrap();
		let j = Journal::open(&dir).unwrap();
		assert_eq!(j.all().iter().map(|o| (&o.id[..], o.state)).collect::<Vec<_>>(), [("b", State::Submitted), ("a", State::Applied)]);
		assert_eq!(j.get("b").unwrap().cost[&TEST_ASSET], Amount::MAX);
		assert!(matches!(&j.get("b").unwrap().action, Action::Commit { witness, salt, .. } if witness.0 == b"secret" && salt.0 == [7; 32]));
		assert_eq!(j.with_key("key-a").unwrap().id, "a");
		assert_eq!(j.commitment_to(1).unwrap().id, "a");
		assert_eq!((j.next_seq(), j.extrinsics(&kept).unwrap()), (2, x));
		assert_eq!(fs::read_dir(dir.join("operations")).unwrap().count(), 2);
	}

	#[test]
	fn only_the_owner_reads_the_files() {
		let dir = TempDir::new();
		let mut j = Journal::open(&dir.join("state")).unwrap();
		j.save(operation("a", 0, State::Prepared, 1, 0)).unwrap();
		let mode = |p: &str| fs::metadata(dir.join("state").join(p)).unwrap().permissions().mode() & 0o777;
		assert_eq!((mode("operations/a"), mode("operations"), mode("extrinsics")), (0o600, 0o700, 0o700));
	}

	#[test]
	fn one_process_a_directory() {
		let dir = TempDir::new();
		let mut first = Journal::open(&dir).unwrap();
		assert!(Journal::open(&dir).err().unwrap().contains("another"));
		first.save(operation("a", 0, State::Applied, 1, 0)).unwrap();
		// Reading needs no lock, and leaves the files alone.
		let mut reader = Journal::read(&dir).unwrap();
		reader.save(operation("a", 0, State::Failed, 1, 0)).unwrap();
		assert_eq!(Journal::read(&dir).unwrap().get("a").unwrap().state, State::Applied);
		drop(first);
		assert!(Journal::open(&dir).is_ok());
	}

	#[test]
	fn a_damaged_journal_is_refused_without_quoting_it() {
		let dir = TempDir::new();
		drop(Journal::open(&dir).unwrap());
		fs::write(dir.join("operations/a"), br#"{"id":"a","seq":"secret"}"#).unwrap();
		let e = Journal::open(&dir).err().unwrap();
		assert!(e.contains("not an operation") && !e.contains("secret"), "{e}");
	}

	#[test]
	fn spending_counts_until_it_is_known_not_to_have_happened() {
		let dir = TempDir::new();
		let mut j = Journal::open(&dir).unwrap();
		let t = 10 * DAY;
		for (i, (state, cost, changed)) in [
			(State::AwaitingApproval, 1, 0),
			(State::Prepared, 10, 0),
			(State::Submitted, 100, 0),
			(State::Applied, 1000, t - DAY + 1),
			(State::Applied, 10_000, t - DAY),
			(State::Applied, 100_000, t + DAY), // the clock was set back
			(State::Denied, 1_000_000, t),
			(State::Failed, 1_000_000, t), // could still apply
			(State::Failed, 10_000_000, t),
		]
		.into_iter()
		.enumerate()
		{
			let settled = cost == 10_000_000;
			j.save(Operation { settled, ..operation(&i.to_string(), i as u64, state, cost, changed) }).unwrap();
		}
		assert_eq!(j.spent(TEST_ASSET, t, None), 1_101_111);
		assert_eq!(j.spent(TEST_ASSET, t, Some("2")), 1_101_011);
		assert_eq!(j.spent(Asset { service: 1, id: 0 }, t, None), 0);
	}
}
