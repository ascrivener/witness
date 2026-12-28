//! A simulated witness chain, in place of a JAM testnet: the service's rules run natively, its
//! state in a directory, and checks in PolkaVM. The `witness-sim` binary is a command line for it,
//! and says what is real here and what isn't.
//!
//! A [`Sim`] holds an exclusive lock on its directory, so processes that share a chain take turns.
//! Each change is on disk before the call that made it returns.

use codec::{Decode, Encode};
use polkavm::{
	ArcBytes, CacheModel, CompileError, Config, CostModelKind, Engine, GasMeteringKind, InterruptKind, MemoryProtection, Module, ModuleConfig,
	ProgramBlob, ProgramCounter, ProgramParts, Reg, program::InstructionSetKind,
};
use std::{
	collections::BTreeMap,
	fmt,
	fs::File,
	io::{ErrorKind, Write},
	path::{Path, PathBuf},
	sync::{
		Mutex,
		atomic::{AtomicUsize, Ordering},
	},
};
use witness_types::{
	CheckFailure, Gas, MAX_CHECK_PAGES, Op, Rejection, Slot, Verified,
	program::{Access, Heap, PAGE_SIZE, StandardProgram, initialize},
};

/// The one host call a check may make: grow its heap.
const GROW_HEAP: u32 = 1;
/// What `grow_heap` costs a service in PolkaJam v0.1.29 (`jam_types::gas_costs`).
const GROW_HEAP_BASE: u64 = 275;
const GROW_HEAP_LINEAR: u64 = 121;
/// The id of the witness service on every simulated chain.
pub const SERVICE: u32 = 1;
/// The id of the test token service, once [`Sim::create_token_service`] has added it.
pub const TOKEN_SERVICE: u32 = 2;
/// The file in the chain's directory that is locked. Never removed: a process waiting for the
/// lock has this very file open, and would otherwise end up holding one nobody else sees.
const LOCK: &str = "lock";

#[derive(Clone, Default, Encode, Decode)]
struct State {
	slot: Slot,
	service: bool,
	storage: BTreeMap<Vec<u8>, Vec<u8>>,
	token_service: bool,
	token_storage: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl witness_rules::State for State {
	fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
		self.storage.get(key).cloned()
	}
}

/// The test token service's storage, as mock_token reads it.
struct TokenState<'a>(&'a BTreeMap<Vec<u8>, Vec<u8>>);

impl mock_token::State for TokenState<'_> {
	fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
		self.0.get(key).cloned()
	}
}

fn write(storage: &mut BTreeMap<Vec<u8>, Vec<u8>>, writes: BTreeMap<Vec<u8>, Option<Vec<u8>>>) {
	for (key, value) in writes {
		match value {
			Some(v) => storage.insert(key, v),
			None => storage.remove(&key),
		};
	}
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Open the file at `path`, waiting for an exclusive lock on it, which closing it releases.
#[cfg(unix)]
fn open_locked(path: &Path) -> std::io::Result<File> {
	use std::os::fd::AsRawFd;
	let file = File::options().create(true).append(true).open(path)?;
	// SAFETY: flock takes no pointers, and `file` keeps the descriptor open.
	while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
		let e = std::io::Error::last_os_error();
		// A signal can end the wait early.
		if e.kind() != ErrorKind::Interrupted {
			return Err(e);
		}
	}
	Ok(file)
}

/// As on Unix, but the lock is opening the file at all: while it's open with no sharing, nobody
/// else can open it.
#[cfg(windows)]
fn open_locked(path: &Path) -> std::io::Result<File> {
	use std::os::windows::fs::OpenOptionsExt;
	const ERROR_SHARING_VIOLATION: i32 = 32;
	loop {
		match File::options().create(true).append(true).share_mode(0).open(path) {
			Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
				std::thread::sleep(std::time::Duration::from_millis(10));
			},
			opened => return opened,
		}
	}
}

/// Better no chain than one that processes can overwrite for each other.
#[cfg(not(any(unix, windows)))]
fn open_locked(_: &Path) -> std::io::Result<File> {
	Err(std::io::Error::new(ErrorKind::Unsupported, "no way to lock it on this system"))
}

/// What became of a work item. Displays as `witness-sim items` prints it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
	Applied,
	/// Refine rejected it.
	Rejected(Rejection),
	/// Refine passed, but accumulate refused it, for this reason.
	NotApplied(String),
	/// Its check couldn't be run on this machine, for this reason, which says nothing about the
	/// item. The chain treats it as a check that isn't a valid program.
	CouldntRun(String),
}

impl fmt::Display for Outcome {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Outcome::Applied => write!(f, "applied"),
			Outcome::Rejected(r) => write!(f, "rejected: {r:?}"),
			Outcome::NotApplied(reason) => write!(f, "not applied: {reason}"),
			Outcome::CouldntRun(_) => write!(f, "rejected: {:?}", Rejection::BadCheckBlob),
		}
	}
}

/// A simulated chain, locked for as long as this lives.
pub struct Sim {
	dir: PathBuf,
	state: State,
	/// Log lines not yet written.
	lines: Vec<String>,
	/// Holds the lock; closing it releases it.
	_lock: File,
}

impl Sim {
	/// Open the chain in `dir`, or an empty one if there is none. Waits while another `Sim` has
	/// it open, in this process or any other, so hold one only as long as it's needed, and never
	/// open a second in the same thread.
	pub fn open(dir: impl AsRef<Path>) -> Result<Sim, String> {
		let mut sim = Sim::lock(dir.as_ref())?;
		sim.state = sim.read()?;
		Ok(sim)
	}

	/// As [`Sim::open`], but a state that can't be read counts as none, and the next change
	/// replaces it: what the command line does.
	pub fn open_or_reset(dir: impl AsRef<Path>) -> Result<Sim, String> {
		let mut sim = Sim::lock(dir.as_ref())?;
		sim.state = sim.read().unwrap_or_default();
		Ok(sim)
	}

	fn lock(dir: &Path) -> Result<Sim, String> {
		let cannot = |e| format!("cannot open the chain in {}: {e}", dir.display());
		std::fs::create_dir_all(dir).map_err(cannot)?;
		let lock = open_locked(&dir.join(LOCK)).map_err(cannot)?;
		Ok(Sim { dir: dir.into(), state: State::default(), lines: Vec::new(), _lock: lock })
	}

	fn read(&self) -> Result<State, String> {
		let path = self.dir.join("state");
		match std::fs::read(&path) {
			Ok(bytes) => State::decode(&mut &bytes[..]).map_err(|e| format!("{} is damaged: {e}", path.display())),
			Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::default()),
			Err(e) => Err(format!("cannot read {}: {e}", path.display())),
		}
	}

	/// Make `change`, and write the state and the log. If they can't be written, nothing changed.
	fn change<T>(&mut self, change: impl FnOnce(&mut Self) -> T) -> Result<T, String> {
		let before = self.state.clone();
		let result = change(self);
		let lines = std::mem::take(&mut self.lines);
		match self.save(&lines) {
			Ok(()) => Ok(result),
			Err(e) => {
				self.state = before;
				Err(format!("cannot write the chain in {}: {e}", self.dir.display()))
			},
		}
	}

	/// The state goes to a temporary file that then takes the old one's place, so a process killed
	/// here leaves the one or the other.
	fn save(&self, lines: &[String]) -> std::io::Result<()> {
		let new = self.dir.join("state.new");
		std::fs::write(&new, self.state.encode())?;
		if !lines.is_empty() {
			let mut log = File::options().create(true).append(true).open(self.dir.join("log"))?;
			log.write_all(lines.concat().as_bytes())?;
		}
		std::fs::rename(new, self.dir.join("state"))
	}

	fn log(&mut self, line: &str) {
		self.lines.push(format!("sim: slot {} INFO witness  {line}\n", self.state.slot));
	}

	/// Start afresh, with only the witness service: everything else in the directory is removed.
	pub fn create_service(&mut self) -> Result<(), String> {
		self.clear().map_err(|e| format!("cannot clear {}: {e}", self.dir.display()))?;
		self.state = State::default();
		self.change(|sim| sim.state.service = true)
	}

	fn clear(&self) -> std::io::Result<()> {
		for entry in std::fs::read_dir(&self.dir)? {
			let entry = entry?;
			if entry.file_name() == LOCK {
				continue;
			}
			if entry.file_type()?.is_dir() {
				std::fs::remove_dir_all(entry.path())?;
			} else {
				std::fs::remove_file(entry.path())?;
			}
		}
		Ok(())
	}

	/// Add the test token service beside witness.
	pub fn create_token_service(&mut self) -> Result<(), String> {
		self.change(|sim| sim.state.token_service = true)
	}

	pub fn has_service(&self) -> bool {
		self.state.service
	}

	pub fn has_token_service(&self) -> bool {
		self.state.token_service
	}

	/// The current slot. Reading it passes none.
	pub fn slot(&self) -> Slot {
		self.state.slot
	}

	/// Let `n` slots pass, and return the slot it then is.
	pub fn pass_slots(&mut self, n: u32) -> Result<Slot, String> {
		let slot = self.state.slot.checked_add(n).ok_or("no slots are left")?;
		self.change(|sim| sim.state.slot = slot)?;
		Ok(slot)
	}

	/// The witness service's value at `key`.
	pub fn storage(&self, key: &[u8]) -> Option<Vec<u8>> {
		self.state.storage.get(key).cloned()
	}

	/// The test token service's value at `key`.
	pub fn token_storage(&self, key: &[u8]) -> Option<Vec<u8>> {
		self.state.token_storage.get(key).cloned()
	}

	/// Refine and accumulate one witness op, in a slot of its own, with its extrinsics. An error
	/// says why it wasn't applied; the slot passes all the same.
	pub fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<(), String> {
		match self.submit_all(&[(payload.to_vec(), extrinsics.to_vec())])?.remove(0) {
			Outcome::Applied => Ok(()),
			Outcome::CouldntRun(why) => Err(format!("the check couldn't be run here: {why}")),
			outcome => Err(outcome.to_string()),
		}
	}

	/// Refine `items` (payloads and extrinsics) in parallel, then accumulate them in order, each in
	/// a slot of its own. Returns what became of each. An error means none was applied.
	pub fn submit_all(&mut self, items: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Result<Vec<Outcome>, String> {
		let refined = refine_all(items);
		self.change(|sim| refined.into_iter().map(|r| sim.accumulate(r)).collect())
	}

	fn accumulate(&mut self, Refined { verified, log, couldnt_run }: Refined) -> Outcome {
		self.state.slot += 1;
		for line in log {
			self.log(&line);
		}
		self.log(&format!("refine: {verified:?}"));
		if let Verified::Rejected(rejection) = verified {
			return couldnt_run.map_or(Outcome::Rejected(rejection), Outcome::CouldntRun);
		}
		match witness_rules::accumulate(&self.state, verified, self.state.slot) {
			Ok(effects) => {
				self.apply(effects);
				Outcome::Applied
			},
			Err(reason) => {
				self.log(&format!("not applied: {reason}"));
				Outcome::NotApplied(reason.into())
			},
		}
	}

	fn apply(&mut self, effects: witness_rules::Effects) {
		write(&mut self.state.storage, effects.writes);
		if let Some((hash, len)) = effects.solicit {
			self.log(&format!("solicited {} ({len} bytes)", hex(&hash)));
		}
		if let Some(hash) = effects.upgrade {
			self.log(&format!("upgraded to code {}", hex(&hash)));
		}
		for (destination, memo) in effects.transfers {
			self.log(&format!("transfer to service {destination}"));
			if destination == TOKEN_SERVICE && self.state.token_service {
				match mock_token::on_transfer(&TokenState(&self.state.token_storage), SERVICE, &memo) {
					Ok(fx) => write(&mut self.state.token_storage, fx.writes),
					Err(reason) => self.log(&format!("mock-token: not applied: {reason}")),
				}
			}
		}
	}

	/// Submit an op to the test token service, in a slot of its own.
	pub fn submit_token(&mut self, payload: &[u8]) -> Result<Outcome, String> {
		self.change(|sim| match sim.token_item(payload) {
			Ok(()) => Outcome::Applied,
			Err(reason) => Outcome::NotApplied(reason.into()),
		})
	}

	/// An item for the test token service.
	fn token_item(&mut self, payload: &[u8]) -> Result<(), &'static str> {
		self.state.slot += 1;
		let applied = mock_token::TokenOp::decode(&mut &payload[..])
			.map_err(|_| "not an op")
			.and_then(|op| mock_token::apply(&TokenState(&self.state.token_storage), op));
		let fx = match applied {
			Ok(fx) => fx,
			Err(reason) => {
				self.log(&format!("mock-token: not applied: {reason}"));
				return Err(reason);
			},
		};
		write(&mut self.state.token_storage, fx.writes);
		for (destination, memo) in fx.transfers {
			if destination != SERVICE {
				continue;
			}
			match witness_rules::on_transfer(&self.state, TOKEN_SERVICE, 0, &memo) {
				Ok(effects) => {
					self.log(&format!("deposit from service {TOKEN_SERVICE}"));
					self.apply(effects);
				},
				Err(reason) => {
					self.log(&format!("transfer from service {TOKEN_SERVICE}: {reason}"));
					if let Some(refund) = witness_rules::refund(&memo) {
						self.log(&format!("refunded the deposit to service {TOKEN_SERVICE}"));
						self.apply(witness_rules::Effects { transfers: vec![(TOKEN_SERVICE, refund)], ..Default::default() });
					}
				},
			}
		}
		Ok(())
	}

	/// Provide a preimage, which is only logged: witness stores none but upgrade code.
	pub fn provide(&mut self, data: &[u8]) -> Result<(), String> {
		self.change(|sim| sim.log(&format!("provided {}", hex(&witness_types::blake2b256(data)))))
	}
}

/// What refining an item gave.
struct Refined {
	verified: Verified,
	log: Vec<String>,
	/// Why its check couldn't be run, if it couldn't.
	couldnt_run: Option<String>,
}

/// Refine `items` on as many threads as the machine has, or `WITNESS_SIM_THREADS`. Witness's refine
/// reads no state, only its item, so they're independent.
fn refine_all(items: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Vec<Refined> {
	let threads = std::env::var("WITNESS_SIM_THREADS")
		.ok()
		.and_then(|t| t.parse().ok())
		.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
	let next = AtomicUsize::new(0);
	let refined: Vec<Mutex<Option<Refined>>> = items.iter().map(|_| Default::default()).collect();
	std::thread::scope(|scope| {
		for _ in 0..threads.min(items.len()).max(1) {
			scope.spawn(|| loop {
				let i = next.fetch_add(1, Ordering::Relaxed);
				let Some((payload, extrinsics)) = items.get(i) else { break };
				*refined[i].lock().unwrap() = Some(refine(payload, extrinsics));
			});
		}
	});
	refined.into_iter().map(|r| r.into_inner().unwrap().unwrap()).collect()
}

fn refine(payload: &[u8], extrinsics: &[Vec<u8>]) -> Refined {
	let env = ItemEnv { extrinsics, log: Default::default(), couldnt_run: Default::default() };
	let verified = match Op::decode(&mut &payload[..]) {
		Ok(op) => witness_rules::refine(&env, SERVICE, op),
		Err(_) => Verified::Rejected(Rejection::BadPayload),
	};
	Refined { verified, log: env.log.into_inner().unwrap(), couldnt_run: env.couldnt_run.into_inner().unwrap() }
}

/// One item's refine environment: its extrinsics, and what running its check says besides yes or no.
struct ItemEnv<'a> {
	extrinsics: &'a [Vec<u8>],
	log: Mutex<Vec<String>>,
	couldnt_run: Mutex<Option<String>>,
}

impl witness_rules::RefineEnv for ItemEnv<'_> {
	fn extrinsic(&self, index: usize) -> Option<Vec<u8>> {
		self.extrinsics.get(index).cloned()
	}

	fn extrinsic_hash(&self, index: usize) -> Option<witness_types::Hash> {
		self.extrinsics.get(index).map(|x| witness_types::blake2b256(x))
	}

	fn run_check(&self, blob: &[u8], args: &[u8], gas: Gas) -> Result<(), Rejection> {
		let run = run_check(blob, args, gas).map_err(|e| {
			let rejection = e.rejection();
			if let CheckError::CouldntRun(why) = e {
				*self.couldnt_run.lock().unwrap() = Some(why);
			}
			rejection
		})?;
		self.log.lock().unwrap().push(format!("check used {} gas of {gas}", run.gas_used));
		run.result.map_err(Rejection::CheckFailed)
	}
}

/// A check that ran: whether it said yes, and the gas it used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckRun {
	pub result: Result<(), CheckFailure>,
	pub gas_used: Gas,
}

/// Why a check didn't run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
	/// The blob isn't a valid program, or it and its arguments need more memory than allowed.
	BadBlob,
	/// More gas than the VM can count.
	GasTooHigh,
	/// The VM couldn't run here (no sandbox, no memory, a bad `POLKAVM_*` setting), for this
	/// reason, which says nothing about the check.
	CouldntRun(String),
}

impl CheckError {
	/// The rejection the service's rules see. They have none for a VM that couldn't run.
	pub fn rejection(&self) -> Rejection {
		match self {
			CheckError::BadBlob | CheckError::CouldntRun(_) => Rejection::BadCheckBlob,
			CheckError::GasTooHigh => Rejection::CheckGasTooHigh,
		}
	}
}

impl fmt::Display for CheckError {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			CheckError::BadBlob => write!(f, "the check isn't a valid program, or needs too much memory"),
			CheckError::GasTooHigh => write!(f, "more gas than the VM can count"),
			CheckError::CouldntRun(why) => write!(f, "the check couldn't be run here: {why}"),
		}
	}
}

impl std::error::Error for CheckError {}

fn couldnt_run(e: impl fmt::Display) -> CheckError {
	CheckError::CouldntRun(e.to_string())
}

/// Run check `blob` on `args` with at most `gas`, as the service's inner PVM does (see
/// `service/src/check_vm.rs`). PolkaVM takes its settings from the environment
/// (`POLKAVM_BACKEND=interpreter` needs no sandbox, and uses the same gas).
pub fn run_check(blob: &[u8], args: &[u8], gas: Gas) -> Result<CheckRun, CheckError> {
	run_check_with(Config::from_env, blob, args, gas)
}

fn run_check_with(
	config: impl FnOnce() -> Result<Config, polkavm::Error>,
	blob: &[u8],
	args: &[u8],
	gas: Gas,
) -> Result<CheckRun, CheckError> {
	let program = StandardProgram::parse_jam_blob(blob).ok_or(CheckError::BadBlob)?;
	let layout = initialize(&program, args).ok_or(CheckError::BadBlob)?;
	if layout.total_pages() > MAX_CHECK_PAGES as u64 {
		return Err(CheckError::BadBlob);
	}

	let mut config = config().map_err(couldnt_run)?;
	config.set_allow_dynamic_paging(true);
	if config.default_cost_model().is_none() {
		// Gives the same gas as PolkaJam v0.1.29's inner PVM, measured on the sample checks.
		config.set_default_cost_model(Some(CostModelKind::Full(CacheModel::L2Hit)));
	}
	let engine = Engine::new(&config).map_err(couldnt_run)?;
	let mut module_config = ModuleConfig::new();
	module_config.set_page_size(PAGE_SIZE as u32);
	module_config.set_gas_metering(Some(GasMeteringKind::Sync));
	module_config.set_dynamic_paging(true);
	let mut parts = ProgramParts::empty(InstructionSetKind::JamV1);
	parts.code_and_jump_table = ArcBytes::from(layout.code.to_vec());
	let program_blob = ProgramBlob::from_parts(parts).map_err(|_| CheckError::BadBlob)?;
	let module = Module::from_blob(&engine, &module_config, program_blob).map_err(|e| match e {
		CompileError::ValidationFailed(_) => CheckError::BadBlob,
		CompileError::Error(e) => couldnt_run(e),
	})?;
	let mut vm = module.instantiate().map_err(couldnt_run)?;

	let addr = |page: u64| u32::try_from(page * PAGE_SIZE).map_err(|_| CheckError::BadBlob);
	for region in &layout.regions {
		let (start, len) = (addr(region.first_page)?, addr(region.pages)?);
		vm.zero_memory_with_memory_protection(start, len, MemoryProtection::ReadWrite).map_err(couldnt_run)?;
		vm.write_memory(start, region.data).map_err(couldnt_run)?;
		if region.access == Access::ReadOnly {
			vm.protect_memory(start, len).map_err(couldnt_run)?;
		}
	}
	for (reg, value) in Reg::ALL.into_iter().zip(layout.registers) {
		vm.set_reg(reg, value);
	}
	vm.set_next_program_counter(ProgramCounter(0));
	let limit = i64::try_from(gas).map_err(|_| CheckError::GasTooHigh)?;
	vm.set_gas(limit);

	let mut heap = Heap::new(&layout, MAX_CHECK_PAGES as u64);
	let result = loop {
		match vm.run().map_err(couldnt_run)? {
			InterruptKind::Finished if vm.reg(Reg::A0) == 1 => break Ok(()),
			InterruptKind::Finished => break Err(CheckFailure::False),
			InterruptKind::Trap => break Err(CheckFailure::Panic),
			InterruptKind::NotEnoughGas => break Err(CheckFailure::OutOfGas),
			InterruptKind::Segfault(_) => break Err(CheckFailure::PageFault),
			InterruptKind::Ecalli(GROW_HEAP) => {
				if let Some((first, count)) = heap.grow(vm.reg(Reg::A0)) {
					let left = vm.gas() - (GROW_HEAP_BASE + GROW_HEAP_LINEAR * count) as i64;
					if left < 0 {
						vm.set_gas(0);
						break Err(CheckFailure::OutOfGas);
					}
					vm.set_gas(left);
					if count > 0 {
						vm.zero_memory_with_memory_protection(addr(first)?, addr(count)?, MemoryProtection::ReadWrite)
							.map_err(couldnt_run)?;
					}
				}
				vm.set_reg(Reg::A0, heap.end_page);
			},
			InterruptKind::Ecalli(_) => break Err(CheckFailure::HostCall),
			InterruptKind::Step => continue,
		}
	};
	Ok(CheckRun { result, gas_used: (limit - vm.gas().max(0)) as Gas })
}

#[cfg(test)]
mod tests {
	use super::*;
	use polkavm::{BackendKind, SandboxKind};

	/// A check of `code` (instructions, and their bitmask) with no metadata, data or stack.
	fn blob(code: &[u8], bitmask: u8) -> Vec<u8> {
		let code = [&[0, 0, code.len() as u8], code, &[bitmask]].concat();
		let program = StandardProgram { ro_data: &[], rw_data: &[], rw_padding_pages: 0, stack_size: 0, code: &code };
		[&[0], &program.to_vec()[..]].concat()
	}

	/// `a0 = 1; ret`.
	fn yes() -> Vec<u8> {
		blob(&[51, 7, 1, 50, 0], 0b01001)
	}

	fn interpret(blob: &[u8], gas: Gas) -> Result<CheckRun, CheckError> {
		let config = || {
			let mut config = Config::new();
			config.set_backend(Some(BackendKind::Interpreter));
			Ok(config)
		};
		run_check_with(config, blob, b"", gas)
	}

	#[test]
	fn a_check_that_ran_says_yes_or_no() {
		let run = interpret(&yes(), 1000).unwrap();
		assert_eq!(run.result, Ok(()));
		assert!((1..1000).contains(&run.gas_used));
		assert_eq!(interpret(&blob(&[50, 0], 1), 1000).unwrap().result, Err(CheckFailure::False));
		assert_eq!(interpret(&blob(&[0], 1), 1000).unwrap().result, Err(CheckFailure::Panic));
		let run = interpret(&yes(), 0).unwrap();
		assert_eq!(run, CheckRun { result: Err(CheckFailure::OutOfGas), gas_used: 0 });
	}

	#[test]
	fn a_bad_blob_is_not_a_check_that_said_no() {
		assert_eq!(interpret(b"not a program", 1000), Err(CheckError::BadBlob));
		assert_eq!(interpret(&yes()[..8], 1000), Err(CheckError::BadBlob));
		assert_eq!(interpret(&yes(), Gas::MAX), Err(CheckError::GasTooHigh));
	}

	#[test]
	fn a_vm_that_cannot_run_says_nothing_of_the_check() {
		// PolkaVM refuses this sandbox unless experimental settings are allowed.
		let config = || {
			let mut config = Config::new();
			config.set_backend(Some(BackendKind::Compiler)).set_sandbox(Some(SandboxKind::Generic));
			Ok(config)
		};
		assert!(matches!(run_check_with(config, &yes(), b"", 1000), Err(CheckError::CouldntRun(_))));
		assert_eq!(run_check_with(config, b"not a program", b"", 1000), Err(CheckError::BadBlob));
		let config = || Err("a bad setting".into());
		assert_eq!(run_check_with(config, &yes(), b"", 1000), Err(CheckError::CouldntRun("a bad setting".into())));
	}
}
