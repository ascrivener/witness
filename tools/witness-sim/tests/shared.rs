//! A simulated chain on disk: what `submit` reports, and processes sharing one.

use codec::{Decode, Encode};
use std::{
	path::{Path, PathBuf},
	process::{Child, Command, Output, Stdio},
	time::Duration,
};
use witness_sim::{Outcome, Sim};
use witness_types::{Amount, Blobs, Op, StorageKey, TEST_ASSET, Witness, blake2b256};

const WHO: [u8; 32] = [7; 32];

/// An empty directory of the test's own.
fn dir(test: &str) -> PathBuf {
	let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
	let _ = std::fs::remove_dir_all(&dir);
	dir
}

fn mint(amount: Amount) -> Vec<u8> {
	Op::Mint { to: WHO, amount }.encode()
}

fn balance(sim: &Sim) -> Amount {
	let value = sim.storage(&StorageKey::Balance(WHO, TEST_ASSET).encode());
	value.map_or(0, |v| Amount::decode(&mut &v[..]).unwrap())
}

fn spawn(dir: &Path, args: &[&str]) -> Child {
	Command::new(env!("CARGO_BIN_EXE_witness-sim"))
		.args(args)
		.env("WITNESS_SIM_DIR", dir)
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap()
}

fn stdout(out: Output) -> String {
	assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
	String::from_utf8(out.stdout).unwrap()
}

#[test]
fn processes_sharing_a_chain_lose_no_update() {
	const EACH: u32 = 25;
	let dir = dir("sharing");
	Sim::open(&dir).unwrap().create_service().unwrap();
	let hex: String = mint(1).iter().map(|b| format!("{b:02x}")).collect();
	std::thread::scope(|scope| {
		for _ in 0..2 {
			scope.spawn(|| {
				for _ in 0..EACH {
					stdout(spawn(&dir, &["item", "1", &hex]).wait_with_output().unwrap());
				}
			});
		}
		// And this process, through the library.
		scope.spawn(|| {
			for _ in 0..EACH {
				Sim::open(&dir).unwrap().submit(&mint(1), &[]).unwrap();
			}
		});
	});
	let sim = Sim::open(&dir).unwrap();
	assert_eq!((sim.slot(), balance(&sim)), (3 * EACH, 3 * EACH as Amount));
}

#[test]
fn others_wait_until_the_chain_is_dropped() {
	let dir = dir("waiting");
	let mut sim = Sim::open(&dir).unwrap();
	std::fs::write(dir.join("stale"), "from an earlier chain").unwrap();
	let mut waiting = spawn(&dir, &["inspect", "slot"]);
	std::thread::sleep(Duration::from_millis(300));
	// Clearing the directory must not let the other in, nor a newcomer.
	sim.create_service().unwrap();
	assert!(!dir.join("stale").exists());
	let mut newcomer = spawn(&dir, &["inspect", "slot"]);
	std::thread::sleep(Duration::from_millis(300));
	assert!(waiting.try_wait().unwrap().is_none());
	assert!(newcomer.try_wait().unwrap().is_none());
	assert_eq!(sim.pass_slots(5), Ok(5));
	drop(sim);
	let mut slots = [waiting, newcomer].map(|c| stdout(c.wait_with_output().unwrap()));
	slots.sort();
	assert_eq!(slots, ["6\n", "7\n"]);
	assert!(Sim::open(&dir).unwrap().has_service());
}

#[test]
fn submit_says_why_not() {
	let dir = dir("reasons");
	let mut sim = Sim::open(&dir).unwrap();
	sim.create_service().unwrap();
	assert_eq!(sim.submit(&mint(5), &[]), Ok(()));
	assert_eq!(sim.submit(b"\xff", &[]), Err("rejected: BadPayload".into()));
	assert_eq!(sim.submit(&Op::Finalize { bounty_id: 9 }.encode(), &[]), Err("not applied: no such bounty".into()));
	assert_eq!(sim.slot(), 3, "each took a slot");
	let items = [(mint(1), vec![]), (vec![0xff], vec![]), (mint(2), vec![])];
	let outcomes = sim.submit_all(&items).unwrap();
	assert_eq!(outcomes.iter().map(Outcome::to_string).collect::<Vec<_>>(), ["applied", "rejected: BadPayload", "applied"]);
	assert_eq!((sim.slot(), balance(&sim)), (6, 8));
	drop(sim);
	let sim = Sim::open(&dir).unwrap();
	assert_eq!((sim.slot(), balance(&sim)), (6, 8), "on disk");
}

#[test]
fn a_change_that_cannot_be_written_is_not_made() {
	let dir = dir("unwritable");
	let mut sim = Sim::open(&dir).unwrap();
	sim.create_service().unwrap();
	sim.submit(&mint(5), &[]).unwrap();
	// In the way of the temporary file.
	std::fs::create_dir(dir.join("state.new")).unwrap();
	assert!(sim.submit(&mint(1), &[]).unwrap_err().starts_with("cannot write the chain"));
	assert_eq!((sim.slot(), balance(&sim)), (1, 5));
	std::fs::remove_dir(dir.join("state.new")).unwrap();
	sim.submit(&mint(1), &[]).unwrap();
	assert_eq!((sim.slot(), balance(&sim)), (2, 6));
}

#[test]
fn a_damaged_chain_is_an_error() {
	let dir = dir("damaged");
	Sim::open(&dir).unwrap().create_service().unwrap();
	std::fs::write(dir.join("state"), [1]).unwrap();
	assert!(Sim::open(&dir).err().unwrap().contains("damaged"));
	assert!(!Sim::open_or_reset(&dir).unwrap().has_service());
}

/// A reveal whose check returns 1 at once.
fn reveal() -> (Vec<u8>, Vec<Vec<u8>>) {
	// No metadata; no data, padding or stack; then nine bytes of code: `a0 = 1; ret`.
	let check = [&[0u8; 12][..], &[9, 0, 0, 0], &[0, 0, 5, 51, 7, 1, 50, 0, 0b01001]].concat();
	let op = Op::Reveal {
		bounty_id: 0,
		check_hash: blake2b256(&check),
		params: vec![],
		blobs: vec![],
		check: 0,
		plain: vec![],
		citations: None,
		check_gas: 1000,
		hunter: WHO,
		salt: [0; 32],
		witness: Witness::Inline(vec![]),
	};
	(op.encode(), vec![check, Blobs::new().encode()])
}

/// PolkaVM's settings are the process's, so the two cases below each take a process.
#[test]
fn submit_tells_a_vm_that_cannot_run_from_a_bad_check() {
	for (backend, expected) in [("interpreter", "not applied: no such bounty"), ("nonsense", "the check couldn't be run here: ")] {
		let out = Command::new(std::env::current_exe().unwrap())
			.args(["--exact", "submit_a_reveal", "--ignored", "--nocapture"])
			.env("POLKAVM_BACKEND", backend)
			.env("SUBMIT_DIR", dir(backend))
			.output()
			.unwrap();
		let out = stdout(out);
		assert!(out.contains(expected), "{backend}: {out}");
	}
}

#[test]
#[ignore = "run by submit_tells_a_vm_that_cannot_run_from_a_bad_check"]
fn submit_a_reveal() {
	let Ok(dir) = std::env::var("SUBMIT_DIR") else { return };
	let mut sim = Sim::open(dir).unwrap();
	sim.create_service().unwrap();
	let (payload, extrinsics) = reveal();
	println!("{}", sim.submit(&payload, &extrinsics).unwrap_err());
	println!("{}", sim.submit_all(&[(payload, extrinsics)]).unwrap()[0]);
}
