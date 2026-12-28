//! Runs witness ops natively, in place of a JAM testnet, for iterating in seconds instead of
//! minutes. It takes the subset of `jamt`'s commands the scripts use, so a script points `JAMT` at
//! it and runs unchanged:
//!
//!     witness-sim create-service SERVICE_BLOB BALANCE   start afresh, with the witness service;
//!                                                        or, for mock-token-service's blob, add
//!                                                        the test token service beside it
//!     witness-sim list                                   the services, as `jamt list` prints them
//!     witness-sim item SERVICE PAYLOAD [EXTRINSIC...]    refine and accumulate one op (hex, or
//!                                                        @FILE holding the hex), with its
//!                                                        extrinsics (files)
//!     witness-sim items SERVICE LIST                     refine many witness ops at once, in
//!                                                        parallel, then accumulate them in
//!                                                        order: LIST has a line an op, its
//!                                                        payload file (hex) then its extrinsic
//!                                                        files; prints `item N: applied` or why
//!                                                        not, a line an op
//!     witness-sim provide SERVICE FILE                   provide a preimage (logged; witness
//!                                                        stores none but upgrade code)
//!     witness-sim inspect slot                           the current slot (and pass one)
//!     witness-sim inspect storage --raw SERVICE KEY      a storage value, hex
//!     witness-sim inspect final service SERVICE          whether the service exists
//!     witness-sim check BLOB ARGS GAS                    run a check blob on arguments (a file,
//!                                                        see `witness_types::check_args`) with
//!                                                        up to GAS, and print the gas it used
//!
//! State lives in `$WITNESS_SIM_DIR` (default `.witness-sim`), and the log the testnet's nodes
//! would print (`refine: ...`, `check used N gas of L`) in its `log`.
//!
//! `items` is how a block of many packages lands: refine sees the state before it (witness's refine
//! reads no state, only its item), so items refine independently, on as many threads as the
//! machine has (`WITNESS_SIM_THREADS` overrides), and accumulate applies them in order.
//!
//! What's real: the service's rules (`witness-rules`), extrinsics as refine fetches them, and
//! check blobs run in PolkaVM with the JAM
//! instruction set, gas metering and the `grow_heap` host call, as the service runs them in an
//! inner PVM, with the gas PolkaJam v0.1.29 charges (PolkaVM's full cost model with L2 cache hits
//! matched it exactly on the sample checks; `POLKAVM_DEFAULT_COST_MODEL` overrides it). What
//! isn't: time (a slot passes with every item and every `inspect slot`), the service's storage
//! deposits, work-package limits, and the gas of refine and accumulate themselves, so a testnet
//! stays the judge of what fits.

use std::process::ExitCode;
use witness_sim::{SERVICE, Sim, TOKEN_SERVICE, run_check};
use witness_types::{Gas, Rejection};

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
	let s = s.strip_prefix("0x").unwrap_or(s);
	if s.len() % 2 != 0 {
		return None;
	}
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn usage() -> ExitCode {
	eprintln!(
		"usage: witness-sim (create-service BLOB BALANCE | list | item SERVICE PAYLOAD [EXTRINSIC...] \
		 | inspect slot | inspect storage --raw SERVICE KEY | inspect final service SERVICE)"
	);
	ExitCode::from(2)
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let args: Vec<&str> = args.iter().map(String::as_str).collect();
	run(&args).unwrap_or_else(|e| {
		eprintln!("{e}");
		ExitCode::FAILURE
	})
}

/// The chain in `$WITNESS_SIM_DIR`. Opened only once a command's files are read, since other
/// processes wait while it's open.
fn open() -> Result<Sim, String> {
	Sim::open_or_reset(std::env::var("WITNESS_SIM_DIR").unwrap_or_else(|_| ".witness-sim".into()))
}

fn run(args: &[&str]) -> Result<ExitCode, String> {
	match *args {
		["create-service", blob, _balance, ..] => {
			let is_token = std::fs::read(blob).is_ok_and(|b| b.windows(10).any(|w| w == b"mock-token"));
			let mut sim = open()?;
			if is_token { sim.create_token_service()? } else { sim.create_service()? }
		},
		["list"] => {
			let sim = open()?;
			println!("00000000\tjam-bootstrap-service\tsim");
			if sim.has_service() {
				println!("{SERVICE:08x}\twitness-service\tsim");
			}
			if sim.has_token_service() {
				println!("{TOKEN_SERVICE:08x}\tmock-token-service\tsim");
			}
		},
		["item", service, payload, ref files @ ..] => {
			let payload = match payload.strip_prefix('@') {
				Some(file) => std::fs::read_to_string(file).unwrap_or_default(),
				None => payload.to_string(),
			};
			let payload = from_hex(payload.trim()).ok_or("payload is not hex")?;
			let extrinsics = files.iter().map(std::fs::read).collect::<Result<Vec<_>, _>>().map_err(|_| "cannot read an extrinsic")?;
			let mut sim = open()?;
			// As on a node, submitting says nothing of whether the op applied: the log does.
			if service.parse() == Ok(TOKEN_SERVICE) {
				sim.submit_token(&payload)?;
			} else {
				sim.submit_all(&[(payload, extrinsics)])?;
			}
			println!("Item submitted at slot {}", sim.slot());
		},
		["items", _service, list] => {
			let list = std::fs::read_to_string(list).map_err(|_| "cannot read the list")?;
			let mut items = Vec::new();
			for line in list.lines().filter(|l| !l.trim().is_empty()) {
				let mut files = line.split_whitespace();
				let payload = files.next().and_then(|f| std::fs::read_to_string(f).ok()).and_then(|h| from_hex(h.trim()));
				let payload = payload.ok_or("cannot read a payload")?;
				let extrinsics = files.map(std::fs::read).collect::<Result<Vec<_>, _>>().map_err(|_| "cannot read an extrinsic")?;
				items.push((payload, extrinsics));
			}
			for (n, outcome) in open()?.submit_all(&items)?.into_iter().enumerate() {
				println!("item {n}: {outcome}");
			}
		},
		["provide", _service, file] => {
			let data = std::fs::read(file).map_err(|_| "cannot read the preimage")?;
			open()?.provide(&data)?;
		},
		["inspect", "slot"] => println!("{}", open()?.pass_slots(1)?),
		["inspect", "storage", "--raw", service, key] => {
			let sim = open()?;
			let key = from_hex(key).ok_or("no such key")?;
			let value = if service.parse() == Ok(TOKEN_SERVICE) { sim.token_storage(&key) } else { sim.storage(&key) };
			println!("0x{}", hex(&value.ok_or("no such key")?));
		},
		["check", blob, args, gas] => {
			let (Ok(blob), Ok(args), Ok(gas)) = (std::fs::read(blob), std::fs::read(args), gas.parse::<Gas>()) else {
				return Err("check BLOB ARGS GAS: cannot read BLOB or ARGS, or GAS is not a number".into());
			};
			let run = run_check(&blob, &args, gas).map_err(|e| format!("{:?}", e.rejection()))?;
			println!("{:?}: used {} gas of {gas}", run.result.map_err(Rejection::CheckFailed), run.gas_used);
		},
		["inspect", "final", "service", _service] => {
			if !open()?.has_service() {
				return Err("no such service".into());
			}
		},
		_ => return Ok(usage()),
	}
	Ok(ExitCode::SUCCESS)
}
