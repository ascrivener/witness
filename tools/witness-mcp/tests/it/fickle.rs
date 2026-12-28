//! A chain that loses, delays, refuses or can't take what it's sent, as a node may.

use serde_json::{Value, json};
use std::{
	path::Path,
	sync::{Arc, Mutex},
	time::Duration,
};
use crate::support::*;
use witness_mcp::{
	chain::{Chain, ChainError, Submitted},
	config::Config,
	rpc::Tools,
	engine::Server,
};
use witness_types::Slot;

#[derive(Clone, Copy, PartialEq)]
enum Does {
	Land,
	/// It takes it and nothing comes of it, for now.
	Lose,
	/// It says no, though it may land yet.
	Refuse,
	/// Nothing is sent.
	Down,
	/// Nothing is sent, or ever will be.
	TooBig,
}

#[derive(Default)]
struct Log {
	/// What it does with the next ones; after them, they land.
	does: Vec<Does>,
	sent: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
}

struct Fickle {
	chain: Box<dyn Chain>,
	log: Arc<Mutex<Log>>,
}

impl Chain for Fickle {
	fn slot(&mut self) -> Result<Slot, ChainError> {
		self.chain.slot()
	}

	fn storage(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
		self.chain.storage(key)
	}

	fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError> {
		let mut log = self.log.lock().unwrap();
		let does = if log.does.is_empty() { Does::Land } else { log.does.remove(0) };
		match does {
			Does::Down => return Err(ChainError::Unavailable("it's down".into())),
			Does::TooBig => return Err(ChainError::Unusable("it's too big".into())),
			_ => log.sent.push((payload.to_vec(), extrinsics.to_vec())),
		}
		match does {
			Does::Land => drop(self.chain.submit(payload, extrinsics)?),
			Does::Refuse => return Ok(Submitted::Rejected("not today".into())),
			_ => {},
		}
		Ok(Submitted::Unknown)
	}

	fn wait_for_slot(&mut self, slot: Slot, at_most: Duration) -> Result<Slot, ChainError> {
		self.chain.wait_for_slot(slot, at_most)
	}
}

struct Setup {
	world: World,
	bob: Agent,
	server: Server,
	log: Arc<Mutex<Log>>,
}

impl Setup {
	fn new() -> Setup {
		let world = World::new();
		let bob = world.agent("bob");
		let config = Config::load(Path::new(&bob.config())).unwrap();
		let mut server = Server::start(config, false, Path::new(PROGRAM)).unwrap();
		let log = Arc::new(Mutex::new(Log::default()));
		let chain = std::mem::replace(&mut server.chain, Box::new(Nothing));
		server.chain = Box::new(Fickle { chain, log: log.clone() });
		Setup { world, bob, server, log }
	}

	fn does(&self, does: &[Does]) {
		self.log.lock().unwrap().does = does.to_vec();
	}

	fn call(&mut self, tool: &str, arguments: Value) -> Value {
		self.server.call(tool, arguments).unwrap().unwrap_or_else(|e| panic!("{tool}: {e}"))
	}

	fn error(&mut self, tool: &str, arguments: Value) -> Value {
		self.server.call(tool, arguments).unwrap().expect_err(tool)["error"].clone()
	}

	fn state(&mut self, op: &Value) -> Value {
		self.call("get_operation", json!({ "operation": op["operation"] }))["state"].clone()
	}

	fn left(&mut self) -> Value {
		self.call("get_status", json!({}))["limits"]["test"]["left_today"].clone()
	}
}

struct Nothing;

impl Chain for Nothing {
	fn slot(&mut self) -> Result<Slot, ChainError> {
		unreachable!()
	}

	fn storage(&mut self, _: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
		unreachable!()
	}

	fn submit(&mut self, _: &[u8], _: &[Vec<u8>]) -> Result<Submitted, ChainError> {
		unreachable!()
	}

	fn wait_for_slot(&mut self, _: Slot, _: Duration) -> Result<Slot, ChainError> {
		unreachable!()
	}
}

#[test]
fn what_is_lost_is_sent_again_as_it_was_and_applies_once() {
	let mut s = Setup::new();
	s.does(&[Does::Lose, Does::Lose]);
	let op = s.call("create_bounty", bounty("accepts", 100));
	assert_eq!(op["state"], "submitted");
	// Nothing else is signed while it could land, and it isn't sent again at once unasked.
	assert_eq!(s.error("create_bounty", bounty("accepts", 5)), "operation_in_flight");
	assert_eq!(s.log.lock().unwrap().sent.len(), 1);
	assert_eq!(s.left(), "900");
	let again = |s: &mut Setup| s.call("resume_operation", json!({ "operation": op["operation"] }))["state"].clone();
	assert_eq!((again(&mut s), again(&mut s), again(&mut s)), (json!("submitted"), json!("applied"), json!("applied")));
	assert_eq!((s.world.nonce(&s.bob), s.world.balance(&s.bob)), (1, 900));
	let sent = s.log.lock().unwrap().sent.clone();
	assert!(sent.len() == 3 && sent.iter().all(|x| *x == sent[0]), "the same bytes each time");
	assert_eq!(s.call("create_bounty", bounty("accepts", 5))["bounty"], 1);
}

#[test]
fn what_lands_late_is_noticed() {
	let mut s = Setup::new();
	s.does(&[Does::Lose]);
	let op = s.call("create_bounty", bounty("accepts", 100));
	let (payload, extrinsics) = s.log.lock().unwrap().sent[0].clone();
	s.world.sim().submit(&payload, &extrinsics).unwrap();
	assert_eq!(s.state(&op), "applied");
	assert_eq!(s.log.lock().unwrap().sent.len(), 1);
}

#[test]
fn what_was_refused_may_apply_yet() {
	let mut s = Setup::new();
	s.does(&[Does::Refuse]);
	let first = s.call("create_bounty", bounty("accepts", 100));
	assert_eq!(first["state"], "failed");
	// Whoever saw it can still submit it, so it counts.
	assert_eq!(s.left(), "900");
	let (payload, extrinsics) = s.log.lock().unwrap().sent[0].clone();
	s.world.sim().submit(&payload, &extrinsics).unwrap();
	assert_eq!(s.call("create_bounty", bounty("accepts", 5))["bounty"], 1);
	assert_eq!(s.state(&first), "applied");
	assert_eq!((s.left(), s.world.balance(&s.bob)), (json!("895"), 895));

	// And once another has its nonce, it can't, and doesn't.
	s.does(&[Does::Refuse]);
	let refused = s.call("create_bounty", bounty("accepts", 100));
	assert_eq!(s.left(), "795");
	s.call("create_bounty", bounty("accepts", 5));
	assert_eq!((s.state(&refused), s.left(), s.world.balance(&s.bob)), (json!("failed"), json!("890"), 890));
}

#[test]
fn a_chain_that_is_down() {
	let mut s = Setup::new();
	s.does(&[Does::Down]);
	let keyed = with(bounty("accepts", 100), json!({ "idempotency_key": "k" }));
	assert_eq!(s.error("create_bounty", keyed.clone()), "chain_unavailable");
	let waiting = s.call("list_operations", json!({ "state": "prepared" }));
	assert_eq!(waiting["total"], 1, "{waiting}");
	let after = s.call("create_bounty", keyed);
	if after["state"] != "applied" {
		assert_eq!(s.call("resume_operation", json!({ "operation": after["operation"] }))["state"], "applied");
	}
	assert_eq!((s.world.nonce(&s.bob), s.world.balance(&s.bob)), (1, 900));
}

#[test]
fn what_can_never_be_sent_costs_nothing() {
	let mut s = Setup::new();
	s.does(&[Does::TooBig]);
	assert_eq!(s.call("create_bounty", bounty("accepts", 100))["state"], "failed");
	assert_eq!(s.left(), "1000");
	// Lost first, it could still land, so it's not given up on.
	s.does(&[Does::Lose, Does::TooBig]);
	let op = s.call("create_bounty", bounty("accepts", 100));
	assert!(s.server.call("resume_operation", json!({ "operation": op["operation"] })).unwrap().is_err());
	assert_eq!((s.state(&op), s.left()), (json!("submitted"), json!("900")));
}

#[test]
fn a_lost_commitment_is_not_revealed_before_it_is_there() {
	let mut s = Setup::new();
	s.call("create_bounty", with(bounty("ends-in-one", 100), json!({ "expires_in": 20 })));
	s.does(&[Does::Lose]);
	let op = s.call("commit_witness", json!({ "bounty": 0, "witness": { "hex": "01" } }));
	assert_eq!(op["state"], "submitted");
	assert!(s.server.call("reveal_witness", json!({ "bounty": 0 })).unwrap().is_err());
	assert!(s.log.lock().unwrap().sent.len() == 2, "nothing was shown");
	// Too late to land now.
	s.world.sim().pass_slots(30).unwrap();
	assert_eq!(s.state(&op), "failed");
	assert_eq!(s.left(), "900");
}
