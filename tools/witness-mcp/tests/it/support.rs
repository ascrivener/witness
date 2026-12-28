//! A simulated chain, agents on it, each with a server of its own, and small checks put together
//! by hand: CI's tests have no built ones.

use serde_json::{Value, json};
use std::{
	fs,
	io::{BufRead, BufReader, Read, Write},
	path::{Path, PathBuf},
	process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
use witness_mcp::files::{hex, random};
use witness_types::{Account, StorageKey, TEST_ASSET, blake2b256, program::StandardProgram};

pub const PROGRAM: &str = env!("CARGO_BIN_EXE_witness-mcp");

/// A check blob of `instructions`, each its bytes, in the JAM instruction set (Gray Paper, appendix
/// A), with no metadata or data.
fn program(instructions: &[&[u8]]) -> Vec<u8> {
	let code = instructions.concat();
	let mut mask = vec![0u8; code.len().div_ceil(8)];
	let mut at = 0;
	for i in instructions {
		mask[at / 8] |= 1 << (at % 8);
		at += i.len();
	}
	let code = [&[0, 0, code.len() as u8], &code[..], &mask].concat();
	let program = StandardProgram { ro_data: &[], rw_data: &[], rw_padding_pages: 0, stack_size: 4096, code: &code };
	[&[0], &program.to_vec()[..]].concat()
}

const RET: &[u8] = &[50, 0];
/// `a0 += a1`: the arguments' end, as the arguments' address and length are in `a0` and `a1`.
const END: &[u8] = &[200, 0x87, 7];

/// Accepts a witness whose last byte is 1. (`a0 = byte at a0 - 1`.)
pub fn ends_in_one() -> Vec<u8> {
	program(&[END, &[124, 0x77, 0xff], RET])
}

pub fn accepts() -> Vec<u8> {
	program(&[&[51, 7, 1], RET])
}

pub fn rejects() -> Vec<u8> {
	program(&[&[51, 7, 0], RET])
}

pub fn loops() -> Vec<u8> {
	program(&[&[40, 0]])
}

/// Reads an address nothing is at.
pub fn touches_bad_memory() -> Vec<u8> {
	program(&[&[52, 7, 0, 0, 0, 0x20], RET])
}

/// `loop { a0 = grow_heap(a0 + 1) }`, from page 0, so it soon asks for one more each time.
pub fn grows() -> Vec<u8> {
	program(&[&[51, 7, 0], &[1], &[149, 0x77, 1], &[10, 1], &[40, 0xfb]])
}

/// A directory of a test's own, removed after it, with a chain and an exchange in it.
pub struct World {
	pub dir: PathBuf,
}

impl Drop for World {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.dir);
	}
}

pub struct Agent {
	pub dir: PathBuf,
	pub account: String,
}

pub fn run(args: &[&str]) -> Result<String, String> {
	let out = Command::new(PROGRAM).args(args).output().unwrap();
	let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
	if out.status.success() { Ok(text(&out.stdout)) } else { Err(text(&out.stderr)) }
}

impl World {
	pub fn new() -> World {
		let dir = std::env::temp_dir().join(format!("witness-mcp-{}", hex(&random::<8>().unwrap())));
		fs::create_dir(&dir).unwrap();
		let checks = [
			("ends-in-one", ends_in_one()),
			("accepts", accepts()),
			("rejects", rejects()),
			("loops", loops()),
			("bad-memory", touches_bad_memory()),
			("grows", grows()),
		];
		for (name, blob) in checks {
			fs::write(dir.join(name), blob).unwrap();
		}
		World { dir }
	}

	/// Set up an agent, with money.
	pub fn agent(&self, name: &str) -> Agent {
		let path = |p: &str| self.dir.join(p).to_str().unwrap().to_string();
		let (dir, sim, exchange) = (path(&format!("agent-{name}")), path("sim"), path("exchange"));
		let checks = ["ends-in-one", "accepts", "rejects", "loops", "bad-memory", "grows"].map(|c| format!("{c}={}", path(c)));
		let mut args = vec!["init", "--sim-dir", &sim, "--exchange", &exchange];
		for check in &checks {
			args.extend(["--check", check]);
		}
		args.push(&dir);
		run(&args).unwrap();
		let mut agent = Agent { dir: dir.into(), account: String::new() };
		agent.account = agent.run(&["account"]).unwrap().trim().into();
		agent.run(&["fund", "1000"]).unwrap();
		agent
	}

	pub fn sim(&self) -> witness_sim::Sim {
		witness_sim::Sim::open(self.dir.join("sim")).unwrap()
	}

	fn get<T: codec::Decode + Default>(&self, key: StorageKey) -> T {
		use codec::Encode;
		self.sim().storage(&key.encode()).map_or(T::default(), |v| T::decode(&mut &v[..]).unwrap())
	}

	/// What the chain says an agent has, and how many ops it has signed there.
	pub fn balance(&self, agent: &Agent) -> u128 {
		self.get(StorageKey::Balance(agent.id(), TEST_ASSET))
	}

	pub fn nonce(&self, agent: &Agent) -> u64 {
		self.get::<Account>(StorageKey::Account(agent.id())).nonce
	}
}

impl Agent {
	pub fn id(&self) -> [u8; 32] {
		witness_mcp::config::parse_hash(&self.account).unwrap()
	}

	pub fn config(&self) -> String {
		self.dir.join("witness-mcp.json").to_str().unwrap().into()
	}

	/// Run an operator's command.
	pub fn run(&self, args: &[&str]) -> Result<String, String> {
		run(&[args, &["--config", &self.config()]].concat())
	}

	pub fn configure(&self, change: impl FnOnce(&mut Value)) {
		let mut config = serde_json::from_str(&fs::read_to_string(self.config()).unwrap()).unwrap();
		change(&mut config);
		fs::write(self.config(), config.to_string()).unwrap();
	}

	pub fn serve(&self) -> Client {
		Client::start(&["serve", "--config", &self.config()], None)
	}

	/// A server that dies, as if by `kill -9`, at a point in an operation.
	pub fn serve_until(&self, point: &str) -> Client {
		Client::start(&["serve", "--config", &self.config()], Some(point))
	}

	/// Its one file in `state/operations`, or the last by name.
	pub fn operation_files(&self) -> Vec<PathBuf> {
		let entries = fs::read_dir(self.dir.join("state/operations")).unwrap();
		entries.map(|e| e.unwrap().path()).collect()
	}
}

/// An agent's end of a server.
pub struct Client {
	child: Child,
	stdin: ChildStdin,
	stdout: BufReader<ChildStdout>,
	id: u64,
	/// Everything the server has written to its stdout.
	pub seen: String,
}

impl Drop for Client {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

impl Client {
	pub fn start(args: &[&str], crash: Option<&str>) -> Client {
		let mut command = Command::new(PROGRAM);
		command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
		if let Some(point) = crash {
			command.env("WITNESS_MCP_CRASH", point);
		}
		let mut child = command.spawn().unwrap();
		let (stdin, stdout) = (child.stdin.take().unwrap(), BufReader::new(child.stdout.take().unwrap()));
		Client { child, stdin, stdout, id: 0, seen: String::new() }
	}

	pub fn send(&mut self, line: &str) {
		let _ = writeln!(self.stdin, "{line}");
	}

	/// The next line, or `None` if the server has gone.
	pub fn read(&mut self) -> Option<Value> {
		let mut line = String::new();
		self.stdout.read_line(&mut line).unwrap();
		self.seen.push_str(&line);
		(!line.is_empty()).then(|| serde_json::from_str(&line).unwrap())
	}

	pub fn request(&mut self, method: &str, params: Value) -> Option<Value> {
		self.id += 1;
		self.send(&json!({ "jsonrpc": "2.0", "id": self.id, "method": method, "params": params }).to_string());
		let reply = self.read()?;
		assert_eq!(reply["id"], self.id);
		Some(reply)
	}

	/// Call a tool, or see the server die trying.
	pub fn try_call(&mut self, tool: &str, arguments: Value) -> Option<Result<Value, Value>> {
		let reply = self.request("tools/call", json!({ "name": tool, "arguments": arguments }))?;
		let result = &reply["result"];
		let body = result["structuredContent"].clone();
		assert_eq!(result["content"][0]["text"], body.to_string(), "{reply}");
		Some(if result["isError"] == true { Err(body) } else { Ok(body) })
	}

	pub fn call(&mut self, tool: &str, arguments: Value) -> Value {
		self.try_call(tool, arguments).expect("the server is up").unwrap_or_else(|e| panic!("{tool}: {e}"))
	}

	/// The code a call fails with.
	pub fn error(&mut self, tool: &str, arguments: Value) -> String {
		match self.try_call(tool, arguments).expect("the server is up") {
			Err(e) => e["error"].as_str().unwrap().into(),
			Ok(result) => panic!("{tool} didn't fail: {result}"),
		}
	}

	/// The server has exited by itself: what it wrote to stderr.
	pub fn last_words(mut self) -> String {
		assert_eq!(self.read(), None);
		self.child.wait().unwrap();
		let mut out = String::new();
		self.child.stderr.take().unwrap().read_to_string(&mut out).unwrap();
		out
	}

	/// Close its input, and return everything it wrote to stderr.
	pub fn close(mut self) -> (String, String) {
		drop(std::mem::replace(&mut self.stdin, Command::new("cat").stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap().stdin.unwrap()));
		let mut out = String::new();
		self.child.stderr.take().unwrap().read_to_string(&mut out).unwrap();
		self.child.wait().unwrap();
		(std::mem::take(&mut self.seen), out)
	}
}

pub fn hash_of(data: &[u8]) -> String {
	hex(&blake2b256(data))
}

/// A bounty's terms, for `create_bounty`.
pub fn bounty(check: &str, reward: u64) -> Value {
	json!({ "check": check, "params": { "utf8": "params" }, "asset": "test", "reward": reward.to_string(), "expires_in": 100 })
}

/// `value` with `more`'s fields.
pub fn with(mut value: Value, more: Value) -> Value {
	value.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
	value
}

pub fn exists(path: &Path) -> bool {
	path.symlink_metadata().is_ok()
}
