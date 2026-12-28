//! [`Chain`] over a JAM node, through the repository's scripts: jam-submit.py and mcp/node.py,
//! each run with python3 for one question.
//!
//! Everything is read at the finalized block, so what the server acts on can't be undone, and what
//! was read later is never older.
//!
//! The node decides nothing here. It must know the genesis block the operator pinned, and its
//! witness service must have the pinned code, which is asked on connecting and again before every
//! submission: a node can be restarted on another chain, and a service upgraded.
//!
//! A node takes a work package without saying whether its op will apply, so a submission that went
//! well is [`Submitted::Unknown`]: storage tells. So is one that failed in any way that may have
//! come after the package was sent.

use crate::{
	chain::{Chain, ChainError, Submitted},
	config::NodeConfig,
};
use std::{
	fs,
	io::{Read, Write},
	os::unix::fs::{DirBuilderExt, OpenOptionsExt},
	path::{Path, PathBuf},
	process::{Command, Stdio},
	sync::atomic::{AtomicU64, Ordering},
	thread,
	time::{Duration, Instant},
};
use witness_types::Slot;

const NODE: &str = "mcp/node.py";
const SUBMIT: &str = "jam-submit.py";

/// How long a question may take. The scripts have no time limits of their own.
const ANSWER: Duration = Duration::from_secs(30);
/// How long submitting may take: a package and its extrinsics can be megabytes.
const SUBMISSION: Duration = Duration::from_secs(120);
/// Between looks at the slot, which passes every 6 seconds.
const POLL: Duration = Duration::from_secs(1);

/// Connect to `node`, whose witness service is `service`, checking its genesis and the service's
/// code hash. `work_dir` is a directory of the server's own for the files the scripts take; it may
/// not exist yet.
pub fn connect(node: &NodeConfig, service: u32, work_dir: &Path) -> Result<Box<dyn Chain>, ChainError> {
	Ok(Box::new(Node::connect(node, service, work_dir)?))
}

struct Node {
	config: NodeConfig,
	service: u32,
	work_dir: PathBuf,
	submission: Duration,
}

/// How a script ended.
struct Ended {
	/// `None` if it was stopped for taking too long.
	success: Option<bool>,
	stdout: String,
	stderr: String,
}

impl Ended {
	/// Its output, if it did its job.
	fn answer(self) -> Result<String, ChainError> {
		match self.success {
			Some(true) => Ok(self.stdout),
			Some(false) => Err(ChainError::Unavailable(last_line(&self.stderr))),
			None => Err(ChainError::Unavailable("the node took too long to answer".into())),
		}
	}
}

/// The last line a script wrote: its error, below any traceback.
fn last_line(s: &str) -> String {
	s.trim_end().lines().last().unwrap_or("no reason given").chars().take(500).collect()
}

fn odd() -> ChainError {
	ChainError::Unavailable("mcp/node.py gave no usable answer".into())
}

fn unusable(why: impl Into<String>) -> ChainError {
	ChainError::Unusable(why.into())
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Node {
	fn connect(config: &NodeConfig, service: u32, work_dir: &Path) -> Result<Node, ChainError> {
		if !config.rpc.starts_with("ws://") {
			return Err(unusable(format!("node.rpc must be a ws:// URL, not {}", config.rpc)));
		}
		let mut config = config.clone();
		config.scripts = fs::canonicalize(&config.scripts)
			.map_err(|e| unusable(format!("node.scripts, {}: {e}", config.scripts.display())))?;
		if let Some(missing) = [NODE, SUBMIT].iter().find(|s| !config.scripts.join(s).is_file()) {
			return Err(unusable(format!("{} has no {missing}", config.scripts.display())));
		}
		fs::DirBuilder::new()
			.recursive(true)
			.mode(0o700)
			.create(work_dir)
			.map_err(|e| unusable(format!("{}: {e}", work_dir.display())))?;
		let work_dir = fs::canonicalize(work_dir).map_err(|e| unusable(format!("{}: {e}", work_dir.display())))?;
		// Ops' files a killed server left. Only one server uses a state directory at a time.
		for left in fs::read_dir(&work_dir).into_iter().flatten().flatten() {
			let _ = fs::remove_dir_all(left.path());
		}
		let mut node = Node { config, service, work_dir, submission: SUBMISSION };
		node.verify()?;
		Ok(node)
	}

	/// Run a script, and wait for it at most `limit`. An error means it never started.
	fn run(&self, script: &str, args: &[String], limit: Duration) -> Result<Ended, ChainError> {
		let mut command = Command::new("python3");
		// Isolated, so nothing in the server's surroundings changes what the scripts import, and
		// without the server's environment, except for what the scripts document.
		command.args(["-I", "-B"]).arg(self.config.scripts.join(script)).args(args);
		command.env_clear().env("JAM_RPC", &self.config.rpc);
		for name in ["PATH", "JAM_CORE", "JAM_AUTHORIZER"] {
			if let Some(value) = std::env::var_os(name) {
				command.env(name, value);
			}
		}
		command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
		let mut child = command.spawn().map_err(|e| ChainError::Unavailable(format!("cannot run python3: {e}")))?;
		// Read while waiting: a value can be longer than a pipe holds.
		let stdout = read(child.stdout.take());
		let stderr = read(child.stderr.take());
		let deadline = Instant::now() + limit;
		let success = loop {
			match child.try_wait() {
				Ok(Some(status)) => break Some(status.success()),
				Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
				// Late, or can't be waited for. Either way it may have done its work.
				_ => {
					let _ = child.kill();
					let _ = child.wait();
					break None;
				},
			}
		};
		let text = |reader: thread::JoinHandle<Vec<u8>>| String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned();
		Ok(Ended { success, stdout: text(stdout), stderr: text(stderr) })
	}

	/// Ask mcp/node.py a question about the service. Returns the finalized slot, and the answer.
	fn ask(&self, question: &str, about: Option<&[u8]>) -> Result<(Slot, serde_json::Value), ChainError> {
		let mut args = vec![question.to_string(), self.service.to_string()];
		args.extend(about.map(hex));
		let text = self.run(NODE, &args, ANSWER)?.answer()?;
		let answer: serde_json::Value = serde_json::from_str(&text).map_err(|_| odd())?;
		let slot = answer["slot"].as_u64().and_then(|s| Slot::try_from(s).ok()).ok_or_else(odd)?;
		Ok((slot, answer))
	}

	/// Refuse a node that isn't on the pinned chain, or whose witness isn't the pinned code.
	fn verify(&mut self) -> Result<(), ChainError> {
		let (_, info) = self.ask("info", Some(&self.config.genesis))?;
		let genesis = hex(&self.config.genesis);
		match info["genesis"].as_str() {
			Some("known") => {},
			Some("not first") => return Err(unusable(format!("block {genesis} is on the node's chain, but isn't its genesis"))),
			_ => return Err(unusable(format!("the node doesn't know the genesis block {genesis}"))),
		}
		let want = hex(&self.config.code_hash);
		match info["code_hash"].as_str() {
			Some(is) if is == want => Ok(()),
			Some(is) => Err(unusable(format!("service {} has code {is}, not {want}", self.service))),
			None => Err(unusable(format!("the chain has no service {}", self.service))),
		}
	}

	/// Write an op's files into `dir` and send them.
	fn send(&self, dir: &Path, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError> {
		let write = |name: String, data: &[u8]| {
			let path = dir.join(name);
			fs::OpenOptions::new()
				.write(true)
				.create_new(true)
				.mode(0o600)
				.open(&path)
				.and_then(|mut f| f.write_all(data))
				.map_err(|e| ChainError::Unavailable(format!("{}: {e}", path.display())))?;
			path.into_os_string().into_string().map_err(|_| unusable("state_dir's path isn't UTF-8"))
		};
		let mut args = vec![self.service.to_string(), format!("@{}", write("payload".into(), hex(payload).as_bytes())?)];
		for (i, extrinsic) in extrinsics.iter().enumerate() {
			args.push(write(format!("extrinsic-{i}"), extrinsic)?);
		}
		let ended = self.run(SUBMIT, &args, self.submission)?;
		if ended.success != Some(false) {
			return Ok(Submitted::Unknown);
		}
		// Only these failures certainly came before anything was sent: jam-submit.py's own errors are
		// all checks it makes first, and jamrpc names the call that failed.
		let error = ended.stderr.trim();
		let failed = |call: &str| error.starts_with(&format!("jamrpc: {call}: "));
		if error.starts_with("jam-submit: ") {
			// More than a work package holds, mostly. The same op would be refused again.
			Err(unusable(last_line(error)))
		} else if ["parameters", "finalizedBlock", "parent", "stateRoot", "beefyRoot", "serviceData"].into_iter().any(failed) {
			Err(ChainError::Unavailable(last_line(error)))
		} else {
			Ok(Submitted::Unknown)
		}
	}
}

/// Read a script's output to its end, on a thread of its own.
fn read(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<Vec<u8>> {
	thread::spawn(move || {
		let mut out = Vec::new();
		if let Some(mut pipe) = pipe {
			let _ = pipe.read_to_end(&mut out);
		}
		out
	})
}

impl Chain for Node {
	fn slot(&mut self) -> Result<Slot, ChainError> {
		Ok(self.ask("info", None)?.0)
	}

	fn storage(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, ChainError> {
		match &self.ask("storage", Some(key))?.1["value"] {
			serde_json::Value::Null => Ok(None),
			value => value.as_str().and_then(crate::config::parse_hex).map(Some).ok_or_else(odd),
		}
	}

	fn submit(&mut self, payload: &[u8], extrinsics: &[Vec<u8>]) -> Result<Submitted, ChainError> {
		self.verify()?;
		static NEXT: AtomicU64 = AtomicU64::new(0);
		let dir = self.work_dir.join(format!("op-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
		fs::DirBuilder::new()
			.mode(0o700)
			.create(&dir)
			.map_err(|e| ChainError::Unavailable(format!("{}: {e}", dir.display())))?;
		let result = self.send(&dir, payload, extrinsics);
		// A reveal's payload holds its salt, and nothing needs the files again.
		let _ = fs::remove_dir_all(&dir);
		result
	}

	fn wait_for_slot(&mut self, slot: Slot, at_most: Duration) -> Result<Slot, ChainError> {
		let deadline = Instant::now() + at_most;
		loop {
			let now = self.slot()?;
			let left = deadline.saturating_duration_since(Instant::now());
			if now >= slot || left.is_zero() {
				return Ok(now);
			}
			thread::sleep(POLL.min(left));
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::{net::TcpListener, process::Child};
	use witness_types::{Hash, blake2b256};

	/// A directory of a test's own, removed after it.
	struct Dir(PathBuf);

	impl Dir {
		fn new(name: &str) -> Dir {
			let dir = std::env::temp_dir().join(format!("witness-mcp-node-{}-{name}", std::process::id()));
			let _ = fs::remove_dir_all(&dir);
			fs::create_dir_all(&dir).unwrap();
			Dir(dir)
		}
	}

	impl Drop for Dir {
		fn drop(&mut self) {
			let _ = fs::remove_dir_all(&self.0);
		}
	}

	fn repository() -> PathBuf {
		fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
	}

	/// fake-node.py, on witness-sim, dropping a fraction of the packages.
	struct FakeNode {
		process: Child,
		config: NodeConfig,
		dir: Dir,
	}

	impl Drop for FakeNode {
		fn drop(&mut self) {
			let _ = self.process.kill();
			let _ = self.process.wait();
		}
	}

	/// The repository's `name`, built.
	fn tool(name: &str) -> PathBuf {
		let status = Command::new(env!("CARGO")).args(["build", "-q", "--bin", name]).current_dir(repository()).status();
		assert!(status.unwrap().success(), "{name} doesn't build");
		// In the target directory this test is somewhere in.
		let test = std::env::current_exe().unwrap();
		test.ancestors().map(|d| d.join("debug").join(name)).find(|p| p.is_file()).unwrap()
	}

	impl FakeNode {
		fn start(name: &str, drop: &str) -> FakeNode {
			let dir = Dir::new(name);
			let sim = tool("witness-sim");
			let chain = dir.0.join("chain");
			let created = Command::new(&sim).args(["create-service", "witness", "0"]).env("WITNESS_SIM_DIR", &chain).status();
			assert!(created.unwrap().success());
			let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
			let process = Command::new("python3")
				.arg(repository().join("scripts/toaster/lean/fake-node.py"))
				.arg(port.to_string())
				.arg(&sim)
				.args(["1", drop])
				.env("WITNESS_SIM_DIR", &chain)
				.stdout(Stdio::null())
				.stderr(Stdio::null())
				.spawn()
				.unwrap();
			// Its genesis header is all zeros, and it names its witness's code thus.
			let config = NodeConfig {
				rpc: format!("ws://127.0.0.1:{port}"),
				genesis: [0; 32],
				code_hash: blake2b256(b"witness"),
				scripts: repository().join("scripts"),
			};
			let node = FakeNode { process, config, dir };
			for _ in 0..100 {
				if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
					return node;
				}
				thread::sleep(Duration::from_millis(50));
			}
			panic!("fake-node.py didn't start");
		}

		fn work_dir(&self) -> PathBuf {
			self.dir.0.join("node")
		}

		fn connect(&self) -> Box<dyn Chain> {
			connect(&self.config, 1, &self.work_dir()).unwrap()
		}
	}

	const WHO: Hash = [7; 32];

	/// `Op::Mint` of `amount` to [`WHO`], encoded.
	fn mint(amount: u128) -> Vec<u8> {
		[&[0][..], &WHO, &amount.to_le_bytes()].concat()
	}

	/// `StorageKey::Balance` of [`WHO`]'s test asset, encoded.
	fn balance_key() -> Vec<u8> {
		[&[5][..], &WHO, &u32::MAX.to_le_bytes(), &[0; 4]].concat()
	}

	fn balance(chain: &mut dyn Chain) -> u128 {
		chain.storage(&balance_key()).unwrap().map_or(0, |v| u128::from_le_bytes(v.try_into().unwrap()))
	}

	/// The balance once it is `want`, or what it is after a few seconds: a package lands after one.
	fn balance_soon(chain: &mut dyn Chain, want: u128) -> u128 {
		for _ in 0..50 {
			if balance(chain) == want {
				break;
			}
			thread::sleep(Duration::from_millis(100));
		}
		balance(chain)
	}

	#[test]
	fn an_op_lands_through_a_node() {
		let node = FakeNode::start("lands", "0");
		let mut chain = node.connect();
		assert_eq!(balance(&mut *chain), 0);
		// The extrinsic is one the op doesn't use: the node checks it against its hash all the same.
		assert_eq!(chain.submit(&mint(5), &[vec![1; 1000]]), Ok(Submitted::Unknown));
		assert_eq!(balance_soon(&mut *chain, 5), 5);
		assert_eq!(fs::read_dir(node.work_dir()).unwrap().count(), 0, "the op's files are gone");
		let slot = chain.slot().unwrap();
		assert!(chain.wait_for_slot(slot + 2, Duration::from_secs(20)).unwrap() >= slot + 2);
		assert!(chain.wait_for_slot(Slot::MAX, Duration::ZERO).unwrap() < Slot::MAX);
		// Too big for any package, so it isn't sent.
		let result = chain.submit(&[0; 300 * 1024], &[]);
		assert!(matches!(&result, Err(ChainError::Unusable(why)) if why.contains("at most")), "{result:?}");
	}

	#[test]
	fn a_dropped_package_is_unknown() {
		let node = FakeNode::start("drops", "1");
		let mut chain = node.connect();
		assert_eq!(chain.submit(&mint(5), &[]), Ok(Submitted::Unknown));
		thread::sleep(Duration::from_secs(2));
		assert_eq!(balance(&mut *chain), 0);
	}

	#[test]
	fn a_signed_op_sent_until_it_lands_applies_once() {
		let node = FakeNode::start("resent", "0.5");
		let mut chain = node.connect();
		let witness = tool("witness");
		let run = |args: &[&str]| {
			let out = Command::new(&witness).args(args).current_dir(repository()).output().unwrap();
			assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
			crate::config::parse_hex(String::from_utf8(out.stdout).unwrap().trim()).unwrap()
		};
		let mut send_until = |payload: &[u8], key: &[u8]| {
			for _ in 0..40 {
				assert_eq!(chain.submit(payload, &[]), Ok(Submitted::Unknown));
				thread::sleep(Duration::from_millis(1500));
				if chain.storage(key).unwrap().is_some() {
					return;
				}
			}
			panic!("40 packages in a row were dropped");
		};
		let account = run(&["account", "--seed", "alice"]);
		let balance = [&[5][..], &account, &u32::MAX.to_le_bytes(), &[0; 4]].concat();
		send_until(&run(&["mint", "--to", "alice", "--amount", "1000"]), &balance);
		// Any file will do for the check: nobody runs it.
		let create = run(&[
			"create", "--service", "1", "--maker", "alice", "--nonce", "0", "--check", "Cargo.toml", "--params", "0x00",
			"--reward", "10", "--check-gas", "1000", "--expiry", "100000",
		]);
		let next_bounty = [3];
		send_until(&create, &next_bounty);
		// Again, as a server does that doesn't know it landed.
		for _ in 0..4 {
			chain.submit(&create, &[]).unwrap();
		}
		thread::sleep(Duration::from_secs(2));
		assert_eq!(chain.storage(&next_bounty), Ok(Some(1u64.to_le_bytes().to_vec())));
	}

	#[test]
	fn the_wrong_chain_or_code_is_refused() {
		let mut node = FakeNode::start("wrong", "0");
		let refused = |config: &NodeConfig, service| match connect(config, service, &node.work_dir()) {
			Err(ChainError::Unusable(why)) => why,
			Err(e) => panic!("{e}"),
			Ok(_) => panic!("connected"),
		};
		let config = &node.config;
		assert!(refused(&NodeConfig { genesis: [1; 32], ..config.clone() }, 1).contains("genesis"));
		assert!(refused(&NodeConfig { code_hash: [1; 32], ..config.clone() }, 1).contains("has code"));
		assert!(refused(config, 2).contains("no service 2"));
		assert!(refused(&NodeConfig { rpc: "wss://127.0.0.1".into(), ..config.clone() }, 1).contains("ws://"));
		assert!(refused(&NodeConfig { scripts: "/".into(), ..config.clone() }, 1).contains("node.py"));

		// A node that goes away is only unavailable, and nothing was sent.
		let mut chain = node.connect();
		node.process.kill().unwrap();
		node.process.wait().unwrap();
		assert!(matches!(chain.slot(), Err(ChainError::Unavailable(_))));
		assert!(matches!(chain.submit(&mint(5), &[]), Err(ChainError::Unavailable(_))));
	}

	/// Scripts standing in for the repository's: a node that is right until `info` is rewritten, and
	/// a jam-submit.py that does as told.
	struct Stub {
		dir: Dir,
		node: Node,
	}

	fn info(genesis: &str, code_hash: &Hash) -> String {
		format!("print('{{\"slot\": 1, \"code_hash\": \"{}\", \"genesis\": \"{genesis}\"}}')", hex(code_hash))
	}

	impl Stub {
		fn new(name: &str) -> Stub {
			let dir = Dir::new(name);
			fs::create_dir(dir.0.join("mcp")).unwrap();
			fs::write(dir.0.join(NODE), info("known", &[2; 32])).unwrap();
			fs::write(dir.0.join(SUBMIT), "").unwrap();
			let config =
				NodeConfig { rpc: "ws://stub".into(), genesis: [1; 32], code_hash: [2; 32], scripts: dir.0.clone() };
			let node = Node::connect(&config, 1, &dir.0.join("work")).unwrap();
			Stub { dir, node }
		}

		fn submit(&mut self, script: &str) -> Result<Submitted, ChainError> {
			fs::write(self.dir.0.join(SUBMIT), script).unwrap();
			self.node.submit(&[0xab], &[vec![1, 2]])
		}
	}

	#[test]
	fn only_a_failure_before_sending_is_certain() {
		let mut stub = Stub::new("outcomes");
		let mut submit = |script: &str| stub.submit(&format!("import sys, time\n{script}"));
		assert_eq!(submit("print('submitted')"), Ok(Submitted::Unknown));
		for sent in [
			"sys.exit(\"jamrpc: submitWorkPackage: {'code': 0}\")",
			"sys.exit('jamrpc: RPC connection closed')",
			"raise ConnectionResetError()",
			"sys.exit(1)",
		] {
			assert_eq!(submit(sent), Ok(Submitted::Unknown), "{sent}");
		}
		assert_eq!(submit("sys.exit('jam-submit: too big')"), Err(ChainError::Unusable("jam-submit: too big".into())));
		assert_eq!(
			submit("sys.exit('jamrpc: stateRoot: gone')"),
			Err(ChainError::Unavailable("jamrpc: stateRoot: gone".into()))
		);
	}

	#[test]
	fn a_submission_that_hangs_is_stopped_and_unknown() {
		let mut stub = Stub::new("hangs");
		stub.node.submission = Duration::from_millis(300);
		let start = Instant::now();
		assert_eq!(stub.submit("import time; time.sleep(60)"), Ok(Submitted::Unknown));
		assert!(start.elapsed() < Duration::from_secs(20));
	}

	#[test]
	fn a_chain_that_changes_gets_no_ops() {
		let mut stub = Stub::new("changes");
		let sent = stub.dir.0.join("sent");
		let script = format!("open({:?}, 'w')", sent.to_str().unwrap());
		for (info, why) in [
			(info("unknown", &[2; 32]), "doesn't know"),
			(info("not first", &[2; 32]), "isn't its genesis"),
			(info("known", &[3; 32]), "has code"),
			("print('{\"slot\": 1, \"code_hash\": null, \"genesis\": \"known\"}')".into(), "no service"),
			("print('{\"slot\": 1, \"code_hash\": null, \"genesis\": null}')".into(), "doesn't know"),
		] {
			fs::write(stub.dir.0.join(NODE), info).unwrap();
			let result = stub.submit(&script);
			assert!(matches!(&result, Err(ChainError::Unusable(e)) if e.contains(why)), "{why}: {result:?}");
			assert!(!sent.exists());
		}
		fs::write(stub.dir.0.join(NODE), info("known", &[2; 32])).unwrap();
		stub.submit(&script).unwrap();
		assert!(sent.exists());
	}

	#[test]
	fn an_op_goes_in_private_files() {
		let mut stub = Stub::new("files");
		let seen = stub.dir.0.join("seen");
		stub.submit(&format!(
			"import os, sys, stat\n\
			 service, payload, extrinsic = sys.argv[1:]\n\
			 mode = lambda p: oct(stat.S_IMODE(os.stat(p).st_mode))\n\
			 path = payload[1:]\n\
			 open({:?}, 'w').write(repr((service, payload[0], open(path).read(), mode(path), mode(os.path.dirname(path)),\n\
			 \topen(extrinsic, 'rb').read(), mode(extrinsic), os.environ['JAM_RPC'], 'CARGO' in os.environ)))",
			seen.to_str().unwrap()
		))
		.unwrap();
		assert_eq!(
			fs::read_to_string(seen).unwrap(),
			r"('1', '@', 'ab', '0o600', '0o700', b'\x01\x02', '0o600', 'ws://stub', False)"
		);
		let left = || fs::read_dir(&stub.node.work_dir).unwrap().count();
		assert_eq!(left(), 0);
		fs::create_dir(stub.node.work_dir.join("op-7")).unwrap();
		Node::connect(&stub.node.config, 1, &stub.node.work_dir).unwrap();
		assert_eq!(left(), 0, "what a killed server left is gone");
	}
}
