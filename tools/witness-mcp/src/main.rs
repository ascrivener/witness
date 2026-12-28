//! witness-mcp's commands: the server, and what its operator needs around it.

use codec::Encode;
use ed25519_dalek::Signer;
use std::{
	fs,
	io::{self, Write},
	path::{Path, PathBuf},
	process::ExitCode,
	time::Duration,
};
use witness_mcp::{
	approvals::Approvals,
	chain::{Chain, Submitted},
	config::{Config, Mode, parse_amount},
	engine::Server,
	files::hex,
	key, node, rpc,
	sim::{self, SimChain},
	worker,
};
use witness_sim::Sim;
use witness_types::{AdminAction, BUILD_ADMIN, MAX_MINT, Op, StorageKey, TEST_ASSET, blake2b256};

const USAGE: &str = "\
usage: witness-mcp <command>

  init DIR [--sim-dir DIR] [--exchange DIR] [--check NAME=FILE]...
            set up an agent in DIR: a configuration for a simulated chain, a key and the
            directories they name. Several can share a chain and an exchange.
  serve [--read-only]          serve one agent over stdin and stdout (MCP)
  keygen FILE                  make a key, in a file only you can read
  account                      the account of the configuration's key
  fund AMOUNT                  credit it with test money (sim, or a testnet's faucet)
  approvals                    the operations waiting for your approval
  approve ID | deny ID         answer one; the agent then calls resume_operation

All but init and keygen take --config FILE (witness-mcp.json if absent).";

/// What `init` sets a new simulated chain's deposits to.
const DEPOSIT: u128 = 10;

/// Command-line arguments: options are taken out, and what's left is positional.
struct Args(Vec<String>);

impl Args {
	fn switch(&mut self, name: &str) -> bool {
		let at = self.0.iter().position(|a| a == name);
		at.map(|i| self.0.remove(i)).is_some()
	}

	fn option(&mut self, name: &str) -> Result<Option<String>, String> {
		let Some(i) = self.0.iter().position(|a| a == name) else { return Ok(None) };
		self.0.remove(i);
		if i == self.0.len() {
			return Err(format!("{name} needs a value"));
		}
		Ok(Some(self.0.remove(i)))
	}

	fn config(&mut self) -> Result<Config, String> {
		let path = self.option("--config")?.unwrap_or_else(|| "witness-mcp.json".into());
		Config::load(Path::new(&path))
	}

	/// Exactly `N` arguments, and nothing left over.
	fn exactly<const N: usize>(self) -> Result<[String; N], String> {
		self.0.try_into().map_err(|_| USAGE.to_string())
	}
}

fn program() -> Result<PathBuf, String> {
	std::env::current_exe().map_err(|e| format!("cannot tell where this program is, to run checks with: {e}"))
}

fn run(mut args: Args) -> Result<(), String> {
	if args.0.is_empty() {
		return Err(USAGE.into());
	}
	match &args.0.remove(0)[..] {
		"init" => init(args),
		"serve" => {
			let (config, read_only) = (args.config()?, args.switch("--read-only"));
			let [] = args.exactly()?;
			let mut server = Server::start(config, read_only, &program()?)?;
			rpc::serve(io::stdin().lock(), io::stdout().lock(), &mut server).map_err(|e| e.to_string())
		},
		"keygen" => {
			let [file] = args.exactly()?;
			say(hex(key::generate(Path::new(&file))?.verifying_key().as_bytes()))
		},
		"account" => {
			let config = args.config()?;
			let [] = args.exactly()?;
			say(hex(&account(&config)?))
		},
		"fund" => {
			let config = args.config()?;
			let [amount] = args.exactly()?;
			fund(&config, &amount)
		},
		"approvals" => {
			let approvals = approvals(&args.config()?);
			let [] = args.exactly()?;
			for (id, request, answer) in approvals.pending().map_err(|e| e.to_string())? {
				let answer = match answer {
					None => "waiting",
					Some(true) => "approved, not resumed yet",
					Some(false) => "denied, not resumed yet",
				};
				say(format!("{id}: {answer}\n{}", pretty(&request)))?;
			}
			Ok(())
		},
		command @ ("approve" | "deny") => {
			let approvals = approvals(&args.config()?);
			let approved = command == "approve";
			let [id] = args.exactly()?;
			let request = approvals.decide(&id, approved)?;
			say(format!("{} {id}:\n{}", if approved { "approved" } else { "denied" }, pretty(&request)))
		},
		// The server's own children.
		"check-worker" => {
			let [memory_mb, seconds] = args.exactly()?;
			worker::main(number(&memory_mb)?, number(&seconds)?).map_err(|e| e.to_string())
		},
		"sim-submit" => {
			let [memory_mb, seconds, dir] = args.exactly()?;
			sim::submit_main(number(&memory_mb)?, number(&seconds)?, dir.as_ref()).map_err(|e| e.to_string())
		},
		_ => Err(USAGE.into()),
	}
}

fn number(s: &str) -> Result<u64, String> {
	s.parse().map_err(|_| format!("{s} is not a number"))
}

fn say(line: String) -> Result<(), String> {
	writeln!(io::stdout(), "{line}").map_err(|e| e.to_string())
}

fn pretty(value: &serde_json::Value) -> String {
	serde_json::to_string_pretty(value).unwrap_or_default()
}

fn approvals(config: &Config) -> Approvals {
	Approvals::new(&config.state_dir, &config.approvals_dir)
}

fn account(config: &Config) -> Result<[u8; 32], String> {
	let file = config.key_file.as_ref().ok_or("the configuration names no key_file")?;
	Ok(key::load(file)?.verifying_key().to_bytes())
}

/// Credit the account with test money, and wait to see it.
fn fund(config: &Config, amount: &str) -> Result<(), String> {
	if config.mode == Mode::Live {
		return Err("there is no faucet on a live network".into());
	}
	let amount = parse_amount(amount).filter(|a| (1..=MAX_MINT).contains(a)).ok_or(format!("an amount is from 1 to {MAX_MINT}"))?;
	let me = account(config)?;
	let work = config.state_dir.join(format!("node-fund-{}", std::process::id()));
	let mut chain: Box<dyn Chain> = match (&config.node, &config.sim_dir) {
		(Some(node), _) => node::connect(node, config.service, &work).map_err(|e| e.to_string())?,
		(None, Some(dir)) =>
			Box::new(SimChain::open(dir, config.service, program()?, config.check_limits).map_err(|e| e.to_string())?),
		(None, None) => return Err("the configuration names no chain".into()),
	};
	let balance = |chain: &mut dyn Chain| -> Result<u128, String> {
		let value = chain.storage(&StorageKey::Balance(me, TEST_ASSET).encode()).map_err(|e| e.to_string())?;
		Ok(value.map_or(0, |v| codec::Decode::decode(&mut &v[..]).unwrap_or(0)))
	};
	let before = balance(&mut *chain)?;
	let outcome = chain.submit(&witness_cli::mint(me, amount).payload(), &[]).map_err(|e| e.to_string());
	let _ = fs::remove_dir(&work);
	if let Submitted::Rejected(why) = outcome? {
		return Err(format!("the chain refused it: {why}"));
	}
	for _ in 0..60 {
		let now = balance(&mut *chain)?;
		if now > before {
			return say(format!("{} has {now} of test", hex(&me)));
		}
		std::thread::sleep(Duration::from_secs(2));
	}
	Err("it was submitted, and hasn't shown on chain in 2 minutes: look at the balance before trying again".into())
}

fn init(mut args: Args) -> Result<(), String> {
	let sim_dir = args.option("--sim-dir")?.map(PathBuf::from);
	let exchange = args.option("--exchange")?.map(PathBuf::from);
	let mut checks = Vec::new();
	while let Some(check) = args.option("--check")? {
		let (name, file) = check.split_once('=').ok_or("--check takes NAME=FILE")?;
		let file = fs::canonicalize(file).map_err(|e| format!("{file}: {e}"))?;
		checks.push(serde_json::json!({ "name": name, "file": file }));
	}
	let [dir] = args.exactly()?;
	let dir = Path::new(&dir);
	let config = dir.join("witness-mcp.json");
	if config.exists() {
		return Err(format!("{} is there already", config.display()));
	}
	let make = |path: &Path| fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()));
	for name in ["workspace", "approvals"] {
		make(&dir.join(name))?;
	}
	// One of its own unless it's to share one, whose place the configuration then gives in full.
	let place = |given: Option<PathBuf>, own: &str| match given {
		None => make(&dir.join(own)).map(|()| PathBuf::from(own)),
		Some(path) => {
			make(&path)?;
			fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))
		},
	};
	let (sim_dir, exchange) = (place(sim_dir, "sim")?, place(exchange, "exchange")?);
	start_chain(&dir.join(&sim_dir))?;
	let key = key::generate(&dir.join("key"))?;
	let text = serde_json::json!({
		"mode": "sim",
		"sim_dir": sim_dir,
		"service": witness_sim::SERVICE,
		"key_file": "key",
		"state_dir": "state",
		"workspace": "workspace",
		"exchange": exchange,
		"approvals_dir": "approvals",
		"checks": checks,
		"policy": {
			"allow": [
				"create_bounty", "commit_witness", "reveal_witness", "finalize_bounty", "reclaim_bounty", "create_attestation",
				"disclose_witness",
			],
			"limits": { "test": { "per_op": "500", "per_day": "1000", "approve_above": "200" } },
		},
		"check_limits": { "gas": 5_000_000_000u64, "seconds": 60, "memory_mb": 1024 },
	});
	fs::write(&config, pretty(&text) + "\n").map_err(|e| format!("{}: {e}", config.display()))?;
	say(format!("{}: account {}", config.display(), hex(key.verifying_key().as_bytes())))
}

/// Make a simulated chain in `dir` with the service configured, unless there is one.
fn start_chain(dir: &Path) -> Result<(), String> {
	let mut sim = Sim::open(dir)?;
	if !sim.has_service() {
		sim.create_service()?;
	}
	if sim.storage(&StorageKey::Config.encode()).is_some() {
		return Ok(());
	}
	// A test build's admin, whose first configuration applies at once.
	let admin = ed25519_dalek::SigningKey::from_bytes(&blake2b256(b"admin"));
	let action = AdminAction::Configure(witness_types::Config {
		token_services: vec![],
		fee_asset: Some(TEST_ASSET),
		commit_deposit: DEPOSIT,
		attest_deposit: DEPOSIT,
	});
	let message = witness_types::propose_message(witness_sim::SERVICE, &BUILD_ADMIN, 0, &action);
	let op = Op::Propose { admin: BUILD_ADMIN, nonce: 0, action, signature: admin.sign(&message).to_bytes() };
	sim.submit(&op.encode(), &[]).map_err(|e| format!("cannot configure the simulated service: {e}"))
}

fn main() -> ExitCode {
	// A panic's message can quote what it was about: say only where.
	std::panic::set_hook(Box::new(|panic| {
		let at = panic.location().map_or("somewhere".into(), |l| format!("{}:{}", l.file(), l.line()));
		eprintln!("witness-mcp: a bug at {at}");
	}));
	match run(Args(std::env::args().skip(1).collect())) {
		Ok(()) => ExitCode::SUCCESS,
		Err(e) => {
			eprintln!("witness-mcp: {e}");
			ExitCode::FAILURE
		},
	}
}
