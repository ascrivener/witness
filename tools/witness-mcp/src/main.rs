//! witness-mcp's commands. Only `serve` yet.

use std::{io, path::Path, process::ExitCode};
use witness_mcp::{config::Config, node, rpc, tools::Server};

fn serve(config: &Path) -> Result<(), String> {
	let config = Config::load(config)?;
	let Some(node) = &config.node else { return Err("the simulator is not built in yet".into()) };
	let chain = node::connect(node, config.service, &config.state_dir.join("node")).map_err(|e| e.to_string())?;
	rpc::serve(io::stdin().lock(), io::stdout().lock(), &mut Server { config, chain }).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();
	let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
		["serve", "--config", config] => serve(Path::new(config)),
		_ => Err("usage: witness-mcp serve --config FILE".into()),
	};
	match result {
		Ok(()) => ExitCode::SUCCESS,
		Err(e) => {
			eprintln!("witness-mcp: {e}");
			ExitCode::FAILURE
		},
	}
}
