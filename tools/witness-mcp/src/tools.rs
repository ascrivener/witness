//! The tools.

use crate::{chain::Chain, config::Config, rpc};
use serde_json::{Value, json};

pub struct Server {
	pub config: Config,
	pub chain: Box<dyn Chain>,
}

impl rpc::Tools for Server {
	fn instructions(&self) -> String {
		"witness is a market for verified results.".into()
	}

	fn list(&self) -> Vec<Value> {
		vec![json!({
			"name": "get_status",
			"description": "The chain and its current slot.",
			"inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
			"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
		})]
	}

	fn call(&mut self, name: &str, _arguments: Value) -> Option<Result<Value, Value>> {
		(name == "get_status").then(|| match self.chain.slot() {
			Ok(slot) => Ok(json!({ "mode": self.config.mode.name(), "service": self.config.service, "slot": slot })),
			Err(e) => Err(json!({ "error": "chain_unavailable", "message": e.to_string(), "retryable": true })),
		})
	}
}
