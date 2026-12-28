//! MCP over stdio: JSON-RPC 2.0, a message a line. Just the methods a tools-only server needs.

use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

/// The longest message taken. Bigger data comes as files.
pub const MAX_LINE: usize = 4 << 20;

/// Protocol versions this server speaks: for what it does, they're the same.
const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// What the messages are about: the tools.
pub trait Tools {
	/// How to use them, for the model.
	fn instructions(&self) -> String;
	/// Their definitions, as `tools/list` returns them.
	fn list(&self) -> Vec<Value>;
	/// Call one: its result, or its error. `None` if there's no such tool.
	fn call(&mut self, name: &str, arguments: Value) -> Option<Result<Value, Value>>;
}

/// Answer messages from `input` on `output` until it ends.
pub fn serve(mut input: impl BufRead, mut output: impl Write, tools: &mut impl Tools) -> io::Result<()> {
	loop {
		let reply = match read_line(&mut input)? {
			None => return Ok(()),
			Some(Err(TooLong)) => Some(error(Value::Null, INVALID_REQUEST, "the message is too long: pass big data as a file")),
			Some(Ok(line)) if line.iter().all(u8::is_ascii_whitespace) => None,
			Some(Ok(line)) => answer(&line, tools),
		};
		if let Some(reply) = reply {
			let mut line = reply.to_string();
			line.push('\n');
			output.write_all(line.as_bytes())?;
			output.flush()?;
		}
	}
}

struct TooLong;

/// The next line, without holding more than [`MAX_LINE`] bytes of it.
fn read_line(input: &mut impl BufRead) -> io::Result<Option<Result<Vec<u8>, TooLong>>> {
	let mut line = Vec::new();
	let mut too_long = false;
	loop {
		let buf = match input.fill_buf() {
			Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
			buf => buf?,
		};
		if buf.is_empty() {
			// The input ended. A line without its newline was cut short, so it's not acted on.
			return Ok(None);
		}
		let end = buf.iter().position(|b| *b == b'\n');
		let part = &buf[..end.unwrap_or(buf.len())];
		too_long |= line.len() + part.len() > MAX_LINE;
		if !too_long {
			line.extend_from_slice(part);
		}
		let used = part.len() + end.is_some() as usize;
		input.consume(used);
		if end.is_some() {
			return Ok(Some(if too_long { Err(TooLong) } else { Ok(line) }));
		}
	}
}

fn error(id: Value, code: i64, message: &str) -> Value {
	json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// The reply to `line`, or none to a notification.
fn answer(line: &[u8], tools: &mut impl Tools) -> Option<Value> {
	let Ok(mut message) = serde_json::from_slice::<Value>(line) else {
		return Some(error(Value::Null, PARSE_ERROR, "not JSON"));
	};
	let id = match message.get("id") {
		None => None,
		Some(id @ (Value::String(_) | Value::Number(_))) => Some(id.clone()),
		Some(_) => return Some(error(Value::Null, INVALID_REQUEST, "an id is a string or a number")),
	};
	if message.get("jsonrpc") != Some(&json!("2.0")) {
		return Some(error(id.unwrap_or(Value::Null), INVALID_REQUEST, "not a JSON-RPC 2.0 message"));
	}
	let Some(method) = message.get("method").and_then(Value::as_str).map(str::to_string) else {
		// The server sends no requests, so a response answers nothing.
		let response = message.get("result").is_some() || message.get("error").is_some();
		return (!response).then(|| error(id.unwrap_or(Value::Null), INVALID_REQUEST, "no method"));
	};
	// Notifications need no reply, and none the server knows of needs anything done.
	let id = id?;
	let mut params = message.get_mut("params").map_or(Value::Null, Value::take);
	let result = match method.as_str() {
		"initialize" => {
			let asked = params.get("protocolVersion").and_then(Value::as_str);
			let version = VERSIONS.into_iter().find(|v| Some(*v) == asked).unwrap_or(VERSIONS[0]);
			json!({
				"protocolVersion": version,
				"capabilities": { "tools": {} },
				"serverInfo": { "name": "witness-mcp", "version": env!("CARGO_PKG_VERSION") },
				"instructions": tools.instructions(),
			})
		},
		"ping" => json!({}),
		"tools/list" => json!({ "tools": tools.list() }),
		"tools/call" => {
			let Some(name) = params.get("name").and_then(Value::as_str).map(str::to_string) else {
				return Some(error(id, INVALID_PARAMS, "a tool call names a tool"));
			};
			let arguments = match params.get_mut("arguments").map(Value::take) {
				None | Some(Value::Null) => json!({}),
				Some(arguments @ Value::Object(_)) => arguments,
				Some(_) => return Some(error(id, INVALID_PARAMS, "a tool's arguments are an object")),
			};
			match tools.call(&name, arguments) {
				Some(result) => tool_result(result),
				None => return Some(error(id, INVALID_PARAMS, "no such tool")),
			}
		},
		_ => return Some(error(id, METHOD_NOT_FOUND, "no such method")),
	};
	Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// A tool's result, as text for clients that show only that, and as it is.
fn tool_result(result: Result<Value, Value>) -> Value {
	let (value, is_error) = match result {
		Ok(value) => (value, false),
		Err(value) => (value, true),
	};
	json!({ "content": [{ "type": "text", "text": value.to_string() }], "structuredContent": value, "isError": is_error })
}

#[cfg(test)]
mod tests {
	use super::*;

	struct Echo;

	impl Tools for Echo {
		fn instructions(&self) -> String {
			"echo".into()
		}
		fn list(&self) -> Vec<Value> {
			vec![json!({ "name": "echo" })]
		}
		fn call(&mut self, name: &str, arguments: Value) -> Option<Result<Value, Value>> {
			match name {
				"echo" => Some(Ok(arguments)),
				"fail" => Some(Err(json!({ "error": "failed" }))),
				_ => None,
			}
		}
	}

	fn replies(input: &[u8]) -> Vec<Value> {
		let mut out = Vec::new();
		serve(input, &mut out, &mut Echo).unwrap();
		out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect()
	}

	fn reply(message: Value) -> Value {
		let [reply] = <[Value; 1]>::try_from(replies(format!("{message}\n").as_bytes())).unwrap();
		reply
	}

	#[test]
	fn initialize_agrees_on_a_version() {
		let ask = |version: &str| {
			reply(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": version } }))
				["result"]["protocolVersion"].clone()
		};
		assert_eq!(ask("2024-11-05"), "2024-11-05");
		assert_eq!(ask("1999-01-01"), VERSIONS[0]);
	}

	#[test]
	fn calls_tools() {
		let call = |name: &str| {
			reply(json!({ "jsonrpc": "2.0", "id": "a", "method": "tools/call", "params": { "name": name, "arguments": { "x": 1 } } }))
		};
		let ok = call("echo");
		assert_eq!(ok["id"], "a");
		assert_eq!(ok["result"]["structuredContent"], json!({ "x": 1 }));
		assert_eq!(ok["result"]["content"][0]["text"], r#"{"x":1}"#);
		assert_eq!(ok["result"]["isError"], false);
		assert_eq!(call("fail")["result"]["isError"], true);
		assert_eq!(call("none")["error"]["code"], INVALID_PARAMS);
	}

	#[test]
	fn answers_malformed_messages_and_carries_on() {
		let input = [
			"{",
			"[]",
			"\u{0}",
			r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
			r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
			r#"{"jsonrpc":"2.0","id":2}"#,
			r#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#,
			r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":[]}}"#,
			r#"{"jsonrpc":"2.0","id":5,"method":"tools/call"}"#,
			"",
			r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
			r#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
			r#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#,
		]
		.join("\n") + "\n";
		let codes: Vec<_> = replies(input.as_bytes()).iter().map(|r| r["error"]["code"].as_i64()).collect();
		let (p, r, m, a) = (Some(PARSE_ERROR), Some(INVALID_REQUEST), Some(METHOD_NOT_FOUND), Some(INVALID_PARAMS));
		assert_eq!(codes, [p, r, p, r, r, r, m, a, a, None]);
	}

	#[test]
	fn skips_an_endless_line() {
		let mut input = vec![b'a'; MAX_LINE + 1];
		input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
		let replies = replies(&input);
		assert_eq!(replies[0]["error"]["code"], INVALID_REQUEST);
		assert_eq!(replies[1]["result"], json!({}));
	}

	#[test]
	fn nesting_too_deep_is_an_error() {
		let input = "[".repeat(100_000) + "\n";
		assert_eq!(replies(input.as_bytes())[0]["error"]["code"], PARSE_ERROR);
	}
}
