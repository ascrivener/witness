//! An MCP server for witness: an AI agent's way into the market, as an ordinary account, within
//! limits its operator sets. See docs/design/mcp.md for the design, and `main.rs` for the commands.

pub mod approvals;
pub mod artifacts;
pub mod chain;
pub mod config;
pub mod engine;
pub mod error;
pub mod files;
pub mod journal;
pub mod key;
pub mod market;
pub mod node;
pub mod policy;
pub mod rpc;
pub mod rules;
pub mod schema;
pub mod sim;
pub mod tools;
pub mod worker;
