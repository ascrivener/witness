//! [`Chain`] over a JAM node, through the repository's scripts.

use crate::{
	chain::{Chain, ChainError},
	config::NodeConfig,
};
use std::path::Path;

/// Connect to `node`, whose witness service is `service`, checking its genesis and the service's
/// code hash. `work_dir` is a directory of the server's own for the files the scripts take; it may
/// not exist yet.
pub fn connect(node: &NodeConfig, service: u32, work_dir: &Path) -> Result<Box<dyn Chain>, ChainError> {
	let _ = (node, service, work_dir);
	Err(ChainError::Unusable("the node backend is not built yet".into()))
}
