//! VCS-native Merkle-cached CI engine (The Forge) for Dvalin.

pub mod action_cache;
pub mod error;
pub mod graph;
pub mod prune;

pub use error::ForgeError;
