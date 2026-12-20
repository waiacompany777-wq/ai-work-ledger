#![forbid(unsafe_code)]
//! Disposable recovery lab. Only synthetic images and immutable, independently
//! retained expectations. Never point an experiment at a live ledger.
mod disk;
mod plan;
mod transaction;
pub use disk::checkpoint::{Checkpoint, Replay};
pub use plan::{Pin, Plan};
pub use transaction::{Lab, Outcome};
#[cfg(test)]
mod tests;
#[cfg(test)]
fn mark(name: &str) -> anyhow::Result<()> {
    tests::hit(name)
}
#[cfg(not(test))]
fn mark(_: &str) -> anyhow::Result<()> {
    Ok(())
}
