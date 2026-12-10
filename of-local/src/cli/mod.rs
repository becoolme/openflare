//! Command implementations and shared support for the `of` CLI.
//!
//! The binary entry point keeps argument dispatch; command groups live here so
//! `of.rs` does not accumulate unrelated resource clients and formatters.

pub mod args;
pub mod hyperdrive;
pub mod k2;
pub mod output;
pub mod pg;
pub mod secrets_store;
pub mod plane;
pub mod vectorize;
