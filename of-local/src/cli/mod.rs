//! Command implementations and shared support for the `of` CLI.
//!
//! The binary entry point keeps argument dispatch; command groups live here so
//! `of.rs` does not accumulate unrelated resource clients and formatters.

pub mod apps;
pub mod args;
pub mod build_context;
pub mod container_builds;
pub mod do_export;
pub mod durable_objects;
pub mod hyperdrive;
pub mod k2;
pub mod output;
pub mod pg;
pub mod plane;
pub mod secrets_store;
pub mod vectorize;
pub mod wfop;
pub mod worker_lifecycle;
pub mod workflows;
