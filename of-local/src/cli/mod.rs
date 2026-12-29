//! Command implementations and shared support for the `of` CLI.
//!
//! The binary entry point keeps argument dispatch; command groups live here so
//! `of.rs` does not accumulate unrelated resource clients and formatters.

pub mod analytics;
pub mod apps;
pub mod args;
pub mod browser_login;
pub mod build_context;
pub mod cell_ops;
pub mod check;
pub mod container_build_env;
pub mod container_builds;
pub mod containers;
pub mod control_auth;
pub mod d1;
pub mod d1_data;
pub mod deploy;
pub mod do_export;
pub mod durable_objects;
pub mod features;
pub mod flagship;
pub mod host;
pub mod hyperdrive;
pub mod init;
pub mod k2;
pub mod kv;
pub mod local;
pub mod login;
pub mod output;
pub mod pg;
pub mod plane;
pub mod plane_token;
pub mod queues;
pub mod r2;
pub mod secret;
pub mod secrets_store;
mod storage_input;
pub mod vectorize;
pub mod wfop;
pub mod worker_lifecycle;
pub mod workers;
pub mod workflows;
