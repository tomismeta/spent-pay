#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod cli;
pub mod config;
pub mod cursor;
pub mod daemon;
pub mod ip_guard;
pub mod ipc;
pub mod json_strict;
#[allow(unsafe_code)]
pub mod os;
pub mod rail;
pub mod selector;
pub mod service;
pub mod storage;
pub mod traffic;
pub mod traffic_core;
pub mod transport;
pub mod work;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
