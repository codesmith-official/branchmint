#![forbid(unsafe_code)]
//! Native implementation under migration. The JS reference remains authoritative
//! until the parity gates documented in docs/RUST-MIGRATION.md pass.
pub mod approval;
pub mod auto_delivery;
pub mod cli;
pub mod compatibility;
pub mod delivery;
pub mod history;
pub mod ignore;
pub mod impact;
pub mod mcp;
pub mod notification_settings;
pub mod npm;
pub mod outbox;
mod pnpm;
pub mod portal;
mod portal_picker;
pub mod project;
pub mod provider;
pub mod registry;
pub mod repository;
pub mod resolution;
pub mod scan;
pub mod scheduler;
pub mod setup;
pub mod snapshot;
pub mod startup;
pub mod state;
pub mod transaction;
pub mod vault;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
