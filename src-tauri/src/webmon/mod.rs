//! Web Traffic & Health Monitoring (Phase 4). Read-only by design: it never changes server configuration,
//! firewall rules, services, permissions, packages, cron or databases. See docs/WEB_MONITOR_*.md.
pub mod aggregate;
pub mod alerts;
pub mod collector;
pub mod config;
pub mod diagnose;
pub mod discover;
pub mod export;
pub mod health;
pub mod history;
pub mod net;
pub mod parse;
pub mod remote;
pub mod tail;
