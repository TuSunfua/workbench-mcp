//! workbench-mcp: a secure, token-efficient remote MCP server that lets AI
//! agents work on code on your own machine, behind Cloudflare Tunnel.

#[cfg(not(target_os = "linux"))]
compile_error!(
    "workbench-mcp currently supports Linux only (process groups, O_NOFOLLOW, systemd)."
);

pub mod admin;
pub mod audit;
pub mod config;
pub mod mcp;
pub mod memory;
pub mod oauth;
pub mod policy;
pub mod ratelimit;
pub mod server;
pub mod tools;
pub mod ui;
pub mod util;
pub mod workspace;
