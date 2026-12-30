// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An assistant that works for the person who signed in to it: a model decides
//! which tools to call, an MCP gateway stands in front of the tools, and
//! Iya-STS says what the assistant may do for that person.
//!
//! * `config` is what one installation says: its gateway, tools and model.
//! * `authority` is who gives the tokens. `oidc-caep-risc` does all of it.
//! * `outbound` sends a request with such a token and the proof of its key.
//! * `mcp` is the MCP client, `rmcp` over `outbound`.
//! * `model` asks a language model what to do next.
//! * `assistant` answers one message, approvals included.
//! * `web` is the page, and `session` what is kept of a person's visit.

pub mod assistant;
pub mod authority;
pub mod config;
pub mod mcp;
pub mod model;
pub mod outbound;
pub mod session;
pub mod web;
