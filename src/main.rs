// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

use std::path::PathBuf;
use std::sync::Arc;

use oidc_caep_risc::{Agent, AgentOptions, RelyingParty};
use payments_assistant::assistant::Assistant;
use payments_assistant::authority::Library;
use payments_assistant::config::{Config, Failure};
use payments_assistant::web;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Failure> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,rmcp=off".into()))
        .with_writer(std::io::stderr)
        .init();
    let file = PathBuf::from(std::env::args().nth(1).ok_or("usage: payments-assistant <assistant.json>")?);
    let config = Config::load(&file)?;
    let rp = Arc::new(RelyingParty::from_file_async(config.oidc.display().to_string()).await?);
    // It refuses a relying party without DPoP.
    let agent = Arc::new(Agent::new(rp.clone(), AgentOptions::default())?);
    let authority = Library::new(agent, config.agent_client.as_ref())?;
    let listener = tokio::net::TcpListener::bind(&config.listen).await?;
    let assistant = Arc::new(Assistant::new(config, Arc::new(authority))?);
    tracing::info!(listen = assistant.config.listen, address = assistant.config.public_url, "ready");
    axum::serve(listener, web::router(assistant, rp)).with_graceful_shutdown(ended()).await?;
    Ok(())
}

async fn ended() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("a signal handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
