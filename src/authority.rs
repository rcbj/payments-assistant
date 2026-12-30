// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who gives the assistant its tokens. In use it is `oidc-caep-risc`, which
//! does everything there is to do with Iya-STS; the trait is what the tests
//! put something else in the place of.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use oidc_caep_risc::{
    Access, ActingFor, Agent, AgentError, AgentErrorKind, AgentTransaction, Approval, Service, ServiceClient,
};

use crate::config::{AgentClient, Door, Failure, secret};

/// Why the assistant has no token, as what a person can do about it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Trouble {
    #[error("The sign-in has ended.")]
    SignIn,
    /// A person or the policy said no: no delegation, one that ended, a hold,
    /// or a refused approval. The words are for the log.
    #[error("Iya-STS did not allow it.")]
    Denied(String),
    #[error("Nobody answered in time.")]
    Expired,
    #[error("Iya-STS does not answer now.")]
    Unavailable,
    /// Something is set up wrong. The words are for the log.
    #[error("{0}")]
    Broken(String),
}

impl From<AgentError> for Trouble {
    fn from(err: AgentError) -> Self {
        // Iya-STS answers so where the person has no delegation to the agent.
        if err.oauth_error == "invalid_request" {
            return Trouble::Denied(err.message);
        }
        match err.kind {
            AgentErrorKind::SignInRequired => Trouble::SignIn,
            AgentErrorKind::Denied => Trouble::Denied(err.message),
            AgentErrorKind::Expired => Trouble::Expired,
            AgentErrorKind::Unavailable => Trouble::Unavailable,
            _ => Trouble::Broken(err.message),
        }
    }
}

/// Where one approval stands.
pub enum Answer {
    /// The token for this one call.
    Approved(Access),
    /// Ask again after this long.
    Waiting(Duration),
}

#[async_trait]
pub trait Authority: Send + Sync {
    /// A token for one place, on the authority of the person of a session.
    async fn access(&self, session: &str, door: &Door, scope: &str) -> Result<Access, Trouble>;
    /// Drops the token kept for it: the place refused it.
    fn forget(&self, session: &str, door: &Door, scope: &str);
    /// Asks the person for one call, or how the question stands.
    async fn approval(
        &self,
        session: &str,
        door: &Door,
        scope: &str,
        transaction: &AgentTransaction,
    ) -> Result<Answer, Trouble>;
    /// The headers of one request: the token, and a new proof of its key.
    fn headers(&self, method: &str, url: &str, access: &Access) -> Result<Vec<(String, String)>, Trouble>;
    /// Reads an answer for a DPoP nonce. True: send it again with new headers.
    fn wants_nonce(&self, url: &str, status: u16, challenge: &str, nonce: &str) -> bool;
}

/// Iya-STS, through the library, with the agent's own client where it has one.
pub struct Library {
    agent: Arc<Agent>,
    client: Option<Arc<ServiceClient>>,
}

impl Library {
    pub fn new(agent: Arc<Agent>, client: Option<&AgentClient>) -> Result<Self, Failure> {
        let client = match client {
            Some(AgentClient { client_id, key_file: Some(file), .. }) => {
                Some(ServiceClient::private_key_jwt(client_id, &secret(file)?, "")?)
            }
            Some(AgentClient { client_id, secret_file: Some(file), .. }) => {
                Some(ServiceClient::secret_basic(client_id, &secret(file)?)?)
            }
            _ => None,
        };
        Ok(Self { agent, client })
    }

    fn service(&self, door: &Door, scope: &str) -> Service {
        Service { client: self.client.clone(), ..Service::at(&door.authorization_server, &door.resource, scope) }
    }
}

#[async_trait]
impl Authority for Library {
    async fn access(&self, session: &str, door: &Door, scope: &str) -> Result<Access, Trouble> {
        let access = self.agent.access_async(ActingFor::Session(session), &self.service(door, scope)).await?;
        tracing::debug!(resource = door.resource, asked = scope, granted = access.scope, "a token");
        Ok(access)
    }

    fn forget(&self, session: &str, door: &Door, scope: &str) {
        self.agent.forget_access(ActingFor::Session(session), &self.service(door, scope));
    }

    async fn approval(
        &self,
        session: &str,
        door: &Door,
        scope: &str,
        transaction: &AgentTransaction,
    ) -> Result<Answer, Trouble> {
        let service = self.service(door, scope);
        Ok(match self.agent.transaction_async(ActingFor::Session(session), &service, transaction).await? {
            Approval::Approved(access) => Answer::Approved(access),
            Approval::Pending { retry_after_sec } => Answer::Waiting(Duration::from_secs(retry_after_sec.max(1))),
        })
    }

    fn headers(&self, method: &str, url: &str, access: &Access) -> Result<Vec<(String, String)>, Trouble> {
        Ok(self.agent.headers(method, url, access)?)
    }

    fn wants_nonce(&self, url: &str, status: u16, challenge: &str, nonce: &str) -> bool {
        self.agent.note_answer(url, status, challenge, nonce)
    }
}
