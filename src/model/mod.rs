// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The language model. It decides which tool to call and what to say, and
//! nothing about what is allowed: that is Iya-STS's and the person's.

mod chat;
mod claude;

use serde_json::{Map, Value};

use crate::config::{Failure, ModelConfig};
use crate::mcp::Tool;
use crate::outbound::{SendError, Sender};

/// A call the model wants made.
#[derive(Clone, Debug, PartialEq)]
pub struct Call {
    pub id: String,
    pub tool: String,
    /// `Err`: what it wrote is no JSON object. The words are for the model.
    pub arguments: Result<Map<String, Value>, String>,
}

/// What a call came to, for the model.
#[derive(Clone, Debug, PartialEq)]
pub struct Told {
    pub id: String,
    pub text: String,
    pub failed: bool,
}

/// What the model said in one turn. With no calls, that is the answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Turn {
    pub text: String,
    pub calls: Vec<Call>,
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error(transparent)]
    Send(#[from] SendError),
    #[error("{0}")]
    Said(String),
}

/// What was said so far, as the model's own API writes it. It only grows: a
/// model's reasoning is tied to what came before it.
#[derive(Clone)]
pub enum Conversation {
    Chat(Vec<Value>),
    Claude(Vec<anthropic::types::messages::MessageParam>),
}

pub struct Model {
    which: Which,
    system: String,
}

enum Which {
    Chat(chat::Chat),
    Claude(claude::Claude),
}

impl Model {
    pub fn new(config: &ModelConfig, system: String) -> Result<Self, Failure> {
        let which = match config {
            ModelConfig::Claude { name, key_file, url } => {
                Which::Claude(claude::Claude::new(name, key_file, url.as_deref())?)
            }
            ModelConfig::ChatCompletions { url, name, access, key_file } => {
                Which::Chat(chat::Chat::new(url, name, access.clone(), key_file.as_deref())?)
            }
        };
        Ok(Self { which, system })
    }

    pub fn conversation(&self) -> Conversation {
        match self.which {
            Which::Chat(_) => Conversation::Chat(Vec::new()),
            Which::Claude(_) => Conversation::Claude(Vec::new()),
        }
    }

    /// One turn. What the model said is in the conversation afterwards.
    pub async fn think(&self, sender: &Sender, talk: &mut Conversation, tools: &[Tool]) -> Result<Turn, ModelError> {
        match (&self.which, talk) {
            (Which::Chat(chat), Conversation::Chat(said)) => chat.think(sender, &self.system, said, tools).await,
            (Which::Claude(claude), Conversation::Claude(said)) => claude.think(&self.system, said, tools).await,
            _ => Err(ModelError::Said("this conversation was with another model".into())),
        }
    }
}

impl Conversation {
    pub fn person(&mut self, text: &str) {
        match self {
            Conversation::Chat(said) => chat::person(said, text),
            Conversation::Claude(said) => claude::person(said, text),
        }
    }

    /// The results of every call of the last turn, all at once.
    pub fn results(&mut self, told: &[Told]) {
        match self {
            Conversation::Chat(said) => chat::results(said, told),
            Conversation::Claude(said) => claude::results(said, told),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            Conversation::Chat(said) => said.len(),
            Conversation::Claude(said) => said.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The arguments of a call, which have to be an object.
fn object(value: Value) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("The arguments are not a JSON object.".into()),
    }
}
