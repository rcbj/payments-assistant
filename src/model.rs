// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The language model. It decides which tool to call and what to say, and
//! nothing about what is allowed: that is Iya-STS's and the person's. It is
//! asked through chat completions, which gateways offer the models behind them
//! in.

use http::{HeaderMap, HeaderValue, Method, header};
use serde_json::{Map, Value, json};

use crate::config::{Failure, ModelAccess, ModelConfig, secret};
use crate::mcp::Tool;
use crate::outbound::{LARGEST_ANSWER, SendError, Sender, body};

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

/// What was said so far, as the API writes it. It only grows.
#[derive(Clone, Default)]
pub struct Conversation(Vec<Value>);

pub struct Model {
    url: String,
    name: String,
    system: String,
    access: Option<ModelAccess>,
    key: Option<HeaderValue>,
}

impl Model {
    pub fn new(config: &ModelConfig, system: String) -> Result<Self, Failure> {
        let key = match &config.key_file {
            Some(file) => {
                let mut value = HeaderValue::from_str(&format!("Bearer {}", secret(file)?))?;
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };
        let url = format!("{}/chat/completions", config.url.trim_end_matches('/'));
        Ok(Self { url, name: config.name.clone(), system, access: config.access.clone(), key })
    }

    /// One turn. What the model said is in the conversation afterwards.
    pub async fn think(&self, sender: &Sender, talk: &mut Conversation, tools: &[Tool]) -> Result<Turn, ModelError> {
        let said = &mut talk.0;
        let mut messages = vec![json!({ "role": "system", "content": self.system })];
        messages.extend(said.iter().cloned());
        let mut asked = json!({ "model": self.name, "messages": messages });
        if !tools.is_empty() {
            let offered = tools.iter().map(|tool| {
                let function = json!({ "name": tool.name, "description": tool.description, "parameters": tool.schema });
                json!({ "type": "function", "function": function })
            });
            asked["tools"] = offered.collect();
        }
        let answer = self.post(sender, &asked.to_string()).await?;
        let status = answer.status();
        let bytes = body(answer, LARGEST_ANSWER).await?;
        if !status.is_success() {
            return Err(ModelError::Said(format!("the model answered {}", status.as_u16())));
        }
        let answer: Value =
            serde_json::from_slice(&bytes).map_err(|_| ModelError::Said("the model's answer is not JSON".into()))?;
        let choice = &answer["choices"][0];
        if !choice["message"].is_object() {
            return Err(ModelError::Said("the model's answer has no message".into()));
        }
        // Cut off, a call can be incomplete and still look like one.
        if matches!(choice["finish_reason"].as_str(), Some("length" | "content_filter")) {
            return Err(ModelError::Said("the model's answer was cut off".into()));
        }
        let turn = read(&choice["message"]);
        said.push(choice["message"].clone());
        Ok(turn)
    }

    async fn post(&self, sender: &Sender, text: &str) -> Result<reqwest::Response, SendError> {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(access) = &self.access {
            return sender.send(Method::POST, &self.url, &access.door, &access.scope, None, &headers, Some(text)).await;
        }
        if let Some(key) = &self.key {
            headers.insert(header::AUTHORIZATION, key.clone());
        }
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        sender
            .http
            .post(&self.url)
            .headers(headers)
            .body(text.to_string())
            .send()
            .await
            .map_err(|err| SendError::Lost { sent: !err.is_connect(), message: "the model does not answer".into() })
    }
}

fn read(message: &Value) -> Turn {
    let calls = message["tool_calls"].as_array().into_iter().flatten().map(|call| {
        let said = &call["function"]["arguments"];
        // An empty text is a call without arguments, in some servers' words.
        let arguments = match said.as_str().map(str::trim) {
            Some("") => Ok(Default::default()),
            Some(text) => {
                serde_json::from_str(text).map_err(|err| format!("The arguments are not JSON: {err}")).and_then(object)
            }
            None => object(said.clone()),
        };
        Call {
            id: call["id"].as_str().unwrap_or_default().into(),
            tool: call["function"]["name"].as_str().unwrap_or_default().into(),
            arguments,
        }
    });
    Turn { calls: calls.collect(), text: message["content"].as_str().unwrap_or_default().into() }
}

impl Conversation {
    pub fn person(&mut self, text: &str) {
        self.0.push(json!({ "role": "user", "content": text }));
    }

    /// The results of every call of the last turn, all at once.
    pub fn results(&mut self, told: &[Told]) {
        self.0.extend(told.iter().map(|one| {
            let text = if one.failed { format!("Error: {}", one.text) } else { one.text.clone() };
            json!({ "role": "tool", "tool_call_id": one.id, "content": text })
        }));
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The arguments of a call, which have to be an object.
fn object(value: Value) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("The arguments are not a JSON object.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_read_and_a_broken_one_is_said_to_be() {
        let turn = read(&json!({ "content": null, "tool_calls": [
            { "id": "1", "function": { "name": "pay", "arguments": "{\"amount\":\"100.00\"}" } },
            { "id": "2", "function": { "name": "pay", "arguments": "{\"amount\":" } },
            { "id": "3", "function": { "name": "read", "arguments": "" } },
            { "id": "4", "function": { "name": "read", "arguments": "[1]" } } ] }));
        assert_eq!(turn.text, "");
        assert_eq!(turn.calls[0].arguments.as_ref().unwrap()["amount"], "100.00");
        assert!(turn.calls[1].arguments.is_err());
        assert!(turn.calls[2].arguments.as_ref().unwrap().is_empty());
        assert!(turn.calls[3].arguments.is_err());
    }
}
