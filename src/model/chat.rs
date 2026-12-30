// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Chat completions, the API an MCP gateway offers the models behind it in.

use std::path::Path;

use http::{HeaderMap, HeaderValue, Method, header};
use serde_json::{Value, json};

use super::{Call, ModelError, Told, Turn, object};
use crate::config::{Failure, ModelAccess, secret};
use crate::mcp::Tool;
use crate::outbound::{LARGEST_ANSWER, SendError, Sender, body};

pub struct Chat {
    url: String,
    name: String,
    access: Option<ModelAccess>,
    key: Option<HeaderValue>,
}

impl Chat {
    pub fn new(url: &str, name: &str, access: Option<ModelAccess>, key_file: Option<&Path>) -> Result<Self, Failure> {
        let key = match key_file {
            Some(file) => {
                let mut value = HeaderValue::from_str(&format!("Bearer {}", secret(file)?))?;
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };
        Ok(Self { url: format!("{}/chat/completions", url.trim_end_matches('/')), name: name.into(), access, key })
    }

    pub async fn think(
        &self,
        sender: &Sender,
        system: &str,
        said: &mut Vec<Value>,
        tools: &[Tool],
    ) -> Result<Turn, ModelError> {
        let mut messages = vec![json!({ "role": "system", "content": system })];
        messages.extend(said.iter().cloned());
        let mut asked = json!({ "model": self.name, "messages": messages });
        if !tools.is_empty() {
            asked["tools"] = tools.iter().map(|tool| json!({ "type": "function", "function": { "name": tool.name, "description": tool.description, "parameters": tool.schema } })).collect();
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

pub fn person(said: &mut Vec<Value>, text: &str) {
    said.push(json!({ "role": "user", "content": text }));
}

pub fn results(said: &mut Vec<Value>, told: &[Told]) {
    said.extend(told.iter().map(|one| {
        let text = if one.failed { format!("Error: {}", one.text) } else { one.text.clone() };
        json!({ "role": "tool", "tool_call_id": one.id, "content": text })
    }));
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
