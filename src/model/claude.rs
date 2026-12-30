// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Claude, over its Messages API.

use std::path::Path;

use anthropic::Client;
use anthropic::types::messages::{
    CacheControl, ContentBlock, EffortLevel, MessageCreateParams, MessageParam, OutputConfig, StopReason,
    ToolInputSchema, ToolResultBlockParam,
};

use super::{Call, ModelError, Told, Turn, object};
use crate::config::{Failure, secret};
use crate::mcp::Tool;

const MAX_TOKENS: i64 = 16_000;

pub struct Claude {
    client: Client,
    name: String,
}

impl Claude {
    pub fn new(name: &str, key_file: &Path, url: Option<&str>) -> Result<Self, Failure> {
        let mut builder = Client::builder().api_key(secret(key_file)?);
        if let Some(url) = url {
            builder = builder.base_url(url);
        }
        Ok(Self { client: builder.build()?, name: name.into() })
    }

    pub async fn think(&self, system: &str, said: &mut Vec<MessageParam>, tools: &[Tool]) -> Result<Turn, ModelError> {
        let mut asked = MessageCreateParams::new(self.name.as_str(), said.clone(), MAX_TOKENS)
            .system(system)
            .cache_control(CacheControl::ephemeral())
            .output_config(OutputConfig::new().effort(EffortLevel::Medium));
        for tool in tools {
            let schema = ToolInputSchema::try_from(tool.schema.clone())
                .map_err(|err| ModelError::Said(format!("the tool {} cannot be offered: {err}", tool.name)))?;
            asked = asked.add_tool(
                anthropic::types::messages::Tool::new(tool.name.as_str(), schema)
                    .description(tool.description.as_str()),
            );
        }
        let mut reply =
            self.client.messages().create(&asked).await.map_err(|err| ModelError::Said(format!("Claude: {err}")))?;
        reply.content.retain(|block| !matches!(block, ContentBlock::Text(text) if text.text.is_empty()));
        // At any other stop a call can be incomplete, and none is made.
        match &reply.stop_reason {
            Some(StopReason::ToolUse | StopReason::EndTurn) => {}
            Some(StopReason::Refusal) => return Err(ModelError::Said("the model declined this request".into())),
            other => return Err(ModelError::Said(format!("the model stopped early ({other:?})"))),
        }
        let calls = reply.tool_uses().map(|call| Call {
            id: call.id.to_string(),
            tool: call.name.to_string(),
            arguments: serde_json::to_value(&call.input).map_err(|err| err.to_string()).and_then(object),
        });
        let turn = Turn { calls: calls.collect::<Vec<Call>>(), text: reply.text().to_string() };
        if !reply.content.is_empty() {
            said.push(reply.into());
        }
        Ok(turn)
    }
}

pub fn person(said: &mut Vec<MessageParam>, text: &str) {
    said.push(MessageParam::user(text));
}

pub fn results(said: &mut Vec<MessageParam>, told: &[Told]) {
    let blocks: Vec<_> = told
        .iter()
        .map(|one| ToolResultBlockParam::new(one.id.as_str()).content(one.text.as_str()).is_error(one.failed))
        .collect();
    said.push(MessageParam::user(blocks));
}
