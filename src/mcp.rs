// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The MCP client: `rmcp`, the protocol's own Rust SDK, over this crate's
//! requests.
//!
//! `rmcp` speaks the protocol (its versions, sessions, streams and "input
//! required" answers). It is given its own HTTP client here for two reasons:
//!
//! * a DPoP proof is good for one request, and `rmcp` sets one header value
//!   for a whole connection;
//! * a gateway says "this needs an approval" in the body of a 403, which
//!   `rmcp`'s own client does not hand on.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use futures::stream::BoxStream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use oidc_caep_risc::{Access, Demand};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, ClientJsonRpcMessage, ClientRequest,
    ErrorCode, ErrorData, Implementation, JsonObject, ProtocolVersion, RequestId, ServerJsonRpcMessage,
};
use rmcp::service::{ClientLifecycleMode, ClientServiceExt, RoleClient, RunningService, ServiceError};
use rmcp::transport::streamable_http_client::{
    SseError, StreamableHttpClient, StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
    StreamableHttpError, StreamableHttpPostResponse,
};
use serde_json::{Value, json};
use sse_stream::{Sse, SseStream};

use crate::authority::Trouble;
use crate::config::{McpVersion, ServiceConfig};
use crate::outbound::{LARGEST_ANSWER, SendError, Sender, body};

const EVENT_STREAM: &str = "text/event-stream";
const SESSION_ID: &str = "mcp-session-id";
/// The most of a refusal that is read.
const LARGEST_REFUSAL: usize = 64 * 1024;
/// Opening a connection, and listing its tools.
const OPENING: Duration = Duration::from_secs(45);

pub const NOT_APPROVED: &str = "It was not approved.";

/// A tool as the model is offered it.
#[derive(Clone, Debug, PartialEq)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub schema: Value,
}

/// How one call ended.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Done(Value),
    /// The tool ran into something, or somebody on the way said no.
    Refused(String),
    /// It cannot be done before the demand is met.
    Demanded(Demand),
    /// It may have been done and may not. Nothing came back that says.
    Unknown(String),
    /// There was no token for it.
    Trouble(Trouble),
}

/// What happened to the last request, which `rmcp`'s errors do not say.
#[derive(Default)]
struct Last {
    trouble: Option<Trouble>,
    /// Lost, or answered 5xx, after the request may have arrived.
    unknown: bool,
}

/// `rmcp`'s HTTP client for one connection.
#[derive(Clone)]
struct Wire {
    sender: Sender,
    service: Arc<ServiceConfig>,
    /// The token of the one approved call that is about to be made.
    approved: Arc<Mutex<Option<Access>>>,
    last: Arc<Mutex<Last>>,
}

type WireError = StreamableHttpError<SendError>;

impl Wire {
    async fn send(
        &self,
        method: Method,
        uri: &str,
        message: Option<&ClientJsonRpcMessage>,
        session: Option<&str>,
        headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<reqwest::Response, WireError> {
        let mut out: HeaderMap = headers.into_iter().collect();
        out.insert(header::ACCEPT, HeaderValue::from_static("application/json, text/event-stream"));
        if let Some(session) = session {
            out.insert(
                SESSION_ID,
                HeaderValue::from_str(session)
                    .map_err(|_| WireError::UnexpectedServerResponse("the session id cannot be sent".into()))?,
            );
        }
        // One call has the scope of its tool, and all else that of the list.
        let tool = message.and_then(|message| match message {
            ClientJsonRpcMessage::Request(request) => match &request.request {
                ClientRequest::CallToolRequest(call) => Some(call.params.name.to_string()),
                _ => None,
            },
            _ => None,
        });
        let approved = tool.as_ref().and_then(|_| self.approved.lock().unwrap().take());
        let known = tool
            .as_deref()
            .and_then(|name| name.strip_prefix(&self.service.tool_prefix))
            .and_then(|name| self.service.tools.get(name));
        let scope =
            known.map_or_else(|| self.service.list_scope.clone(), |tool| tool.first_scope(&self.service.list_scope));
        let body = message.map(serde_json::to_string).transpose()?;
        let answer =
            self.sender.send(method, uri, &self.service.door, &scope, approved.as_ref(), &out, body.as_deref()).await;
        let mut last = self.last.lock().unwrap();
        *last = Last::default();
        match &answer {
            Ok(answer) => last.unknown = answer.status().is_server_error(),
            Err(SendError::Trouble(trouble)) => last.trouble = Some(trouble.clone()),
            Err(SendError::Lost { sent, .. }) => last.unknown = *sent,
        }
        answer.map_err(WireError::Client)
    }

    fn lost(&self, err: SendError) -> WireError {
        self.last.lock().unwrap().unknown = true;
        WireError::Client(err)
    }
}

impl StreamableHttpClient for Wire {
    type Error = SendError;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        _auth: Option<String>,
        headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, WireError> {
        let answer = self.send(Method::POST, &uri, Some(&message), session_id.as_deref(), headers).await?;
        let status = answer.status();
        let id = match &message {
            ClientJsonRpcMessage::Request(request) => Some(request.id.clone()),
            _ => None,
        };
        if matches!(status, StatusCode::ACCEPTED | StatusCode::NO_CONTENT) || (status.is_success() && id.is_none()) {
            return Ok(StreamableHttpPostResponse::Accepted);
        }
        if status == StatusCode::NOT_FOUND && session_id.is_some() {
            return Err(WireError::SessionExpired);
        }
        let header = |name: &str| answer.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_string);
        let session = header(SESSION_ID);
        if !status.is_success() {
            let text = body(answer, LARGEST_REFUSAL).await.map_err(|err| self.lost(err))?;
            // A refusal, which has no token in it.
            tracing::debug!(%status, body = %String::from_utf8_lossy(&text), "the gateway refused");
            let refusal = refusal(status, &text, id);
            return Ok(StreamableHttpPostResponse::Json(refusal, session));
        }
        let kind = header("content-type").unwrap_or_default();
        if kind.split(';').next().is_some_and(|kind| kind.trim().eq_ignore_ascii_case(EVENT_STREAM)) {
            return Ok(StreamableHttpPostResponse::Sse(events(answer), session));
        }
        let bytes = body(answer, LARGEST_ANSWER).await.map_err(|err| self.lost(err))?;
        // An answer nobody can read says nothing of what was done.
        self.last.lock().unwrap().unknown = true;
        let message = serde_json::from_slice::<ServerJsonRpcMessage>(&bytes)?;
        self.last.lock().unwrap().unknown = false;
        Ok(StreamableHttpPostResponse::Json(message, session))
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        _auth: Option<String>,
        headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), WireError> {
        self.send(Method::DELETE, &uri, None, Some(&session_id), headers).await.map(drop)
    }

    /// The stream of what a server says unasked. The assistant acts on none of
    /// it.
    async fn get_stream(
        &self,
        _uri: Arc<str>,
        _session: Option<Arc<str>>,
        _last: Option<String>,
        _auth: Option<String>,
        _headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, WireError> {
        Err(WireError::ServerDoesNotSupportSse)
    }
}

/// An answer that is no success, as the JSON-RPC error its body is or, where
/// it is none, as one that has the body in it.
fn refusal(status: StatusCode, text: &[u8], id: Option<RequestId>) -> ServerJsonRpcMessage {
    let said: Value = serde_json::from_slice(text).unwrap_or(Value::Null);
    let error = &said["error"];
    let data = match (error["message"].as_str(), error["code"].as_i64()) {
        (Some(message), Some(code)) => {
            let code = ErrorCode(i32::try_from(code).unwrap_or(ErrorCode::INTERNAL_ERROR.0));
            ErrorData::new(code, message.to_string(), error.get("data").cloned())
        }
        // Not JSON-RPC's own "method not found", though a server of an earlier
        // MCP version may well answer its first question so. That is what
        // `rmcp` then takes it for.
        _ => ErrorData::new(
            ErrorCode(-32000),
            format!("The gateway answered {}.", status.as_u16()),
            said.is_object().then_some(said),
        ),
    };
    ServerJsonRpcMessage::Error(rmcp::model::JsonRpcError { jsonrpc: Default::default(), id, error: data })
}

/// A stream of events, ended where it grows past what any answer may be.
fn events(answer: reqwest::Response) -> BoxStream<'static, Result<Sse, SseError>> {
    let mut read = 0;
    let parts = answer.bytes_stream().map(move |part| {
        let part = part.map_err(std::io::Error::other)?;
        read += part.len();
        if read > LARGEST_ANSWER {
            return Err(std::io::Error::other("the answer is too large"));
        }
        Ok(part)
    });
    SseStream::from_bytes_stream(parts).boxed()
}

/// One connection to one service through its gateway, for one person.
pub struct Connection {
    running: RunningService<RoleClient, ClientConfig>,
    wire: Wire,
    tools: Vec<Tool>,
}

impl Connection {
    /// Opens it and lists the tools the configuration names.
    pub async fn open(sender: Sender, service: &ServiceConfig, name: &str) -> Result<Self, Trouble> {
        let wire = Wire { sender, service: Arc::new(service.clone()), approved: Arc::default(), last: Arc::default() };
        let opened = tokio::time::timeout(OPENING, Self::start(&wire, name)).await;
        let trouble = wire.last.lock().unwrap().trouble.take();
        match opened {
            Ok(Ok(open)) => Ok(open),
            Ok(Err(message)) => Err(trouble.unwrap_or(Trouble::Broken(message))),
            Err(_) => Err(Trouble::Broken("the gateway took too long".into())),
        }
    }

    async fn start(wire: &Wire, name: &str) -> Result<Self, String> {
        let (version, lifecycle) = match wire.service.mcp {
            McpVersion::Auto => (
                ProtocolVersion::V_2025_11_25,
                ClientLifecycleMode::Auto {
                    preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                    legacy_version: Some(ProtocolVersion::V_2025_11_25),
                },
            ),
            McpVersion::V20260728 => (
                ProtocolVersion::V_2026_07_28,
                ClientLifecycleMode::Discover { preferred_versions: vec![ProtocolVersion::V_2026_07_28] },
            ),
            McpVersion::V20251125 => (ProtocolVersion::V_2025_11_25, ClientLifecycleMode::Initialize),
            McpVersion::V20250618 => (ProtocolVersion::V_2025_06_18, ClientLifecycleMode::Initialize),
        };
        let info = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new(name.to_string(), env!("CARGO_PKG_VERSION")),
        )
        .with_protocol_version(version);
        let transport = StreamableHttpClientTransport::with_client(
            wire.clone(),
            StreamableHttpClientTransportConfig::with_uri(wire.service.url.as_str()),
        );
        let running = info.serve_with_lifecycle(transport, lifecycle).await.map_err(|err| format!("{err:?}"))?;
        let listed = running.peer().list_all_tools().await.map_err(|err| err.to_string())?;
        let mut tools: Vec<Tool> = Vec::new();
        for tool in listed {
            let own =
                tool.name.strip_prefix(&wire.service.tool_prefix).filter(|own| wire.service.tools.contains_key(*own));
            if let Some(own) = own.filter(|own| tools.iter().all(|known| known.name != *own)) {
                tools.push(Tool {
                    name: own.to_string(),
                    description: tool.description.as_deref().unwrap_or_default().to_string(),
                    schema: Value::Object(tool.input_schema.as_ref().clone()),
                });
            }
        }
        // The same tools in the same order, whatever order they came in.
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self { running, wire: wire.clone(), tools })
    }

    pub fn service(&self) -> &ServiceConfig {
        &self.wire.service
    }

    pub fn tools(&self) -> &[Tool] {
        &self.tools
    }

    /// The MCP version they agreed on.
    pub fn version(&self) -> String {
        self.running.peer().peer_info().map(|info| info.protocol_version.to_string()).unwrap_or_default()
    }

    /// Makes one call, once. `approved` is the token of a person's approval of
    /// it, and `state` what the gateway gave to say with the same call again.
    /// `&mut`, so that the token cannot go to another call.
    pub async fn call(
        &mut self,
        tool: &str,
        arguments: &JsonObject,
        approved: Option<Access>,
        state: Option<String>,
    ) -> Outcome {
        *self.wire.approved.lock().unwrap() = approved;
        *self.wire.last.lock().unwrap() = Last::default();
        let mut asked = CallToolRequestParams::new(format!("{}{tool}", self.wire.service.tool_prefix))
            .with_arguments(arguments.clone());
        asked.request_state = state;
        let answered = self.running.peer().call_tool_once(asked).await;
        self.wire.approved.lock().unwrap().take();
        let last = std::mem::take(&mut *self.wire.last.lock().unwrap());
        if let Some(trouble) = last.trouble {
            return Outcome::Trouble(trouble);
        }
        match answered {
            Ok(CallToolResponse::Complete(result)) => finished(json!({ "result": result })),
            Ok(CallToolResponse::InputRequired(result)) => finished(json!({ "result": result })),
            Ok(_) => Outcome::Unknown("The answer was of a kind the assistant does not follow.".into()),
            Err(ServiceError::McpError(err)) if !last.unknown => finished(json!({ "error": err })),
            Err(ServiceError::McpError(err)) => Outcome::Unknown(err.message.to_string()),
            Err(err) if last.unknown => Outcome::Unknown(err.to_string()),
            // A session that ended, or a stream cut in the middle of the
            // answer. Only what is known not to have been sent is a refusal.
            Err(ServiceError::TransportSend(err)) => Outcome::Refused(err.to_string()),
            Err(err) => Outcome::Unknown(err.to_string()),
        }
    }

    pub async fn close(mut self) {
        let _ = self.running.close_with_timeout(Duration::from_secs(5)).await;
    }
}

/// Reads the answer of a call, as the JSON-RPC message it was.
fn finished(answer: Value) -> Outcome {
    if let Some(demand) = Demand::read(&answer) {
        return Outcome::Demanded(demand);
    }
    if let Some(error) = answer.get("error") {
        let reason = error["data"].get("reason").or_else(|| error["data"].get("error")).and_then(Value::as_str);
        // Iya-STS's word for a no to a call that waited at the gateway.
        if reason == Some("not_approved") {
            return Outcome::Refused(NOT_APPROVED.into());
        }
        let message = error["message"].as_str().unwrap_or("The call was refused.");
        return Outcome::Refused(reason.map_or(message.to_string(), |reason| format!("{message} ({reason})")));
    }
    let result = &answer["result"];
    if result["resultType"] == json!("input_required") {
        return Outcome::Refused("The tool asks for something the assistant has no answer to.".into());
    }
    let parts = result["content"].as_array().into_iter().flatten().filter_map(|part| part["text"].as_str());
    let text = parts.collect::<Vec<_>>().join("\n");
    if result["isError"] == json!(true) {
        return Outcome::Refused(if text.is_empty() { "The tool failed.".into() } else { text });
    }
    match result.get("structuredContent").filter(|value| !value.is_null()) {
        Some(value) => Outcome::Done(value.clone()),
        None => Outcome::Done(serde_json::from_str(&text).unwrap_or(Value::String(text))),
    }
}
