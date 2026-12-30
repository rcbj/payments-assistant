// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What one installation says, from a JSON file. Nothing about payments is in
//! the code: the services, their tools and what needs an approval are here.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

pub type Failure = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// What the page and the MCP servers call it.
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The address people use. https, or http on this machine.
    pub public_url: String,
    /// The sign-in's configuration, for `oidc-caep-risc`.
    pub oidc: PathBuf,
    /// The agent's own client, where that is not the one people sign in with.
    pub agent_client: Option<AgentClient>,
    /// Where a person answers what the assistant asks them.
    pub approvals_url: String,
    /// Where a person says what the assistant may do for them.
    pub delegations_url: String,
    /// Added to what the model is told about its work.
    #[serde(default)]
    pub instructions: String,
    /// Questions the page offers.
    #[serde(default)]
    pub suggestions: Vec<String>,
    /// CA certificates (PEM) trusted for the gateway and the model, beside the
    /// system's.
    pub tls_ca: Option<PathBuf>,
    /// How long one approval is waited for.
    #[serde(default = "default_wait")]
    pub approval_wait_minutes: u64,
    /// How long one tool call may take.
    #[serde(default = "default_call")]
    pub call_timeout_sec: u64,
    pub model: ModelConfig,
    pub services: Vec<ServiceConfig>,
}

/// Iya-STS keeps these two apart where the assistant's tokens come by token
/// exchange: the application a person signs in to, and the agent that asks for
/// the next token. Its credential is a key (PEM or JWK) or a secret.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentClient {
    pub client_id: String,
    pub key_file: Option<PathBuf>,
    pub secret_file: Option<PathBuf>,
}

/// A place that takes a token from Iya-STS, and how it wants it.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Door {
    /// The authorization server that issues its tokens, where that is not the
    /// one the person signs in at. The token then comes by an identity
    /// assertion (ID-JAG), and otherwise by token exchange.
    #[serde(default)]
    pub authorization_server: String,
    /// Whom the token is for (RFC 8707).
    pub resource: String,
    /// The headers that carry the token. One gateway wants it in two.
    #[serde(default = "default_headers")]
    pub token_headers: Vec<String>,
    #[serde(default)]
    pub scheme: Scheme,
    /// Allows http to another machine. The token can then be read on the way.
    #[serde(default)]
    pub allow_http: bool,
}

/// The word before the token. The proof of its key is sent with either.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum Scheme {
    /// As RFC 9449 says.
    #[default]
    DPoP,
    /// For a gateway that knows no other word. It does not check the proof.
    Bearer,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceConfig {
    pub name: String,
    /// The gateway's MCP endpoint for this service.
    pub url: String,
    pub door: Door,
    /// The scopes a session is opened and the tools are listed with.
    pub list_scope: String,
    /// What the gateway puts in front of a tool's name.
    #[serde(default)]
    pub tool_prefix: String,
    #[serde(default)]
    pub mcp: McpVersion,
    /// The tools the model may use, by the service's own names. One that is
    /// not here is not offered to it, whatever the gateway lists.
    pub tools: BTreeMap<String, ToolConfig>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum McpVersion {
    /// 2026-07-28 where the gateway speaks it, or else a session.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2026-07-28")]
    V20260728,
    #[serde(rename = "2025-11-25")]
    V20251125,
    #[serde(rename = "2025-06-18")]
    V20250618,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolConfig {
    /// The scopes one call of it needs, and no more.
    pub scope: String,
    /// The operation a person may be asked to approve for it. A gateway that
    /// asks for any other, or for one where this is empty, is not believed.
    #[serde(default)]
    pub approval: String,
}

impl ToolConfig {
    /// What a call of it is first made with. Iya-STS leaves the scope of an
    /// operation that needs an approval out of a token nobody approved, and
    /// issues none for that scope alone. So it is asked for beside the list's.
    pub fn first_scope(&self, list_scope: &str) -> String {
        if self.approval.is_empty() { self.scope.clone() } else { format!("{list_scope} {}", self.scope) }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "api", rename_all = "kebab-case", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum ModelConfig {
    /// The Claude API, with a key.
    Claude {
        #[serde(default = "default_claude")]
        name: String,
        key_file: PathBuf,
        /// Another address of the Claude API.
        url: Option<String>,
    },
    /// OpenAI-style chat completions, as MCP gateways offer their models.
    ChatCompletions {
        url: String,
        name: String,
        /// The person's own access, where the gateway takes that.
        access: Option<ModelAccess>,
        /// Otherwise a key, or neither.
        key_file: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelAccess {
    pub door: Door,
    pub scope: String,
}

fn default_name() -> String {
    "Payments assistant".into()
}
fn default_listen() -> String {
    "127.0.0.1:9800".into()
}
fn default_wait() -> u64 {
    60
}
fn default_call() -> u64 {
    60
}
fn default_headers() -> Vec<String> {
    vec!["authorization".into()]
}
fn default_claude() -> String {
    "claude-opus-5-6".into()
}

impl Config {
    /// Reads the file. Its paths are relative to it.
    pub fn load(path: &Path) -> Result<Self, Failure> {
        let text = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
        let mut config: Config = serde_json::from_str(&text).map_err(|err| format!("{}: {err}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        let mut files = vec![&mut config.oidc];
        files.extend(config.tls_ca.as_mut());
        if let Some(client) = &mut config.agent_client {
            files.extend(client.key_file.as_mut());
            files.extend(client.secret_file.as_mut());
        }
        match &mut config.model {
            ModelConfig::Claude { key_file, .. } => files.push(key_file),
            ModelConfig::ChatCompletions { key_file, .. } => files.extend(key_file.as_mut()),
        }
        for file in files {
            *file = base.join(&*file);
        }
        config.check()?;
        Ok(config)
    }

    /// Refuses what would work and be wrong.
    pub fn check(&self) -> Result<(), Failure> {
        let public = plain_or_here("publicUrl", &self.public_url, false)?;
        if public.path() != "/" || public.query().is_some() {
            return Err("publicUrl is an address without a path".into());
        }
        for (name, url) in [("approvalsUrl", &self.approvals_url), ("delegationsUrl", &self.delegations_url)] {
            plain_or_here(name, url, false)?;
        }
        if self.agent_client.as_ref().is_some_and(|one| one.key_file.is_some() == one.secret_file.is_some()) {
            return Err("agentClient needs either a keyFile or a secretFile".into());
        }
        if self.services.is_empty() {
            return Err("services names no service, so the assistant could do nothing".into());
        }
        let (mut services, mut tools) = (HashSet::new(), HashSet::new());
        for service in &self.services {
            let name = &service.name;
            plain_or_here(&format!("the url of {name}"), &service.url, service.door.allow_http)?;
            service.door.check(name)?;
            if !services.insert(name) {
                return Err(format!("two services are called {name}").into());
            }
            for (tool, said) in &service.tools {
                // The model calls a tool by its name alone, and model APIs
                // take these characters.
                let fits = (1..=64).contains(&tool.len())
                    && tool.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !fits {
                    return Err(format!("the tool name {tool:?} cannot be offered to a model").into());
                }
                if !tools.insert(tool) {
                    return Err(format!("two services have a tool {tool}").into());
                }
                if said.scope.trim().is_empty() {
                    return Err(format!("the tool {tool} needs a scope").into());
                }
            }
        }
        if tools.is_empty() {
            return Err("no service has a tool, so the assistant could do nothing".into());
        }
        match &self.model {
            ModelConfig::Claude { url: Some(url), .. } => drop(plain_or_here("the model's url", url, false)?),
            ModelConfig::Claude { url: None, .. } => {}
            ModelConfig::ChatCompletions { url, access, key_file, .. } => {
                if access.is_some() && key_file.is_some() {
                    return Err("the model takes either access or a key, not both".into());
                }
                plain_or_here("the model's url", url, access.as_ref().is_some_and(|one| one.door.allow_http))?;
                if let Some(access) = access {
                    access.door.check("the model")?;
                }
            }
        }
        Ok(())
    }
}

impl Door {
    fn check(&self, whose: &str) -> Result<(), Failure> {
        if self.resource.is_empty() {
            return Err(format!("{whose} needs a resource").into());
        }
        if self.token_headers.is_empty() {
            return Err(format!("{whose} needs a header for its token").into());
        }
        for name in &self.token_headers {
            name.parse::<http::HeaderName>().map_err(|_| format!("{name:?} is no header"))?;
        }
        Ok(())
    }
}

/// A credential in a file of its own.
pub fn secret(file: &Path) -> Result<String, Failure> {
    let text = std::fs::read_to_string(file).map_err(|err| format!("{}: {err}", file.display()))?;
    match text.trim() {
        "" => Err(format!("{} is empty", file.display()).into()),
        text => Ok(text.to_string()),
    }
}

/// An https address, or an http one of this machine.
fn plain_or_here(what: &str, text: &str, allow_http: bool) -> Result<Url, Failure> {
    let url = Url::parse(text).map_err(|err| format!("{what}: {err}"))?;
    let here = match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(url),
        "http" if here || allow_http => Ok(url),
        _ => Err(format!("{what} must be https: {text}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn said() -> Value {
        json!({
            "publicUrl": "http://localhost:9800", "oidc": "oidc.json",
            "approvalsUrl": "https://sts.example.com/portal/agent-approvals",
            "delegationsUrl": "https://sts.example.com/portal/agent-delegations",
            "model": { "api": "chat-completions", "url": "https://gateway.example.com/v1", "name": "small" },
            "services": [{ "name": "payroll", "url": "https://gateway.example.com/payroll/mcp",
                "door": { "resource": "https://gateway.example.com/" }, "listScope": "read",
                "tools": { "payroll-read": { "scope": "read" } } }]
        })
    }

    fn checked(change: impl FnOnce(&mut Value)) -> Result<Config, String> {
        let mut value = said();
        change(&mut value);
        let config: Config = serde_json::from_value(value).map_err(|err| err.to_string())?;
        config.check().map_err(|err| err.to_string())?;
        Ok(config)
    }

    #[test]
    fn a_small_file_is_enough_and_its_defaults_are_the_strict_ones() {
        let config = checked(|_| {}).unwrap();
        assert_eq!(config.services[0].door.scheme, Scheme::DPoP);
        assert_eq!(config.services[0].door.token_headers, ["authorization"]);
        assert_eq!(config.services[0].mcp, McpVersion::Auto);
        assert_eq!(config.services[0].tools["payroll-read"].approval, "");
        assert_eq!(config.listen, "127.0.0.1:9800");
    }

    #[test]
    fn a_token_is_not_sent_in_the_clear_unless_that_is_said() {
        let http = |value: &mut Value| value["services"][0]["url"] = json!("http://gateway:3000/mcp");
        assert!(checked(http).unwrap_err().contains("https"));
        assert!(
            checked(|value| {
                http(value);
                value["services"][0]["door"]["allowHttp"] = json!(true);
            })
            .is_ok()
        );
        assert!(checked(|value| value["publicUrl"] = json!("http://assistant.example.com")).is_err());
        assert!(checked(|value| value["model"]["url"] = json!("http://10.0.0.1/v1")).is_err());
    }

    #[test]
    fn what_would_be_mistaken_is_refused() {
        assert!(checked(|value| value["services"] = json!([])).is_err());
        assert!(checked(|value| value["servces"] = json!([])).unwrap_err().contains("servces"));
        assert!(checked(|value| value["services"][0]["tools"] = json!({ "a b": { "scope": "x" } })).is_err());
        assert!(checked(|value| value["services"][0]["tools"] = json!({ "pay": { "scope": " " } })).is_err());
        let two = checked(|value| {
            let mut other = value["services"][0].clone();
            other["name"] = json!("ledger");
            value["services"].as_array_mut().unwrap().push(other);
        });
        assert!(two.unwrap_err().contains("payroll-read"));
    }
}
