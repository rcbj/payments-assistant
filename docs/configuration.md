# Configuration

The assistant is started with one JSON file, `/config/assistant.json` in the image. Paths in it are relative to it. A member it does not know is an error. `setup/register.py` writes the file, and `setup/assistant.json` is what it starts from.

| Member | Meaning | Default |
|---|---|---|
| `name` | What the page and the MCP servers call it | `Payments assistant` |
| `listen` | Where it listens | `127.0.0.1:9800` |
| `publicUrl` | The address people use: https, or http on this machine. It has no path | |
| `oidc` | The file with the sign-in's configuration, for [`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-rust) | |
| `agentClient` | The agent's own client, where that is not the one people sign in with: `clientId`, and `keyFile` (a private key, PEM or JWK) or `secretFile` | |
| `approvalsUrl`, `delegationsUrl` | The portal pages where a person answers a request, and says what the assistant may do | |
| `instructions` | Added to what the model is told about its work | |
| `suggestions` | Requests the page offers | |
| `tlsCa` | CA certificates (PEM) for the gateway and the model, beside the system's | |
| `approvalWaitMinutes` | How long one approval is waited for | 60 |
| `callTimeoutSec` | How long one request to a gateway or a model may take | 60 |
| `model` | See [The model](#the-model) | |
| `services` | One entry for each MCP endpoint | |

## A service

```json
{
  "name": "payroll",
  "url": "https://gateway.example.com/payroll/mcp",
  "door": {
    "authorizationServer": "https://sts.example.com/realm/test/payroll-as",
    "resource": "https://payroll.example.com/"
  },
  "listScope": "https://payroll.example.com/payroll.read",
  "toolPrefix": "payroll-",
  "tools": {
    "payroll-read": { "scope": "https://payroll.example.com/payroll.read" },
    "payroll-pay": { "scope": "https://payroll.example.com/payroll.pay", "approval": "payroll.pay" }
  }
}
```

| Member | Meaning | Default |
|---|---|---|
| `door.resource` | Whom the token is for | |
| `door.authorizationServer` | The authorization server that issues it, where that is not the one the person signs in at. The token then comes by an identity assertion (ID-JAG). Without it, it comes by OAuth 2.0 Token Exchange | |
| `door.scheme` | `DPoP`, or `Bearer` for a gateway that knows no other word. The proof is sent with either, but such a gateway does not check it | `DPoP` |
| `door.tokenHeaders` | The headers that carry the token | `["authorization"]` |
| `door.allowHttp` | Allows http to another machine. The token can then be read on the way | `false` |
| `listScope` | The scopes a connection is opened and the tools are listed with | |
| `toolPrefix` | What the gateway puts in front of a tool's name | |
| `mcp` | `auto`, `2026-07-28`, `2025-11-25` or `2025-06-18` | `auto` |
| `tools` | The tools the model may use, by the service's own names. One that is not here is never offered to it | |
| `tools.*.scope` | The scopes one call needs | |
| `tools.*.approval` | The operation a person may be asked to approve for it. The assistant puts no other to a person | |

## The model

Claude, through the Claude API:

```json
{ "api": "claude", "name": "claude-opus-5-6", "keyFile": "model-key" }
```

A model behind a gateway, through chat completions, with the person's own access:

```json
{
  "api": "chat-completions", "url": "https://gateway.example.com/v1", "name": "a-model",
  "access": { "door": { "resource": "https://payroll.example.com/" }, "scope": "https://payroll.example.com/payroll.read" }
}
```

With `keyFile` in place of `access` it sends that key, and with neither it sends none.

## What each gateway needs

These are the settings `live/` runs each gateway with. The others are the defaults.

| Gateway | `scheme` | `tokenHeaders` | `toolPrefix` | The token comes by |
|---|---|---|---|---|
| Iya-STS's lab gateway | | | `payroll-` | ID-JAG |
| agentgateway | | | | ID-JAG |
| ContextForge | `Bearer` | `authorization`, `x-gateway-authorization` | `payroll-` | ID-JAG |
| ToolHive | `Bearer` | | `payroll-` | ID-JAG |
| Envoy, with external authorization | | | | Token Exchange |
| agentgateway, with external authorization over gRPC | | | | Token Exchange |

The lab gateway takes proofs signed with ES384 alone, which is `"dpopAlg": "ES384"` in `oidc.json`.

**A gateway that exchanges the token for the service's own**, as the first four do, needs the service to have an authorization server of its own in Iya-STS, which answers for the gateway and the service. Iya-STS issues a token on a person's approval for the service that approval is about and no other. An approval could otherwise not pass such a gateway. `setup/register.py` makes that authorization server, and `live/gateways.js` shows how each gateway is set up behind it.

**A gateway that hands the assistant's token on**, as the last two do, needs `agentClient`: Iya-STS then keeps the application a person signs in to apart from the agent that exchanges the token.
