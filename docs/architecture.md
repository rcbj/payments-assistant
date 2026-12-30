# Architecture

An agent that works for the person who signed in to it. The model chooses the tools. Iya-STS and Alice decide what is allowed.

- [The whole system](#the-whole-system)
- [One payment, approved once](#one-payment-approved-once)
- [Two ways to get the token](#two-ways-to-get-the-token)
- [What is new and what is reused](#what-is-new-and-what-is-reused)
- [Limits](#limits)

## The whole system

![Alice's browser talks to the assistant and to Iya-STS. The assistant gets its tokens and approvals from Iya-STS, and calls the payroll service through an MCP gateway. The model picks the tools.](architecture.svg)

Every request to the gateway leaves through `outbound.rs`, which gets its token and a new DPoP proof from `authority.rs`. That is the only file that asks the library, `oidc-caep-risc`, for the agent's tokens and approvals. `web.rs` uses the same library for the sign-in. No token is in the page or in what the model is told.

In three of the set-ups `live/` runs (Envoy, agentgateway over gRPC, and no gateway), the payroll service is a small one in `live/payroll.js`.

## One payment, approved once

![Alice asks for a payment. The gateway answers that it needs an approval. The assistant asks Iya-STS for one, Alice approves it there, and the assistant makes the same call once with a token for that payment.](payment.svg)

The thick arrow is the token that makes the payment possible. It holds the approved payee, amount and invoice, and is used for one call.

- **A gateway that holds the call:** agentgateway can also have Iya-STS ask Alice as soon as the call arrives. The assistant then sends the same call again until she has answered.
- **A lost answer:** if the answer to a payment is lost, the assistant says so and does not pay again by itself.

## Two ways to get the token

Which one is used depends on what the gateway does with the token it receives.

![Where the gateway exchanges the token, the assistant gets an identity assertion from the realm and redeems it at payroll-as. Where the gateway hands the token on, the assistant exchanges the session's access token at the realm.](token-routes.svg)

- **It exchanges the token:** the lab gateway, agentgateway (with and without hold), ContextForge and ToolHive. With no gateway the assistant takes the same route, and calls the service directly.
- **It hands the token on:** Envoy, and agentgateway with external authorization over gRPC.

[configuration.md](configuration.md#what-each-gateway-needs) has the settings for each.

## What is new and what is reused

Written for this:

- the Rust service in `src/`, and its small static page in `static/`
- `setup/`: the registration script, and the configuration that makes this a payments agent
- `demo/`: starts all of it on one machine, to show ([demo.md](demo.md))
- `live/`: runs it against eight set-ups, with a real Iya-STS and a browser as Alice
- the `Agent` part of [`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-rust), which does ID-JAG, Token Exchange and approvals

Used as it is:

- `rmcp` for MCP, and `axum` for the web server (`Cargo.toml` has the versions)
- Iya-STS and its test kits
- the gateways themselves

## Limits

- **The model:** every live run used a stand-in. No real language model has been tried.
- **Memory only:** conversations and tokens are in the one process. After a restart, people sign in again.
