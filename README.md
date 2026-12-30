# Payments assistant

An agent that works for the person who signed in to it. Alice asks it about payroll or has it pay a bill, in her own words. It reads and pays through an MCP gateway, with a token that names both of them. A payment waits until Alice has approved that payment, with its payee, its amount and its invoice, at [Iya-STS](https://github.com/rcbj/iya-sts).

- **[Iya-STS](https://github.com/rcbj/iya-sts)** signs Alice in and decides what the assistant may do for her.
- **[`oidc-caep-risc`](https://github.com/rcbj/oidc-caep-risc-rust)** does everything with Iya-STS: the sign-in, the tokens (ID-JAG and OAuth 2.0 Token Exchange), a DPoP proof for each request, and approvals.
- **[`rmcp`](https://crates.io/crates/rmcp)**, the Model Context Protocol's own Rust SDK, speaks MCP to the gateway.
- **A model** chooses the tools. It is any that speaks OpenAI-style chat completions, behind the gateway or on its own. It has no token, and it decides nothing about what is allowed.

Payments are this installation's use case and are only in its configuration. With other files in `setup/` it is another assistant.

## Architecture

![Alice's browser talks to the assistant and to Iya-STS. The assistant gets its tokens and approvals from Iya-STS, and calls the payroll service through an MCP gateway. The model picks the tools.](docs/architecture.svg)

Every request to the gateway leaves through `outbound.rs`, which gets its token and a new DPoP proof from `authority.rs`. No token is in the page or in what the model is told. The gateway shown is agentgateway; [others](#the-gateways-it-works-with) work too. Where the gateway exchanges the token, the assistant gets it at `payroll-as`; where the gateway hands it on, from the realm by Token Exchange. [docs/configuration.md](docs/configuration.md#what-each-gateway-needs) says which does what.

[docs/architecture.md](docs/architecture.md) has the rest: a payment step by step, the two ways the assistant gets its token, and what is new here and what is reused.

## What happens to a payment

1. Alice signs in, and allows the assistant to read payroll and to pay bills. She can end that at any time.
2. She writes "Pay Acme for invoice 1042." The model calls `payroll-pay`.
3. The gateway answers that this needs an approval. The assistant asks Iya-STS for one, with every argument of the call. Its page says that it waits, and links to where she answers.
4. Iya-STS shows her the payee, the amount and the invoice. She approves.
5. The assistant gets a token for that one payment, and makes the call with it once.

If she denies it, nothing is paid. If she presses Stop, the assistant stops waiting; asked for the same payment again, it goes on with the same request. If the answer to a payment is lost, the page says it is not known whether it was made, and the assistant does not make it again by itself.

## See it on your machine

You need Docker with Compose.

```bash
cd demo
docker compose up --build
```

This starts Iya-STS, agentgateway, a payroll service and the assistant, and registers all of them. When it prints `Ready`, open http://localhost:9800 and sign in as `alice`, with any password. [docs/demo.md](docs/demo.md) walks through what to show. It needs no account anywhere: the model is a script, and you can put a real one in its place.

## Run it with your own Iya-STS

You need Docker, Python 3 and git, an Iya-STS realm with a person in it, and that realm's administration client secret.

Put your gateway's address in `setup/assistant.json`, and whom its tokens are for in `setup/payments-assistant.json`. [docs/configuration.md](docs/configuration.md) has the settings each gateway needs. Then:

```bash
export STS_ADMIN_API_CLIENT_SECRET=...
python3 setup/register.py --idp https://sts.example.com/realm/test --owner alice --out setup/generated/assistant
```

It registers the assistant and writes its configuration. It ends with what Alice has to allow, and where.

In `setup/assistant.json` the model is behind the gateway and takes Alice's own access. [docs/configuration.md](docs/configuration.md#the-model) has the other ways.

```bash
docker build -t payments-assistant .
docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD/setup/generated/assistant:/config:ro" payments-assistant
```

Alice opens http://localhost:9800. For anything but your own machine, put it behind https and set `publicUrl` to that address.

Conversations and tokens are in the memory of one process. Restarted, it has forgotten them, and people sign in again.

## The gateways it works with

`live/run.sh` runs the scenario above against real gateways, with a real Iya-STS, a browser for Alice, and a payroll service that records what reached it. Every check passed with each of them on December 30, 2026.

| Gateway | Version | MCP version |
|---|---|---|
| Iya-STS's lab gateway | | 2025-06-18 |
| agentgateway | 1.8.1 | 2025-11-25 |
| agentgateway, where the call waits at the gateway | 1.8.1 | 2026-07-28 |
| ContextForge | 1.1.3 | 2026-07-28 |
| ToolHive | 0.82.0 | 2026-07-28 |
| Envoy, with external authorization | 1.40.2 | 2025-06-18 |
| agentgateway, with external authorization over gRPC | 1.8.1 | 2025-06-18 |
| None, with the assistant registered by `setup/register.py` | | 2025-06-18 |

Envoy and agentgateway with external authorization pass MCP through, so there the version is the service's.

The checks are: it does nothing before Alice allows it; it reads; a payment waits and nothing is paid; Alice is shown the payee, the amount and the invoice; approved, it is paid exactly once; denied or stopped, it is not paid; on hold, or once she ends what she allowed, it does nothing; and no token is in its page.

The model in these runs is a stand-in that knows a few requests. **No run with a real language model has been made.**

### Run these checks

`live/run.sh` needs Iya-STS's tests image, from a checkout of Iya-STS. Until Iya-STS's pull request 3657 is merged, the lab gateway, ContextForge and ToolHive need its branch, `feature/3028-scope-named-operations`.

```bash
docker build -f tests/Dockerfile -t iya-sts-tests:local .   # in the checkout of Iya-STS
live/run.sh up agentgateway                                 # prints the addresses and who to sign in as
live/run.sh check all
live/run.sh down
```

It is for one machine alone: that Iya-STS checks no password.

## Tests

```bash
docker build --target test .
```

`tests/assistant.rs` has a stand-in for each way a gateway asks for an approval. It checks that a payment is made once and with what was approved, and what happens when the person denies it, when an answer is lost, and when a gateway asks for something the call is not.

## Known limits

- The configuration of `live/` turns pushed authorization requests off (`"par": "never"`). `oidc-caep-risc` at this revision sends `client_id` twice in them for a client that authenticates in the request's body, and Iya-STS refuses that. `setup/register.py` is not affected.

## License

[Business Source License 1.1](LICENSE). Production use needs a commercial license from Iya CyberSecurity Solutions, LLC. Four years after a version is published, it is under the MIT License.
