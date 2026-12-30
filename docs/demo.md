# A demonstration on your machine

One command starts Iya-STS, agentgateway, a payroll service and the assistant on this machine, with everything registered.

**It is for this machine alone.** Iya-STS is in development mode and checks no password. Its ports are open on 127.0.0.1 only. The payroll service is part of the demonstration, and nothing is really paid.

## Start it

You need Docker with Compose. The first start builds the assistant, which takes some minutes.

```bash
cd demo
docker compose up --build
```

It is ready when the `setup` container prints `Ready` and the addresses:

| What | Address | Sign in as |
|---|---|---|
| The assistant | http://localhost:9800 | `alice` |
| Alice's approvals | https://localhost:8081/realm/demo/portal/agent-approvals | `alice` |
| What Alice allows | https://localhost:8081/realm/demo/portal/agent-delegations | `alice` |
| The administration console | https://localhost:8081/realm/demo/admin | `demo-admin` |

Any password works. The browser warns about the certificate of `https://localhost:8081`, which Iya-STS made for itself. Open that address once and accept it. Use a private window for `demo-admin`, so that Alice stays signed in.

## What to show

1. **Sign-in.** Open the assistant and sign in as `alice`.
2. **An agent reads for a person.** Ask: *Summarize this week's payroll exceptions.* The assistant gets a token that names Alice and the assistant. agentgateway asks Iya-STS about the call, and exchanges the token for one that only the payroll service takes.
3. **A payment waits for a person.** Ask: *Pay Acme for invoice 1042.* Nothing is paid. The page links to the approval, which shows the payee, the amount and the invoice. Approve it, and the payment is made once.
4. **A person says no.** Ask: *Pay Acme for invoice 1043.* Deny it. Nothing is paid.
5. **A person takes it back.** On *What Alice allows*, end what the assistant may do. Then ask for the exceptions again: it is refused at once, although Alice is still signed in.
6. **The record.** In the console, the audit log has each decision, with the agent and the person it was for.

`docker compose logs payroll` shows what was really paid. After step 5, `docker compose up -d` allows the assistant again, for a day.

## Stop it

```bash
docker compose down -v
```

Iya-STS keeps everything in memory here, so each start of it begins anew.

## Settings

They are environment variables, or lines of a file `demo/.env`.

| Name | Meaning | Default |
|---|---|---|
| `IYA_STS_IMAGE` | The image of Iya-STS. It needs 1.3.0 or later: earlier ones have no agents | `ghcr.io/rcbj/iya-sts:1.3.0-candidate` |
| `STS_PORT` | The port of Iya-STS | `8081` |
| `ASSISTANT_PORT` | The port of the assistant | `9800` |
| `MODEL_URL` | A real model in place of the script: the address of its OpenAI-style API | |
| `MODEL_NAME` | That model's name | |
| `MODEL_KEY` | Its key, where it needs one | |

To use an Iya-STS you built yourself, run `docker build -t iya-sts .` in its checkout and set `IYA_STS_IMAGE=iya-sts`.

### A real model

The script knows the three requests above and no others. A model that can call tools can take its place. With one that runs on this machine, at port 11434:

```bash
MODEL_URL=http://host.docker.internal:11434/v1 MODEL_NAME=the-models-name docker compose up --build
```

It has to listen on an address that containers reach, not on 127.0.0.1 alone. The gateway holds the model's key and calls the model. The assistant has neither the key nor the model's address.

## How it is made

`demo/compose.yaml` starts the containers, all in one network namespace, so that `https://localhost:8081` is the same address for them and for the browser. `demo/setup.py` runs `setup/register.py` for the assistant, as any installation does, and then registers the gateway and the payroll service. `demo/payroll.py` is the payroll service and the scripted model.
