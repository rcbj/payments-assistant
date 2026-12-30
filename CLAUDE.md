# CLAUDE.md

The payments assistant is an agent that works for the person who signed in to it. `README.md` says how it works and is run, and `docs/configuration.md` what its configuration says.

- **Nothing about payments is in `src/`.** Services, tools, scopes and what needs an approval are configuration. The use case is in `setup/*.json`, `live/` and the tests.
- **`oidc-caep-risc` does everything with Iya-STS**: sign-in, tokens, proofs, approvals. `src/authority.rs` is the only file that calls its `Agent`. What is missing there is added to the library.
- **`rmcp` speaks MCP.** `src/mcp.rs` gives it an HTTP client that makes a proof for each request.
- **Registration is set-up, with an administrator's credential**, and stays in `setup/`. The running assistant never has one.
- **A call that may have been made is never made again by itself.** An answer that was lost is `Outcome::Unknown`, and the person is told so.
- **A person is asked only about the operation the configuration names for that tool**, with every argument of the call.
- No token is written to a log, a page or an answer of `/api/state`.

`docker build --target test .` is the format check, the tests and the lints. `live/run.sh check all` is every gateway, with a real Iya-STS and a browser. Run it for a change to `mcp.rs`, `outbound.rs`, `authority.rs` or `assistant.rs`.

Every source file starts with its two SPDX lines (BUSL-1.1). Work goes on a branch from `develop`, with a pull request into `develop`.
