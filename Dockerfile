# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
FROM rust:1-bookworm AS base
# aws-lc-rs, the TLS and signature provider, is built with cmake.
RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/* && rustup component add clippy rustfmt
WORKDIR /src

# `docker build --target test .` checks everything that needs no Iya-STS.
FROM base AS test
COPY . .
RUN cargo fmt --check && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings
RUN python3 -B -m unittest discover -s setup -p 'test_*.py'

FROM base AS build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY static static
RUN cargo build --release --locked

FROM debian:bookworm-slim
# The system's CA certificates, for a gateway and a model with public ones.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 assistant
COPY --from=build /src/target/release/payments-assistant /usr/local/bin/payments-assistant
COPY LICENSE /usr/share/doc/payments-assistant/
USER 10001
EXPOSE 9800
# Its configuration is a directory that is mounted, and is in no image.
ENTRYPOINT ["/usr/local/bin/payments-assistant"]
CMD ["/config/assistant.json"]
