# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only
# Buildx runs each platform under emulation; no cross toolchain is set up here.
# The WS-Man client uses native-tls (OpenSSL): embedded DASH controllers close the
# TCP connection without a TLS close_notify on the 401 digest challenge, which
# rustls rejects and OpenSSL tolerates.
FROM rust:1.90-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p hwfleet-oob

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/hwfleet-oob /hwfleet-oob
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/hwfleet-oob"]
