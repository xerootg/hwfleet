# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only
# Buildx runs each platform under emulation; no cross toolchain is set up here.
FROM rust:1.90-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p hwfleet-oob

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/hwfleet-oob /hwfleet-oob
USER nonroot:nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/hwfleet-oob"]
