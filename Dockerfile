# Multi-stage build of the self-contained identity-attribution service binary.
FROM rust:1-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY crates ./crates
# Build only the service binary (release).
RUN cargo build --release -p idattr-svc

FROM debian:bookworm-slim
RUN useradd --create-home --uid 10001 app
COPY --from=builder /build/target/release/idattr-svc /usr/local/bin/idattr-svc
USER app
ENTRYPOINT ["idattr-svc"]
