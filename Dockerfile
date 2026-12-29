FROM rust:1-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release --bin tarodesk-relay

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/tarodesk-relay /usr/local/bin/tarodesk-relay
EXPOSE 443/tcp 7443/tcp 7443/udp 8080/tcp
ENTRYPOINT ["tarodesk-relay"]
CMD ["--listen", "0.0.0.0:7443", "--udp-listen", "0.0.0.0:7443", "--health-port", "8080"]
