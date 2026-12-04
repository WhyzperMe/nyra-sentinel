FROM rust:1.100.1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN cargo fetch --locked
COPY src src
COPY migrations migrations
COPY web web
RUN --mount=type=cache,target=/build/target,sharing=locked \
    cargo build --frozen --release --bins \
    && install -D -t /out target/release/sentinel-server target/release/sentinel-agent target/release/sentinel-respond

FROM debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/ /usr/local/bin/
USER 10001:10001
EXPOSE 8080/tcp
ENTRYPOINT ["/usr/local/bin/sentinel-server"]
