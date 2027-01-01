# syntax=docker/dockerfile:1.21@sha256:27f9262d43452075f3c410287a2c43f5ef1bf7ec2bb06e8c9eeb1b8d453087bc
# Build from the repository root. See docs/deployment-container.md.

FROM rust:1.101.0-alpine@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997 AS build
RUN apk add --no-cache build-base ca-certificates
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY apps/api/ apps/api/
COPY apps/desktop/ apps/desktop/
COPY packages/ packages/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    target="$(rustc -vV | sed -n 's/^host: //p')" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked \
        --target "$target" -p proton-pack-api --bin server \
    && cp "target/$target/release/server" /server \
    && readelf -l -d /server > /server.elf \
    && ! grep -Eq 'INTERP|NEEDED' /server.elf \
    && mkdir -p /state

FROM scratch
COPY --from=build --chmod=0555 /server /server
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# Keep the parent path traversable by the root tunnel process without DAC_OVERRIDE.
COPY --from=build --chmod=0755 /state /var/lib
# Owned by the runtime user so a new named volume mounted here starts writable.
COPY --from=build --chown=10001:10001 --chmod=0700 /state /var/lib/proton-pack

USER 10001:10001
ENV HOST=0.0.0.0 PORT=3000 STATE_DIR=/var/lib/proton-pack
VOLUME /var/lib/proton-pack
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s CMD ["/server", "health"]
ENTRYPOINT ["/server"]
