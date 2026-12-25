# syntax=docker/dockerfile:1.7
# Multi-stage hermetic Rust build for IRONFORGE (Plane-B Zero-LLM Control Plane)

FROM rust:1.88-slim-bookworm AS builder

WORKDIR /src

# Copy workspace manifests first for deterministic layer caching
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates/intentseal-verify/Cargo.toml crates/intentseal-verify/Cargo.toml
COPY crates/ironforge-protocol/Cargo.toml crates/ironforge-protocol/Cargo.toml
COPY crates/ironforge-cleanroom/Cargo.toml crates/ironforge-cleanroom/Cargo.toml
COPY crates/ironforge-ledger/Cargo.toml crates/ironforge-ledger/Cargo.toml
COPY crates/ironforge-prooflock/Cargo.toml crates/ironforge-prooflock/Cargo.toml
COPY crates/ironforge-cli/Cargo.toml crates/ironforge-cli/Cargo.toml

# Copy workspace sources and build statically optimized release binary (already stripped via Cargo.toml)
COPY crates ./crates

RUN cargo build --release --locked --bin ironforge

# Minimal hardened runtime stage (non-root, zero build tools, zero shells in distroless)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="IRONFORGE" \
      org.opencontainers.image.description="Post-Human Software Factory Build & Merge Control Plane (Zero-LLM TCB)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/ironforge-sec/ironforge"

COPY --from=builder /src/target/release/ironforge /usr/local/bin/ironforge

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/ironforge"]
CMD ["--help"]
