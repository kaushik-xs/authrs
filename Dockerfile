# Dependencies are compiled in their own cached layer (cargo-chef), so a code-only change
# rebuilds just authrs, not every crate. The layer is reused until Cargo.toml/Cargo.lock change.

# Base: Rust toolchain + cargo-chef
FROM rust:1-bookworm AS chef
RUN cargo install cargo-chef --locked
WORKDIR /app

# Plan: reduce the manifests to a dependency "recipe" (changes only when dependencies do)
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

# Build stage
FROM chef AS builder

# 1. Dependencies only: cached as long as recipe.json is unchanged
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

# 2. Application: copy source and migrations (embedded by sqlx::migrate!) and build app + seed
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release --locked --bins

# Runtime stage
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy binaries from builder
COPY --from=builder /app/target/release/authrs /app/authrs
COPY --from=builder /app/target/release/seed /app/seed

# Copy migrations (run at startup by the app)
COPY --from=builder /app/migrations /app/migrations

# Non-root user
RUN useradd -r -u 1000 authrs
USER authrs

EXPOSE 3000

ENV SERVER_HOST=0.0.0.0
ENV SERVER_PORT=3000

ENTRYPOINT ["/app/authrs"]
