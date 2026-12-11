# syntax=docker/dockerfile:1
# Build on the VPS (much faster than on a phone):
#   docker build -t rust-wa-bot .
#   docker run -d --env-file .env -p 8080:8080 -v wa-data:/app/data rust-wa-bot
#
# Dependency layer is cached separately: changing src/ only recompiles our
# crate (~1 min), not the whole whatsapp-rust/mongodb graph. Cache mounts
# keep the cargo registry/git checkouts between builds too.
FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
# Dummy main so `cargo build` compiles + caches all dependencies first.
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo build --release && cp target/release/rust-wa-bot /tmp/deps-binary
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo build --release && cp target/release/rust-wa-bot /usr/local/bin/rust-wa-bot && strip /usr/local/bin/rust-wa-bot

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /usr/local/bin/rust-wa-bot /usr/local/bin/rust-wa-bot
# State that must survive restarts: WhatsApp session, bot db, downloaded media.
VOLUME /app/data
ENV WA_DB_PATH=/app/data/whatsapp.db \
    APP_DB_PATH=/app/data/bot.db \
    MEDIA_DIR=/app/data/media \
    HTTP_HOST=0.0.0.0 \
    HTTP_PORT=8080 \
    RUST_LOG=info
EXPOSE 8080
CMD ["rust-wa-bot"]
