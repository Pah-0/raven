# syntax=docker/dockerfile:1
# Build on the VPS (much faster than on a phone):
#   docker build -t raven .
#   docker run -d --env-file .env -p 8080:8080 -v wa-data:/app/data raven
#
# Dependency layer is cached separately: changing src/ only recompiles our
# crate (~1 min), not the whole whatsapp-rust/mongodb graph. Registry/git
# checkouts are BuildKit cache mounts. NOTE: no cache mount on /app/target:
# with one, cargo can mistake the dummy-main artifacts from the deps layer
# for fresh (copied sources have older mtimes than the cached binary).
# The `touch` after COPY forces cargo to see the real sources as newer.
FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release
COPY src ./src
RUN find src -type f -exec touch {} +
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release && cp target/release/raven /usr/local/bin/raven && strip /usr/local/bin/raven

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /usr/local/bin/raven /usr/local/bin/raven
# State that must survive restarts: WhatsApp session, bot db, downloaded media.
VOLUME /app/data
ENV WA_DB_PATH=/app/data/whatsapp.db \
    APP_DB_PATH=/app/data/bot.db \
    MEDIA_DIR=/app/data/media \
    HTTP_HOST=0.0.0.0 \
    HTTP_PORT=8080 \
    RUST_LOG=info
EXPOSE 8080
CMD ["raven"]
