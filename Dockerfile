# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder
WORKDIR /src

# aws-lc-sys builds C/assembly crypto primitives via cmake + gcc.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY shared ./shared
COPY server ./server
# Workspace manifest lists `core`, `client`, and `ui`; include their Cargo.toml + minimal stubs
# (including build.rs so Cargo's lockfile matches `[build-dependencies]`)
# without downloading or compiling GUI crates for `--bin addon-server`.
COPY core/Cargo.toml ./core/Cargo.toml
COPY client/Cargo.toml ./client/Cargo.toml
COPY ui/Cargo.toml ./ui/Cargo.toml
RUN mkdir -p core/src client/src ui/src \
    && printf '' > core/src/lib.rs \
    && printf 'fn main() {}\n' > client/src/main.rs \
    && printf 'fn main() {}\n' > client/build.rs \
    && printf '' > ui/src/lib.rs \
    && printf 'fn main() {}\n' > ui/build.rs

RUN cargo build --release --locked --bin addon-server

FROM gcr.io/distroless/cc-debian12:nonroot
ENV MALLOC_ARENA_MAX=2 \
    MALLOC_MMAP_THRESHOLD_=131072
COPY --from=builder /src/target/release/addon-server /usr/local/bin/addon-server

EXPOSE 3000 3443

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/addon-server", "healthcheck", "--addr", "127.0.0.1:3000"]

ENTRYPOINT ["/usr/local/bin/addon-server"]
CMD ["serve", "--dir", "/addons", "--bind", "0.0.0.0:3000", "--max-connections-per-ip", "0", "--dev-http"]
