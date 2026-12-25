# Isolated option: the server only sees what you mount at /workspace.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 1000 -m wb
COPY --from=build /src/target/release/workbench-mcp /usr/local/bin/workbench-mcp
USER 1000:1000
ENV WORKBENCH_MCP_CONFIG=/config/config.toml HOME=/home/wb
ENTRYPOINT ["workbench-mcp"]
CMD ["serve"]
