# Image of a lab node. The build context is the workspace root.
# The agent is built in here, so it does not depend on the C library of the host.

ARG RUST_IMAGE=rust:1.98-slim-trixie
ARG BASE_IMAGE=debian:trixie-slim

# A node without the agent. `yaco-lab up --agent` mounts a binary into it.
FROM ${BASE_IMAGE} AS tools
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl iproute2 iputils-ping nftables \
    && rm -rf /var/lib/apt/lists/*
# Load the link faults first, so that a restarted node never talks over a cut link.
ENTRYPOINT ["sh", "-c", "nft -f /lab/faults.nft && exec yaco-agent --config /lab/yaco.toml"]

FROM ${RUST_IMAGE} AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked -p yaco-agent && cp target/debug/yaco-agent /yaco-agent

FROM tools AS node
COPY --from=build /yaco-agent /usr/local/bin/yaco-agent
