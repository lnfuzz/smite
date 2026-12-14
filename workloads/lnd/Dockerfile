FROM debian:bookworm AS builder

# Build arguments
ARG LLVM_V=19
ARG GO_VERSION=1.27.3
ARG LND_VERSION=v0.21.8-beta
ARG BITCOIN_VERSION=31.3

ENV LLVM_V=${LLVM_V}

# Install LLVM toolchain (using modern key method without gnupg)
RUN apt-get update && apt-get install -y --no-install-recommends \
    software-properties-common \
    wget \
    ca-certificates
RUN mkdir -p /etc/apt/keyrings && \
    wget -qO /etc/apt/keyrings/llvm.asc https://apt.llvm.org/llvm-snapshot.gpg.key && \
    echo "deb [signed-by=/etc/apt/keyrings/llvm.asc] http://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-${LLVM_V} main" > /etc/apt/sources.list.d/llvm.list

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang-${LLVM_V} \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

ENV CC=clang-${LLVM_V}
ENV CXX=clang++-${LLVM_V}

# Install Rust
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
ENV PATH="/root/.cargo/bin:${PATH}"
RUN rustup install nightly && rustup default nightly

# Install Go
RUN wget https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz && \
    rm go${GO_VERSION}.linux-amd64.tar.gz

ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOPATH="/go"
ENV PATH="${GOPATH}/bin:${PATH}"

# Clone LND
RUN git clone --depth 1 --branch ${LND_VERSION} https://github.com/lightningnetwork/lnd.git /lnd

# LND recovers panics in gossip processing to stay alive, hiding real bugs from
# smite. Re-panic at the end of finalizeGossipProcessing, after LND's cleanup,
# so LND crashes with the original stack trace tagged "[recovered, repanicked]".
#
# If LND changes this code significantly in the future, we will need to update
# these commands accordingly.
RUN sed -i '/^func (d \*AuthenticatedGossiper) finalizeGossipProcessing/,/^}$/ { /^}$/s|^}$|\tpanic(r)\n}| }' /lnd/discovery/gossiper.go && \
    test "$(grep -c '^[[:space:]]*panic(r)$' /lnd/discovery/gossiper.go)" -eq 1

# Download and install Bitcoin Core
WORKDIR /tmp
RUN wget https://bitcoincore.org/bin/bitcoin-core-${BITCOIN_VERSION}/bitcoin-${BITCOIN_VERSION}-x86_64-linux-gnu.tar.gz && \
    tar -xzf bitcoin-${BITCOIN_VERSION}-x86_64-linux-gnu.tar.gz && \
    mv bitcoin-${BITCOIN_VERSION}/bin/bitcoind /usr/local/bin/bitcoind && \
    mv bitcoin-${BITCOIN_VERSION}/bin/bitcoin-cli /usr/local/bin/bitcoin-cli && \
    rm -rf bitcoin-${BITCOIN_VERSION}*

WORKDIR /lnd

# Copy sancov.go and build LND with coverage instrumentation. align.ld
# page-aligns the coverage counters so sancov.go can map them onto AFL's map.
COPY ./workloads/lnd/sancov.go /lnd/sancov.go
COPY ./workloads/lnd/align.ld /lnd/align.ld
RUN cd cmd/lnd && CGO_ENABLED=1 go build -v -tags=libfuzzer -gcflags=all=-d=libfuzzer \
    -ldflags="-extldflags=-Wl,-T,/lnd/align.ld"

# Copy smite workspace files and build all scenario binaries
WORKDIR /smite
COPY Cargo.toml Cargo.lock ./
COPY smite/ smite/
COPY smite-ir/ smite-ir/
COPY smite-ir-mutator/ smite-ir-mutator/
COPY smite-nyx-sys/ smite-nyx-sys/
COPY smite-bedrock/ smite-bedrock/
COPY smite-bedrock-libnyx/ smite-bedrock-libnyx/
COPY smite-bedrock-sys/ smite-bedrock-sys/
COPY smitebot/ smitebot/
COPY smite-scenarios/ smite-scenarios/
RUN set -eu; for f in smite-scenarios/src/bin/lnd_*.rs; do \
        TARGET_PATH=/lnd/cmd/lnd/lnd \
            cargo build -p smite-scenarios --bin "$(basename $f .rs)" --release --features nyx,bedrock; \
    done

# Build crash handler shared libraries, LD_PRELOADed into LND. Two variants:
#   nyx-crash-handler.so  - reports crashes via Nyx hypercalls
#   crash-handler.so      - calls _exit(1), for local reproduction
# -DALLOW_HANDLER_OVERRIDE lets Go install its own signal handlers, which it
# needs to turn nil dereferences into recoverable panics. Go forwards fatal
# signals it doesn't handle to ours.
RUN clang-${LLVM_V} -fPIC -DENABLE_NYX -DCATCH_SIGNALS -DALLOW_HANDLER_OVERRIDE \
    -DNO_PT_NYX -D_GNU_SOURCE \
    smite-nyx-sys/src/nyx-crash-handler.c -ldl -shared -o /nyx-crash-handler.so && \
    clang-${LLVM_V} -fPIC -DCATCH_SIGNALS -DALLOW_HANDLER_OVERRIDE -D_GNU_SOURCE \
    smite-nyx-sys/src/nyx-crash-handler.c -ldl -shared -o /crash-handler.so

# PID 1 when the image boots under bedrock (scripts/setup-bedrock.sh).
RUN clang-${LLVM_V} -static -O2 -I smite-bedrock-sys/src \
    smite-bedrock-sys/guest/init.c -o /bedrock-init

# Runtime image
FROM debian:bookworm-slim
ARG SCENARIO

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libstdc++6 \
    libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*

# Copy LND binary
COPY --from=builder /lnd/cmd/lnd/lnd /usr/local/bin/lnd

# Copy Bitcoin Core binaries
COPY --from=builder /usr/local/bin/bitcoind /usr/local/bin/bitcoind
COPY --from=builder /usr/local/bin/bitcoin-cli /usr/local/bin/bitcoin-cli

# Copy crash handlers and the lnd-scenario binary
COPY --from=builder /nyx-crash-handler.so /crash-handler.so /
COPY --from=builder /bedrock-init /
COPY --from=builder /smite/target/release/lnd_${SCENARIO} /lnd-scenario

# Default to the local crash handler; init.sh overrides with the Nyx version.
# LndTarget forwards this as LD_PRELOAD on lnd only.
ENV SMITE_CRASH_HANDLER=/crash-handler.so

# Copy the init script
COPY ./workloads/lnd/init.sh /init.sh
RUN chmod +x /init.sh /lnd-scenario

WORKDIR /
