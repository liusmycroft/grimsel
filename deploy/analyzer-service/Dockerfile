# syntax=docker/dockerfile:1
# Build context must be the workspace root containing grimsel-analyzer/.

ARG RUST_IMAGE=rust:1.98.1-bookworm
FROM ${RUST_IMAGE} AS builder

WORKDIR /src
COPY grimsel-analyzer ./grimsel-analyzer

WORKDIR /src/grimsel-analyzer
RUN cargo build --release --bin grimsel-analyzer-service

FROM debian:bookworm-slim AS runtime

ARG CVC5_VERSION=1.4.2
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="$(dpkg --print-architecture)" \
    && case "$ARCH" in \
         amd64) CVC5_ARCH="x86_64" ;; \
         arm64) CVC5_ARCH="arm64" ;; \
         *) echo "unsupported arch: $ARCH" && exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/cvc5/cvc5/releases/download/cvc5-${CVC5_VERSION}/cvc5-Linux-${CVC5_ARCH}-static.zip" -o /tmp/cvc5.zip \
    && unzip -q /tmp/cvc5.zip -d /tmp/cvc5 \
    && cp /tmp/cvc5/*/bin/cvc5 /usr/local/bin/cvc5 \
    && chmod +x /usr/local/bin/cvc5 \
    && rm -rf /tmp/cvc5 /tmp/cvc5.zip \
    && mkdir -p /data

COPY --from=builder /src/grimsel-analyzer/target/release/grimsel-analyzer-service /usr/local/bin/grimsel-analyzer-service

EXPOSE 8081
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/grimsel-analyzer-service"]
CMD ["--listen", "0.0.0.0:8081", "--cvc5", "/usr/local/bin/cvc5", "--db-path", "/data/analyzer-findings.redb"]
