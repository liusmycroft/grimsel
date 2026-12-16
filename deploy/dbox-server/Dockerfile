# syntax=docker/dockerfile:1
# Build context must be the workspace root containing grimsel/ and grimsel-box/.

ARG RUST_IMAGE=rust:1.98.1-bookworm
FROM ${RUST_IMAGE} AS builder

WORKDIR /src
COPY grimsel-box ./grimsel-box
COPY grimsel ./grimsel

WORKDIR /src/grimsel
RUN cargo build --release --bin dbox-server

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data /etc/grimsel

COPY --from=builder /src/grimsel/target/release/dbox-server /usr/local/bin/dbox-server

EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/dbox-server"]
CMD ["--listen", "0.0.0.0:8080", "--db", "/data/dbox-pdp.redb"]
