FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from host (built by cargo cross)
COPY ./target/aarch64-unknown-linux-gnu/debug/tinyfw /usr/local/bin/tinyfw

CMD ["/usr/local/bin/tinyfw"]