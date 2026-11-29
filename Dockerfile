# usagewatch - Linux x86_64. Multi-stage.
# Build:  docker build -t usagewatch .
# Runtime targets RHEL9-style / Ubuntu24; this image is for building/testing.

FROM docker.io/library/rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --target x86_64-unknown-linux-gnu

# ---- minimal runtime (Ubuntu 24.04 base) ----
FROM docker.io/library/ubuntu:24.04 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates libsqlite3-0 auditd sqlite3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -f usagewatch \
    && mkdir -p /var/lib/usagewatch/spool /var/log/usagewatch /run/usagewatch /etc/usagewatch \
    && chmod 1777 /var/lib/usagewatch/spool
COPY --from=builder /src/target/x86_64-unknown-linux-gnu/release/usagewatch /usr/local/bin/usagewatch
COPY shell /usr/local/share/usagewatch
COPY systemd/usagewatch.service /etc/systemd/system/usagewatch.service
COPY packaging/audit/usagewatch.rules /etc/audit/rules.d/usagewatch.rules
COPY shell/usagewatch.profile.d.sh /etc/profile.d/usagewatch.sh
ENV USAGEWATCH_CONFIG=/etc/usagewatch/usagewatch.toml
ENTRYPOINT ["/usr/local/bin/usagewatch"]
CMD ["daemon"]
