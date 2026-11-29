# histd - Linux x86_64. Multi-stage.
# Build:  docker build -t histd .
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
    && groupadd -f histd \
    && mkdir -p /var/lib/histd/spool /var/log/histd /run/histd /etc/histd \
    && chmod 1777 /var/lib/histd/spool
COPY --from=builder /src/target/x86_64-unknown-linux-gnu/release/histd /usr/local/bin/histd
COPY shell /usr/local/share/histd
COPY systemd/histd.service /etc/systemd/system/histd.service
COPY packaging/audit/histd.rules /etc/audit/rules.d/histd.rules
COPY shell/histd.profile.d.sh /etc/profile.d/histd.sh
ENV HISTD_CONFIG=/etc/histd/histd.toml
ENTRYPOINT ["/usr/local/bin/histd"]
CMD ["daemon"]
