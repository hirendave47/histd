# usagewatch build/install shortcuts (RHEL9 + Ubuntu24 x86_64)
PREFIX ?= /usr/local
SYSCONFDIR ?= /etc
LOCALSTATEDIR ?= /var
TARGET ?= x86_64-unknown-linux-gnu
BIN := target/$(TARGET)/release/usagewatch

.PHONY: all build check test clippy fmt install install-system uninstall

all: build

build:
	rustup target add $(TARGET) 2>/dev/null || true
	cargo build --release --target $(TARGET)

check:
	cargo check --target $(TARGET)

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

install: build
	install -Dm0755 $(BIN) $(PREFIX)/bin/usagewatch
	getent group usagewatch >/dev/null || groupadd -f usagewatch || true
	$(PREFIX)/bin/usagewatch install --bin-prefix $(PREFIX)/bin --sysconfdir $(SYSCONFDIR) --localstatedir $(LOCALSTATEDIR)

install-system: install
	systemctl daemon-reload || true
	systemctl enable --now auditd || true
	(command -v augenrules && augenrules --load) || true
	systemctl enable --now usagewatch || true
	$(PREFIX)/bin/usagewatch doctor || true

uninstall:
	-systemctl disable --now usagewatch || true
	-rm -f $(PREFIX)/bin/usagewatch $(SYSCONFDIR)/systemd/system/usagewatch.service
	-rm -f $(SYSCONFDIR)/profile.d/usagewatch.sh $(SYSCONFDIR)/audit/rules.d/usagewatch.rules
	systemctl daemon-reload || true
