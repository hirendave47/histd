# histd build/install shortcuts (RHEL9 + Ubuntu24 x86_64)
PREFIX ?= /usr/local
SYSCONFDIR ?= /etc
LOCALSTATEDIR ?= /var
TARGET ?= x86_64-unknown-linux-gnu
BIN := target/$(TARGET)/release/histd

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
	install -Dm0755 $(BIN) $(PREFIX)/bin/histd
	getent group histd >/dev/null || groupadd -f histd || true
	$(PREFIX)/bin/histd install --bin-prefix $(PREFIX)/bin --sysconfdir $(SYSCONFDIR) --localstatedir $(LOCALSTATEDIR)

install-system: install
	systemctl daemon-reload || true
	systemctl enable --now auditd || true
	(command -v augenrules && augenrules --load) || true
	systemctl enable --now histd || true
	$(PREFIX)/bin/histd doctor || true

uninstall:
	-systemctl disable --now histd || true
	-rm -f $(PREFIX)/bin/histd $(SYSCONFDIR)/systemd/system/histd.service
	-rm -f $(SYSCONFDIR)/profile.d/histd.sh $(SYSCONFDIR)/audit/rules.d/histd.rules
	systemctl daemon-reload || true
