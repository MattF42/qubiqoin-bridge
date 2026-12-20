CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror -pthread
LDFLAGS ?= -pthread
VERSION := $(shell cat VERSION)
PACKAGE := qubiqoin-bridge-$(VERSION)-linux-$(shell uname -m)

all: qubiqoin-bridge test_bridge

qubiqoin-bridge: VERSION $(wildcard src/*.h) src/qubiqoin_bridge.c src/kh_ref.c src/qbq_addr.c
	$(CC) $(CFLAGS) -DBRIDGE_VERSION='"$(VERSION)"' -Isrc $(filter %.c,$^) -o $@ $(LDFLAGS)

test_bridge: tests/test_bridge.c src/kh_ref.c src/qbq_addr.c
	$(CC) $(CFLAGS) -Isrc $^ -o $@ $(LDFLAGS)
	./test_bridge

check: qubiqoin-bridge test_bridge
	./test_bridge
	python3 tests/test_wallets.py

release: check
	test "$$(uname -s)" = Linux
	test "$$(./qubiqoin-bridge --version)" = "qubiqoin-bridge $(VERSION)"
	mkdir -p dist/$(PACKAGE)
	install -m 755 qubiqoin-bridge dist/$(PACKAGE)/
	install -m 644 settings.yaml dist/$(PACKAGE)/config.yaml
	tar -C dist -czf dist/$(PACKAGE).tar.gz $(PACKAGE)/qubiqoin-bridge $(PACKAGE)/config.yaml

clean:
	rm -f qubiqoin-bridge test_bridge
	rm -rf dist/$(PACKAGE) dist/$(PACKAGE).tar.gz

.PHONY: all check release clean
