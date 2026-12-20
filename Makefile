CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror -pthread
LDFLAGS ?= -pthread

all: qubiqoin-bridge test_bridge

qubiqoin-bridge: src/dashboard.h src/settings.h src/qubiqoin_bridge.c src/kh_ref.c src/qbq_addr.c
	$(CC) $(CFLAGS) -Isrc $(filter %.c,$^) -o $@ $(LDFLAGS)

test_bridge: tests/test_bridge.c src/kh_ref.c src/qbq_addr.c
	$(CC) $(CFLAGS) -Isrc $^ -o $@ $(LDFLAGS)
	./test_bridge

clean:
	rm -f qubiqoin-bridge test_bridge

.PHONY: all clean
