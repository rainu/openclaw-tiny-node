# Native build and checks. The router binary is built by scripts/build-armv7.sh
# (see docs/development.md).

CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
WARNINGS := -std=c11 -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith \
            -Wstrict-prototypes -Wmissing-prototypes
WERROR ?=
DEP_CFLAGS := $(shell $(PKG_CONFIG) --cflags openssl json-c)
DEP_LIBS := $(shell $(PKG_CONFIG) --libs openssl json-c)

SOURCES := $(wildcard src/*.c)
HEADERS := $(wildcard src/*.h)
NATIVE := build/tiny-node-native

.PHONY: all native armv7 test format format-check clean

all: native

native: $(NATIVE)

$(NATIVE): $(SOURCES) $(HEADERS)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(WERROR) $(DEP_CFLAGS) \
	  $(SOURCES) -o $@ $(LDFLAGS) $(DEP_LIBS)

armv7:
	scripts/build-armv7.sh

test: $(NATIVE)
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_cli.py
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_mock.py
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_approval.py
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_parallel.py
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_files.py
	TINY_NODE_BIN=$(abspath $(NATIVE)) python3 tests/test_resume.py

format:
	clang-format -i $(SOURCES) $(HEADERS)

format-check:
	clang-format --dry-run --Werror $(SOURCES) $(HEADERS)

clean:
	rm -rf build
