CC ?= cc
CFLAGS = -std=c11 -Wall -Wextra -Werror -pedantic -O2 -Iinclude
SAN_FLAGS = -std=c11 -Wall -Wextra -Werror -pedantic -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude

SRCS = src/blocklist.c src/http_parser.c src/proxy.c
OBJS = $(SRCS:src/%.c=build/%.o)

.PHONY: all test clean

all: build/netshield

build:
	mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c $< -o $@

build/netshield: $(OBJS) src/main.c | build
	$(CC) $(CFLAGS) $(OBJS) src/main.c -o $@ -pthread

test: | build
	$(CC) $(SAN_FLAGS) $(SRCS) tests/test_netshield.c -o build/test_runner -lpthread
	./build/test_runner

clean:
	rm -rf build
