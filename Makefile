CC      ?= gcc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -Iinclude
LDFLAGS ?=

BUILD_DIR := build
BIN_DIR   := bin

SERVER_BIN := $(BIN_DIR)/tftp_server
CLIENT_BIN := $(BIN_DIR)/tftp_client
TEST_BIN   := $(BIN_DIR)/test_protocol

COMMON_OBJ := $(BUILD_DIR)/tftp.o
SERVER_OBJ := $(BUILD_DIR)/tftp_server.o
CLIENT_OBJ := $(BUILD_DIR)/tftp_client.o
TEST_OBJ   := $(BUILD_DIR)/test_protocol.o

.PHONY: all debug unit-test integration-test test asan-test clean

all: $(SERVER_BIN) $(CLIENT_BIN)

debug:
	$(MAKE) CC="$(CC)" CFLAGS="-std=c11 -Wall -Wextra -Werror -Wpedantic -g -O0 -fsanitize=address,undefined -Iinclude" LDFLAGS="-fsanitize=address,undefined" clean all

asan-test:
	$(MAKE) CC="$(CC)" CFLAGS="-std=c11 -Wall -Wextra -Werror -Wpedantic -g -O1 -fsanitize=address,undefined -Iinclude" LDFLAGS="-fsanitize=address,undefined" clean test

$(BUILD_DIR) $(BIN_DIR):
	@mkdir -p $@

$(BUILD_DIR)/tftp.o: src/tftp.c include/tftp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/tftp_server.o: src/tftp_server.c include/tftp_server.h include/tftp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/tftp_client.o: src/tftp_client.c include/tftp_client.h include/tftp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/test_protocol.o: tests/test_protocol.c include/tftp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(SERVER_BIN): $(SERVER_OBJ) $(COMMON_OBJ) | $(BIN_DIR)
	$(CC) $(LDFLAGS) $^ -o $@

$(CLIENT_BIN): $(CLIENT_OBJ) $(COMMON_OBJ) | $(BIN_DIR)
	$(CC) $(LDFLAGS) $^ -o $@

$(TEST_BIN): $(TEST_OBJ) $(COMMON_OBJ) | $(BIN_DIR)
	$(CC) $(LDFLAGS) $^ -o $@

unit-test: $(TEST_BIN)
	./$(TEST_BIN)

integration-test: all
	python3 tests/test_integration.py

test: unit-test integration-test

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
