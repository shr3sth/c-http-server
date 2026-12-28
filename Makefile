CC ?= gcc
PYTHON ?= python3

CPPFLAGS := -Iinclude -D_POSIX_C_SOURCE=200809L
BASE_CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow \
               -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -g
LDFLAGS := -pthread

BUILD_DIR := build
OBJ_DIR := $(BUILD_DIR)/obj
DBG_OBJ_DIR := $(BUILD_DIR)/obj-debug
SAN_OBJ_DIR := $(BUILD_DIR)/obj-san
TSAN_OBJ_DIR := $(BUILD_DIR)/obj-tsan

SERVER_BIN := $(BUILD_DIR)/httpd
SERVER_DBG_BIN := $(BUILD_DIR)/httpd-debug
SERVER_SAN_BIN := $(BUILD_DIR)/httpd-san
SERVER_TSAN_BIN := $(BUILD_DIR)/httpd-tsan

UNIT_BIN := $(BUILD_DIR)/test_http_parser
UNIT_SAN_BIN := $(BUILD_DIR)/test_http_parser-san

COMMON_SRCS := src/net.c \
               src/http_parser.c \
               src/http_response.c \
               src/static_files.c \
               src/thread_pool.c \
               src/server.c

SERVER_SRCS := $(COMMON_SRCS) src/main.c
UNIT_SRCS := src/http_parser.c src/static_files.c tests/unit/test_http_parser.c

SERVER_OBJS := $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SERVER_SRCS))
UNIT_OBJS := $(patsubst %.c,$(OBJ_DIR)/unit_%.o,$(UNIT_SRCS))

SERVER_DBG_OBJS := $(patsubst src/%.c,$(DBG_OBJ_DIR)/%.o,$(SERVER_SRCS))

SAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer
TSAN_FLAGS := -fsanitize=thread -fno-omit-frame-pointer

SERVER_SAN_OBJS := $(patsubst src/%.c,$(SAN_OBJ_DIR)/%.o,$(SERVER_SRCS))
UNIT_SAN_OBJS := $(patsubst %.c,$(SAN_OBJ_DIR)/unit_%.o,$(UNIT_SRCS))
SERVER_TSAN_OBJS := $(patsubst src/%.c,$(TSAN_OBJ_DIR)/%.o,$(SERVER_SRCS))

.PHONY: all debug test unit integration sanitize tsan clean

all: $(SERVER_BIN)

debug: $(SERVER_DBG_BIN)

$(SERVER_BIN): $(SERVER_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -O2 $(SERVER_OBJS) $(LDFLAGS) -o $@

$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -O2 -c $< -o $@

$(SERVER_DBG_BIN): $(SERVER_DBG_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -Og $(SERVER_DBG_OBJS) $(LDFLAGS) -o $@

$(DBG_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -Og -c $< -o $@

$(UNIT_BIN): $(UNIT_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -O2 $(UNIT_OBJS) $(LDFLAGS) -o $@

$(OBJ_DIR)/unit_%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -O2 -c $< -o $@

unit: $(UNIT_BIN)
	./$(UNIT_BIN)

integration: $(SERVER_BIN)
	$(PYTHON) -m unittest discover -s tests/integration -v

test: unit integration

$(SERVER_SAN_BIN): $(SERVER_SAN_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -O1 $(SAN_FLAGS) $(SERVER_SAN_OBJS) $(LDFLAGS) -o $@

$(SAN_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -O1 $(SAN_FLAGS) -c $< -o $@

$(UNIT_SAN_BIN): $(UNIT_SAN_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -O1 $(SAN_FLAGS) $(UNIT_SAN_OBJS) $(LDFLAGS) -o $@

$(SAN_OBJ_DIR)/unit_%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -O1 $(SAN_FLAGS) -c $< -o $@

sanitize: $(SERVER_SAN_BIN) $(UNIT_SAN_BIN)
	./$(UNIT_SAN_BIN)
	HTTPD_BIN=./$(SERVER_SAN_BIN) $(PYTHON) -m unittest discover -s tests/integration -v

$(SERVER_TSAN_BIN): $(SERVER_TSAN_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(BASE_CFLAGS) -O1 $(TSAN_FLAGS) $(SERVER_TSAN_OBJS) $(LDFLAGS) -o $@

$(TSAN_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(BASE_CFLAGS) -O1 $(TSAN_FLAGS) -c $< -o $@

tsan: $(SERVER_TSAN_BIN)
	HTTPD_BIN=./$(SERVER_TSAN_BIN) $(PYTHON) -m unittest discover -s tests/integration -v

clean:
	rm -rf $(BUILD_DIR)
