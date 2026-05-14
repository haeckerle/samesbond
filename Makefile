CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Wno-unused-parameter -std=gnu11 -pthread
LDFLAGS ?= -pthread

SRC_DIR := src
OBJ_DIR := build

CLIENT_BIN := samesbond
SERVER_BIN := samesbond-server

SHARED_SRCS := proto.c reorder.c streamlink.c iface.c mux.c
CLIENT_SRCS := main.c sshproc.c upload.c socks.c
SERVER_SRCS := server_main.c coord.c

SHARED_OBJS := $(addprefix $(OBJ_DIR)/,$(SHARED_SRCS:.c=.o))
CLIENT_OBJS := $(addprefix $(OBJ_DIR)/,$(CLIENT_SRCS:.c=.o))
SERVER_OBJS := $(addprefix $(OBJ_DIR)/,$(SERVER_SRCS:.c=.o))

.PHONY: all clean install

all: $(CLIENT_BIN) $(SERVER_BIN)

$(CLIENT_BIN): $(SHARED_OBJS) $(CLIENT_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

$(SERVER_BIN): $(SHARED_OBJS) $(SERVER_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)
	$(CC) $(CFLAGS) -I$(SRC_DIR) -c $< -o $@

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

clean:
	rm -rf $(OBJ_DIR) $(CLIENT_BIN) $(SERVER_BIN)

install: $(CLIENT_BIN) $(SERVER_BIN)
	install -m 0755 $(CLIENT_BIN) /usr/local/bin/$(CLIENT_BIN)
	install -m 0755 $(SERVER_BIN) /usr/local/bin/$(SERVER_BIN)
