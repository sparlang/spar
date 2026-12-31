CC      = gcc
CFLAGS  = -std=c11 -O2 -Wall -Wextra -Werror -Iinclude
SRCS    = src/arena.c src/diag.c src/lexer.c src/parser.c src/sema.c src/ir.c src/codegen_aarch64.c src/codegen_x86_64.c src/main.c
TARGET  = neo0

all: $(TARGET)

$(TARGET): $(SRCS) include/neo.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
