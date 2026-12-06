CC     = gcc
CFLAGS = -std=c17 -D_POSIX_C_SOURCE=200809L -Wall -Wextra

all: chat

chat: week12/src/chat.c
	$(CC) $(CFLAGS) -o chat week12/src/chat.c

clean:
	rm -f chat

.PHONY: all clean
