CC = gcc
CFLAGS = -Wall -Wextra -O2
LDFLAGS = -lncurses

bt-man: bt-man.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f bt-man

.PHONY: clean
