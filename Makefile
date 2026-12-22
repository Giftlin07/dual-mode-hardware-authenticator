
CC := cc
CFLAGS := -std=c99 -Wall -Wextra -Wpedantic -O2

OPENSSL_PREFIX := $(shell brew --prefix openssl@3)
CPPFLAGS := -I$(OPENSSL_PREFIX)/include
LDFLAGS := -L$(OPENSSL_PREFIX)/lib
LDLIBS := -lcrypto

CORE := totp.c base32.c otpauth.c

all: cli

test: test_totp
	./test_totp

test_totp: $(CORE) hmac_openssl.c test_main.c totp.h base32.h otpauth.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(CORE) hmac_openssl.c test_main.c $(LDLIBS)

cli: totp_cli

totp_cli: $(CORE) hmac_openssl.c totp_cli.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(CORE) hmac_openssl.c totp_cli.c $(LDLIBS)

clean:
	rm -f test_totp totp_cli

.PHONY: all test cli clean
