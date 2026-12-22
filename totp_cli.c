/*
 * totp_cli.c - host tool: print the current TOTP code for a secret.
 *
 *   ./totp_cli GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
 *   ./totp_cli 'otpauth://totp/Keycloak:alice?secret=...&issuer=Keycloak'
 *   ./totp_cli <secret-or-uri> <unix_time>     (fixed time, for testing)
 *
 * Compare its output with Google Authenticator (or Keycloak) using the same secret.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "totp.h"
#include "base32.h"
#include "otpauth.h"

int hmac_openssl(totp_alg, const uint8_t *, size_t, const uint8_t *, size_t,
                 uint8_t *, size_t *);

int main(int argc, char **argv)
{
    otpauth_t o;
    uint64_t now;
    uint32_t code;
    char s[16];

    if (argc < 2) {
        fprintf(stderr, "usage: %s <base32-secret | otpauth-uri> [unix_time]\n", argv[0]);
        return 2;
    }

    if (strncmp(argv[1], "otpauth://", 10) == 0) {
        int r = otpauth_parse(argv[1], &o);
        if (r != OTPAUTH_OK) { fprintf(stderr, "bad otpauth uri (error %d)\n", r); return 1; }
    } else {
        memset(&o, 0, sizeof o);
        o.is_totp = 1; o.alg = TOTP_SHA1; o.digits = 6; o.period = 30;
        if (base32_decode(argv[1], o.secret, sizeof o.secret, &o.secret_len) != BASE32_OK) {
            fprintf(stderr, "bad base32 secret\n");
            return 1;
        }
    }
    if (!o.is_totp) { fprintf(stderr, "only totp is supported by this tool\n"); return 1; }

    now = (argc >= 3) ? strtoull(argv[2], NULL, 10) : (uint64_t)time(NULL);

    if (totp_compute(hmac_openssl, o.alg, o.secret, o.secret_len, now, o.period, o.digits, &code) != 0) {
        fprintf(stderr, "compute failed\n");
        return 1;
    }
    totp_format(code, o.digits, s);
    printf("%s  (expires in %us)  unix=%llu\n", s, totp_seconds_left(now, o.period), (unsigned long long)now);
    return 0;
}
