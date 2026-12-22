/*
 * totp.h - portable HOTP (RFC 4226) / TOTP (RFC 6238) core.
 *
 * No libc allocation, no OS calls, no crypto of its own: the HMAC is supplied
 * by the caller through a function pointer. On the host that is OpenSSL (for
 * tests); on the device it will be mbedTLS or the MCU's crypto block.
 */
#ifndef TOTP_H
#define TOTP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TOTP_SHA1   = 0,
    TOTP_SHA256 = 1,
    TOTP_SHA512 = 2
} totp_alg;

/* Return codes */
#define TOTP_OK          0
#define TOTP_ERR_ARG    (-1)
#define TOTP_ERR_HMAC   (-2)

/*
 * HMAC backend. Compute HMAC(alg, key, msg) into out (capacity >= 64 bytes)
 * and set *outlen to the MAC length (20 / 32 / 64). Return 0 on success.
 */
typedef int (*totp_hmac_fn)(totp_alg alg,
                            const uint8_t *key, size_t key_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t *out, size_t *out_len);

/* HOTP: digits must be 6..8. */
int hotp_compute(totp_hmac_fn hmac, totp_alg alg,
                 const uint8_t *key, size_t key_len,
                 uint64_t counter, unsigned digits, uint32_t *code);

/* TOTP: counter = unix_time / period. period must be > 0. */
int totp_compute(totp_hmac_fn hmac, totp_alg alg,
                 const uint8_t *key, size_t key_len,
                 uint64_t unix_time, unsigned period, unsigned digits,
                 uint32_t *code);

/* Seconds until the current code rolls over (for the countdown bar). */
unsigned totp_seconds_left(uint64_t unix_time, unsigned period);

/*
 * Zero-padded decimal string, e.g. 7081804 with 8 digits -> "07081804".
 * out must hold digits + 1 bytes.
 */
void totp_format(uint32_t code, unsigned digits, char *out);

#ifdef __cplusplus
}
#endif
#endif /* TOTP_H */
