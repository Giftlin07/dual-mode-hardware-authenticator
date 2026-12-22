/*
 * otpauth.h - parser for otpauth:// provisioning URIs (the QR content that
 * Keycloak and Google-style apps use).
 *
 *   otpauth://totp/Issuer:user@example.com?secret=BASE32&issuer=Issuer
 *            &algorithm=SHA1&digits=6&period=30
 */
#ifndef OTPAUTH_H
#define OTPAUTH_H

#include <stddef.h>
#include <stdint.h>
#include "totp.h"

#define OTPAUTH_MAX_SECRET 128
#define OTPAUTH_MAX_NAME    64

#define OTPAUTH_OK            0
#define OTPAUTH_ERR_SCHEME  (-1)  /* not otpauth:// */
#define OTPAUTH_ERR_TYPE    (-2)  /* not totp/hotp */
#define OTPAUTH_ERR_SECRET  (-3)  /* missing/invalid secret */
#define OTPAUTH_ERR_PARAM   (-4)  /* bad algorithm/digits/period/counter */
#define OTPAUTH_ERR_SIZE    (-5)  /* something too long for the buffers */

typedef struct {
    int      is_totp;                      /* 1 = totp, 0 = hotp */
    char     issuer[OTPAUTH_MAX_NAME];
    char     label[OTPAUTH_MAX_NAME];      /* account name, without issuer */
    uint8_t  secret[OTPAUTH_MAX_SECRET];
    size_t   secret_len;
    totp_alg alg;                          /* default SHA1 */
    unsigned digits;                       /* default 6 */
    unsigned period;                       /* default 30 (totp) */
    uint64_t counter;                      /* hotp only */
} otpauth_t;

int otpauth_parse(const char *uri, otpauth_t *out);

#endif /* OTPAUTH_H */
