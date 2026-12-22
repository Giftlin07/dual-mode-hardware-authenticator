#include "totp.h"

static const uint32_t POW10[] = {
    1u, 10u, 100u, 1000u, 10000u, 100000u, 1000000u, 10000000u, 100000000u
};

int hotp_compute(totp_hmac_fn hmac, totp_alg alg,
                 const uint8_t *key, size_t key_len,
                 uint64_t counter, unsigned digits, uint32_t *code)
{
    uint8_t msg[8];
    uint8_t mac[64];
    size_t mac_len = 0;
    unsigned off;
    uint32_t bin;
    int i;

    if (!hmac || !key || key_len == 0 || !code) return TOTP_ERR_ARG;
    if (digits < 6 || digits > 8) return TOTP_ERR_ARG;

    /* Counter as 8 bytes, big endian. */
    for (i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFFu);
        counter >>= 8;
    }

    if (hmac(alg, key, key_len, msg, sizeof msg, mac, &mac_len) != 0)
        return TOTP_ERR_HMAC;
    if (mac_len < 20 || mac_len > sizeof mac) return TOTP_ERR_HMAC;

    /* RFC 4226 dynamic truncation. */
    off = mac[mac_len - 1] & 0x0Fu;
    bin = ((uint32_t)(mac[off]     & 0x7Fu) << 24) |
          ((uint32_t)(mac[off + 1] & 0xFFu) << 16) |
          ((uint32_t)(mac[off + 2] & 0xFFu) <<  8) |
          ((uint32_t)(mac[off + 3] & 0xFFu));

    *code = bin % POW10[digits];
    return TOTP_OK;
}

int totp_compute(totp_hmac_fn hmac, totp_alg alg,
                 const uint8_t *key, size_t key_len,
                 uint64_t unix_time, unsigned period, unsigned digits,
                 uint32_t *code)
{
    if (period == 0) return TOTP_ERR_ARG;
    return hotp_compute(hmac, alg, key, key_len,
                        unix_time / period, digits, code);
}

unsigned totp_seconds_left(uint64_t unix_time, unsigned period)
{
    if (period == 0) return 0;
    return period - (unsigned)(unix_time % period);
}

void totp_format(uint32_t code, unsigned digits, char *out)
{
    unsigned i;
    for (i = digits; i > 0; i--) {
        out[i - 1] = (char)('0' + (code % 10u));
        code /= 10u;
    }
    out[digits] = '\0';
}
