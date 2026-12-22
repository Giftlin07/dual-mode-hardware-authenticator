/*
 * hmac_openssl.c - HOST-ONLY HMAC backend for tests.
 * On the device, replace this with an mbedTLS (or hardware) backend that
 * implements the same totp_hmac_fn signature.
 */
#include "totp.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

int hmac_openssl(totp_alg alg,
                 const uint8_t *key, size_t key_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *out, size_t *out_len)
{
    const EVP_MD *md;
    unsigned int len = 0;

    switch (alg) {
    case TOTP_SHA1:   md = EVP_sha1();   break;
    case TOTP_SHA256: md = EVP_sha256(); break;
    case TOTP_SHA512: md = EVP_sha512(); break;
    default: return -1;
    }

    if (!HMAC(md, key, (int)key_len, msg, msg_len, out, &len)) return -1;
    *out_len = len;
    return 0;
}
