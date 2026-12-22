/* base32.h - RFC 4648 Base32 decoder (what authenticator secrets use). */
#ifndef BASE32_H
#define BASE32_H

#include <stddef.h>
#include <stdint.h>

#define BASE32_OK        0
#define BASE32_ERR_CHAR (-1)  /* invalid character */
#define BASE32_ERR_SIZE (-2)  /* output buffer too small */
#define BASE32_ERR_EMPTY (-3) /* nothing decoded */

/*
 * Decodes case-insensitively; ignores '=' padding, spaces and '-'
 * (many apps display secrets in groups of 4). Writes up to out_cap bytes
 * and sets *out_len.
 */
int base32_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len);

#endif /* BASE32_H */
