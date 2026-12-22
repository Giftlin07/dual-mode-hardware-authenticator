#include "base32.h"

static int b32_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

int base32_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint32_t buf = 0;
    unsigned bits = 0;
    size_t n = 0;

    if (!in || !out || !out_len) return BASE32_ERR_CHAR;

    for (; *in; in++) {
        int v;
        if (*in == '=' || *in == ' ' || *in == '-') continue;
        v = b32_val(*in);
        if (v < 0) return BASE32_ERR_CHAR;

        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_cap) return BASE32_ERR_SIZE;
            out[n++] = (uint8_t)((buf >> bits) & 0xFFu);
        }
    }

    *out_len = n;
    return n ? BASE32_OK : BASE32_ERR_EMPTY;
}
