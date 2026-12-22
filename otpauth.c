#include "otpauth.h"
#include "base32.h"

#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decode s[0..n) into out (NUL-terminated). Returns 0 or -1. */
static int pct_decode(const char *s, size_t n, char *out, size_t cap)
{
    size_t o = 0, i = 0;
    while (i < n) {
        char c = s[i];
        if (c == '%') {
            int h, l;
            if (i + 2 >= n) return -1;      /* need two hex digits after '%' */
            h = hexval(s[i + 1]);
            l = hexval(s[i + 2]);
            if (h < 0 || l < 0) return -1;
            c = (char)((h << 4) | l);
            i += 3;
        } else {
            i++;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = c;
    }
    out[o] = '\0';
    return 0;
}

static int ieq(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
    }
    return *a == *b;
}

/* Parse an unsigned decimal; returns 0 on success. */
static int parse_u64(const char *s, uint64_t *v)
{
    uint64_t r = 0;
    if (!*s) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        if (r > (UINT64_MAX - 9) / 10) return -1;
        r = r * 10 + (uint64_t)(*s - '0');
    }
    *v = r;
    return 0;
}

int otpauth_parse(const char *uri, otpauth_t *out)
{
    static const char SCHEME[] = "otpauth://";
    const char *p, *slash, *q, *path_end;
    char path[2 * OTPAUTH_MAX_NAME + 4];
    char type[8];
    char key[16];
    char val[256];
    int have_secret = 0, issuer_param = 0;

    if (!uri || !out) return OTPAUTH_ERR_SCHEME;
    memset(out, 0, sizeof *out);
    out->alg = TOTP_SHA1;
    out->digits = 6;
    out->period = 30;

    if (strncmp(uri, SCHEME, sizeof SCHEME - 1) != 0) return OTPAUTH_ERR_SCHEME;
    p = uri + sizeof SCHEME - 1;

    /* type */
    slash = strchr(p, '/');
    if (!slash || (size_t)(slash - p) >= sizeof type) return OTPAUTH_ERR_TYPE;
    memcpy(type, p, (size_t)(slash - p));
    type[slash - p] = '\0';
    if (ieq(type, "totp"))      out->is_totp = 1;
    else if (ieq(type, "hotp")) out->is_totp = 0;
    else return OTPAUTH_ERR_TYPE;

    /* path = "Issuer:label" or just "label" */
    p = slash + 1;
    q = strchr(p, '?');
    path_end = q ? q : p + strlen(p);
    if (pct_decode(p, (size_t)(path_end - p), path, sizeof path) != 0)
        return OTPAUTH_ERR_SIZE;

    {
        char *colon = strchr(path, ':');
        const char *lab = path;
        if (colon) {
            *colon = '\0';
            lab = colon + 1;
            while (*lab == ' ') lab++;
            if (strlen(path) >= sizeof out->issuer) return OTPAUTH_ERR_SIZE;
            strcpy(out->issuer, path);
        }
        if (strlen(lab) >= sizeof out->label) return OTPAUTH_ERR_SIZE;
        strcpy(out->label, lab);
    }

    /* query parameters */
    p = q ? q + 1 : path_end;
    while (*p) {
        const char *amp = strchr(p, '&');
        const char *end = amp ? amp : p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(end - p));

        if (eq) {
            size_t klen = (size_t)(eq - p);
            if (klen < sizeof key) {
                memcpy(key, p, klen);
                key[klen] = '\0';
                if (pct_decode(eq + 1, (size_t)(end - eq - 1), val, sizeof val) != 0)
                    return OTPAUTH_ERR_SIZE;

                if (ieq(key, "secret")) {
                    int r = base32_decode(val, out->secret, sizeof out->secret,
                                          &out->secret_len);
                    if (r == BASE32_ERR_SIZE) return OTPAUTH_ERR_SIZE;
                    if (r != BASE32_OK) return OTPAUTH_ERR_SECRET;
                    have_secret = 1;
                } else if (ieq(key, "issuer")) {
                    if (strlen(val) >= sizeof out->issuer) return OTPAUTH_ERR_SIZE;
                    strcpy(out->issuer, val);
                    issuer_param = 1;
                } else if (ieq(key, "algorithm")) {
                    if (ieq(val, "SHA1"))        out->alg = TOTP_SHA1;
                    else if (ieq(val, "SHA256")) out->alg = TOTP_SHA256;
                    else if (ieq(val, "SHA512")) out->alg = TOTP_SHA512;
                    else return OTPAUTH_ERR_PARAM;
                } else if (ieq(key, "digits")) {
                    uint64_t d;
                    if (parse_u64(val, &d) != 0 || d < 6 || d > 8)
                        return OTPAUTH_ERR_PARAM;
                    out->digits = (unsigned)d;
                } else if (ieq(key, "period")) {
                    uint64_t d;
                    if (parse_u64(val, &d) != 0 || d == 0 || d > 3600)
                        return OTPAUTH_ERR_PARAM;
                    out->period = (unsigned)d;
                } else if (ieq(key, "counter")) {
                    if (parse_u64(val, &out->counter) != 0)
                        return OTPAUTH_ERR_PARAM;
                }
                /* unknown keys are ignored */
            }
        }
        p = amp ? amp + 1 : end;
    }
    (void)issuer_param; /* issuer= overrides the path prefix, as the spec advises */

    if (!have_secret) return OTPAUTH_ERR_SECRET;
    return OTPAUTH_OK;
}
