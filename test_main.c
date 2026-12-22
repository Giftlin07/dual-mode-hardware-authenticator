/*
 * Host test: RFC 4226 + RFC 6238 vectors, Base32, and otpauth:// parsing.
 * Exit status is non-zero if anything fails.
 */
#include <stdio.h>
#include <string.h>

#include "totp.h"
#include "base32.h"
#include "otpauth.h"

int hmac_openssl(totp_alg, const uint8_t *, size_t, const uint8_t *, size_t,
                 uint8_t *, size_t *);

static int failures = 0, checks = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- RFC 4226 Appendix D: HOTP, SHA1, 6 digits ------------------------- */
static void test_hotp(void)
{
    static const char *K = "12345678901234567890";
    static const char *EXP[10] = {
        "755224", "287082", "359152", "969429", "338314",
        "254676", "287922", "162583", "399871", "520489"
    };
    unsigned c;
    for (c = 0; c < 10; c++) {
        uint32_t code; char s[16];
        int r = hotp_compute(hmac_openssl, TOTP_SHA1, (const uint8_t *)K, 20, c, 6, &code);
        totp_format(code, 6, s);
        CHECK(r == 0 && strcmp(s, EXP[c]) == 0, "HOTP counter %u: got %s want %s", c, s, EXP[c]);
    }
}

/* ---- RFC 6238 Appendix B: TOTP, 8 digits ------------------------------- */
static void test_totp(void)
{
    static const char *K1   = "12345678901234567890";
    static const char *K256 = "12345678901234567890123456789012";
    static const char *K512 = "1234567890123456789012345678901234567890123456789012345678901234";
    static const struct { uint64_t t; const char *s1, *s256, *s512; } V[] = {
        {          59ULL, "94287082", "46119246", "90693936" },
        {  1111111109ULL, "07081804", "68084774", "25091201" },
        {  1111111111ULL, "14050471", "67062674", "99943326" },
        {  1234567890ULL, "89005924", "91819424", "93441116" },
        {  2000000000ULL, "69279037", "90698825", "38618901" },
        { 20000000000ULL, "65353130", "77737706", "47863826" },
    };
    size_t i;
    for (i = 0; i < sizeof V / sizeof V[0]; i++) {
        uint32_t code; char s[16];

        totp_compute(hmac_openssl, TOTP_SHA1, (const uint8_t *)K1, 20, V[i].t, 30, 8, &code);
        totp_format(code, 8, s);
        CHECK(strcmp(s, V[i].s1) == 0, "TOTP SHA1   t=%llu got %s want %s", (unsigned long long)V[i].t, s, V[i].s1);

        totp_compute(hmac_openssl, TOTP_SHA256, (const uint8_t *)K256, 32, V[i].t, 30, 8, &code);
        totp_format(code, 8, s);
        CHECK(strcmp(s, V[i].s256) == 0, "TOTP SHA256 t=%llu got %s want %s", (unsigned long long)V[i].t, s, V[i].s256);

        totp_compute(hmac_openssl, TOTP_SHA512, (const uint8_t *)K512, 64, V[i].t, 30, 8, &code);
        totp_format(code, 8, s);
        CHECK(strcmp(s, V[i].s512) == 0, "TOTP SHA512 t=%llu got %s want %s", (unsigned long long)V[i].t, s, V[i].s512);
    }

    CHECK(totp_seconds_left(59, 30) == 1, "seconds_left(59)");
    CHECK(totp_seconds_left(60, 30) == 30, "seconds_left(60)");
    {
        uint32_t c;
        CHECK(totp_compute(hmac_openssl, TOTP_SHA1, (const uint8_t *)K1, 20, 59, 0, 6, &c) != 0, "period 0 must fail");
        CHECK(totp_compute(hmac_openssl, TOTP_SHA1, (const uint8_t *)K1, 20, 59, 30, 5, &c) != 0, "5 digits must fail");
    }
}

/* ---- Base32 ------------------------------------------------------------ */
static void test_base32(void)
{
    uint8_t b[64]; size_t n = 0;

    /* RFC 4648 vectors */
    CHECK(base32_decode("MZXW6YTBOI======", b, sizeof b, &n) == 0 && n == 6 && memcmp(b, "foobar", 6) == 0, "b32 foobar");
    CHECK(base32_decode("mzxw6ytboi", b, sizeof b, &n) == 0 && n == 6 && memcmp(b, "foobar", 6) == 0, "b32 lowercase/no padding");
    CHECK(base32_decode("MZXW 6YTB-OI", b, sizeof b, &n) == 0 && n == 6 && memcmp(b, "foobar", 6) == 0, "b32 grouped");
    /* The RFC 6238 SHA1 secret, as authenticator apps show it */
    CHECK(base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", b, sizeof b, &n) == 0 && n == 20 &&
          memcmp(b, "12345678901234567890", 20) == 0, "b32 rfc6238 secret");
    CHECK(base32_decode("MZXW1===", b, sizeof b, &n) == BASE32_ERR_CHAR, "b32 invalid char '1'");
    CHECK(base32_decode("MZXW6YTBOI", b, 3, &n) == BASE32_ERR_SIZE, "b32 overflow");
    CHECK(base32_decode("", b, sizeof b, &n) == BASE32_ERR_EMPTY, "b32 empty");
}

/* ---- otpauth:// -------------------------------------------------------- */
static void test_otpauth(void)
{
    otpauth_t o;
    int r;

    r = otpauth_parse("otpauth://totp/Keycloak:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
                      "&issuer=Keycloak&algorithm=SHA1&digits=6&period=30", &o);
    CHECK(r == OTPAUTH_OK, "keycloak-style uri parse (%d)", r);
    CHECK(strcmp(o.issuer, "Keycloak") == 0, "issuer '%s'", o.issuer);
    CHECK(strcmp(o.label, "alice@example.com") == 0, "label '%s'", o.label);
    CHECK(o.secret_len == 20 && memcmp(o.secret, "12345678901234567890", 20) == 0, "secret bytes");
    CHECK(o.alg == TOTP_SHA1 && o.digits == 6 && o.period == 30 && o.is_totp, "params");

    /* Defaults, no issuer param, encoded colon, spaces */
    r = otpauth_parse("otpauth://totp/Example%3A%20bob?secret=MZXW6YTBOI", &o);
    CHECK(r == OTPAUTH_OK && strcmp(o.issuer, "Example") == 0 && strcmp(o.label, "bob") == 0, "encoded colon path");
    CHECK(o.alg == TOTP_SHA1 && o.digits == 6 && o.period == 30, "defaults");

    /* SHA256 / 8 digits / 60 s */
    r = otpauth_parse("otpauth://totp/x?secret=MZXW6YTBOI&algorithm=sha256&digits=8&period=60", &o);
    CHECK(r == OTPAUTH_OK && o.alg == TOTP_SHA256 && o.digits == 8 && o.period == 60, "sha256/8/60");

    /* HOTP */
    r = otpauth_parse("otpauth://hotp/x?secret=MZXW6YTBOI&counter=7", &o);
    CHECK(r == OTPAUTH_OK && !o.is_totp && o.counter == 7, "hotp counter");

    /* Errors */
    CHECK(otpauth_parse("https://example.com", &o) == OTPAUTH_ERR_SCHEME, "bad scheme");
    CHECK(otpauth_parse("otpauth://steam/x?secret=MZXW6YTBOI", &o) == OTPAUTH_ERR_TYPE, "bad type");
    CHECK(otpauth_parse("otpauth://totp/x?issuer=A", &o) == OTPAUTH_ERR_SECRET, "missing secret");
    CHECK(otpauth_parse("otpauth://totp/x?secret=!!!!", &o) == OTPAUTH_ERR_SECRET, "bad secret");
    CHECK(otpauth_parse("otpauth://totp/x?secret=MZXW6YTBOI&digits=9", &o) == OTPAUTH_ERR_PARAM, "digits 9");
    CHECK(otpauth_parse("otpauth://totp/x?secret=MZXW6YTBOI&algorithm=MD5", &o) == OTPAUTH_ERR_PARAM, "md5");
    CHECK(otpauth_parse("otpauth://totp/x?secret=MZXW6YTBOI&period=0", &o) == OTPAUTH_ERR_PARAM, "period 0");
    CHECK(otpauth_parse("otpauth://totp/bad%2?secret=MZXW6YTBOI", &o) != OTPAUTH_OK, "truncated %% escape");

    /* End to end: URI -> code, same value as the RFC 6238 SHA1 vector (6 digits of t=59 -> 287082) */
    r = otpauth_parse("otpauth://totp/t?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &o);
    if (r == OTPAUTH_OK) {
        uint32_t code; char s[16];
        totp_compute(hmac_openssl, o.alg, o.secret, o.secret_len, 59, o.period, o.digits, &code);
        totp_format(code, o.digits, s);
        CHECK(strcmp(s, "287082") == 0, "uri end-to-end got %s", s);
    }
}

int main(void)
{
    test_hotp();
    test_totp();
    test_base32();
    test_otpauth();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
