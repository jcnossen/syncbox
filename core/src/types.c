#include "syncbox/types.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#include <direct.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

const char *sbx_err_str(sbx_err_t err) {
    switch (err) {
        case SBX_OK: return "ok";
        case SBX_ERR_INVALID: return "invalid argument";
        case SBX_ERR_IO: return "I/O error";
        case SBX_ERR_CRYPTO: return "cryptographic authentication or key error";
        case SBX_ERR_NOT_FOUND: return "not found";
        case SBX_ERR_QUOTA: return "storage quota exceeded";
        case SBX_ERR_NOMEM: return "out of memory";
        case SBX_ERR_NET: return "network error";
        case SBX_ERR_TIMEOUT: return "timeout";
        case SBX_ERR_DB: return "database error";
        case SBX_ERR_CORRUPT: return "data integrity mismatch";
        case SBX_ERR_NO_KEY: return "vault key not configured on this node";
        default: return "unknown error";
    }
}

const char *sbx_role_str(sbx_role_t role) {
    switch (role) {
        case SBX_ROLE_CLIENT: return "client";
        case SBX_ROLE_STORAGE: return "storage";
        case SBX_ROLE_BOTH: return "both";
        default: return "unknown";
    }
}

sbx_role_t sbx_role_parse(const char *s) {
    if (!s) return SBX_ROLE_CLIENT;
    if (strcmp(s, "storage") == 0) return SBX_ROLE_STORAGE;
    if (strcmp(s, "both") == 0) return SBX_ROLE_BOTH;
    return SBX_ROLE_CLIENT;
}

void sbx_bytes_to_hex(const uint8_t *in, size_t in_len, char *out_hex) {
    static const char hex_chars[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out_hex[i * 2]     = hex_chars[(in[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex_chars[in[i] & 0x0F];
    }
    out_hex[in_len * 2] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

sbx_err_t sbx_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || !out) return SBX_ERR_INVALID;
    size_t slen = strlen(hex);
    if (slen != out_len * 2) return SBX_ERR_INVALID;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return SBX_ERR_INVALID;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return SBX_OK;
}

size_t sbx_base64_encode_len(size_t in_len) {
    return ((in_len + 2) / 3) * 4 + 1;
}

size_t sbx_base64_encode(const uint8_t *in, size_t in_len, char *out) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, j = 0;
    while (i < in_len) {
        uint32_t a = in[i++];
        uint32_t b = (i < in_len) ? in[i++] : 0;
        uint32_t c = (i < in_len) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        out[j++] = tbl[(triple >> 6) & 0x3F];
        out[j++] = tbl[triple & 0x3F];
    }
    size_t mod = in_len % 3;
    if (mod == 1) {
        out[j - 1] = '=';
        out[j - 2] = '=';
    } else if (mod == 2) {
        out[j - 1] = '=';
    }
    out[j] = '\0';
    return j;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

sbx_err_t sbx_base64_decode(const char *in, size_t in_len, uint8_t *out, size_t *out_len) {
    if (!in || !out || !out_len) return SBX_ERR_INVALID;
    size_t j = 0;
    uint32_t val = 0;
    int valb = -8;
    for (size_t i = 0; i < in_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=') break;
        if (isspace(c)) continue;
        int d = b64_val(c);
        if (d < 0) return SBX_ERR_INVALID;
        val = (val << 6) | (uint32_t)d;
        valb += 6;
        if (valb >= 0) {
            out[j++] = (uint8_t)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    *out_len = j;
    return SBX_OK;
}

sbx_err_t sbx_random_bytes(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return SBX_OK;
#if defined(_WIN32)
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return SBX_ERR_CRYPTO;
    }
    return SBX_OK;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return SBX_ERR_IO;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            return SBX_ERR_IO;
        }
        got += (size_t)r;
    }
    close(fd);
    return SBX_OK;
#endif
}

uint64_t sbx_now_ms(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (t - 116444736000000000ULL) / 10000ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

uint64_t sbx_now_sec(void) {
    return sbx_now_ms() / 1000ULL;
}

void sbx_sleep_ms(uint32_t ms) {
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

sbx_err_t sbx_atomic_replace(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path) return SBX_ERR_INVALID;
#if defined(_WIN32)
    if (!MoveFileExA(src_path, dst_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return SBX_ERR_IO;
    }
    return SBX_OK;
#else
    return rename(src_path, dst_path) == 0 ? SBX_OK : SBX_ERR_IO;
#endif
}

sbx_err_t sbx_mkdir_p(const char *path) {
    if (!path || !path[0]) return SBX_ERR_INVALID;
    char tmp[SBX_MAX_PATH];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) return SBX_ERR_INVALID;
    memcpy(tmp, path, len + 1);

    size_t start = 1;
#if defined(_WIN32)
    /* Skip drive prefix like C:\ */
    if (len >= 2 && tmp[1] == ':') start = 3;
#endif
    for (char *p = tmp + start; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char saved = *p;
            *p = '\0';
#if defined(_WIN32)
            _mkdir(tmp);
#else
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return SBX_ERR_IO;
            }
#endif
            *p = saved;
        }
    }
#if defined(_WIN32)
    if (_mkdir(tmp) != 0 && errno != EEXIST) return SBX_ERR_IO;
#else
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return SBX_ERR_IO;
#endif
    return SBX_OK;
}

sbx_err_t sbx_parse_size(const char *s, uint64_t *out_bytes) {
    if (!s || !out_bytes) return SBX_ERR_INVALID;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (end == s) return SBX_ERR_INVALID;
    uint64_t mult = 1;
    if (end && *end) {
        char u = (char)toupper((unsigned char)*end);
        if (u == 'K') mult = 1024ULL;
        else if (u == 'M') mult = 1024ULL * 1024ULL;
        else if (u == 'G') mult = 1024ULL * 1024ULL * 1024ULL;
        else if (u == 'T') mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
        else if (u == 'B') mult = 1;
        else return SBX_ERR_INVALID;
    }
    *out_bytes = (uint64_t)val * mult;
    return SBX_OK;
}
