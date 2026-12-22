#ifndef SYNCBOX_TYPES_H
#define SYNCBOX_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SBX_HASH_LEN        32
#define SBX_HEX_HASH_LEN    64
#define SBX_KEY_LEN         32
#define SBX_NONCE_LEN       24
#define SBX_MAC_LEN         16
#define SBX_CHUNK_OVERHEAD  (SBX_NONCE_LEN + SBX_MAC_LEN)
#define SBX_DEVICE_ID_LEN   32  /* 16 bytes hex = 32 chars */
#define SBX_MAX_PATH        1024

typedef enum {
    SBX_OK = 0,
    SBX_ERR_INVALID = -1,
    SBX_ERR_IO = -2,
    SBX_ERR_CRYPTO = -3,
    SBX_ERR_NOT_FOUND = -4,
    SBX_ERR_QUOTA = -5,
    SBX_ERR_NOMEM = -6,
    SBX_ERR_NET = -7,
    SBX_ERR_TIMEOUT = -8,
    SBX_ERR_DB = -9,
    SBX_ERR_CORRUPT = -10,
    SBX_ERR_NO_KEY = -11
} sbx_err_t;

typedef enum {
    SBX_ROLE_CLIENT = 1,
    SBX_ROLE_STORAGE = 2,
    SBX_ROLE_BOTH = 3
} sbx_role_t;

const char *sbx_err_str(sbx_err_t err);
const char *sbx_role_str(sbx_role_t role);
sbx_role_t  sbx_role_parse(const char *s);

void sbx_bytes_to_hex(const uint8_t *in, size_t in_len, char *out_hex);
sbx_err_t sbx_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len);

size_t sbx_base64_encode_len(size_t in_len);
size_t sbx_base64_encode(const uint8_t *in, size_t in_len, char *out);
sbx_err_t sbx_base64_decode(const char *in, size_t in_len, uint8_t *out, size_t *out_len);

sbx_err_t sbx_random_bytes(uint8_t *buf, size_t len);
uint64_t  sbx_now_ms(void);
uint64_t  sbx_now_sec(void);
void      sbx_sleep_ms(uint32_t ms);
sbx_err_t sbx_mkdir_p(const char *path);
sbx_err_t sbx_atomic_replace(const char *src_path, const char *dst_path);
sbx_err_t sbx_parse_size(const char *s, uint64_t *out_bytes);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_TYPES_H */
