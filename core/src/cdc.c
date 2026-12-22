#include "syncbox/cdc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic 256-entry gear hash table (generated via SplitMix64) */
static uint64_t g_gear[256];
static bool g_gear_init = false;

static void init_gear_table(void) {
    if (g_gear_init) return;
    uint64_t x = 0x53594E43424F5831ULL; /* "SYNCBOX1" */
    for (int i = 0; i < 256; i++) {
        x += 0x9E3779B97F4A7C15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        g_gear[i] = z ^ (z >> 31);
    }
    g_gear_init = true;
}

/* FastCDC normalized chunking masks for 64 KiB average:
 * MaskS (stricter, 17 bits) before avg size, MaskL (looser, 15 bits) after avg size. */
#define MASK_S 0x0000D90003530000ULL
#define MASK_L 0x0000D90000030000ULL

size_t sbx_cdc_next_cut(const uint8_t *data, size_t len) {
    init_gear_table();

    if (len <= SBX_CDC_MIN_SIZE) {
        return len;
    }

    size_t max_len = len < SBX_CDC_MAX_SIZE ? len : SBX_CDC_MAX_SIZE;
    size_t normal_size = SBX_CDC_AVG_SIZE < max_len ? SBX_CDC_AVG_SIZE : max_len;

    uint64_t fp = 0;
    size_t i = SBX_CDC_MIN_SIZE;

    for (; i < normal_size; i++) {
        fp = (fp << 1) + g_gear[data[i]];
        if ((fp & MASK_S) == 0) {
            return i + 1;
        }
    }
    for (; i < max_len; i++) {
        fp = (fp << 1) + g_gear[data[i]];
        if ((fp & MASK_L) == 0) {
            return i + 1;
        }
    }
    return max_len;
}

sbx_err_t sbx_cdc_chunk_file(const char *file_path, sbx_cdc_chunk_cb cb, void *ctx, uint64_t *out_total_size) {
    if (!file_path || !cb) return SBX_ERR_INVALID;

    FILE *f = fopen(file_path, "rb");
    if (!f) return SBX_ERR_IO;

    size_t buf_cap = SBX_CDC_MAX_SIZE * 2;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) {
        fclose(f);
        return SBX_ERR_NOMEM;
    }

    size_t buffered = 0;
    uint64_t offset = 0;
    sbx_err_t err = SBX_OK;
    bool eof = false;

    while (!eof || buffered > 0) {
        if (!eof && buffered < SBX_CDC_MAX_SIZE) {
            size_t to_read = buf_cap - buffered;
            size_t n = fread(buf + buffered, 1, to_read, f);
            buffered += n;
            if (n < to_read) {
                if (ferror(f)) {
                    err = SBX_ERR_IO;
                    break;
                }
                eof = true;
            }
        }

        if (buffered == 0) break;

        size_t cut = sbx_cdc_next_cut(buf, buffered);
        err = cb(buf, cut, offset, ctx);
        if (err != SBX_OK) break;

        offset += cut;
        buffered -= cut;
        if (buffered > 0) {
            memmove(buf, buf + cut, buffered);
        }
    }

    free(buf);
    fclose(f);
    if (out_total_size) *out_total_size = offset;
    return err;
}
