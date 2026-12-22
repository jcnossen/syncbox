#ifndef SYNCBOX_CDC_H
#define SYNCBOX_CDC_H

#include "syncbox/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SBX_CDC_MIN_SIZE (16 * 1024)
#define SBX_CDC_AVG_SIZE (64 * 1024)
#define SBX_CDC_MAX_SIZE (256 * 1024)

/* Find the next content-defined cut point in [0..len].
 * Returns cut length in [min(len, SBX_CDC_MIN_SIZE) .. min(len, SBX_CDC_MAX_SIZE)]. */
size_t sbx_cdc_next_cut(const uint8_t *data, size_t len);

typedef sbx_err_t (*sbx_cdc_chunk_cb)(const uint8_t *chunk, size_t chunk_len, uint64_t offset, void *ctx);

/* Stream a file on disk through FastCDC and invoke cb for each chunk.
 * Empty files invoke cb once with (NULL, 0, 0) or 0 times depending on emit_empty=false. */
sbx_err_t sbx_cdc_chunk_file(const char *file_path, sbx_cdc_chunk_cb cb, void *ctx, uint64_t *out_total_size);

#ifdef __cplusplus
}
#endif

#endif /* SYNCBOX_CDC_H */
