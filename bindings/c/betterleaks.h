#ifndef BETTERLEAKS_H
#define BETTERLEAKS_H

#include <stddef.h>
#include <stdint.h>

#define BL_ABI_VERSION 1
#define BL_OK 0
#define BL_INVALID_ARGUMENT 1
#define BL_CONFIG_ERROR 2
#define BL_SCAN_ERROR 3
#define BL_LIMIT_EXCEEDED 4
#define BL_INTERNAL_ERROR 5
#define BL_CANCELLED 6

typedef struct {
    uint8_t *data;
    size_t len;
} bl_buffer;

#ifdef __cplusplus
extern "C" {
#endif

uint32_t bl_abi_version(void);

/* Configured byte limit for a live scanner or redactor. Invalid handles return zero. */
size_t bl_max_input_bytes(uint64_t handle);

/* Inputs are borrowed only for the duration of the call and never modified.
 * A NULL input is valid only when its length is zero. All output pointers must
 * be non-NULL, writable, and distinct. Initialize output buffers to {NULL, 0}.
 * Every returned buffer (including errors) must be freed with bl_buffer_free.
 * Errors are UTF-8 text; successful scan results are schema-versioned JSON.
 * Zero options length selects defaults; zero attributes length means {}.
 * Nonzero-length options and attributes must be JSON objects.
 * On failure no scanner or partial scan result is returned.
 */
int32_t bl_scanner_new(uint8_t *options, size_t options_len,
                       uint64_t *out_scanner, bl_buffer *out_error);
int32_t bl_scanner_scan(uint64_t scanner, uint8_t *input, size_t input_len,
                        uint8_t *attributes, size_t attributes_len,
                        bl_buffer *out_result, bl_buffer *out_error);

/* JSON array of {start,end} byte offsets in the original UTF-8 input.
 * Offsets are zero-based and end-exclusive. No secret text is returned. */
int32_t bl_scanner_spans(uint64_t scanner, uint8_t *input, size_t input_len,
                         uint8_t *attributes, size_t attributes_len,
                         bl_buffer *out_result, bl_buffer *out_error);

/* Scan a regular file using filesystem rules and source metadata. The path
 * is length-delimited, contains no NUL, and the scanner's input limit applies
 * to the file. Recognized archives require a separate archive scanning API. */
int32_t bl_scanner_scan_file(uint64_t scanner, uint8_t *path, size_t path_len,
                             bl_buffer *out_result, bl_buffer *out_error);

/* Redactors have independent handles. Same ownership rules as scanners.
 * On success result contains length-delimited UTF-8 text (possibly empty).
 * No JSON or original findings are returned. */
int32_t bl_redactor_new(uint8_t *options, size_t options_len,
                       uint64_t *out_redactor, bl_buffer *out_error);
int32_t bl_redactor_redact(uint64_t redactor, uint8_t *input, size_t input_len,
                           uint8_t *attributes, size_t attributes_len,
                           bl_buffer *out_result, bl_buffer *out_error);
int32_t bl_redactor_free(uint64_t redactor);

/* Start a source scan. Input is a caller-authorized path or UTF-8 patch.
 * See bindings/README.md for the options schema. Pull JSON findings until
 * a response has a summary.
 * Earlier findings are provisional. A subsequent read may report an error.
 * Concurrent reads are invalid. Cancel is safe during reads. Always free the
 * cursor, even on error or early return. Free requests cancellation. */
int32_t bl_scanner_start(uint64_t scanner, uint8_t *input, size_t input_len,
                         uint8_t *options, size_t options_len,
                         uint64_t *out_cursor, bl_buffer *out_error);
int32_t bl_scan_next(uint64_t cursor, bl_buffer *out_result, bl_buffer *out_error);
int32_t bl_scan_cancel(uint64_t cursor);
int32_t bl_scan_free(uint64_t cursor);

/* Concurrent scans are supported. Free invalidates the handle for new calls;
 * calls that have already acquired the scanner finish normally. Handles are
 * never reused. An unknown or already-freed handle returns BL_INVALID_ARGUMENT.
 */
int32_t bl_scanner_free(uint64_t scanner);

/* Accepts {NULL, 0}. Other buffers must be returned by this library and freed
 * exactly once. Do not use the buffer afterward or another allocator to free it.
 */
void bl_buffer_free(bl_buffer buffer);

#ifdef __cplusplus
}
#endif
#endif
