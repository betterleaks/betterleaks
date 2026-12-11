#include "betterleaks.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    assert(bl_abi_version() == BL_ABI_VERSION);
    bl_buffer error = {0}, result = {0};
    uint64_t scanner = 0;
    assert(bl_scanner_new(NULL, 0, NULL, &error) == BL_INVALID_ARGUMENT);
    assert(bl_scanner_new(NULL, 1, &scanner, &error) == BL_INVALID_ARGUMENT);
    assert(scanner == 0 && error.len > 0);
    bl_buffer_free(error);

    assert(bl_scanner_new(NULL, 0, &scanner, &error) == BL_OK);
    assert(bl_max_input_bytes(scanner) == (8u << 20));
    assert(scanner != 0 && error.data == NULL && error.len == 0);
    uint8_t input[] = "prefix\0GITHUB_TOKEN=ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5\n";
    assert(bl_scanner_scan(scanner, input, sizeof(input) - 1, NULL, 0, &result, &error) == BL_OK);
    assert(result.len > 0 && result.data != NULL);
    assert(error.len == 0 && error.data == NULL);
    bl_buffer_free(result);

    assert(bl_scanner_scan(scanner, NULL, 0, NULL, 0, &result, &error) == BL_OK);
    bl_buffer_free(result);
    assert(bl_scanner_spans(scanner, NULL, 0, NULL, 0, &result, &error) == BL_OK);
    assert(result.len == 2 && !memcmp(result.data, "[]", 2));
    bl_buffer_free(result);
    assert(bl_scanner_spans(scanner, NULL, 1, NULL, 0, &result, &error) == BL_INVALID_ARGUMENT);
    bl_buffer_free(error);
    assert(bl_scanner_scan(scanner, NULL, 1, NULL, 0, &result, &error) == BL_INVALID_ARGUMENT);
    assert(result.len == 0 && error.len > 0);
    bl_buffer_free(error);
    assert(bl_scanner_scan(scanner, NULL, SIZE_MAX, NULL, 0, &result, &error) == BL_LIMIT_EXCEEDED);
    bl_buffer_free(error);
    uint8_t invalid_utf8[] = {0xff};
    assert(bl_scanner_scan(scanner, invalid_utf8, 1, NULL, 0, &result, &error) == BL_INVALID_ARGUMENT);
    bl_buffer_free(error);

    uint64_t redactor = 0;
    assert(bl_redactor_new(NULL, 0, &redactor, &error) == BL_OK);
    assert(bl_scanner_free(redactor) == BL_INVALID_ARGUMENT);
    assert(bl_redactor_free(scanner) == BL_INVALID_ARGUMENT);
    assert(bl_redactor_redact(scanner, NULL, 0, NULL, 0, &result, &error) == BL_INVALID_ARGUMENT);
    bl_buffer_free(error);
    assert(bl_redactor_redact(redactor, input, sizeof(input)-1, NULL, 0, &result, &error) == BL_OK);
    const char expected[] = "prefix\0GITHUB_TOKEN=[REDACTED]\n";
    assert(result.len == sizeof(expected)-1 && !memcmp(result.data, expected, result.len));
    bl_buffer_free(result);
    assert(bl_redactor_redact(redactor, NULL, 0, NULL, 0, &result, &error) == BL_OK);
    assert(result.len == 0 && result.data == NULL);
    assert(bl_redactor_free(redactor) == BL_OK);
    assert(bl_max_input_bytes(redactor) == 0);
    assert(bl_redactor_free(redactor) == BL_INVALID_ARGUMENT);

    uint8_t options[] = "{\"git_diff\":{}}";
    uint64_t cursor = 0;
    assert(bl_scanner_start(scanner, NULL, 0, options, sizeof(options)-1, &cursor, &error) == BL_OK);
    assert(bl_scanner_free(scanner) == BL_OK);
    assert(bl_scan_next(cursor, &result, &error) == BL_OK);
    assert(result.len && !error.len);
    bl_buffer_free(result);
    assert(bl_scan_next(cursor, &result, &error) == BL_INVALID_ARGUMENT);
    bl_buffer_free(error);
    assert(bl_scan_free(cursor) == BL_OK);
    assert(bl_scan_cancel(cursor) == BL_INVALID_ARGUMENT);
    assert(bl_scan_free(cursor) == BL_INVALID_ARGUMENT);
    assert(bl_scanner_free(scanner) == BL_INVALID_ARGUMENT);
    assert(bl_scanner_scan(scanner, NULL, 0, NULL, 0, &result, &error) == BL_INVALID_ARGUMENT);
    bl_buffer_free(error);
    bl_buffer_free((bl_buffer){0});
    puts("C ABI checks passed");
}
