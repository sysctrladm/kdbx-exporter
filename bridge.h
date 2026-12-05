#ifndef KDBX_BRIDGE_H
#define KDBX_BRIDGE_H
#include <stdint.h>
#include <stddef.h>
// Input is UTF-8 JSON, borrowed for the duration of the call.
// Output is owned by Rust; free exactly once with kdbx_free_response.
char *kdbx_export_json(const uint8_t *data, size_t len);
void kdbx_free_response(char *response);
#endif
