#ifndef TAILSCALE_REJECTED_METADATA_H
#define TAILSCALE_REJECTED_METADATA_H
#include <stdint.h>
#include <stddef.h>

// No packets or payload are returned. Decodes only a Darwin DLT_PFLOG
// outbound drop into a single, bounded metadata JSON line; 0 means skip.
int tr_decode_rejected_metadata(const uint8_t *bytes, size_t count,
    int64_t seconds, int32_t microseconds, char *output, size_t capacity);
// Opaque libpcap reader on an explicitly chosen dedicated pflog interface.
void *tr_open_rejected_reader(const char *interface_name);
int tr_next_rejected_metadata(void *reader, char *output, size_t capacity);
uint64_t tr_rejected_reader_drops(void *reader);
void tr_close_rejected_reader(void *reader);
#endif
