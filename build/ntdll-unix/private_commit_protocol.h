/* Internal native-to-native protocol. Never exposed as a PE/WOW64 payload. */
#ifndef MADEIRA_PRIVATE_COMMIT_PROTOCOL_H
#define MADEIRA_PRIVATE_COMMIT_PROTOCOL_H
#include <stdint.h>
#define MD_PRIVATE_COMMIT_V1 1
#define MD_PRIVATE_COMMIT_ROWS 512u
#define MD_PRIVATE_COMMIT_BATCH 40u
#define MD_PRIVATE_COMMIT_PAGE 16384u
#define MD_PRIVATE_COMMIT_MAX (UINT64_C(4)<<20)
#define MD_PRIVATE_COMMIT_CAP (UINT64_C(288)<<20)
struct md_private_commit_range {
    uintptr_t owner, base;
    uint64_t lease, generation, bytes, token;
};
#endif
