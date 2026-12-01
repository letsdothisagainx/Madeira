/* Private wait/wake operation, not a pointer to architecture-specific lists. */
#ifndef MADEIRA_ADDRESS_WAIT_ABI_H
#define MADEIRA_ADDRESS_WAIT_ABI_H
#define MADEIRA_ADDRESS_WAIT_CLASS 0xf00eu
#define MADEIRA_ADDRESS_WAIT_MAGIC 0x4d57410100400001ull
struct madeira_address_wait {
    unsigned size, version, operation, width;
    unsigned long long address, compare, timeout;
    unsigned timeout_present, watch;
    unsigned long long caller, copy;
};
typedef char madeira_address_wait_size[(sizeof(struct madeira_address_wait)==64)?1:-1];
#endif
