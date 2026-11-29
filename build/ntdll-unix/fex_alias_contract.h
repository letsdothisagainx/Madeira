/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Three-argument callback, checked return only after private DATA capability.
 * Binary ABI with Madeira's staged FEX alias-registration.patch.
 */
#ifndef MADEIRA_FEX_ALIAS_CONTRACT_H
#define MADEIRA_FEX_ALIAS_CONTRACT_H
#include <stdint.h>
#define MADEIRA_FEX_ALIAS_PRODUCER_CAPACITY 512u
#define MADEIRA_FEX_ALIAS_CAPACITY (MADEIRA_FEX_ALIAS_PRODUCER_CAPACITY + 160u)
#define MADEIRA_FEX_ALIAS_ABI_V1 UINT64_C(0x4d414c0102a00020)
#define MADEIRA_FEX_ALIAS_RECEIPT UINT64_C(0xa11a010000000000)
#define MADEIRA_FEX_ALIAS_PREFILL 160u
static int madeira_alias_receipt(uint64_t value,unsigned *status,unsigned *occupancy)
{
    if ((value & UINT64_C(0xffffff0000000000)) != MADEIRA_FEX_ALIAS_RECEIPT ||
        ((value>>16)&0xffff)!=MADEIRA_FEX_ALIAS_CAPACITY || (value&0xffff)>MADEIRA_FEX_ALIAS_CAPACITY ||
        ((value>>32)&0xff)>5) return 0;
    *status=(unsigned)((value>>32)&0xff);*occupancy=(unsigned)(value&0xffff);return 1;
}
#endif
