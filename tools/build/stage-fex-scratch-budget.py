#!/usr/bin/env python3
"""Read-only compiler-scratch budget: fixed-width data, no allocation grant."""
import argparse
from pathlib import Path

def stage(source):
    anchor = 'NTSTATUS WINAPI NtQuerySystemInformation('
    start = source.index(anchor)
    helper = '''/* Fixed-width PE/native observation. Neither returns native pointers nor grants credits. */
static NTSTATUS ios_fex_scratch_budget_v1(void *info, ULONG size)
{
    struct budget { unsigned size, version; UINT64 available, floor; };
    struct budget *row=(struct budget *)info;
    extern int madeira_private_commit_budget(UINT64 *,UINT64 *) __attribute__((weak_import));
    static const volatile char contract[]="[compiler-scratch-budget-v1]";
    (void)contract[0];
    C_ASSERT(sizeof(struct budget)==24);
    if (!row || size!=sizeof(*row)) return STATUS_INFO_LENGTH_MISMATCH;
    if (row->size!=sizeof(*row) || row->version!=1) return STATUS_INVALID_PARAMETER;
    row->available=row->floor=0;
    if (!madeira_private_commit_budget || !madeira_private_commit_budget(&row->available,&row->floor))
        return STATUS_NOT_SUPPORTED;
    return STATUS_SUCCESS;
}

'''
    source=source[:start]+helper+source[start:]
    start=source.index(anchor)
    switch=source.index('    switch (class)\n    {',start)
    return source[:switch]+'''    if ((unsigned)class==0xf010) {
        if (ret_size) *ret_size=24;
        return ios_fex_scratch_budget_v1(info,size);
    }
'''+source[switch:]

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('source',type=Path);a=p.parse_args()
    a.source.write_text(stage(a.source.read_text()))
