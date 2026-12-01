/* Owned startup pathname metadata. Hashes stay native; only equality is exported. */
#ifndef MADEIRA_PROCESS_IMAGE_PATH_H
#define MADEIRA_PROCESS_IMAGE_PATH_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
struct ios_process_path {
    unsigned resolution_known,resolution_status,resolution_scope,rewrite_known,rewritten,selected_bytes;
    unsigned serialized_bytes,reconstructed_bytes,variant,reconstructed_match,unix_match;
    unsigned lookup_bytes,lookup_rewritten,lookup_match,reconstruction_known,reconstruction_status;
    uint64_t expected_name,expected_unix;
};
static int ios_process_name_valid(const UNICODE_STRING *name)
{
    if(!name || !name->Buffer || name->Length<4*sizeof(WCHAR) ||
       name->Length%sizeof(WCHAR) || name->Length>65535-sizeof(WCHAR) ||
       name->MaximumLength<name->Length || name->Buffer[0]!='\\')return 0;
    for(unsigned i=0;i<name->Length/sizeof(WCHAR);i++)if(!name->Buffer[i])return 0;
    return 1;
}
/* PS_ATTRIBUTE_IMAGE_NAME supplies exactly Size readable bytes, not a NUL or
 * spare capacity. Validate before narrowing SIZE_T, and publish a borrowed
 * counted view only after validation. Owned copies add their own terminator. */
static NTSTATUS ios_process_name_from_attribute(const void *buffer, size_t bytes, UNICODE_STRING *view)
{
    UNICODE_STRING name;
    if(!view || !buffer || bytes<4*sizeof(WCHAR) || bytes%sizeof(WCHAR) ||
       bytes>65535-sizeof(WCHAR))return STATUS_INVALID_PARAMETER;
    name.Buffer=(WCHAR *)buffer;name.Length=bytes;name.MaximumLength=bytes;
    if(!ios_process_name_valid(&name))return STATUS_INVALID_PARAMETER;
    *view=name;
    return STATUS_SUCCESS;
}
static uint64_t ios_process_path_hash(const void *data,unsigned bytes)
{
    const unsigned char *p=data;uint64_t h=1469598103934665603ull;
    for(unsigned i=0;i<bytes;i++)h=(h^p[i])*1099511628211ull;
    return h;
}
static NTSTATUS ios_copy_process_name(const UNICODE_STRING *source,UNICODE_STRING *copy)
{
    if(!ios_process_name_valid(source))return STATUS_INVALID_PARAMETER;
    WCHAR *buffer=malloc(source->Length+sizeof(WCHAR));
    if(!buffer)return STATUS_NO_MEMORY;
    memcpy(buffer,source->Buffer,source->Length);buffer[source->Length/sizeof(WCHAR)]=0;
    copy->Buffer=buffer;copy->Length=source->Length;copy->MaximumLength=source->Length+sizeof(WCHAR);
    return STATUS_SUCCESS;
}
#endif
