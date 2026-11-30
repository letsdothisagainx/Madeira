/* Read only bounded WOW64 loader metadata after resume, never guest payloads. */
#ifndef MADEIRA_LOADER_WOW_MODULE_H
#define MADEIRA_LOADER_WOW_MODULE_H
struct md_ldr32 {
    uint32_t links[6],base,entry,bytes;
    uint16_t full_length,full_max;uint32_t full_buffer;
    uint16_t name_length,name_max;uint32_t name_buffer;
};
struct md_wow_module {uint64_t base,bytes,rva;unsigned module;int status;};
typedef int (*md_metadata_reader)(uint64_t,void *,size_t);
static int md_window_range(uint64_t window,uint64_t address,size_t bytes)
{ return address>=window && address-window<=0x100000000ull && bytes<=0x100000000ull-(address-window); }
static unsigned md_public_module(const uint16_t *s,unsigned n)
{
    static const char *const names[]={"ntdll.dll","libcef.dll","kernelbase.dll","kernel32.dll","steamwebhelper.exe"};
    for(unsigned k=0;k<5;k++) {
        unsigned j;for(j=0;j<n && names[k][j];j++){unsigned c=s[j];if(c>='A'&&c<='Z')c+=32;if(c!=(unsigned char)names[k][j])break;}
        if(j==n && !names[k][j])return k+1;
    }
    return 0;
}
static void md_wow_modules(uint64_t window,uint64_t teb32,const uint64_t pcs[3],struct md_wow_module out[3],md_metadata_reader read)
{
    uint32_t peb=0,ldr=0,cur=0,seen[128];unsigned n=0;
    memset(out,0,3*sizeof(*out));for(unsigned j=0;j<3;j++)out[j].status=-2;
    if(!window || !md_window_range(window,teb32,0x34) || !read(teb32+0x30,&peb,4) || !peb ||
       !md_window_range(window,window+peb,0x10) || !read(window+peb+0xc,&ldr,4) || !ldr ||
       !md_window_range(window,window+ldr,0x14) || !read(window+ldr+0xc,&cur,4))return;
    uint32_t head=ldr+0xc;
    while(cur && cur!=head && n<128) {
        struct md_ldr32 e;
        for(unsigned j=0;j<n;j++)if(seen[j]==cur)return;
        seen[n++]=cur;
        if(!md_window_range(window,window+cur,sizeof(e)) || !read(window+cur,&e,sizeof(e)))return;
        if(e.bytes && md_window_range(window,window+e.base,e.bytes))for(unsigned j=0;j<3;j++) {
            if(!pcs[j] || pcs[j]<window+e.base || pcs[j]-(window+e.base)>=e.bytes)continue;
            out[j].base=window+e.base;out[j].bytes=e.bytes;out[j].rva=pcs[j]-out[j].base;out[j].status=1;
            uint16_t name[40];unsigned count=e.name_length/2;
            if(!(e.name_length&1) && count && count<=40 && e.name_length<=e.name_max && e.name_buffer &&
               md_window_range(window,window+e.name_buffer,e.name_length) && read(window+e.name_buffer,name,e.name_length))
                out[j].module=md_public_module(name,count);
        }
        cur=e.links[0];
    }
    for(unsigned j=0;j<3;j++)if(out[j].status!=1)out[j].status=n==128?-3:0;
}
#endif
