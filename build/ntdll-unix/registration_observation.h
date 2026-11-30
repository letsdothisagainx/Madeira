/* Pointer-free private record. Module names are a finite public allowlist. */
#ifndef MADEIRA_REGISTRATION_OBSERVATION_H
#define MADEIRA_REGISTRATION_OBSERVATION_H
#define MADEIRA_REGISTRATION_CLASS 0x4d4c4703u
struct madeira_registration_observation {
    unsigned size,version,event,tid,build_machine,requested,status,error;
    unsigned module,child_pid,child_tid,exit_code,flags,reserved[3];
};
typedef char madeira_registration_size[(sizeof(struct madeira_registration_observation)==64)?1:-1];
#ifdef MADEIRA_REGISTRATION_PE
DECLSPEC_ALIGN(8) __declspec(dllexport) ULONGLONG MadeiraRegistrationABIV1=0x4d52470100400001ull;
static unsigned madeira_registration_module(const WCHAR *path)
{
    static const char *const names[]={"xactengine2_0.dll","xactengine2_9.dll","xactengine3_7.dll","xaudio2_7.dll","xinput1_3.dll","d3dcompiler_43.dll","d3dx9_43.dll"};
    const WCHAR *base=path;unsigned n,i,k;if(!path)return 0;
    for(n=0;n<32768 && path[n];n++)if(path[n]=='/'||path[n]=='\\')base=path+n+1;
    if(n==32768)return 0;
    for(k=0;k<sizeof(names)/sizeof(names[0]);k++){
        for(i=0;names[k][i] && base[i];i++){unsigned c=base[i];if(c>='A'&&c<='Z')c+=32;if(c!=(unsigned char)names[k][i])break;}
        if(!base[i]&&!names[k][i])return k+1;
    }return 0;
}
static void madeira_registration_note(unsigned event,unsigned requested,const WCHAR *dll,unsigned child_pid,unsigned child_tid,unsigned exit_code,unsigned flags)
{
    ULONG error=NtCurrentTeb()->LastErrorValue,status=NtCurrentTeb()->LastStatusValue;
#if defined(__arm64ec__)
    unsigned machine=0x8664;
#elif defined(__aarch64__)
    unsigned machine=0xaa64;
#else
    unsigned machine=0x14c;
#endif
    struct madeira_registration_observation r={sizeof(r),1,event,(unsigned)(ULONG_PTR)NtCurrentTeb()->ClientId.UniqueThread,machine,requested,status,error,madeira_registration_module(dll),child_pid,child_tid,exit_code,flags,{0}};
    NtSetInformationProcess(NtCurrentProcess(),(PROCESSINFOCLASS)MADEIRA_REGISTRATION_CLASS,&r,sizeof(r));
    NtCurrentTeb()->LastErrorValue=error;NtCurrentTeb()->LastStatusValue=status;
}
#endif
#endif
