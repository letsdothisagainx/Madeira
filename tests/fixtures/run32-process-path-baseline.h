/* Metadata fixture from tested a2a1dbd38eb5f9863ce7783d5a6f5965b191a8e7; never packaged. */
static NTSTATUS ios_select_process_image(OBJECT_ATTRIBUTES *attr,UNICODE_STRING *nt_name,char **unix_name,
                                        HANDLE *handle,struct pe_image_info *info,USHORT machine,unsigned *branch)
{
    extern const WCHAR *ios_process_system_directory(WORD);
    extern const char *ios_process_bundle_root(void);
    const char *dll_dir=ios_process_bundle_root();
    unsigned i,len=attr->ObjectName->Length/sizeof(WCHAR),start=0;char basename[128];
    int system_path=0;enum loadorder order=get_load_order(attr->ObjectName);
    for(i=0;i<supported_machines_count;i++) {
        const WCHAR *dir=ios_process_system_directory(supported_machines[i]);unsigned n=dir?wcslen(dir):0;
        if(n && len>n && !wcsnicmp(attr->ObjectName->Buffer,dir,n)) {start=n;system_path=1;break;}
    }
    if(system_path) {
        if(len-start>=sizeof(basename))system_path=0;
        else {for(i=start;i<len;i++){WCHAR c=attr->ObjectName->Buffer[i];
            if(c>127 || c=='/' || c=='\\' || c==':' || c==0){system_path=0;break;}
            basename[i-start]=(c>='A'&&c<='Z')?c+32:c;}
            basename[len-start]=0;
            if(len-start<5 || strcmp(basename+len-start-4,".exe"))system_path=0;
        }
    }
    *branch=ios_machine_selection(info->machine,info->is_hybrid,machine,
        info->image_flags&IMAGE_FLAGS_ComPlusNativeReady,info->wine_builtin,
        (info->image_charact&IMAGE_FILE_EXECUTABLE_IMAGE) && !(info->image_charact&IMAGE_FILE_DLL),
        system_path,order==LO_DISABLED,order==LO_NATIVE);
    if(*branch==IOS_MACHINE_KEEP)return STATUS_SUCCESS;
    if(*branch!=IOS_MACHINE_BUNDLE)return order==LO_DISABLED ? STATUS_DLL_NOT_FOUND:STATUS_NOT_SUPPORTED;
    char *file=NULL,*selected_unix=NULL;WCHAR *input=NULL;UNICODE_STRING input_name,selected_name={0};
    struct pe_image_info selected;HANDLE selected_handle=0;OBJECT_ATTRIBUTES selected_attr;
    NTSTATUS status;
    const char *farm=ios_machine_bundle_farm(machine);
    if(!dll_dir || asprintf(&file,"%s%s/%s",dll_dir,farm,basename)<0)return STATUS_NO_MEMORY;
    status=unix_to_nt_file_name(file,&input,FILE_OPEN);free(file);
    if(status){free(input);return status;}
    init_unicode_string(&input_name,input);
    InitializeObjectAttributes(&selected_attr,&input_name,OBJ_CASE_INSENSITIVE,0,NULL);
    status=get_pe_file_info(&selected_attr,&selected_name,&selected_unix,&selected_handle,&selected);
    free(input);
    if(!status && (!selected.wine_builtin || !(selected.image_charact&IMAGE_FILE_EXECUTABLE_IMAGE) ||
        (selected.image_charact&IMAGE_FILE_DLL) || !ios_machine_image_compatible(selected.machine,selected.is_hybrid,machine,0)))
        status=STATUS_NOT_SUPPORTED;
    if(status){if(selected_handle)NtClose(selected_handle);free(selected_name.Buffer);free(selected_unix);return status;}
    if(*handle)NtClose(*handle);free(nt_name->Buffer);free(*unix_name);
    *handle=selected_handle;*nt_name=selected_name;*unix_name=selected_unix;*info=selected;
    attr->ObjectName=nt_name; /* startup path, open handle and image information agree */
    return STATUS_SUCCESS;
}
static inline const WCHAR *get_params_string( const RTL_USER_PROCESS_PARAMETERS *params,
                                              const UNICODE_STRING *str )
{
    if (params->Flags & PROCESS_PARAMS_FLAG_NORMALIZED) return str->Buffer;
    return (const WCHAR *)((const char *)params + (UINT_PTR)str->Buffer);
}
static inline DWORD append_string( void **ptr, const RTL_USER_PROCESS_PARAMETERS *params,
                                   const UNICODE_STRING *str )
{
    const WCHAR *buffer = get_params_string( params, str );
    memcpy( *ptr, buffer, str->Length );
    *ptr = (WCHAR *)*ptr + str->Length / sizeof(WCHAR);
    return str->Length;
}
static inline void copy_unicode_string( WCHAR **src, WCHAR **dst, UNICODE_STRING *str, UINT len )
{
    str->Buffer = *dst;
    str->Length = len;
    str->MaximumLength = len + sizeof(WCHAR);
    memcpy( *dst, *src, len );
    (*dst)[len / sizeof(WCHAR)] = 0;
    *src += len / sizeof(WCHAR);
    *dst += len / sizeof(WCHAR) + 1;
}
static void copy_dos_path_string( WCHAR **src, WCHAR **dst, UNICODE_STRING *str,
                                  UNICODE_STRING *nt_str, UINT len )
{
    /* copy the original string into nt_str */
    nt_str->Buffer = malloc( len + sizeof(WCHAR) );
    memcpy( nt_str->Buffer, *src, len );
    nt_str->Buffer[len / sizeof(WCHAR)] = 0;
    nt_str->Length = len;
    nt_str->MaximumLength = len + sizeof(WCHAR);

    if (len > 5 * sizeof(WCHAR) && (*src)[5] == ':') /* skip the \??\ prefix */
    {
        *src += 4;
        len -= 4 * sizeof(WCHAR);
        copy_unicode_string( src, dst, str, len );
    }
    else
    {
        WCHAR *ptr = *dst;
        copy_unicode_string( src, dst, str, len );
        ptr[1] = '\\'; /* change \??\ to \\?\ */
    }
}
void *create_startup_info( const UNICODE_STRING *nt_image, ULONG process_flags,
                           const RTL_USER_PROCESS_PARAMETERS *params,
                           const struct pe_image_info *pe_info, DWORD *info_size )
{
    struct startup_info_data *info;
    DWORD size;
    void *ptr;

    size = sizeof(*info);
    size += params->CurrentDirectory.DosPath.Length;
    size += params->DllPath.Length;
    size += nt_image->Length;
    size += params->CommandLine.Length;
    size += params->WindowTitle.Length;
    size += params->Desktop.Length;
    size += params->ShellInfo.Length;
    size += params->RuntimeInfo.Length;
    size = (size + 1) & ~1;
    *info_size = size;

    if (!(info = calloc( size, 1 ))) return NULL;

    info->debug_flags   = params->DebugFlags;
    info->console_flags = params->ConsoleFlags;
    if (pe_info->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI)
        info->console   = wine_server_obj_handle( params->ConsoleHandle );
    if ((process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) ||
        (pe_info->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI && !(params->dwFlags & STARTF_USESTDHANDLES)))
    {
        if (pe_info->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI || !is_console_handle( params->hStdInput ))
            info->hstdin    = wine_server_obj_handle( params->hStdInput );
        if (pe_info->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI || !is_console_handle( params->hStdOutput ))
            info->hstdout   = wine_server_obj_handle( params->hStdOutput );
        if (pe_info->subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI || !is_console_handle( params->hStdError ))
            info->hstderr   = wine_server_obj_handle( params->hStdError );
    }
    info->x             = params->dwX;
    info->y             = params->dwY;
    info->xsize         = params->dwXSize;
    info->ysize         = params->dwYSize;
    info->xchars        = params->dwXCountChars;
    info->ychars        = params->dwYCountChars;
    info->attribute     = params->dwFillAttribute;
    info->flags         = params->dwFlags;
    info->show          = params->wShowWindow;
    info->process_group_id = params->ProcessGroupId;

    ptr = info + 1;
    info->curdir_len = append_string( &ptr, params, &params->CurrentDirectory.DosPath );
    info->dllpath_len = append_string( &ptr, params, &params->DllPath );
    info->imagepath_len = append_string( &ptr, params, nt_image );
    info->cmdline_len = append_string( &ptr, params, &params->CommandLine );
    info->title_len = append_string( &ptr, params, &params->WindowTitle );
    info->desktop_len = append_string( &ptr, params, &params->Desktop );
    info->shellinfo_len = append_string( &ptr, params, &params->ShellInfo );
    {   /* ml663: log the blob the PARENT is about to serialise, before it moves. */
        extern void ios_dump_runtime_info( const char *when, const void *buf, unsigned int len );
        ios_dump_runtime_info( "parent-pre-serialise", params->RuntimeInfo.Buffer,
                               params->RuntimeInfo.Length );
    }
    info->runtime_len = append_string( &ptr, params, &params->RuntimeInfo );
    return info;
}
