/* Fresh executable selection only; never relabel headers or migrate an image. */
#ifndef MADEIRA_PROCESS_MACHINE_POLICY_H
#define MADEIRA_PROCESS_MACHINE_POLICY_H
enum ios_machine_selection { IOS_MACHINE_KEEP, IOS_MACHINE_BUNDLE, IOS_MACHINE_REJECT };
static int ios_machine_image_compatible(unsigned image,unsigned hybrid,unsigned requested,unsigned managed)
{
    return !requested || image==requested || managed || (image==0xaa64 && hybrid && requested==0x8664);
}
static unsigned ios_machine_process_identity(unsigned selected,unsigned requested,unsigned managed,unsigned native)
{ return managed ? native : requested ? requested : selected; }
static const char *ios_machine_bundle_farm(unsigned requested)
{
    switch(requested){case 0x14c:return "/i386-windows";case 0xaa64:return "/aarch64-windows";case 0x8664:return "/arm64ec-windows";default:return NULL;}
}
static enum ios_machine_selection ios_machine_selection(unsigned image,unsigned hybrid,unsigned requested,
    unsigned managed,unsigned builtin,unsigned executable,unsigned system_path,unsigned disabled,unsigned native_only)
{
    if(disabled)return IOS_MACHINE_REJECT;
    if(ios_machine_image_compatible(image,hybrid,requested,managed))return IOS_MACHINE_KEEP;
    if(native_only || !builtin || !executable || !system_path || !ios_machine_bundle_farm(requested))return IOS_MACHINE_REJECT;
    return IOS_MACHINE_BUNDLE;
}
#endif
