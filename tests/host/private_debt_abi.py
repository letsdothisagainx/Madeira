"""Mock Mach declarations for the private-budget provider translation unit only."""

def write_debt_abi(work, root):
    abi = (root / 'dxmt/src/winemetal/winemetal.h').read_text()
    (work / 'winemetal.h').write_text(
        '#pragma once\n#include <stdint.h>\n' +
        abi[abi.index('struct madeira_ctl_args {'):abi.index('WINEMETAL_API void MadeiraCtl')])
    for subdir in ('mach', 'os', 'sys'):
        (work / subdir).mkdir()
    (work / 'mach/mach.h').write_text('''#pragma once
#include <stdint.h>
extern "C" {
typedef struct {uint64_t phys_footprint;} task_vm_info_data_t;
typedef unsigned mach_msg_type_number_t;
typedef int* task_info_t;
#define TASK_VM_INFO_COUNT 42
#define TASK_VM_INFO_REV1_COUNT 12
#define TASK_VM_INFO 22
#define KERN_SUCCESS 0
int mach_task_self(void);int task_info(int,int,task_info_t,mach_msg_type_number_t*);
}
''')
    (work / 'os/proc.h').write_text('#include <stddef.h>\nextern "C" size_t os_proc_available_memory(void);\n')
    (work / 'sys/sysctl.h').write_text('#include <stddef.h>\nextern "C" int sysctlbyname(const char*,void*,size_t*,void*,size_t);\n')
