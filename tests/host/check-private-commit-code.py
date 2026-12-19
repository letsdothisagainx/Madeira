#!/usr/bin/env python3
"""Owned non-executable Mach-O metadata fixtures; no target code execution."""
from pathlib import Path
import runpy,struct
r=Path(__file__).resolve().parents[2];inspect=runpy.run_path(str(r/'tools/check-private-commit-code.py'))['inspect']
inspect_backfill=runpy.run_path(str(r/'tools/check-churn-backfill-code.py'))['inspect']
inspect_banks=runpy.run_path(str(r/'tools/check-swap-bank-code.py'))['inspect']
def image(mode='valid'):
 names=['_madeira_private_commit_acquire','_madeira_private_commit_finish','_madeira_private_commit_retire','_madeira_private_commit_native_removed','_madeira_private_commit_reserved','_madeira_private_commit_unmaterialized','_madeira_private_commit_materialized','_madeira_private_commit_rearm','_madeira_private_commit_budget','_md_private_commit_settle_locked','_md_private_commit_debt','_md_churn_materialize_fresh','_md_churn_private_rearm_range','_ios_churn_medium_commit','_md_churn_medium_ready_plan','_ios_churn_adaptive_commit','_ios_churn_reservation_commit','_ios_churn_interior_commit','_ios_swap_commit','_ios_churn_recommit_zero','_md_churn_removed','_md_resource_growth_acquire','__madeira_ctl','_anon_mmap_fixed','_pthread_mutex_trylock','_pthread_mutex_lock','_task_info','_decommit_pages_evidence_impl','_allocate_virtual_memory','_ios_protect_host_range']
 names+=['_ios_private_decommit_park','_ios_private_recommit','_ios_swap_map','_ios_churn_decommit_zero','_ios_swap_release_range','_mmap']
 names+=['_md_churn_growth_hint','_md_churn_growth_offer','_md_churn_reservation_room','_md_churn_large_plan','_md_churn_ordinary_offer']
 names+=['_md_churn_growth_ready','_ios_swap_private_pager_advice','_ios_cs2_current_private_owner','_md_churn_pager_mode','_madvise']
 names+=['_md_churn_backfill_room']
 names+=['_ios_swap_init','_ios_swap_banks_init','_madeira_swap_open_bank',
         '_ios_swap_route','_ios_swap_punch_resv','_ios_ev_swap_map','_ios_swap_bank_location',
         '_ios_swap_punch_timed','_ios_swap_punch_thread','_fcntl','_mkstemp','_unlink','_ftruncate']
 calls={n:[] for n in names}
 for n in ('_ios_churn_medium_commit','_ios_churn_adaptive_commit','_ios_churn_reservation_commit','_ios_churn_interior_commit','_ios_swap_commit'):calls[n]=['_madeira_private_commit_acquire','_anon_mmap_fixed','_madeira_private_commit_finish','_md_churn_materialize_fresh']
 calls['_madeira_private_commit_acquire']=['_pthread_mutex_trylock','_md_private_commit_settle_locked','_task_info','_md_private_commit_debt']
 calls['_madeira_private_commit_budget']=['_md_private_commit_settle_locked','_task_info']
 calls['_madeira_private_commit_finish']=['_madeira_private_commit_retire']
 calls['_madeira_private_commit_native_removed']=['_madeira_private_commit_retire']
 calls['_madeira_private_commit_unmaterialized']=['_md_private_commit_debt']
 calls['_md_churn_removed']=['_madeira_private_commit_native_removed']
 calls['_md_resource_growth_acquire']=['_md_private_commit_settle_locked','_task_info','_md_private_commit_debt']
 calls['__madeira_ctl']=['_md_resource_growth_acquire']
 calls['_ios_churn_recommit_zero']=['_anon_mmap_fixed','_md_churn_materialize_fresh']
 calls['_md_churn_materialize_fresh']=['_madeira_private_commit_materialized']
 calls['_md_churn_private_rearm_range']=['_madeira_private_commit_rearm']
 for n in ('_decommit_pages_evidence_impl','_allocate_virtual_memory','_ios_protect_host_range'):calls[n]=['_md_churn_private_rearm_range']
 calls['_decommit_pages_evidence_impl']+=['_ios_churn_decommit_zero','_ios_private_decommit_park']
 calls['_ios_private_decommit_park']=['_ios_swap_map']
 calls['_ios_swap_commit']+=['_ios_swap_map']
 calls['_ios_churn_reservation_commit']+=['_ios_swap_map']
 calls['_ios_swap_map']=['_ios_swap_route','_ios_ev_swap_map','_md_churn_removed','_ios_swap_private_pager_advice']
 calls['_ios_swap_init']=['_ios_swap_banks_init']
 calls['_ios_swap_banks_init']=['_madeira_swap_open_bank']
 calls['_madeira_swap_open_bank']=['_mkstemp','_unlink','_fcntl','_ftruncate']
 if mode=='no-unlink':calls['_madeira_swap_open_bank'].remove('_unlink')
 if mode=='no-file-size':calls['_madeira_swap_open_bank'].remove('_ftruncate')
 calls['_ios_swap_punch_resv']=['_ios_swap_route','_ios_ev_swap_map']
 calls['_ios_swap_route']=['_ios_cs2_current_private_owner']
 if mode=='unowned-bank':calls['_ios_swap_route']=[]
 calls['_decommit_pages_evidence_impl'].append('_ios_swap_punch_resv')
 calls['_ios_ev_swap_map']=['_ios_swap_bank_location','_mmap']
 calls['_ios_swap_punch_timed']=['_ios_swap_bank_location','_fcntl']
 calls['_ios_swap_punch_thread']=['_ios_swap_punch_timed']
 if mode=='no-bank-init':calls['_ios_swap_init']=[]
 if mode=='no-bank-provider':calls['_ios_swap_banks_init']=[]
 if mode=='no-commit-routing':calls['_ios_swap_map'].remove('_ios_swap_route')
 if mode=='no-zero-routing':calls['_ios_swap_punch_resv'].remove('_ios_swap_route')
 if mode=='unreachable-zero':calls['_decommit_pages_evidence_impl'].remove('_ios_swap_punch_resv')
 if mode=='no-deferred-bank':calls['_ios_swap_punch_thread']=[]
 if mode=='old-bank-map':calls['_ios_ev_swap_map']=['_mmap']
 if mode=='old-bank-punch':calls['_ios_swap_punch_timed']=['_fcntl']
 if mode=='late-bank-map':calls['_ios_ev_swap_map'].reverse()
 if mode=='late-bank-punch':calls['_ios_swap_punch_timed'].reverse()
 calls['_ios_swap_private_pager_advice']=['_ios_cs2_current_private_owner','_md_churn_pager_mode','_madvise']
 calls['_md_churn_growth_hint']=['_md_churn_growth_ready']
 calls['_allocate_virtual_memory']+=['_ios_private_recommit']
 calls['_ios_private_recommit']=['_anon_mmap_fixed','_ios_swap_release_range']
 calls['_ios_churn_adaptive_commit']+=['_md_churn_growth_hint','_md_churn_ordinary_offer','_ios_churn_reservation_commit']
 calls['_ios_churn_medium_commit']+=['_md_churn_ordinary_offer']
 calls['_ios_churn_reservation_commit']+=['_md_churn_growth_hint','_md_churn_growth_offer','_md_churn_large_plan']
 calls['_md_churn_growth_offer']=['_md_churn_reservation_room']
 calls['_ios_swap_commit']+=['_ios_churn_adaptive_commit']
 if mode not in ('stub-backfill','no-backfill-peers'):
  calls['_md_churn_backfill_room']=['_md_churn_growth_ready']
 for name in ('_ios_churn_adaptive_commit','_ios_churn_reservation_commit'):
  calls[name].append('_md_churn_backfill_room')
 if mode=='no-backfill-small':calls['_ios_churn_adaptive_commit'].remove('_md_churn_backfill_room')
 if mode=='no-backfill-bulk':calls['_ios_churn_reservation_commit'].remove('_md_churn_backfill_room')
 if mode=='unrelated-backfill':calls['_ios_swap_commit'].remove('_ios_churn_adaptive_commit')
 if mode=='no-turnover-check':calls['_md_churn_growth_hint']=[]
 if mode=='unrelated-pager':calls['_ios_swap_map'].remove('_ios_swap_private_pager_advice')
 if mode=='blanket-random':calls['_ios_swap_private_pager_advice'].remove('_md_churn_pager_mode')
 if mode=='no-owner-check':calls['_ios_swap_private_pager_advice'].remove('_ios_cs2_current_private_owner')
 if mode=='missing-advice':calls['_ios_swap_private_pager_advice'].remove('_madvise')
 if mode=='late-selector':calls['_ios_swap_private_pager_advice']=['_ios_cs2_current_private_owner','_madvise','_md_churn_pager_mode']
 if mode=='early-advice':calls['_ios_swap_map']=['_ios_swap_private_pager_advice','_ios_ev_swap_map','_md_churn_removed']
 if mode=='no-gap-backing':calls['_ios_churn_reservation_commit'].remove('_ios_swap_map')
 if mode=='no-history':calls['_ios_churn_adaptive_commit'].remove('_md_churn_growth_hint')
 if mode=='no-offer':calls['_ios_churn_reservation_commit'].remove('_md_churn_growth_offer')
 if mode=='no-quota':calls['_md_churn_growth_offer']=[]
 if mode=='no-park':calls['_decommit_pages_evidence_impl'].remove('_ios_private_decommit_park')
 if mode=='no-sparse-retire':calls['_ios_swap_map'].remove('_md_churn_removed')
 if mode=='no-recommit-zero':calls['_ios_private_recommit'].remove('_anon_mmap_fixed')
 if mode=='no-GPU-debt':calls['_md_resource_growth_acquire']=[]
 if mode=='extra-reuse-charge':calls['_ios_churn_recommit_zero']+=['_madeira_private_commit_acquire']
 if mode=='blocking':calls['_madeira_private_commit_acquire']+=['_pthread_mutex_lock']
 if mode=='no-materialization-call':calls['_md_churn_materialize_fresh']=[]
 if mode=='no-rearm':calls['_ios_protect_host_range']=[]
 if mode=='late-settlement':calls['_md_resource_growth_acquire']=['_task_info','_md_private_commit_settle_locked','_md_private_commit_debt']
 if mode=='missing-initializer':calls['_ios_churn_adaptive_commit'].remove('_md_churn_materialize_fresh')
 if mode=='marker-only':names=names[13:]
 if mode=='old-all-P':names=[n for n in names if n not in ('_madeira_private_commit_unmaterialized','_madeira_private_commit_materialized','_madeira_private_commit_rearm','_md_churn_materialize_fresh','_md_churn_private_rearm_range')]
 vm=0x100000000;raw=0x400;length=len(names)*64;symoff=raw+length;stroff=symoff+16*len(names);strings=bytearray(b'\0');indices=[]
 for name in names:indices.append(len(strings));strings+=name.encode()+b'\0'
 policy=b'private-lifetime-receipts-v1\0materialized-private-receipts-v1\0sparse-decommit-v1\0cs2-growing-reservation-v1\0cs2-mixed-backfill-v1'
 if mode!='missing-bank-policy':policy+=b'\0cs2-vnode-stripes-v1'
 total=stroff+len(strings)+len(policy)
 section=struct.pack('<16s16sQQIIIIIIII',b'__text',b'__TEXT',vm+raw,length,raw,2,0,0,0x80000400,0,0,0)
 segment=struct.pack('<II16sQQQQIIII',0x19,152,b'__TEXT',vm,total,0,total,5,5,1,0)+section
 commands=segment+struct.pack('<6I',2,24,symoff,len(names),stroff,len(strings));data=bytearray(total)
 data[:32]=struct.pack('<8I',0xfeedfacf,0x100000c,0,6,2,len(commands),0,0);data[32:32+len(commands)]=commands
 for index,name in enumerate(names):
  for i in range(0,64,4):struct.pack_into('<I',data,raw+index*64+i,0xd503201f)
  payload=[]
  if name=='_md_churn_backfill_room' and mode!='stub-backfill':
   payload=[0xb4000040] # cbz x0,+8
   struct.pack_into('<I',data,raw+index*64,payload[0])
  if name in ('_ios_swap_route','_ios_swap_bank_location','_madeira_swap_open_bank') and mode!='stub'+name:
   payload=[0xb4000040] # cbz x0,+8
   struct.pack_into('<I',data,raw+index*64,payload[0])
  if name=='_md_churn_materialize_fresh':
   # strb wzr,[x8]; add x8,x8,#4,lsl#12; cmp x8,x9;
   # b.lo back to store; dmb ish. Owned metadata, never executed.
   payload=[0x3900011f,0x91401108,0xeb09011f,0x54ffffa3,0xd5033bbf]
   if mode=='wrong-stride':payload[1]=0x91400908 # 8 KiB
   if mode=='no-zero':payload[0]=0x39000100 # strb w0,[x8]
   if mode=='no-fence':payload[4]=0xd503201f
   if mode=='old-scan':payload=[0xf940010a,0x91002108,0xeb09011f,0x54ffffa3,0xd5033bbf] # ldr/8-byte stride
   for i,word in enumerate(payload):struct.pack_into('<I',data,raw+index*64+i*4,word)
  for i,target in enumerate(calls[name],len(payload)):
   if target not in names:continue
   op=0x14000000 if mode=='jump-backfill' and target=='_md_churn_backfill_room' else 0x94000000
   if mode=='jump-route' and target=='_ios_swap_route':op=0x14000000
   at=index*64+i*4;destination=names.index(target)*64;struct.pack_into('<I',data,raw+at,op|(((destination-at)//4)&0x3ffffff))
  struct.pack_into('<IBBHQ',data,symoff+16*index,indices[index],0xf,1,0,vm+raw+index*64)
 data[stroff:stroff+len(strings)]=strings;data[stroff+len(strings):]=policy;return bytes(data)
proof=inspect(image())
assert proof['graphicsDebt'][-1]=='_md_private_commit_debt'
assert proof['growthPlacement']['_md_churn_growth_ready']['codeSHA256']
assert proof['bulkPager']['commitPath']==['_ios_swap_commit','_ios_swap_map']
assert proof['bulkPager']['partialPath']==['_ios_churn_reservation_commit','_ios_swap_map']
for mode in ('no-history','no-offer','no-quota','no-park','no-sparse-retire','no-recommit-zero','no-GPU-debt','extra-reuse-charge','blocking','marker-only','old-all-P',
             'no-turnover-check','unrelated-pager','blanket-random','no-owner-check','missing-advice','late-selector','early-advice','no-gap-backing',
             'wrong-stride','no-zero','no-fence','old-scan','no-materialization-call',
             'no-rearm','late-settlement','missing-initializer'):
 try:inspect(image(mode))
 except AssertionError:pass
 else:raise AssertionError('accepted invalid compiled contract '+mode)
print('PASS ARM64 Mach-O metadata fixtures cover CPU/GPU/retirement, sparse materialization, charge-drop rearm, growth eligibility and owner-checked file pager selection')

backfill=inspect_backfill(image())
assert backfill['selector']['codeSHA256']
assert set(backfill['callSites'])=={'_ios_churn_adaptive_commit','_ios_churn_reservation_commit'}
for mode in ('no-backfill-small','no-backfill-bulk','unrelated-backfill','stub-backfill','jump-backfill','no-backfill-peers'):
 try:inspect_backfill(image(mode))
 except AssertionError:pass
 else:raise AssertionError('accepted invalid backfill path '+mode)
print('PASS linked mixed backfill metadata checks for both producers and six negative controls')

banks=inspect_banks(image())
assert banks['policy']=='cs2-vnode-stripes-v1'
assert banks['callSites']['_ios_ev_swap_map']['_ios_swap_bank_location']==[0]
assert banks['callSites']['_ios_swap_punch_timed']['_ios_swap_bank_location']==[0]
bank_failures=('missing-bank-policy','no-bank-init','no-bank-provider','no-commit-routing','no-zero-routing',
               'unreachable-zero','unowned-bank','no-unlink','no-file-size','no-deferred-bank','old-bank-map','old-bank-punch','late-bank-map',
               'late-bank-punch','jump-route','stub_ios_swap_route','stub_ios_swap_bank_location',
               'stub_madeira_swap_open_bank')
for mode in bank_failures:
 try:inspect_banks(image(mode))
 except AssertionError:pass
 else:raise AssertionError('accepted invalid swap bank producer '+mode)
print('PASS linked ARM64 swap bank initialization, commit, decommit, map and punch with',len(bank_failures),'negative controls')
