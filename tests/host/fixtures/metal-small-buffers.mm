#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <sys/resource.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <vector>
#define REQUIRE(x) do{if(!(x))throw std::runtime_error(std::string(#x)+" line="+std::to_string(__LINE__));}while(0)
static bool deny_growth=false;static std::atomic<unsigned> credit_begin{},credit_end{};static thread_local void *test_owner=(void*)1;static thread_local uint64_t test_lease=1;
static int md_small_buffer_identity(void **p,uint64_t *l){*p=test_owner;*l=test_lease;return test_owner&&test_lease;}
static uint64_t md_small_buffer_begin(void *,uint64_t,size_t n){REQUIRE(n==32768);if(deny_growth)return 0;++credit_begin;return 1;}
static void md_small_buffer_end(uint64_t){++credit_end;}
#include "small_buffer_heap.h"
// This is the exact local production factory body, with only the WMT handle,
// pointer carrier, stale-probe and cache-option provider supplied by the fixture.
static MTLResourceOptions madeira_cpu_cache_mode(MTLResourceOptions o){return o&~MTLResourceCPUCacheModeMask;}
static bool wmt_stale_probe_on(){return false;}static void wmt_freed_set(uintptr_t,int){}
typedef uintptr_t obj_handle_t;struct Info{struct {void* ptr;}memory{};size_t length;MTLResourceOptions options;uint64_t gpu_address;};struct Params{uintptr_t device;Info* info;uintptr_t ret;};
/* PRODUCTION_FACTORY */
static id<MTLBuffer> create(id<MTLDevice> d,size_t n,bool pooled,MTLResourceOptions options=MTLResourceStorageModeShared){
 Info i{};i.length=n;i.options=options;Params p{(uintptr_t)d,&i,0};id<MTLBuffer> b;
 if(pooled){production_factory(&p);b=(id<MTLBuffer>)p.ret;}
 else {b=[d newBufferWithLength:n options:madeira_cpu_cache_mode(options)];i.memory.ptr=[b contents];i.gpu_address=[b gpuAddress];}
 REQUIRE(b&&[b length]==n&&i.memory.ptr==[b contents]&&i.gpu_address==[b gpuAddress]);return b;
}
struct Sample{uint64_t metal,footprint,resident,internal,compressed,faults,capacity,occupied,live;};
static Sample sample(id<MTLDevice> d){task_vm_info_data_t v{};mach_msg_type_number_t n=TASK_VM_INFO_COUNT;REQUIRE(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&v,&n)==KERN_SUCCESS);task_events_info_data_t e{};n=TASK_EVENTS_INFO_COUNT;REQUIRE(task_info(mach_task_self(),TASK_EVENTS_INFO,(task_info_t)&e,&n)==KERN_SUCCESS);auto s=mdsb_snapshot();return {[d currentAllocatedSize],v.phys_footprint,v.resident_size,v.internal,v.compressed,(uint64_t)(uint32_t)e.faults,s.capacity,s.occupied,s.live};}
static void print(const char* variant,const char* phase,Sample s,Sample base,uint64_t ns=0){printf("{\"variant\":\"%s\",\"phase\":\"%s\",\"metalDelta\":%lld,\"footprintDelta\":%lld,\"residentDelta\":%lld,\"internalDelta\":%lld,\"compressedDelta\":%lld,\"faultDelta\":%lld,\"heapCapacity\":%llu,\"heapOccupied\":%llu,\"liveSlots\":%llu,\"ns\":%llu}\n",variant,phase,(long long)(s.metal-base.metal),(long long)(s.footprint-base.footprint),(long long)(s.resident-base.resident),(long long)(s.internal-base.internal),(long long)(s.compressed-base.compressed),(long long)(s.faults-base.faults),(unsigned long long)s.capacity,(unsigned long long)s.occupied,(unsigned long long)s.live,(unsigned long long)ns);fflush(stdout);}
static void finish(id<MTLCommandBuffer> cb){dispatch_semaphore_t sem=dispatch_semaphore_create(0);[cb addCompletedHandler:^(id<MTLCommandBuffer>){dispatch_semaphore_signal(sem);}];[cb commit];REQUIRE(dispatch_semaphore_wait(sem,dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC))==0);REQUIRE(cb.status==MTLCommandBufferStatusCompleted);[cb waitUntilCompleted];dispatch_release(sem);}
// A completion-handler signal proves GPU progress, not that the driver has
// dropped its final native references. Observe actual lease retirement with a
// finite deadline; never clear state or release a driver-owned resource.
static void wait_pool(uint64_t live,bool empty=false){
 auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
 for(;;){auto s=mdsb_snapshot();if(s.live==live&&(!empty||s.capacity==0))return;
  REQUIRE(std::chrono::steady_clock::now()<deadline);
  std::this_thread::sleep_for(std::chrono::milliseconds(1));
 }
}
static void pattern(id<MTLBuffer> b,uint32_t value){auto p=(uint32_t*)[b contents];REQUIRE(p);for(size_t i=0;i<[b length]/4;i++)p[i]=value^uint32_t(i);}
static uint64_t check(const void* memory,size_t n,uint32_t value){auto p=(const uint32_t*)memory;uint64_t sum=0;for(size_t i=0;i<n/4;i++){REQUIRE(p[i]==(value^uint32_t(i)));sum+=p[i];}return sum;}
static void verify_gpu(id<MTLCommandQueue> q,id<MTLBuffer> source,uint32_t value){NSAutoreleasePool* ap=[[NSAutoreleasePool alloc]init];id<MTLBuffer> dest=[q.device newBufferWithLength:source.length options:MTLResourceStorageModeShared];id<MTLCommandBuffer> cb=[q commandBuffer];id<MTLBlitCommandEncoder> e=[cb blitCommandEncoder];[e copyFromBuffer:source sourceOffset:0 toBuffer:dest destinationOffset:0 size:source.length];[e endEncoding];finish(cb);check([dest contents],source.length,value);[dest release];[ap drain];}
@interface MDSBFailHeap : NSObject {id<MTLHeap> backing;}
-(id)initWithBacking:(id<MTLHeap>)h;
@end
@implementation MDSBFailHeap
-(id)initWithBacking:(id<MTLHeap>)h {self=[super init];backing=h;return self;}
-(NSUInteger)size {return backing.size;}
-(id<MTLBuffer>)newBufferWithLength:(NSUInteger)n options:(MTLResourceOptions)o offset:(NSUInteger)p {return n==MDSB_SLAB_BYTES?[backing newBufferWithLength:n options:o offset:p]:nil;}
-(void)dealloc {[backing release];[super dealloc];}
@end
@interface MDSBFailDevice : NSObject {id<MTLDevice> backing;BOOL child;}
-(id)initWithDevice:(id<MTLDevice>)d child:(BOOL)c;
@end
@implementation MDSBFailDevice
-(id)initWithDevice:(id<MTLDevice>)d child:(BOOL)c {self=[super init];backing=[d retain];child=c;return self;}
-(BOOL)hasUnifiedMemory {return backing.hasUnifiedMemory;}
-(MTLSizeAndAlign)heapBufferSizeAndAlignWithLength:(NSUInteger)n options:(MTLResourceOptions)o {return [backing heapBufferSizeAndAlignWithLength:n options:o];}
-(id<MTLHeap>)newHeapWithDescriptor:(MTLHeapDescriptor*)d {return child?(id<MTLHeap>)[[MDSBFailHeap alloc]initWithBacking:[backing newHeapWithDescriptor:d]]:nil;}
-(void)dealloc {[backing release];[super dealloc];}
@end
static void contracts(id<MTLDevice> d,id<MTLCommandQueue> q){
 REQUIRE(mdsb_snapshot().live==0);
 for(BOOL child:{NO,YES}){id device=[[MDSBFailDevice alloc]initWithDevice:d child:child];REQUIRE(!mdsb_new_buffer((id<MTLDevice>)device,4096,0));[device release];REQUIRE(mdsb_snapshot().capacity==0&&mdsb_snapshot().live==0);}
 // Caller-owned/no-copy memory never enters the placement allocator.
 void* owned=nullptr;REQUIRE(!posix_memalign(&owned,16384,16384));memset(owned,0x5a,16384);Info info{};info.memory.ptr=owned;info.length=16384;Params params{(uintptr_t)d,&info,0};production_factory(&params);id<MTLBuffer> external=(id<MTLBuffer>)params.ret;REQUIRE(external&&external.contents==owned&&!external.heap&&mdsb_snapshot().live==0);[external release];free(owned);

 NSAutoreleasePool* ap=[[NSAutoreleasePool alloc]init];
 id<MTLBuffer> a=create(d,4096,true),b=create(d,4096,true);REQUIRE(a!=b&&a.heap&&a.heap==b.heap&&a.heapOffset!=b.heapOffset);pattern(a,0xa5a5);pattern(b,0x5a5a);verify_gpu(q,a,0xa5a5);verify_gpu(q,b,0x5a5a);
 size_t offset=a.heapOffset;[a release];wait_pool(1);a=create(d,4096,true);REQUIRE(a.heap==b.heap&&a.heapOffset==offset);for(size_t i=0;i<a.length;i++)REQUIRE(((unsigned char*)a.contents)[i]==0);check(b.contents,b.length,0x5a5a);[a release];[b release];[ap drain];wait_pool(0,true);REQUIRE(mdsb_snapshot().live==0&&mdsb_snapshot().capacity==0);
 // Unsupported, private, oversized, unknown owner and pressure rejection fall back.
 REQUIRE(!mdsb_new_buffer(d,65568,0));REQUIRE(!mdsb_new_buffer(d,4096,MTLResourceStorageModePrivate));REQUIRE(!mdsb_new_buffer(d,4096,(MTLResourceOptions)(1ull<<30)));
 test_owner=nullptr;REQUIRE(!mdsb_new_buffer(d,4096,0));test_owner=(void*)1;deny_growth=true;b=create(d,4096,true);REQUIRE(!b.heap&&mdsb_snapshot().capacity==0);[b release];deny_growth=false;
 // Compatible option groups remain separate. The production cache policy
 // normally removes write-combined; direct coverage also preserves its opt-in.
 a=mdsb_new_buffer(d,4096,MTLResourceHazardTrackingModeTracked);
 b=mdsb_new_buffer(d,4096,MTLResourceHazardTrackingModeUntracked|MTLResourceCPUCacheModeWriteCombined);
 REQUIRE(a&&b&&a.heap!=b.heap&&a.cpuCacheMode==MTLCPUCacheModeDefaultCache&&b.cpuCacheMode==MTLCPUCacheModeWriteCombined&&b.hazardTrackingMode==MTLHazardTrackingModeUntracked);pattern(b,0xdead);verify_gpu(q,b,0xdead);[a release];[b release];
 // The DXMT residency contract declares the real resource for indirect GPU
 // addressing. Verify an intra-buffer offset through a genuine argument table.
 ap=[[NSAutoreleasePool alloc]init];a=create(d,4096,true);pattern(a,0x4567);
 NSError* indirect_error=nil;id<MTLLibrary> indirect_library=[d newLibraryWithSource:@"#include <metal_stdlib>\nusing namespace metal;struct Table{device const uint* p[[id(0)]];};kernel void indirect(constant Table& t[[buffer(0)]],device uint* o[[buffer(1)]]){o[0]=t.p[0];}" options:nil error:&indirect_error];REQUIRE(indirect_library);
 id<MTLFunction> indirect_fn=[indirect_library newFunctionWithName:@"indirect"];id<MTLArgumentEncoder> arguments=[indirect_fn newArgumentEncoderWithBufferIndex:0];REQUIRE(arguments);
 id<MTLBuffer> argument_buffer=[d newBufferWithLength:arguments.encodedLength options:0];id<MTLBuffer> indirect_result=[d newBufferWithLength:4 options:0];[arguments setArgumentBuffer:argument_buffer offset:0];[arguments setBuffer:a offset:256 atIndex:0];
 id<MTLComputePipelineState> indirect_pipeline=[d newComputePipelineStateWithFunction:indirect_fn error:&indirect_error];REQUIRE(indirect_pipeline);
 id<MTLCommandBuffer> indirect_work=[q commandBuffer];id<MTLComputeCommandEncoder> indirect_encoder=[indirect_work computeCommandEncoder];[indirect_encoder setComputePipelineState:indirect_pipeline];[indirect_encoder setBuffer:argument_buffer offset:0 atIndex:0];[indirect_encoder setBuffer:indirect_result offset:0 atIndex:1];[indirect_encoder useResource:a usage:MTLResourceUsageRead];[indirect_encoder dispatchThreads:MTLSizeMake(1,1,1) threadsPerThreadgroup:MTLSizeMake(1,1,1)];[indirect_encoder endEncoding];[arguments release];[a release];REQUIRE(mdsb_snapshot().live==1);finish(indirect_work);REQUIRE(*(uint32_t*)indirect_result.contents==(0x4567^64));[indirect_result release];[argument_buffer release];[indirect_pipeline release];[indirect_fn release];[indirect_library release];[ap drain];wait_pool(0,true);REQUIRE(mdsb_snapshot().live==0);
 // Owner generations cannot share even identical device/options.
 a=create(d,4096,true);test_lease=2;b=create(d,4096,true);REQUIRE(a.heap!=b.heap);[a release];[b release];test_lease=1;
 // Buffer-backed view and descendant outlive the originating object. Propagate
 // the same native lease exactly as both real bridge producers do.
 ap=[[NSAutoreleasePool alloc]init];a=create(d,4096,true);pattern(a,0x3141);
 MTLTextureDescriptor* td=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR32Uint width:64 height:1 mipmapped:NO];td.storageMode=MTLStorageModeShared;td.usage=MTLTextureUsageShaderRead|MTLTextureUsagePixelFormatView;
 id<MTLTexture> texture=[a newTextureWithDescriptor:td offset:0 bytesPerRow:256];REQUIRE(texture);mdsb_inherit(a,texture);
 id<MTLTexture> view=[texture newTextureViewWithPixelFormat:MTLPixelFormatR32Uint];REQUIRE(view);mdsb_inherit(texture,view);
 MTLTextureDescriptor* linear=[[MTLTextureDescriptor alloc]init];linear.textureType=MTLTextureTypeTextureBuffer;linear.pixelFormat=MTLPixelFormatR32Uint;linear.width=1024;linear.height=1;linear.depth=1;linear.storageMode=MTLStorageModeShared;linear.usage=MTLTextureUsageShaderRead;id<MTLTexture> tb=[a newTextureWithDescriptor:linear offset:0 bytesPerRow:4096];REQUIRE(tb);mdsb_inherit(a,tb);[linear release];[tb release];
 [a release];[texture release];REQUIRE(mdsb_snapshot().live==1);
 NSError* error=nil;NSString* code=@"#include <metal_stdlib>\nusing namespace metal; kernel void read_view(texture2d<uint,access::read> t[[texture(0)]], device uint* o[[buffer(0)]],uint x[[thread_position_in_grid]]){if(x<64)o[x]=t.read(uint2(x,0)).x;}";
 id<MTLLibrary> library=[d newLibraryWithSource:code options:nil error:&error];REQUIRE(library);id<MTLFunction> fn=[library newFunctionWithName:@"read_view"];id<MTLComputePipelineState> pipeline=[d newComputePipelineStateWithFunction:fn error:&error];REQUIRE(pipeline);
 id<MTLBuffer> result=[d newBufferWithLength:256 options:0];id<MTLCommandBuffer> cb=[q commandBuffer];id<MTLComputeCommandEncoder> encoder=[cb computeCommandEncoder];[encoder setComputePipelineState:pipeline];[encoder setTexture:view atIndex:0];[encoder setBuffer:result offset:0 atIndex:0];[encoder dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];[encoder endEncoding];[view release];REQUIRE(mdsb_snapshot().live==1); // deferred, still unsubmitted GPU work
 finish(cb);check(result.contents,256,0x3141);[result release];[pipeline release];[fn release];[library release];[ap drain];wait_pool(0,true);REQUIRE(mdsb_snapshot().live==0&&mdsb_snapshot().capacity==0);
 // Delayed autorelease owns a live native object, not an available slot.
 ap=[[NSAutoreleasePool alloc]init];a=create(d,4096,true);[a autorelease];REQUIRE(mdsb_snapshot().live==1);[ap drain];wait_pool(0,true);REQUIRE(mdsb_snapshot().live==0);
 // Concurrent real-Metal allocation and retirement. Overlap manifests as
 // poisoned neighbors or nonzero fresh bytes; each thread also submits GPU reads.
 std::vector<std::thread> threads;std::atomic<bool> failed=false;
 for(unsigned t=0;t<6;t++)threads.emplace_back([&,t]{try{NSAutoreleasePool* local=[[NSAutoreleasePool alloc]init];for(unsigned n=0;n<200;n++){auto x=create(d,4096,true);auto y=create(d,4096,true);for(size_t k=0;k<4096;k++)REQUIRE(((unsigned char*)x.contents)[k]==0);pattern(x,0x123400+t);pattern(y,n);check(x.contents,4096,0x123400+t);if(n%50==0)verify_gpu(q,y,n);[x release];[y release];}[local drain];}catch(...){failed=true;}});
 for(auto& t:threads)t.join();wait_pool(0,true);REQUIRE(!failed&&mdsb_snapshot().live==0&&mdsb_snapshot().capacity==0&&credit_begin==credit_end);puts("PASS actual Metal: separate objects/pointers/addresses, zeroed reuse, neighbors, generation isolation, fallbacks, GPU buffer/read-view checksums, descendant/deferred/autorelease lifetime, concurrent retirement, no retained empty slabs");
}
static void capacity(id<MTLDevice> d){
 NSAutoreleasePool* ap=[[NSAutoreleasePool alloc]init];std::vector<id<MTLBuffer>> buffers;
 for(unsigned i=0;i<16384;i++){id<MTLBuffer> b=mdsb_new_buffer(d,2048,0);REQUIRE(b);buffers.push_back(b);}
 REQUIRE(mdsb_snapshot().capacity==33554432&&mdsb_snapshot().live==16384);
 REQUIRE(!mdsb_new_buffer(d,4096,0));
 for(unsigned i=0;i<buffers.size();i+=2){[buffers[i] release];buffers[i]=nil;}
 // Every free hole is 2 KiB; no 4 KiB range fits despite free aggregate bytes.
 REQUIRE(mdsb_snapshot().occupied==16777216&&mdsb_snapshot().capacity==33554432);
 REQUIRE(!mdsb_new_buffer(d,4096,0));
 for(auto b:buffers)[b release];[ap drain];wait_pool(0,true);REQUIRE(mdsb_snapshot().live==0&&mdsb_snapshot().capacity==0);
 puts("PASS real Metal strict capacity/lease cap, fragmented fallback, rollback and complete empty-slab teardown");
}

// Pin 32 MiB of live, occupied placements in both programs. Every later
// allocation goes through the unchanged local bridge including its standalone
// fallback. These are distinct buffers, never offsets into a shared MTLBuffer.
static constexpr unsigned base_count=8192,late_count=512,slot_bytes=4096;
using BufferSet=std::vector<id<MTLBuffer>>;
static BufferSet populate_base(id<MTLDevice> d){
 BufferSet pins;
 pins.reserve(base_count);
 for(unsigned i=0;i<base_count;++i){
  auto b=create(d,slot_bytes,true);
  REQUIRE(b.heap);
  pattern(b,0x40000+i);
  pins.push_back(b);
 }
 auto s=mdsb_snapshot();
 REQUIRE(s.live==base_count&&s.occupied==33554432&&s.capacity==s.occupied);
 return pins;
}

#ifdef MDSB_SPILL_SLABS
static void spill_contracts(id<MTLDevice> d,id<MTLCommandQueue> q){
 NSAutoreleasePool* pool=[[NSAutoreleasePool alloc]init];
 auto pins=populate_base(d);
 auto s=mdsb_snapshot();
 // The extension cannot rescue unsupported geometry, a rejected growth
 // receipt, or allocation failure. Failed attempts own no slots or credits.
 REQUIRE(!mdsb_spill_class(4095,4096,256)&&!mdsb_spill_class(4096,4352,256));
 REQUIRE(!mdsb_spill_class(4096,4096,8192));
 REQUIRE(!mdsb_new_buffer(d,2048,0)&&!mdsb_new_buffer(d,4095,0));
 unsigned receipts=credit_begin.load();
 deny_growth=true;
 auto standalone=create(d,slot_bytes,true);
 REQUIRE(!standalone.heap&&credit_begin==receipts);
 [standalone release];
 deny_growth=false;
 for(BOOL child:{NO,YES}){
  id device=[[MDSBFailDevice alloc]initWithDevice:d child:child];
  REQUIRE(!mdsb_new_buffer((id<MTLDevice>)device,slot_bytes,0));
  [device release];
 }
 auto after=mdsb_snapshot();
 REQUIRE(after.rollback==s.rollback+3&&after.capacity==s.capacity&&after.occupied==s.occupied);
 REQUIRE(!after.pending&&!after.spill_live&&credit_begin==receipts+2&&credit_begin==credit_end);
 // A changed process lease must not inherit a free slot. Existing compatible
 // placements need no additional slab-growth credit even during a denial.
 auto first=create(d,slot_bytes,true);
 REQUIRE(first.heap&&mdsb_snapshot().spill_live==1);
 REQUIRE(!mdsb_new_buffer(d,2048,0));
 test_lease=2;
 auto other=create(d,slot_bytes,true);
 REQUIRE(other.heap&&first.heap!=other.heap);
 test_lease=1;
 [other release];
 wait_pool(base_count+1);
 receipts=credit_begin.load();
 deny_growth=true;
 auto neighbor=create(d,slot_bytes,true);
 deny_growth=false;
 REQUIRE(neighbor.heap==first.heap&&neighbor.heapOffset!=first.heapOffset&&credit_begin==receipts);
 pattern(neighbor,0xafe5);
 pattern(first,0xdead);
 auto offset=first.heapOffset;
 [first release];
 wait_pool(base_count+1);
 first=create(d,slot_bytes,true);
 REQUIRE(first.heap==neighbor.heap&&first.heapOffset==offset);
 for(unsigned i=0;i<slot_bytes;++i)REQUIRE(((unsigned char*)first.contents)[i]==0);
 verify_gpu(q,neighbor,0xafe5);
 BufferSet spill{first,neighbor};
 for(unsigned i=2;i<1024;++i){
  auto b=create(d,slot_bytes,true);
  REQUIRE(b.heap);
  spill.push_back(b);
 }
 auto full=mdsb_snapshot();
 REQUIRE(full.spill_live==1024&&full.live==base_count+1024&&full.capacity==37748736&&full.occupied==full.capacity);
 auto excess=create(d,slot_bytes,true);
 REQUIRE(!excess.heap&&mdsb_snapshot().capacity==full.capacity);
 [excess release];
 for(auto b:spill)[b release];
 wait_pool(base_count);
 REQUIRE(!mdsb_snapshot().spill_live&&mdsb_snapshot().capacity==33554432);
 for(auto b:pins)[b release];
 [pool drain];
 wait_pool(0,true);
 REQUIRE(!mdsb_snapshot().stale&&!mdsb_snapshot().pending&&credit_begin==credit_end);
 puts("PASS dense 4 KiB spill eligibility, lease isolation, credit and creation rollback, poisoned reuse, hard 36 MiB bound and teardown");
}
#endif

static void saturated(id<MTLDevice> d,id<MTLCommandQueue> q){
#ifdef MDSB_SPILL_SLABS
 constexpr bool spill=true;
#else
 constexpr bool spill=false;
#endif
 const char* variant=spill?"candidate":"baseline";
 using clock=std::chrono::steady_clock;
 auto elapsed=[](clock::time_point start){
  return std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now()-start).count();
 };
 auto output=[d newBufferWithLength:late_count*slot_bytes options:MTLResourceStorageModeShared];
 REQUIRE(output&&output.contents);
 memset(output.contents,0,output.length);
 Sample base=sample(d);
 NSAutoreleasePool* session=[[NSAutoreleasePool alloc]init];
 auto pins=populate_base(d);
 verify_gpu(q,pins.front(),0x40000);
 verify_gpu(q,pins.back(),0x40000+base_count-1);
 const unsigned receipts=credit_begin.load();
 BufferSet late(late_count,nil);
 std::array<uint32_t,late_count> values{};
 Sample peak{};
 auto begin=clock::now();
 // Keep three neighbors per four alive across rounds. Replace each fourth
 // only after verified GPU readback and draining the frame's native objects.
 for(unsigned frame=0;frame<=4;++frame){
  NSAutoreleasePool* pool=[[NSAutoreleasePool alloc]init];
  if(frame){
   for(unsigned i=frame-1;i<late_count;i+=4){
    auto old=late[i];
    late[i]=nil;
    [old release];
   }
   if(spill)wait_pool(base_count+late_count-late_count/4);
  }
  for(unsigned i=0;i<late_count;i++){
   if(late[i])continue;
   auto b=create(d,slot_bytes,true);
   REQUIRE((b.heap!=nil)==spill);
   for(unsigned k=0;k<slot_bytes;k++)REQUIRE(((unsigned char*)b.contents)[k]==0);
   values[i]=0x80000+late_count*frame+i;
   pattern(b,values[i]);
   late[i]=b;
  }
  id<MTLCommandBuffer> work=[q commandBuffer];
  id<MTLBlitCommandEncoder> blit=[work blitCommandEncoder];
  for(unsigned i=0;i<late_count;i++)
   [blit copyFromBuffer:late[i] sourceOffset:0 toBuffer:output destinationOffset:i*slot_bytes size:slot_bytes];
  [blit endEncoding];
  finish(work);
  for(unsigned i=0;i<late_count;i++){
   check(late[i].contents,slot_bytes,values[i]);
   check((char*)output.contents+i*slot_bytes,slot_bytes,values[i]);
  }
  [pool drain];
  wait_pool(base_count+(spill?late_count:0));
  REQUIRE(credit_begin==receipts+(spill?late_count/4:0)&&credit_begin==credit_end);
  auto now=sample(d);
  if(!frame){
   print(variant,"gpu-completed",now,base,elapsed(begin));
   begin=clock::now();
  }else if(now.footprint>peak.footprint)peak=now;
 }
 print(variant,"churn-peak",peak,base,elapsed(begin));
 for(unsigned i=0;i<base_count;i++)check(pins[i].contents,slot_bytes,0x40000+i);
 begin=clock::now();
 for(auto b:late)[b release];
 for(auto b:pins)[b release];
 [session drain];
 wait_pool(0,true);
 REQUIRE(!mdsb_snapshot().pending&&!mdsb_snapshot().stale&&credit_begin==credit_end);
 print(variant,"fully-released",sample(d),base,elapsed(begin));
 [output release];
}

static void measure(id<MTLDevice> d,id<MTLCommandQueue> q,bool pooled){
 const char* variant=pooled?"candidate":"baseline";NSAutoreleasePool* ap=[[NSAutoreleasePool alloc]init];
 // Identical populated output exists in both variants, before the baseline.
 const size_t count=2048, stride=69632;id<MTLBuffer> output=[d newBufferWithLength:count*stride options:0];memset(output.contents,0,output.length);
 Sample base=sample(d);std::vector<id<MTLBuffer>> buffers;buffers.reserve(count);auto begin=std::chrono::steady_clock::now();
 for(size_t i=0;i<count;i++){size_t length=i<1792?std::array<size_t,4>{256,512,1024,4096}[i%4]:std::array<size_t,4>{8192,32768,65568,4096}[i%4];auto b=create(d,length,pooled);pattern(b,0x10000+uint32_t(i));buffers.push_back(b);}
 auto end=std::chrono::steady_clock::now();
 id<MTLCommandBuffer> cb=[q commandBuffer];id<MTLBlitCommandEncoder> encoder=[cb blitCommandEncoder];
 for(size_t i=0;i<count;i++) [encoder copyFromBuffer:buffers[i] sourceOffset:0 toBuffer:output destinationOffset:i*stride size:buffers[i].length];[encoder endEncoding];
 print(variant,"populated-encoded",sample(d),base,std::chrono::duration_cast<std::chrono::nanoseconds>(end-begin).count());finish(cb);
 for(size_t i=0;i<count;i++)check((char*)output.contents+i*stride,buffers[i].length,0x10000+uint32_t(i));print(variant,"gpu-completed",sample(d),base);
 // Keep one per four small resources: deliberate long-lived slab pins mixed
 // with rename churn. No compaction or movement of their live bytes.
 begin=std::chrono::steady_clock::now();for(size_t i=0;i<count;i++)if(i%4){[buffers[i] release];buffers[i]=nil;}
 Sample churn_peak{};
 for(unsigned frame=0;frame<8;frame++){
  NSAutoreleasePool* fp=[[NSAutoreleasePool alloc]init];std::vector<id<MTLBuffer>> churn;
  for(unsigned i=0;i<256;i++){auto b=create(d,4096,pooled);pattern(b,i+frame);churn.push_back(b);}
  id<MTLCommandBuffer> work=[q commandBuffer];id<MTLBlitCommandEncoder> blit=[work blitCommandEncoder];
  for(unsigned i=0;i<256;i++)[blit copyFromBuffer:churn[i] sourceOffset:0 toBuffer:output destinationOffset:i*4096 size:4096];[blit endEncoding];finish(work);
  for(unsigned i=0;i<256;i++)check((char*)output.contents+i*4096,4096,i+frame);
  Sample now=sample(d);if(now.footprint>churn_peak.footprint)churn_peak=now;
  for(auto b:churn)[b release];[fp drain];
 }
 print(variant,"churn-peak",churn_peak,base);
 end=std::chrono::steady_clock::now();print(variant,"pins-and-churn",sample(d),base,std::chrono::duration_cast<std::chrono::nanoseconds>(end-begin).count());
 // Drain queued/autoreleased native work before the second retention sample.
 [ap drain];ap=[[NSAutoreleasePool alloc]init];print(variant,"post-autorelease-drain",sample(d),base);
 begin=std::chrono::steady_clock::now();for(auto b:buffers)[b release];[ap drain];wait_pool(0,true);end=std::chrono::steady_clock::now();
 print(variant,"fully-released",sample(d),base,std::chrono::duration_cast<std::chrono::nanoseconds>(end-begin).count());REQUIRE(mdsb_snapshot().capacity==0&&mdsb_snapshot().live==0);[output release];
}
int main(int argc,char**argv){NSAutoreleasePool* root=[[NSAutoreleasePool alloc]init];try{REQUIRE(argc==2);id<MTLDevice> d=MTLCreateSystemDefaultDevice();REQUIRE(d&&d.hasUnifiedMemory);printf("DEVICE %s unified=%d\n",d.name.UTF8String,(int)d.hasUnifiedMemory);id<MTLCommandQueue> q=[d newCommandQueue];REQUIRE(q);
 for(size_t n:{size_t(256),size_t(4096),size_t(8192),size_t(32768),size_t(65568)}){auto sa=[d heapBufferSizeAndAlignWithLength:n options:MTLResourceHazardTrackingModeTracked];auto b=[d newBufferWithLength:n options:0];pattern(b,12);verify_gpu(q,b,12);printf("GEOMETRY length=%zu standalone=%zu heap-size=%zu alignment=%zu\n",n,b.allocatedSize,sa.size,sa.align);[b release];}
 if(!strcmp(argv[1],"saturated"))saturated(d,q);
 else{
  contracts(d,q);
  if(!strcmp(argv[1],"capacity")){
   capacity(d);
#ifdef MDSB_SPILL_SLABS
   spill_contracts(d,q);
#endif
  }else measure(d,q,!strcmp(argv[1],"candidate"));
 }
 [q release];[d release];[root drain];return 0;
 }catch(const std::exception& e){fprintf(stderr,"FAIL %s\n",e.what());[root drain];return 1;}}
