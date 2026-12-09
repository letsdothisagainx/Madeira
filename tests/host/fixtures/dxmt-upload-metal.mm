#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <utility>
#include <vector>
#define WARN(...) ((void)0)
#define ERR(...) ((void)0)
#define CHECK(c) do{if(!(c)){fprintf(stderr,"Metal upload check %d: %s\n",__LINE__,#c);exit(1);}}while(0)
constexpr size_t MiB=1u<<20;
static id<MTLDevice> metal_device;
struct Stats{size_t bytes=0,peak=0,allocs=0,updates=0;}stats;
struct Payload{
 id<MTLBuffer> buffer;
 Payload(size_t n){buffer=[metal_device newBufferWithLength:n options:MTLResourceStorageModeShared|MTLResourceHazardTrackingModeUntracked];CHECK(buffer);stats.bytes+=n;stats.peak=std::max(stats.peak,stats.bytes);++stats.allocs;}
 ~Payload(){stats.bytes-=buffer.length;}
};
namespace WMT{
 struct Buffer{std::shared_ptr<Payload>p;explicit operator bool()const{return !!p;}void updateContents(size_t o,const void*s,size_t n){CHECK(p&&o<=p->buffer.length&&n<=p->buffer.length-o);memcpy((uint8_t*)p->buffer.contents+o,s,n);++stats.updates;}};
 struct Pool{};Pool MakeAutoreleasePool(){return {};}
}
namespace dxmt{
using mutex=std::mutex;
template<class T,class U>size_t align(T v,U a){return(size_t(v)+size_t(a)-1)&~(size_t(a)-1);}
constexpr size_t kStagingBlockSize=32*MiB,kStagingBlockLifetime=300;
size_t madeiraRingBlockSize(size_t n){return n;}bool ringOversizeReuseEnabled(){return false;}
struct Logger{template<class...T>static void info(T&&...) {}};
#define ORIGINAL_FORMAT(x) (x & ~WMTPixelFormatCustomSwizzle)
/* ENUMS_HELPERS_POLICY */
struct ResourceGrowthBudgetSnapshot{uint64_t footprint=0,available=0,pending=0,floor=0;bool valid=false;};
ResourceGrowthBudgetSnapshot resourceGrowthBudgetSnapshot(uint64_t=0){return{5800*MiB,345131072,0,201326592,true};}
MemoryPressureSnapshot memoryPressureSnapshot(bool=false){return{5800*MiB,345131072,6144*MiB,768*MiB,1,true};}
struct Texture{uint32_t w,h,d,mips,slices;WMTPixelFormat fmt;WMTTextureType type;
 uint32_t width()const{return w;}uint32_t height()const{return h;}uint32_t depth()const{return d;}WMTPixelFormat pixelFormat()const{return fmt;}WMTTextureType textureType()const{return type;}};
size_t MTLGetTexelSize(WMTPixelFormat f){auto b=mem_census_bc_block_bytes(f);return b?b:mem_census_texel_bytes(f);}
struct Target{Texture t;id<MTLTexture>metal;
 Target(Texture d):t(d){auto q=[MTLTextureDescriptor new];q.textureType=d.type==WMTTextureTypeCubeArray?MTLTextureTypeCubeArray:MTLTextureType2D;q.pixelFormat=(MTLPixelFormat)d.fmt;q.width=d.w;q.height=d.h;q.depth=d.d;q.mipmapLevelCount=d.mips;q.arrayLength=d.type==WMTTextureTypeCubeArray?d.slices/6:d.slices;q.storageMode=MTLStorageModePrivate;q.usage=MTLTextureUsageShaderRead|MTLTextureUsagePixelFormatView;metal=[metal_device newTextureWithDescriptor:q];CHECK(metal);}
};
struct TextureAllocation{Target*target;Target*texture(){return target;}};
struct Vec{uint32_t width,height,depth;};
struct wmtcmd_blit_copy_from_buffer_to_texture{int type=0;WMT::Buffer src;size_t src_offset=0,bytes_per_row=0,bytes_per_image=0;Vec size{},origin{};Target*dst=nullptr;uint32_t slice=0,level=0;};
constexpr int WMTBlitCommandCopyFromBufferToTexture=1;
namespace WMTAdapter{
struct Event{id<MTLSharedEvent>event=[metal_device newSharedEvent];uint64_t submitted=0;unsigned waits=0,submissions=0;uint64_t last_wait_target=0,last_wait_before=0,last_wait_after=0,last_wait_ns=0;bool last_wait_result=false;std::vector<id<MTLCommandBuffer>>commands;
 uint64_t signaledValue(){return event.signaledValue;}
 bool waitUntilSignaledValue(uint64_t value,uint64_t ms){CHECK(ms>0&&ms<=50);++waits;last_wait_target=value;last_wait_before=event.signaledValue;auto start=std::chrono::steady_clock::now();last_wait_result=[event waitUntilSignaledValue:value timeoutMS:ms];last_wait_ns=std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-start).count();last_wait_after=event.signaledValue;return last_wait_result;}
 void finish(){for(auto command:commands){[command waitUntilCompleted];if(command.error)fprintf(stderr,"GPU error %s\n",command.error.description.UTF8String);CHECK(command.status==MTLCommandBufferStatusCompleted&&!command.error);}CHECK(event.signaledValue>=submitted);commands.clear();}
};
struct CommandBuffer{Event*e;id<MTLCommandBuffer>command;uint64_t signal=0;void encodeSignalEvent(Event&,uint64_t s){signal=s;[command encodeSignalEvent:e->event value:s];}void commit(){CHECK(signal);e->submitted=signal;++e->submissions;e->commands.push_back(command);[command commit];}};
struct Queue{Event*e;id<MTLCommandQueue>queue=[metal_device newCommandQueueWithMaxCommandBufferCount:2];CommandBuffer commandBuffer(){return{e,[queue commandBuffer]};}};
}
/* PRODUCTION_RING */
struct CountingAllocator{struct Block{WMT::Buffer buffer;Block()=default;Block(Block&&)=default;Block&operator=(Block&&)=default;Block(const Block&)=delete;};Block allocate(size_t n){Block b;b.buffer.p=std::make_shared<Payload>(n);return b;}};
constexpr size_t kResourceInitializerGpuUploadHeapAlignment=256,kResourceInitializerFlushThreshold=32*MiB;constexpr int MEMOWN_INIT_UPLOAD=0;
void mem_census_sub(int,uint64_t){}
const void*ptr_add(const void*p,size_t n){return static_cast<const uint8_t*>(p)+n;}
// Native BC is required by this fixture; unsupported decode adapters are never used.
int bc_decode_kind(WMTPixelFormat){return 0;}bool bc_is_unsupported_src(WMTPixelFormat){return false;}uint32_t bc_fill_texel_size(WMTPixelFormat){return 0;}uint32_t bc_decode_texel_size(int){return 0;}void bc_fill_pattern(WMTPixelFormat,void*,uint32_t,uint32_t,uint32_t){}void bc_decode_image(const uint8_t*,size_t,void*,uint32_t,uint32_t,int){}
#define ALLOC_GPU(buffer,size) WMT::Buffer buffer;size_t buffer##_offset=0;if(!(buffer=allocateGpuHeap(size,buffer##_offset)))return 0
#define RETAIN(allocation) if(!retainAllocation(allocation)){flushInternal();continue;}
#define ALLOC_BLIT(type,cmd) type*cmd=nullptr;if(!allocateBlit(&cmd)){flushInternal();continue;}
class ResourceInitializer{public:
 std::recursive_mutex creation_mutex_;std::mutex mutex_;MemoryPressureController transient_pressure_controller_;
 size_t texture_upload_minimum_=0,texture_upload_limit_=0,texture_upload_budget_=0,texture_upload_spent_=0;bool texture_upload_active_=false;
 std::chrono::steady_clock::time_point texture_upload_wait_deadline_{};
 uint64_t current_seq_id_=1,cached_coherent_seq_id=0;size_t upload_bytes_since_flush_=0;
 uint64_t zero_buffer_census_=0;size_t zero_buffer_size_=0;std::shared_ptr<int>zero_buffer_;
 struct Device{bool supportsBCTextureCompression(){return[metal_device supportsBCTextureCompression];}}device_;
 WMTAdapter::Event upload_queue_event_;WMTAdapter::Queue upload_queue_{&upload_queue_event_};
 RingBumpState<CountingAllocator,32*MiB>gpu_command_heap_allocator{CountingAllocator{}};
 std::vector<std::unique_ptr<wmtcmd_blit_copy_from_buffer_to_texture>>recording;
 bool idle(){return recording.empty();}void reset(){recording.clear();upload_bytes_since_flush_=0;}
 void encode(WMTAdapter::CommandBuffer c){auto b=[c.command blitCommandEncoder];CHECK(b);for(auto &q:recording){auto&x=*q;CHECK(x.type==1&&x.src&&x.dst);[b copyFromBuffer:x.src.p->buffer sourceOffset:x.src_offset sourceBytesPerRow:x.bytes_per_row sourceBytesPerImage:x.bytes_per_image sourceSize:MTLSizeMake(x.size.width,x.size.height,x.size.depth) toTexture:x.dst->metal destinationSlice:x.slice destinationLevel:x.level destinationOrigin:MTLOriginMake(x.origin.width,x.origin.height,x.origin.depth)];}[b endEncoding];}
 bool retainAllocation(TextureAllocation*){return true;}template<class T>bool allocateBlit(T**p){recording.push_back(std::make_unique<T>());*p=recording.back().get();return true;}
 uint64_t flushInternal();uint64_t flushToWait();uint64_t refreshCompletedLocked(bool,bool=false);uint64_t trimMemoryPressure(bool=false);MemoryPressureDecision transientMemoryPressureDecision();uint64_t initializationFence();
 size_t baselineForecast(size_t,size_t,bool);size_t forecastUploadGrowth(size_t,size_t=0,bool=false,size_t=0);bool prepareUploadLocked(size_t);WMT::Buffer allocateGpuHeap(size_t,size_t&);
 uint64_t initWithData(const Texture*,TextureAllocation*,uint32_t,uint32_t,const void*,size_t,size_t);size_t uploadBlockSize()const{return gpu_command_heap_allocator.ring_block_size();}
/* PRODUCTION_SCOPE */
};
/* PRODUCTION_METHODS */
struct Owned{size_t pitch,plane,row,rows;std::vector<uint8_t>input,expected;};
static void verify(Target&t,const std::vector<Owned>&owned,size_t count){
 size_t length=0;std::vector<size_t>offsets;
 for(unsigned face=0;face<t.t.slices;face++)for(unsigned mip=0;mip<t.t.mips;mip++){auto&q=owned[offsets.size()];length=align(length,256);offsets.push_back(length);length+=align(q.row,256)*q.rows;}
 auto read=[metal_device newBufferWithLength:length options:MTLResourceStorageModeShared];CHECK(read);auto queue=[metal_device newCommandQueue];auto command=[queue commandBuffer];auto encoder=[command blitCommandEncoder];
 for(size_t i=0;i<count;i++){auto&q=owned[i];unsigned face=i/t.t.mips,mip=i%t.t.mips;size_t pitch=align(q.row,256);[encoder copyFromTexture:t.metal sourceSlice:face sourceLevel:mip sourceOrigin:MTLOriginMake(0,0,0) sourceSize:MTLSizeMake(std::max(1u,t.t.w>>mip),std::max(1u,t.t.h>>mip),1) toBuffer:read destinationOffset:offsets[i] destinationBytesPerRow:pitch destinationBytesPerImage:pitch*q.rows];}
 [encoder endEncoding];[command commit];[command waitUntilCompleted];if(command.error)fprintf(stderr,"readback error %s\n",command.error.description.UTF8String);CHECK(!command.error&&command.status==MTLCommandBufferStatusCompleted);
 for(size_t i=0;i<count;i++){auto&q=owned[i];for(size_t y=0;y<q.rows;y++)CHECK(!memcmp((uint8_t*)read.contents+offsets[i]+y*align(q.row,256),q.expected.data()+y*q.row,q.row));}
}
static void run(){
 stats={};bool success=true;size_t done=0;unsigned waits=0,submissions=0;size_t peak=0;
 const auto started=std::chrono::steady_clock::now();
 {
  ResourceInitializer init;Texture w{2048,1024,1,1,1,WMTPixelFormatRGBA8Unorm,WMTTextureType2D};Target wt(w);TextureAllocation wa{&wt};
  Owned warm{2048*4,8*MiB,2048*4,1024,std::vector<uint8_t>(8*MiB,0x6b),std::vector<uint8_t>(8*MiB,0x6b)};
  CHECK(init.initWithData(&w,&wa,0,0,warm.input.data(),warm.pitch,warm.plane));init.flushToWait();init.upload_queue_event_.finish();
  CHECK(!init.gpu_command_heap_allocator.rewind_completed_tail(0,32*MiB));
  Texture d{256,256,1,7,696,WMTPixelFormatBC6H_RGBUfloat,WMTTextureTypeCubeArray};Target target(d);TextureAllocation allocation{&target};
  std::vector<Owned>owned;size_t total=0,largest=0;
  for(unsigned f=0;f<d.slices;f++)for(unsigned m=0;m<d.mips;m++){size_t row=((std::max(1u,d.w>>m)+3)/4)*16,rows=(std::max(1u,d.h>>m)+3)/4,pitch=row+32,plane=pitch*rows+64;Owned q{pitch,plane,row,rows,std::vector<uint8_t>(plane,0xcc),std::vector<uint8_t>(row*rows)};for(size_t y=0;y<rows;y++)for(size_t x=0;x<row;x++)q.input[y*pitch+x]=q.expected[y*row+x]=uint8_t(((f*73856093u ^ m*19349663u ^ unsigned(y)*83492791u) >> ((x&3)*8)) ^ (x*29+y*7));total+=row*rows+255;largest=std::max(largest,row*rows);owned.push_back(std::move(q));}
  {auto scope=init.textureUploadScope();size_t growth=init.forecastPressureUploadGrowth(total,largest,true,60813696);CHECK(!growth&&init.texture_upload_limit_==32*MiB);
   for(unsigned f=0;f<d.slices&&success;f++)for(unsigned m=0;m<d.mips;m++){auto&q=owned[done];if(!init.initWithData(&d,&allocation,f,m,q.input.data(),q.pitch,q.plane)){success=false;break;}std::fill(q.input.begin(),q.input.end(),0xde);done++;}
   init.flushToWait();init.upload_queue_event_.finish();CHECK(!init.texture_upload_spent_&&stats.allocs==1&&stats.peak==32*MiB);
   waits=init.upload_queue_event_.waits;submissions=init.upload_queue_event_.submissions-1;peak=stats.peak;
   // Preserve the strict result assertion below. Capture the native wait at
   // its return, before finish() can make a timed-out submission look ready.
   auto &event=init.upload_queue_event_;
   printf("METAL_UPLOAD_PROGRESS success=%d initialized=%zu waits=%u submissions=%u wait-target=%llu wait-before=%llu wait-after=%llu wait-result=%d wait-ns=%llu\n",success,done,waits,submissions,(unsigned long long)event.last_wait_target,(unsigned long long)event.last_wait_before,(unsigned long long)event.last_wait_after,event.last_wait_result,(unsigned long long)event.last_wait_ns);fflush(stdout);
#ifndef FROZEN_UPLOAD_BASELINE
   CHECK(success&&done==4872&&waits<=1&&submissions==2);
#endif
   verify(target,owned,done);verify(wt,std::vector<Owned>{warm},1);
  }
  init.trimMemoryPressure(true);
 }
 CHECK(stats.bytes==0);
 printf("METAL_UPLOAD variant=%s success=%d initialized=%zu waits=%u submissions=%u staging-allocations=1 staging-peak=%zu growth-charge=0 elapsed-ms=%lld\n",
#ifdef FROZEN_UPLOAD_BASELINE
 "baseline",
#else
 "candidate",
#endif
 success,done,waits,submissions,peak,(long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started).count());
 puts("PASS actual Metal upload: genuine event frontier, zero added staging growth, compressed cube-array bytes/readback, preserved prior texture, pending frontier rejection, completion and native ownership");
}
}
int main(){@autoreleasepool{metal_device=MTLCreateSystemDefaultDevice();CHECK(metal_device&&metal_device.supportsBCTextureCompression);printf("DEVICE %s BC=%d\n",metal_device.name.UTF8String,(int)metal_device.supportsBCTextureCompression);dxmt::run();}return 0;}
