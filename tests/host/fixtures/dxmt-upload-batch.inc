// Owned data and explicit completion adapters; never captured guest payloads.
struct OwnedUploadSub {
  size_t row, pitch, plane;
  std::vector<uint8_t> input, expected;
};
static void contiguousCubeBatch(unsigned delay_ms, bool never_complete, bool no_prefix = false) {
  stats={};FixtureClock::elapsed={};budget={5800*MiB,345131072,0,201326592,true};
  {
    ResourceInitializer init;
    Texture warm{2048,1024,1,1,1,WMTPixelFormatRGBA8Unorm,WMTTextureType2D};
    Target warm_target(warm);TextureAllocation warm_allocation{&warm_target};
    std::vector<uint8_t> warm_bytes(8*MiB,0x6b);
    if(!no_prefix) {
      CHECK(init.initWithData(&warm,&warm_allocation,0,0,warm_bytes.data(),2048*4,2048*1024*4));
      init.flushToWait();init.upload_queue_event_.complete();
    }
    Texture descriptor{256,256,1,7,116*6,WMTPixelFormatBC6H_RGBUfloat,WMTTextureTypeCubeArray};
    Target target(descriptor);TextureAllocation allocation{&target};
    std::vector<OwnedUploadSub> owned;size_t total=0,largest=0,destination=0;
    // Caller owns all initial data before creation starts. Building it between
    // uploads would insert unrelated CPU work into the finite wait experiment.
    for(unsigned face=0;face<descriptor.slices;++face)for(unsigned mip=0;mip<descriptor.mips;++mip) {
      size_t rows=(std::max(1u,descriptor.h>>mip)+3)/4,row=((std::max(1u,descriptor.w>>mip)+3)/4)*16;
      size_t pitch=row+32,plane=pitch*rows+64;
      OwnedUploadSub sub{row,pitch,plane,std::vector<uint8_t>(plane,0xcc),std::vector<uint8_t>(row*rows)};
      for(size_t y=0;y<rows;++y)for(size_t x=0;x<row;++x)
        sub.input[y*pitch+x]=sub.expected[y*row+x]=uint8_t(((face*73856093u ^ mip*19349663u ^ unsigned(y)*83492791u) >> ((x&3)*8)) ^ (x*29+y*7));
      total+=row*rows+255;destination+=row*rows;largest=std::max(largest,row*rows);owned.push_back(std::move(sub));
    }
    CHECK(destination==60813696 && owned.size()==4872 && largest==65536);
    init.upload_queue_event_.delay_ms=delay_ms;init.upload_queue_event_.never_complete=never_complete;
    {
      auto scope=init.textureUploadScope();
      const size_t growth=init.forecastPressureUploadGrowth(total,largest,true,destination);
      CHECK(growth==(no_prefix?32*MiB:0)&&init.texture_upload_limit_==32*MiB);
      CHECK(destination+growth<=budget.available-budget.floor);
      size_t done=0;bool success=true;
      for(unsigned face=0;face<descriptor.slices && success;++face)for(unsigned mip=0;mip<descriptor.mips;++mip) {
        auto &sub=owned[done];
        if(!init.initWithData(&descriptor,&allocation,face,mip,sub.input.data(),sub.pitch,sub.plane)) {success=false;break;}
        std::fill(sub.input.begin(),sub.input.end(),0xde); // Caller bytes may change after synchronous staging.
        ++done;
      }
#ifdef FROZEN_UPLOAD_BASELINE
      const bool expected_success=!never_complete && (!delay_ms || no_prefix);
      const unsigned expected_waits=no_prefix?1:2;
#else
      const bool expected_success=!never_complete;
      const unsigned expected_waits=1;
#endif
      CHECK(success==expected_success);
      CHECK(init.texture_upload_spent_<=growth && stats.allocs==1 && stats.peak==32*MiB);
      CHECK(init.upload_queue_event_.waits==(never_complete?1:expected_waits));
      CHECK(init.upload_queue_event_.waited_ms<=50);
      if(!success) CHECK(done<owned.size()); else CHECK(done==owned.size());
      if(never_complete)CHECK(init.upload_queue_event_.value==(no_prefix?0:1)&&stats.bytes==32*MiB);
      // Test teardown advances only genuinely submitted work, while its data
      // and destination are still owned. A failed creation is never published.
      init.flushToWait();init.upload_queue_event_.complete();
      for(size_t n=0;n<done;++n)CHECK(target.sub[n]==owned[n].expected);
      for(size_t n=done;n<owned.size();++n)for(uint8_t byte:target.sub[n])CHECK(byte==0);
      if(!no_prefix)CHECK(warm_target.sub[0]==warm_bytes);
      printf("%s contiguous cube: prefix=%u delay=%u noncompletion=%u success=%u initialized=%zu/4872 waits=%u wait-ms=%llu growth=%zu spent=%zu peak=%zu; every initialized byte verified\n",
#ifdef FROZEN_UPLOAD_BASELINE
             "BASELINE82",
#else
             "CANDIDATE",
#endif
             no_prefix?0:8,delay_ms,never_complete,success,done,init.upload_queue_event_.waits,
             (unsigned long long)init.upload_queue_event_.waited_ms,growth,init.texture_upload_spent_,stats.peak);
    }
    init.trimMemoryPressure(true);
  }
  CHECK(stats.bytes==0);
}
static void rewindMetadataContracts() {
#ifndef FROZEN_UPLOAD_BASELINE
  stats={};
  {
    RingBumpState<CountingAllocator,4096> ring(CountingAllocator{}),foreign(CountingAllocator{});
    auto [block,offset]=ring.allocate(7,0,1024,256);CHECK(offset==0);std::fill(block.buffer.p->data.begin(),block.buffer.p->data.end(),0x71);
    CHECK(!ring.rewind_completed_tail(6,4096)); // GPU/CPU use still pending.
    auto [pending,other]=ring.allocate(7,6,256,256);CHECK(other==1024&&pending.buffer.p==block.buffer.p);
    CHECK(!foreign.rewind_completed_tail(7,4096));
    CHECK(!ring.rewind_completed_tail(7,0)&&!ring.rewind_completed_tail(7,8192));
    CHECK(ring.rewind_completed_tail(7,4096)==1280);
    CHECK(!ring.rewind_completed_tail(7,4096)); // Repeated preparation is idempotent.
    auto [reused,new_offset]=ring.allocate(8,7,1024,256);CHECK(new_offset==0&&reused.buffer.p==block.buffer.p);
    for(uint8_t byte:reused.buffer.p->data)CHECK(byte==0x71); // Metadata operation did not clear payload.
    CHECK(!ring.rewind_completed_tail(7,4096)); // A stale frontier cannot reset the new generation.
    ring.trim_completed(8);
    ring.allocate(9,0,8192,256);CHECK(!ring.rewind_completed_tail(9,4096)); // Non-reusable oversized class.
    ring.trim_completed(9);
    ring.allocate(10,0,256,256,512);CHECK(ring.rewind_completed_tail(10,512)==256); // Existing compact class.
    ring.trim_completed(10);
  }
  CHECK(stats.bytes==0);
  puts("PASS production rewind metadata: pending/stale frontiers, foreign ring, invalid minimum, oversized exclusion, compact class, idempotence and untouched payload");
#endif
}
static void runUploadBatchSchedules() {
  contiguousCubeBatch(0,false);
  contiguousCubeBatch(30,false);
  contiguousCubeBatch(30,false,true); // Ordinary first-demand control.
  contiguousCubeBatch(0,true);        // Genuine noncompletion remains failure.
  rewindMetadataContracts();
}
