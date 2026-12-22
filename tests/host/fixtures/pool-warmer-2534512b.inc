            size_t head, tail;
            size_t o, touched = 0;
            volatile char sink = 0;
            /* Fresh guarded publication owns this lock from reservation
             * through both protection changes. Keep the snapshot and loads
             * coherent with it: a bitmap test alone could race a new guard
             * between the test and the dereference. Reused guards stay armed. */
            if (ios_pool_code_guards) pthread_mutex_lock( &ios_pool_lock );
            head = jit_pool_offset;
            tail = ios_jit_tail_reserved;
            if (head > total) head = total;
            if (tail > total) tail = total;
            /* madeira-bcd split pool: the hole is not pool memory (its RW side
             * is PROT_NONE, its RX side the main thread's stack) -- skip it. */
            for (o = 0; o < head; o += 0x4000) { if (IOS_POOL_IN_HOLE(o) || ios_jit_code_guard_contains( (uintptr_t)rw + o, 1 )) continue; sink += rw[o]; touched++; }
            for (o = total - tail; o < total; o += 0x4000) { if (IOS_POOL_IN_HOLE(o) || ios_jit_code_guard_contains( (uintptr_t)rw + o, 1 )) continue; sink += rw[o]; touched++; }
            if (rx)
            {
                for (o = 0; o < head; o += 0x4000) { if (IOS_POOL_IN_HOLE(o) || ios_jit_code_guard_contains( (uintptr_t)rx + o, 1 )) continue; sink += rx[o]; touched++; }
                for (o = total - tail; o < total; o += 0x4000) { if (IOS_POOL_IN_HOLE(o) || ios_jit_code_guard_contains( (uintptr_t)rx + o, 1 )) continue; sink += rx[o]; touched++; }
            }
            if (ios_pool_code_guards) pthread_mutex_unlock( &ios_pool_lock );
