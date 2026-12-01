/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Bounded live socket lifetimes. No escaped entry/flag pointers; no lock across
 * I/O, shutdown or close. A retired entry stays pinned until its I/O returns. */
#ifndef MADEIRA_PROCESS_SOCKET_REGISTRY_H
#define MADEIRA_PROCESS_SOCKET_REGISTRY_H
#include <stdint.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
_Static_assert(__atomic_always_lock_free(sizeof(uintptr_t),0),"fault-side identity must be lock-free");
#define IOS_PROC_SOCKET_CAPACITY 64
#define IOS_PROC_SESSION_SLOT IOS_PROC_SOCKET_CAPACITY
struct ios_proc_token { uintptr_t owner; uint64_t generation,lease; unsigned slot; uint64_t request; unsigned pid; };
struct ios_proc_entry {
    uintptr_t published_owner; /* atomic, fault-safe advisory liveness only */
    uintptr_t owner;
    uint64_t generation,request,lease;
    unsigned pid,state,pins,exiting,terminator;
    int fd;
};
struct ios_proc_registry {
    pthread_mutex_t lock;
    struct ios_proc_entry entries[IOS_PROC_SOCKET_CAPACITY+1];
    uintptr_t dead[IOS_PROC_SOCKET_CAPACITY];
    unsigned dead_next,occupied,active,peak;
    uint64_t sequence,accepted,reused,refused,retired,closed,close_errors;
};
#define IOS_PROC_REGISTRY_INITIALIZER { .lock=PTHREAD_MUTEX_INITIALIZER }
static int ios_proc_match(const struct ios_proc_entry *e,struct ios_proc_token t)
{ return t.owner && t.generation && e->state && e->owner==t.owner && e->generation==t.generation; }
static int ios_proc_register(struct ios_proc_registry *r,uintptr_t owner,uint64_t request,int fd,int session,struct ios_proc_token *out)
{
    unsigned first=session?IOS_PROC_SESSION_SLOT:0,last=session?IOS_PROC_SESSION_SLOT+1:IOS_PROC_SOCKET_CAPACITY;
    int status=ENOSPC;unsigned chosen=last;
    pthread_mutex_lock(&r->lock);
    if(!owner || fd<0 || (!session && !request)){status=EINVAL;goto done;}
    for(unsigned i=0;i<=IOS_PROC_SOCKET_CAPACITY;i++){
        struct ios_proc_entry *e=&r->entries[i];
        if(e->state && e->owner==owner){
            if(e->state==1 && e->request==request && e->fd==fd && (i==IOS_PROC_SESSION_SLOT)==!!session){
                *out=(struct ios_proc_token){owner,e->generation,e->lease,i,e->request,e->pid};status=0;goto done;
            }
            status=EEXIST;goto done;
        }
    }
    for(unsigned i=first;i<last;i++)if(!r->entries[i].state){chosen=i;break;}
    if(chosen==last)goto done;
    struct ios_proc_entry *e=&r->entries[chosen];
    if(e->generation)r->reused++;
    if(!++r->sequence)++r->sequence;
    e->owner=owner;e->request=request;e->generation=r->sequence;e->lease=0;e->pid=0;
    e->fd=fd;e->exiting=0;e->terminator=0;e->pins=0;e->state=1;
    for(unsigned i=0;i<IOS_PROC_SOCKET_CAPACITY;i++)if(__atomic_load_n(&r->dead[i],__ATOMIC_RELAXED)==owner)__atomic_store_n(&r->dead[i],0,__ATOMIC_RELEASE);
    /* Only this final publication makes the entry visible to fault readers. */
    __atomic_store_n(&e->published_owner,owner,__ATOMIC_RELEASE);
    r->accepted++;r->occupied++;r->active++;if(r->occupied>r->peak)r->peak=r->occupied;
    *out=(struct ios_proc_token){owner,e->generation,0,chosen,request,0};status=0;
 done:
    if(status)r->refused++;
    pthread_mutex_unlock(&r->lock);return status;
}
static int ios_proc_info(struct ios_proc_registry *r,struct ios_proc_token t,struct ios_proc_entry *out,int active)
{
    int found=0;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t) && (!active || e->state==1)){*out=*e;found=1;}}
    pthread_mutex_unlock(&r->lock);return found;
}
static int ios_proc_bind(struct ios_proc_registry *r,struct ios_proc_token *t,uint64_t lease,unsigned pid)
{
    int found=0;pthread_mutex_lock(&r->lock);
    if(t->slot<=IOS_PROC_SOCKET_CAPACITY && lease && pid){struct ios_proc_entry *e=&r->entries[t->slot];
        if(ios_proc_match(e,*t) && e->state==1 && (!e->lease || (e->lease==lease && e->pid==pid))){e->lease=lease;e->pid=pid;t->lease=lease;t->pid=pid;found=1;}}
    pthread_mutex_unlock(&r->lock);return found;
}
static struct ios_proc_token ios_proc_find(struct ios_proc_registry *r,uintptr_t owner,uint64_t lease,unsigned pid)
{
    struct ios_proc_token t={0};if(!owner || !lease || !pid)return t;
    pthread_mutex_lock(&r->lock);
    for(unsigned i=0;i<=IOS_PROC_SOCKET_CAPACITY;i++){struct ios_proc_entry *e=&r->entries[i];
        if(e->state==1 && e->owner==owner && e->lease==lease && e->pid==pid){t=(struct ios_proc_token){owner,e->generation,lease,i,e->request,e->pid};break;}}
    pthread_mutex_unlock(&r->lock);return t;
}
static int ios_proc_pin(struct ios_proc_registry *r,struct ios_proc_token t)
{
    int fd=-1;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t) && e->state==1){e->pins++;fd=e->fd;}}
    pthread_mutex_unlock(&r->lock);if(fd<0)errno=EBADF;return fd;
}
static int ios_proc_unpin(struct ios_proc_registry *r,struct ios_proc_token t)
{
    int fd=-1;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t) && e->pins){e->pins--;if(e->state==2 && !e->pins){e->state=3;fd=e->fd;}}}
    pthread_mutex_unlock(&r->lock);
    if(fd<0)return 0;
    /* CLOSING prevents reuse until the actual owned close has returned. */
    int close_result=close(fd);
    pthread_mutex_lock(&r->lock);
    struct ios_proc_entry *e=&r->entries[t.slot];
    if(ios_proc_match(e,t) && e->state==3){
        e->fd=-1;
        if(!close_result){e->state=0;r->occupied--;r->closed++;}
        else {e->state=4;r->close_errors++;} /* ambiguous native close: quarantine, never retry a reused number */
    }
    pthread_mutex_unlock(&r->lock);return close_result?-1:1;
}
static int ios_proc_claim_exit(struct ios_proc_registry *r,struct ios_proc_token t)
{
    int claimed=0;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t) && e->state==1 && !e->terminator){e->terminator=1;e->exiting=1;claimed=1;}}
    pthread_mutex_unlock(&r->lock);return claimed;
}
static int ios_proc_retire(struct ios_proc_registry *r,struct ios_proc_token t)
{
    int fd=-1;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t) && e->state==1){
            e->state=2;e->exiting=1;e->pins++;fd=e->fd;r->active--;r->retired++;
            __atomic_store_n(&e->published_owner,0,__ATOMIC_RELEASE);
            __atomic_store_n(&r->dead[r->dead_next++%IOS_PROC_SOCKET_CAPACITY],e->owner,__ATOMIC_RELEASE);
        }}
    pthread_mutex_unlock(&r->lock);if(fd<0)return 0;
    /* Wake outstanding master I/O and make server EOF observable immediately.
     * The retirement pin protects fd identity until shutdown returns. */
    shutdown(fd,SHUT_RDWR);ios_proc_unpin(r,t);return 1;
}
static int ios_proc_exiting(struct ios_proc_registry *r,struct ios_proc_token t,int mark)
{
    int value=1;pthread_mutex_lock(&r->lock);
    if(t.slot<=IOS_PROC_SOCKET_CAPACITY){struct ios_proc_entry *e=&r->entries[t.slot];
        if(ios_proc_match(e,t)){if(mark)e->exiting=1;value=e->exiting;}}
    pthread_mutex_unlock(&r->lock);return value;
}
static int ios_proc_dead(struct ios_proc_registry *r,uintptr_t owner)
{
    if(!owner)return 0;
    for(unsigned i=0;i<=IOS_PROC_SOCKET_CAPACITY;i++)if(__atomic_load_n(&r->entries[i].published_owner,__ATOMIC_ACQUIRE)==owner)return 0;
    for(unsigned i=0;i<IOS_PROC_SOCKET_CAPACITY;i++)if(__atomic_load_n(&r->dead[i],__ATOMIC_ACQUIRE)==owner)return 1;
    return 0;
}
#endif
