/* Owned Unix sockets and metadata; no fault experiments or guest execution. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include "process_socket_registry.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"socket fixture line %d: %s\n",__LINE__,#x);exit(1);}}while(0)
typedef uint32_t NTSTATUS,DWORD,ULONG;typedef uint16_t USHORT;typedef unsigned obj_handle_t;typedef int BOOL;typedef void PEB;
#define STATUS_SUCCESS 0u
#define STATUS_INVALID_PARAMETER 0xc000000du
#define STATUS_INSUFFICIENT_RESOURCES 0xc000009au
#define SERVER_PROTOCOL_VERSION 987
#define FDT_MASTER 1
#define FDT_REQUEST_WR 2
#define TRACE_ON(x) 0
#define wine_log_write(...) ((void)0)
#define dprintf(...) ((void)0)
static struct ios_proc_registry ios_socket_registry=IOS_PROC_REGISTRY_INITIALIZER;
static _Thread_local struct ios_proc_token ios_socket_current;
static _Thread_local int ios_socket_boot_fd=-1;
static _Thread_local uintptr_t ios_socket_boot_owner,fixture_owner;
static _Thread_local uint64_t ios_socket_boot_request,ios_socket_child_generation,fixture_lease;
static _Thread_local unsigned fixture_pid,received_calls,ios_socket_boot_pid,ios_socket_boot_tid,ios_socket_boot_unregistered;
static uintptr_t session_owner=0x1000;
static void *ios_jit_current_peb(void){return (void *)fixture_owner;}
static void *ios_session_peb_get(void){return (void *)session_owner;}
static int ios_native_current_process_identity(uintptr_t *o,uint64_t*l,unsigned*p){*o=fixture_owner;*l=fixture_lease;*p=fixture_pid;return fixture_lease&&fixture_pid;}
static void ios_socket_event(unsigned stage,unsigned status,struct ios_proc_token t){(void)stage;(void)status;(void)t;}
static void ios_fdt_reg(int fd,int kind,void*owner){(void)fd;(void)kind;(void)owner;}
static void ios_fdt_mark_closed(int fd){(void)fd;}
static unsigned bound_calls;
static unsigned long long fixture_snapshot_lease;
static unsigned long long ios_thread_process_snapshot(void *o,unsigned *n,int *x,int *r){CHECK(o==(void *)fixture_owner);*n=0;*x=1;*r=1;return fixture_snapshot_lease;}
static unsigned long long ios_thread_process_lease(void *owner,int create){CHECK(owner==(void *)fixture_owner && create==1);bound_calls++;return fixture_lease;}
struct fixture_teb {void *Peb;struct {uintptr_t UniqueProcess,UniqueThread;} ClientId;};
static _Thread_local struct fixture_teb fixture_teb;
static struct fixture_teb *NtCurrentTeb(void){return &fixture_teb;}
struct ntdll_thread_data {int request_fd,wait_fd[2];};static _Thread_local struct ntdll_thread_data fixture_data;
static struct ntdll_thread_data *ntdll_get_thread_data(void){return &fixture_data;}
static USHORT supported_machines[8];static int inproc_device_fd;
static int get_unix_tid(void){return 123;}
static void set_thread_id(struct fixture_teb*t,DWORD p,DWORD id){t->ClientId.UniqueProcess=p;t->ClientId.UniqueThread=id;}
static void server_protocol_error(const char*fmt,...){(void)fmt;CHECK(0);}
static int init_thread_pipe(void){int p[2];CHECK(!pipe(p));close(p[0]);return p[1];}
static struct ios_proc_token ios_socket_resolve(void);
static int wine_server_receive_fd(obj_handle_t *version){
 received_calls++;struct ios_proc_token t=ios_socket_resolve();int fd=ios_proc_pin(&ios_socket_registry,t);CHECK(fd>=0);
 struct msghdr m={0};struct iovec v={version,sizeof(*version)};char c[CMSG_SPACE(sizeof(int))];m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=c;m.msg_controllen=sizeof(c);
 CHECK(recvmsg(fd,&m,0)==sizeof(*version));int out=-1;struct cmsghdr*h=CMSG_FIRSTHDR(&m);CHECK(h&&h->cmsg_type==SCM_RIGHTS);memcpy(&out,CMSG_DATA(h),sizeof(out));ios_proc_unpin(&ios_socket_registry,t);CHECK(out>=0);return out;
}
struct request {unsigned unix_pid,unix_tid;int reply_fd,wait_fd,debug_level;};
struct reply {unsigned pid,tid;size_t info_size;int inproc_device;};
#define SERVER_START_REQ(x) {struct request request={0},*req=&request;struct reply result={fixture_pid,fixture_pid+4,64,0},*reply=&result;
#define SERVER_END_REQ }
#define wine_server_set_reply(...) ((void)0)
#define wine_server_call(x) (0)
static void *peb=(void *)0x1000;static int main_argc=7;static char **main_argv=(char **)0x1110;static unsigned boot_unlocks;
#define CHILD_STAGE(x) ((void)0)
#define CHILD_BOOT_FAIL(...) do{boot_unlocks++;return status;}while(0)
#define FD_CACHE_ENTRIES 2
#define FD_CACHE_BLOCK_SIZE 4
#define FD_TYPE_INVALID 7
union fd_cache_entry {long long data;struct {int fd,type;}s;};
static void ios_inproc_cache_release(void *p){(void)p;}
static void ios_fdt_note_close(int fd,const char*w,void*p){(void)fd;(void)w;(void)p;}
#include <sys/mman.h>
#include "actual_process_sockets.h"
static void pair(int p[2]){CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,p));}
static void send_handshake(int peer){int f[2];CHECK(!pipe(f));obj_handle_t version=SERVER_PROTOCOL_VERSION;char c[CMSG_SPACE(sizeof(int))];struct iovec v={&version,sizeof(version)};struct msghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=c;m.msg_controllen=sizeof(c);struct cmsghdr*h=CMSG_FIRSTHDR(&m);h->cmsg_len=CMSG_LEN(sizeof(int));h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;memcpy(CMSG_DATA(h),&f[1],sizeof(int));CHECK(sendmsg(peer,&m,0)==sizeof(version));close(f[0]);close(f[1]);}
static void eof(int peer){struct pollfd p={peer,POLLIN|POLLHUP,0};CHECK(poll(&p,1,1000)>0);char c;CHECK(read(peer,&c,1)==0);}
static void begin(uintptr_t owner,uint64_t request,int fd){fixture_owner=owner;fixture_teb.Peb=(void *)owner;fixture_lease=request+1000;fixture_pid=request+100;ios_proc_socket_bootstrap_begin(fd,request,request+500,fixture_pid,fixture_pid+4);}
static struct ios_proc_token current_begin(uintptr_t owner,uint64_t request,int p[2]){
 pair(p);begin(owner,request,p[0]);send_handshake(p[1]);size_t bytes=0;CHECK(!server_init_process_child(p[0],&bytes)&&bytes==64);CHECK(fixture_data.request_fd>=0);close(fixture_data.request_fd);return ios_socket_current;
}
static void *churn(void *arg){uintptr_t base=(uintptr_t)arg;for(unsigned i=1;i<=100;i++){int p[2];uintptr_t owner=base+i*16;struct ios_proc_token t;pair(p);CHECK(!ios_proc_register(&ios_socket_registry,owner,owner,p[0],0,&t));CHECK(ios_proc_bind(&ios_socket_registry,&t,owner,owner));int fd=ios_proc_pin(&ios_socket_registry,t);CHECK(fd==p[0]);CHECK(write(fd,"x",1)==1);char c;CHECK(read(p[1],&c,1)==1&&c=='x');ios_proc_unpin(&ios_socket_registry,t);CHECK(ios_proc_retire(&ios_socket_registry,t));eof(p[1]);close(p[1]);CHECK(!ios_proc_retire(&ios_socket_registry,t));}return NULL;}
int main(void){
 int root[2];pair(root);fixture_owner=session_owner;fixture_teb.Peb=(void *)session_owner;fixture_lease=11;fixture_pid=20;fixture_teb.ClientId.UniqueProcess=20;fixture_teb.ClientId.UniqueThread=24;CHECK(!ios_register_session_socket((void *)session_owner,root[0]));ios_socket_bind_current();struct ios_proc_token session=ios_socket_current;struct ios_fd_cache *root_cache=ios_get_fd_cache();CHECK(root_cache!=&ios_fd_cache_fallback);
 int parent[2];struct ios_proc_token parent_token=current_begin(0x2000,2,parent);struct ios_fd_cache *parent_cache=ios_get_fd_cache();CHECK(parent_cache!=&ios_fd_cache_fallback && parent_cache!=root_cache);
 for(unsigned i=0;i<400;i++){int p[2];struct ios_proc_token t=current_begin(0x3000+i*16,10+i,p);CHECK(ios_get_fd_cache()!=&ios_fd_cache_fallback);CHECK(ios_proc_retire(&ios_socket_registry,t));eof(p[1]);close(p[1]);ios_fd_cache_release((void *)t.owner);CHECK(!ios_proc_retire(&ios_socket_registry,t));CHECK(ios_proc_pin(&ios_socket_registry,parent_token)==parent[0]);ios_proc_unpin(&ios_socket_registry,parent_token);CHECK(ios_proc_pin(&ios_socket_registry,session)==root[0]);ios_proc_unpin(&ios_socket_registry,session);}
 CHECK(ios_proc_retire(&ios_socket_registry,parent_token));eof(parent[1]);close(parent[1]);ios_fd_cache_release((void *)parent_token.owner);
 // A second Wine thread resolves by validated lease, not PEB overlap or the session fd.
 struct ios_proc_token held[64];int peers[64];
 for(unsigned i=0;i<64;i++){int p[2];pair(p);CHECK(!ios_proc_register(&ios_socket_registry,0x8000+i*16,10000+i,p[0],0,&held[i]));CHECK(ios_proc_bind(&ios_socket_registry,&held[i],30000+i,40000+i));peers[i]=p[1];}
 fixture_owner=held[3].owner;fixture_lease=held[3].lease;fixture_pid=40003;ios_socket_current=(struct ios_proc_token){0};CHECK(ios_socket_resolve().generation==held[3].generation);
 int fail[2];pair(fail);begin(0xf000,90000,fail[0]);unsigned before=received_calls;size_t bytes=77;void*old_peb=peb;int old_argc=main_argc;char**old_argv=main_argv;
 CHECK(checked_child_start(fail[0],&bytes)==STATUS_INSUFFICIENT_RESOURCES);CHECK(!bytes&&received_calls==before&&boot_unlocks==1&&peb==old_peb&&main_argc==old_argc&&main_argv==old_argv);
 CHECK(!ios_socket_resolve().generation && ios_current_fd_socket()==-1 && ios_socket_boot_unregistered && ios_get_fd_cache()==&ios_fd_cache_fallback);CHECK(ios_process_is_exiting());ios_process_mark_exiting();CHECK(!ios_proc_exiting(&ios_socket_registry,session,0));
 ios_proc_socket_bootstrap_abort(STATUS_INSUFFICIENT_RESOURCES);ios_proc_socket_bootstrap_abort(1);CHECK(ios_socket_retirement_context(fixture_owner,0)&&!ios_socket_retirement_context(fixture_owner,0));eof(fail[1]);close(fail[1]);CHECK(fcntl(fail[0],F_GETFD)==-1&&errno==EBADF);
 for(unsigned i=0;i<64;i++){CHECK(ios_proc_retire(&ios_socket_registry,held[i]));eof(peers[i]);close(peers[i]);}
 // Reused address AND descriptor; stale tokens/duplicate teardown cannot touch successor.
 int a[2];struct ios_proc_token old=current_begin(0x123450,200000,a);int oldfd=a[0];CHECK(ios_proc_retire(&ios_socket_registry,old));eof(a[1]);close(a[1]);int b[2];pair(b);if(b[0]!=oldfd){if(b[1]==oldfd){int moved=dup(b[1]);CHECK(moved>=0);close(b[1]);b[1]=moved;}CHECK(dup2(b[0],oldfd)==oldfd);close(b[0]);b[0]=oldfd;}
 begin(old.owner,200001,b[0]);CHECK(!ios_register_proc_socket((void *)old.owner,b[0]));CHECK(ios_proc_bind(&ios_socket_registry,&ios_socket_current,200002,33));struct ios_proc_token next=ios_socket_current;
 CHECK(!ios_socket_boot_unregistered);fixture_snapshot_lease=200002;ios_socket_current=old;
 CHECK(!ios_socket_retirement_context(old.owner,0));ios_socket_current=next;fixture_snapshot_lease=0;
 CHECK(!ios_proc_retire(&ios_socket_registry,old)&&ios_proc_pin(&ios_socket_registry,old)==-1);CHECK(!ios_proc_find(&ios_socket_registry,old.owner,old.lease,200100).generation);CHECK(ios_proc_exiting(&ios_socket_registry,old,1)==1&&!ios_proc_exiting(&ios_socket_registry,next,0));
 struct ios_proc_token duplicate={0};CHECK(!ios_proc_register(&ios_socket_registry,next.owner,next.request,b[0],0,&duplicate)&&duplicate.generation==next.generation);
 // Retirement wakes pinned I/O, but storage and FD cannot be reused before unpin.
 CHECK(ios_proc_claim_exit(&ios_socket_registry,next)&&!ios_proc_claim_exit(&ios_socket_registry,next));
 CHECK(ios_proc_pin(&ios_socket_registry,next)==b[0]);CHECK(ios_proc_retire(&ios_socket_registry,next));CHECK(fcntl(b[0],F_GETFD)>=0);char c;CHECK(read(b[0],&c,1)==0);CHECK(ios_proc_unpin(&ios_socket_registry,next));CHECK(fcntl(b[0],F_GETFD)==-1&&errno==EBADF);eof(b[1]);close(b[1]);
 pthread_t threads[8];for(uintptr_t i=0;i<8;i++)CHECK(!pthread_create(&threads[i],NULL,churn,(void *)(uintptr_t)(0x1000000+i*0x10000)));for(unsigned i=0;i<8;i++)CHECK(!pthread_join(threads[i],NULL));
 fixture_owner=session_owner;fixture_lease=11;fixture_pid=20;ios_socket_current=(struct ios_proc_token){0};CHECK(ios_socket_resolve().generation==session.generation && ios_get_fd_cache()==root_cache);CHECK(ios_proc_pin(&ios_socket_registry,session)==root[0]);ios_proc_unpin(&ios_socket_registry,session);CHECK(ios_proc_retire(&ios_socket_registry,session));eof(root[1]);close(root[1]);ios_fd_cache_release((void *)session.owner);
 CHECK(!ios_socket_registry.occupied&&!ios_socket_registry.active&&ios_socket_registry.closed==ios_socket_registry.retired&&ios_socket_registry.accepted==ios_socket_registry.retired);CHECK(ios_socket_registry.reused>1100&&ios_socket_registry.refused==1);CHECK(ios_fd_cache_count==3);
 printf("PASS actual production registration/handshake/caller failure/abort: 400 sequential +800 concurrent lifetimes; peak=%u closes=%llu; session/sibling, lease, generation, pin, exhaustion and exact-close contracts\n",ios_socket_registry.peak,(unsigned long long)ios_socket_registry.closed);return 0;
}
