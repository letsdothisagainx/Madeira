#!/usr/bin/env python3
"""Run the real submission, deferred callback, converter and send implementation.

The server adapter queues an ordinary request until the fixture services it.
No protected memory, generated instructions or application endpoints are used.
This establishes address ownership, not the origin of CS2's recorded zero IP.
"""
import ast
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'wine/dlls/ntdll/unix/socket.c').read_text()
spec = importlib.util.spec_from_file_location('udp_stage', ROOT / 'tools/build/stage-ios-socket-errors.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
AFTER = stage.stage_source(SOURCE, ROOT / 'build/ntdll-unix/socket_error_context.h')


def function(source, name):
    at = source.index(name)
    return source[at:source.index('\n}', at) + 2]


tree = ast.parse((ROOT / 'tests/host/check-native-udp-send.py').read_text())
PRELUDE = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == 'PRELUDE' for t in n.targets))
PRELUDE = '\n'.join(l for l in PRELUDE.splitlines() if not l.startswith('struct async_send_ioctl '))
PRELUDE += r'''
typedef void *HANDLE; typedef void *PIO_APC_ROUTINE; typedef uint32_t DWORD;
typedef struct {unsigned int Status;uintptr_t Information;} IO_STATUS_BLOCK;
typedef struct {unsigned int len;char *buf;} WSABUF;
struct afd_wsabuf_32 {unsigned int len,buf;};
struct async_fileio {HANDLE handle;};
#define SERVER_SOCKET_IO_FORCE_ASYNC 1
#define TRUE 1
#define FALSE 0
#define TRACE(...) do {} while(0)
static int afd_is_wow64_caller(void){return 0;}
static void *afd_guest_ptr(uint64_t p){return (void *)(uintptr_t)p;}
static unsigned allocations,releases;
static struct WS_sockaddr *change_family_at_allocation;
static struct async_fileio *alloc_fileio(unsigned int bytes,void *callback,HANDLE handle){
 (void)callback;struct async_fileio *p=malloc(bytes);assert(p);memset(p,0xcc,bytes);
 p->handle=handle;allocations++;
 if(change_family_at_allocation){change_family_at_allocation->sa_family=WS_AF_INET6;change_family_at_allocation=NULL;}
 return p;
}
static void release_fileio(struct async_fileio *p){releases++;free(p);}
struct endpoint {int fd;unsigned generation,active;};
static int server_get_unix_fd(HANDLE handle,int access,int *fd,int *needs_close,void *a,void *b){
 (void)access;(void)a;(void)b;struct endpoint *e=handle;
 if(!e->active)return STATUS_CANCELLED;*fd=e->fd;*needs_close=0;return 0;
}
'''
STRUCT = SOURCE[SOURCE.index('struct async_send_ioctl\n'):SOURCE.index('\nstruct async_transmit_ioctl')]
ADAPTER = r'''
static struct async_send_ioctl *queued;
static NTSTATUS sock_send(HANDLE handle,HANDLE event,PIO_APC_ROUTINE apc,void *user,
 IO_STATUS_BLOCK *io,int fd,struct async_send_ioctl *operation,unsigned flags){
 (void)handle;(void)event;(void)apc;(void)user;(void)io;(void)fd;(void)flags;
 assert(!queued);queued=operation;return STATUS_PENDING;
}
static int ready(int fd){struct pollfd p={fd,POLLIN,0};return poll(&p,1,50)>0;}
static int listener(int family,union unix_sockaddr *address){
 int fd=socket(family,SOCK_DGRAM,0);assert(fd>=0);memset(address,0,sizeof(*address));
 socklen_t size;
 if(family==AF_INET){address->in.sin_family=AF_INET;address->in.sin_addr.s_addr=htonl(INADDR_LOOPBACK);size=sizeof(address->in);}
 else{address->in6.sin6_family=AF_INET6;address->in6.sin6_addr=in6addr_loopback;size=sizeof(address->in6);}
 assert(!bind(fd,&address->addr,size));assert(!getsockname(fd,&address->addr,&size));return fd;
}
static void target(unsigned kind,const union unix_sockaddr *native,struct WS_sockaddr_in6 *out){
 memset(out,0,sizeof(*out));
 if(!kind){struct WS_sockaddr_in *v4=(void *)out;v4->sin_family=WS_AF_INET;v4->sin_port=native->in.sin_port;v4->sin_addr=native->in.sin_addr;}
 else{out->sin6_family=WS_AF_INET6;
  if(kind==2){unsigned char *p=(void *)&out->sin6_addr;p[10]=p[11]=255;p[12]=127;p[15]=1;out->sin6_port=native->in.sin_port;}
  else{out->sin6_addr=native->in6.sin6_addr;out->sin6_port=native->in6.sin6_port;}}
}
static void complete(unsigned expected,uintptr_t bytes){
 unsigned status=STATUS_ALERTED;ULONG_PTR size=0;struct async_send_ioctl *op=queued;queued=NULL;
 assert(async_send_proc(op,&size,&status));assert(status==expected&&size==bytes);
}
static void roundtrip(unsigned kind){
 union unix_sockaddr address;int receiver=listener(kind==1?AF_INET6:AF_INET,&address);
 struct endpoint life={socket(kind?AF_INET6:AF_INET,SOCK_DGRAM,0),1,1};assert(life.fd>=0);
 if(kind==2){int no=0;assert(!setsockopt(life.fd,IPPROTO_IPV6,IPV6_V6ONLY,&no,sizeof(no)));}
 struct WS_sockaddr_in6 name;target(kind,&address,&name);size_t length=kind?sizeof(name):sizeof(struct WS_sockaddr_in);
 unsigned char payload[32];for(unsigned i=0;i<sizeof(payload);i++)payload[i]=0x31^i^kind;
 WSABUF buffers={sizeof(payload),(char *)payload};IO_STATUS_BLOCK io={0};
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&name,length,0,1)==STATUS_PENDING);
 assert(!ready(receiver));
 /* The adapter has retained the operation. Reuse the caller's address storage
  * before invoking the actual async_send_proc, never a replacement algorithm. */
 if(!kind)((struct WS_sockaddr_in *)&name)->sin_addr.s_addr=0;
 else{memset(&name.sin6_addr,0,sizeof(name.sin6_addr));if(kind==2){unsigned char *p=(void *)&name.sin6_addr;p[10]=p[11]=255;}}
#ifdef BASELINE
 assert(queued->addr==(void *)&name);complete(STATUS_INVALID_ADDRESS,0);assert(!ready(receiver));
#else
 assert(queued->addr!=(void *)&name);complete(STATUS_SUCCESS,sizeof(payload));assert(ready(receiver));
 unsigned char got[32];struct sockaddr_storage peer;socklen_t peer_len=sizeof(peer);
 assert(recvfrom(receiver,got,sizeof(got),0,(void *)&peer,&peer_len)==sizeof(got));assert(!memcmp(got,payload,sizeof(got)));
 assert(sendto(receiver,payload,sizeof(payload),0,(void *)&peer,peer_len)==sizeof(payload));assert(ready(life.fd));
 assert(recv(life.fd,got,sizeof(got),0)==sizeof(got));assert(!memcmp(got,payload,sizeof(got)));
#endif
 close(life.fd);close(receiver);
}
static void metadata(void){
#ifdef BASELINE
 struct endpoint life={socket(AF_INET,SOCK_DGRAM,0),7,1};assert(life.fd>=0);
 struct WS_sockaddr_in name={0};name.sin_family=WS_AF_INET;name.sin_port=htons(1);name.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 char payload[32]={0};WSABUF buffers={32,payload};IO_STATUS_BLOCK io={0};
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&name,sizeof(name),0,1)==STATUS_PENDING);
 struct async_send_ioctl *old=queued;queued=NULL;life.active=0;unsigned before=releases,status=STATUS_ALERTED;ULONG_PTR bytes=0;
 assert(async_send_proc(old,&bytes,&status)&&status==STATUS_CANCELLED&&releases==before);
 /* The baseline demonstrably omits release_fileio; reclaim the fixture's
  * owned allocation explicitly so the ordinary regression itself is clean. */
 release_fileio(&old->io);close(life.fd);
 puts("PASS frozen production baseline: failed deferred descriptor lookup omits request release; fixture explicitly cleans its owned allocation");
#else
 struct endpoint life={socket(AF_INET6,SOCK_DGRAM,0),8,1};assert(life.fd>=0);
 struct WS_sockaddr_in6 original={0};original.sin6_family=WS_AF_INET6;original.sin6_port=htons(32000);
 unsigned char *ip=(void *)&original.sin6_addr;ip[0]=0xfe;ip[1]=0x80;ip[15]=7;
 original.sin6_scope_id=13;original.sin6_flowinfo=0x1234;struct WS_sockaddr_in6 copy=original;
 unsigned char payload[32]={0};WSABUF buffers={32,(char *)payload};IO_STATUS_BLOCK io={0};
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&copy,sizeof(copy),0,0)==STATUS_PENDING);
 assert(!memcmp(queued->addr,&original,sizeof(original)));union unix_sockaddr converted;
 assert(sockaddr_to_unix(queued->addr,queued->addr_len,&converted)==sizeof(converted.in6));
 assert(!memcmp(&converted.in6.sin6_addr,&original.sin6_addr,16));
 assert(converted.in6.sin6_port==original.sin6_port&&converted.in6.sin6_scope_id==13&&converted.in6.sin6_flowinfo==0x1234);
 /* Retirement cancels the actual callback. No send can acquire a successor's
  * endpoint through this retired handle in the ordinary server adapter. */
 life.active=0;complete(STATUS_CANCELLED,0);life.active=1;
 /* Oversized valid input names retain the converter's original length
  * interpretation, while continuation ownership copies only captured bytes. */
 unsigned char extended[128];memset(extended,0xa5,sizeof(extended));memcpy(extended,&original,sizeof(original));
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)extended,sizeof(extended),0,1)==STATUS_PENDING);
 assert(queued->addr_len==sizeof(extended)&&ios_socket_send_address_bytes(queued->addr)==sizeof(original));
 unsigned char next[sizeof(original)];memcpy(next,queued->addr,ios_socket_send_address_bytes(queued->addr));
 assert(!memcmp(next,&original,sizeof(original)));life.active=0;complete(STATUS_CANCELLED,0);life.active=1;
 ((struct WS_sockaddr *)extended)->sa_family=WS_AF_UNSPEC;
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)extended,sizeof(struct WS_sockaddr_in6),0,1)==STATUS_PENDING);
 assert(ios_socket_send_address_bytes(queued->addr)==2);
 assert(sockaddr_to_unix(queued->addr,queued->addr_len,&converted)==sizeof(converted.in6));
 life.active=0;complete(STATUS_CANCELLED,0);life.active=1;
 for(unsigned i=0;i<4;i++){unsigned lengths[]={0,1,27,UINT32_MAX};
  unsigned before=allocations;assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&copy,lengths[i],0,0)==STATUS_ACCESS_VIOLATION);
  assert(allocations==before&&!queued);}
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,UINT32_MAX,(void *)&copy,sizeof(copy),0,0)==STATUS_INVALID_PARAMETER);
 assert(!queued);close(life.fd);
 unsigned before=allocations;
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&copy,sizeof(copy),0,0)==STATUS_INVALID_HANDLE);
 assert(allocations==before&&!queued);
 life.fd=socket(AF_INET,SOCK_DGRAM,0);assert(life.fd>=0);
 copy.sin6_family=WS_AF_INET;
 change_family_at_allocation=(void *)&copy;before=allocations;
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&copy,sizeof(struct WS_sockaddr_in),0,0)==STATUS_ACCESS_VIOLATION);
 assert(allocations==before+1&&allocations==releases&&!queued&&!change_family_at_allocation);close(life.fd);
 /* Streams ignore the destination. The short owned fixture is valid memory;
  * no protected-pointer or fault experiment is involved. */
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));life=(struct endpoint){pair[0],9,1};
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,pair[0],&buffers,1,(void *)&copy,1,0,0)==STATUS_PENDING);
 assert(!queued->addr&&!queued->addr_len);complete(STATUS_SUCCESS,32);unsigned char got[32];assert(read(pair[1],got,32)==32);
 close(pair[0]);close(pair[1]);
 /* A genuinely invalid submitted destination is still refused. */
 union unix_sockaddr native;int receiver=listener(AF_INET,&native);life=(struct endpoint){socket(AF_INET,SOCK_DGRAM,0),10,1};
 struct WS_sockaddr_in zero={0};zero.sin_family=WS_AF_INET;zero.sin_port=native.in.sin_port;
 assert(sock_ioctl_send(&life,NULL,NULL,NULL,&io,life.fd,&buffers,1,(void *)&zero,sizeof(zero),0,0)==STATUS_PENDING);
 complete(STATUS_INVALID_ADDRESS,0);assert(!ready(receiver));close(receiver);close(life.fd);
#endif
}
int main(void){roundtrip(0);roundtrip(1);roundtrip(2);metadata();assert(!queued&&allocations==releases);
#ifdef BASELINE
 puts("PASS frozen production baseline: deferred callback rereads reused caller address and rejects all three previously valid destinations");
#else
 puts("PASS production submission/callback: owned destinations survive caller reuse; IPv4/IPv6/mapped bidirectional UDP, scope/port, cancellation, bounds, stream-ignore and true invalid-address rejection; balanced ownership");
#endif
 return 0;}
'''

with tempfile.TemporaryDirectory(prefix='madeira-udp-owned-destination-') as directory:
    for label, source in [('before', SOURCE), ('after', AFTER)]:
        output = Path(directory) / label
        capture = '' if label == 'before' else '#include "socket_send_address.h"\n'
        output.with_suffix('.c').write_text(PRELUDE + STRUCT + capture + '\n' +
            function(AFTER, 'static NTSTATUS sock_errno_to_status(') + '\n' +
            function(AFTER, 'static socklen_t sockaddr_to_unix(') + '\n' +
            function(AFTER, 'static NTSTATUS try_send(') + '\n' +
            function(source, 'static BOOL async_send_proc(') + '\n' + ADAPTER[:ADAPTER.index('static int ready(')] +
            function(source, 'static NTSTATUS sock_ioctl_send(') + '\n' + ADAPTER[ADAPTER.index('static int ready('):])
        command = [os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                   '-Wno-unused-function', '-Wno-unused-variable', '-Wno-sign-compare', '-Wno-address',
                   '-Wno-misleading-indentation', '-pthread', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                   '-I' + str(ROOT / 'wine/include'), '-I' + str(ROOT / 'build/ntdll-unix'),
                   str(output.with_suffix('.c')), '-o', str(output)]
        if label == 'before': command.insert(1, '-DBASELINE')
        subprocess.run(command, check=True)
        subprocess.run([str(output)], check=True, timeout=15)
