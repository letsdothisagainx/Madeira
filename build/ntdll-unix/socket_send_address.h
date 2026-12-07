/* Explicit destination metadata belongs to the submitted operation. Never
 * retain a caller's sockaddr for a later native async_send_proc invocation.
 * Payload buffers retain their existing Winsock completion ownership rules. */
#ifndef MADEIRA_SOCKET_SEND_ADDRESS_H
#define MADEIRA_SOCKET_SEND_ADDRESS_H
#include <limits.h>
#include <stdint.h>

static const char madeira_socket_send_address_policy[] __attribute__((used)) =
    "MadeiraSocketDestination:submission-owned-v1";

static NTSTATUS sock_errno_to_status( int error );

static NTSTATUS ios_socket_send_address_size( int fd, const struct WS_sockaddr *address,
                                             unsigned int length, size_t *size )
{
    int type = 0;
    socklen_t type_size = sizeof(type);
    unsigned short family;
    size_t required;

    *size = 0;
    if (!address) return STATUS_SUCCESS;
    /* SendTo ignores the destination on streams, including an unusable name.
     * Do not introduce an input dereference that the original path avoided. */
    if (getsockopt( fd, SOL_SOCKET, SO_TYPE, &type, &type_size ))
        return sock_errno_to_status( errno );
    if (type == SOCK_STREAM) return STATUS_SUCCESS;
    if (length < sizeof(family) || length > INT_MAX) return STATUS_ACCESS_VIOLATION;
    memcpy( &family, address, sizeof(family) );
    switch (family)
    {
    case WS_AF_INET: required = sizeof(struct WS_sockaddr_in); break;
    case WS_AF_INET6: required = sizeof(struct WS_sockaddr_in6); break;
#ifdef HAS_IPX
    case WS_AF_IPX: required = sizeof(struct WS_sockaddr_ipx); break;
#endif
#ifdef HAS_IRDA
    case WS_AF_IRDA: required = sizeof(SOCKADDR_IRDA); break;
#endif
    /* AF_UNSPEC's length is interpreted by sockaddr_to_unix, but its address
     * bytes are not read. Unknown families likewise need only the family to
     * preserve the existing conversion failure. */
    default: required = sizeof(family); break;
    }
    if (length < required) return STATUS_ACCESS_VIOLATION;
    *size = required;
    return STATUS_SUCCESS;
}

/* A separate compiled body makes package inspection verify the actual copy,
 * rather than treating the policy string as proof of changed behavior. */
static void __attribute__((noinline)) ios_socket_capture_send_destination(
    struct async_send_ioctl *operation, const struct WS_sockaddr *address,
    unsigned int length, size_t size )
{
    void *owned = (char *)operation + offsetof(struct async_send_ioctl, iov[operation->count]);
    operation->addr = size ? owned : NULL;
    operation->addr_len = size ? length : 0;
    if (size) memcpy( owned, address, size );
}
#endif
