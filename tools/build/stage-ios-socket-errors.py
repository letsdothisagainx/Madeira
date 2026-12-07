#!/usr/bin/env python3
"""Preserve native socket results across the existing iOS observers.

The pinned Wine source stays unchanged. A changed producer boundary fails the
build rather than silently compiling an incomplete overlay or reusing an object.
"""
from pathlib import Path
import argparse
import re

ROOT = Path(__file__).resolve().parents[2]
INCLUDE = '#include "unix_private.h"'
BEGIN = '    while ((ret = sendmsg( fd, &hdr, async->unix_flags )) == -1)\n    {'
END = '\n    async->sent_len += ret;'
RECV_BEGIN = '    if (ret < 0)\n    {\n        /* Unix-like systems return EINVAL when attempting to read OOB data from'
RECV_END = '\n    ios_sock_big_note( fd, 0, ret, 0 );'
DESTINATION = '        if (sock_type == SOCK_DGRAM && ((unix_addr.addr.sa_family == AF_INET && !unix_addr.in.sin_port)'


def stage_source(text, header):
    if any(marker in text for marker in ('ios_socket_send_failure( fd, &hdr',
                                         'ios_socket_recv_failure( fd,',
                                         'ios_socket_datagram_progress( fd,')):
        raise ValueError('socket error overlay already applied')
    if text.count(INCLUDE) != 1 or text.count(BEGIN) != 1 or text.count(DESTINATION) != 1:
        raise ValueError('native socket producer boundary changed')
    start = text.index(BEGIN)
    end = text.index(END, start)
    original = text[start:end]
    required = ['if (errno == EISCONN)', 'else if (errno != EINTR)',
                'if (errno != EWOULDBLOCK)', 'if (!attempt && errno == ECONNREFUSED)',
                'ios_sock_big_note( fd, 1, 0, errno );',
                'ios_sock_wire( fd, 1, NULL, 0, errno );',
                'ios_sock_tl( fd, 1, NULL, 0, errno );',
                'return sock_errno_to_status( errno );']
    if any(original.count(fragment) != 1 for fragment in required):
        raise ValueError('native send error handling changed')
    changed = re.sub(r'\berrno\b', 'send_error', original)
    # Keep the one source read immediately after the failed syscall; no
    # debug/cleanup routine runs before it. Function names remain unchanged.
    changed = changed.replace(BEGIN, BEGIN + '\n        const int send_error = errno;')
    changed = changed.replace('return sock_errno_to_status( send_error );',
        'NTSTATUS send_status = sock_errno_to_status( send_error );\n'
        '            ios_socket_send_failure( fd, &hdr, async->unix_flags, send_error, send_status );\n'
        '            errno = send_error;\n'
        '            return send_status;')
    text = text[:start] + changed + text[end:]
    if text.count(END) != 1:
        raise ValueError('native send progress boundary changed')
    text = text.replace(END,
        '\n    ios_socket_datagram_progress( fd, &hdr, async->unix_flags, ret, STATUS_SUCCESS, 1 );' + END)
    if text.count(RECV_BEGIN) != 1:
        raise ValueError('native receive producer boundary changed')
    start = text.index(RECV_BEGIN)
    end = text.index(RECV_END, start)
    original = text[start:end]
    required = ['errno = EWOULDBLOCK;', 'if (errno != EWOULDBLOCK)',
                'ios_sock_big_note( fd, 0, 0, errno );',
                'ios_sock_wire( fd, 0, NULL, 0, errno );',
                'ios_sock_tl( fd, 0, NULL, 0, errno );',
                'return sock_errno_to_status( errno );']
    if any(original.count(fragment) != 1 for fragment in required):
        raise ValueError('native receive error handling changed')
    changed = re.sub(r'\berrno\b', 'recv_error', original)
    changed = changed.replace('    if (ret < 0)\n    {',
        '    if (ret < 0)\n    {\n        int recv_error = errno;\n        NTSTATUS recv_status;')
    changed = changed.replace('        if (recv_error != EWOULDBLOCK) WARN(',
        '        recv_status = sock_errno_to_status( recv_error );\n'
        '        if (recv_error != EWOULDBLOCK) WARN(')
    changed = changed.replace('return sock_errno_to_status( recv_error );',
        'ios_socket_recv_failure( fd, async->unix_flags, recv_error, recv_status );\n'
        '        errno = recv_error;\n'
        '        return recv_status;')
    text = text[:start] + changed + text[end:]
    start = text.index('static NTSTATUS try_recv(')
    end = text.index('\n}',start) + 2
    original = text[start:end]
    finish = '    *size = ret;\n    return status;'
    if original.count(finish) != 1:
        raise ValueError('native receive progress boundary changed')
    changed = original.replace(finish,
        '    if (!async->icmp_over_dgram)\n'
        '        ios_socket_datagram_progress( fd, &hdr, async->unix_flags, ret, status, 0 );\n' + finish)
    text = text[:start] + changed + text[end:]
    text = text.replace(DESTINATION,
        '        if (sock_type == SOCK_DGRAM &&\n'
        '            ios_socket_invalid_datagram_destination( &unix_addr.addr, hdr.msg_namelen ))\n'
        '        {\n'
        '            ios_socket_send_invalid_destination( fd, &hdr, async->unix_flags );\n'
        '            return STATUS_INVALID_ADDRESS;\n'
        '        }\n' + DESTINATION)
    # The request must capture its destination before send_socket can queue
    # it. Keep the pinned producer intact and fail closed on layout changes.
    structure_end = '    struct iovec iov[1];\n};\n\nstruct async_transmit_ioctl'
    if text.count(structure_end) != 1:
        raise ValueError('native send request layout changed')
    text = text.replace(structure_end,
        '    struct iovec iov[1];\n};\n\n#include "' +
        str(header.with_name('socket_send_address.h')) + '"\n\nstruct async_transmit_ioctl')
    begin = text.index('static NTSTATUS sock_ioctl_send(')
    finish = text.index('\n}', begin) + 2
    producer = text[begin:finish]
    allocation = '    async_size = offsetof( struct async_send_ioctl, iov[count] );'
    borrowed = '    async->addr = addr;\n    async->addr_len = addr_len;'
    if producer.count(allocation) != 1 or producer.count(borrowed) != 1:
        raise ValueError('native send destination submission changed')
    producer = producer.replace('    DWORD async_size;',
        '    DWORD async_size;\n    size_t address_size;\n    NTSTATUS capture_status;')
    producer = producer.replace(allocation,
        '    capture_status = ios_socket_send_address_size( fd, addr, addr_len, &address_size );\n'
        '    if (capture_status) return capture_status;\n'
        '    if (count > (UINT32_MAX - offsetof(struct async_send_ioctl, iov[0]) - address_size) /\n'
        '                sizeof(struct iovec)) return STATUS_INVALID_PARAMETER;\n'
        '    async_size = offsetof( struct async_send_ioctl, iov[count] ) + address_size;')
    producer = producer.replace(borrowed,
        '    capture_status = ios_socket_capture_send_destination( async, addr, addr_len, address_size );\n'
        '    if (capture_status)\n'
        '    {\n'
        '        release_fileio( &async->io );\n'
        '        return capture_status;\n'
        '    }')
    text = text[:begin] + producer + text[finish:]
    begin = text.index('static BOOL async_send_proc(')
    finish = text.index('\n}', begin) + 2
    callback = text[begin:finish]
    failure = '            return TRUE;'
    complete = '    *info = async->sent_len;'
    if callback.count(failure) != 1 or callback.count(complete) != 1:
        raise ValueError('native deferred send cleanup boundary changed')
    callback = callback.replace(failure, '            goto complete;')
    callback = callback.replace(complete, 'complete:\n' + complete)
    text = text[:begin] + callback + text[finish:]
    # A short-write continuation copies owned address bytes, not the caller's
    # possibly oversized input length. Preserve that length's interpretation
    # while avoiding an overread of the bounded snapshot (including AF_UNSPEC).
    address_size = '            addr_size = max( 0, async->addr_len );'
    address_copy = '                memcpy( p, async->addr, addr_size );\n                rem_async->addr = (const struct WS_sockaddr *)p;'
    if text.count(address_size) != 1 or text.count(address_copy) != 1:
        raise ValueError('native short-send destination ownership changed')
    text = text.replace(address_size, '            addr_size = ios_socket_send_address_bytes( async->addr );')
    text = text.replace(address_copy,
        '                if (addr_size) memcpy( p, async->addr, addr_size );\n'
        '                rem_async->addr = addr_size ? (const struct WS_sockaddr *)p : NULL;')
    return text.replace(INCLUDE, INCLUDE + '\n#include "' + str(header) + '"')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    args.source.write_text(stage_source(args.source.read_text(),
        ROOT / 'build/ntdll-unix/socket_error_context.h'))


if __name__ == '__main__':
    main()
