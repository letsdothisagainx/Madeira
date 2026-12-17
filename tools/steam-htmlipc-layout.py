#!/usr/bin/env python3
"""Review the static layout of an official AMD64 Steam HTMLIPC core.

Use the existing PE inspection module as the decoder. Nothing here enrolls an
image, executes Valve code or substitutes for its live readiness protocol.
"""
import hashlib
import re
import struct


def _one(items, name):
    if len(items) != 1:
        raise ValueError(f'expected one {name}, got {len(items)}')
    return items[0]


def _extent(image, table):
    """Count a contiguous run of file-backed executable targets, not a preset prefix."""
    start = int(table['vtable_rva'], 16)
    methods = []
    for i in range(96):
        slot = start + 8 * i
        section = image.section_for(slot)
        if not section or section['flags'] & (0x80000000 | 0x20000000):
            raise ValueError('unexpected controller/stream table storage')
        address = struct.unpack('<Q', image.at(slot, 8))[0]
        rva = address - image.base
        target = image.section_for(rva)
        if not target or not (target['flags'] & 0x20000000):
            break
        image.at(rva, 1)
        methods.append(hex(rva))
    else:
        raise ValueError('no bounded end of executable table entries')
    if methods[:len(table['methods'])] != table['methods']:
        raise ValueError('executable entries differ from independently derived RTTI table')
    return dict(rva=hex(start), methods=methods, slots=len(methods),
                first_non_executable_slot=hex(slot),
                following_pointer_section=target['name'] if target else None,
                table_sha256=hashlib.sha256(image.at(start, 8 * len(methods))).hexdigest())


def _direct(row):
    # Only a statically resolved, direct instruction witness qualifies.
    if not row['instruction'].startswith('call '):
        return None
    refs = row['references']
    if len(refs) == 1 and refs[0].get('section') == '.text':
        return int(refs[0]['rva'], 16)
    return None


def _calls(rows):
    result = []
    for i, row in enumerate(rows):
        if not row['instruction'].startswith('call '):
            continue
        result.append(dict(index=i, offset=row['offset'], target=row['instruction'],
                           resolved=[r.get('name', r.get('rva')) for r in row['references']],
                           setup=[x['instruction'] for x in rows[max(0, i-5):i]]))
    return result


def _detail(body):
    rows = body['instructions']
    return dict(rva=body['rva'], instruction_count=len(rows),
                shape_sha256=body['relative_encoding_shape_sha256'],
                code_sha256=body['code_sha256'], indirect_exits=body['indirect_exits'],
                calls=_calls(rows), truncated=len(rows) > 512,
                instructions=[[i['offset'], i['instruction']] for i in rows[:512]])


def inspect_layout(image, inspector, profile):
    """Return a bounded review report using native_profile and the original PE bytes.

    The controller passes its stream pair as the first argument to a constructor
    and a CPU capability check. The handshake publishes its state and calls the
    stream creation child immediately afterwards. Retain the child's own target
    evidence so the stream fields can be checked independently of their parent.
    """
    if image.bits != 64 or image.machine != 0x8664:
        raise ValueError('layout review requires AMD64')
    controller = _extent(image, _one(profile['controller_tables'], 'controller RTTI'))
    stream = _extent(image, _one(profile['stream_tables'], 'stream RTTI'))
    registry = _one(profile['interface_registry_candidates'], 'controller registration')
    if not registry.get('returned_object_rva'):
        raise ValueError('unresolved controller registration')
    known = {}
    for key, table in (('stream', stream), ('controller', controller)):
        known[int(table['rva'], 16)] = key + '-vtable'
        for slot, address in enumerate(table['methods']):
            known.setdefault(int(address, 16), f'{key}-slot-{slot}')
    init = profile['controller_init']
    if not init or init['rva'] != controller['methods'][4]:
        raise ValueError('missing controller Init at slot four')
    out = dict(
        file_sha256=hashlib.sha256(image.data).hexdigest(),
        controller=controller, stream=stream, registry=registry,
        exports={k: hex(v) for k, v in image.exports().items()},
        init=_detail(init), init_children=[], stream_publication_children=[],
        scope='Static review only. Counts contiguous pointers to executable image bytes. '
              'Not a C++ type-size oracle or a proof of runtime initialization.')
    pair = []
    init_rows = init['instructions']
    for i, row in enumerate(init_rows):
        match = re.fullmatch(r'lea rcx, \[(\w+) \+ 0x170\]', row['instruction'])
        if not match:
            continue
        for call in init_rows[i+1:i+4]:
            if call['instruction'].startswith('call '):
                address = _direct(call)
                if address:
                    pair.append(dict(index=i, base_register=match[1], call=hex(address)))
                break
    out['pair_argument_witnesses'] = pair
    # Collect a review record even if future binaries move the pair. Never
    # silently select a new offset or execute an indirect target.
    for child in profile['controller_init_direct_callees']:
        rows = child['instructions']
        item = dict(rva=child['rva'], code_sha256=child['code_sha256'],
                    shape_sha256=child['relative_encoding_shape_sha256'],
                    instruction_count=len(rows), calls=_calls(rows))
        out['init_children'].append(item)
        streams = [ref['name'] for row in rows for ref in row['references']
                   if ref.get('name', '').startswith('stream-slot-')]
        if not streams:
            continue
        item['stream_slots'] = streams
        item['state_writes'] = []
        for i, row in enumerate(rows):
            match = re.fullmatch(r'mov byte ptr \[(\w+) \+ 0x90\], 1', row['instruction'])
            if not match or i+1 == len(rows):
                continue
            item['state_writes'].append(dict(index=i, base_register=match[1],
                context=[r['instruction'] for r in rows[max(0, i-6):i+5]]))
            target = _direct(rows[i+1])
            if target is None:
                continue
            if len(out['stream_publication_children']) >= 4:
                raise ValueError('excess stream publication candidates')
            body = inspector.disassemble_function(image, target, known)
            detail = _detail(body)
            detail['caller'] = child['rva']
            detail['caller_offset'] = rows[i+1]['offset']
            out['stream_publication_children'].append(detail)
    out['review_required'] = not (len(pair) == 2 and len(out['stream_publication_children']) == 1)
    return out
