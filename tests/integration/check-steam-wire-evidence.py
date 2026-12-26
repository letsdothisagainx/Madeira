#!/usr/bin/env python3
"""Reject individual witness, image and table mutations in a real ABI report."""
import sys
import pathlib, json, runpy, copy
root=pathlib.Path(__file__).resolve().parents[2]
m=runpy.run_path(str(root/'tools/inspect-steam-browser-update.py'))
r=json.loads(pathlib.Path(sys.argv[1]).read_bytes())
p=m['checked_pins'](r['manifest']['version'])
src=(root/'build/htmlipc/runtime/proven_map.cpp').read_text()
def gate(report,source=src):
 return m['check_december'](report,p,source)
print(gate(r))
def reject(label,report,source=src):
 try:gate(report,source)
 except ValueError as ex:print('PASS',label,ex)
 else:raise ValueError('missed '+label)
for version in m['REVIEWS']:
    if version == r['manifest']['version']:continue
    # Same-length cores cannot borrow another update's signed identity.
    other=m['checked_pins'](version)
    mixed=copy.deepcopy(r)
    mixed['current_components'][m['CORE']]=other['components'][m['CORE']]
    reject('same-size cross-profile swap',mixed)
for label,keys in [
 ('splash',['wire_sender_evidence','current_helper','review_only_controls','CMsgSplashWindow','cases','67',0,1]),
 ('manifest',['manifest','version']),
 ('core',['current_components',m['CORE'],'sha256']),
 ('helper',['current_components',m['HELPER'],'bytes']),
 ('table',['layout_review','current','controller','slots']),
 ('init',['native_profiles','current','controller_init','rva']),
 ('stream',['native_profiles','old','stream_complete_methods',5,'code_sha256']),
 ('handshake',['layout_review','current','stream_publication_children',0,'shape_sha256']),
 ('schema',['embedded_protobuf_comparison','current_files','htmlmessages.proto','sha256']),
 ('field',['helper_embedded_protobuf_comparison','changed_fields','CMsgSetSharedPaintBuffers','current','field',0,'number']),
 ('sender',['wire_sender_evidence','current_helper','bindings','93','call','bytes']),
 ('untyped',['wire_sender_evidence','old_helper','review_only_constants','CMsgStartRequestResponse',2,0]),
 ('response',['wire_sender_evidence','current_helper','review_only_constants','CMsgStartRequestResponse',2,0]),
 ('switch',['helper_wire_receiver_evidence','old','receiver_switches',0,'table_bytes_sha256'])]:
    d=copy.deepcopy(r); a=d
    for k in keys[:-1]:a=a[k]
    a[keys[-1]]='0'
    reject(label,d)
reject('old map',r,src.replace('{1,113,', '{1,512,',1))
reject('typed map',r,src.replace('{93,69,', '{551,69,'))
reject('untyped map',r,src.replace('{141,91,','{555,91,'))
reject('codec',r,src.replace('{93,69,MessageKind::OpaqueCommon','{93,69,MessageKind::BrowserCreate'))
reject('mapdup',r,src.replace('{93,69,', '{94,69,'))
