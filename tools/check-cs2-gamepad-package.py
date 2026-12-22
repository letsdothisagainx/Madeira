#!/usr/bin/env python3
"""Bind the Steam controller route and constrained DXMT producer to one IPA."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import zipfile

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
IMAGE = 'Madeira.debug.dylib'
SCHEMA = 'cs2-gamepad-v1'
POLICY = 'small-hot-v1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def route(data):
    # Swift's private discriminators and argument type abbreviations can change
    # between compiler versions. Resolve actual executable bodies and ARM64 call
    # targets, rather than taking a string anywhere in the image as proof.
    native = runpy.run_path(str(TOOLS / 'check-private-commit-code.py'))
    defined, body = native['native_functions'](data)
    swift = '_$s7Madeira'
    calls = {}

    def require(caller, *targets):
        for name in defined:
            if not name.startswith(swift + caller) or not name.endswith(('F', 'FZ', 'vg', '_')):
                continue
            meta, _ = body(name)
            sites = []
            for tag in targets:
                prefix = tag if tag.startswith('_') else swift + tag
                site = next((s for s in meta['branchSites'] if s['target'].startswith(prefix)), None)
                if not site:
                    break
                callee, _ = body(site['target'])
                sites.append(dict(site, calleeSHA256=callee['codeSHA256'], bytes=callee['bytes']))
            else:
                calls[caller] = dict(symbol=name, callerSHA256=meta['codeSHA256'], calls=sites)
                return
        raise ValueError('missing compiled gamepad route from ' + caller + ' to ' + repr(targets))

    require('12LibraryModelC5begin_', '10PadProfileO10targetsCS2', '12LibraryModelC19applyControllerMode')
    require('12LibraryModelC10padProfile', '10PadProfileO7resolve')
    require('12LibraryModelC19applyControllerMode', '12LibraryModelC17updatePadBindings')
    require('12LibraryModelC17updatePadBindings', '11PadBindingsV5build', '12GamepadInputC16setKeyboardMouse')
    require('11PadBindingsV5build', '11PadBindingsV11cs2Template')
    require('12GamepadInputC18refreshControllers', '16PadKeyboardMouseC10releaseAll', '12GamepadInputC6sample')
    require('12GamepadInputC6sample', '16PadKeyboardMouseC4feed', '16PadKeyboardMouseC14suspendForMenu')
    require('16PadKeyboardMouseC4feed', '16PadKeyboardMouseC3act', '16PadKeyboardMouseC10applyStick',
            '13HardwareInputC12postRelative')
    require('16PadKeyboardMouseC3act', '_winios_post_key', '_winios_pointer')
    return calls


def check(ipa):
    if not __debug__:
        raise RuntimeError('verification requires enabled assertions')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    native = runpy.run_path(str(TOOLS / 'build/native-provenance.py'))
    dxmt = runpy.run_path(str(TOOLS / 'check-dxmt-memory-package.py'))
    inspect = runpy.run_path(str(TOOLS / 'check-dxmt-incomplete-code.py'))['inspect']
    marker = ('priority=' + POLICY).encode()
    proof = {}
    with zipfile.ZipFile(ipa) as archive:
        def read(name):
            path = 'Payload/Madeira.app/' + name
            assert archive.namelist().count(path) == 1, 'missing or ambiguous member ' + path
            return archive.read(path)

        image = read(IMAGE)
        identity = native['check'](ROOT, revision, read('Info.plist'), image)
        calls = route(image)
        assert marker in image
        manifest = json.loads(read(dxmt['MANIFEST']))
        assert manifest['inputs'] == dxmt['recipe_inputs'](ROOT)
        for farm in dxmt['FARMS']:
            path = farm + '/d3d11.dll'
            module = read(path)
            assert marker in module and sha(module) == manifest['binaries'][path]['sha256']
            proof[path] = inspect(module, names=['13DynamicBuffer20smallHotCreditLockedE'],
                                  caller_tags=('13DynamicBuffer17updateLeaseLockedE',), policy=POLICY)
    digest = hashlib.sha256()
    with ipa.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return dict(schema=SCHEMA, source=revision, image=IMAGE, imageSHA256=sha(image),
                nativeUUID=identity['nativeImageUUID'], route=calls, proof=proof,
                ipaSHA256=digest.hexdigest(), ipaBytes=ipa.stat().st_size)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ipa', required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    result = check(args.ipa)
    report = (json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if args.report:
        args.report.write_bytes(report)
    summary = {key: value for key, value in result.items() if key not in ('route', 'proof')}
    print('PASS ' + SCHEMA + ' ' + json.dumps(dict(summary, proofSHA256=sha(report)),
                                              sort_keys=True, separators=(',', ':')))
