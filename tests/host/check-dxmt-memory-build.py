#!/usr/bin/env python3
"""Exercise actual DXMT source staging/restore and the fail-closed build gates.

No fixture in this test claims GPU execution, map loading or a memory reduction.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('dxmt_memory_transaction', ROOT / 'tools/build/stage-dxmt-memory-compat.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
spec = importlib.util.spec_from_file_location('dxmt_memory_package', ROOT / 'tools/check-dxmt-memory-package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)

# Bind the package gate to the real native producer. Generating every fixture
# from NATIVE_MARKERS alone cannot detect a stale marker expectation there.
private_source = (ROOT / 'build/dxmt-ios/private_commit_native.h').read_text()
private_policy = re.search(r'md_private_commit_policy\[\]="([^"]+)"', private_source).group(1).encode()
assert private_policy in package.NATIVE_MARKERS, 'package gate differs from compiled private producer'


def run(repo, operation, state):
    return subprocess.run(['python3', str(repo / 'tools/build/stage-dxmt-memory-compat.py'),
                           operation, str(state), '--root', str(repo)], capture_output=True, text=True)


with tempfile.TemporaryDirectory(prefix='madeira-dxmt-transaction-') as directory:
    repo = Path(directory) / 'repo'
    inputs = [*('src/dxmt/' + name for name in stage.UPLOAD), *stage.DYNAMIC, *stage.CENSUS, *stage.PERF, *stage.COMMAND_STATE, *stage.SCHEDULER, *stage.SHADER_SINGLEFLIGHT, *stage.TEXTURE_ACCOUNTING, *stage.TEXTURE_ADMISSION, 'src/d3d11/d3d11_device.cpp']
    original = {}
    for name in inputs:
        path = repo / 'dxmt' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / 'dxmt' / name).read_bytes()
        path.write_bytes(data)
        original[name] = data
    scripts = ['stage-dxmt-memory-compat.py', 'stage-dxmt-upload-memory.py', 'stage-dxmt-dynamic-memory.py',
               'stage-dxmt-initializer-failure.py', 'stage-dxmt-census-heap.py', 'stage-dxmt-perf-heap.py', 'stage-dxmt-command-state.py', 'stage-dxmt-task-wake.py', 'stage-dxmt-shader-singleflight.py',
               'stage-dxmt-texture-accounting.py', 'stage-dxmt-texture-admission.py', 'stage-dxmt-upload-window.py']
    for name in scripts:
        path = repo / 'tools/build' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'tools/build' / name, path)
    header = repo / 'build/dxmt-ios/memory_pressure.hpp'
    header.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / 'build/dxmt-ios/memory_pressure.hpp', header)
    shutil.copyfile(ROOT / 'build/dxmt-ios/shader_bytecode.hpp', header.with_name('shader_bytecode.hpp'))
    unrelated = repo / 'dxmt/unrelated-source.cpp'
    unrelated.write_bytes(b'preserve this unrelated file\n')
    state = Path(directory) / 'state'
    result = run(repo, 'apply', state)
    assert result.returncode == 0, result.stdout + result.stderr
    metadata = json.loads((state / 'state.json').read_text())
    assert len(metadata['records']) == 24 and metadata['applied']
    for name, record in metadata['records'].items():
        assert hashlib.sha256((repo / 'dxmt' / name).read_bytes()).hexdigest() == record['staged']
    # Both PE and native compiler commands compile beside these exact headers.
    assert 'TrimCompletedForQueue' in (repo / 'dxmt/src/dxmt/dxmt_dynamic.hpp').read_text()
    assert '[upload-memory-v1]' in (repo / 'dxmt/src/dxmt/dxmt_resource_initializer.cpp').read_text()
    assert '[cpu-encode-memory-v1]' in (repo / 'dxmt/src/dxmt/dxmt_context.cpp').read_text()
    assert '[transient-reuse-v2]' in (repo / 'dxmt/src/dxmt/dxmt_command_queue.hpp').read_text()
    assert '[cpu-command-cache-v1]' in (repo / 'dxmt/src/dxmt/dxmt_command_queue.cpp').read_text()
    assert '[cpu-command-vm-v1]' in (repo / 'dxmt/src/dxmt/dxmt_ring_bump_allocator.hpp').read_text()
    assert '[texture-bounded-upload-v1]' in (repo / 'dxmt/src/dxmt/dxmt_resource_initializer.cpp').read_text()
    assert '[shader-bytecode-v1]' in (repo / 'dxmt/src/d3d11/d3d11_pipeline_cache.cpp').read_text()
    assert (repo / 'dxmt' / stage.SHADER_BYTECODE_HEADER).read_bytes() == (ROOT / 'build/dxmt-ios/shader_bytecode.hpp').read_bytes()
    assert 'MemoryPressureController cpu_pressure_controller_;' in (repo / 'dxmt/src/dxmt/dxmt_context.hpp').read_text()
    assert '[dynamic-memory-pressure-v1]' in (repo / 'dxmt/src/dxmt/dxmt_dynamic.cpp').read_text()
    assert 'memCensusState().dynamic' in (repo / 'dxmt/src/dxmt/dxmt_dynamic.cpp').read_text()
    assert 'perfCounters().draws' in (repo / 'dxmt/src/d3d11/d3d11_context_impl.cpp').read_text()
    assert 'if (metadata_changed)' in (repo / 'dxmt/src/d3d11/d3d11_context_impl.cpp').read_text()
    assert 'release-hud-elision-v1' in (repo / 'dxmt/src/d3d11/d3d11_swapchain.cpp').read_text()
    result = run(repo, 'restore', state)
    assert result.returncode == 0, result.stdout + result.stderr
    for name, data in original.items():
        assert (repo / 'dxmt' / name).read_bytes() == data
    assert not (repo / 'dxmt' / stage.HEADER).exists()
    assert not (repo / 'dxmt' / stage.SHADER_BYTECODE_HEADER).exists()
    assert unrelated.read_bytes() == b'preserve this unrelated file\n'
    assert run(repo, 'restore', state).returncode == 0, 'restore must be idempotent'
    print('PASS actual production DXMT source staging composes all 24 owned files; restores byte-exact originals/new-header absence, preserves unrelated files and permits repeated cleanup')

    # Emulate interruption halfway through application, before applied=true.
    half = Path(directory) / 'half'
    result = run(repo, 'prepare', half)
    assert result.returncode == 0, result.stdout + result.stderr
    metadata = json.loads((half / 'state.json').read_text())
    for name in list(metadata['records'])[:5]:
        (repo / 'dxmt' / name).write_bytes((half / 'replacement' / name).read_bytes())
    assert run(repo, 'restore', half).returncode == 0
    assert all((repo / 'dxmt' / name).read_bytes() == data for name, data in original.items())
    print('PASS interrupted/partial apply cleanup restores the real production source inputs')

    changed = Path(directory) / 'changed'
    assert run(repo, 'apply', changed).returncode == 0
    edited = repo / 'dxmt/src/dxmt/dxmt_dynamic.hpp'
    edited.write_bytes(edited.read_bytes() + b'\n// unrelated simultaneous developer edit\n')
    result = run(repo, 'restore', changed)
    assert result.returncode != 0 and 'source changed during build' in result.stderr
    assert b'unrelated simultaneous developer edit' in edited.read_bytes()
    # Test owns that edit and can remove it; the production restorer may not.
    edited.write_bytes((changed / 'replacement/src/dxmt/dxmt_dynamic.hpp').read_bytes())
    assert run(repo, 'restore', changed).returncode == 0
    print('PASS concurrent unrelated source changes fail closed rather than being silently discarded')

    native = Path(directory) / 'native.a'
    native.write_bytes(b'archive fixture' + b'\0'.join(package.NATIVE_MARKERS))
    package.markers(native, package.NATIVE_MARKERS)
    for lane in (private_policy, b'[texture-live-budget-v2]', b'[transient-reuse-v2]', b'[cpu-command-cache-v1]', b'[cpu-command-vm-v1]', b'feedback=post-release-batch-v1', b'credit=constrained-fifo-v1', b'metadata=inline-rename-v1', b'texture-reclaim=retirement-epoch-v1', b'incomplete=bounded-owner-retry-v1', b'[incomplete-reclaim-v1]'):
        assert lane in package.NATIVE_MARKERS
        native.write_bytes(b'archive fixture' + b'\0'.join(marker for marker in package.NATIVE_MARKERS if marker != lane))
        try:
            package.markers(native, package.NATIVE_MARKERS)
        except AssertionError as error:
            assert lane.decode() in str(error), error
        else:
            raise AssertionError('old native memory producer passed compiled marker gate: ' + lane.decode())
    print('PASS native budget with every previous capability but no compiled completion lane is rejected')
    native.write_bytes(b'old private producer' + b'\0'.join(
        b'private-lifetime-receipts-v1' if marker == private_policy else marker
        for marker in package.NATIVE_MARKERS))
    try:
        package.markers(native, package.NATIVE_MARKERS)
    except AssertionError as error:
        assert private_policy.decode() in str(error), error
    else:
        raise AssertionError('old unmaterialized private producer passed current package gate')
    print('PASS package marker matches actual private producer and rejects the previous private policy')
    # D3D11's cache is compiled in PE, not the native D3D9 frontend. Reject
    # stale actual D3D11 policy while keeping all existing native requirements.
    native_recipe=(ROOT/'build/dxmt-ios/build.sh').read_text()
    assert 'd3d11_pipeline_cache.cpp' not in native_recipe
    for lane in package.SHADER_BYTECODE_MARKERS:
        assert lane in package.PE_MARKERS and lane not in package.NATIVE_MARKERS
        old_pe=Path(directory)/'old-d3d11.dll'
        old_pe.write_bytes(b'bounded marker fixture'+b'\0'.join(m for m in package.PE_MARKERS if m!=lane))
        try:
            package.markers(old_pe,package.PE_MARKERS)
        except AssertionError as error:
            assert lane.decode() in str(error)
        else:
            raise AssertionError('old D3D11 producer passed policy gate')
    print('PASS actual component scope: shader bytecode policy mandatory in all D3D11 PE images, native D3D9 keeps its unchanged contracts')
    credit=b'credit=constrained-fifo-v1'
    assert credit in package.PE_MARKERS and credit in package.NATIVE_MARKERS
    old_pe.write_bytes(b'old cffab271-style payload'+b'\0'.join(m for m in package.PE_MARKERS if m!=credit))
    try: package.markers(old_pe,package.PE_MARKERS)
    except AssertionError as error: assert credit.decode() in str(error)
    else: raise AssertionError('old DXMT constrained-credit implementation passed')
    print('PASS stale constrained-credit PE/native implementations rejected independently of unchanged component hashes')

    native.write_bytes(b'old native archive without the process-budget producer')
    try:
        package.markers(native, package.NATIVE_MARKERS)
    except AssertionError:
        pass
    else:
        raise AssertionError('stale native DXMT image passed marker gate')
    print('PASS compiled native marker gate rejects the old native implementation; fixture supplies no Metal execution result')


# The existing shader-header builder intentionally changes one tracked Metal
# source for Xcode 27. Attribute only its exact known bytes, never a wildcard.
with tempfile.TemporaryDirectory(prefix='madeira-dxmt-shader-proof-') as directory:
    repo = Path(directory)
    shader = repo / 'dxmt' / package.SHADER
    shader.parent.mkdir(parents=True)
    original, canonical = package.shader_bytes(ROOT)
    shader.write_bytes(original)
    unrelated = repo / 'dxmt/unrelated.cpp'
    unrelated.write_text('original tracked source\n')
    recipe = repo / 'tools/build/build-shader-headers.sh'
    recipe.parent.mkdir(parents=True)
    recipe.write_bytes((ROOT / 'tools/build/build-shader-headers.sh').read_bytes())
    subprocess.run(['git', 'init', '-q', str(repo / 'dxmt')], check=True)
    subprocess.run(['git', '-C', str(repo / 'dxmt'), 'add', package.SHADER, 'unrelated.cpp'], check=True)
    subprocess.run(['git', '-C', str(repo / 'dxmt'), '-c', 'user.name=DXMT build fixture',
                    '-c', 'user.email=fixture@invalid', '-c', 'core.hooksPath=/dev/null',
                    'commit', '-qm', 'Pinned shader fixture'], check=True)
    pristine_proof = package.compiled_shader_inputs(repo)
    try:
        package.check_source_tree(repo)
    except AssertionError:
        pass
    else:
        raise AssertionError('build preflight must require the shader bytes actually compiled by the existing builder')
    shader.write_bytes(canonical)
    package.check_source_tree(repo)
    assert package.compiled_shader_inputs(repo, writing=True) == pristine_proof
    shader.write_bytes(canonical + b'\n// unowned source change\n')
    try:
        package.check_source_tree(repo)
    except AssertionError:
        pass
    else:
        raise AssertionError('unattributed shader modification accepted')
    shader.write_bytes(canonical)
    unrelated.write_text('unrecorded tracked source change\n')
    try:
        package.check_source_tree(repo)
    except AssertionError:
        pass
    else:
        raise AssertionError('unrelated source change accepted')
    print('PASS actual build guard accepts only the exact pre-existing Metal atomic patch; modified shader/other tracked files fail; pristine post-IPA checkout derives identical compiled-source provenance')

entry = (ROOT / 'tools/build-ipa.sh').read_text()
recipe = (ROOT / 'tools/build/build-dxmt-memory-compat.sh').read_text()
assert '"$ROOT/tools/build/build-dxmt-memory-compat.sh"' in entry
assert recipe.index('memory-compat.py" apply') < recipe.index('for farm in aarch64-windows arm64ec-windows i386-windows; do')
assert recipe.index('memory-compat.py" restore "$STATE"\npython3') > recipe.index('"$ROOT/tools/build/build-dxmt-ios.sh"')
for target in ('src/d3d11/d3d11.dll.postproc', 'src/dxgi/dxgi.dll.postproc',
               'src/d3d10/d3d10core.dll.postproc', 'src/winemetal/winemetal.dll.postproc'):
    assert target in recipe
native_recipe = (ROOT / 'build/dxmt-ios/build.sh').read_text()
assert 'stage-dxmt-memory-pressure.py' in native_recipe and 'compile_objc "$BUILD_DIR/staged/winemetal_memory.c" winemetal_unix' in native_recipe
print('PASS actual IPA entry point invokes native + real PE builds for all three farms, retains builtin/hybrid postprocessing and compiles the native measured-budget producer')
