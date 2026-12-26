#!/usr/bin/env python3
"""Check selective invalidation against the workflow's actual cache recipes."""
from pathlib import Path
from itertools import combinations
import fnmatch
import hashlib
import json
import re

root = Path(__file__).resolve().parents[2]
workflow = (root / '.github/workflows/build.yml').read_text()
assert 'restore-keys:' not in workflow, 'cache reuse must use exact input keys'
parts = re.split(r'^  ([a-z0-9_-]+):\n', workflow.split('jobs:\n', 1)[1], flags=re.M)
jobs = dict(zip(parts[1::2], parts[2::2]))
cache_lines = {name: re.findall(r'^          key: (.+)$', block, re.M) for name, block in jobs.items()}
recipes = {name: re.search(r'run: echo "key=([^"\n]+)"', jobs[name])[1] for name in ['fex', 'i386']}
templates = {name: cache_lines[name][0] for name in ['llvm', 'fex', 'i386']}
for name, marker in [('mingw', 'mingw-'), ('gnutls', '-gnutls-'), ('ffmpeg', '-ffmpeg-'),
                     ('freetype', '-freetype-'), ('rppairing', '-rppairing-'),
                     ('wine-host', '-wine-host-'), ('fex-pe', '-fex-pe-'), ('dxmt', '-dxmt-ios-')]:
    matches = [line for line in cache_lines['app'] if marker in line.split('${{ hashFiles', 1)[0]]
    assert len(matches) == 1, (name, matches)
    templates[name] = matches[0]
assert templates['mingw'] in cache_lines['i386'], 'both MinGW consumers must use the same cache'

# Expected dependency edges are independent of the workflow expressions.
cases = {
    'app': ('app/Madeira/Main.swift', {'ipa'}),
    # Native Unix is rebuilt in each app job; only complete IPA reuse owns it.
    'native-provenance-generator': ('tools/build/native-provenance.py', {'ipa'}),
    'native-provenance-parser': ('build/native_build_provenance.h', {'ipa'}),
    'self-suspend-client': ('build/ntdll-unix/thread_ios.c', {'ipa'}),
    'cross-page-store-history': ('build/ntdll-unix/stuck_store_history.h', {'ipa'}),
    'scoped-recovery-phases': ('build/ntdll-unix/store_recovery_phases.h', {'ipa'}),
    'cross-page-checked-writes': ('build/ntdll-unix/signal_arm64_ios.c', {'ipa'}),
    'self-suspend-protocol': ('build/ntdll-unix/self_suspend_protocol.h', {'ipa'}),
    'self-suspend-trace': ('build/ntdll-unix/self_suspend_trace.h', {'ipa'}),
    'self-suspend-producer': ('build/wineserver/mach_ios.c', {'ipa'}),
    'self-suspend-stage': ('build/wineserver/stage-self-suspend.py', {'ipa'}),
    'self-suspend-package': ('tools/check-self-suspend-package.py', {'ipa'}),
    'apple-cpu-topology-stage': ('tools/build/stage-apple-cpu-topology.py', {'ipa'}),
    'apple-cpu-topology-build': ('build/ntdll-unix/build.sh', {'ipa'}),
    'apple-cpu-topology-package': ('tools/check-apple-cpu-topology-package.py', {'ipa'}),
    'native-srw-wake-stage': ('tools/build/stage-native-srw-wake.py', {'ipa'}),
    'native-srw-code-proof': ('tools/check-native-srw-code.py', {'ipa'}),
    'loader-cleanup-stage': ('tools/build/stage-loader-thread-cleanup.py', {'ipa'}),
    'loader-cleanup-abi': ('build/ntdll-unix/loader_progress_abi.h', {'ipa'}),
    'loader-watch': ('build/ntdll-unix/loader_watch.h', {'ipa'}),
    'loader-wow-module': ('build/ntdll-unix/loader_wow_module.h', {'ipa'}),
    'process-socket-lifetime': ('build/ntdll-unix/process_socket_registry.h', {'ipa'}),
    'address-wait-bridge': ('tools/build/stage-address-wait-bridge.py', {'ipa'}),
    'address-wait-native': ('build/ntdll-unix/address_wait_native.h', {'ipa'}),
    'address-wait-wire': ('build/ntdll-unix/address_wait_abi.h', {'ipa'}),
    'process-image-path': ('build/ntdll-unix/process_image_path.h', {'ipa'}),
    'process-machine-policy': ('build/ntdll-unix/process_machine_policy.h', {'ipa'}),
    'registration-wire': ('build/ntdll-unix/registration_observation.h', {'ipa'}),
    'registration-observer-stage': ('tools/build/stage-registration-evidence.py', {'ipa'}),
    'loader-wow-bridge-stage': ('tools/build/stage-loader-wow64.py', {'ipa'}),
    'loader-native-alert-stage': ('tools/build/stage-loader-wait-native.py', {'ipa'}),
    'loader-compiled-package': ('tools/check-loader-cleanup-package.py', {'ipa'}),
    'native-counter-source-stage': ('tools/build/stage-native-counter-writes.py', {'ipa'}),
    'wait-address-lifetime-stage': ('tools/build/stage-wait-address-lifetime.py', {'ipa'}),
    'wait-address-package': ('tools/check-wait-address-package.py', {'ipa'}),
    'wait-address-i386-rebuild': ('tools/build/build-wow64-io.sh', {'ipa'}),
    'cs2-texture-child-environment': ('build/ntdll-unix/process_ios.c', {'ipa'}),
    'native-lfh-size-stage': ('tools/build/stage-native-lfh-size.py', {'ipa'}),
    'native-lfh-size-proof': ('tools/check-native-lfh-size-code.py', {'ipa'}),
    'native-fastsync-deadline': ('tools/build/stage-fastsync-timeout.py', {'ipa'}),
    'native-srw-build': ('build/wine-pe/build-ntdll.sh', {'wine-host', 'ipa'}),
    # The private ABI is compiled into the staged PE producer as well as Unix.
    'native-code-buffer-abi': ('build/ntdll-unix/fex_code_buffer_abi.h', {'fex-pe', 'ipa'}),
    'native-code-guard-registry': ('build/ntdll-unix/fex_code_guards.h', {'ipa'}),
    'fex': ('pin:FEX', {'fex', 'fex-pe', 'ipa'}),
    'fex-code-buffer-producer': ('build/fex-compat/code-buffer-guard.patch', {'fex-pe', 'ipa'}),
    'cs2-pair-order': ('build/fex-compat/cs2-pair-order.patch', {'fex-pe', 'ipa'}),
    'cs2-pair-package': ('tools/check-fex-pair-order-package.py', {'fex-pe', 'ipa'}),
    'cs2-tso-profile': ('build/fex-compat/cs2-tso-profile.patch', {'fex-pe', 'ipa'}),
    'fex-code-sweep-retry': ('build/fex-compat/code-sweep-retry.patch', {'fex-pe', 'ipa'}),
    'fex-owner-backoff': ('build/fex-compat/owner_allocator_backoff.h', {'fex-pe', 'ipa'}),
    'fex-shufps-broadcast': ('build/fex-compat/shufps-broadcast.patch', {'fex-pe', 'ipa'}),
    'fex-pe-recipe': ('tools/build/build-fex-pe-compat.sh', {'fex-pe', 'ipa'}),
    'wine': ('pin:wine', {'wine-host', 'i386', 'dxmt', 'ipa'}),
    'dxmt': ('pin:dxmt', {'i386', 'dxmt', 'ipa'}),
    'llvm': ('tools/build/build-llvm-ios.sh', {'llvm', 'dxmt', 'ipa'}),
    'mingw': ('tools/build/setup-llvm-mingw.sh', {'mingw', 'wine-host', 'fex-pe', 'i386', 'ipa'}),
    'crypto': ('build/gnutls-ios/build.sh', {'gnutls', 'ipa'}),
    'media': ('build/ffmpeg/src/ffmpeg-7.1.1.tar.xz', {'ffmpeg', 'ipa'}),
    'fonts': ('build/freetype-ios/build.sh', {'freetype', 'ipa'}),
    'rust': ('build/rppairing-ios/src/lib.rs', {'rppairing', 'ipa'}),
    'shaders': ('tools/build/build-shader-headers.sh', {'i386', 'dxmt', 'ipa'}),
    'converter': ('madeira-d3d12/src/unix/madeira_ir_unix.mm', {'dxmt', 'ipa'}),
    'graphics-diagnostics': ('build/dxmt-ios/graphics_diagnostics.h', {'dxmt', 'ipa'}),
    'graphics-diagnostics-stage': ('tools/build/stage-dxmt-diagnostics.py', {'dxmt', 'ipa'}),
    'metal-lifecycle': ('build/dxmt-ios/metal_lifecycle.h', {'dxmt', 'ipa'}),
    'metal-submission-gate': ('build/dxmt-ios/metal_submission_gate.h', {'dxmt', 'ipa'}),
    'metal-lifecycle-stage': ('tools/build/stage-dxmt-lifecycle.py', {'dxmt', 'ipa'}),
    'dxmt-pressure-budget': ('build/dxmt-ios/memory_pressure.hpp', {'dxmt', 'ipa'}),
    'dxmt-small-buffers': ('build/dxmt-ios/small_buffer_heap.h', {'dxmt','ipa'}),
    'dxmt-small-buffer-stage': ('tools/build/stage-dxmt-small-buffers.py', {'dxmt','ipa'}),
    'dxmt-incomplete-code-proof': ('tools/check-dxmt-incomplete-code.py', {'dxmt','ipa'}),
    'dxmt-upload-code-proof': ('tools/check-dxmt-upload-code.py', {'dxmt','ipa'}),
    'dxmt-small-buffer-proof': ('tools/check-small-buffer-code.py', {'dxmt','ipa'}),
    'dxmt-pressure-native': ('build/dxmt-ios/memory_pressure_native.h', {'dxmt', 'ipa'}),
    'dxmt-heap-relief-native': ('build/dxmt-ios/native_heap_relief.h', {'dxmt', 'ipa'}),
    'dxmt-growth-event-native': ('build/dxmt-ios/resource_growth_event_native.h', {'dxmt', 'ipa'}),
    'dxmt-initializer-failure': ('tools/build/stage-dxmt-initializer-failure.py', {'dxmt', 'ipa'}),
    'dxmt-upload-window': ('tools/build/stage-dxmt-upload-window.py', {'dxmt', 'ipa'}),
    'dxmt-upload-retirement': ('tools/build/stage-dxmt-upload-memory.py', {'dxmt', 'ipa'}),
    'dxmt-dynamic-retirement': ('tools/build/stage-dxmt-dynamic-memory.py', {'dxmt', 'ipa'}),
    'dxmt-pressure-producer': ('tools/build/stage-dxmt-memory-pressure.py', {'dxmt', 'ipa'}),
    'dxmt-memory-transaction': ('tools/build/stage-dxmt-memory-compat.py', {'dxmt', 'ipa'}),
    'dxmt-census-heap': ('tools/build/stage-dxmt-census-heap.py', {'dxmt', 'ipa'}),
    'dxmt-perf-heap': ('tools/build/stage-dxmt-perf-heap.py', {'dxmt', 'ipa'}),
    'dxmt-command-state': ('tools/build/stage-dxmt-command-state.py', {'dxmt', 'ipa'}),
    'dxmt-native-batch': ('tools/build/stage-dxmt-native-batch.py', {'dxmt', 'ipa'}),
    'dxmt-task-wake': ('tools/build/stage-dxmt-task-wake.py', {'dxmt', 'ipa'}),
    'dxmt-shader-singleflight': ('tools/build/stage-dxmt-shader-singleflight.py', {'dxmt', 'ipa'}),
    'dxmt-shader-bytecode': ('build/dxmt-ios/shader_bytecode.hpp', {'dxmt', 'ipa'}),
    'dxmt-texture-accounting': ('tools/build/stage-dxmt-texture-accounting.py', {'dxmt', 'ipa'}),
    'dxmt-texture-admission': ('tools/build/stage-dxmt-texture-admission.py', {'dxmt', 'ipa'}),
    'dxmt-native-descriptor-owner': ('tools/build/stage-dxmt-descriptor-lifetime.py', {'dxmt', 'ipa'}),
    'native-texture-credit-retire': ('build/ntdll-unix/server_ios.c', {'ipa'}),
    'dxmt-memory-build': ('tools/build/build-dxmt-memory-compat.sh', {'dxmt', 'ipa'}),
    'dxmt-memory-package': ('tools/check-dxmt-memory-package.py', {'dxmt', 'ipa'}),
    # Native win32u is rebuilt in every app job; no component cache owns it.
    'window-geometry-stage': ('tools/build/stage-window-geometry.py', {'ipa'}),
    'window-geometry-header': ('build/win32u-unix/window_geometry.h', {'ipa'}),
    'window-geometry-build': ('build/win32u-unix/build.sh', {'ipa'}),
    'ios-network-package': ('tools/check-ios-network-package.py', {'ipa'}),
    'ios-recv-errors': ('tools/build/stage-ios-socket-errors.py', {'ipa'}),
    'ios-socket-control': ('tools/build/stage-ios-socket-control.py', {'ipa'}),
    'ios-route-provider': ('tools/build/stage-ios-route-table.py', {'ipa'}),
    'ios-route-wrapper': ('build/ntdll-unix/nsi_ip_ios.c', {'ipa'}),
    'ios-socket-context': ('build/ntdll-unix/socket_error_context.h', {'ipa'}),
    'ios-socket-send-destination': ('build/ntdll-unix/socket_send_address.h', {'ipa'}),
    'ios-socket-send-code': ('tools/check-socket-destination-code.py', {'ipa'}),
    'ios-swap-decommit': ('build/ntdll-unix/virtual_ios.c', {'ipa'}),
    'ios-read-observer-owner': ('build/ntdll-unix/js_read_trace.h', {'ipa'}),
    'ios-pread-observer': ('build/ntdll-unix/pread_observation.h', {'ipa'}),
    'ios-scatter-short-read': ('tools/build/stage-ntdll-scatter-read.py', {'ipa'}),
    'htmlipc-wire-map': ('build/htmlipc/runtime/proven_map.cpp', {'ipa'}),
    'htmlipc-wire-selection': ('build/htmlipc/runtime/runtime_provider.cpp', {'ipa'}),
    'htmlipc-swift-profiles': ('app/Madeira/SteamBrowserRuntime.swift', {'ipa'}),
    'htmlipc-core-profiles': ('build/htmlipc/stream-install/installer.cpp', {'ipa'}),
    'htmlipc-core-profile-provenance': ('build/htmlipc/source-provenance.json', {'ipa'}),
    'htmlipc-core-profile-package': ('tools/check-htmlipc-image.py', {'ipa'}),
    'cs2-window-allowlist': ('build/ntdll-unix/cs2_observation.h', {'ipa'}),
    'cs2-exact-stall-scope': ('build/ntdll-unix/cs2_stall_watch.h', {'ipa'}),
    'cs2-churn-backing': ('build/ntdll-unix/cs2_churn_backing.h', {'ipa'}),
    'churn-backfill-code': ('tools/check-churn-backfill-code.py', {'ipa'}),
    'wow-common-child-header': ('build/ntdll-unix/ios_wow.h', {'ipa'}),
    'fex-lookup-package': ('tools/check-fex-lookup-package.py', {'fex-pe', 'ipa'}),
    'wow-callback-return': ('build/fex-compat/wow-callback-return.patch', {'fex-pe', 'ipa'}),
    'fex-lookup-policy': ('build/fex-compat/lookup-demand-zero.patch', {'fex-pe', 'ipa'}),
    'fex-callret-package': ('tools/check-fex-callret-package.py', {'fex-pe', 'ipa'}),
    'fex-callret-zero': ('build/fex-compat/callret-demand-zero.patch', {'fex-pe', 'ipa'}),
    'fex-pressure-reuse': ('build/fex-compat/pressure-reuse.patch', {'fex-pe', 'ipa'}),
    'fex-scratch-overlay': ('build/fex-compat/scratch-pressure.patch', {'fex-pe', 'ipa'}),
    'fex-scratch-budget': ('tools/build/stage-fex-scratch-budget.py', {'ipa'}),
    'fex-alias-overlay': ('build/fex-compat/alias-registration.patch', {'fex-pe', 'ipa'}),
    'fex-alias-abi': ('build/ntdll-unix/fex_alias_contract.h', {'ipa'}),
    'cs2-exact-stall-native': ('build/ntdll-unix/cs2_stall_watch_native.h', {'ipa'}),
    'system-programs': ('build/wine-pe/build-system-programs.sh', {'wine-host', 'ipa'}),
    'process-lookup-stage': ('tools/build/stage-process-lookup.py', {'wine-host', 'ipa'}),
    'system-program-package': ('tools/check-system-programs.py', {'wine-host', 'dxmt', 'ipa'}),
    'trust-build': ('build/wine-pe/build-trust-diagnostics.sh', {'wine-host', 'ipa'}),
    'trust-observer': ('build/wine-pe/trust_diagnostics.h', {'wine-host', 'ipa'}),
    'trust-stage': ('tools/build/stage-trust-diagnostics.py', {'wine-host', 'ipa'}),
    'trust-package': ('tools/check-trust-diagnostics-package.py', {'wine-host', 'ipa'}),
    'security-build': ('build/wine-pe/build-security-compat.sh', {'wine-host', 'ipa'}),
    'authattrs-patch': ('build/wine-pe/crypt32-authattrs-order.patch', {'wine-host', 'ipa'}),
    'authattrs-stage': ('tools/build/stage-crypt32-authattrs.py', {'wine-host', 'ipa'}),
    'mapped-filename-patch': ('build/wine-pe/mapped-filename-contract.patch', {'wine-host', 'ipa'}),
    'mapped-filename-stage': ('tools/build/stage-mapped-filename-contract.py', {'wine-host', 'ipa'}),
    'security-package': ('tools/check-security-compat-package.py', {'wine-host', 'ipa'}),
    'registry-security-build': ('build/wine-pe/build-registry-security.sh', {'wine-host', 'ipa'}),
    'registry-security-patch': ('build/wine-pe/registry-security-views.patch', {'wine-host', 'ipa'}),
    'registry-security-provenance': ('build/wine-pe/registry-security-views.json', {'wine-host', 'ipa'}),
    'registry-security-stage': ('tools/build/stage-registry-security-views.py', {'wine-host', 'ipa'}),
    'registry-security-package': ('tools/check-registry-security-package.py', {'wine-host', 'ipa'}),
    'crypto-source': ('build/gnutls-ios/src/gnutls-3.8.9.tar.xz', {'gnutls', 'ipa'}),
    'font-wrapper': ('tools/build/build-freetype-ios.sh', {'freetype', 'ipa'}),
    'rust-lock': ('build/rppairing-ios/Cargo.lock', {'rppairing', 'ipa'}),
    'rust-notices': ('build/rppairing-ios/notices.py', {'rppairing', 'ipa'}),
    'rust-build': ('build/rppairing-ios/build.rs', {'rppairing', 'ipa'}),
    'cargo-config': ('.cargo/config.toml', {'rppairing', 'ipa'}),
    'rust-toolchain': ('rust-toolchain.toml', {'rppairing', 'ipa'}),
    'fex-inner-recipe': ('build/fex-ios/build.sh', {'fex', 'ipa'}),
    'docs': ('BUILDING.md', {'ipa'}),
    'swap-bank-code': ('tools/check-swap-bank-code.py', {'ipa'}),
    'workflow': ('.github/workflows/build.yml', {'ipa'}),
}
files = {path: path for path, _ in cases.values() if not path.startswith('pin:')}
pins = {name: name for name in ['FEX', 'wine', 'dxmt']}
hash_expression = re.compile(r'\$\{\{\s*hashFiles\((.*?)\)\s*\}\}')
variable = re.compile(r'\$\{\{\s*([\w.]+)\s*\}\}')


def keys(changed):
    source, versions = dict(files), dict(pins)
    for name in changed:
        path, _ = cases[name]
        if path.startswith('pin:'):
            versions[path[4:]] += '-changed'
        else:
            source[path] += '-changed'

    def evaluate(text, job):
        text = re.sub(r'\$\(git rev-parse HEAD:([^)]+)\)', lambda m: versions[m[1]], text)

        def recipe_hash(match):
            patterns = re.findall(r"'([^']+)'", match[1])
            selected = sorted(path for path in source if any(fnmatch.fnmatchcase(path, p) for p in patterns))
            # Test declared input coverage; GitHub owns the cache hash implementation.
            return hashlib.sha256(json.dumps([(p, source[p]) for p in selected]).encode()).hexdigest()

        text = hash_expression.sub(recipe_hash, text)
        values = {'runner.os': 'macOS', 'runner.arch': 'ARM64', 'steps.sdk.outputs.key': 'native',
                  'needs.plan.outputs.sdk': 'native',
                  'steps.sdk.outputs.rust': 'rust', 'steps.sdk.outputs.graphics': 'graphics',
                  'steps.sdk.outputs.ipa': 'ipa-env', 'steps.pins.outputs.wine': versions['wine'],
                  'steps.pins.outputs.fex': versions['FEX'],
                  'steps.pins.outputs.dxmt': versions['dxmt']}

        def replace(match):
            name = match[1]
            if name == 'steps.key.outputs.key':
                return evaluate(recipes[job], job)
            if name in ['needs.fex.outputs.key', 'needs.i386.outputs.key']:
                producer = name.split('.')[1]
                return evaluate(recipes[producer], producer)
            return values[name]

        text = variable.sub(replace, text)
        assert '${{' not in text and '$(' not in text, text
        return text

    result = {name: evaluate(template, name) for name, template in templates.items()}
    result['ipa'] = hashlib.sha256(json.dumps([source, versions], sort_keys=True).encode()).hexdigest()
    for name in ['llvm', 'fex', 'i386']:
        assert result[name] == evaluate(cache_lines['app'][['llvm', 'fex', 'i386'].index(name)], 'app'), name
    return result


baseline = keys([])
dimensions = list(cases)[:12]
count = 0
selections = [tuple([name]) for name in cases]
selections += [chosen for size in range(len(dimensions) + 1) for chosen in combinations(dimensions, size)]
for chosen in selections:
    current = keys(chosen)
    actual = {name for name in baseline if baseline[name] != current[name]}
    expected = set().union(*(cases[name][1] for name in chosen))
    assert actual == expected, (chosen, actual, expected)
    count += 1
print(f'PASS: {count} individual and combined source changes invalidate only their dependent caches')
