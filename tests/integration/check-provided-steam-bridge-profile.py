#!/usr/bin/env python3
"""Exercise a reviewed, locally supplied core with the real production installer.

No network access or implicit downloads. The proprietary input is not copied
into the repository or executed. The host fixture maps original PE bytes, applies
DIR64 relocations and changes only its owned private mappings. This establishes
installer behavior, not Steam/CEF/iPhone runtime readiness or certificate trust.
"""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# Complete digest -> byte count, last unsupported revision, controller slot
# count, whether an earlier profile shared this size in the old installer.
PROFILES = {
    '872c1373defbe853260b5eed5e8b25ab85a680a05b1801cb12e01df7aabb1736':
        (1_667_224, 'b44797931491de55e98218fbe6181025952d5c7f', 42, True),
    '48e1c6a1e8e5384186a8c8e43e1b3149cb5a82995425e8caca20a2aff316fb4e':
        (1_681_560, '3c4c7aa0c8b2eab3ed71cb418cf8b5e6d3999769', 48, False),
    '7e67a057197d076402351e4ab3990fb8e5826cc15acd3f310c127153344fdb63':
        (1_681_560, '00853e6a349e17136ddb3f8ae78ffb6fbc58c985', 48, True),
}


def digest(path):
    state = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            state.update(chunk)
    return state.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-file', type=Path, required=True,
                        help='read-only reviewed original chromehtml.dll')
    parser.add_argument('--prior-core-file', type=Path,
                        help='Check independent same-size pins against the other reviewed image')
    parser.add_argument('--baseline-revision',
                        help='already present Git revision; no history is fetched')
    args = parser.parse_args()
    if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        parser.error('actual mapped-file fixture requires Linux AMD64 with 4 KiB pages')
    core = args.core_file.resolve(strict=True)
    if not core.is_file() or core.stat().st_size not in {entry[0] for entry in PROFILES.values()}:
        parser.error('supplied file does not match any reviewed core length')
    core_sha = digest(core)
    if core_sha not in PROFILES or PROFILES[core_sha][0] != core.stat().st_size:
        parser.error('supplied bytes do not match the complete reviewed core identity')
    core_bytes, revision, slots, shared_size = PROFILES[core_sha]
    prior = args.prior_core_file
    if prior:
        prior_sha = digest(prior)
        if (prior_sha not in PROFILES or prior_sha == core_sha or
                prior.stat().st_size != core_bytes or PROFILES[prior_sha][2] != slots):
            parser.error('expected another reviewed same-sized core with the same controller width')
    revision = args.baseline_revision or revision
    print(f'Checking sha256={core_sha} bytes={core_bytes} slots={slots} baseline={revision}', flush=True)
    install = ROOT / 'build/htmlipc/stream-install'
    with tempfile.TemporaryDirectory(prefix='madeira-provided-bridge-profile-') as folder:
        folder = Path(folder)
        baseline = folder / 'baseline'
        baseline.mkdir()
        for name in ('installer.cpp', 'installer.h'):
            result = subprocess.run(
                ['git', '-C', str(ROOT), 'show', revision + ':build/htmlipc/stream-install/' + name],
                capture_output=True, check=False)
            if result.returncode:
                parser.error('baseline source is unavailable locally; no history/network fetch attempted')
            (baseline / name).write_bytes(result.stdout)
        for label, source, defines in (
                ('baseline', baseline, ['-DMADEIRA_REJECT_PROVIDED_PROFILE=1',
                                        f'-DMADEIRA_EXPECT_BASELINE_SIZE={int(shared_size)}']),
                ('corrected', install, [f'-DMADEIRA_EXPECTED_CONTROLLER_SLOTS={slots}'])):
            binary = folder / (label + '-fixture')
            command = [os.environ.get('CXX', 'c++'), '-std=c++20', '-O1', '-g', '-D_WIN64=1', *defines,
                       '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-pie', '-no-pie',
                       '-I' + str(source), '-I' + str(install), str(source / 'installer.cpp'),
                       str(ROOT / 'tests/integration/htmlipc/bridge_profile_fixture.cpp'), '-o', str(binary)]
            compare = label == 'corrected' and prior is not None
            if compare:
                command.insert(1, '-DMADEIRA_COMPARE_SAME_SIZE=1')
            subprocess.run(command, check=True, timeout=120)
            subprocess.run([str(binary), str(core)] + ([str(prior)] if compare else []), check=True, timeout=90)
    if prior and digest(prior) != prior_sha:
        raise AssertionError('prior core changed during validation')
    if core.stat().st_size != core_bytes or digest(core) != core_sha:
        raise AssertionError('read-only supplied core changed during validation')
    print('PASS reviewed supplied core: original production rejection and corrected mapped-file installer, '
          'native W^X, rollback, tamper and unload checks; source file unchanged; no Valve code executed')


if __name__ == '__main__':
    main()
