#!/usr/bin/env python3
"""Exercise actual command/stream codecs; no Steam image or network needed."""
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix='madeira-htmlipc-codecs-') as folder:
    tmp=Path(folder);flags=['-fno-pie','-no-pie'] if sys.platform.startswith('linux') else []
    for kind in ('wire','stream'):
        binary=tmp/kind;codec=ROOT/f'build/htmlipc/{kind}-codec'
        sources=[codec/f'{kind}_codec.cpp',ROOT/f'tests/host/htmlipc/test_{kind}_codec.cpp']
        if kind=='stream':sources += [ROOT/'build/htmlipc/wire-codec/wire_codec.cpp',ROOT/'build/htmlipc/domain-routing/domain_registry.cpp']
        callback_flags=['-DMADEIRA_STREAM_HOST_TEST_ABI=1'] if kind=='stream' and platform.machine().lower() in ('arm64','aarch64') else []
        if kind=='stream' and platform.machine().lower() in ('amd64','x86_64'):
            callback_flags.extend(['-D_WIN64=1','-DMADEIRA_TEST_PROFILE_MAPS=1'])
            sources.extend([ROOT/'build/htmlipc/stream-install/installer.cpp',ROOT/'build/htmlipc/runtime/proven_map.cpp'])
        subprocess.run([os.environ.get('CXX','c++'),'-std=c++20','-O1','-g','-Wall','-Wextra','-Werror',
                        '-pthread','-fsanitize=address,undefined','-fno-omit-frame-pointer',*flags,*callback_flags,
                        '-I'+str(codec),'-I'+str(ROOT/'build/htmlipc/domain-routing'),*map(str,sources),'-o',str(binary)],check=True)
        subprocess.run([str(binary)],check=True,timeout=60)
print('PASS HTMLIPC codec algorithms: command pairing/framing and original stream behavior; ARM host callbacks are fixture-only, guest AMD64 ABI remains guarded')
