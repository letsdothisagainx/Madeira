#!/usr/bin/env python3
"""Compare the shipped 2534512b warmer with its replacement and a VM-lock waiter.

Use production loops and alias retirement, owned non-executable mappings and
a modeled read cost. Only the exclusion bound and access sets are deterministic.
"""
from pathlib import Path
import hashlib
import os
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
source = (HERE.parents[1] / 'build/ntdll-unix/virtual_ios.c').read_text()
old = (HERE / 'fixtures/pool-warmer-2534512b.inc').read_bytes()
assert hashlib.sha256(old).hexdigest() == '0291cafd814004024ce79c0ae89cbbe978ef80cc3c75290ea95d4671496482d5'
warmer = source[source.index('/* madeira-pool-warm begin'):source.index('/* madeira-pool-warm end')]
warmer = next(line for line in source.splitlines() if line.startswith('#define IOS_POOL_WARM_BATCH_PAGES ')) + '\n' + warmer
start = source.index('size_t head, tail;', source.index('static void *ios_pool_warmer_thread('))
new = source[start:source.index('/* madeira-bcd pool-low:', start)]
start = source.index('static void ios_jit_anon_alias_retire_range(')
retire = source[start:source.index('\n}', start) + 2]
fixture = (HERE / 'fixtures/pool-warmer-batches.c').read_text()
for key, value in [('WARM', warmer), ('OLD', old.decode()), ('NEW', new), ('RETIRE', retire)]:
    assert fixture.count('/* ' + key + ' */') == 1
    fixture = fixture.replace('/* ' + key + ' */', value)
with tempfile.TemporaryDirectory() as t:
    src = Path(t) / 'warm.c'
    exe = Path(t) / 'warm'
    src.write_text(fixture)
    subprocess.run([os.getenv('CC', 'cc'), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-pthread', str(src), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=40)
