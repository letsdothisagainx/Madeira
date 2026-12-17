#!/usr/bin/env python3
"""Offline negative controls for the Valve signature inspector. Never load any PE."""

import argparse
from pathlib import Path
import runpy
import ssl
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature


def changed(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


def reject(verify, data, why):
    try:
        verify(data)
    except InvalidSignature:
        if why is not None:
            raise
    except ValueError as exc:
        if why is None or why not in str(exc):
            raise
    else:
        raise AssertionError('accepted ' + (why or 'damaged RSA signature'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-file', type=Path, required=True)
    path = parser.parse_args().core_file
    gate = runpy.run_path(str(Path(__file__).resolve().parents[2]/'tools/verify-steam-core-signature.py'))
    verify = gate['verify']
    if path.stat().st_size > 16 << 20:
        parser.error('oversized image')
    data = path.read_bytes()
    proof = verify(data)
    signature, _ = gate['image'](data)
    publisher = signature['signer_infos'][0]
    timestamp = gate['attribute'](publisher['unsigned_attrs'], 'counter_signature')

    # Only immutable test copies change. The input file is never rewritten.
    reject(verify, data[:-1], 'EOF certificate table')
    reject(verify, changed(data, proof['certificateTable']['fileOffset']-1), 'PE digest mismatch')
    reject(verify, changed(data, data.index(publisher['signature'].native)), None)
    imprint = gate['attribute'](timestamp['signed_attrs'], 'message_digest').native
    reject(verify, changed(data, data.index(imprint)), 'timestamp imprint mismatch')
    reject(verify, changed(data, data.index(timestamp['signature'].native)), None)
    with patch.object(ssl.SSLContext, 'get_ca_certs', return_value=[]):
        reject(verify, data, 'system DigiCert G4 trust anchor')
    # Authenticode intentionally omits the optional header checksum. This
    # positive control shows why signature math alone cannot enroll an image.
    checksum = proof['authenticodeFileBinding']['hashRanges'][0][1]
    other = verify(changed(data, checksum))
    if proof['input']['sha256'] == other['input']['sha256'] or path.read_bytes() != data:
        raise AssertionError('whole-file identity mismatch')
    print('PASS independent trust, file binding, countersignature, signed attributes and checksum controls')


if __name__ == '__main__':
    main()
