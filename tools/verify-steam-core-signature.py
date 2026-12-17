#!/usr/bin/env python3
"""Verify an offline x64 Steam chromehtml.dll without loading it.

For development on Ubuntu with OpenSSL 3, cryptography and asn1crypto.
Fail closed on a new signer, timestamp scheme or PE layout. The profile's
whole-file SHA-256, official package and HTMLIPC contract are separate gates.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile

from asn1crypto import algos, cms
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID as Purpose

# Independently reviewed in docs/forensics/STEAM_CORE_20261113_AUTHENTICODE.json.
VALVE = '5deda6f94aca5d9c8222251451631d54fb5f4892f6850e750b427f3aad0bbef8'
DIGICERT_G4 = '552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988'
SPC_INDIRECT = '1.3.6.1.4.1.311.2.1.4'
SPC_PE_IMAGE = '1.3.6.1.4.1.311.2.1.15'


def require(valid, why):
    if not valid:
        raise ValueError(why)


def one(values, what):
    values = list(values)
    require(len(values) == 1, 'missing or ambiguous ' + what)
    return values[0]


def image(data):
    def read(fmt, offset):
        return struct.unpack_from('<' + fmt, data, offset)

    nt, = read('I', 60)
    require(data[:2] == b'MZ' and 64 <= nt and data[nt:nt+4] == b'PE\0\0', 'invalid PE')
    machine, count, stamp, optional, flags = read('HHI8xHH', nt+4)
    opt = nt + 24
    require(machine == 0x8664 and flags & 0x2000 and 1 <= count <= 96 and
            optional >= 152 and read('H', opt)[0] == 0x20b, 'expected AMD64 PE32+ DLL')
    size, headers = read('II', opt+56)
    entries, = read('I', opt+108)
    require(5 <= entries <= 16 and 112+entries*8 <= optional and
            opt+optional+count*40 <= headers <= len(data), 'bad PE headers')
    checksum = opt + 64
    directory = opt + 112 + 4*8
    start, length = read('II', directory)
    require(start >= headers and not start%8 and 8 < length <= 256*1024 and
            start+length == len(data), 'expected a bounded EOF certificate table')
    # Accept only the reviewed layout so the simple three-range hash is
    # equivalent to the PE section-order Authenticode digest.
    extents = [read('II', opt+optional+i*40+16) for i in range(count)]
    end = headers
    for raw, n in sorted((raw, n) for n, raw in extents if n):
        require(raw == end, 'unexpected PE section overlap or gap')
        end += n
    require(end == start, 'unreviewed PE overlay')
    n, revision, kind = read('IHH', start)
    require(((n+7) & ~7) == length and n > 8 and revision == 0x200 and kind == 2
            and not any(data[start+n:]), 'unexpected WIN_CERTIFICATE')
    signed = cms.ContentInfo.load(data[start+8:start+n])
    der = signed.dump()
    require(0 <= n-8-len(der) < 8 and data[start+8:start+8+len(der)] == der
            and not any(data[start+8+len(der):]), 'unexpected certificate padding')
    require(signed['content_type'].native == 'signed_data', 'expected SignedData')
    ranges = [(0, checksum), (checksum+4, directory), (directory+8, start)]
    digest = sha256()
    for begin, end in ranges:
        digest.update(data[begin:end])
    return signed['content'], der, dict(
        input=dict(bytes=len(data), sha256=sha256(data).hexdigest(), machine=f'{machine:04x}',
                   peTimestamp=hex(stamp), imageSize=hex(size)),
        certificateTable=dict(fileOffset=start, bytes=length, derSHA256=sha256(der).hexdigest()),
        authenticodeFileBinding=dict(algorithm='SHA-256', hashRanges=ranges, computed=digest.hexdigest()))


def attribute(attributes, name):
    value = one((a for a in attributes if a['type'].native == name), name)
    return one(value['values'], name + ' value')


def leaf(certs, info, purpose):
    sid = info['sid']
    require(sid.name == 'issuer_and_serial_number', 'unreviewed signer identifier')
    signer = one((c for c in certs if c.issuer.dump() == sid.chosen['issuer'].dump()
                  and c.serial_number == sid.chosen['serial_number'].native), 'signer')
    cert = x509.load_der_x509_certificate(signer.dump())
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(usage.digital_signature and purpose in eku.value, 'wrong signing purpose')
    key = cert.public_key()
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048 and
            info['digest_algorithm']['algorithm'].native == 'sha256' and
            info['signature_algorithm']['algorithm'].native in ('rsassa_pkcs1v15', 'sha256_rsa'),
            'unreviewed signature scheme')
    return cert


def describe(cert):
    return dict(subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
                sha256=cert.fingerprint(hashes.SHA256()).hex(), serial=f'{cert.serial_number:x}')


def verify(data):
    signed, der, result = image(data)
    content = signed['encap_content_info']
    require(content['content_type'].dotted == SPC_INDIRECT, 'missing SpcIndirectDataContent')
    payload = content['content'].parsed
    require(len(payload) == 2 and payload[0][0].dotted == SPC_PE_IMAGE, 'wrong content type')
    digest = algos.DigestInfo.load(payload[1].dump(), strict=True)
    binding = result['authenticodeFileBinding']
    binding['signedSpcIndirectDataDigest'] = digest['digest'].native.hex()
    require(digest['digest_algorithm']['algorithm'].native == 'sha256' and
            binding['signedSpcIndirectDataDigest'] == binding['computed'], 'PE digest mismatch')
    certs = [c.chosen for c in signed['certificates'] if c.name == 'certificate']
    publisher = one(signed['signer_infos'], 'publisher')
    valve = leaf(certs, publisher, Purpose.CODE_SIGNING)
    require(describe(valve)['sha256'] == VALVE, 'Valve signing certificate changed, review required')
    require(attribute(publisher['signed_attrs'], 'content_type').dotted == SPC_INDIRECT and
            attribute(publisher['signed_attrs'], 'message_digest').native == sha256(payload.contents).digest(),
            'publisher digest does not bind SpcIndirectDataContent')

    counter = attribute(publisher['unsigned_attrs'], 'counter_signature')
    tsa = leaf(certs, counter, Purpose.TIME_STAMPING)
    imprint = sha256(publisher['signature'].native).digest()
    attrs = counter['signed_attrs']
    require(attribute(attrs, 'message_digest').native == imprint, 'timestamp imprint mismatch')
    time = attribute(attrs, 'signing_time').native
    require(time <= datetime.now(timezone.utc), 'future timestamp')
    # Preserve the signed attribute byte order. PKCS#9 verification uses a
    # SET tag in place of the implicit [0] tag in the enclosing SignerInfo.
    raw = attrs.dump()
    require(raw[0] == 0xa0, 'missing timestamp authenticated attributes')
    tsa.public_key().verify(counter['signature'].native, b'\x31'+raw[1:], padding.PKCS1v15(), hashes.SHA256())

    # Trust this anchor only if independently present in the host root store.
    roots = ssl.create_default_context().get_ca_certs(binary_form=True)
    anchor = one((c for c in roots if sha256(c).hexdigest() == DIGICERT_G4), 'system DigiCert G4 trust anchor')
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        def openssl(*args):
            return subprocess.run(['openssl', *args], check=True, cwd=work, timeout=15,
                                  stdout=subprocess.PIPE).stdout
        (work/'root.pem').write_text(ssl.DER_cert_to_PEM_cert(anchor))
        (work/'chain.pem').write_text(''.join(ssl.DER_cert_to_PEM_cert(c.dump()) for c in certs))
        (work/'signed.der').write_bytes(der)
        # OpenSSL's default S/MIME purpose is email. Require digitalSignature,
        # codeSigning and the reviewed Valve leaf above, then check both chains
        # at the authenticated time, with the timestamp-specific purpose.
        for name, cert, purpose in [('publisher', valve, 'any'), ('timestamp', tsa, 'timestampsign')]:
            (work/name).write_bytes(cert.public_bytes(Encoding.PEM))
            openssl('verify', '-trusted', 'root.pem', '-untrusted', 'chain.pem',
                    '-purpose', purpose, '-attime', str(int(time.timestamp())), name)
        decoded = openssl('smime', '-verify', '-binary', '-inform', 'DER', '-in', 'signed.der',
                          '-purpose', 'any', '-CAfile', 'root.pem', '-no-CApath', '-no-CAstore',
                          '-signer', 'verified.pem')
        require(decoded == payload.contents and
                x509.load_pem_x509_certificate((work/'verified.pem').read_bytes()) == valve,
                'OpenSSL signed content or publisher mismatch')
    result.update(
        publisherSignature=dict(signer=describe(valve), result='valid', codeSigning=True,
                                independentSystemRootSHA256=DIGICERT_G4,
                                verificationAtCurrentClock='pass', verificationAtSignedTimestamp='pass'),
        counterSignature=dict(signer=describe(tsa), parentSignatureImprint=imprint.hex(),
                              signedTimeUTC=time.isoformat(), authenticatedAttributeSignature='valid',
                              independentSystemTrustAtSignedTime='pass'),
        offlineLimits='No revocation, Windows trust policy, depot authentication, ABI or VAC verdict.')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-file', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    require(args.core_file.resolve() != args.output.resolve(), 'input and output must differ')
    with args.core_file.open('rb') as stream:
        data = stream.read((16 << 20)+1)
    require(len(data) <= 16 << 20, 'oversized DLL')
    report = verify(data)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write('\n')
    print('Verified Valve publisher, image digest and timestamp', report['input']['sha256'])
