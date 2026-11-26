"""Terminal demo for pyzipper's verify-first AES reading mode.

Run from the repository root:

    python demo/verify_first_demo.py

The script creates its own throw-away archives in a fresh temporary directory,
so it never touches the repository or any untrusted input files. Each section
prints what it does and what it observed.
"""

import io
import os
import shutil
import tempfile
import tracemalloc

import pyzipper


PWD = b'demo password'
MiB = 1024 * 1024


def banner(title):
    print()
    print(title)
    print('=' * len(title))


def build_archive(compression, members):
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, 'w', compression=compression) as zf:
        zf.setpassword(PWD)
        zf.setencryption(pyzipper.WZ_AES, nbits=256)
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def section_default_vs_verified():
    banner('1. Default read vs verify-first read (stored + deflated)')
    payload = bytes((i * 7 + 3) % 256 for i in range(300_000))
    for compression, label in ((pyzipper.ZIP_STORED, 'STORED'),
                               (pyzipper.ZIP_DEFLATED, 'DEFLATED')):
        data = build_archive(compression, [('member.bin', payload),
                                           ('other.bin', b'x' * 1000)])
        with pyzipper.AESZipFile(io.BytesIO(data)) as zf:
            zf.setpassword(PWD)
            default = zf.read('member.bin')
            verified = zf.read('member.bin', verify_first=True)
        print('  {:<8} default==verified: {}  ({} bytes)'.format(
            label, default == verified == payload, len(payload)))


def section_errors_before_plaintext():
    banner('2. Corruption is reported before any plaintext is delivered')
    # The byte fixtures below are the same ones used by
    # test/test_zipfile_aes.py (good AE-1, bad HMAC AE-1/AE-2, bad CRC
    # AE-1/AE-2). Only the last 10-byte authentication tag or the CRC field
    # differs between them.
    fixtures = {
        'good AE-1': (GOOD_AE1, True),
        'bad HMAC AE-1': (BAD_HMAC_AE1, False),
        'bad HMAC AE-2': (BAD_HMAC_AE2, False),
        'bad CRC AE-1': (BAD_CRC_AE1, False),
        'bad CRC AE-2': (BAD_CRC_AE2, False),
    }
    for label, (data, should_succeed) in fixtures.items():
        with pyzipper.AESZipFile(io.BytesIO(data)) as zf:
            zf.setpassword(b'test')
            try:
                handle = zf.open('test.txt', verify_first=True)
            except Exception as exc:                      # noqa: BLE001
                outcome = '{}: {}'.format(type(exc).__name__, exc)
                ok = not should_succeed
                handle = None
            else:
                outcome = 'opened, {} plaintext bytes delivered'.format(
                    len(handle.read()))
                handle.close()
                ok = should_succeed
        print('  {:<14} -> {:<60} {}'.format(
            label, outcome, 'OK' if ok else 'UNEXPECTED'))

    print()
    print('  A wrong password also fails at open():')
    data = build_archive(pyzipper.ZIP_DEFLATED, [('a', b'x' * 100)])
    with pyzipper.AESZipFile(io.BytesIO(data)) as zf:
        try:
            zf.open('a', pwd=b'wrong password', verify_first=True)
        except Exception as exc:                          # noqa: BLE001
            print('    {}: {}'.format(type(exc).__name__, exc))


def section_truncation():
    banner('3. Truncated members are rejected at open()')
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'truncated.zip')
        payload = bytes(range(256)) * 4000
        with pyzipper.AESZipFile(path, 'w',
                                 compression=pyzipper.ZIP_DEFLATED) as zf:
            zf.setpassword(PWD)
            zf.setencryption(pyzipper.WZ_AES)
            zf.writestr('member.bin', payload)
        zf = pyzipper.AESZipFile(path)
        zf.setpassword(PWD)
        try:
            info = zf.getinfo('member.bin')
            # Cut into the member's own record: local header + payload, but
            # leave the central directory parsed already in memory.
            cut = info.header_offset + info.compress_size // 2
            with open(path, 'r+b') as fp:
                fp.truncate(cut)
            try:
                zf.open('member.bin', verify_first=True)
            except Exception as exc:                      # noqa: BLE001
                print('  open() on a truncated member -> {}: {}'.format(
                    type(exc).__name__, exc))
        finally:
            zf.close()


def section_snapshot_isolation():
    banner('4. The verified handle ignores later archive writes/truncation')
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'archive.zip')
        payload = bytes((i * 11 + 5) % 256 for i in range(200_000))
        with pyzipper.AESZipFile(path, 'w',
                                 compression=pyzipper.ZIP_DEFLATED) as zf:
            zf.setpassword(PWD)
            zf.setencryption(pyzipper.WZ_AES)
            zf.writestr('member.bin', payload)

        zf = pyzipper.AESZipFile(path)
        zf.setpassword(PWD)
        try:
            handle = zf.open('member.bin', verify_first=True)
            with open(path, 'r+b') as fp:
                fp.seek(0)
                fp.write(b'\x00' * 8192)
            checks = []
            for pos in (0, 100_000, 3, 199_990, 55_555):
                handle.seek(pos)
                checks.append(
                    handle.read(16) == payload[pos:pos + 16])
            handle.seek(0)
            full = handle.read() == payload
            handle.close()
            print('  archive overwritten after open; middle seeks consistent:'
                  ' {}'.format(all(checks)))
            print('  full read still matches verified snapshot:'
                  ' {}'.format(full))
        finally:
            zf.close()


def section_memory():
    banner('5. Bounded memory while streaming 8 MiB and 64 MiB members')
    chunk = 64 * 1024
    for size_mib in (8, 64):
        for compression, label in ((pyzipper.ZIP_STORED, 'STORED'),
                                   (pyzipper.ZIP_DEFLATED, 'DEFLATED')):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, 'big.zip')
                payload = os.urandom(size_mib * MiB)
                with pyzipper.AESZipFile(path, 'w',
                                         compression=compression) as zf:
                    zf.setpassword(PWD)
                    zf.setencryption(pyzipper.WZ_AES)
                    zf.writestr('big.bin', payload)
                del payload

                zf = pyzipper.AESZipFile(path, verify_tempdir=tmp)
                zf.setpassword(PWD)
                try:
                    tracemalloc.start()
                    base = tracemalloc.get_traced_memory()[0]
                    handle = zf.open('big.bin', verify_first=True)
                    read = 0
                    while True:
                        block = handle.read(chunk)
                        if not block:
                            break
                        read += len(block)
                    peak = tracemalloc.get_traced_memory()[1]
                    tracemalloc.stop()
                finally:
                    zf.close()
                handle.close()
            print('  {:>2} MiB {:<8} read {:>9} bytes, peak delta {:.2f} MiB'
                  .format(size_mib, label, read, (peak - base) / MiB))


def section_spool_has_no_plaintext():
    banner('6. The temporary snapshot contains ciphertext only')
    marker = b'PLAINTEXT-MARKER-THAT-MUST-NOT-LEAK'
    with tempfile.TemporaryDirectory() as tmp:
        spool_dir = os.path.join(tmp, 'spool')
        os.mkdir(spool_dir)
        path = os.path.join(tmp, 'archive.zip')
        with pyzipper.AESZipFile(path, 'w',
                                 compression=pyzipper.ZIP_STORED) as zf:
            zf.setpassword(PWD)
            zf.setencryption(pyzipper.WZ_AES)
            zf.writestr('plain.bin', marker * 1000)
        zf = pyzipper.AESZipFile(path, verify_tempdir=spool_dir)
        zf.setpassword(PWD)
        try:
            handle = zf.open('plain.bin', verify_first=True)
            names = os.listdir(spool_dir)
            leaked = False
            for name in names:
                with open(os.path.join(spool_dir, name), 'rb') as fp:
                    if marker in fp.read():
                        leaked = True
            print('  spool files during open: {}'.format(names))
            print('  plaintext marker found on disk: {}'.format(leaked))
            print('  verified read matches input: {}'.format(
                handle.read() == marker * 1000))
            handle.close()
            print('  spool files after close: {}'.format(
                os.listdir(spool_dir)))
        finally:
            zf.close()


def section_unsupported():
    banner('7. Unsupported combinations fail clearly; default path unaffected')
    data = build_archive(pyzipper.ZIP_LZMA, [('lz.bin', b'compress me' * 500)])
    with pyzipper.AESZipFile(io.BytesIO(data)) as zf:
        zf.setpassword(PWD)
        try:
            zf.open('lz.bin', verify_first=True)
        except NotImplementedError as exc:
            print('  LZMA + verify_first -> NotImplementedError: {}'.format(
                exc))
        print('  LZMA default read still works: {}'.format(
            zf.read('lz.bin') == b'compress me' * 500))


# The invariant byte fixtures, identical to test/test_zipfile_aes.py.
GOOD_AE1 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00&[<ZC\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x01\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'&[<ZC\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x01\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)
BAD_HMAC_AE1 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00&[<ZC\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x01\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb0\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'&[<ZC\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x01\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)
BAD_HMAC_AE2 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00\x00\x00\x00\x00C\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x02\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb0\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'\x00\x00\x00\x00C\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x02\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)
BAD_CRC_AE1 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00&[<0C\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x01\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'&[<0C\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x01\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)
BAD_CRC_AE2 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00&[<0C\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x02\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'&[<0C\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x02\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)


def main():
    root = tempfile.mkdtemp(prefix='pyzipper-demo-')
    try:
        section_default_vs_verified()
        section_errors_before_plaintext()
        section_truncation()
        section_snapshot_isolation()
        section_memory()
        section_spool_has_no_plaintext()
        section_unsupported()
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print()
    print('Demo complete.')


if __name__ == '__main__':
    main()
