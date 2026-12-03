"""Terminal demo for pyzipper's transactional append mode.

Run from the repository root:

    python demo/transactional_append_demo.py

The script works in a fresh temporary directory, so it never touches the
repository or any untrusted input files. Each section prints what it does
and what it observed.
"""

import os
import shutil
import tempfile

import pyzipper


OLD_PWD = b'test'
BATCH_PWD = b'batch secret'

# The invariant archive used by test_zipfile_aes.py's
# test_decrypt_known_good: one AES member 'test.txt' (password b'test').
KNOWN_GOOD = (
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


def banner(title):
    print()
    print(title)
    print('=' * len(title))


def names(path, **kwargs):
    with pyzipper.AESZipFile(path, 'r', transactional_append=True) as zf:
        return zf.namelist()


def section_commit_flow(path):
    banner('1. A batch becomes visible only at commit_append()')
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    zf.setpassword(BATCH_PWD)
    zf.setencryption(pyzipper.WZ_AES, nbits=256)
    zf.writestr('logs/0001.log', b'first batch line\n')
    with zf.open('logs/0002.log', 'w') as handle:
        handle.write(b'second batch line\n')
    print('  while writing, another handle sees:', names(path))
    zf.commit_append()
    print('  commit_append() returned; a new handle sees:', names(path))
    zf.close()


def section_rollback(path):
    banner('2. Closing without commit discards the staged batch')
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    zf.setpassword(BATCH_PWD)
    zf.setencryption(pyzipper.WZ_AES)
    zf.writestr('logs/lost.log', b'never published\n')
    zf.close()  # no commit_append()
    print('  after uncommitted close:', names(path))


def section_reader_pinning(path):
    banner('3. A reader keeps the version it opened')
    reader = pyzipper.AESZipFile(path, 'r', transactional_append=True)
    print('  reader opened, sees:', reader.namelist())
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    zf.setpassword(BATCH_PWD)
    zf.setencryption(pyzipper.WZ_AES)
    zf.writestr('logs/0003.log', b'third batch line\n')
    zf.commit_append()
    zf.close()
    print('  another batch committed; the same reader still sees:',
          reader.namelist())
    reader.close()
    print('  a fresh reader sees:', names(path))


def section_single_appender(path):
    banner('4. Only one appender per path')
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    try:
        pyzipper.AESZipFile(path, 'a', transactional_append=True)
    except RuntimeError as exc:
        print('  second appender -> RuntimeError: {}'.format(exc))
    zf.close()


def section_crash_during_commit(path):
    banner('5. Exit during commit leaves a complete version behind')
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    zf.setpassword(BATCH_PWD)
    zf.setencryption(pyzipper.WZ_AES)
    zf.writestr('logs/0004.log', b'fourth batch line\n')
    zf.commit_append()
    zf.close()
    before = names(path)
    # Simulate a process dying in the middle of the next commit's end
    # record: the last bytes of the end-of-central-directory never land.
    with open(path, 'r+b') as fp:
        fp.truncate(os.path.getsize(path) - 5)
    print('  commit torn before the end record landed:')
    print('    visible version:', names(path))
    print('    (complete previous version; a complete new version would '
          'be equally possible)')


def section_plain_open(path):
    banner('6. Committed archives open with a plain AESZipFile')
    zf = pyzipper.AESZipFile(path, 'a', transactional_append=True)
    zf.setpassword(BATCH_PWD)
    zf.setencryption(pyzipper.WZ_AES)
    zf.writestr('logs/0005.log', b'fifth batch line\n')
    zf.commit_append()
    zf.close()
    with pyzipper.AESZipFile(path) as zf:
        print('  plain open sees:', zf.namelist())
        print('  old member content:', zf.read('test.txt', pwd=OLD_PWD))
        print('  new member content:',
              zf.read('logs/0005.log', pwd=BATCH_PWD))


def main():
    tmp = tempfile.mkdtemp(prefix='pyzipper-ta-demo-')
    try:
        path = os.path.join(tmp, 'log.zip')
        with open(path, 'wb') as fp:
            fp.write(KNOWN_GOOD)
        section_commit_flow(path)
        section_rollback(path)
        section_reader_pinning(path)
        section_single_appender(path)
        section_crash_during_commit(path)
        section_plain_open(path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    print('Demo complete.')


if __name__ == '__main__':
    main()
