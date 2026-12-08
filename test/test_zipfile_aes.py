import io
import os
import shutil
import struct
import tempfile
import time
import tracemalloc
import unittest
from random import randint, random
from unittest import mock

from test.support import unlink
from .test_zipfile import (
    TESTFN, TESTFN2, Unseekable, get_files, requires_bz2, requires_zlib, requires_lzma,
)

from pyzipper import zipfile
from pyzipper import zipfile_aes


FIXEDTEST_SIZE = 1000


try:
    import Cryptodome
except ImportError:
    Cryptodome = None

requires_pycrypto = unittest.skipUnless(Cryptodome, 'requires pycryptodomex')


@requires_pycrypto
class WZAESKnownFileTests(unittest.TestCase):
    """Test decryption against invariant files for behaviour.

    Once we know that we can decrypt a file known for a particular behaviour,
    we have confidence that files encrypted with the library, which are also
    able to be decrypted, are also good. In essence, this is a sanity check to
    make sure that we don't have a bug in both the encryption and decryption
    routines which allows the library to encrypt / decrypt files it has
    written but which are not compatible with other implementations.
    """

    def tearDown(self):
        try:
            unlink(TESTFN)
        except FileNotFoundError:
            pass

    def test_decrypt_known_good(self):
        """Decrypting a known good file works."""
        data = (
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
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            content = zipfp.read('test.txt', pwd=b'test')
        self.assertEqual(content, b'This is a test file for AES encryption.')

    def test_decrypt_bad_password_fails(self):
        """Decrypting a file with a bad password raises an error."""
        data = (
            b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00&[<ZC\x00\x00\x00'
            b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x01\x00AE'
            b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
            b'\x00\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
            b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
            b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
            b'&[<ZC\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
            b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
            b'\x01\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
            b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
        )
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            exception_msg = "Bad password for file %r" % fname
            with self.assertRaises(RuntimeError, msg=exception_msg):
                zipfp.read('test.txt', pwd=b'test')

    def test_decrypt_bad_hmac_ae1(self):
        """Decrypting an encrypted AE-1 file with a bad HMAC raises BadZipFile"""
        data = (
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
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            exception_msg = "Bad HMAC check for file %r" % 'test.txt'
            with self.assertRaises(zipfile_aes.BadZipFile, msg=exception_msg):
                zipfp.read('test.txt', pwd=b'test')

    def test_decrypt_bad_hmac_ae2(self):
        """Decrypting an encrypted AE-2 file with a bad HMAC raises BadZipFile"""
        data = (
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
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            exception_msg = "Bad HMAC check for file %r" % 'test.txt'
            with self.assertRaises(zipfile_aes.BadZipFile, msg=exception_msg):
                zipfp.read('test.txt', pwd=b'test')

    def test_decrypt_bad_crc_ae1(self):
        """Decrypting an encrypted AE-1 with a bad CRC raises BadZipFile"""
        bad_crc_ae_1_data = (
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
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(bad_crc_ae_1_data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            exception_msg = "Bad CRC-32 for file %r" % 'test.txt'
            with self.assertRaises(
                    zipfile_aes.BadZipFile, msg=exception_msg):
                zipfp.read('test.txt', pwd=b'test')

    def test_decrypt_zero_crc_ae2(self):
        """Decrypting an encrypted AE-2 file with 0 CRC.

        CRC is not supposed to be used for AE-2 encryption and should be set
        to 0.
        """
        bad_crc_ae_2_data = (
            b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00\x00\x00\x00\x00C\x00\x00\x00'
            b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x02\x00AE'
            b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
            b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
            b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
            b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
            b'\x00\x00\x00\x00C\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
            b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
            b'\x02\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
            b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
        )
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(bad_crc_ae_2_data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            content = zipfp.read('test.txt', pwd=b'test')
        self.assertEqual(content, b'This is a test file for AES encryption.')

    def test_decrypt_bad_crc_ae2(self):
        """Decrypting an encrypted AE-2 with an incorrect non-zero CRC raises
        BadZipFile.

        CRC is not supposed to be used for AE-2 encryption and should be set
        to 0 but in the case where it is provided, let's make sure it matches.
        """
        bad_crc_ae_2_data = (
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
        fname = TESTFN
        with open(fname, "wb") as fp:
            fp.write(bad_crc_ae_2_data)

        with zipfile_aes.AESZipFile(fname, "r") as zipfp:
            exception_msg = "Bad CRC-32 for file %r" % 'test.txt'
            with self.assertRaises(
                    zipfile_aes.BadZipFile, msg=exception_msg):
                zipfp.read('test.txt', pwd=b'test')


@requires_pycrypto
class WZAESTests(unittest.TestCase):

    def tearDown(self):
        try:
            unlink(TESTFN)
        except FileNotFoundError:
            pass

    def test_write_password_required(self):
        """Not supplying a password when encrypting raises a RuntimeError"""
        fname = TESTFN
        with zipfile_aes.AESZipFile(fname, "w") as zipfp:
            zipfp.setencryption(zipfile_aes.WZ_AES)
            with self.assertRaises(
                    RuntimeError,
                    msg='%s encryption requires a password.' % zipfile_aes.WZ_AES
            ):
                zipfp.open('test', 'w')

    def test_read_password_required(self):
        """Not supplying a password when decrypting raises a RuntimeError"""
        fname = TESTFN
        pwd = b'passwd'
        with zipfile_aes.AESZipFile(fname, "w") as zipfp:
            zipfp.setpassword(pwd)
            zipfp.setencryption(zipfile_aes.WZ_AES)
            zipfp.writestr('test.txt', 'content')

        with zipfile_aes.AESZipFile(fname) as zipfp:
            self.assertRaises(RuntimeError, zipfp.read, 'test.txt')

    def test_crc_options(self):
        fname = TESTFN
        with zipfile_aes.AESZipFile(fname, "w") as zipfp:
            zipfp.setpassword(b"passwd")
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=1,
            )
            with self.assertRaises(
                ValueError,
                msg="`conditionally_include_crc` must be True or False or None"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
            )
            with self.assertRaises(
                ValueError,
                msg="`min_bytes_to_include_crc` must be set if `conditionally_include_crc` is True"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=10,
            )
            with self.assertRaises(
                ValueError,
                msg="`min_bytes_to_include_crc` must be 20 or greater"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                min_bytes_to_include_crc=10,
            )
            with self.assertRaises(
                ValueError,
                msg="`conditionally_include_crc` must be True if `min_bytes_to_include_crc` is set"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=False,
                min_bytes_to_include_crc=10,
            )
            with self.assertRaises(
                ValueError,
                msg="`conditionally_include_crc` must be True if `min_bytes_to_include_crc` is set"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                force_wz_aes_version=3,
            )
            with self.assertRaises(
                ValueError,
                msg="`force_wz_aes_version` must be WZ_AES_V1 (1) or WZ_AES_V2 (2)"
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                force_wz_aes_version=zipfile_aes.WZ_AES_V1,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=20,
            )
            with self.assertRaises(
                ValueError,
                msg="`force_wz_aes_version` and `conditionally_include_crc` must not be specified at the same time."
            ):
                zipfp.writestr("test_fname", b"test")

            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                force_wz_aes_version=zipfile_aes.WZ_AES_V1,
                min_bytes_to_include_crc=20,
            )
            with self.assertRaises(
                ValueError,
                msg="`min_bytes_to_include_crc` must be set if `conditionally_include_crc` is True"
            ):
                zipfp.writestr("test_fname", b"test")

    def do_test_force_wz_aes_version(self, force_wz_aes_version):
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        content = b'content'
        with zipfile_aes.AESZipFile(fname, "w") as zipfp:
            zipfp.setpassword(pwd)
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                force_wz_aes_version=force_wz_aes_version
            )
            zipfp.writestr(content_fname, content)

        with zipfile_aes.AESZipFile(fname) as zipfp:
            zinfo = zipfp.NameToInfo[content_fname]
            zipfp.setpassword(pwd)
            self.assertEqual(zinfo.wz_aes_version, force_wz_aes_version)
            read_content = zipfp.read(content_fname)
            self.assertEqual(content, read_content)
            if force_wz_aes_version == zipfile_aes.WZ_AES_V2:
                self.assertEqual(zinfo.CRC, 0)
            else:
                self.assertEqual(zinfo.CRC, zipfile.crc32(content))

    def test_force_wz_aes_version(self):
        """Supplying force_wz_aes_version overrides the calculated version."""
        # One of these will fail if not overridden based on identical content.
        self.do_test_force_wz_aes_version(force_wz_aes_version=1)
        self.do_test_force_wz_aes_version(force_wz_aes_version=2)

    def test_no_crc_by_default(self):
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        for compress_method in [
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
            zipfile.ZIP_BZIP2,
            zipfile.ZIP_LZMA,
        ]:
            for i in [1, 10, 19, 20, 200, 1000]:
                with self.subTest(f"{compress_method}: content length: {i}"):
                    content = b"a" * i
                    with zipfile_aes.AESZipFile(fname, "w") as zipfp:
                        zipfp.setpassword(pwd)
                        zipfp.setencryption(zipfile_aes.WZ_AES)
                        zipfp.writestr(content_fname, content)

                    with zipfile_aes.AESZipFile(fname) as zipfp:
                        zinfo = zipfp.NameToInfo[content_fname]
                        zipfp.setpassword(pwd)
                        self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                        read_content = zipfp.read(content_fname)
                        self.assertEqual(content, read_content)
                        self.assertEqual(zinfo.CRC, 0)

    def test_conditional_crc_small_files(self):
        """Entries of size less than min_bytes_to_include_crc bytes have no CRC"""
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        for min_bytes_to_include_crc in [20, 30]:
            for i in range(1, min_bytes_to_include_crc):
                with self.subTest(f"min_bytes_to_include_crc: {min_bytes_to_include_crc}; content length: {i}"):
                    content = b"a" * i
                    with zipfile_aes.AESZipFile(fname, "w") as zipfp:
                        zipfp.setpassword(pwd)
                        zipfp.setencryption(
                            zipfile_aes.WZ_AES,
                            conditionally_include_crc=True,
                            min_bytes_to_include_crc=min_bytes_to_include_crc,
                        )
                        zipfp.writestr(content_fname, content)

                    with zipfile_aes.AESZipFile(fname) as zipfp:
                        zinfo = zipfp.NameToInfo[content_fname]
                        zipfp.setpassword(pwd)
                        self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                        read_content = zipfp.read(content_fname)
                        self.assertEqual(content, read_content)
                        self.assertEqual(zinfo.CRC, 0)

    def test_conditional_crc_larger_files(self):
        """Entries of size min_bytes_to_include_crc bytes or more include CRC"""
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        for i in [20, 200, 1000]:
            with self.subTest(f"content length: {i}"):
                content = b"a" * i
                with zipfile_aes.AESZipFile(fname, "w") as zipfp:
                    zipfp.setpassword(pwd)
                    zipfp.setencryption(
                        zipfile_aes.WZ_AES,
                        conditionally_include_crc=True,
                        min_bytes_to_include_crc=20,
                    )
                    zipfp.writestr(content_fname, content)

                with zipfile_aes.AESZipFile(fname) as zipfp:
                    zinfo = zipfp.NameToInfo[content_fname]
                    zipfp.setpassword(pwd)
                    self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V1)
                    read_content = zipfp.read(content_fname)
                    self.assertEqual(content, read_content)
                    self.assertEqual(zinfo.CRC, zipfile.crc32(content))

    def test_bzip2_conditional_crc(self):
        """bzip2 streams have an internal integrity check and don't have CRC32"""
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        for i in [1, 10, 19, 20, 200, 1000]:
            with self.subTest(f"content length: {i}"):
                content = b"a" * i
                with zipfile_aes.AESZipFile(fname, "w", compression=zipfile.ZIP_BZIP2) as zipfp:
                    zipfp.setpassword(pwd)
                    zipfp.setencryption(
                        zipfile_aes.WZ_AES,
                        conditionally_include_crc=True,
                        min_bytes_to_include_crc=20,
                    )
                    zipfp.writestr(content_fname, content)

                with zipfile_aes.AESZipFile(fname) as zipfp:
                    zinfo = zipfp.NameToInfo[content_fname]
                    zipfp.setpassword(pwd)
                    self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                    read_content = zipfp.read(content_fname)
                    self.assertEqual(content, read_content)
                    self.assertEqual(zinfo.CRC, 0)

    def read_datadescripter(self, fid, zinfo, is_zip64=False):
        if not zinfo.use_datadescripter:
            raise ValueError("datadescriptor not set")

        fid.seek(zinfo.header_offset)
        fheader_bytes = fid.read(zipfile.sizeFileHeader)
        if len(fheader_bytes) != zipfile.sizeFileHeader:
            raise zipfile.BadZipFile("Truncated file header")
        fheader = struct.unpack(zipfile.structFileHeader, fheader_bytes)
        if fheader[zipfile._FH_SIGNATURE] != zipfile.stringFileHeader:
            raise zipfile.BadZipFile("Bad magic number for file header")

        fname = fid.read(fheader[zipfile._FH_FILENAME_LENGTH])
        if fheader[zipfile._FH_EXTRA_FIELD_LENGTH]:
            fid.read(fheader[zipfile._FH_EXTRA_FIELD_LENGTH])
        fid.seek(zinfo.compress_size, os.SEEK_CUR)
        if is_zip64:
            size = 24
            fmt = '<LLQQ'
        else:
            size = 16
            fmt = '<LLLL'
        dd_sig, crc, compress_size, file_size = struct.unpack(fmt, fid.read(size))
        self.assertEqual(dd_sig, zipfile._DD_SIGNATURE)
        return crc, compress_size, file_size

    def test_datadescriptor_no_crc(self):
        fid = io.BytesIO()
        unseek_fid = Unseekable(fid)
        pwd = b'passwd'
        content_fname = 'test.txt'
        for i in [1, 10, 19, 20, 200, 1000]:
            with self.subTest(f"content length: {i}"):
                content = b"a" * i
                with zipfile_aes.AESZipFile(unseek_fid, "w") as zipfp:
                    zipfp.setpassword(pwd)
                    zipfp.setencryption(
                        zipfile_aes.WZ_AES,
                    )
                    zipfp.writestr(content_fname, content)

                with zipfile_aes.AESZipFile(fid) as zipfp:
                    zinfo = zipfp.NameToInfo[content_fname]
                    zipfp.setpassword(pwd)
                    self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                    self.assertEqual(zinfo.CRC, 0)
                    read_content = zipfp.read(content_fname)
                    self.assertEqual(content, read_content)

                dd_crc, dd_compress_size, dd_filesize = self.read_datadescripter(fid, zinfo)
                self.assertEqual(dd_crc, 0)

    def test_datadescriptor_unknown_size(self):
        """Members of initially unknown size on unseekable archives pick the
        AES version by the number of uncompressed bytes actually written."""
        fid = io.BytesIO()
        unseek_fid = Unseekable(fid)
        pwd = b'passwd'
        content_fname = 'test.txt'
        # The size is unknown when the member is opened; the version must be
        # decided from the 40 bytes actually written, not the initial 0.
        content = b"a" * 40
        with zipfile_aes.AESZipFile(unseek_fid, "w") as zipfp:
            zipfp.setpassword(pwd)
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=20,
            )
            with zipfp.open(content_fname, "w") as zfout:
                zfout.write(content)

        with zipfile_aes.AESZipFile(fid) as zipfp:
            zinfo = zipfp.NameToInfo[content_fname]
            zipfp.setpassword(pwd)
            self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V1)
            self.assertEqual(zinfo.CRC, zipfile.crc32(content))
            read_content = zipfp.read(content_fname)
            self.assertEqual(content, read_content)

        dd_crc, dd_compress_size, dd_filesize = self.read_datadescripter(fid, zinfo)
        self.assertEqual(dd_crc, zipfile.crc32(content))

    def test_datadescriptor_conditional_crc(self):
        fid = io.BytesIO()
        unseek_fid = Unseekable(fid)
        pwd = b'passwd'
        content_fname = 'test.txt'
        for i in [1, 10, 19, 20, 200, 1000]:
            with self.subTest(f"content length: {i}"):
                content = b"a" * i
                with zipfile_aes.AESZipFile(unseek_fid, "w") as zipfp:
                    zipfp.setpassword(pwd)
                    zipfp.setencryption(
                        zipfile_aes.WZ_AES,
                        conditionally_include_crc=True,
                        min_bytes_to_include_crc=20,
                    )
                    zipfp.writestr(content_fname, content)

                with zipfile_aes.AESZipFile(fid) as zipfp:
                    zinfo = zipfp.NameToInfo[content_fname]
                    zipfp.setpassword(pwd)
                    if i < 20:
                        self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                        self.assertEqual(zinfo.CRC, 0)
                    else:
                        self.assertEqual(zinfo.wz_aes_version, zipfile_aes.WZ_AES_V1)
                        self.assertEqual(zinfo.CRC, zipfile.crc32(content))
                    read_content = zipfp.read(content_fname)
                    self.assertEqual(content, read_content)

                dd_crc, dd_compress_size, dd_filesize = self.read_datadescripter(fid, zinfo)
                if i < 20:
                    self.assertEqual(dd_crc, 0)
                else:
                    self.assertEqual(dd_crc, zipfile.crc32(content))

    def read_local_header(self, fid, zinfo):
        """Return (crc, wz_aes_version) recorded in the local file header."""
        fid.seek(zinfo.header_offset)
        fheader_bytes = fid.read(zipfile.sizeFileHeader)
        if len(fheader_bytes) != zipfile.sizeFileHeader:
            raise zipfile.BadZipFile("Truncated file header")
        fheader = struct.unpack(zipfile.structFileHeader, fheader_bytes)
        if fheader[zipfile._FH_SIGNATURE] != zipfile.stringFileHeader:
            raise zipfile.BadZipFile("Bad magic number for file header")
        crc = fheader[zipfile._FH_CRC]
        fid.seek(fheader[zipfile._FH_FILENAME_LENGTH], os.SEEK_CUR)
        extra = fid.read(fheader[zipfile._FH_EXTRA_FIELD_LENGTH])
        wz_aes_version = None
        while extra:
            header_id, datasize = struct.unpack('<HH', extra[:4])
            if header_id == zipfile_aes.EXTRA_WZ_AES:
                wz_aes_version = struct.unpack('<H', extra[4:6])[0]
            extra = extra[datasize + 4:]
        return crc, wz_aes_version

    def write_conditional_crc_member(self, fid, content, compress_type,
                                     entry_point, min_bytes=20,
                                     prefilled_file_size=None):
        """Write one conditional-CRC member to the archive opened on fid."""
        with zipfile_aes.AESZipFile(
                fid, "w", compression=compress_type) as zipfp:
            zipfp.setpassword(b'passwd')
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=min_bytes,
            )
            if entry_point == 'open':
                with zipfp.open('test.txt', 'w') as zfout:
                    zfout.write(content)
            elif entry_point == 'write':
                with open(TESTFN2, 'wb') as f:
                    f.write(content)
                zipfp.write(TESTFN2, 'test.txt')
            elif entry_point == 'writestr':
                zipfp.writestr('test.txt', content)
            elif entry_point == 'open_info':
                zinfo = zipfile_aes.AESZipInfo('test.txt')
                zinfo.compress_type = compress_type
                if prefilled_file_size is not None:
                    zinfo.file_size = prefilled_file_size
                with zipfp.open(zinfo, 'w') as zfout:
                    zfout.write(content)
            else:
                raise ValueError(entry_point)

    def check_conditional_crc_member(self, fid, content, seekable):
        """Assert version, CRC placement and round-trip for the member."""
        expected_crc = zipfile.crc32(content)
        with zipfile_aes.AESZipFile(fid) as zipfp:
            zinfo = zipfp.NameToInfo['test.txt']
            zipfp.setpassword(b'passwd')
            if len(content) >= 20:
                self.assertEqual(
                    zinfo.wz_aes_version, zipfile_aes.WZ_AES_V1)
                self.assertEqual(zinfo.CRC, expected_crc)
            else:
                self.assertEqual(
                    zinfo.wz_aes_version, zipfile_aes.WZ_AES_V2)
                self.assertEqual(zinfo.CRC, 0)
            self.assertEqual(zipfp.read('test.txt'), content)

        local_crc, local_version = self.read_local_header(fid, zinfo)
        # The local file header and the central directory must agree.
        self.assertEqual(local_version, zinfo.wz_aes_version)
        if zinfo.use_datadescripter:
            self.assertFalse(seekable)
            # With a data descriptor the local header CRC stays zero and
            # the descriptor carries the CRC (zero for AE-2).
            self.assertEqual(local_crc, 0)
            dd_crc, _, _ = self.read_datadescripter(fid, zinfo)
            if zinfo.wz_aes_version == zipfile_aes.WZ_AES_V1:
                self.assertEqual(dd_crc, expected_crc)
            else:
                self.assertEqual(dd_crc, 0)
        else:
            self.assertTrue(seekable)
            if zinfo.wz_aes_version == zipfile_aes.WZ_AES_V1:
                self.assertEqual(local_crc, expected_crc)
            else:
                self.assertEqual(local_crc, 0)

    def test_conditional_crc_entry_points_agree(self):
        """open(), write() and writestr() judge the AES version by the
        uncompressed bytes actually written, whatever the stream type."""
        self.addCleanup(unlink, TESTFN2)
        for compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for size in (0, 1, 19, 20, 21, 200, 1000):
                content = b"a" * size
                versions = {}
                for entry_point in ('open', 'write', 'writestr'):
                    for seekable in (True, False):
                        with self.subTest(
                                f"{compress_type}: {entry_point} "
                                f"seekable={seekable} length: {size}"):
                            fid = io.BytesIO()
                            out_fid = fid if seekable else Unseekable(fid)
                            self.write_conditional_crc_member(
                                out_fid, content, compress_type, entry_point)
                            self.check_conditional_crc_member(
                                fid, content, seekable)
                            with zipfile_aes.AESZipFile(
                                    io.BytesIO(fid.getvalue())) as zipfp:
                                versions[(entry_point, seekable)] = (
                                    zipfp.NameToInfo['test.txt']
                                    .wz_aes_version)
                self.assertEqual(len(set(versions.values())), 1, versions)

    def test_conditional_crc_prefilled_file_size_ignored(self):
        """A prefilled ZipInfo.file_size must not change the judgment."""
        for seekable in (True, False):
            for prefilled, written in ((0, 40), (19, 40), (1000, 40),
                                       (40, 10), (20, 10)):
                with self.subTest(
                        f"seekable={seekable} prefilled={prefilled} "
                        f"written={written}"):
                    content = b"a" * written
                    fid = io.BytesIO()
                    out_fid = fid if seekable else Unseekable(fid)
                    self.write_conditional_crc_member(
                        out_fid, content, zipfile.ZIP_DEFLATED, 'open_info',
                        prefilled_file_size=prefilled)
                    self.check_conditional_crc_member(fid, content, seekable)

    def test_conditional_crc_chunked_writes(self):
        """The version is decided by the total bytes written, not by how
        the writes are chunked."""
        for seekable in (True, False):
            for chunk_size in (1, 3, 7, 64):
                with self.subTest(
                        f"seekable={seekable} chunk_size={chunk_size}"):
                    content = b"a" * 40
                    fid = io.BytesIO()
                    out_fid = fid if seekable else Unseekable(fid)
                    with zipfile_aes.AESZipFile(out_fid, "w") as zipfp:
                        zipfp.setpassword(b'passwd')
                        zipfp.setencryption(
                            zipfile_aes.WZ_AES,
                            conditionally_include_crc=True,
                            min_bytes_to_include_crc=20,
                        )
                        with zipfp.open('test.txt', 'w') as zfout:
                            for i in range(0, len(content), chunk_size):
                                zfout.write(content[i:i + chunk_size])
                    self.check_conditional_crc_member(fid, content, seekable)

    def test_encryption_change_after_open_affects_later_members_only(self):
        """setencryption()/setpassword() called while a member is open only
        affect members opened afterwards."""
        fid = io.BytesIO()
        with zipfile_aes.AESZipFile(Unseekable(fid), "w") as zipfp:
            zipfp.setpassword(b'first')
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=20,
            )
            first_member = zipfp.open('first.txt', 'w')
            # Reconfigure while the first member is still open.
            zipfp.setpassword(b'second')
            zipfp.setencryption(zipfile_aes.WZ_AES)
            first_member.write(b"a" * 40)
            first_member.close()
            zipfp.writestr('second.txt', b"b" * 40)

        with zipfile_aes.AESZipFile(fid) as zipfp:
            first = zipfp.NameToInfo['first.txt']
            second = zipfp.NameToInfo['second.txt']
            # The first member kept the conditional-CRC configuration and
            # password that were in effect when it was opened.
            self.assertEqual(first.wz_aes_version, zipfile_aes.WZ_AES_V1)
            self.assertEqual(first.CRC, zipfile.crc32(b"a" * 40))
            self.assertEqual(zipfp.read('first.txt', pwd=b'first'), b"a" * 40)
            # The second member uses the new configuration and password.
            self.assertEqual(second.wz_aes_version, zipfile_aes.WZ_AES_V2)
            self.assertEqual(second.CRC, 0)
            self.assertEqual(zipfp.read('second.txt', pwd=b'second'), b"b" * 40)

    def test_member_data_written_to_stream_on_member_close(self):
        """Closing the member handle flushes the whole member to the
        destination stream, before the archive itself is closed."""
        fid = io.BytesIO()
        zipfp = zipfile_aes.AESZipFile(Unseekable(fid), "w")
        try:
            zipfp.setpassword(b'passwd')
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                conditionally_include_crc=True,
                min_bytes_to_include_crc=20,
            )
            content = b"a" * 40
            with zipfp.open('test.txt', 'w') as zfout:
                zfout.write(content)
            zinfo = zipfp.filelist[-1]
            written = fid.getvalue()
            self.assertEqual(written[:4], zipfile.stringFileHeader)
            fheader = struct.unpack(
                zipfile.structFileHeader, written[:zipfile.sizeFileHeader])
            header_len = (
                zipfile.sizeFileHeader
                + fheader[zipfile._FH_FILENAME_LENGTH]
                + fheader[zipfile._FH_EXTRA_FIELD_LENGTH]
            )
            # local header + encrypted member data + data descriptor
            self.assertEqual(
                len(written), header_len + zinfo.compress_size + 16)
            dd_sig, dd_crc, dd_compress_size, dd_file_size = struct.unpack(
                '<LLLL', written[-16:])
            self.assertEqual(dd_sig, zipfile._DD_SIGNATURE)
            self.assertEqual(dd_crc, zipfile.crc32(content))
            self.assertEqual(dd_compress_size, zinfo.compress_size)
            self.assertEqual(dd_file_size, len(content))
        finally:
            zipfp.close()

        with zipfile_aes.AESZipFile(io.BytesIO(fid.getvalue())) as zf:
            zf.setpassword(b'passwd')
            self.assertEqual(zf.read('test.txt'), content)

    def test_write_spool_holds_ciphertext_only(self):
        """The temporary file backing a deferred header write must never
        hold plaintext member data."""
        marker = b'UNMISTAKABLE-PLAINTEXT-MARKER'
        tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)

        def named_temporary_file(*args, **kwargs):
            return tempfile.NamedTemporaryFile(dir=tmpdir)

        for compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compress_type):
                fid = io.BytesIO()
                with mock.patch.object(zipfile.tempfile, 'TemporaryFile',
                                       named_temporary_file):
                    with zipfile_aes.AESZipFile(
                            Unseekable(fid), "w",
                            compression=compress_type) as zipfp:
                        zipfp.setpassword(b'passwd')
                        zipfp.setencryption(
                            zipfile_aes.WZ_AES,
                            conditionally_include_crc=True,
                            min_bytes_to_include_crc=8 * 1024 * 1024,
                        )
                        with zipfp.open('plain.bin', 'w') as zfout:
                            zfout.write(marker * 1000)
                            # The member data is waiting on the version
                            # decision in the temporary file.
                            spooled = os.listdir(tmpdir)
                            self.assertTrue(spooled)
                            for name in spooled:
                                with open(os.path.join(tmpdir, name),
                                          'rb') as f:
                                    self.assertNotIn(marker, f.read())
                with zipfile_aes.AESZipFile(fid) as zipfp:
                    zipfp.setpassword(b'passwd')
                    self.assertEqual(zipfp.read('plain.bin'), marker * 1000)

    def do_test_aes_strength(self, nbits):
        """Providing an `nbits` encryption kwarg changes the encryption strength.

        Checks that we can encrypt then decrypt and that the compressed size is
        as expected for the varying salt length.
        """
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        content = b'content'
        with zipfile_aes.AESZipFile(fname, "w") as zipfp:
            zipfp.setpassword(pwd)
            zipfp.setencryption(
                zipfile_aes.WZ_AES,
                nbits=nbits
            )
            with zipfp.open(content_fname, 'w') as zopen:
                zopen.write(content)

        salt_lengths = {
            128: 8,
            192: 12,
            256: 16,
        }

        def expected_compress_size(content, nbits):
            """Computes the expected compress_size for a STORED file for nbits
            encryption."""
            return (
                len(content)
                + salt_lengths[nbits]
                + 2   # pwd_verify_length
                + 10  # mac_length
            )

        expected_strength = {
            128: 1,
            192: 2,
            256: 3,
        }

        with zipfile_aes.AESZipFile(fname) as zipfp:
            zinfo = zipfp.NameToInfo[content_fname]
            zipfp.setpassword(pwd)
            read_content = zipfp.read(content_fname)
            self.assertEqual(content, read_content)
            self.assertEqual(zinfo.wz_aes_strength, expected_strength[nbits])
            self.assertEqual(
                zinfo.compress_size,
                expected_compress_size(content, nbits)
            )

    def test_aes_strengths(self):
        self.do_test_aes_strength(nbits=128)
        self.do_test_aes_strength(nbits=192)
        self.do_test_aes_strength(nbits=256)

    def test_aes_invalid_strength(self):
        with self.assertRaises(RuntimeError):
            self.do_test_aes_strength(nbits='not correct')

    def test_aes_encryption_via_init(self):
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        content = b'content'
        with zipfile_aes.AESZipFile(
                fname,
                mode='w',
                encryption=zipfile_aes.WZ_AES) as zipfp:
            zipfp.setpassword(pwd)
            zipfp.writestr(content_fname, content)

        with zipfile_aes.AESZipFile(fname) as zipfp:
            zipfp.setpassword(pwd)
            read_content = zipfp.read(content_fname)

        self.assertEqual(content, read_content)

    def test_aes_encryption_via_init_with_kwargs(self):
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        content = b'content'
        with zipfile_aes.AESZipFile(
                fname,
                'w',
                encryption=zipfile_aes.WZ_AES,
                encryption_kwargs={'nbits': 128}
        ) as zipfp:
            zipfp.setpassword(pwd)
            zipfp.writestr(content_fname, content)

        with zipfile_aes.AESZipFile(fname) as zipfp:
            zipfp.setpassword(pwd)
            zinfo = zipfp.NameToInfo[content_fname]
            wz_aes_strength = zinfo.wz_aes_strength
            read_content = zipfp.read(content_fname)

        self.assertEqual(wz_aes_strength, 1)
        self.assertEqual(content, read_content)

    def test_local_header(self):
        """Local file header contains correct WZ AES information."""
        fname = TESTFN
        pwd = b'passwd'
        content_fname = 'test.txt'
        content = b'content'
        with zipfile_aes.AESZipFile(
                fname,
                'w',
                encryption=zipfile_aes.WZ_AES
        ) as zipfp:
            zipfp.setpassword(pwd)
            zipfp.writestr(content_fname, content)

        with zipfile_aes.AESZipFile(fname) as zipfp:
            zipfp.setpassword(pwd)
            with zipfp.open(zipfp.NameToInfo[content_fname]) as zf:
                zf._fileobj.seek(0)
                fheader = zf._fileobj.read(zipfile.sizeFileHeader)
                fheader = struct.unpack(zipfile.structFileHeader, fheader)

                # local header record
                self.assertEqual(fheader[4], zipfile_aes.WZ_AES_COMPRESS_TYPE)

                # extra info record
                fname_len = fheader[-2]
                extra_len = fheader[-1]
                zf._fileobj.read(fname_len)
                extra = zf._fileobj.read(extra_len)
                records = []
                # Iterate through any extra records which may be present.
                while len(extra) >= 4:
                    tp, ln = struct.unpack('<HH', extra[:4])
                    if tp == zipfile_aes.EXTRA_WZ_AES:
                        records.append(extra[4:ln+4])
                    extra = extra[ln+4:]
                # The WZ extra record only appears once.
                self.assertEqual(len(records), 1)
                counts = struct.unpack("<H2sBH", records[0])
                # The local header and central directory extra are the same.
                self.assertEqual(zf._zinfo.wz_aes_version, counts[0])
                self.assertEqual(zf._zinfo.wz_aes_vendor_id, counts[1])
                self.assertEqual(zf._zinfo.wz_aes_strength, counts[2])
                self.assertEqual(zf._zinfo.compress_type, counts[3])

    def test_seek_tell(self):
        # Test seek functionality
        txt = b"Where's Bruce?"
        bloc = txt.find(b"Bruce")
        pwd = b'passwd'
        # Check seek on a file
        with zipfile_aes.AESZipFile(TESTFN, "w") as zipf:
            zipf.pwd = pwd
            zipf.setencryption(zipfile_aes.WZ_AES, nbits=128)
            zipf.writestr("foo.txt", txt)
        with zipfile_aes.AESZipFile(TESTFN, "r") as zipf:
            zipf.pwd = pwd
            with zipf.open("foo.txt", "r") as fp:
                fp.seek(bloc, os.SEEK_SET)
                self.assertEqual(fp.tell(), bloc)
                fp.seek(-bloc, os.SEEK_CUR)
                self.assertEqual(fp.tell(), 0)
                fp.seek(bloc, os.SEEK_CUR)
                self.assertEqual(fp.tell(), bloc)
                self.assertEqual(fp.read(5), txt[bloc:bloc+5])
                fp.seek(0, os.SEEK_END)
                self.assertEqual(fp.tell(), len(txt))
                fp.seek(0, os.SEEK_SET)
                self.assertEqual(fp.tell(), 0)

        # Check seek on memory file
        data = io.BytesIO()
        with zipfile_aes.AESZipFile(data, mode="w") as zipf:
            zipf.pwd = pwd
            zipf.setencryption(zipfile_aes.WZ_AES, nbits=128)
            zipf.writestr("foo.txt", txt)
        with zipfile_aes.AESZipFile(data, mode="r") as zipf:
            zipf.pwd = pwd
            with zipf.open("foo.txt", "r") as fp:
                fp.seek(bloc, os.SEEK_SET)
                self.assertEqual(fp.tell(), bloc)
                fp.seek(-bloc, os.SEEK_CUR)
                self.assertEqual(fp.tell(), 0)
                fp.seek(bloc, os.SEEK_CUR)
                self.assertEqual(fp.tell(), bloc)
                self.assertEqual(fp.read(5), txt[bloc:bloc+5])

                # Make sure that the second read after seeking back beyond
                # _readbuffer returns the same content (ie. rewind to the start of
                # the file to read forward to the required position).
                old_read_size = fp.MIN_READ_SIZE
                fp.MIN_READ_SIZE = 1
                fp._readbuffer = b''
                fp._offset = 0
                fp.seek(0, os.SEEK_SET)
                self.assertEqual(fp.tell(), 0)
                fp.seek(bloc, os.SEEK_CUR)
                self.assertEqual(fp.read(5), txt[bloc:bloc+5])
                fp.MIN_READ_SIZE = old_read_size

                fp.seek(0, os.SEEK_END)
                self.assertEqual(fp.tell(), len(txt))
                fp.seek(0, os.SEEK_SET)
                self.assertEqual(fp.tell(), 0)

                # Read the file completely to definitely call any eof integrity
                # checks (hmac/crc) and make sure they still pass.
                fp.read()


@requires_pycrypto
@requires_lzma
class WZAESLZMATests(unittest.TestCase):

    def tearDown(self):
        try:
            unlink(TESTFN)
        except FileNotFoundError:
            pass

    def test_lzma_files(self):
        """End of stream marker is used in HMAC.

        This is a test for the end of stream marker. We read one byte at a time
        so that we've consumed all 'file_size' bytes but the end of stream
        marker remains unread (_compress_left != 0).
        """
        expected_content = b"Test"
        fname = "test.txt"

        with zipfile_aes.AESZipFile(
            TESTFN,
            "w",
            compression=zipfile.ZIP_LZMA,
            encryption=zipfile_aes.WZ_AES,
        ) as zipfp:
            zipfp.setpassword(b"super secret")
            zipfp.writestr(fname, expected_content)

        with zipfile_aes.AESZipFile(
            TESTFN,
            compression=zipfile.ZIP_LZMA,
            encryption=zipfile_aes.WZ_AES,
        ) as zipfp:
            zipfp.setpassword(b"super secret")
            with zipfp.open(fname) as zf:
                # read 1 byte at a time from the zipped stream
                zf.MIN_READ_SIZE = 1
                content_out = b""
                char = zf.read(1)
                while char:
                    content_out += char
                    char = zf.read(1)
                self.assertEqual(content_out, expected_content)


class AbstractTestsWithRandomBinaryFiles:
    compression = None
    encryption = None
    pwd = None
    encryption_kwargs = None

    @classmethod
    def setUpClass(cls):
        datacount = randint(16, 64)*1024 + randint(1, 1024)
        cls.data = b''.join(struct.pack('<f', random()*randint(-1000, 1000))
                            for i in range(datacount))

    def setUp(self):
        # Make a source file with some lines
        with open(TESTFN, "wb") as fp:
            fp.write(self.data)

    def tearDown(self):
        unlink(TESTFN)
        unlink(TESTFN2)

    def set_pwd_if_needed(self, zipfp):
        if self.encryption and self.pwd:
            zipfp.setpassword(self.pwd)

    def make_test_archive(self, f, compression):
        # Create the ZIP archive
        with zipfile_aes.AESZipFile(f, "w", compression) as zipfp:
            if self.encryption:
                if self.pwd:
                    zipfp.setpassword(self.pwd)
                if self.encryption_kwargs:
                    encryption_kwargs = self.encryption_kwargs
                else:
                    encryption_kwargs = {}
                zipfp.setencryption(
                    self.encryption,
                    **encryption_kwargs
                )
            zipfp.write(TESTFN, "another.name")
            zipfp.write(TESTFN, TESTFN)

    def zip_test(self, f, compression):
        self.make_test_archive(f, compression)

        # Read the ZIP archive
        with zipfile_aes.AESZipFile(f, "r", compression) as zipfp:
            self.set_pwd_if_needed(zipfp)
            testdata = zipfp.read(TESTFN)
            self.assertEqual(len(testdata), len(self.data))
            self.assertEqual(testdata, self.data)
            self.assertEqual(zipfp.read("another.name"), self.data)

    def test_read(self):
        for f in get_files(self):
            self.zip_test(f, self.compression)

    def zip_open_test(self, f, compression):
        self.make_test_archive(f, compression)

        # Read the ZIP archive
        with zipfile_aes.AESZipFile(f, "r", compression) as zipfp:
            self.set_pwd_if_needed(zipfp)
            zipdata1 = []
            with zipfp.open(TESTFN) as zipopen1:
                while True:
                    read_data = zipopen1.read(256)
                    if not read_data:
                        break
                    zipdata1.append(read_data)

            zipdata2 = []
            with zipfp.open("another.name") as zipopen2:
                while True:
                    read_data = zipopen2.read(256)
                    if not read_data:
                        break
                    zipdata2.append(read_data)

            testdata1 = b''.join(zipdata1)
            self.assertEqual(len(testdata1), len(self.data))
            self.assertEqual(testdata1, self.data)

            testdata2 = b''.join(zipdata2)
            self.assertEqual(len(testdata2), len(self.data))
            self.assertEqual(testdata2, self.data)

    def test_open(self):
        for f in get_files(self):
            self.zip_open_test(f, self.compression)

    def zip_random_open_test(self, f, compression):
        self.make_test_archive(f, compression)

        # Read the ZIP archive
        with zipfile_aes.AESZipFile(f, "r", compression) as zipfp:
            self.set_pwd_if_needed(zipfp)
            zipdata1 = []
            with zipfp.open(TESTFN) as zipopen1:
                while True:
                    read_data = zipopen1.read(randint(1, 1024))
                    if not read_data:
                        break
                    zipdata1.append(read_data)

            testdata = b''.join(zipdata1)
            self.assertEqual(len(testdata), len(self.data))
            self.assertEqual(testdata, self.data)

    def test_random_open(self):
        for f in get_files(self):
            self.zip_random_open_test(f, self.compression)


@requires_pycrypto
class WZAESStoredTestsWithRandomBinaryFiles(AbstractTestsWithRandomBinaryFiles,
                                            unittest.TestCase):
    compression = zipfile.ZIP_STORED
    encryption = zipfile_aes.WZ_AES
    pwd = b'this is a test password'


@requires_pycrypto
@requires_zlib
class WZAESDeflateTestsWithRandomBinaryFiles(AbstractTestsWithRandomBinaryFiles,
                                             unittest.TestCase):
    compression = zipfile.ZIP_DEFLATED
    encryption = zipfile_aes.WZ_AES
    pwd = b'this is a test password'


@requires_pycrypto
@requires_bz2
class WZAESBzip2TestsWithRandomBinaryFiles(AbstractTestsWithRandomBinaryFiles,
                                           unittest.TestCase):
    compression = zipfile.ZIP_BZIP2
    encryption = zipfile_aes.WZ_AES
    pwd = b'this is a test password'


@requires_pycrypto
@requires_lzma
class WZAESLzmaTestsWithRandomBinaryFiles(AbstractTestsWithRandomBinaryFiles,
                                          unittest.TestCase):
    compression = zipfile.ZIP_LZMA
    encryption = zipfile_aes.WZ_AES
    pwd = b'this is a test password'


class AbstractTestZip64InSmallFiles:
    # These tests test the ZIP64 functionality without using large files,
    # see test_zipfile64 for proper tests.

    @classmethod
    def setUpClass(cls):
        line_gen = (bytes("Test of zipfile line %d." % i, "ascii")
                    for i in range(0, FIXEDTEST_SIZE))
        cls.data = b'\n'.join(line_gen)

    def setUp(self):
        self._limit = zipfile.ZIP64_LIMIT
        self._filecount_limit = zipfile.ZIP_FILECOUNT_LIMIT
        zipfile.ZIP64_LIMIT = 1000
        zipfile.ZIP_FILECOUNT_LIMIT = 9

        # Make a source file with some lines
        with open(TESTFN, "wb") as fp:
            fp.write(self.data)

    def set_pwd_if_needed(self, zipfp):
        if self.encryption and self.pwd:
            zipfp.setpassword(self.pwd)

    def start_encryption(self, zipfp):
        if self.encryption:
            if self.pwd:
                zipfp.setpassword(self.pwd)
                if self.encryption_kwargs:
                    encryption_kwargs = self.encryption_kwargs
                else:
                    encryption_kwargs = {}
                zipfp.setencryption(
                    self.encryption,
                    **encryption_kwargs
                )

    def zip_test(self, f, compression):
        # Create the ZIP archive
        with zipfile_aes.AESZipFile(f, "w", compression, allowZip64=True) as zipfp:
            self.start_encryption(zipfp)
            zipfp.write(TESTFN, "another.name")
            zipfp.write(TESTFN, TESTFN)
            zipfp.writestr("strfile", self.data)

        # Read the ZIP archive
        with zipfile_aes.AESZipFile(f, "r", compression) as zipfp:
            self.set_pwd_if_needed(zipfp)
            self.assertEqual(zipfp.read(TESTFN), self.data)
            self.assertEqual(zipfp.read("another.name"), self.data)
            self.assertEqual(zipfp.read("strfile"), self.data)

            # Print the ZIP directory
            fp = io.StringIO()
            zipfp.printdir(fp)

            directory = fp.getvalue()
            lines = directory.splitlines()
            self.assertEqual(len(lines), 4) # Number of files + header

            self.assertIn('File Name', lines[0])
            self.assertIn('Modified', lines[0])
            self.assertIn('Size', lines[0])

            fn, date, time_, size = lines[1].split()
            self.assertEqual(fn, 'another.name')
            self.assertTrue(time.strptime(date, '%Y-%m-%d'))
            self.assertTrue(time.strptime(time_, '%H:%M:%S'))
            self.assertEqual(size, str(len(self.data)))

            # Check the namelist
            names = zipfp.namelist()
            self.assertEqual(len(names), 3)
            self.assertIn(TESTFN, names)
            self.assertIn("another.name", names)
            self.assertIn("strfile", names)

            # Check infolist
            infos = zipfp.infolist()
            names = [i.filename for i in infos]
            self.assertEqual(len(names), 3)
            self.assertIn(TESTFN, names)
            self.assertIn("another.name", names)
            self.assertIn("strfile", names)
            for i in infos:
                self.assertEqual(i.file_size, len(self.data))

            # check getinfo
            for nm in (TESTFN, "another.name", "strfile"):
                info = zipfp.getinfo(nm)
                self.assertEqual(info.filename, nm)
                self.assertEqual(info.file_size, len(self.data))

            # Check that testzip doesn't raise an exception
            zipfp.testzip()

    def test_basic(self):
        for f in get_files(self):
            self.zip_test(f, self.compression)

    def test_too_many_files(self):
        # This test checks that more than 64k files can be added to an archive,
        # and that the resulting archive can be read properly by ZipFile
        zipf = zipfile_aes.AESZipFile(TESTFN, "w", self.compression,
                                      allowZip64=True)
        zipf.debug = 100
        numfiles = 15
        for i in range(numfiles):
            zipf.writestr("foo%08d" % i, "%d" % (i**3 % 57))
        self.assertEqual(len(zipf.namelist()), numfiles)
        zipf.close()

        zipf2 = zipfile_aes.AESZipFile(TESTFN, "r", self.compression)
        self.assertEqual(len(zipf2.namelist()), numfiles)
        for i in range(numfiles):
            content = zipf2.read("foo%08d" % i).decode('ascii')
            self.assertEqual(content, "%d" % (i**3 % 57))
        zipf2.close()

    def test_too_many_files_append(self):
        zipf = zipfile_aes.AESZipFile(TESTFN, "w", self.compression,
                                      allowZip64=False)
        zipf.debug = 100
        numfiles = 9
        for i in range(numfiles):
            zipf.writestr("foo%08d" % i, "%d" % (i**3 % 57))
        self.assertEqual(len(zipf.namelist()), numfiles)
        with self.assertRaises(zipfile.LargeZipFile):
            zipf.writestr("foo%08d" % numfiles, b'')
        self.assertEqual(len(zipf.namelist()), numfiles)
        zipf.close()

        zipf = zipfile_aes.AESZipFile(TESTFN, "a", self.compression,
                                      allowZip64=False)
        zipf.debug = 100
        self.assertEqual(len(zipf.namelist()), numfiles)
        with self.assertRaises(zipfile.LargeZipFile):
            zipf.writestr("foo%08d" % numfiles, b'')
        self.assertEqual(len(zipf.namelist()), numfiles)
        zipf.close()

        zipf = zipfile_aes.AESZipFile(TESTFN, "a", self.compression,
                                      allowZip64=True)
        zipf.debug = 100
        self.assertEqual(len(zipf.namelist()), numfiles)
        numfiles2 = 15
        for i in range(numfiles, numfiles2):
            zipf.writestr("foo%08d" % i, "%d" % (i**3 % 57))
        self.assertEqual(len(zipf.namelist()), numfiles2)
        zipf.close()

        zipf2 = zipfile_aes.AESZipFile(TESTFN, "r", self.compression)
        self.assertEqual(len(zipf2.namelist()), numfiles2)
        for i in range(numfiles2):
            content = zipf2.read("foo%08d" % i).decode('ascii')
            self.assertEqual(content, "%d" % (i**3 % 57))
        zipf2.close()

    def tearDown(self):
        zipfile.ZIP64_LIMIT = self._limit
        zipfile.ZIP_FILECOUNT_LIMIT = self._filecount_limit
        unlink(TESTFN)
        unlink(TESTFN2)


class StoredTestZip64InSmallFiles(AbstractTestZip64InSmallFiles,
                                  unittest.TestCase):
    compression = zipfile.ZIP_STORED
    encryption = zipfile_aes.WZ_AES
    encryption_kwargs = {'nbits': 128}
    pwd = b'this is a test password'

    def large_file_exception_test(self, f, compression):
        with zipfile_aes.AESZipFile(f, "w", compression, allowZip64=False) as zipfp:
            self.start_encryption(zipfp)
            self.assertRaises(zipfile.LargeZipFile,
                              zipfp.write, TESTFN, "another.name")

    def large_file_exception_test2(self, f, compression):
        with zipfile_aes.AESZipFile(f, "w", compression, allowZip64=False) as zipfp:
            self.start_encryption(zipfp)
            self.assertRaises(zipfile.LargeZipFile,
                              zipfp.writestr, "another.name", self.data)

    def test_large_file_exception(self):
        for f in get_files(self):
            self.large_file_exception_test(f, zipfile.ZIP_STORED)
            self.large_file_exception_test2(f, zipfile.ZIP_STORED)

    def test_absolute_arcnames(self):
        with zipfile_aes.AESZipFile(TESTFN2, "w", zipfile.ZIP_STORED,
                                    allowZip64=True) as zipfp:
            self.start_encryption(zipfp)
            zipfp.write(TESTFN, "/absolute")

        with zipfile_aes.AESZipFile(TESTFN2, "r", zipfile.ZIP_STORED) as zipfp:
            self.set_pwd_if_needed(zipfp)
            self.assertEqual(zipfp.namelist(), ["absolute"])

    def test_append(self):
        # Test that appending to the Zip64 archive doesn't change
        # extra fields of existing entries.
        with zipfile_aes.AESZipFile(TESTFN2, "w", allowZip64=True) as zipfp:
            self.start_encryption(zipfp)
            zipfp.writestr("strfile", self.data)
        with zipfile_aes.AESZipFile(TESTFN2, "r", allowZip64=True) as zipfp:
            self.set_pwd_if_needed(zipfp)
            zinfo = zipfp.getinfo("strfile")
            extra = zinfo.extra
        with zipfile_aes.AESZipFile(TESTFN2, "a", allowZip64=True) as zipfp:
            self.start_encryption(zipfp)
            zipfp.writestr("strfile2", self.data)
        with zipfile_aes.AESZipFile(TESTFN2, "r", allowZip64=True) as zipfp:
            self.set_pwd_if_needed(zipfp)
            zinfo = zipfp.getinfo("strfile")
            self.assertEqual(zinfo.extra, extra)


@requires_zlib
class DeflateTestZip64InSmallFiles(AbstractTestZip64InSmallFiles,
                                   unittest.TestCase):
    compression = zipfile.ZIP_DEFLATED
    encryption = zipfile_aes.WZ_AES
    encryption_kwargs = {'nbits': 128}
    pwd = b'this is a test password'


@requires_bz2
class Bzip2TestZip64InSmallFiles(AbstractTestZip64InSmallFiles,
                                 unittest.TestCase):
    compression = zipfile.ZIP_BZIP2
    encryption = zipfile_aes.WZ_AES
    encryption_kwargs = {'nbits': 128}
    pwd = b'this is a test password'


@requires_lzma
class LzmaTestZip64InSmallFiles(AbstractTestZip64InSmallFiles,
                                unittest.TestCase):
    compression = zipfile.ZIP_LZMA
    encryption = zipfile_aes.WZ_AES
    encryption_kwargs = {'nbits': 128}
    pwd = b'this is a test password'


# Named copies of the invariant byte fixtures used by WZAESKnownFileTests
# above (they are defined inline there, per test). They are reproduced here
# byte-for-byte so the verify-first tests can iterate over all of them.
_KNOWN_GOOD_AE1 = (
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
_KNOWN_BAD_HMAC_AE1 = (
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
_KNOWN_BAD_HMAC_AE2 = (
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
_KNOWN_BAD_CRC_AE1 = (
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
_KNOWN_BAD_CRC_AE2 = (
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
_KNOWN_ZERO_CRC_AE2 = (
    b'PK\x03\x04\x14\x00\x01\x00c\x00\x00\x00!\x00\x00\x00\x00\x00C\x00\x00\x00'
    b'\'\x00\x00\x00\x08\x00\x0b\x00test.txt\x01\x99\x07\x00\x02\x00AE'
    b'\x03\x00\x00\xe5G\xf2Z"[\xd0\xce\x96\xb7\xb3\xf6\x85\x8f|\x05'
    b'\xa9\xdaBGz:!\xde\xa6\x9a\xb7\x81A\x8e\x82\xfd)6|\x84\xf93\x0ecU'
    b'\xa7\x07v\xe19\x18A\x94GmQ\xc5Y\x12\xb0\x05=\xbb\xd2\x9bi\x873'
    b'\xb9\xbd\xf1PK\x01\x02\x14\x03\x14\x00\x01\x00c\x00\x00\x00!\x00'
    b'\x00\x00\x00\x00C\x00\x00\x00\'\x00\x00\x00\x08\x00\x0b\x00\x00\x00\x00\x00'
    b'\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00test.txt\x01\x99\x07\x00'
    b'\x02\x00AE\x03\x00\x00PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00'
    b'A\x00\x00\x00t\x00\x00\x00\x00\x00'
)
_KNOWN_PLAINTEXT = b'This is a test file for AES encryption.'
_KNOWN_FIXTURES = {
    'good_ae1': (_KNOWN_GOOD_AE1, True),
    'zero_crc_ae2': (_KNOWN_ZERO_CRC_AE2, True),
    'bad_hmac_ae1': (_KNOWN_BAD_HMAC_AE1, False),
    'bad_hmac_ae2': (_KNOWN_BAD_HMAC_AE2, False),
    'bad_crc_ae1': (_KNOWN_BAD_CRC_AE1, False),
    'bad_crc_ae2': (_KNOWN_BAD_CRC_AE2, False),
}


@requires_pycrypto
class WZAESVerifyFirstKnownFileTests(unittest.TestCase):
    """verify_first=True against the invariant AES files.

    The fixtures live in this module; these tests assert that verify-first
    accepts exactly the members a normal read accepts and rejects the ones a
    normal read rejects, but rejects them from open() instead of while
    delivering plaintext.
    """

    def tearDown(self):
        try:
            unlink(TESTFN)
        except FileNotFoundError:
            pass

    def _write(self, data):
        fname = TESTFN
        with open(fname, 'wb') as fp:
            fp.write(data)
        return fname

    def test_known_good_matches_default(self):
        for name in ('good_ae1', 'zero_crc_ae2'):
            data, _ = _KNOWN_FIXTURES[name]
            fname = self._write(data)
            with zipfile_aes.AESZipFile(fname) as zipfp:
                zf = zipfile_aes.AESZipFile(fname)
                try:
                    zf.setpassword(b'test')
                    default = zf.read('test.txt')
                finally:
                    zf.close()
                zipfp.setpassword(b'test')
                verified = zipfp.read('test.txt', verify_first=True)
            self.assertEqual(default, _KNOWN_PLAINTEXT, name)
            self.assertEqual(verified, default, name)

    def test_bad_hmac_rejected_before_any_plaintext(self):
        for name in ('bad_hmac_ae1', 'bad_hmac_ae2'):
            data, _ = _KNOWN_FIXTURES[name]
            fname = self._write(data)
            with zipfile_aes.AESZipFile(fname) as zipfp:
                zipfp.setpassword(b'test')
                with self.assertRaises(zipfile_aes.BadZipFile) as ctx:
                    zipfp.open('test.txt', verify_first=True)
                self.assertIn('Bad HMAC check', str(ctx.exception), name)

    def test_bad_crc_rejected_before_any_plaintext(self):
        for name in ('bad_crc_ae1', 'bad_crc_ae2'):
            data, _ = _KNOWN_FIXTURES[name]
            fname = self._write(data)
            with zipfile_aes.AESZipFile(fname) as zipfp:
                zipfp.setpassword(b'test')
                with self.assertRaises(zipfile_aes.BadZipFile) as ctx:
                    zipfp.open('test.txt', verify_first=True)
                self.assertIn('Bad CRC-32', str(ctx.exception), name)

    def test_bad_password_rejected_before_any_plaintext(self):
        fname = self._write(_KNOWN_GOOD_AE1)
        with zipfile_aes.AESZipFile(fname) as zipfp:
            with self.assertRaises(RuntimeError):
                zipfp.open('test.txt', pwd=b'wrong', verify_first=True)

    def test_truncated_member_rejected(self):
        # Physically truncate the archive after it has been parsed. The
        # metadata is still in memory, but the member's ciphertext tail is gone.
        # A default open would surface the damage only after handing out
        # plaintext; verify-first must refuse before returning a handle.
        fname = self._write(_KNOWN_GOOD_AE1)
        zf = zipfile_aes.AESZipFile(fname)
        try:
            zf.setpassword(b'test')
            # 30 (local header) + 8 (name) + 18 (salt/verify) + 5 of 39
            # ciphertext bytes leaves the member badly truncated.
            with open(fname, 'r+b') as fp:
                fp.truncate(30 + 8 + 18 + 5)
            with self.assertRaises(zipfile_aes.BadZipFile):
                zf.open('test.txt', verify_first=True)
        finally:
            zf.close()

    def test_default_mode_error_timing_unchanged(self):
        # The default path still raises from read(), not open(); verify-first
        # raises from open(). Both report the same error class.
        for name in ('bad_hmac_ae1', 'bad_hmac_ae2', 'bad_crc_ae1',
                     'bad_crc_ae2'):
            data, _ = _KNOWN_FIXTURES[name]
            fname = self._write(data)
            with zipfile_aes.AESZipFile(fname) as zipfp:
                zipfp.setpassword(b'test')
                with self.assertRaises(zipfile_aes.BadZipFile):
                    zipfp.read('test.txt')

    def test_large_member_plaintext_never_escapes_on_bad_hmac(self):
        # For a member larger than one internal read, the default path hands
        # out plaintext before the HMAC check at EOF fails. Verify-first must
        # refuse at open() and yield nothing. This is the core guarantee.
        buf = io.BytesIO()
        with zipfile_aes.AESZipFile(buf, 'w', compression=zipfile.ZIP_STORED) \
                as zf:
            zf.setpassword(b'test')
            zf.setencryption(zipfile_aes.WZ_AES)
            zf.writestr('big.bin', b'TOPSECRET-' * 40000)
        data = bytearray(buf.getvalue())
        cd = data.find(b'PK\x01\x02')
        data[cd - 10] ^= 0xFF  # corrupt a byte of the 10-byte HMAC tag
        bad = bytes(data)

        with zipfile_aes.AESZipFile(io.BytesIO(bad)) as zf:
            zf.setpassword(b'test')
            handle = zf.open('big.bin')
            leaked = 0
            try:
                while True:
                    chunk = handle.read(64 * 1024)
                    if not chunk:
                        break
                    leaked += len(chunk)
            except zipfile_aes.BadZipFile:
                pass
            handle.close()
        self.assertGreater(leaked, 0)  # documents the default-mode leak

        with zipfile_aes.AESZipFile(io.BytesIO(bad)) as zf:
            zf.setpassword(b'test')
            with self.assertRaises(zipfile_aes.BadZipFile):
                zf.open('big.bin', verify_first=True)

    def test_accepts_zipinfo_and_read_helper(self):
        fname = self._write(_KNOWN_GOOD_AE1)
        with zipfile_aes.AESZipFile(fname) as zipfp:
            zipfp.setpassword(b'test')
            info = zipfp.getinfo('test.txt')
            with zipfp.open(info, verify_first=True) as fh:
                self.assertTrue(fh.readable())
                self.assertTrue(fh.seekable())
                self.assertEqual(fh.read(4), _KNOWN_PLAINTEXT[:4])
                fh.seek(0)
                self.assertEqual(fh.read(), _KNOWN_PLAINTEXT)
            self.assertEqual(
                zipfp.read('test.txt', verify_first=True), _KNOWN_PLAINTEXT)


@requires_pycrypto
class WZAESVerifyFirstRoundTripTests(unittest.TestCase):
    """Default and verify-first reads agree over generated archives."""

    pwd = b'round trip'

    def _archive(self, compression, payload, nbits=256, version=None):
        buf = io.BytesIO()
        kwargs = {}
        if version is not None:
            kwargs['force_wz_aes_version'] = version
        with zipfile_aes.AESZipFile(buf, 'w', compression=compression) as zf:
            zf.setpassword(self.pwd)
            zf.setencryption(zipfile_aes.WZ_AES, nbits=nbits, **kwargs)
            zf.writestr('target.bin', payload)
            zf.writestr('neighbour.bin', os.urandom(1000))
        return buf.getvalue()

    def test_sizes_and_settings(self):
        sizes = (0, 1, 20, 21, 4095, 4096, 4097, 200000)
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for size in sizes:
                payload = os.urandom(size)
                for nbits in (128, 192, 256):
                    for version in (None, 1, 2):
                        data = self._archive(
                            compression, payload, nbits, version)
                        with zipfile_aes.AESZipFile(io.BytesIO(data)) as zf:
                            zf.setpassword(self.pwd)
                            default = zf.read('target.bin')
                            verified = zf.read(
                                'target.bin', verify_first=True)
                        self.assertEqual(default, payload)
                        self.assertEqual(verified, payload)

    def test_middle_seeks(self):
        payload = bytes((i * 11 + 5) % 256 for i in range(200000))
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            data = self._archive(compression, payload)
            with zipfile_aes.AESZipFile(io.BytesIO(data)) as zf:
                zf.setpassword(self.pwd)
                with zf.open('target.bin', verify_first=True) as fh:
                    for pos in (100000, 5, 199990, 70000, 0, 123456):
                        fh.seek(pos)
                        self.assertEqual(
                            fh.read(16), payload[pos:pos + 16], pos)
                    for _ in range(10):
                        fh.seek(0)
                        self.assertEqual(fh.read(5), payload[:5])
                        fh.seek(len(payload) - 10)
                        self.assertEqual(fh.read(10), payload[-10:])


@requires_pycrypto
class WZAESVerifyFirstIsolationTests(unittest.TestCase):
    """The handle returned by verify_first must only serve verified bytes."""

    pwd = b'verify first pwd'

    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.close(fd)
        self.payload = bytes((i * 7 + 3) % 256 for i in range(300000))
        with zipfile_aes.AESZipFile(
                self.path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.setpassword(self.pwd)
            zf.setencryption(zipfile_aes.WZ_AES)
            zf.writestr('member.bin', self.payload)

    def tearDown(self):
        try:
            unlink(self.path)
        except FileNotFoundError:
            pass

    def test_external_truncation_does_not_affect_handle(self):
        zf = zipfile_aes.AESZipFile(self.path)
        zf.setpassword(self.pwd)
        try:
            handle = zf.open('member.bin', verify_first=True)
            with open(self.path, 'r+b') as f:
                f.truncate(100)
            self.assertEqual(handle.read(), self.payload)
            handle.seek(0)
            self.assertEqual(handle.read(10), self.payload[:10])
            handle.close()
        finally:
            zf.close()

    def test_external_overwrite_does_not_affect_seeks(self):
        zf = zipfile_aes.AESZipFile(self.path)
        zf.setpassword(self.pwd)
        try:
            handle = zf.open('member.bin', verify_first=True)
            with open(self.path, 'r+b') as f:
                f.seek(0)
                f.write(b'\x00' * 4096)
            for pos in (0, 150000, 5, 299990, 123456, 1):
                handle.seek(pos)
                expected = self.payload[pos:pos + 16]
                self.assertEqual(handle.read(16), expected, pos)
            handle.seek(0)
            self.assertEqual(handle.read(), self.payload)
            handle.close()
        finally:
            zf.close()


@requires_pycrypto
class WZAESConditionalCRCMemoryTests(unittest.TestCase):
    """Conditional-CRC writes to unseekable streams stay memory-bounded.

    The AES version of a 16 MiB member is decided against an 8 MiB
    threshold while the member is streamed to an unseekable disk file;
    the encrypted member data waiting on the version decision must be
    spooled to a temporary file, not held in memory.
    """

    pwd = b'memory test'
    chunk = 64 * 1024
    threshold = 8 * 1024 * 1024
    member_size = 16 * 1024 * 1024
    limit = 4 * 1024 * 1024

    def _write_member(self, compression):
        # The block is built before the traced region; writing it must
        # not accumulate per-write data in memory.
        block = os.urandom(self.chunk)
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            with open(path, 'wb') as raw:
                zf = zipfile_aes.AESZipFile(
                    Unseekable(raw), 'w', compression=compression)
                try:
                    zf.setpassword(self.pwd)
                    zf.setencryption(
                        zipfile_aes.WZ_AES,
                        conditionally_include_crc=True,
                        min_bytes_to_include_crc=self.threshold,
                    )
                    tracemalloc.start()
                    try:
                        base = tracemalloc.get_traced_memory()[0]
                        handle = zf.open('big.bin', 'w')
                        for _ in range(self.member_size // self.chunk):
                            handle.write(block)
                        handle.close()
                        peak = tracemalloc.get_traced_memory()[1]
                    finally:
                        tracemalloc.stop()
                finally:
                    zf.close()
            self.assertLessEqual(peak - base, self.limit)
            with zipfile_aes.AESZipFile(path) as zf:
                zf.setpassword(self.pwd)
                zinfo = zf.NameToInfo['big.bin']
                self.assertEqual(
                    zinfo.wz_aes_version, zipfile_aes.WZ_AES_V1)
                self.assertEqual(zinfo.file_size, self.member_size)
                self.assertEqual(zf.read('big.bin'),
                                 block * (self.member_size // self.chunk))
        finally:
            unlink(path)

    def test_conditional_crc_write_bounded_memory(self):
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                self._write_member(compression)


@requires_pycrypto
class WZAESVerifyFirstMemoryTests(unittest.TestCase):
    """Memory stays bounded while large members are streamed."""

    pwd = b'memory test'
    chunk = 64 * 1024
    limit = 8 * 1024 * 1024

    def _roundtrip(self, compression, size):
        data = os.urandom(size)
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            with zipfile_aes.AESZipFile(
                    path, 'w', compression=compression) as zf:
                zf.setpassword(self.pwd)
                zf.setencryption(zipfile_aes.WZ_AES)
                zf.writestr('big.bin', data)
            tmpdir = tempfile.mkdtemp()
            try:
                zf = zipfile_aes.AESZipFile(path, verify_tempdir=tmpdir)
                zf.setpassword(self.pwd)
                try:
                    tracemalloc.start()
                    try:
                        base = tracemalloc.get_traced_memory()[0]
                        handle = zf.open('big.bin', verify_first=True)
                        read = 0
                        while True:
                            block = handle.read(self.chunk)
                            if not block:
                                break
                            read += len(block)
                        peak = tracemalloc.get_traced_memory()[1]
                    finally:
                        tracemalloc.stop()
                    self.assertEqual(read, size)
                    self.assertLessEqual(peak - base, self.limit)
                    handle.close()
                finally:
                    zf.close()
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)
        finally:
            unlink(path)

    def test_streams_with_bounded_memory(self):
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            self._roundtrip(compression, 8 * 1024 * 1024)
            self._roundtrip(compression, 64 * 1024 * 1024)


@requires_pycrypto
class WZAESVerifyFirstSpoolTests(unittest.TestCase):
    """The verify-first spool must never hold plaintext."""

    pwd = b'spool pwd'
    marker = b'UNMISTAKABLE-PLAINTEXT-MARKER'

    def test_spool_holds_ciphertext_only(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        tmpdir = tempfile.mkdtemp()
        try:
            with zipfile_aes.AESZipFile(
                    path, 'w', compression=zipfile.ZIP_STORED) as zf:
                zf.setpassword(self.pwd)
                zf.setencryption(zipfile_aes.WZ_AES)
                zf.writestr('plain.bin', self.marker * 500)
            zf = zipfile_aes.AESZipFile(path, verify_tempdir=tmpdir)
            zf.setpassword(self.pwd)
            try:
                handle = zf.open('plain.bin', verify_first=True)
                spooled = os.listdir(tmpdir)
                self.assertTrue(spooled)
                for name in spooled:
                    with open(os.path.join(tmpdir, name), 'rb') as f:
                        self.assertNotIn(self.marker, f.read())
                self.assertEqual(handle.read(), self.marker * 500)
                handle.close()
                # Closing the handle releases the spool.
                self.assertEqual(os.listdir(tmpdir), [])
            finally:
                zf.close()
        finally:
            unlink(path)
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
