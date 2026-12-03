import io
import os
import struct
import sys

if sys.version_info[0:2] < (3, 6):
    import pathlib

from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.Cipher import AES
from Cryptodome.Hash import HMAC
from Cryptodome.Hash.SHA1 import SHA1Hash
from Cryptodome.Util import Counter
from Cryptodome import Random

from .zipfile import (
    ZIP_BZIP2,
    ZIP_DEFLATED,
    ZIP_LZMA,
    ZIP_STORED,
    BadZipFile,
    BaseZipDecrypter,
    ZipFile,
    ZipInfo,
    ZipExtFile,
    _ECD_COMMENT,
    _ECD_COMMENT_SIZE,
    _ECD_DISK_NUMBER,
    _ECD_DISK_START,
    _ECD_ENTRIES_THIS_DISK,
    _ECD_ENTRIES_TOTAL,
    _ECD_LOCATION,
    _ECD_OFFSET,
    _ECD_SIGNATURE,
    _ECD_SIZE,
    _EndRecData64,
    _ZipWriteFile,
    sizeEndCentDir,
    sizeEndCentDir64,
    sizeEndCentDir64Locator,
    stringCentralDir,
    stringEndArchive,
    stringEndArchive64,
    structEndArchive,
)

WZ_AES = 'WZ_AES'
WZ_AES_COMPRESS_TYPE = 99
WZ_AES_V1 = 0x0001
WZ_AES_V2 = 0x0002
WZ_AES_VENDOR_ID = b'AE'

EXTRA_WZ_AES = 0x9901

WZ_SALT_LENGTHS = {
    1: 8,   # 128 bit
    2: 12,  # 192 bit
    3: 16,  # 256 bit
}
WZ_KEY_LENGTHS = {
    1: 16,  # 128 bit
    2: 24,  # 192 bit
    3: 32,  # 256 bit
}


class AESZipDecrypter(BaseZipDecrypter):

    hmac_size = 10

    def __init__(self, zinfo, pwd, encryption_header):
        self.filename = zinfo.filename

        key_length = WZ_KEY_LENGTHS[zinfo.wz_aes_strength]
        salt_length = WZ_SALT_LENGTHS[zinfo.wz_aes_strength]

        salt = struct.unpack(
            "<{}s".format(salt_length),
            encryption_header[:salt_length]
        )[0]
        pwd_verify_length = 2
        pwd_verify = encryption_header[salt_length:]
        dkLen = 2*key_length + pwd_verify_length
        keymaterial = PBKDF2(pwd, salt, count=1000, dkLen=dkLen)

        encpwdverify = keymaterial[2*key_length:]
        if encpwdverify != pwd_verify:
            raise RuntimeError("Bad password for file %r" % zinfo.filename)

        enckey = keymaterial[:key_length]
        self.decypter = AES.new(
            enckey,
            AES.MODE_CTR,
            counter=Counter.new(nbits=128, little_endian=True)
        )
        encmac_key = keymaterial[key_length:2*key_length]
        self.hmac = HMAC.new(encmac_key, digestmod=SHA1Hash())

    @staticmethod
    def encryption_header_length(zinfo):
        # salt_length + pwd_verify_length
        salt_length = WZ_SALT_LENGTHS[zinfo.wz_aes_strength]
        return salt_length + 2

    def decrypt(self, data):
        self.hmac.update(data)
        return self.decypter.decrypt(data)

    def check_hmac(self, hmac_check):
        if self.hmac.digest()[:10] != hmac_check:
            raise BadZipFile("Bad HMAC check for file %r" % self.filename)


class BaseZipEncrypter:

    def update_zipinfo(self, zipinfo):
        """Called when zip entry is opened for write and the encrypted is configured."""
        raise NotImplementedError(
            'BaseZipEncrypter implementations must implement `update_zipinfo`.'
        )

    def finalize_zipinfo(self, zipinfo):
        """Updates the zipinfo instance when the zip entry is being closed.

        It may be possible to update some fields based on information that
        wasn't available when update_zipinfo was called. This function should
        not change properties that would need to be written to the local file
        header if the underlying zip is not seekable as it isn't possible to
        return to the local file header to rewrite the new values.
        """
        raise NotImplementedError(
            'BaseZipEncrypter implementations must implement `finalize_zipinfo`.'
        )

    def encrypt(self, data):
        raise NotImplementedError(
            'BaseZipEncrypter implementations must implement `encrypt`.'
        )

    def encryption_header(self):
        raise NotImplementedError(
            'BaseZipEncrypter implementations must implement '
            '`encryption_header`.'
        )

    def flush(self):
        return b''


class AESZipEncrypter(BaseZipEncrypter):

    hmac_size = 10

    def __init__(
        self,
        pwd,
        nbits=256,
        force_wz_aes_version=None,
        conditionally_include_crc=None,
        min_bytes_to_include_crc=None,
    ):
        if not pwd:
            raise RuntimeError(
                '%s encryption requires a password.' % WZ_AES
            )

        if nbits not in (128, 192, 256):
            raise RuntimeError(
                "`nbits` must be one of 128, 192, 256. Got '%s'" % nbits
            )
        if conditionally_include_crc is not None:
            if (
                conditionally_include_crc is not True
                and conditionally_include_crc is not False
            ):
                raise ValueError(
                    "`conditionally_include_crc` must be True or False or None"
                )
            if conditionally_include_crc:
                if min_bytes_to_include_crc is None:
                    raise ValueError(
                        "`min_bytes_to_include_crc` must be set if `conditionally_include_crc` is True"  # noqa: E501
                    )
                if min_bytes_to_include_crc < 20:
                    raise ValueError(
                        "`min_bytes_to_include_crc` must be 20 or greater"
                    )
        if min_bytes_to_include_crc is not None and not conditionally_include_crc:
            raise ValueError(
                "`conditionally_include_crc` must be True if `min_bytes_to_include_crc` is set"
            )

        if force_wz_aes_version is not None:
            if force_wz_aes_version not in (WZ_AES_V1, WZ_AES_V2):
                raise ValueError(
                    "`force_wz_aes_version` must be WZ_AES_V1 (1) or WZ_AES_V2 (2)"
                )
            if conditionally_include_crc:
                raise ValueError(
                    "`force_wz_aes_version` and `conditionally_include_crc` must not be specified at the same time."  # noqa: E501
                )

        self.force_wz_aes_version = force_wz_aes_version
        self.conditionally_include_crc = conditionally_include_crc
        self.min_bytes_to_include_crc = min_bytes_to_include_crc
        salt_lengths = {
            128: 8,
            192: 12,
            256: 16,
        }
        self.salt_length = salt_lengths[nbits]
        key_lengths = {
            128: 16,
            192: 24,
            256: 32,
        }
        key_length = key_lengths[nbits]
        aes_strengths = {
            128: 1,
            192: 2,
            256: 3,
        }
        self.aes_strength = aes_strengths[nbits]

        self.salt = Random.new().read(self.salt_length)
        pwd_verify_length = 2
        dkLen = 2 * key_length + pwd_verify_length
        keymaterial = PBKDF2(pwd, self.salt, count=1000, dkLen=dkLen)

        self.encpwdverify = keymaterial[2*key_length:]

        enckey = keymaterial[:key_length]
        self.encrypter = AES.new(
            enckey,
            AES.MODE_CTR,
            counter=Counter.new(nbits=128, little_endian=True)
        )
        encmac_key = keymaterial[key_length:2*key_length]
        self.hmac = HMAC.new(encmac_key, digestmod=SHA1Hash())

    def compute_aes_version(self, zipinfo):
        # The only difference between version 1 and 2 is the
        # handling of the CRC values. For version 2 the CRC value
        # is not used and must be set to 0.
        # For small files, the CRC files can leak the contents of
        # the encrypted data.
        if self.force_wz_aes_version is not None:
            return self.force_wz_aes_version
        elif zipinfo.compress_type == ZIP_BZIP2:
            # For bzip2, the compression already has integrity checks
            # so CRC is not required.
            return WZ_AES_V2
        elif (
            self.conditionally_include_crc
            and zipinfo.file_size >= self.min_bytes_to_include_crc
        ):
            return WZ_AES_V1
        return WZ_AES_V2

    def update_zipinfo(self, zipinfo):
        zipinfo.wz_aes_vendor_id = WZ_AES_VENDOR_ID
        zipinfo.wz_aes_strength = self.aes_strength
        zipinfo.wz_aes_version = self.compute_aes_version(zipinfo)

    def finalize_zipinfo(self, zipinfo):
        # If we can't seek back, we have to keep the aes version we specified
        # when the local file header was written. If the file size is unknown,
        # this should be ae-2
        if not zipinfo.use_datadescripter:
            # We can go back and change the aes version we specified earlier.
            zipinfo.wz_aes_version = self.compute_aes_version(zipinfo)

    def encryption_header(self):
        return self.salt + self.encpwdverify

    def encrypt(self, data):
        data = self.encrypter.encrypt(data)
        self.hmac.update(data)
        return data

    def flush(self):
        return struct.pack('<%ds' % self.hmac_size, self.hmac.digest()[:10])


class AESZipInfo(ZipInfo):
    """Class with attributes describing each file in the ZIP archive."""

    # __slots__ on subclasses only need to contain the additional slots.
    __slots__ = (
        'wz_aes_version',
        'wz_aes_vendor_id',
        'wz_aes_strength',
        # 'wz_aes_actual_compression_type',
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.wz_aes_version = None
        self.wz_aes_vendor_id = None
        self.wz_aes_strength = None

    def decode_extra_wz_aes(self, ln, extra):
        if ln == 7:
            counts = struct.unpack("<H2sBH", extra[4: ln+4])
        else:
            raise BadZipFile(
                "Corrupt extra field %04x (size=%d)" % (EXTRA_WZ_AES, ln))

        self.wz_aes_version = counts[0]
        self.wz_aes_vendor_id = counts[1]
        # 0x01  128-bit encryption key
        # 0x02  192-bit encryption key
        # 0x03  256-bit encryption key
        self.wz_aes_strength = counts[2]

        # the compression method is the one that would otherwise have been
        # stored in the local and central headers for the file. For example, if
        # the file is imploded, this field will contain the compression code 6.
        # This is needed because a compression method of 99 is used to indicate
        # the presence of an AES-encrypted file
        self.compress_type = counts[3]
        # self.wz_aes_actual_compression_type = counts[3]

    def get_extra_decoders(self):
        extra_decoders = super().get_extra_decoders()
        extra_decoders[EXTRA_WZ_AES] = self.decode_extra_wz_aes
        return extra_decoders

    def encode_extra(self, crc, compress_type):
        wz_aes_extra = b''
        if self.wz_aes_vendor_id is not None:
            compress_type = WZ_AES_COMPRESS_TYPE

            if self.wz_aes_version == WZ_AES_V2:
                crc = 0

            wz_aes_extra = struct.pack(
                "<3H2sBH",
                EXTRA_WZ_AES,
                7,  # extra block body length: H2sBH
                self.wz_aes_version,
                self.wz_aes_vendor_id,
                self.wz_aes_strength,
                self.compress_type,
            )
        return wz_aes_extra, crc, compress_type

    def encode_local_header(self, *, crc, compress_type, extra, **kwargs):
        wz_aes_extra, crc, compress_type = self.encode_extra(
            crc, compress_type)
        return super().encode_local_header(
            crc=crc,
            compress_type=compress_type,
            extra=extra+wz_aes_extra,
            **kwargs
        )

    def encode_central_directory(self, *, crc, compress_type, extra_data,
                                 **kwargs):
        wz_aes_extra, crc, compress_type = self.encode_extra(
            crc, compress_type)
        return super().encode_central_directory(
            crc=crc,
            compress_type=compress_type,
            extra_data=extra_data+wz_aes_extra,
            **kwargs)

    def encode_datadescripter(self, zip64, crc, compress_size, file_size):
        if self.wz_aes_version == WZ_AES_V2:
            crc = 0
        return super().encode_datadescripter(zip64, crc, compress_size, file_size)


class AESZipExtFile(ZipExtFile):

    def setup_aeszipdecrypter(self):
        if not self._pwd:
            raise RuntimeError(
                'File %r is encrypted with %s encryption and requires a '
                'password.' % (self.name, WZ_AES)
            )
        encryption_header_length = AESZipDecrypter.encryption_header_length(
            self._zinfo)
        self.encryption_header = self._fileobj.read(encryption_header_length)
        # Adjust read size for encrypted files since the start of the file
        # may be used for the encryption/password information.
        self._orig_compress_left -= encryption_header_length
        # Also remove the hmac length from the end of the file.
        self._orig_compress_left -= AESZipDecrypter.hmac_size

        return AESZipDecrypter

    def setup_decrypter(self):
        if self._zinfo.wz_aes_version is not None:
            return self.setup_aeszipdecrypter()
        return super().setup_decrypter()

    def check_wz_aes(self):
        if self._zinfo.compress_type == ZIP_LZMA:
            # LZMA may have an end of stream marker or padding. Make sure we
            # read that to get the proper HMAC of the compressed byte stream.
            while self._compress_left > 0:
                data = self._read2(self.MIN_READ_SIZE)
                # but we don't want to find any more data here.
                data = self._decompressor.decompress(data)
                if data:
                    raise BadZipFile(
                        "More data found than indicated by uncompressed size for "
                        "'{}'".format(self.filename)
                    )

        hmac_check = self._fileobj.read(self._decrypter.hmac_size)
        self._decrypter.check_hmac(hmac_check)

    def check_integrity(self):
        if self._zinfo.wz_aes_version is not None:
            self.check_wz_aes()
            if self._expected_crc is not None and self._expected_crc != 0:
                # Not part of the spec but still check the CRC if it is
                # supplied when WZ_AES_V2 is specified (no CRC check and CRC
                # should be 0).
                self.check_crc()
            elif self._zinfo.wz_aes_version != WZ_AES_V2:
                # CRC value should be 0 for AES vendor version 2.
                self.check_crc()
        else:
            super().check_integrity()


# Block size used when scanning an archive backwards for the most recent
# committed end-of-central-directory record.
_TA_SCAN_BLOCK_SIZE = 1 << 20


class _TruncatedFile:
    """A read/seek view over *fp* that pretends the file ends at *size*.

    Transactional handles use this to parse the committed prefix of an
    archive that may have uncommitted bytes appended after it.
    """

    def __init__(self, fp, size):
        self._fp = fp
        self._size = size

    def seek(self, offset, whence=0):
        if whence == 2:
            return self._fp.seek(self._size + offset, 0)
        return self._fp.seek(offset, whence)

    def read(self, n=-1):
        pos = self._fp.tell()
        if pos >= self._size:
            return b''
        if n is None or n < 0:
            n = self._size - pos
        else:
            n = min(n, self._size - pos)
        return self._fp.read(n)

    def tell(self):
        return self._fp.tell()


def _read_validated_end_record(fp, location, filesize):
    """Read and validate the end-of-central-directory record at *location*.

    Returns the record (in the same 10-item layout as
    ``zipfile._EndRecData``) if a complete, self-consistent
    end-of-central-directory record sits at *location*, else None. A
    self-consistent record describes a single-disk archive whose central
    directory ends exactly where the record begins; this is what
    distinguishes a committed version's record from a torn write or from
    signature bytes that occur inside member data.
    """
    if location < 0 or location + sizeEndCentDir > filesize:
        return None
    fp.seek(location)
    data = fp.read(sizeEndCentDir)
    if len(data) != sizeEndCentDir:
        return None
    endrec = list(struct.unpack(structEndArchive, data))
    comment_size = endrec[_ECD_COMMENT_SIZE]
    end = location + sizeEndCentDir + comment_size
    if end > filesize:
        return None
    fp.seek(location + sizeEndCentDir)
    comment = fp.read(comment_size)
    if len(comment) != comment_size:
        return None
    # Resolve ZIP64 values the same way the standard parser does.
    try:
        endrec = _EndRecData64(_TruncatedFile(fp, end), location - end, endrec)
    except BadZipFile:
        return None
    if endrec[_ECD_DISK_NUMBER] or endrec[_ECD_DISK_START]:
        return None
    if endrec[_ECD_ENTRIES_THIS_DISK] != endrec[_ECD_ENTRIES_TOTAL]:
        return None
    concat = location - endrec[_ECD_SIZE] - endrec[_ECD_OFFSET]
    if endrec[_ECD_SIGNATURE] == stringEndArchive64:
        # The ZIP64 end-of-archive records sit between the central
        # directory and this record.
        concat -= (sizeEndCentDir64 + sizeEndCentDir64Locator)
    if concat != 0:
        return None
    if endrec[_ECD_ENTRIES_TOTAL]:
        fp.seek(endrec[_ECD_OFFSET])
        if fp.read(len(stringCentralDir)) != stringCentralDir:
            return None
    # The record and its comment must not contain another end-of-central-
    # directory signature, so that parsing the committed prefix finds
    # exactly this record.
    if stringEndArchive in (data + comment)[1:]:
        return None
    endrec.append(comment)
    endrec.append(location)
    return endrec


def _find_committed_end_record(fp):
    """Locate the most recent committed end-of-central-directory record.

    A transactionally appended archive keeps every committed version's
    central directory and end record inside the file; uncommitted bytes
    may follow them. The version visible to a new handle is the last
    complete, self-consistent end-of-central-directory record in the
    file. Returns the same 10-item list as ``zipfile._EndRecData``, or
    None if no such record exists.
    """
    fp.seek(0, 2)
    filesize = fp.tell()
    pos = filesize
    tail = b''
    sig_span = len(stringEndArchive) - 1
    while pos > 0:
        read_size = min(pos, _TA_SCAN_BLOCK_SIZE)
        pos -= read_size
        fp.seek(pos)
        block = fp.read(read_size)
        if len(block) < read_size:
            # The file shrank underneath us (a concurrent commit truncated
            # uncommitted bytes). Positions are absolute, so the bytes we
            # did get are still correctly placed.
            filesize = pos + len(block)
        data = block + tail
        start = data.rfind(stringEndArchive, 0, read_size + sig_span)
        while start >= 0:
            endrec = _read_validated_end_record(fp, pos + start, filesize)
            if endrec is not None:
                return endrec
            start = data.rfind(stringEndArchive, 0, start)
        tail = data[:sig_span]
    return None


def _try_lock_file(fp):
    """Attempt an exclusive, non-blocking, process-wide lock on *fp*.

    Returns True if the lock was taken. The lock is advisory and is
    released automatically when the file descriptor is closed or the
    process exits.
    """
    if os.name == 'posix':
        import fcntl
        try:
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
    elif os.name == 'nt':
        import msvcrt
        try:
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
    # Platforms without a usable locking primitive proceed unlocked.
    return True


def _unlock_file(fp):
    if os.name == 'posix':
        import fcntl
        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
    elif os.name == 'nt':
        import msvcrt
        pos = fp.tell()
        try:
            fp.seek(0)
            msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            fp.seek(pos)


class _TransactionalZipWriteFile(_ZipWriteFile):
    """A write handle that marks its batch undeliverable on any failure."""

    def write(self, data):
        try:
            return super().write(data)
        except Exception:
            self._zipfile._ta_broken = True
            raise

    def close(self):
        try:
            super().close()
        except Exception:
            self._zipfile._ta_broken = True
            raise


class AESZipFile(ZipFile):
    """A ZipFile that reads and writes WinZip AES encrypted members.

    With ``transactional_append=True`` the archive is treated as a
    sequence of committed batches:

    * Only modes ``'r'`` and ``'a'`` are accepted, and ``file`` must be a
      filesystem path to an existing ZIP archive; anything else raises
      ``ValueError``.
    * A handle opened with ``mode='r'`` pins the version that was
      committed when it was opened: ``infolist()`` and ``open()`` keep
      serving that version even if another process commits afterwards.
    * A handle opened with ``mode='a'`` stages one new batch. Members
      are written with ``open(name, 'w')``, ``write()`` and
      ``writestr()`` as usual, but nothing becomes visible to other
      handles until ``commit_append()`` publishes the whole batch
      atomically. Only one appender may hold the path open at a time.
    * Closing an appender (or the process exiting) without
      ``commit_append()`` leaves the previously committed version
      intact; the next handle continues from it.

    See ``commit_append()`` for the batch rules.
    """

    zipinfo_cls = AESZipInfo
    zipextfile_cls = AESZipExtFile

    # Compression methods whose members verify-first supports for now.
    verify_first_compress_types = (ZIP_STORED, ZIP_DEFLATED)

    # Transactional-append state. Class-level defaults keep close() and
    # __del__ safe on instances whose __init__ did not complete.
    _ta_active = False
    _ta_committed = False
    _ta_broken = False
    _ta_write_started = False
    _ta_lock_held = False

    def __init__(self, file, mode="r", compression=ZIP_STORED,
                 allowZip64=True, compresslevel=None, *,
                 strict_timestamps=True, verify_tempdir=None,
                 encryption=None, encryption_kwargs=None,
                 transactional_append=False):
        if transactional_append:
            if mode not in ('r', 'a'):
                raise ValueError(
                    "transactional_append=True requires mode 'r' or 'a', "
                    "got %r" % (mode,))
            if sys.version_info[0:2] >= (3, 6):
                if isinstance(file, os.PathLike):
                    file = os.fspath(file)
            else:
                if isinstance(file, pathlib.PurePath):
                    file = str(file)
            if not isinstance(file, str):
                raise ValueError(
                    "transactional_append=True requires a filesystem "
                    "path, not a file object")
            self._ta_active = True
            # Open as a reader first: this pins the committed version and
            # validates the archive without the append-to-non-zip
            # fallback that mode 'a' would otherwise apply.
            super().__init__(
                file, 'r', compression=compression, allowZip64=allowZip64,
                compresslevel=compresslevel,
                strict_timestamps=strict_timestamps,
                verify_tempdir=verify_tempdir)
            if mode == 'a':
                self._ta_upgrade_to_appender()
            self.zipwritefile_cls = _TransactionalZipWriteFile
        else:
            super().__init__(
                file, mode, compression=compression, allowZip64=allowZip64,
                compresslevel=compresslevel,
                strict_timestamps=strict_timestamps,
                verify_tempdir=verify_tempdir)
        self.encryption = encryption
        self.encryption_kwargs = encryption_kwargs

    def _RealGetContents(self):
        """Read in the table of contents for the ZIP file."""
        if not self._ta_active:
            super()._RealGetContents()
            return
        endrec = _find_committed_end_record(self.fp)
        if endrec is None:
            raise BadZipFile("File is not a zip file")
        committed_size = (endrec[_ECD_LOCATION] + sizeEndCentDir
                          + len(endrec[_ECD_COMMENT]))
        # Parse the committed prefix only; uncommitted bytes that may
        # follow it are invisible to this handle.
        committed_view = _TruncatedFile(self.fp, committed_size)
        real_fp, self.fp = self.fp, committed_view
        try:
            super()._RealGetContents()
        finally:
            self.fp = real_fp
        # New members are appended after the committed archive instead of
        # overwriting its central directory, so the previous version
        # stays readable until the batch is committed.
        self.start_dir = committed_size

    def _ta_upgrade_to_appender(self):
        """Switch the just-opened read handle into the single appender."""
        new_fp = io.open(self.filename, 'r+b')
        old_fp = self.fp
        self.fp = new_fp
        old_fp.close()
        self.mode = 'a'
        try:
            self._ta_acquire_lock()
        except Exception:
            fp = self.fp
            self.fp = None
            self._fpclose(fp)
            raise
        self.fp.seek(self.start_dir)

    def _ta_acquire_lock(self):
        if _try_lock_file(self.fp):
            self._ta_lock_held = True
            return
        raise RuntimeError(
            "another transactional appender already has %r open"
            % (self.filename,))

    def _ta_check_batch_writable(self):
        if self.mode != 'a':
            return
        if self._ta_committed:
            raise RuntimeError(
                "cannot write to a transactional append batch after "
                "commit_append(); open a new appender for the next batch")
        if not self.pwd:
            raise RuntimeError(
                "transactional append requires a password; call "
                "setpassword() before writing")
        if self.encryption != WZ_AES:
            raise RuntimeError(
                "transactional append requires %s encryption; call "
                "setencryption(WZ_AES, ...) before writing" % (WZ_AES,))

    def setpassword(self, pwd):
        """Set default password for encrypted files."""
        if self._ta_active and self._ta_write_started:
            raise RuntimeError(
                "cannot call setpassword() after the first write handle "
                "of a transactional append batch was opened")
        super().setpassword(pwd)

    def setencryption(self, encryption, **kwargs):
        if self._ta_active and self._ta_write_started:
            raise RuntimeError(
                "cannot call setencryption() after the first write "
                "handle of a transactional append batch was opened")
        super().setencryption(encryption, **kwargs)

    def _open_to_write(self, zinfo, force_zip64=False, pwd=None):
        if not self._ta_active:
            return super()._open_to_write(
                zinfo, force_zip64=force_zip64, pwd=pwd)
        self._ta_check_batch_writable()
        handle = super()._open_to_write(
            zinfo, force_zip64=force_zip64, pwd=pwd)
        # The batch password and encryption settings are frozen once the
        # first write handle opened successfully.
        self._ta_write_started = True
        return handle

    def _writecheck(self, zinfo):
        """Check for errors before writing a file to the archive."""
        if self._ta_active and zinfo.filename in self.NameToInfo:
            raise ValueError(
                "duplicate name %r: a transactional append batch cannot "
                "replace or repeat archive members" % (zinfo.filename,))
        super()._writecheck(zinfo)

    def write(self, filename, arcname=None,
              compress_type=None, compresslevel=None):
        """Put the bytes from filename into the archive under the name
        arcname."""
        if self._ta_active:
            self._ta_check_batch_writable()
        return super().write(
            filename, arcname, compress_type=compress_type,
            compresslevel=compresslevel)

    def commit_append(self):
        """Publish the staged batch atomically and return None.

        Every member whose write handle was closed (with its encryption
        authentication trailer written out) becomes visible to newly
        opened handles as one unit. A handle that exits or is closed
        without committing leaves the previously committed version
        untouched; a handle that exits *during* this call leaves either
        the complete previous version or the complete new version
        behind.

        Raises RuntimeError if a write handle is still open, if a member
        write failed during this batch, or if this batch was already
        committed.
        """
        if not self._ta_active or self.mode != 'a':
            raise RuntimeError(
                "commit_append() requires an AESZipFile opened with "
                "mode='a' and transactional_append=True")
        if self._ta_committed:
            raise RuntimeError(
                "this transactional append batch was already committed")
        if self.fp is None:
            raise RuntimeError(
                "attempt to commit a transactional append batch that "
                "was already closed")
        if self._writing:
            raise RuntimeError(
                "cannot commit a transactional append batch while a "
                "writing handle is open; close the writing handle first")
        if self._ta_broken:
            raise RuntimeError(
                "cannot commit a transactional append batch: a member "
                "write failed during this batch")
        with self._lock:
            # Flush the staged member data before publishing the new
            # central directory over it.
            self.fp.seek(self.start_dir)
            self.fp.flush()
            os.fsync(self.fp.fileno())
            self._write_end_record()
            # Drop any bytes left over from an interrupted earlier
            # attempt, so the committed archive ends at its end record.
            self.fp.truncate()
            self.fp.flush()
            os.fsync(self.fp.fileno())
        self._ta_committed = True
        return None

    def close(self):
        """Close the file.

        Unlike a plain ZipFile, a transactional appender never writes
        the central directory here: only commit_append() publishes a
        batch. Closing without committing discards the staged batch.
        """
        if not self._ta_active:
            super().close()
            return
        if self.fp is None:
            return
        if self._writing:
            raise ValueError("Can't close the ZIP file while there is "
                             "an open writing handle on it. "
                             "Close the writing handle before closing "
                             "the zip.")
        fp = self.fp
        self.fp = None
        try:
            if self._ta_lock_held:
                _unlock_file(fp)
        except Exception:
            pass
        self._ta_lock_held = False
        self._fpclose(fp)

    def _verify_first_check_supported(self, zinfo):
        if zinfo.wz_aes_version is None:
            raise NotImplementedError(
                "verify_first=True is only supported for %s encrypted "
                "members; %r is not encrypted" % (WZ_AES, zinfo.filename))
        if zinfo.wz_aes_version not in (WZ_AES_V1, WZ_AES_V2):
            raise NotImplementedError(
                "verify_first=True does not support %s vendor version %r "
                "for %r" % (WZ_AES, zinfo.wz_aes_version, zinfo.filename))
        if zinfo.compress_type not in self.verify_first_compress_types:
            raise NotImplementedError(
                "verify_first=True supports ZIP_STORED and ZIP_DEFLATED "
                "members; %r uses compression type %r"
                % (zinfo.filename, zinfo.compress_type))

    def get_encrypter(self):
        if self.encryption == WZ_AES:
            if self.encryption_kwargs is None:
                encryption_kwargs = {}
            else:
                encryption_kwargs = self.encryption_kwargs

            return AESZipEncrypter(pwd=self.pwd, **encryption_kwargs)
