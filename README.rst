pyzipper
========

A replacement for Python's ``zipfile`` that can read and write AES encrypted
zip files. Forked from Python 3.7's ``zipfile`` module, it features the same
``zipfile`` API from that time (most notably, lacking support for
``pathlib``-compatible wrappers that were introduced in Python 3.8).

Installation
------------

.. code-block:: bash

   pip install pyzipper


Usage
-----

.. code-block:: python

   import pyzipper

   secret_password = b'lost art of keeping a secret'

   with pyzipper.AESZipFile('new_test.zip',
                            'w',
                            compression=pyzipper.ZIP_LZMA,
                            encryption=pyzipper.WZ_AES) as zf:
       zf.setpassword(secret_password)
       zf.writestr('test.txt', "What ever you do, don't tell anyone!")

   with pyzipper.AESZipFile('new_test.zip') as zf:
       zf.setpassword(secret_password)
       my_secrets = zf.read('test.txt')


Verified reads (``verify_first``)
---------------------------------

A normal read of an AES-encrypted member only discovers a corrupt HMAC (or,
for AE-1, a bad CRC) when it reaches the end of the member. Until then the
already-decrypted plaintext has been handed to the caller. When the plaintext
is going straight into a parser, that is usually too late.

Pass ``verify_first=True`` to ``open()`` or ``read()`` to authenticate the
whole member *before* the handle is returned:

.. code-block:: python

   with pyzipper.AESZipFile('secrets.zip') as zf:
       zf.setpassword(secret_password)
       with zf.open('config.json', verify_first=True) as fh:
           config = json.load(fh)          # only ever sees verified plaintext

If the password is wrong, the HMAC does not match, the applicable CRC does not
match, or the member is truncated, ``open()`` raises immediately
(``RuntimeError`` for a bad password, ``BadZipFile`` otherwise) and no
plaintext is produced. The returned handle supports ``read``, ``seek`` and
``tell``; it serves the member from a verified snapshot, so later writes or
truncation of the archive through another handle cannot change what it
returns.

How it works and what it costs:

* ``open(..., verify_first=True)`` performs one full decrypt/decompress pass
  over the member, then copies the member's *raw* bytes (ciphertext and the
  authentication tag, never plaintext) into a private temporary file. A
  subsequent complete read is a second pass, served from that file.
* Memory use is bounded by a fixed chunk size regardless of member size; a
  64 MiB member can be streamed in 64 KiB reads with only a few hundred KiB
  of transient allocations. Large members are not rejected.
* Backward ``seek`` replays the member from its start, as the underlying
  ``ZipExtFile`` does, but from the snapshot rather than the archive, so an
  external truncation cannot be read through. Forward seeks inside the
  reader's buffer are cheap.
* Disk use equals the member's compressed size plus its headers, and lasts
  until the returned handle is closed. The snapshot is created with
  ``mkstemp`` (mode ``0600``) in the system temp directory, or in
  ``verify_tempdir`` if given to the constructor:

  .. code-block:: python

     zf = pyzipper.AESZipFile('secrets.zip', verify_tempdir='/secure/tmp')

This mode currently supports AE-1 and AE-2 members compressed with
``ZIP_STORED`` or ``ZIP_DEFLATED``. Other combinations raise
``NotImplementedError``; the default read path is unaffected and keeps its
existing behaviour, including when errors are reported.


Transactional append (``transactional_append``)
-----------------------------------------------

Collectors that append log lines to an AES zip in batches can publish each
batch atomically, so a reader in another process always sees a complete
version of the archive — even if the collector exits in the middle of a
write:

.. code-block:: python

   import pyzipper

   # The collector: stage one batch and publish it atomically.
   with pyzipper.AESZipFile('logs.zip', 'a', transactional_append=True) as zf:
       zf.setpassword(batch_password)                 # before the first write
       zf.setencryption(pyzipper.WZ_AES, nbits=256)   # before the first write
       zf.writestr('logs/0001.log', b'...')
       with zf.open('logs/0002.log', 'w') as fh:
           fh.write(b'...')
       zf.commit_append()   # the whole batch becomes visible at once

   # A reader in another process: sees one committed version, pinned at open.
   with pyzipper.AESZipFile('logs.zip', 'r', transactional_append=True) as zf:
       zf.setpassword(batch_password)
       for info in zf.infolist():
           ...

Rules:

* ``transactional_append=True`` targets an existing zip file at a filesystem
  path. Only modes ``'r'`` and ``'a'`` are accepted; other modes and file
  objects raise ``ValueError``.
* Before the first write of a batch, set the batch password with
  ``setpassword()`` and the encryption parameters with
  ``setencryption(pyzipper.WZ_AES, ...)``; writing without either raises
  ``RuntimeError``. Once the first write handle has opened, both methods
  raise ``RuntimeError``.
* A member counts towards the batch only once its write handle was closed
  and its AES authentication trailer was written. Names that collide with
  the old directory or with another member of the batch raise
  ``ValueError``.
* ``commit_append()`` returns ``None`` on success. It raises
  ``RuntimeError`` if a write handle is still open, if a member write
  failed during the batch, or if the batch was already committed; writing
  after the commit raises ``RuntimeError`` as well. Close the handle and
  open a new one for the next batch.
* Only one appender may hold the path open at a time; a second one raises
  ``RuntimeError``. Readers are never blocked.
* A reader pins the committed version current at open: ``infolist()`` and
  ``open()`` keep serving that version. A reader opened before a commit
  sees the old version; one opened after the commit returns sees the whole
  new batch.
* Closing (or exiting) without ``commit_append()`` leaves the previously
  committed version visible. Exiting *during* the commit leaves either the
  complete old or the complete new version. The next appender continues
  from the visible version.
* Committed archives open with a plain ``AESZipFile``; old members are
  never rewritten or copied when appending.

Omitting ``transactional_append`` keeps the existing behaviour unchanged.


CRC32 Values
------------
From pyzipper v0.4.0 onwards, no CRC32 values are included in the file headers
by default. Prior to v0.4.0 (2026-05-13), a bug resulted in CRC32 values
erroneously being included for small files (<20 uncompressed bytes).

From the `WZ AES FAQ`_ about CRC values:

    Within the Zip format, the primary use of the CRC value is to detect accidental corruption of data that has been stored in the Zip file. With files encrypted according to the Zip 2.0 encryption specification, it also functions to some extent as a method of detecting deliberate attempts to modify the encrypted data, but not one that can be considered cryptographically strong. The CRC is not needed for these purposes with the WinZip AES encryption specification, where the HMAC-SHA1-based authentication code instead serves these roles.

    The CRC has a drawback in that for very small files, such as files with four or fewer bytes, the CRC can be used, independent of the encryption algorithm, to determine the unencrypted contents of the file. And, in general, it is preferable to store as little information as possible about the encrypted file in the unencrypted Zip headers.

    The CRC does serve one purpose that the authentication code does not. The CRC is computed based on the original uncompressed, unencrypted contents of the file, and it is checked after the file has been decrypted and decompressed. In contrast, the authentication code used with WinZip AES encryption is computed after compression/encryption and it is checked before decryption/decompression. In the very rare event of a hardware or software error that corrupts data during compression and encryption, or during decryption and decompression, the CRC will catch the error, but the authentication code will not.

You can conditionally enable the inclusion of the CRC32 values for files with
at least ``min_bytes_to_include_crc`` uncompressed bytes using the
following code:

.. code-block:: python

   with pyzipper.AESZipFile(
       'new_test.zip',
       'w',
       compression=pyzipper.ZIP_LZMA,
   ) as zf:
       zf.setencryption(
           pyzipper.WZ_AES,
           conditionally_include_crc=True,
           min_bytes_to_include_crc=<minimum uncompressed bytes to include crc>,
       )
       ...

The lowest number of bytes ``min_bytes_to_include_crc`` may be set to is
``20``, as in `WZ AES FAQ`_.


AES Strength
------------

The strength of the AES encryption can be configure to be 128, 192 or 256 bits.
By default it is 256 bits. Use the ``setencryption()`` method to specify the
encryption kwargs:

.. code-block:: python

   import pyzipper

   secret_password = b'lost art of keeping a secret'

   with pyzipper.AESZipFile('new_test.zip',
                            'w',
                            compression=pyzipper.ZIP_LZMA) as zf:
       zf.setpassword(secret_password)
       zf.setencryption(pyzipper.WZ_AES, nbits=256)
       zf.writestr('test.txt', "What ever you do, don't tell anyone!")

   with pyzipper.AESZipFile('new_test.zip') as zf:
       zf.setpassword(secret_password)
       my_secrets = zf.read('test.txt')

Documentation
-------------

Official Python ZipFile documentation is available here: https://docs.python.org/3/library/zipfile.html

Credits
-------

The docs skeleton was created with Cookiecutter_ and the `audreyr/cookiecutter-pypackage`_ project template.

.. _Cookiecutter: https://github.com/audreyr/cookiecutter
.. _`audreyr/cookiecutter-pypackage`: https://github.com/audreyr/cookiecutter-pypackage
.. _`WZ AES FAQ`: https://www.winzip.com/en/support/aes-encryption/#crc-faq
