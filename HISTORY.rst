=======
History
=======

Unreleased
----------
* Add ``transactional_append=True`` to ``AESZipFile`` for batched,
  all-or-nothing appends to an existing archive. An appender opened with
  ``mode='a'`` stages one batch of AES-encrypted members (password and
  encryption parameters are set per batch with ``setpassword()`` and
  ``setencryption()`` before the first write) and publishes it atomically
  with the new ``commit_append()``; a handle opened with ``mode='r'`` pins
  the committed version current at open. Closing or exiting without a
  commit leaves the previously committed version intact, exiting during a
  commit leaves a complete old or new version, only one appender may hold
  the path at a time, and existing members are never copied. Omitting the
  switch keeps the existing behaviour.
* Add ``verify_first=True`` to ``AESZipFile.open()``/``read()``. When set, the
  whole member is authenticated (WinZip AES HMAC, plus the version-appropriate
  CRC) before a handle is returned, so callers that hand plaintext to a parser
  never see unverified data. Supports AE-1 and AE-2 members compressed with
  ``ZIP_STORED`` or ``ZIP_DEFLATED``. The verified member is served from a
  ciphertext-only temporary snapshot, so later writes or truncation of the
  archive cannot change what the handle returns. The default path is
  unchanged, including when errors are reported.

0.4.0 (2026-05-13)
------------------
* Update package to use pyproject.toml
* Fix bug where CRC32 values were not removed for small files (CVE-2026-44722).
  pyzipper no longer writes any CRC32 values by default, regardless of file
  size. The CRC32 value could be used to brute-force candidate plaintexts by
  computing CRC32(candidate) and comparing against the stored value. In
  practice, this attack is feasible today only against small or low-entropy
  files, as CRC32 exhaustion across a large plaintext space is computationally
  prohibitive on current hardware.

0.3.6 (2022-07-31)
------------------
* Exclude test, not tests, from setup.py packaging


0.3.5 (2021-04-08)
------------------
* Update trove classifiers to include python 3.8 and 3.9
* Update tests to use github actions

0.3.4 (2020-12-24)
------------------

* Fix HMAC check when all filesize bytes have been decompressed but bytes
  remain in the lzma stream

0.3.3 (2020-06-18)
------------------

* Add extra exception message when user supplies non-bytes password
* Fix reading zip64 extra when disk num entry is present
* Add BadZipFile errors for invalid zip64 extra fields

0.3.1 (2018-11-17)
------------------

* Add support for Python 3.4, 3.5
* Add travis ci integration.
* Fix bug in local file header record.

0.2.0 (2018-11-17)
------------------

* Second release on PyPI.

0.1.0 (2018-11-07)
------------------

* First release on PyPI.
