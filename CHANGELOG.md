# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- A private-function exchange skips a complete CRC-valid frame addressed to
  another unit, including one already buffered before the request is written,
  and keeps waiting. Malformed frames, CRC failures, and a function mismatch
  for this unit still fence the generation.
- Document exported API contracts and the acceptance-evidence and read-only-surface
  commands, including transport ownership, bounded execution, error handling,
  and evidence preservation. This is a class M change: affected release artifacts
  and consumers require renewed security, software, and hardware evidence before
  the final bill-of-materials freeze. Comment and syntax checks do not establish
  binary neutrality or physical qualification.
