# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- The diagnostic provenance of a dropped TCP frame keeps the received
  transaction identifier, with its presence, and states whether that identifier
  was `active`, `abandoned`, `retired`, of a `stale_generation`, or `unknown` on
  receipt. While the request record is held, it also gives the requested unit
  and function for comparison. The receive event of such a frame carries the
  identifier. Which frames are dropped, and what completes a read, is unchanged.

### Fixed

- Linux serial reads use one host receipt offset for bytes returned together
  after a valid addressed FC03/FC04 reply header. A consumer pause within that
  observation no longer creates a frame gap. The reply length bounds each
  read, and gaps between separate observations still use the host allowance.
- RTU FC03/FC04 reads and register and coil writes skip a complete frame of
  another unit and keep waiting for their answer, inside the same response
  timeout. The request is sent only on an idle line; a byte of the addressed
  unit that is already waiting ends the exchange with nothing sent. Read and
  private-function evidence count the skipped frames in `SkippedFrames`, and
  `LastWriteEvidence` returns the same count for a write.
- A private-function reply that arrives whole is accepted when the host reads
  its bytes with a pause. While the CRC is not yet valid, a frame of the
  addressed unit has the host allowance that FC03/FC04 reads have,
  `max(t1.5, 20 ms)` unless `InterCharacterSafety` is set; a valid CRC followed
  by the inter-frame silence ends it. A damaged or cut-short reply ends after
  that allowance. Transmissions of other units are separated as before. A byte
  already read after the terminal reply stays in the evidence.
- A TCP register write started while an event-sink callback is running fails at
  once with `event_sink_reentry`, before it waits for write ownership. A sink
  that calls back into the writer no longer waits for its own caller. As for the
  other endpoint operations, this also applies to a write from another goroutine
  during a callback.

### Changed

- After an indeterminate standalone TCP register write, callers can use a zero
  request handle with `WaitReconnect` to consume the endpoint's socket-recovery
  backoff. The write remains terminal and is never replayed.

- The production endpoint can opt into an activation echo. The caller supplies
  opaque greeting, confirmation, and refusal sequences, an upstream admission,
  and bounds for echoes, host-side turnaround, window, and capture. The zero
  configuration transmits nothing. The only bytes written are exact copies of
  the greeting, and only after admission. Evidence offsets and durations are
  host-side, not wire timing.
- Private-function exchanges skip transmissions that start with a byte other
  than the addressed unit, before the write and within the response wait.
  Skipped bytes are retained in arrival order, including damaged or joined
  traffic. Integrity or correlation faults for the addressed unit still fence
  the generation.
- `ValidateRTUProductionConfig` checks the same configuration requirements as
  `OpenRTUProductionEndpoint` without opening a device.
- Document exported API contracts and the acceptance-evidence and read-only-surface
  commands, including transport ownership, bounded execution, error handling,
  and evidence preservation. This is a class M change: affected release artifacts
  and consumers require renewed security, software, and hardware evidence before
  the final bill-of-materials freeze. Comment and syntax checks do not establish
  binary neutrality or physical qualification.
