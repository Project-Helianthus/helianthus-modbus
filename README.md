# helianthus-modbus

`helianthus-modbus` is the public Modbus protocol and transport/runtime
foundation for Helianthus.

## Status

The repository implements the strict vendor-neutral phase-one PDU layer and
the bounded Modbus TCP runtime: MBAP streaming, socket ownership, transaction
correlation, scheduling, pooling, coalescing, cancellation, and recovery.
It also implements typed RTU framing, deterministic timing, and a serialized
offline fixture owner for abandonment, quarantine, and recovery tests.

The fixture RTU capability is experimental, disabled by default, and exactly
`FIXTURE_ONLY_NO_HARDWARE`. `NewRTUFixtureEndpoint` operates only on an
in-memory `RTUFixtureLine`. Separately, `OpenRTUSerial` creates a generic,
explicitly configured Linux byte stream for RTU sessions. It has no device
discovery, vendor selection, operation admission, or hardware-qualified claim.

`OpenRTUProductionEndpoint` is the separate opt-in production-path root for
already-admitted FC03/FC04 reads. It owns one configured stream, one in-flight
exchange, immutable request/response ADU evidence, generation fencing, and
currentness. It accepts no profile, vendor codec, scan, broadcast, or
unqualified operation. `WriteSingleCoil`, `WriteSingleRegister`,
`WriteMultipleCoils`, and `WriteMultipleRegisters` carry function codes 5, 6,
15, and 16 on that endpoint. Each call takes an admission callback, and a
callback that does not admit the operation sends nothing. Its public contract is
[`docs-modbus#146`](https://github.com/Project-Helianthus/helianthus-docs-modbus/issues/146),
merged at `35151979c8561d5dc4215030899277aec36d2f9f`; offline validation is
not physical qualification, device compatibility, or support.

`LastEvidence` preserves the latest FC03/FC04 receipt as history and derives
`Current` under the endpoint mutex: only a successful receipt in the current
open, unfenced generation is current. It reports false once that generation
is fenced, closed, or replaced by recovery on either exchange path.
Both read and private-function admission callbacks run without the endpoint
mutex and may inspect either evidence getter. The pending admission reserves
single-flight ownership; the endpoint rechecks its lifecycle and generation
after admission returns and before sending. Admission execution time is
caller-owned and is not bounded by `ResponseTimeout`.

The same endpoint can separately opt into one generic private-function
exchange through `RTUProductionConfig.PrivateFunction` (an upstream
`RTUPrivateFunctionAdmission` plus `MaxResponses` from 1 through 8). The zero
value leaves it disabled and FC03/FC04 behavior unchanged.
`ExchangePrivateFunction` accepts only function codes in the Modbus
user-defined ranges 65-72 and 100-110 and only the single-attempt response
policy; anything else, a broadcast unit, or a denied admission is `NO_SEND`
before any byte is written. It shares the read path's single in-flight
exchange, generation, request identifiers, fencing, and `Recover`. Each
response frame must complete within the response timeout measured from the
send or, for the next frame, after the caller's classification of the previous
frame returns. `ResponseTimeout` does not bound caller classification time.
Every frame is checked for RTU integrity, unit, and function correlation
before an optional caller-supplied
`RTUPrivateFunctionResponseClassifier` marks it `Continue` or `Terminal`;
without a classifier the first correlated frame is terminal. A correlated
exception is terminal evidence without fencing. The receipt times are the
times at which the host read each byte, so a frame of the addressed unit may
pause between bytes for the host allowance that FC03/FC04 reads have,
`max(t1.5, 20 ms)` unless `InterCharacterSafety` is set, while its CRC is not
yet valid. A private function has no length the library knows: a valid CRC
followed by the inter-frame silence ends the frame, so a pause of that length
directly after bytes that happen to carry a valid CRC ends it there. A damaged
or cut-short frame ends after that allowance, or after the inter-frame silence
when it is longer. A complete CRC-valid frame
addressed to another unit is retained in arrival order and skipped; the
exchange keeps waiting and does not fence. Before the write, the exchange
reads a frame that is already complete and addressed to another unit. That
read does not wait for a frame when the bus is quiet, and it does not consume
a frame addressed to this unit. Write faults, timeouts, cancellation
(including cancellation observed after the last frame, such as during
classification), malformed frames, CRC failures, a function mismatch for this
unit, classifier errors or panics, and exceeding `MaxResponses` fence the
generation. `RTUPrivateFunctionEvidence` retains the request ADU and every
received frame, including a partial or failing final frame, and is current
only for a successful exchange in the current unfenced generation.
`LastPrivateFunctionEvidence` keeps the latest receipt available as history
but derives `Current` from the live lifecycle, so it reports false once that
generation is fenced, recovered into a successor, or closed. The transport assigns
no meaning to function codes or payloads: the request payload, the number and
order of frames an operation produces, which frame is terminal, and whether
the operation is read-only are facts the selected codec and its admission
supply.

FC03/FC04 reads and the four register and coil writes share the serial pair
with other devices by the same rules. Before the request, the endpoint listens:
a transmission of another unit is read through the inter-frame silence and
skipped, and the request is sent after one quiet character time. The listen has
one response timeout. A line that never falls idle within it ends the exchange
with nothing sent, which a write reports through `IsRegisterWriteUnsent`. A
byte of the addressed unit that is waiting before the request is never taken as
its answer: nothing is sent and the exchange ends with the session-state error.
While the answer is awaited, transmissions of other units are skipped inside the
one response timeout, which they do not extend. Damaged, over-long, and paused
transmissions of other units behave as in the private-function exchange. The
answer of the addressed unit keeps its length-delimited rule and host
allowance, and the request is sent once. A failed listen fences the generation,
except that a write whose caller ends its context during the listen keeps it.
`SkippedFrames` counts the transmissions passed over, in the read evidence, the
private-function evidence, and the write receipt that `LastWriteEvidence`
returns. A read that got no byte of the addressed unit retains the latest
transmission of another unit, which the timeout may have cut, in `ResponseADU`. The line is judged idle from the bytes
the host has received, so a host that delivers them late can make a busy line
look idle. A frame that another initiator sends to the same unit cannot be told
from that unit's answer.

After Linux serial input delivers a valid header for an addressed FC03 or
FC04 read reply, each host read can take up to the number of bytes still
needed for that reply. Bytes returned together share one host receipt offset,
so processing those bytes later does not create a gap inside that observation.
The host allowance still applies between separate observations, and a
separate read checks for trailing bytes through the inter-frame interval.
On a fault, the response evidence retains every byte consumed by that read.
These offsets describe host reads. The host cannot recover physical byte
spacing from a single read or determine why two separate reads were late.

`ExchangeActivationEcho` is a separate opt-in on that endpoint. The caller
supplies opaque greeting, confirmation, and refusal sequences, an upstream
admission consulted before each echo, and bounds for the number of echoes,
the host-side turnaround, the window, and retained capture. Every field is
required. The zero configuration is invalid and transmits nothing. The only
bytes written are exact copies of the configured greeting, each in one write
after the whole greeting has been received and admission approves. A
host-side turnaround over the budget is not written. Bytes that are not one
of those sequences are kept as bounded evidence and are not answered. A
looped-back copy of the endpoint's own transmission is not a new greeting.
Receipt offsets, turnaround, and write duration are host-side values, not
wire timing, and no duration is a device fact. The exchange shares the read
path's single in-flight slot, generation, and fence, and it transmits nothing
else.

`NewTCPEndpoint` is the single public construction root for the FC03/FC04,
FC2B/MEI type 0x0E, and function 5, 6, 15, and 16 runtime. The same four write
methods take an admission callback and send nothing when it refuses. It owns the connection
pool, scheduler, transaction owners, reconnect backoff, monotonic clock, and
replay event sequence. The lower-level runtime components cannot be
constructed independently by package consumers. Device Identification
traversal is bounded, preserves exact per-segment provenance, and publishes
only a complete validated aggregate.

Modbus TCP accepts unit identifier `0` as a response-bearing server identity;
it remains a distinct scheduler, coalescing, correlation, and provenance key.
RTU keeps unit `0` reserved for broadcast and rejects it for every read. The
standard Device Identification traversal still starts at object `0` and
requires its mandatory basic objects. `NewExtendedDeviceIDStreamRequest` is a
separate code-03 primitive for documented arbitrary-start object streams; it
permits one `0xff` to `0x00` cursor wrap, rejects loops and duplicate objects,
and publishes no partial aggregate.

Strict MBAP framing and strict Device Identification decoding remain the
defaults. Devices that deviate from the specification, such as logger-class
gateways, can opt in per endpoint and per plan. With
`TCPEndpointConfig.Framing` set to `TCPFramingTolerant`, each frame is read by
its MBAP length while the PDU is at most `MaxTolerantPDUSize` (4096) bytes; a
PDU above the 253-byte maximum is delivered and reported through
`OversizePDU` on the ADU and wire response, the `oversize_pdu` detail on the
`response_receive` event, and the `OversizePDUResponses` metric. A longer
length, a non-zero protocol identifier, or a truncated frame fails with
`*TCPFrameError`, which keeps every undelivered byte, and the connection is
renewed through the normal reconnect path. Register reads stay strictly
decoded under either framing. With `TCPDeviceIDPlan.Decoding` set to
`DeviceIDDecodingTolerant`, each page is decoded by `DecodeDeviceIDPage`,
which keeps every byte, decodes what parses, and names each deviation as a
stable `DeviceIDAnomaly`. The traversal follows any non-zero more-follows value
while the cursor advances, within `DeviceIDLimits`, and publishes
`TCPDeviceIDCompletion.Tolerant`; a traversal stopped at a bound is published
with `Complete` false and a named traversal anomaly. Exceptions and
unreadable pages stay terminal.

`NewRuntimeAcquisitionSource` provides the optional bounded trust root for
successful TCP logical views. A configured endpoint marks only correlated,
coherent, still-attached `successful_data` views as eligible. The source binds
each issued capability to an exact documentary attempt key and a fresh opaque
attempt instance. Callers bind an immutable zero-based dependency ordinal at
issuance, so closing freezes declared membership independently of concurrent
registration order. Claims require that exact instance, copied capability
views share one one-shot state, and `CancelOpen` drains only that instance.
Fixture RTU views, synthetic values,
non-success responses, and offline normalization records have no issuance
authority. Capability and attempt state cannot be serialized or reconstructed.

Normalization is validated before retention and preserves its exact admitted
encoding, including whitespace, key order, escapes, and bounded unknown
extensions, through `Bytes` or `AppendJSON`. A successful restart export
atomically retires the old source before its sequence state can be restored.
Full wire and logical
provenance remains separate from capability identity. Live capabilities,
attempts, claim lifetime, terminal sequences, and non-reconstructing
tombstones are finite and configured before activation.

`DialConnection(ctx, timeout)` dials the configured IP and port with the supplied
positive timeout and attaches through the same endpoint ownership path. It
closes the newly dialed socket if the endpoint cannot attach it. The caller
context can end the dial sooner. This method makes one dial attempt per call.

`OpenConnection` accepts a raw `*net.TCPConn` in production, verifies its
remote address against the configured `tcp://<ip-literal>:<port>` identity,
and claims both the physical remote and the concrete socket globally. A second
endpoint root for the same gateway, an arbitrary connection wrapper, or a
mismatched remote is rejected before activation and remains caller-owned.
Synthetic `net.Conn` implementations are not a public admission path.
Package-private trusted decorators exist only for deterministic fault-injection
tests. This prevents competing schedulers, transaction allocators, or
correlation maps around one gateway or byte stream.

## Ownership

This repository owns:

- Modbus protocol data units and validation;
- Modbus TCP and Modbus RTU transports;
- endpoint ownership, scheduling, cancellation, timeout, quarantine, and
  recovery;
- exact raw-word and request-provenance delivery to profile consumers.

This repository does not own:

- vendor register meanings, detection, qualification, or value normalization;
- canonical energy/PV semantics or publication policy;
- gateway composition, GraphQL, Home Assistant, eeBUS, or Matter bindings.

Vendor and standard-family profiles live together in
[`helianthus-modbusreg`](https://github.com/Project-Helianthus/helianthus-modbusreg).
Canonical protocol-independent semantics remain owned by
`helianthus-ebusreg`. Gateway composition is a later operator-requested
milestone.

## Phase-One Boundary

The composed endpoint carries the read functions and the four Modbus write
functions. Its standard-PDU operation allowlist is:

- FC03, Read Holding Registers;
- FC04, Read Input Registers;
- FC05, Write Single Coil;
- FC06, Write Single Register;
- FC15, Write Multiple Coils;
- FC16, Write Multiple Registers;
- FC2B/MEI type 0x0E, Read Device Identification.

A write runs on the read path's ownership, deadline, and generation fence. The
caller supplies an admission callback for that operation; a refusal sends
nothing. The normal reply is the echo defined for that function and is returned
as the acknowledgement. An exception response is the device's rejection and
carries the exception code. A write that may have been sent and receives no
correlated terminal reply is indeterminate, and that generation is retired
before another operation is dispatched. `IsRegisterWriteUnsent` reports the
proven-unsent result. `IsRegisterWriteIndeterminate` reports the indeterminate
result. Which register is written, and with
which value, is the caller's decision.

## Session

The `session` package holds the vendor-neutral generation fence and the
receive-only serial opener. `NewEndpointSession` takes the caller's generation
and owner-closed flag. `Check` refuses a closed session, a closed owner, or a
changed generation, in that order. `Close` marks only the session closed.
`SessionTimeout` keeps the transaction deadline inside the caller's deadline,
using `SessionDeadlineMargin`. `OpenPassiveSerial` opens a receive-only
`ByteSource` at 9600 or 115200. `ByteSource` has `ReceiveByte` and `Close` and
has no write method. Any other rate opens nothing.

This list is the standard-PDU boundary for these operations. The package also carries
bounded, raw private-function PDUs for a registry-selected codec. Their
function-code byte and payload have no vendor, operation, or write/read
meaning in this repository; normal-response payloads remain raw and exception
frames bind only to the in-flight request. The transport has no global
function-code-to-vendor map or allowlist.

Private-function framing is not a live operation-admission API. Composition
must first select exactly one qualified profile for an endpoint and unit, then
allow only that profile's explicitly read-only operation to construct a raw
request. Missing, ambiguous, mismatched, or non-read-only profile admission is
`no-send`. The four standard write functions above are active on a configured
endpoint: a refused admission sends nothing, and the transport adds no further
confirmation step.

M1-02 owns the aggregate FC03/FC04 endpoint. M1-04 owns bounded FC2B/MEI type
0x0E endpoint execution without exposing a lower-level socket bypass.

M1-03 owns typed FC03/FC04 RTU ADUs, CRC-16/Modbus, t1.5/t3.5 timing, and the
fixture owner state machine. It never opens or writes a physical serial line.
Possibly transmitted results and full-transmit response-wait abandonment enter
quarantine before waiter resolution. Quarantine discards every frame and
releases only after the configured response-latency horizon plus a complete
inter-frame idle proof. Failed quiescence requires explicit recovery and a new
transport generation.

Every queued TCP read receives one immutable absolute monotonic deadline.
Queueing, transport write, response wait, cancellation, and reconnect backoff
consume that same deadline; none starts a new relative window. A response-wait
timeout tombstones only the transmitted transaction. Other safe in-flight
transactions continue on the socket, and a late matching frame remains
request-bound diagnostic evidence without becoming deliverable.

A TCP frame that matches no request is dropped as `dropped_uncorrelated`. Its
`DiagnosticProvenance` keeps the received transaction identifier in
`TransactionID`. `TransactionIDPresent` separates a received zero from an absent
identifier. `TransactionDisposition` is the state of that identifier when the
frame was examined:

- `active`: a request on this connection still waits for its reply;
- `abandoned`: the request timed out or was cancelled after its write, and its
  record is still held;
- `retired`: the request was completed or ended with its connection;
- `stale_generation`: the frame belongs to another transport generation, so its
  identifier is not looked up;
- `unknown`: this generation has no record of a sent request.

When the request record is still held, `RequestedUnitID` and
`RequestedFunction` give the values to compare with the received ones; a zero
`RequestedFunction` means that there is no record. The transport does not know
whether the server treats the unit as significant, so it reports a different
unit and does not call it a conflict. A dropped frame completes no read, creates
no view, and carries no physical request identity. An `active` request keeps
waiting, and its later matching reply is delivered.

Retryable read and Device Identification state remains endpoint-owned and
bounded while moving between socket generations. Device Identification retry
restarts at the initial cursor and discards every partial aggregate from the
failed attempt. A provable zero-byte write may re-enter the fair queue without
reconnect backoff. Any possibly transmitted write invalidates the socket and
requires endpoint-owned backoff before retry on a new generation. Canceling
the last retry does not bypass that endpoint recovery debt; the terminal handle
remains a bounded recovery-only token until backoff completes. An indeterminate
standalone register write makes its recovery authorization available through
`WaitReconnect` with a zero request handle. That call waits for the endpoint's
existing backoff so a new socket may admit new operations. The original write
has a terminal outcome and is never replayed. Per-dependent cancellation
narrows the retained register-read plan, so retry cannot revive a
cancelled logical view. `Close` terminalizes active and retryable work, retires
every socket, and is idempotent.

Endpoint events use one owner-assigned sequence across every socket and record
enqueue, admission, queue service, coalescing, write invocation/result,
cancellation, response receipt, timer, tombstone, reconnect, and jitter/backoff
evidence. Equal monotonic offsets are therefore replayed in exact sequence
order. Physical request events retain function, logical table, zero-based
offset, quantity, and the exact immutable hex ADU; response events retain both
requested and received function identity plus the exact received ADU.
`TCPEndpoint.Snapshot` exposes the corresponding read-only health, finite
resource utilization, queue wait, coalescing, response-class, timeout, retry,
reconnect, cancellation, and observation-gap metrics. Event sinks may inspect
that snapshot synchronously. Event-producing endpoint operations fail fast with
`event_sink_reentry` while a callback is active, preventing callback re-entry
from deadlocking runtime ownership locks. Sink panics are contained and counted
without poisoning endpoint ownership state.

The normative cross-repository boundary is
[`modbus-multivendor-boundaries.md`](https://github.com/Project-Helianthus/helianthus-docs-ebus/blob/977614c944cd685bef75b5b12148e1110ed7653a/docs/platform/modbus-multivendor-boundaries.md).

## Development

Prerequisites:

- Go 1.22 or newer;
- `golangci-lint` available on `PATH`.

Run the complete local gate:

```bash
./scripts/ci_local.sh
```

The gate validates the exact machine-readable
[`policy/phase1-readonly.json`](policy/phase1-readonly.json), rejects
unauthorized Helianthus dependencies and vendor/write surface tokens, and runs
mutation tests for those boundaries. The product source inventory is closed by
the `m1_protocol` policy lock. Tests may expand without weakening that product
inventory, but still pass the same dependency, vendor-token, and read-only
gates. CI validates structural companion identities, acceptance mappings, and
their behavioral evidence without treating documentation hashes as authority.
Historical RED SHAs and run URLs are passive metadata: M1-02 through M1-04
validators are deterministic current-tree checks and do not fetch Git history
or query GitHub.
FMV3-M1-06 proves `OPAQUE_RUNTIME_ACQUISITION_V1`
through the source-owned API and executable behavioral inventory without
treating a documentation digest as runtime authority. Its RED evidence,
structural scope stop, and transport regression gate are recorded in
[`m1-06-conformance.json`](policy/m1-06-conformance.json).
FMV3-M1-02 runtime evidence is machine-checked by
[`policy/m1-02-acceptance.json`](policy/m1-02-acceptance.json) against that
structural contract identity. The gate executes every mapped test, requires explicit
run/pass events without skips, and locks every test file owned by M1-02 while
allowing later milestone test manifests to own their own files.
FMV3-M1-03 is independently checked by
[`policy/m1-03-acceptance.json`](policy/m1-03-acceptance.json) and its
fixture-only [RTU transport matrix](policy/m1-03-transport-matrix.json). That
gate proves the RED chain, offline-only product boundary, exact
`FIXTURE_ONLY_NO_HARDWARE` disposition, and every mapped RTU test. It performs
no gateway, serial-device, or physical-hardware validation.
FMV3-M1-04 is checked by
[`policy/m1-04-acceptance.json`](policy/m1-04-acceptance.json) and its combined
[transport matrix](policy/m1-04-transport-matrix.json). It proves bounded TCP
Device Identification traversal plus fixture-only RTU parity and recovery. It
also performs no gateway, serial-device, or physical-hardware validation.

The repository follows one issue and one pull request at a time, squash merge,
strict test-first implementation, and applicable documentation/protocol gates.
GitHub protects `main` with required `checks` and `lint` jobs, linear history,
conversation resolution, and disabled merge/rebase commit methods. Review and
merge require a fresh exact-HEAD `NO_BLOCKING_FINDINGS` verdict with
every P0-P2 finding resolved or independently validated by design. P3/P4
findings are triaged as fix, backlog, or by-design and do not force another
review round. No external review status or attestation is required. All
protections apply to administrators.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## License

Implementation code and repository documentation are licensed under
[AGPL-3.0](LICENSE). Implementation-neutral protocol facts belong in the
Helianthus public `CC0-1.0` protocol-documentation lane, not in private
bindings. See the
[Helianthus licensing model](https://github.com/Project-Helianthus/.github/blob/main/LICENSING.md).

### Python lint debt guard

Install `requirements-lint.txt` for Ruff 0.15.10. Run
`python3 scripts/check_python_lint.py` to check every Python source and test
(excluding Git metadata, local scratch and bytecode caches). CI runs this guard
through `scripts/ci_local.sh`. Naming (`N`), complexity (`C90`, maximum 10),
and statement count (`PLR0915`, maximum 50) use a symbol-level baseline in
[scripts/python-lint-baseline.json](scripts/python-lint-baseline.json).
Inline suppressions do not bypass the guard.

Regenerate offline with `python3 scripts/check_python_lint.py --generate` and
review the result. The baseline records generator and tool versions, thresholds,
path, rule, qualified symbol, diagnostic, measured value and occurrence count.
New debt, growth and stale entries fail; remove resolved entries by regeneration.
Run `python3 -m unittest discover -s tests -p test_python_lint.py` for synthetic
negative tests. Existing source debt is recorded without changing its source.
