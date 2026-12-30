package modbus

import (
	"context"
	"errors"
	"time"
)

// listenBeforeRegisterRequest waits for an idle line before a register read or
// write is sent. A byte of the addressed unit that is waiting then answers no
// request of this call: it is returned with errRTUSessionState, so the caller
// ends the exchange without sending. A context that has already ended does not
// listen; the stream refuses its send. The line is quiet after one character
// time without a byte: a host that delays the reading goroutine longer can leave
// bytes it has already received unread.
func (e *RTUProductionEndpoint) listenBeforeRegisterRequest(ctx context.Context, unit byte, skipped *int) (rtuDropped, error) {
	var dropped rtuDropped
	if ctx.Err() != nil {
		return dropped, nil
	}
	held, err := e.skipBufferedForeignUnits(ctx, unit, skipped, dropped.keep)
	if err != nil || !held.ready {
		return dropped, err
	}
	dropped.keep(append([]byte(nil), held.value), time.Now())
	return dropped, errRTUSessionState
}

// rtuDropped is the latest transmission that a register exchange did not take as
// its answer. It is the failure evidence of an exchange that got no answer.
type rtuDropped struct {
	raw  []byte
	wall time.Time
}

func (d *rtuDropped) keep(raw []byte, wall time.Time) {
	if len(raw) != 0 {
		d.raw, d.wall = raw, wall
	}
}

// receiveAcceptedFrame reads the length-delimited answer of the addressed unit
// inside one response timeout, which skipped transmissions do not extend. When
// no byte of that unit arrives, it returns the latest transmission of another
// unit with the error.
func (e *RTUProductionEndpoint) receiveAcceptedFrame(
	ctx context.Context,
	unit byte,
	function FunctionCode,
	skipped *int,
	length func([]byte) (int, error),
) ([]byte, time.Duration, time.Time, error) {
	deadline, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	decoderTiming := e.timing
	decoderTiming.interCharacter = e.timing.readInterCharacter
	decoder, err := NewRTUFrameDecoder(decoderTiming)
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	first, dropped, err := e.awaitAddressedUnit(deadline, unit, skipped)
	if err != nil {
		return dropped.raw, 0, dropped.wall, err
	}
	return e.collectAcceptedFrame(deadline, decoder, function, first, length)
}

// awaitAddressedUnit returns the first byte of the next transmission of the
// addressed unit. A transmission of another unit has no known length, so it is
// read to the inter-frame silence as the private-function exchange reads it.
func (e *RTUProductionEndpoint) awaitAddressedUnit(deadline context.Context, unit byte, skipped *int) (rtuHeldByte, rtuDropped, error) {
	var held rtuHeldByte
	var dropped rtuDropped
	for {
		if !held.ready {
			value, offset, err := e.stream.ReadRTUByte(deadline)
			if err != nil {
				if !errors.Is(err, context.DeadlineExceeded) {
					return rtuHeldByte{}, dropped, err
				}
				if deadline.Err() != nil {
					return rtuHeldByte{}, dropped, deadline.Err()
				}
				continue
			}
			held = rtuHeldByte{ready: true, value: value, offset: offset}
		}
		if held.value == unit {
			return held, dropped, nil
		}
		raw, wall, err := e.readPrivateFrame(deadline, unit, &held)
		dropped.keep(raw, wall)
		if err != nil {
			return rtuHeldByte{}, dropped, err
		}
		*skipped++
		if err := deadline.Err(); err != nil {
			return rtuHeldByte{}, dropped, err
		}
	}
}

func (e *RTUProductionEndpoint) collectAcceptedFrame(
	deadline context.Context,
	decoder *RTUFrameDecoder,
	function FunctionCode,
	first rtuHeldByte,
	length func([]byte) (int, error),
) ([]byte, time.Duration, time.Time, error) {
	raw := []byte(nil)
	receiptWall := time.Now()
	expectedLength := 0
	var buffer [MaxRTUADUSize]byte
	buffer[0] = first.value
	observed, offset := buffer[:1], first.offset
	var readErr error
	for {
		for i, value := range observed {
			raw = append(raw, value)
			var err error
			expectedLength, err = length(raw)
			if err != nil {
				return append(raw, observed[i+1:]...), offset, receiptWall, err
			}
			if err := decoder.FeedByte(offset, value); err != nil {
				// The rest of this observation has already been consumed.
				return append(raw, observed[i+1:]...), offset, receiptWall, err
			}
		}
		if readErr != nil {
			frame, err := finishAcceptedFrame(decoder, function, raw, offset, expectedLength, deadline, readErr)
			return frame, offset, receiptWall, err
		}
		gap := e.timing.readInterCharacter
		size := 1
		if expectedLength != 0 && len(raw) == expectedLength {
			gap = e.timing.InterFrame()
		} else if expectedLength > len(raw) && registerReadBody(function, raw) {
			// Only a validated normal read header can authorize a chunk.
			// Leave the trailing-byte check to the separate inter-frame read.
			size = expectedLength - len(raw)
		}
		readCtx, cancelRead := context.WithTimeout(deadline, gap)
		observed, offset, readErr = readAcceptedObservation(readCtx, e.stream, buffer[:size])
		cancelRead()
	}
}

func registerReadBody(function FunctionCode, raw []byte) bool {
	return (function == FunctionReadHoldingRegisters || function == FunctionReadInputRegisters) &&
		len(raw) >= 3 && raw[1] == byte(function)
}

func readAcceptedObservation(ctx context.Context, stream RTUByteStream, buffer []byte) ([]byte, time.Duration, error) {
	if len(buffer) > 1 {
		if serial, ok := stream.(interface {
			readRTUChunk(context.Context, []byte) (int, time.Duration, error)
		}); ok {
			n, offset, err := serial.readRTUChunk(ctx, buffer)
			return buffer[:n], offset, err
		}
	}
	value, offset, err := stream.ReadRTUByte(ctx)
	if err != nil {
		return nil, offset, err
	}
	buffer[0] = value
	return buffer[:1], offset, nil
}

func finishAcceptedFrame(
	decoder *RTUFrameDecoder,
	function FunctionCode,
	raw []byte,
	offset time.Duration,
	expectedLength int,
	deadline context.Context,
	readErr error,
) ([]byte, error) {
	if !errors.Is(readErr, context.DeadlineExceeded) {
		return raw, readErr
	}
	if deadline.Err() != nil {
		return raw, deadline.Err()
	}
	if expectedLength == 0 || len(raw) != expectedLength {
		return raw, protocolError(ErrorMalformedResponse, function, 0, "rtu_read_response_length", len(raw))
	}
	frame, endErr := decoder.EndFrame(offset)
	if endErr != nil {
		return raw, endErr
	}
	return frame.Bytes(), nil
}
