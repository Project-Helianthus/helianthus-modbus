package modbus

import (
	"context"
	"errors"
	"time"
)

func (e *RTUProductionEndpoint) receiveAcceptedFrame(
	ctx context.Context,
	function FunctionCode,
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
	return e.collectAcceptedFrame(deadline, decoder, function, length)
}

func (e *RTUProductionEndpoint) collectAcceptedFrame(
	deadline context.Context,
	decoder *RTUFrameDecoder,
	function FunctionCode,
	length func([]byte) (int, error),
) ([]byte, time.Duration, time.Time, error) {
	haveBytes := false
	raw := []byte(nil)
	receiptWall := time.Time{}
	expectedLength := 0
	var offset time.Duration
	var err error
	for {
		readCtx := deadline
		cancelRead := func() {}
		if haveBytes {
			gap := e.timing.readInterCharacter
			if expectedLength != 0 && len(raw) == expectedLength {
				gap = e.timing.InterFrame()
			}
			readCtx, cancelRead = context.WithTimeout(deadline, gap)
		}
		value, readOffset, readErr := e.stream.ReadRTUByte(readCtx)
		offset = readOffset
		cancelRead()
		if readErr == nil {
			raw = append(raw, value)
			if receiptWall.IsZero() {
				receiptWall = time.Now()
			}
			expectedLength, err = length(raw)
			if err != nil {
				return raw, offset, receiptWall, err
			}
			if err := decoder.FeedByte(offset, value); err != nil {
				return raw, offset, receiptWall, err
			}
			haveBytes = true
			continue
		}
		frame, err := finishAcceptedFrame(decoder, function, raw, offset, expectedLength, haveBytes, deadline, readErr)
		if frame == nil && err == nil {
			continue
		}
		return frame, offset, receiptWall, err
	}
}

func finishAcceptedFrame(
	decoder *RTUFrameDecoder,
	function FunctionCode,
	raw []byte,
	offset time.Duration,
	expectedLength int,
	haveBytes bool,
	deadline context.Context,
	readErr error,
) ([]byte, error) {
	if !errors.Is(readErr, context.DeadlineExceeded) {
		return raw, readErr
	}
	if deadline.Err() != nil {
		return raw, deadline.Err()
	}
	if !haveBytes {
		return nil, nil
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

func (e *RTUProductionEndpoint) fenceGeneration() {
	e.mu.Lock()
	e.fenceLocked()
	e.mu.Unlock()
}
