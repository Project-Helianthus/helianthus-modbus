package modbus

import (
	"math"
	"time"
)

const (
	rtuFixedInterCharacter = 750 * time.Microsecond
	rtuFixedInterFrame     = 1750 * time.Microsecond
	rtuFixedTimerBaudFloor = 19200
	// Host receipt timestamps include USB transfer batching and scheduling.
	// The production endpoint uses this allowance for the replies it reads:
	// length-delimited ones (FC03/FC04 reads and register writes) and
	// private-function replies of the addressed unit, which end at a valid CRC
	// followed by the inter-frame silence. It makes no claim about physical
	// wire timing or qualification.
	rtuHostInterCharacter = 20 * time.Millisecond
)

// RTUParity identifies the parity bit in an RTU serial format.
type RTUParity string

const (
	// RTUParityNone selects a serial format without a parity bit.
	RTUParityNone RTUParity = "none"
	// RTUParityEven selects an even parity bit.
	RTUParityEven RTUParity = "even"
	// RTUParityOdd selects an odd parity bit.
	RTUParityOdd RTUParity = "odd"
)

// RTUTimingConfig defines fixture timing and finite quarantine bounds.
type RTUTimingConfig struct {
	// Baud is the configured serial bit rate in bits per second.
	Baud uint32
	// DataBits is the character data width; validation requires eight bits.
	DataBits uint8
	// Parity selects none, even, or odd serial parity.
	Parity RTUParity
	// StopBits is the stop-bit count; validation accepts one or two.
	StopBits uint8
	// InterCharacterSafety also overrides the production reply host gap
	// allowance (default max(t1.5, 20ms)) for typed reads, register writes and
	// private-function replies of the addressed unit. To select a larger value, increase
	// InterFrameSafety too: the existing t1.5 < t3.5 validation still applies.
	// Generic frame decoders and opaque sessions use t1.5 plus its configured
	// safety increase, without the host allowance, as do transmissions of
	// another unit that a read, write or private-function exchange skips.
	InterCharacterSafety time.Duration
	// InterFrameSafety overrides the inter-frame interval when nonzero; it cannot shorten the base
	// interval.
	InterFrameSafety time.Duration
	// MaxResponseLatency bounds response latency and must be positive.
	MaxResponseLatency time.Duration
	// MaxQuiescence bounds recovery observation and must exceed MaxResponseLatency.
	MaxQuiescence time.Duration
}

// RTUTiming is one validated immutable RTU timing contract.
type RTUTiming struct {
	baud               uint32
	bitsPerCharacter   uint8
	characterTime      time.Duration
	interCharacter     time.Duration
	interFrame         time.Duration
	readInterCharacter time.Duration
	maxResponseLatency time.Duration
	maxQuiescence      time.Duration
}

// NewRTUTiming validates one RTU serial format and its safety intervals.
func NewRTUTiming(config RTUTimingConfig) (RTUTiming, error) {
	if config.Baud == 0 ||
		config.DataBits != 8 ||
		(config.Parity != RTUParityNone &&
			config.Parity != RTUParityEven &&
			config.Parity != RTUParityOdd) ||
		(config.StopBits != 1 && config.StopBits != 2) ||
		config.MaxResponseLatency <= 0 ||
		config.MaxQuiescence <= config.MaxResponseLatency {
		return RTUTiming{}, protocolError(
			ErrorInvalidRequest,
			0,
			0,
			"rtu_timing",
			-1,
		)
	}
	parityBits := uint8(0)
	if config.Parity != RTUParityNone {
		parityBits = 1
	}
	bits := uint8(1) + config.DataBits + parityBits + config.StopBits
	character, ok := ceilRTUDuration(uint64(bits)*uint64(time.Second), uint64(config.Baud))
	if !ok {
		return RTUTiming{}, protocolError(
			ErrorInvalidRange,
			0,
			0,
			"rtu_character_time",
			-1,
		)
	}
	var interCharacter time.Duration
	var interFrame time.Duration
	if config.Baud > rtuFixedTimerBaudFloor {
		interCharacter = rtuFixedInterCharacter
		interFrame = rtuFixedInterFrame
	} else {
		var valid bool
		interCharacter, valid = ceilRTUDuration(
			uint64(bits)*3*uint64(time.Second),
			uint64(config.Baud)*2,
		)
		if !valid {
			return RTUTiming{}, protocolError(
				ErrorInvalidRange,
				0,
				0,
				"rtu_inter_character",
				-1,
			)
		}
		interFrame, valid = ceilRTUDuration(
			uint64(bits)*7*uint64(time.Second),
			uint64(config.Baud)*2,
		)
		if !valid {
			return RTUTiming{}, protocolError(
				ErrorInvalidRange,
				0,
				0,
				"rtu_inter_frame",
				-1,
			)
		}
	}
	if config.InterCharacterSafety != 0 {
		if config.InterCharacterSafety < interCharacter {
			return RTUTiming{}, protocolError(
				ErrorInvalidRange,
				0,
				0,
				"rtu_inter_character_safety",
				-1,
			)
		}
		interCharacter = config.InterCharacterSafety
	}
	if config.InterFrameSafety != 0 {
		if config.InterFrameSafety < interFrame {
			return RTUTiming{}, protocolError(
				ErrorInvalidRange,
				0,
				0,
				"rtu_inter_frame_safety",
				-1,
			)
		}
		interFrame = config.InterFrameSafety
	}
	if interCharacter >= interFrame {
		return RTUTiming{}, protocolError(
			ErrorInvalidRange,
			0,
			0,
			"rtu_silent_interval_order",
			-1,
		)
	}
	readInterCharacter := interCharacter
	if config.InterCharacterSafety == 0 && readInterCharacter < rtuHostInterCharacter {
		readInterCharacter = rtuHostInterCharacter
	}
	return RTUTiming{
		baud:               config.Baud,
		bitsPerCharacter:   bits,
		characterTime:      character,
		interCharacter:     interCharacter,
		interFrame:         interFrame,
		readInterCharacter: readInterCharacter,
		maxResponseLatency: config.MaxResponseLatency,
		maxQuiescence:      config.MaxQuiescence,
	}, nil
}

func ceilRTUDuration(numerator uint64, denominator uint64) (time.Duration, bool) {
	if denominator == 0 || numerator > math.MaxInt64 {
		return 0, false
	}
	value := numerator / denominator
	if numerator%denominator != 0 {
		value++
	}
	if value == 0 || value > math.MaxInt64 {
		return 0, false
	}
	return time.Duration(value), true
}

// CharacterTime returns the ceiling duration of one configured character.
func (timing RTUTiming) CharacterTime() time.Duration {
	return timing.characterTime
}

// InterCharacter returns the validated t1.5 safety interval.
func (timing RTUTiming) InterCharacter() time.Duration {
	return timing.interCharacter
}

// InterFrame returns the validated t3.5 safety interval.
func (timing RTUTiming) InterFrame() time.Duration {
	return timing.interFrame
}

// MaxResponseLatency returns the endpoint-declared quarantine latency bound.
func (timing RTUTiming) MaxResponseLatency() time.Duration {
	return timing.maxResponseLatency
}

// MaxQuiescence returns the finite bound before explicit recovery is required.
func (timing RTUTiming) MaxQuiescence() time.Duration {
	return timing.maxQuiescence
}

// FrameTransmitHorizon returns a conservative full-frame serialization time.
func (timing RTUTiming) FrameTransmitHorizon(frameBytes int) (time.Duration, error) {
	if frameBytes <= 0 ||
		frameBytes > MaxRTUADUSize ||
		timing.characterTime <= 0 ||
		int64(frameBytes) > math.MaxInt64/int64(timing.characterTime) {
		return 0, protocolError(
			ErrorInvalidRange,
			0,
			0,
			"rtu_frame_horizon",
			-1,
		)
	}
	return time.Duration(frameBytes) * timing.characterTime, nil
}
