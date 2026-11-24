package session

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// SessionDeadlineMargin keeps a transaction deadline strictly inside the caller deadline.
const SessionDeadlineMargin = 250 * time.Millisecond

// SessionTimeout returns the transaction budget that stays inside ctx.
func SessionTimeout(ctx context.Context) time.Duration { //nolint:revive // required public name in package session
	timeout := 5 * time.Second
	deadline, ok := ctx.Deadline()
	if !ok {
		return timeout
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return time.Millisecond
	}
	inside := remaining - SessionDeadlineMargin
	if inside < remaining/2 {
		inside = remaining / 2
	}
	if inside < timeout {
		timeout = inside
	}
	return timeout
}

// EndpointSession binds one caller-supplied owner generation.
type EndpointSession struct {
	generation uint64
	closed     atomic.Bool
}

// NewEndpointSession refuses a closed owner.
func NewEndpointSession(initialGeneration uint64, ownerClosed bool) (*EndpointSession, error) {
	if ownerClosed {
		return nil, errors.New("read-only session closed")
	}
	return &EndpointSession{generation: initialGeneration}, nil
}

// Check reports session closure, then owner closure, then a generation change.
func (session *EndpointSession) Check(currentGeneration uint64, ownerClosed bool) error {
	if session == nil || session.closed.Load() {
		return errors.New("read-only session closed")
	}
	if ownerClosed {
		return errors.New("read-only session generation fenced")
	}
	if currentGeneration != session.generation {
		return errors.New("read-only session generation fenced")
	}
	return nil
}

// Close marks only this session closed.
func (session *EndpointSession) Close() error {
	if session != nil {
		session.closed.Store(true)
	}
	return nil
}
