package session

import (
	"context"
	"testing"
	"time"
)

func TestEndpointSessionTimeoutStaysInsideCallerDeadline(t *testing.T) {
	if got := SessionTimeout(context.Background()); got != 5*time.Second {
		t.Fatalf("no caller deadline: %v", got)
	}
	cases := []struct{ remaining, min, max time.Duration }{
		{5 * time.Second, 4 * time.Second, 5*time.Second - SessionDeadlineMargin},
		{2 * time.Second, time.Second, 2*time.Second - SessionDeadlineMargin},
		{300 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond},
	}
	for _, tc := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), tc.remaining)
		got := SessionTimeout(ctx)
		cancel()
		if got < tc.min || got > tc.max {
			t.Fatalf("remaining %v: transaction timeout %v outside [%v, %v]", tc.remaining, got, tc.min, tc.max)
		}
		if got >= tc.remaining {
			t.Fatalf("remaining %v: transaction timeout %v is not strictly inside the caller deadline", tc.remaining, got)
		}
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got := SessionTimeout(expired); got != time.Millisecond {
		t.Fatalf("expired caller deadline: %v", got)
	}
}

func TestEndpointSessionCheckOrder(t *testing.T) {
	if _, err := NewEndpointSession(4, true); err == nil || err.Error() != "read-only session closed" {
		t.Fatalf("closed owner error = %v", err)
	}
	session, err := NewEndpointSession(4, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Check(4, false); err != nil {
		t.Fatal(err)
	}
	if err := session.Check(4, true); err == nil || err.Error() != "read-only session generation fenced" {
		t.Fatalf("owner closed error = %v", err)
	}
	if err := session.Check(9, false); err == nil || err.Error() != "read-only session generation fenced" {
		t.Fatalf("changed generation error = %v", err)
	}
	ownerGeneration := uint64(4)
	ownerClosed := false
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if ownerGeneration != 4 || ownerClosed {
		t.Fatalf("close changed owner generation %d closed %v", ownerGeneration, ownerClosed)
	}
	if session.generation != 4 {
		t.Fatalf("close changed session generation %d", session.generation)
	}
	if err := session.Check(4, false); err == nil || err.Error() != "read-only session closed" {
		t.Fatalf("closed session error = %v", err)
	}
	var closed *EndpointSession
	if err := closed.Check(4, false); err == nil || err.Error() != "read-only session closed" {
		t.Fatalf("nil session error = %v", err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
}
