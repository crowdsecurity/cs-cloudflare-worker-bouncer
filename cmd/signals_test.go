package cmd

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"
)

// runUntilCanceled runs HandleSignals next to a goroutine returning other
// (when not nil), like Execute does, and returns the error Execute would get
// from its context once it is canceled.
func runUntilCanceled(t *testing.T, sig syscall.Signal, other error) error {
	t.Helper()

	g, ctx := errgroup.WithContext(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// keep the test process alive if a signal arrives before HandleSignals has registered
	guard := make(chan os.Signal, 100)
	signal.Notify(guard, sig)
	defer signal.Stop(guard)

	g.Go(func() error { return HandleSignals(ctx) })

	if other != nil {
		g.Go(func() error { return other })
	} else {
		// HandleSignals registers itself in its goroutine: send the signal until it has been received
		go func() {
			for ctx.Err() == nil {
				_ = syscall.Kill(syscall.Getpid(), sig)
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}

	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("context not canceled")
	}

	return shutdownError(ctx)
}

func TestSignalIsACleanShutdown(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		if err := runUntilCanceled(t, sig, nil); err != nil {
			t.Fatalf("%s: expected a clean shutdown, got: %v", sig, err)
		}
	}
}

func TestOtherFailureIsStillAnError(t *testing.T) {
	err := runUntilCanceled(t, 0, errors.New("boom"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected an error, got: %v", err)
	}
}
