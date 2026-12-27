package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/event"
)

// Channel is a notifier that can also send a setup test.
type Channel interface {
	approval.Notifier
	Test(ctx context.Context) error
}

// Named pairs a channel with its display name.
type Named struct {
	Name    string
	Channel Channel
}

// Multi fans a request out to every channel concurrently. It succeeds when
// at least one channel delivered, so one broken channel never blocks an
// approval that another channel can carry.
type Multi []Named

// Notify implements approval.Notifier.
func (m Multi) Notify(ctx context.Context, r approval.Request) error {
	return m.each(func(c Channel) error { return c.Notify(ctx, r) })
}

// TaskFor implements approval.TaskSharer when one of the channels does (the
// hub): the task goes with the request only if that channel shares it.
func (m Multi) TaskFor(tc *event.ToolCall) string {
	for _, n := range m {
		if ts, ok := n.Channel.(approval.TaskSharer); ok {
			if t := ts.TaskFor(tc); t != "" {
				return t
			}
		}
	}
	return ""
}

// Test sends a test through every channel and reports each failure.
func (m Multi) Test(ctx context.Context) error {
	return m.each(func(c Channel) error { return c.Test(ctx) })
}

// Has reports whether a channel with that name is configured.
func (m Multi) Has(name string) bool {
	for _, c := range m {
		if c.Name == name {
			return true
		}
	}
	return false
}

// Names lists the channel names, for status output.
func (m Multi) Names() string {
	names := make([]string, len(m))
	for i, n := range m {
		names[i] = n.Name
	}
	return strings.Join(names, " + ")
}

func (m Multi) each(f func(Channel) error) error {
	if len(m) == 0 {
		return errors.New("no notification channel configured")
	}
	errs := make([]error, len(m))
	var wg sync.WaitGroup
	for i, n := range m {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(n.Channel); err != nil {
				errs[i] = fmt.Errorf("%s: %w", n.Name, err)
			}
		}()
	}
	wg.Wait()
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	if failed == len(m) {
		return errors.Join(errs...)
	}
	return nil
}
