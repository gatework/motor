package fabric

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/go-vxlan/adapter/netconnector"
	"github.com/gatework/go-vxlan/collect"
	"github.com/gatework/net-connector/connector"

	"github.com/gatework/motor/internal/netops/access"
)

// Conversation is one exclusive device session lent to a callback. Read
// captures a show command for go-vxlan; Execute sends configuration.
type Conversation interface {
	collect.Session
	Execute(ctx context.Context, script connector.Script) (connector.Result, error)
}

// Dialer opens a session to a resolved target and lends it to run, which
// must not keep it. It closes the session when run returns.
type Dialer func(ctx context.Context, t access.Target, run func(context.Context, Conversation) error) error

// ConnectorDialer opens real device sessions through net-connector.
func ConnectorDialer() Dialer {
	return func(ctx context.Context, t access.Target, run func(context.Context, Conversation) error) (err error) {
		d, err := connector.New(t.Platform, t.Config)
		if err != nil {
			return fmt.Errorf("fabric: new session %s: %w", t.Device.IP, err)
		}
		defer func() {
			if closeErr := d.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("fabric: close session: %w", closeErr))
			}
		}()
		if err := d.Connect(ctx); err != nil {
			return fmt.Errorf("fabric: connect %s: %w", t.Device.IP, err)
		}
		opErr, cleanupErr := d.WithBorrowedOperation(ctx, func(ctx context.Context, op *connector.Operation) error {
			return run(ctx, conversation{Operation: op, Device: d, op: op})
		})
		return errors.Join(opErr, cleanupErr)
	}
}

// conversation adapts a borrowed net-connector operation.
type conversation struct {
	netconnector.Session

	op *connector.Operation
}

// Execute sends a configuration script on the borrowed operation.
func (c conversation) Execute(ctx context.Context, script connector.Script) (connector.Result, error) {
	return c.op.ExecuteScript(ctx, script, connector.ExecuteOptions{})
}

// opener adapts a Dialer to go-vxlan's collection protocol.
func opener(dial Dialer, t access.Target) collect.OpenSession {
	return func(ctx context.Context, fn func(context.Context, collect.Session) error) error {
		return dial(ctx, t, func(ctx context.Context, c Conversation) error { return fn(ctx, c) })
	}
}
