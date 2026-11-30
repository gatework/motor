package fabric

import (
	"context"
	"errors"

	"github.com/gatework/motor/internal/netops/access"
)

// Conversation is one exclusive switch session borrowed by a collection or change.
type Conversation interface {
	Read(ctx context.Context, command string) (string, error)
	Execute(ctx context.Context, script access.Script) (access.Result, error)
}

// Dialer opens a session to a resolved target and closes it after run.
type Dialer func(context.Context, access.Target, func(context.Context, Conversation) error) error

// ConnectorDialer opens a real device session for one callback.
func ConnectorDialer() Dialer {
	return func(ctx context.Context, t access.Target, run func(context.Context, Conversation) error) (err error) {
		s, err := access.Open(ctx, t)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, s.Close()) }()
		return run(ctx, conversation{s})
	}
}

type conversation struct{ s *access.Session }

func (c conversation) Read(ctx context.Context, command string) (string, error) {
	return c.s.Show(ctx, command)
}

func (c conversation) Execute(ctx context.Context, script access.Script) (access.Result, error) {
	return c.s.ExecuteScript(ctx, script)
}
