package service

import (
	"context"
	"errors"

	"github.com/HaniLabs/Toolify-sanitized-review/internal/spaces"
)

func (s *Service) checkSpace(ctx context.Context, principal string, args map[string]any) (any, error) {
	if principal != "owner" {
		return nil, errors.New("owner required")
	}
	id := stringArg(args, "environment_id")
	if len(args) != 1 || id == "" {
		return nil, errors.New("space.check requires only environment_id")
	}
	s.mu.Lock()
	env, ok := s.state.Environments[id]
	s.mu.Unlock()
	if !ok || env.Kind != "linux-space" || env.Space == nil {
		return nil, errors.New("existing Linux Space environment required")
	}
	return spaces.CheckReadiness(ctx, s.Spaces, *env.Space), nil
}
