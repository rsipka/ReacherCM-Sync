package buildinfo

import (
	"context"
	"sync/atomic"
	"time"
)

const releaseCheckInterval = 15 * time.Minute

type ReleaseCheck struct {
	tag       string
	published atomic.Pointer[releaseResult]
}

type releaseResult struct {
	build       Info
	unavailable bool
}

type ReleaseStatus struct {
	Tag         string
	Moving      bool
	Target      Info
	Different   bool
	Unavailable bool
}

func NewReleaseCheck(ctx context.Context, tag, username, token string) *ReleaseCheck {
	if tag == "" {
		return nil
	}
	check := &ReleaseCheck{tag: tag}
	if movingReleaseTag(tag) {
		registry := ghcr{origin: "https://ghcr.io", client: ghcrClient(), username: username, token: token}
		go check.watch(ctx, func(ctx context.Context) (Info, error) {
			return registry.imageBuild(ctx, tag)
		})
	}
	return check
}

func movingReleaseTag(tag string) bool {
	switch tag {
	case "latest", "edge", "nightly":
		return true
	default:
		return false
	}
}

func (check *ReleaseCheck) watch(ctx context.Context, lookup func(context.Context) (Info, error)) {
	ticker := time.NewTicker(releaseCheckInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		request, cancel := context.WithTimeout(ctx, 8*time.Second)
		build, err := lookup(request)
		cancel()
		check.published.Store(&releaseResult{build: build, unavailable: err != nil})

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (check *ReleaseCheck) Status(running Info) ReleaseStatus {
	if check == nil {
		return ReleaseStatus{}
	}
	status := ReleaseStatus{Tag: check.tag, Moving: movingReleaseTag(check.tag)}
	if !status.Moving {
		status.Target.Version = check.tag
		status.Different = check.tag != running.Version
		return status
	}
	if result := check.published.Load(); result != nil {
		status.Target = result.build
		status.Unavailable = result.unavailable
		status.Different = !result.unavailable && result.build != running
	}
	return status
}
