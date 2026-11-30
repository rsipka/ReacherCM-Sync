package buildinfo

import (
	"context"
	"sync/atomic"
	"time"
)

const releaseCheckInterval = 15 * time.Minute

type ReleaseCheck struct {
	tag  string
	edge atomic.Pointer[edgeResult]
}

type edgeResult struct {
	build       Info
	unavailable bool
}

type ReleaseStatus struct {
	Tag         string
	Target      Info
	Different   bool
	Unavailable bool
}

func NewReleaseCheck(ctx context.Context, tag, username, token string) *ReleaseCheck {
	if tag == "" {
		return nil
	}
	check := &ReleaseCheck{tag: tag}
	if tag == "edge" {
		registry := ghcr{origin: "https://ghcr.io", client: ghcrClient(), username: username, token: token}
		go check.watchEdge(ctx, registry.edgeBuild)
	}
	return check
}

func (check *ReleaseCheck) watchEdge(ctx context.Context, lookup func(context.Context) (Info, error)) {
	ticker := time.NewTicker(releaseCheckInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		request, cancel := context.WithTimeout(ctx, 8*time.Second)
		build, err := lookup(request)
		cancel()
		check.edge.Store(&edgeResult{build: build, unavailable: err != nil})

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
	status := ReleaseStatus{Tag: check.tag}
	if check.tag != "edge" {
		status.Target.Version = check.tag
		status.Different = check.tag != running.Version
		return status
	}
	if result := check.edge.Load(); result != nil {
		status.Target = result.build
		status.Unavailable = result.unavailable
		status.Different = !result.unavailable && result.build != running
	}
	return status
}
