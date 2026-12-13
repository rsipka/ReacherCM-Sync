package main

import (
	"log"

	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
)

// logStarting records which build a service runs, so its log shows the
// version after an image update.
func logStarting(service string) {
	info := buildinfo.Read()
	log.Printf("%s %s (commit %s) starting", service, info.Version, info.ShortCommit())
}
