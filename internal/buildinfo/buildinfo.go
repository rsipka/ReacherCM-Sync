package buildinfo

import (
	"net/url"
	"runtime/debug"
	"strings"
)

// Release and container builds set these values through the linker.
var version, commit string
var source = "https://github.com/rsipka/ReacherCM-Sync"

type Info struct {
	Version string
	Commit  string
}

func Read() Info {
	info := Info{Version: version, Commit: commit}
	if build, ok := debug.ReadBuildInfo(); ok {
		if info.Version == "" && build.Main.Version != "(devel)" {
			info.Version = build.Main.Version
		}
		if info.Commit == "" {
			for _, setting := range build.Settings {
				if setting.Key == "vcs.revision" {
					info.Commit = setting.Value
					break
				}
			}
		}
	}
	if info.Version == "" {
		info.Version = "development"
	}
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	return info
}

func (info Info) SourceURL() string {
	if info.Commit == "" || info.Commit == "unknown" {
		return source
	}
	return strings.TrimRight(source, "/") + "/tree/" + url.PathEscape(info.Commit)
}

func (info Info) ShortCommit() string {
	return info.Commit[:min(12, len(info.Commit))]
}
