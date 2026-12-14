package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// The Reacher CM app's releases carry the web build as these assets.
	webAppAsset     = "reachercm-web.tar.gz"
	webAppSignature = webAppAsset + ".sig"
	defaultWebRepo  = "rsipka/ReacherCM"
	// The app's release signing key (the same key signs its updates).
	defaultWebKey     = "RWQBJEFzYrGZlgu0yXSZBcg6qmWuTeQ5tQMw03qTXMPgvUAq/1IjtJKV"
	maxWebArchive     = 100 << 20
	maxWebUnpacked    = 300 << 20
	maxWebFiles       = 10000
	webCurrentFile    = "current"
	webReleasesFolder = "releases"
)

var webTag = regexp.MustCompile(`^v[0-9][0-9A-Za-z.\-]{0,63}$`)

// webAppSource installs the web build from the app's GitHub releases into
// dir/releases/<tag> and names the one in use in dir/current. WEB_APP_RELEASE
// picks the channel: stable (default), dev (stable and dev builds),
// nightly (any build), a tag such as v26.12.1, or off to serve WEB_APP_DIR
// as it is.
type webAppSource struct {
	dir     string
	channel string
	repo    string
	api     string
	key     minisignKey
	client  *http.Client
	auto    bool
	every   time.Duration

	mu      sync.Mutex
	checked time.Time
	root    string
}

type webRelease struct {
	Tag         string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (r webRelease) asset(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func webAppSourceFromEnv(dir string) (*webAppSource, error) {
	channel := strings.ToLower(strings.TrimSpace(env("WEB_APP_RELEASE", "stable")))
	if channel == "off" || channel == "" {
		return nil, nil
	}
	if channel != "stable" && channel != "dev" && channel != "nightly" && !webTag.MatchString(channel) {
		return nil, fmt.Errorf("WEB_APP_RELEASE must be stable, dev, nightly, off or a release tag such as v26.12.1, not %q", channel)
	}
	key, err := parseMinisignKey(env("WEB_APP_PUBLIC_KEY", defaultWebKey))
	if err != nil {
		return nil, fmt.Errorf("WEB_APP_PUBLIC_KEY: %w", err)
	}
	every, err := time.ParseDuration(env("WEB_APP_CHECK_INTERVAL", "6h"))
	if err != nil || every < 5*time.Minute {
		return nil, errors.New("WEB_APP_CHECK_INTERVAL must be a duration of at least 5m, such as 6h")
	}
	auto := true
	switch strings.ToLower(env("WEB_APP_AUTO_UPDATE", "true")) {
	case "true", "1", "yes", "on":
	case "false", "0", "no", "off":
		auto = false
	default:
		return nil, errors.New("WEB_APP_AUTO_UPDATE must be true or false")
	}
	return &webAppSource{
		dir: dir, channel: channel, repo: env("WEB_APP_REPOSITORY", defaultWebRepo),
		api: strings.TrimRight(env("WEB_APP_GITHUB_API", "https://api.github.com"), "/"), key: key, auto: auto, every: every,
		client: &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

// installed is the tag in use, or "" when none is installed.
func (s *webAppSource) installed() string {
	raw, err := os.ReadFile(filepath.Join(s.dir, webCurrentFile))
	tag := strings.TrimSpace(string(raw))
	if err != nil || !webTag.MatchString(tag) {
		return ""
	}
	if _, err := os.Stat(filepath.Join(s.dir, webReleasesFolder, tag, "index.html")); err != nil {
		return ""
	}
	return tag
}

// current is the folder to serve, re-read every few seconds so an update
// installed by `reachersync web update` is picked up.
func (s *webAppSource) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.checked) > 5*time.Second {
		s.checked = time.Now()
		if tag := s.installed(); tag != "" {
			s.root = filepath.Join(s.dir, webReleasesFolder, tag)
		} else {
			s.root = ""
		}
	}
	return s.root
}

// latest finds the newest release of the channel that carries a signed web build.
func (s *webAppSource) latest(ctx context.Context) (webRelease, error) {
	var releases []webRelease
	if webTag.MatchString(s.channel) {
		var one webRelease
		if err := s.getJSON(ctx, "/repos/"+s.repo+"/releases/tags/"+url.PathEscape(s.channel), &one); err != nil {
			return webRelease{}, err
		}
		releases = []webRelease{one}
	} else if err := s.getJSON(ctx, "/repos/"+s.repo+"/releases?per_page=50", &releases); err != nil {
		return webRelease{}, err
	}
	var best webRelease
	for _, r := range releases {
		if r.Draft || !webTag.MatchString(r.Tag) || r.asset(webAppAsset) == "" || r.asset(webAppSignature) == "" {
			continue
		}
		// Go by the tag as well as the pre-release flag: a dev or nightly
		// release that was left unflagged must not reach stable servers.
		nightly := strings.HasSuffix(r.Tag, ".nightly")
		preview := r.Prerelease || strings.Contains(r.Tag, "-")
		if (s.channel == "stable" && preview) || (s.channel == "dev" && nightly) {
			continue
		}
		if best.Tag == "" || r.PublishedAt.After(best.PublishedAt) {
			best = r
		}
	}
	if best.Tag == "" {
		return webRelease{}, fmt.Errorf("no %s release of %s has a web build yet", s.channel, s.repo)
	}
	return best, nil
}

func (s *webAppSource) getJSON(ctx context.Context, endpoint string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.api+endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "reachersync-web")
	response, err := s.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered HTTP %d for %s", response.StatusCode, endpoint)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(into)
}

func (s *webAppSource) download(ctx context.Context, link string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "reachersync-web")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download answered HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("download is larger than allowed")
	}
	return body, nil
}

// update installs the channel's newest web build if it is not the one in
// use. It returns the tag in use afterwards.
func (s *webAppSource) update(ctx context.Context) (string, bool, error) {
	release, err := s.latest(ctx)
	if err != nil {
		return s.installed(), false, err
	}
	if release.Tag == s.installed() {
		return release.Tag, false, nil
	}
	if err := s.install(ctx, release); err != nil {
		return s.installed(), false, fmt.Errorf("installing %s: %w", release.Tag, err)
	}
	return release.Tag, true, nil
}

func (s *webAppSource) install(ctx context.Context, release webRelease) error {
	// One install at a time, also across `reachersync web update` runs.
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	lock := filepath.Join(s.dir, ".installing")
	if info, err := os.Stat(lock); err == nil && time.Since(info.ModTime()) > 30*time.Minute {
		_ = os.Remove(lock)
	}
	if err := os.Mkdir(lock, 0o755); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("another update is being installed")
		}
		return err
	}
	defer os.Remove(lock)
	signature, err := s.download(ctx, release.asset(webAppSignature), 16<<10)
	if err != nil {
		return err
	}
	archive, err := s.download(ctx, release.asset(webAppAsset), maxWebArchive)
	if err != nil {
		return err
	}
	if err := verifyMinisign(s.key, archive, signature); err != nil {
		return fmt.Errorf("the web build's signature is not valid: %w", err)
	}
	releases := filepath.Join(s.dir, webReleasesFolder)
	if err := os.MkdirAll(releases, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(releases, ".new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := unpackWebBuild(archive, staging); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(staging, "index.html")); err != nil {
		return errors.New("the web build has no index.html")
	}
	target := filepath.Join(releases, release.Tag)
	if err := os.RemoveAll(target); err != nil {
		return err
	}
	if err := os.Rename(staging, target); err != nil {
		return err
	}
	previous := s.installed()
	pointer := filepath.Join(s.dir, ".current.new")
	if err := os.WriteFile(pointer, []byte(release.Tag+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(pointer, filepath.Join(s.dir, webCurrentFile)); err != nil {
		return err
	}
	// Keep the build before this one, so pages still open can load it.
	entries, _ := os.ReadDir(releases)
	for _, entry := range entries {
		if name := entry.Name(); name != release.Tag && name != previous {
			_ = os.RemoveAll(filepath.Join(releases, name))
		}
	}
	return nil
}

// unpackWebBuild extracts plain files and folders only, inside dir.
func unpackWebBuild(archive []byte, dir string) error {
	compressed, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	reader := tar.NewReader(compressed)
	var total int64
	files := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(header.Name, "./"))
		if name == "." {
			continue
		}
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "\\") {
			return fmt.Errorf("unsafe path %q in the web build", header.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			files++
			total += header.Size
			if files > maxWebFiles || total > maxWebUnpacked {
				return errors.New("the web build is larger than allowed")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(file, io.LimitReader(reader, header.Size))
			closeErr := file.Close()
			if copyErr != nil || closeErr != nil {
				return errors.Join(copyErr, closeErr)
			}
		default:
			return fmt.Errorf("unsupported entry %q in the web build", header.Name)
		}
	}
}

// keepUpdated installs a build on first start and then checks for newer
// ones every WEB_APP_CHECK_INTERVAL; with WEB_APP_AUTO_UPDATE=false it only
// logs that one is available.
func (s *webAppSource) keepUpdated(ctx context.Context) {
	retry := time.Minute
	for {
		wait := s.every
		if s.installed() == "" {
			if tag, _, err := s.update(ctx); err != nil {
				log.Printf("web app: no build installed yet: %v (retrying in %s)", err, retry)
				wait, retry = retry, min(retry*2, s.every)
			} else {
				log.Printf("web app: installed %s", tag)
			}
		} else if s.auto {
			if tag, changed, err := s.update(ctx); err != nil {
				log.Printf("web app: update check failed: %v", err)
			} else if changed {
				log.Printf("web app: updated to %s", tag)
			}
		} else if release, err := s.latest(ctx); err != nil {
			log.Printf("web app: update check failed: %v", err)
		} else if release.Tag != s.installed() {
			log.Printf("web app: %s is available (running %s); run `reachersync web update` to install it", release.Tag, s.installed())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// runWebAppCommand handles `reachersync web update` and `web status`.
func runWebAppCommand(command string) error {
	source, err := webAppSourceFromEnv(env("WEB_APP_DIR", "/web"))
	if err != nil {
		return err
	}
	if source == nil {
		return errors.New("WEB_APP_RELEASE is off: the web build in WEB_APP_DIR is managed by hand")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	installed := source.installed()
	if installed == "" {
		installed = "none"
	}
	switch command {
	case "status":
		fmt.Printf("channel:   %s\ninstalled: %s\n", source.channel, installed)
		release, err := source.latest(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("latest:    %s\n", release.Tag)
		if release.Tag != installed {
			fmt.Println("An update is available: run `reachersync web update`.")
		}
		return nil
	case "update":
		tag, changed, err := source.update(ctx)
		if err != nil {
			return err
		}
		if changed {
			fmt.Printf("Installed %s (was %s). The web service serves it within a few seconds.\n", tag, installed)
		} else {
			fmt.Printf("%s is already the latest %s web build.\n", tag, source.channel)
		}
		return nil
	}
	return errors.New("usage: reachersync web [healthcheck | status | update]")
}
