package buildinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
)

const syncRepository = "rsipka/reachercm-sync"
const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

var sha256Digest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type ghcr struct {
	origin   string
	client   *http.Client
	username string
	token    string
}

type imageManifest struct {
	Config struct {
		Digest string
	}
	Manifests []struct {
		Digest   string
		Platform struct {
			OS           string
			Architecture string
		}
	}
}

func ghcrClient() *http.Client {
	return &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || r.URL.Scheme != "https" {
			return http.ErrUseLastResponse
		}
		if r.URL.Host != via[0].URL.Host {
			r.Header.Del("Authorization")
		}
		return nil
	}}
}

func (g ghcr) imageBuild(ctx context.Context, tag string) (Info, error) {
	query := url.Values{"service": {"ghcr.io"}, "scope": {"repository:" + syncRepository + ":pull"}}
	var auth struct {
		Token string
	}
	if err := g.get(ctx, "/token?"+query.Encode(), "", "", &auth); err != nil {
		return Info{}, err
	}
	if auth.Token == "" {
		return Info{}, errors.New("GHCR response did not include a pull token")
	}

	repository := "/v2/" + syncRepository
	var manifest imageManifest
	if err := g.get(ctx, repository+"/manifests/"+url.PathEscape(tag), manifestTypes, auth.Token, &manifest); err != nil {
		return Info{}, err
	}
	if len(manifest.Manifests) > 0 {
		var digest string
		for _, entry := range manifest.Manifests {
			if entry.Platform.OS == "linux" && entry.Platform.Architecture == "amd64" {
				digest = entry.Digest
				break
			}
		}
		if !sha256Digest.MatchString(digest) {
			return Info{}, errors.New("GHCR index did not include a Linux x86-64 image")
		}
		manifest = imageManifest{}
		if err := g.get(ctx, repository+"/manifests/"+digest, manifestTypes, auth.Token, &manifest); err != nil {
			return Info{}, err
		}
	}
	if !sha256Digest.MatchString(manifest.Config.Digest) {
		return Info{}, errors.New("GHCR manifest did not include an image config digest")
	}
	var image struct {
		Config struct {
			Labels map[string]string
		}
	}
	if err := g.get(ctx, repository+"/blobs/"+manifest.Config.Digest, "", auth.Token, &image); err != nil {
		return Info{}, err
	}
	build := Info{
		Version: image.Config.Labels["org.opencontainers.image.version"],
		Commit:  image.Config.Labels["org.opencontainers.image.revision"],
	}
	if build.Version == "" || build.Commit == "" {
		return Info{}, errors.New("GHCR image did not include its version and commit")
	}
	return build, nil
}

func (g ghcr) get(ctx context.Context, path, accept, bearer string, result any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, g.origin+path, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	} else if g.username != "" && g.token != "" {
		request.SetBasicAuth(g.username, g.token)
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := g.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GHCR returned HTTP %d", response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result)
}
