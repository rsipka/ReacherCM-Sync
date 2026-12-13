package main

import "testing"

func TestWebAppEnabled(t *testing.T) {
	for _, c := range []struct {
		link, url, profiles string
		want                bool
	}{
		{"", "", "", false},
		{"", "", "link", false},
		{"", "", "link,web", true},
		{"", "", "*", true},
		{"", "https://sync.example.com/web", "", true},
		{"false", "", "web", false},
		{"true", "", "", true},
	} {
		t.Setenv("WEB_APP_LINK", c.link)
		t.Setenv("WEB_APP_URL", c.url)
		t.Setenv("COMPOSE_PROFILES", c.profiles)
		if got := webAppEnabled(); got != c.want {
			t.Errorf("WEB_APP_LINK=%q WEB_APP_URL=%q COMPOSE_PROFILES=%q: %v, want %v", c.link, c.url, c.profiles, got, c.want)
		}
	}
}
