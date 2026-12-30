package portal

// serverFeatures names the sync capabilities this build serves to apps.
// Apps compare it with the features they use and warn when the server is
// older than they expect. Only ever append: an app reads a missing name as
// "this server cannot do that". Synced preference keys are listed separately
// in the preferences response.
var serverFeatures = []string{
	"preferences",
	"device_preferences",
	"personal_vaults",
	"organization_vaults",
	"key_rotation",
	"vault_restore",
	"applied_reports",
	"managed_vault_removal",
	"vault_device_links",
	"mobile_sign_in",
	"terminal_history",
	"sync_events",
	"vault_link_reasons",
	"reacher_link",
	"web_app",
	"organization_messages",
}

type serverInfo struct {
	Version  string   `json:"version"`
	Commit   string   `json:"commit"`
	Features []string `json:"features"`
}

func currentServerInfo() serverInfo {
	return serverInfo{Version: serverBuild.Version, Commit: serverBuild.Commit, Features: serverFeatures}
}
