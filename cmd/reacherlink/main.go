// Command reacherlink is the Reacher Link agent. It runs inside a private
// network, connects out to the Reacher CM Sync server's hub, and carries the
// connections that organization members are allowed to open.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rsipka/ReacherCM-Sync/internal/buildinfo"
	"github.com/rsipka/ReacherCM-Sync/internal/link"
)

const usage = `usage: reacherlink <command>

  enroll --server URL   link this machine with a one-time code read from
                        standard input or REACHERLINK_CODE
  run                   carry connections (enrolls first when REACHERLINK_SERVER
                        and REACHERLINK_CODE are set and no link exists)
  status                show the link
  unlink                forget the link on this machine
  version               show the version

State is kept in REACHERLINK_STATE_DIR (default /var/lib/reacherlink).`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "reacherlink:", err)
		if errors.Is(err, link.ErrAgentRemoved) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}

func stateDir() string {
	if dir := os.Getenv("REACHERLINK_STATE_DIR"); dir != "" {
		return dir
	}
	return "/var/lib/reacherlink"
}

func statePath() string { return filepath.Join(stateDir(), "agent.json") }

func version() string {
	if v := buildinfo.Read().Version; v != "" {
		return v
	}
	return "development"
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "enroll":
		flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
		server := flags.String("server", os.Getenv("REACHERLINK_SERVER"), "Sync server address")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		code := os.Getenv("REACHERLINK_CODE")
		if code == "" {
			line, err := bufio.NewReader(io.LimitReader(os.Stdin, 1024)).ReadString('\n')
			if err != nil && line == "" {
				return errors.New("pass the one-time code on standard input")
			}
			code = line
		}
		return enroll(*server, code)
	case "run":
		if len(args) != 1 {
			return errors.New(usage)
		}
		return serve()
	case "status":
		state, err := loadState()
		if err != nil {
			return err
		}
		fmt.Printf("Agent:        %s (%s)\nServer:       %s\nOrganization: %s\nVersion:      %s\n",
			state.Name, state.ID, state.Server, state.Organization, version())
		return nil
	case "unlink":
		if err := os.Remove(statePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Println("This machine is no longer linked. Remove the agent on the Sync server too.")
		return nil
	case "version":
		fmt.Println(version())
		return nil
	}
	return errors.New(usage)
}

func serverOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("give the Sync server address, such as --server https://sync.example.com")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return "", errors.New("the Sync server address must use HTTPS")
	}
	u.Path = ""
	return u.String(), nil
}

func enroll(server, code string) error {
	origin, err := serverOrigin(server)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	state, err := link.Enroll(ctx, &http.Client{Timeout: 30 * time.Second}, origin, code, version())
	if err != nil {
		return err
	}
	if err := saveState(state); err != nil {
		return err
	}
	fmt.Printf("Linked as %q. Start the agent with: reacherlink run\n", state.Name)
	return nil
}

func loadState() (link.AgentState, error) {
	var state link.AgentState
	data, err := os.ReadFile(statePath())
	if errors.Is(err, os.ErrNotExist) {
		return state, errors.New("this machine is not linked yet; run reacherlink enroll first")
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil || state.Token == "" || len(state.Key) != 32 {
		return state, errors.New("the link file is damaged; run reacherlink unlink and enroll again")
	}
	return state, nil
}

func saveState(state link.AgentState) error {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(stateDir(), ".agent-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), statePath())
}

func serve() error {
	state, err := loadState()
	if err != nil && os.Getenv("REACHERLINK_CODE") != "" && os.Getenv("REACHERLINK_SERVER") != "" {
		if _, statErr := os.Stat(statePath()); errors.Is(statErr, os.ErrNotExist) {
			if err := enroll(os.Getenv("REACHERLINK_SERVER"), os.Getenv("REACHERLINK_CODE")); err != nil {
				return err
			}
			state, err = loadState()
		}
	}
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	logger.Info("Reacher Link agent starting", "version", version(), "commit", buildinfo.Read().ShortCommit(),
		"agent", state.Name, "server", state.Server)
	agent := &link.Agent{State: state, Version: version(), Log: logger}
	err = agent.Run(ctx)
	if errors.Is(err, link.ErrAgentRemoved) {
		// A removed agent forgets its link so it cannot be reused.
		_ = os.Remove(statePath())
		return err
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
