package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/HACKE-RC/maze/internal/mcpserver"
	"github.com/HACKE-RC/maze/internal/vault"
	"github.com/HACKE-RC/maze/internal/version"
)

// serverState is what a running maze serve records about itself, for maze info.
// It never holds the bearer token or anything from the vault.
type serverState struct {
	PID       int       `json:"pid"`
	Version   string    `json:"version"`
	Transport string    `json:"transport"`
	Listen    string    `json:"listen,omitempty"` // host:port, HTTP only
	Started   time.Time `json:"started"`
	Unlock    string    `json:"unlock"`
}

func thisServer(transport, listen, unlock string) serverState {
	return serverState{
		PID:       os.Getpid(),
		Version:   version.Current,
		Transport: transport,
		Listen:    listen,
		Started:   time.Now(),
		Unlock:    unlock,
	}
}

// runDir holds one state file per running server, next to the vault.
func runDir(vaultPath string) string {
	return filepath.Join(filepath.Dir(vaultPath), "run")
}

// recordServer makes this server visible to maze info until release is called.
// A server that cannot write its state file still serves; it is only missing from maze info.
func recordServer(vaultPath string, st serverState, log *slog.Logger) (release func()) {
	release, err := writeServerState(vaultPath, st)
	if err != nil {
		log.Warn("maze info will not list this server", "err", err)
		return func() {}
	}
	return release
}

// writeServerState writes the state file and keeps a lock on it until release is called.
// The lock, not the file, is what says the server is alive: the kernel drops it when the
// process dies, so a crashed server's file reads as stale and a reused PID is never mistaken
// for a server. The file is locked before it gets its final name, so maze info cannot see it
// unlocked.
func writeServerState(vaultPath string, st serverState) (release func(), err error) {
	dir := runDir(vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".starting-*")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func(), error) {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fail(err)
	}
	if err := json.NewEncoder(f).Encode(st); err != nil {
		return fail(err)
	}
	final := filepath.Join(dir, strconv.Itoa(st.PID)+".json")
	if err := os.Rename(f.Name(), final); err != nil {
		return fail(err)
	}
	return func() {
		os.Remove(final)
		f.Close()
	}, nil
}

// runningServers returns the servers that are alive, oldest first, and deletes the state
// files dead servers left behind.
func runningServers(vaultPath string) ([]serverState, error) {
	paths, err := filepath.Glob(filepath.Join(runDir(vaultPath), "*.json"))
	if err != nil {
		return nil, err
	}
	var servers []serverState
	for _, path := range paths {
		st, alive, err := readServerState(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if alive {
			servers = append(servers, st)
		}
	}
	slices.SortFunc(servers, func(a, b serverState) int { return a.Started.Compare(b.Started) })
	return servers, nil
}

func readServerState(path string) (st serverState, alive bool, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, false, nil // the server exited after the directory was listed
	}
	if err != nil {
		return st, false, err
	}
	defer f.Close()

	switch err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); {
	case err == nil:
		// Nobody holds the lock: the server died without cleaning up.
		os.Remove(path)
		return st, false, nil
	case !errors.Is(err, syscall.EWOULDBLOCK):
		return st, false, err
	}
	if err := json.NewDecoder(f).Decode(&st); err != nil {
		return st, false, err
	}
	return st, true, nil
}

func runInfo(args []string) error {
	var c commonFlags
	if err := newFlagSet("info", &c).Parse(args); err != nil {
		return err
	}
	path, err := c.vaultPath()
	if err != nil {
		return err
	}
	servers, err := runningServers(path)
	if err != nil {
		return err
	}

	fmt.Printf("maze %s\n", version.Current)
	if exe, err := os.Executable(); err == nil {
		fmt.Printf("  binary    %s\n", exe)
	}
	if vault.Exists(path) {
		fmt.Printf("  vault     %s\n", path)
	} else {
		fmt.Printf("  vault     %s (not created yet: run maze)\n", path)
	}

	if len(servers) == 0 {
		fmt.Println("\nNo maze server is running for this vault.")
		fmt.Println("An agent starts one with maze serve; maze serve --http starts one that stays up.")
		return nil
	}
	for _, s := range servers {
		fmt.Println()
		printServer(s)
	}
	return nil
}

func printServer(s serverState) {
	if s.Transport == "http" {
		fmt.Println("HTTP server")
		fmt.Printf("  url       http://%s%s\n", s.Listen, mcpserver.EndpointPath)
		if host, port, err := net.SplitHostPort(s.Listen); err == nil {
			fmt.Printf("  address   %s, port %s\n", host, port)
		}
		fmt.Println("  header    Authorization: Bearer TOKEN (the token is in maze settings)")
	} else {
		fmt.Println("stdio server, started by an agent")
	}
	fmt.Printf("  pid       %d\n", s.PID)
	fmt.Printf("  started   %s (%s ago)\n", s.Started.Local().Format("2006-01-02 15:04:05"), time.Since(s.Started).Round(time.Second))
	if s.Version == version.Current {
		fmt.Printf("  version   %s\n", s.Version)
	} else {
		fmt.Printf("  version   %s (this binary is %s: restart the server to use it)\n", s.Version, version.Current)
	}
	fmt.Printf("  unlock    %s\n", s.Unlock)
}
