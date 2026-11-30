package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/HACKE-RC/maze/internal/version"
)

// runUpdate replaces this binary with the latest release. Like install.sh, it has the Go
// toolchain build the release from source, so the module proxy and checksum database vouch
// for the code. maze never looks for updates on its own.
func runUpdate(args []string) error {
	flags := flag.NewFlagSet("maze update", flag.ContinueOnError)
	check := flags.Bool("check", false, "report whether a newer release exists, without installing it")
	flags.Usage = func() { fmt.Fprint(flags.Output(), usage) }
	if err := flags.Parse(args); err != nil {
		return err
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		return errors.New("maze update builds the new release from source and needs Go: https://go.dev/dl/")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if out, err := exec.CommandContext(ctx, goBin, "env", "GOVERSION").Output(); err == nil {
		if v := strings.TrimSpace(string(out)); !toolchainAware(v) {
			return fmt.Errorf("maze update needs Go 1.21 or newer, which fetches the Go release maze is built with by itself, but %s is %s: install a newer Go (https://go.dev/dl/), or run the install script, which downloads Go for the install", goBin, cmp.Or(v, "older than Go 1.16"))
		}
	}

	latest, err := latestRelease(ctx, goBin)
	if err != nil {
		return err
	}
	// A dev build has no release to compare with, so the latest release always replaces it.
	if current, ok := version.Parse(version.Current); ok && !latest.Newer(current) {
		fmt.Printf("maze %s is the latest release.\n", current)
		return nil
	}
	if *check {
		fmt.Printf("maze %s is available (this is %s). Run maze update to install it.\n", latest, version.Current)
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if name := filepath.Base(exe); name != "maze" {
		return fmt.Errorf("this binary is named %s, but go install writes one named maze: rename it to maze and run the update again", name)
	}
	dir := filepath.Dir(exe)

	fmt.Printf("Installing maze %s into %s (this is %s)...\n", latest, dir, version.Current)
	install := exec.CommandContext(ctx, goBin, "install", version.Module+"/cmd/maze@v"+latest.String())
	install.Env = append(os.Environ(), "GOBIN="+dir, "GOTOOLCHAIN=auto")
	install.Stdout, install.Stderr = os.Stdout, os.Stderr
	if err := install.Run(); err != nil {
		return fmt.Errorf("go install: %w", err)
	}
	fmt.Printf("Updated to maze %s. A maze serve that is already running keeps the old version until it restarts; maze info shows which one it is.\n", latest)
	return nil
}

// latestRelease asks the Go toolchain, and through it the user's module proxy, for the newest tag.
func latestRelease(ctx context.Context, goBin string) (version.Release, error) {
	list := exec.CommandContext(ctx, goBin, "list", "-m", "-f", "{{.Version}}", version.Module+"@latest")
	list.Dir = os.TempDir() // outside any module, so a go.mod or vendor directory here cannot interfere
	out, err := list.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			return version.Release{}, fmt.Errorf("could not look up the latest release: %s", strings.TrimSpace(string(exit.Stderr)))
		}
		return version.Release{}, fmt.Errorf("could not look up the latest release: %w", err)
	}
	latest, ok := version.Parse(strings.TrimSpace(string(out)))
	if !ok {
		return version.Release{}, fmt.Errorf("the latest version of %s is %q, which is not a release", version.Module, strings.TrimSpace(string(out)))
	}
	return latest, nil
}

// toolchainAware reports whether the go command of this version (go env GOVERSION) can build
// maze: Go 1.21 brought the three-part go line in go.mod and fetching the release it names.
func toolchainAware(goVersion string) bool {
	switch {
	case goVersion == "":
		return false // Go before 1.16 does not know GOVERSION
	case strings.HasPrefix(goVersion, "devel"):
		return true
	}
	major, rest, _ := strings.Cut(strings.TrimPrefix(goVersion, "go"), ".")
	if end := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' }); end >= 0 {
		rest = rest[:end]
	}
	maj, err1 := strconv.Atoi(major)
	minor, err2 := strconv.Atoi(rest)
	if err1 != nil || err2 != nil {
		return true // a format we do not know: go install reports what is wrong, if anything
	}
	return maj > 1 || minor >= 21
}
