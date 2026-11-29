package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunningServersListsLiveAndDropsDead(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")

	release, err := writeServerState(vaultPath, serverState{PID: 4242, Transport: "http", Listen: "127.0.0.1:8787"})
	if err != nil {
		t.Fatal(err)
	}
	// A server that was killed leaves its file behind, with nobody holding the lock.
	dead := filepath.Join(runDir(vaultPath), "999.json")
	if err := os.WriteFile(dead, []byte(`{"pid":999,"transport":"stdio"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	servers, err := runningServers(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].PID != 4242 || servers[0].Listen != "127.0.0.1:8787" {
		t.Fatalf("running servers = %+v, want only pid 4242", servers)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Errorf("the dead server's state file is still there (stat: %v)", err)
	}

	release()
	servers, err = runningServers(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 0 {
		t.Fatalf("after the server stopped, running servers = %+v, want none", servers)
	}
}
