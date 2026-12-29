//go:build (darwin || linux) && with_gvisor

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestIsolatedTunnel(t *testing.T) {
	dir := t.TempDir()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[0])
	if Start(dir, 0, -1) == nil || Start(dir, 0, pair[1]) == nil {
		t.Fatal("missing fd or rules accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.txt"), []byte("DIRECT 192.0.2.0/24"), 0600); err != nil {
		t.Fatal(err)
	}
	if Start(dir, 0, pair[1]) == nil {
		t.Fatal("missing profile accepted")
	}
	body := "proxies: [{name: test, type: socks5, server: 127.0.0.1, port: 12345}]"
	if err := os.WriteFile(filepath.Join(dir, "profile.yaml"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Start(dir, 0, pair[1]); err != nil {
		t.Fatal(err)
	}
	Stop()
}
