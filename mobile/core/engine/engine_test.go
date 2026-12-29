package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPlan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(path, []byte("proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 19000}, {name: unsafe, type: trojan, skip-cert-verify: true}, {name: direct, type: direct}]\nexternal-controller: 0.0.0.0:9000\nrules: [MATCH,DIRECT]"), 0600); err != nil {
		t.Fatal(err)
	}
	if list, err := Names(path); err != nil || string(list) != `["local"]` {
		t.Fatal(string(list), err)
	}
	config, err := Plan(path, 0, "REJECT ads.example.test\nDIRECT 10.1.1.1/8\nPROXY ::1/128", 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Rules) != 4 || config.General.Tun.FileDescriptor != 42 || config.General.MixedPort != 0 {
		b, _ := json.Marshal(config.General)
		t.Fatal(string(b))
	}
	for _, r := range []string{"DIRECT", "DIRECT a,b", "DIRECT 192.0.2.1/90", "BLOCK web.test", "PROXY *.test"} {
		if _, err := Plan(path, 0, r, 10); err == nil {
			t.Fatal(r)
		}
	}
	if _, err := Plan(path, 1, "", 42); err == nil {
		t.Fatal("missing node accepted")
	}
}

func TestIPsAndBrokenNodes(t *testing.T) {
	list, err := rules("REJECT 192.0.2.1\nREJECT ::1")
	if err != nil || list[0] != "IP-CIDR,192.0.2.1/32,REJECT,no-resolve" || list[1] != "IP-CIDR6,::1/128,REJECT,no-resolve" {
		t.Fatal(list, err)
	}
	path := filepath.Join(t.TempDir(), "candidate.yaml")
	if err := os.WriteFile(path, []byte("proxies: [{name: broken, type: socks5}]"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Names(path); err == nil {
		t.Fatal("broken node imported")
	}
}

func TestImportLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "candidate.yaml")
	for _, body := range []string{
		"{", "proxies: [{name: broken, type: ss, server: localhost, port: 12345, cipher: unknown}]",
		string(make([]byte, Limit+1)),
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(path); err == nil {
			t.Fatal("invalid profile accepted")
		}
	}
	for _, size := range []int{254, 16385} {
		data := make([]byte, size)
		for i := range data {
			data[i] = 'x'
		}
		if _, err := rules("PROXY " + string(data)); err == nil {
			t.Fatal("invalid rule accepted")
		}
	}
}
