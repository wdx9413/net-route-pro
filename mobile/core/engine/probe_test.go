package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalStatusAndRanking(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == "/ok" {
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	direct := Node{"name": "local", "type": "direct"}
	if testNode(direct, server.URL+"/ok").Median <= 0 || testNode(direct, server.URL+"/login").Median != 0 {
		t.Fatal("unexpected HTTP status accepted or 204 failed")
	}
	if testNode(Node{}, server.URL).Median != 0 {
		t.Fatal("invalid node")
	}
	nodes := []Node{{"id": 0}, {"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}}
	best := recommend(nodes, func(n Node, _ string) result {
		return []result{{}, {Median: 45, Worst: 80}, {Median: 45, Worst: 51}, {Median: 65, Worst: 66}, {Median: 1, Worst: 1}}[n["id"].(int)]
	})
	if best.Index != 2 || recommend(nodes, func(Node, string) result { return result{} }).Index != -1 {
		t.Fatal(best)
	}
	if _, err := Probe("missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestBackupAndPorts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.yaml")
	body := "proxies: [{name: JP01, type: http, server: 127.0.0.1, port: 18921},{name: JP02, type: http, server: 127.0.0.1, port: 18922}]"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Plan(path, 0, "DIRECT example.test TCP 443\nREJECT 192.0.2.0/24 UDP 8000-9000", 42, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 3 || cfg.Proxies["PROXY"].Type().String() != "Fallback" {
		t.Fatal("missing fallback")
	}
	group := cfg.Proxies["PROXY"].Adapter().(interface{ Now() string })
	if group.Now() != "PRIMARY" {
		t.Fatal("primary not selected")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, name := range []string{"PRIMARY", "BACKUP"} {
		_, err := cfg.Proxies[name].URLTest(ctx, targetURL, nil)
		if err == nil {
			t.Fatal("cancelled check succeeded")
		}
		if name == "PRIMARY" && group.Now() != "BACKUP" {
			t.Fatal("did not switch after failure")
		}
	}
	if group.Now() != "PRIMARY" {
		t.Fatal("both failed: unexpected route")
	}
	if _, err := Plan(path, 0, "PROXY 192.0.2.1 TCP 80 | JP02 | JP01", 42, -1); err != nil {
		t.Fatal(err)
	}
	custom, err := Plan(path, 0, "PROXY google.test | JP02 | JP01\nPROXY video.test TCP 443 | JP02 | JP01\nPROXY docs.test | JP02", 42)
	if err != nil || len(custom.Rules) != 4 || custom.Proxies["PAIR-NODE-1-PROXY"] == nil {
		t.Fatal("custom routes", err)
	}
	for _, bad := range []string{"DIRECT example.test | JP01", "PROXY example.test | missing", "PROXY example.test | JP01 | JP01", "PROXY example.test | JP01 | JP01 | JP02"} {
		if _, err := Plan(path, 0, bad, 42); err == nil {
			t.Fatal(bad)
		}
	}
	for _, index := range []int{-2, 0, 2} {
		if _, err := Plan(path, 0, "", 42, index); err == nil {
			t.Fatal("invalid backup accepted")
		}
	}
	for _, suffix := range []string{"TCP 0", "TCP 65536", "UDP 9-8", "UDP 1-2-3", "OTHER 80"} {
		if _, err := rules("PROXY test " + suffix); err == nil {
			t.Fatal(suffix)
		}
	}
}
