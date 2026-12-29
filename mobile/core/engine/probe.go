package engine

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/log"
)

const targetURL = "https://www.gstatic.com/generate_204"

type result struct {
	Index  int `json:"index"`
	Median int `json:"median"`
	Worst  int `json:"worst"`
}

func testNode(node Node, url string) result {
	p, err := adapter.ParseProxy(node)
	if err != nil {
		return result{}
	}
	defer p.Close()
	expected, _ := utils.NewUnsignedRanges[uint16]("204")
	var times [3]int
	for i := range times {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ms, err := p.URLTest(ctx, url, expected)
		cancel()
		if err != nil || !p.AliveForTestUrl(url) {
			return result{}
		}
		times[i] = max(1, int(ms))
	}
	sort.Ints(times[:])
	return result{Median: times[1], Worst: times[2]}
}

func recommend(nodes []Node, probe func(Node, string) result) result {
	results := make([]result, min(4, len(nodes)))
	var wait sync.WaitGroup
	for start := 0; start < 2; start++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := start; i < len(results); i += 2 {
				results[i] = probe(nodes[i], targetURL)
				results[i].Index = i
			}
		}()
	}
	wait.Wait()
	best := result{Index: -1}
	for _, r := range results {
		if r.Median > 0 && (best.Index < 0 || r.Median < best.Median || r.Median == best.Median && r.Worst < best.Worst) {
			best = r
		}
	}
	return best
}

func Probe(path string) ([]byte, error) {
	log.SetLevel(log.SILENT)
	nodes, err := Read(path)
	if err != nil {
		return nil, err
	}
	return json.Marshal(recommend(nodes, testNode))
}
