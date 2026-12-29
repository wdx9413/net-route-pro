// Package engine imports only individual nodes. The host owns routes and DNS.
package engine

import (
	"encoding/json"
	"errors"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/log"
	"gopkg.in/yaml.v3"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const Limit = 5_000_000

var invalid = errors.New("invalid mobile profile")
var domain = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

type Node = map[string]any

func Read(path string) ([]Node, error) {
	stat, err := os.Stat(path)
	if err != nil || stat.Size() > Limit {
		return nil, invalid
	}
	raw, err := os.ReadFile(path)
	var doc struct{ Proxies []Node }
	if err != nil || yaml.Unmarshal(raw, &doc) != nil || len(doc.Proxies) > 2000 {
		return nil, invalid
	}
	var nodes []Node
	seen := map[string]bool{}
	for _, n := range doc.Proxies {
		name, _ := n["name"].(string)
		switch n["type"] {
		case "ss", "ssr", "vmess", "vless", "trojan", "socks5", "http", "hysteria", "hysteria2", "tuic", "anytls", "mieru", "wireguard":
		default:
			continue
		}
		if name == "" || len(name) > 512 || seen[name] || strings.ContainsAny(name, "\r\n") || n["dialer-proxy"] != nil || n["skip-cert-verify"] != nil && n["skip-cert-verify"] != false {
			continue
		}
		delete(n, "interface-name")
		delete(n, "routing-mark")
		server, _ := n["server"].(string)
		if server == "" || (n["port"] == nil && n["ports"] == nil) {
			continue
		}
		proxy, err := adapter.ParseProxy(n)
		if err != nil {
			continue
		}
		proxy.Close()
		seen[name] = true
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, invalid
	}
	return nodes, nil
}

func Names(path string) ([]byte, error) {
	nodes, err := Read(path)
	if err != nil {
		return nil, err
	}
	names := make([]any, len(nodes))
	for i, n := range nodes {
		names[i] = n["name"]
	}
	return json.Marshal(names)
}

func rules(input string) ([]string, error) { return compileRules(input, nil) }

func compileRules(input string, resolve func([]string) (string, error)) ([]string, error) {
	result := []string{}
	if len(input) > 16384 {
		return nil, invalid
	}
	for _, line := range strings.Split(input, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "|")
		parts := strings.Fields(fields[0])
		if (len(parts) != 2 && len(parts) != 4) || (parts[0] != "DIRECT" && parts[0] != "REJECT" && parts[0] != "PROXY") {
			return nil, invalid
		}
		target, value := parts[0], parts[1]
		if len(fields) > 1 {
			if resolve == nil || target != "PROXY" || len(fields) > 3 {
				return nil, invalid
			}
			named, err := resolve(fields[1:])
			if err != nil {
				return nil, err
			}
			target = named
		}
		matcher := "DOMAIN-SUFFIX"
		if ip, err := netip.ParseAddr(value); err == nil {
			value = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			matcher = "IP-CIDR"
			if prefix.Addr().Is6() {
				matcher = "IP-CIDR6"
			}
			value = prefix.Masked().String()
		} else {
			if len(value) > 253 {
				return nil, invalid
			}
			for _, label := range strings.Split(value, ".") {
				if !domain.MatchString(label) {
					return nil, invalid
				}
			}
			value = strings.ToLower(value)
		}
		condition := matcher + "," + value
		if len(parts) == 4 {
			proto, ports := strings.ToLower(parts[2]), strings.Split(parts[3], "-")
			if (proto != "tcp" && proto != "udp") || len(ports) > 2 {
				return nil, invalid
			}
			prev := 0
			for _, port := range ports {
				n, err := strconv.Atoi(port)
				if err != nil || strconv.Itoa(n) != port || n < 1 || n > 65535 || n < prev {
					return nil, invalid
				}
				prev = n
			}
			if matcher != "DOMAIN-SUFFIX" {
				condition += ",no-resolve"
			}
			result = append(result, "AND,(("+condition+"),(NETWORK,"+proto+"),(DST-PORT,"+parts[3]+")),"+target)
		} else {
			rule := condition + "," + target
			if matcher != "DOMAIN-SUFFIX" {
				rule += ",no-resolve"
			}
			result = append(result, rule)
		}
	}
	return append(result, "MATCH,PROXY"), nil
}

func Plan(path string, index int, input string, fd int, standby ...int) (*config.Config, error) {
	nodes, err := Read(path)
	if err != nil || index < 0 || index >= len(nodes) {
		return nil, invalid
	}
	lookup := map[string]int{}
	for i, node := range nodes {
		lookup[node["name"].(string)] = i
	}
	var proxies, groups []Node
	aliases := map[int]string{}
	add := func(i int, name string) string {
		if existing, ok := aliases[i]; ok {
			return existing
		}
		aliases[i] = name
		nodes[i]["name"] = name
		proxies = append(proxies, nodes[i])
		return name
	}
	fallback := func(name, a, b string) {
		groups = append(groups, Node{"type": "fallback", "name": name, "proxies": []string{a, b}, "url": targetURL, "interval": 300, "timeout": 5000, "expected-status": "204", "lazy": true})
	}
	if len(standby) > 0 && standby[0] != -1 {
		b := standby[0]
		if b < 0 || b >= len(nodes) || b == index {
			return nil, invalid
		}
		fallback("PROXY", add(index, "PRIMARY"), add(b, "BACKUP"))
	} else {
		add(index, "PROXY")
	}
	pairs := map[string]bool{}
	routes, err := compileRules(input, func(names []string) (string, error) {
		var exits []string
		for _, name := range names {
			i, ok := lookup[strings.TrimSpace(name)]
			if !ok {
				return "", invalid
			}
			exits = append(exits, add(i, "NODE-"+strconv.Itoa(i)))
		}
		if len(exits) == 1 {
			return exits[0], nil
		}
		if exits[0] == exits[1] {
			return "", invalid
		}
		key := "PAIR-" + strings.Join(exits, "-")
		if !pairs[key] {
			if len(pairs) >= 32 {
				return "", invalid
			}
			fallback(key, exits[0], exits[1])
			pairs[key] = true
		}
		return key, nil
	})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(Node{
		"proxies": proxies, "proxy-groups": groups, "rules": routes, "mode": "rule", "log-level": "silent", "allow-lan": false,
		"ipv6": true, "tcp-concurrent": true, "find-process-mode": "off",
		"tun": Node{"enable": fd > 0, "stack": "gvisor", "recvmsgx": false, "file-descriptor": fd, "auto-route": false, "auto-detect-interface": false, "mtu": 1400, "dns-hijack": []string{"any:53", "tcp://any:53"}},
		"dns": Node{"enable": true, "ipv6": false, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16", "listen": "",
			"nameserver": []string{"https://1.1.1.1/dns-query#PROXY"}, "proxy-server-nameserver": []string{"223.5.5.5", "1.1.1.1"}},
	})
	if err != nil {
		return nil, invalid
	}
	return config.Parse(raw)
}

func Start(dir string, index, fd int, standby ...int) error {
	if fd <= 0 {
		return invalid
	}
	C.SetHomeDir(dir)
	log.SetLevel(log.SILENT)
	input, err := os.ReadFile(dir + "/rules.txt")
	if err != nil {
		return invalid
	}
	cfg, err := Plan(dir+"/profile.yaml", index, string(input), fd, standby...)
	if err != nil {
		return invalid
	}
	executor.ApplyConfig(cfg, true)
	if !listener.GetTunConf().Enable {
		executor.Shutdown()
		return invalid
	}
	return nil
}

func Stop() { executor.Shutdown() }
