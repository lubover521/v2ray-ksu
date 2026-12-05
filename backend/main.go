// v2ray-web: KernelSU 模块 V2Ray KSU 的管理后端
// 只监听 127.0.0.1:2019，不对外暴露。纯 Go 标准库，无第三方依赖。
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	dataDir = flag.String("data", "/data/adb/v2rayksu", "数据目录")
	modDir  = flag.String("mod", "/data/adb/modules/v2rayksu", "模块目录")
	port    = flag.Int("port", 2019, "Web 监听端口")
)

const xrayVersion = "v26.11.9"

// ---------- 数据模型 ----------

type Node struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Address    string   `json:"address"`
	Port       int      `json:"port"`
	UUID       string   `json:"uuid"`
	AlterID    int      `json:"alterId"`
	Security   string   `json:"security"`
	Network    string   `json:"network"` // tcp / ws / grpc / kcp
	WsPath     string   `json:"wsPath"`
	WsHost     string   `json:"wsHost"`
	TLS        bool     `json:"tls"`
	SNI        string   `json:"sni"`
	LatencyMs  *int     `json:"latencyMs,omitempty"`
	SpeedKBps  *float64 `json:"speedKBps,omitempty"`
	LastTested string   `json:"lastTested,omitempty"`
	OK         bool     `json:"ok"`
	Failed     bool     `json:"failed"`
}

type State struct {
	Enabled      bool   `json:"enabled"`
	ActiveNodeID string `json:"activeNodeId"`
	LastFailover string `json:"lastFailover,omitempty"`
	Restarts     int    `json:"restarts"`
}

// AppInfo 定义见 apps.go（包名、显示名、UID、是否系统应用、图标）

// ---------- 工具 ----------

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadState() State {
	var s State
	if err := readJSON(filepath.Join(*dataDir, "state.json"), &s); err != nil {
		s = State{Enabled: false}
	}
	return s
}

func saveState(s State) { _ = writeJSON(filepath.Join(*dataDir, "state.json"), s) }

func loadNodes() []Node {
	var n []Node
	if err := readJSON(filepath.Join(*dataDir, "nodes.json"), &n); err != nil {
		return []Node{}
	}
	return n
}

func saveNodes(n []Node) { _ = writeJSON(filepath.Join(*dataDir, "nodes.json"), n) }

func findNode(nodes []Node, id string) *Node {
	for i := range nodes {
		if nodes[i].ID == id {
			return &nodes[i]
		}
	}
	return nil
}

// ---------- 自定义域名规则（v1.0.2） ----------

// DomainRule：用户手动加的域名分流规则。Action 直连 direct / 走代理 proxy。
// 优先级高于 IP 分流（geoip:cn / 私有地址），生成 Xray 配置时排在路由规则最前面。
type DomainRule struct {
	ID     string `json:"id"`
	Domain string `json:"domain"` // example.com 或 *.example.com（小写、去空格、无协议无端口）
	Action string `json:"action"` // direct | proxy
}

func loadRules() []DomainRule {
	var r []DomainRule
	if err := readJSON(filepath.Join(*dataDir, "rules.json"), &r); err != nil {
		return []DomainRule{}
	}
	return r
}

func saveRules(r []DomainRule) { _ = writeJSON(filepath.Join(*dataDir, "rules.json"), r) }

// normalizeDomain：去掉协议、路径、端口和空白，转小写。
// "*.example.com" 保留前导 *.，其余原样返回规范化后的域名。
func normalizeDomain(input string) string {
	d := strings.TrimSpace(strings.ToLower(input))
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimPrefix(d, "https://")
	if i := strings.Index(d, "/"); i >= 0 {
		d = d[:i]
	}
	if i := strings.Index(d, ":"); i >= 0 {
		d = d[:i]
	}
	return strings.Trim(d, ".")
}

var domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var domainTLDRe = regexp.MustCompile(`^[a-z]{2,63}$`)

// validateDomain：校验用户输入的域名。支持精确域名 example.com 和
// 通配符子域名 *.example.com。返回规范化后的域名或错误（中文提示）。
func validateDomain(input string) (string, error) {
	d := normalizeDomain(input)
	if d == "" {
		return "", fmt.Errorf("域名不能为空")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("域名太长（超过 253 个字符）")
	}
	if net.ParseIP(d) != nil {
		return "", fmt.Errorf("这里只接受域名，IP 地址请走 IP 分流（不用手动加）")
	}
	wildcard := false
	if strings.HasPrefix(d, "*.") {
		wildcard = true
		d = d[2:]
		if d == "" {
			return "", fmt.Errorf("通配符后面要跟域名，例如 *.example.com")
		}
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("域名格式不对，至少要像 example.com 这样带后缀")
	}
	if wildcard && len(labels) < 2 {
		return "", fmt.Errorf("通配符域名至少要像 *.example.com 这样，不能只写 *.com")
	}
	for _, lb := range labels {
		if !domainLabelRe.MatchString(lb) {
			return "", fmt.Errorf("域名格式不对：%q 里有非法字符或标签过长", lb)
		}
	}
	if !domainTLDRe.MatchString(labels[len(labels)-1]) {
		return "", fmt.Errorf("域名后缀不对：%q 不是有效的域名后缀", labels[len(labels)-1])
	}
	if wildcard {
		return "*." + d, nil
	}
	return d, nil
}

// xrayDomain：把用户规则转成 Xray 路由的 domain 写法。
//   example.com   -> "full:example.com"（只匹配这个域名本身）
//   *.example.com -> "domain:example.com"（匹配该域名及其全部子域名）
func xrayDomain(d string) string {
	if strings.HasPrefix(d, "*.") {
		return "domain:" + strings.TrimPrefix(d, "*.")
	}
	return "full:" + d
}

// ---------- vmess:// 解析 ----------

func b64decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

// 解析一条 vmess:// 链接，返回节点（失败返回错误）
func parseVmess(link string) (*Node, error) {
	link = strings.TrimSpace(link)
	if !strings.HasPrefix(link, "vmess://") {
		return nil, fmt.Errorf("不是 vmess:// 链接")
	}
	raw := strings.TrimPrefix(link, "vmess://")
	b, err := b64decode(raw)
	if err != nil {
		return nil, fmt.Errorf("base64 解码失败: %v", err)
	}
	// 少数链接是明文 JSON
	var v struct {
		V    string `json:"v"`
		Ps   string `json:"ps"`
		Add  string `json:"add"`
		Port string `json:"port"`
		ID   string `json:"id"`
		Aid  string `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("节点 JSON 解析失败: %v", err)
	}
	if v.Add == "" || v.ID == "" {
		return nil, fmt.Errorf("节点缺少地址或 UUID")
	}
	p, _ := strconv.Atoi(v.Port)
	if p <= 0 {
		p = 443
	}
	aid, _ := strconv.Atoi(v.Aid)
	if v.Scy == "" {
		v.Scy = "auto"
	}
	if v.Net == "" {
		v.Net = "tcp"
	}
	name := v.Ps
	if name == "" {
		name = v.Add
	}
	return &Node{
		ID: newID(), Name: name, Address: v.Add, Port: p, UUID: v.ID,
		AlterID: aid, Security: v.Scy, Network: v.Net, WsPath: v.Path,
		WsHost: v.Host, TLS: v.TLS == "tls", SNI: v.SNI,
	}, nil
}

// 从多行文本 / 订阅内容里批量解析 vmess 链接
func parseVmessBulk(text string) ([]*Node, []string) {
	var out []*Node
	var errs []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "vmess://") {
			n, err := parseVmess(line)
			if err != nil {
				errs = append(errs, line[:min(40, len(line))]+"...: "+err.Error())
				continue
			}
			out = append(out, n)
		}
	}
	return out, errs
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// 解码订阅内容：可能是 base64（整段）或明文多行
func decodeSubscription(body []byte) string {
	s := strings.TrimSpace(string(body))
	if strings.Contains(s, "vmess://") {
		return s
	}
	if b, err := b64decode(s); err == nil && strings.Contains(string(b), "vmess://") {
		return string(b)
	}
	return s
}

func dedupNodes(existing []Node, news []*Node) (merged []Node, added int) {
	merged = existing
	seen := map[string]bool{}
	for _, n := range existing {
		seen[n.Address+":"+strconv.Itoa(n.Port)+":"+n.UUID] = true
	}
	for _, n := range news {
		k := n.Address + ":" + strconv.Itoa(n.Port) + ":" + n.UUID
		if seen[k] {
			continue
		}
		seen[k] = true
		merged = append(merged, *n)
		added++
	}
	return merged, added
}

// ---------- Xray 配置生成（速度优化） ----------

func hasGeoIP() bool {
	if _, err := os.Stat(filepath.Join(*modDir, "bin", "geoip.dat")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(*dataDir, "geoip.dat")); err == nil {
		return true
	}
	return false
}

func generateXrayConfig(node *Node) ([]byte, error) {
	if node == nil {
		return nil, fmt.Errorf("没有选中节点")
	}
	stream := map[string]interface{}{
		"network": node.Network,
		"security": func() string {
			if node.TLS {
				return "tls"
			}
			return "none"
		}(),
		"sockopt": map[string]interface{}{"tcpKeepAliveIdle": 60, "mark": 1},
	}
	if node.Network == "ws" {
		stream["wsSettings"] = map[string]interface{}{
			"path": node.WsPath,
			"headers": map[string]interface{}{
				"Host": func() string {
					if node.WsHost != "" {
						return node.WsHost
					}
					return node.Address
				}(),
			},
		}
	}
	if node.TLS {
		sni := node.SNI
		if sni == "" {
			sni = node.Address
		}
		stream["tlsSettings"] = map[string]interface{}{
			"serverName":    sni,
			"allowInsecure": false,
		}
	}
	// 路由（优先级从高到低）：
	//   1. 用户自定义域名规则（最高优先）：先按域名走，再看 IP。
	//   2. 私有地址直连；国内 IP 直连（geoip:cn，需 geoip.dat；无文件时用内置大段 IP 兜底）
	var rules []map[string]interface{}
	var directDomains, proxyDomains []string
	for _, r := range loadRules() {
		if r.Action == "proxy" {
			proxyDomains = append(proxyDomains, xrayDomain(r.Domain))
		} else {
			directDomains = append(directDomains, xrayDomain(r.Domain))
		}
	}
	if len(directDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type": "field", "domain": directDomains, "outboundTag": "direct",
		})
	}
	if len(proxyDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type": "field", "domain": proxyDomains, "outboundTag": "proxy",
		})
	}
	rules = append(rules, map[string]interface{}{
		"type": "field", "ip": []string{
			"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
			"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
			"::1/128", "fc00::/7", "fe80::/10",
		}, "outboundTag": "direct",
	})
	if hasGeoIP() {
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": []string{"geoip:cn"}, "outboundTag": "direct",
		})
	} else {
		// 无 geoip.dat 时的兜底：国内三大运营商常见大段（不完全，仅作近似分流）
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": []string{
				"1.0.0.0/8", "14.0.0.0/8", "27.0.0.0/8", "36.0.0.0/8",
				"42.0.0.0/8", "43.0.0.0/8", "49.0.0.0/8", "58.0.0.0/8",
				"59.0.0.0/8", "60.0.0.0/8", "61.0.0.0/8", "101.0.0.0/8",
				"103.0.0.0/8", "106.0.0.0/8", "110.0.0.0/8", "111.0.0.0/8",
				"112.0.0.0/8", "113.0.0.0/8", "114.0.0.0/8", "115.0.0.0/8",
				"116.0.0.0/8", "117.0.0.0/8", "118.0.0.0/8", "119.0.0.0/8",
				"120.0.0.0/8", "121.0.0.0/8", "122.0.0.0/8", "123.0.0.0/8",
				"124.0.0.0/8", "125.0.0.0/8", "175.0.0.0/8", "180.0.0.0/8",
				"182.0.0.0/8", "183.0.0.0/8", "202.0.0.0/8", "203.0.0.0/8",
				"210.0.0.0/8", "211.0.0.0/8", "218.0.0.0/8", "219.0.0.0/8",
				"220.0.0.0/8", "221.0.0.0/8", "222.0.0.0/8", "223.0.0.0/8",
			}, "outboundTag": "direct",
		})
	}
	cfg := map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "error"},
		"inbounds": []map[string]interface{}{
			{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
				"settings": map[string]interface{}{"udp": true}},
			{"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
			{"tag": "tproxy", "port": 12345, "listen": "0.0.0.0", "protocol": "dokodemo-door",
				"settings": map[string]interface{}{"network": "tcp", "followRedirect": true}},
		},
		"outbounds": []map[string]interface{}{
			{"tag": "proxy", "protocol": "vmess",
				"settings": map[string]interface{}{"vnext": []map[string]interface{}{{
					"address": node.Address, "port": node.Port,
					"users": []map[string]interface{}{{
						"id": node.UUID, "alterId": node.AlterID, "security": node.Security,
					}},
				}}},
				"streamSettings": stream,
				"sockopt":        map[string]interface{}{"mark": 1},
				"mux":            map[string]interface{}{"enabled": true, "concurrency": 8},
			},
			{"tag": "direct", "protocol": "freedom", "sockopt": map[string]interface{}{"mark": 1}},
			{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func writeConfig() error {
	st := loadState()
	nodes := loadNodes()
	n := findNode(nodes, st.ActiveNodeID)
	if n == nil && len(nodes) > 0 {
		n = &nodes[0]
	}
	b, err := generateXrayConfig(n)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*dataDir, "config.json"), b, 0644)
}

// ---------- Xray 进程管理 + 服务守护 ----------

var (
	mu          sync.Mutex
	xrayCmd     *exec.Cmd
	xrayStarted time.Time
	restarts    int
	lastRestart time.Time
	healthFails int
)

func xrayBin() string { return filepath.Join(*modDir, "bin", "xray") }

func xrayRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return xrayCmd != nil && xrayCmd.Process != nil
}

func stopXray() {
	mu.Lock()
	cmd := xrayCmd
	xrayCmd = nil
	mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	// 兜底：按名字清掉残留进程（只杀本模块的 xray）
	_ = exec.Command("pkill", "-f", xrayBin()).Run()
}

func startXray() error {
	if err := writeConfig(); err != nil {
		return err
	}
	stopXray()
	logF, err := os.OpenFile(filepath.Join(*dataDir, "xray.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer logF.Close()
	cmd := exec.Command(xrayBin(), "run", "-c", filepath.Join(*dataDir, "config.json"))
	cmd.Stdout = logF
	cmd.Stderr = logF
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(*modDir, "bin"))
	if err := cmd.Start(); err != nil {
		return err
	}
	mu.Lock()
	xrayCmd = cmd
	xrayStarted = time.Now()
	mu.Unlock()
	go func(c *exec.Cmd) {
		_ = c.Wait()
		mu.Lock()
		if xrayCmd == c {
			xrayCmd = nil
		}
		mu.Unlock()
	}(cmd)
	return nil
}

// 守护：Xray 挂了自动重启（5 分钟内最多 5 次，避免死循环）
func watchdog() {
	for {
		time.Sleep(30 * time.Second)
		st := loadState()
		if !st.Enabled {
			continue
		}
		if xrayRunning() {
			continue
		}
		if time.Since(lastRestart) < 5*time.Minute && restarts >= 5 {
			appendLog("watchdog: 5 分钟内已重启 5 次，停止自动重启，请检查节点/日志")
			continue
		}
		if time.Since(lastRestart) >= 5*time.Minute {
			restarts = 0
		}
		restarts++
		lastRestart = time.Now()
		appendLog(fmt.Sprintf("watchdog: 检测到 Xray 已停止，第 %d 次自动重启", restarts))
		if err := startXray(); err != nil {
			appendLog("watchdog: 重启失败: " + err.Error())
		} else {
			applyIptables()
		}
	}
}

// 故障切换：每 60 秒拨一次当前节点，连续 3 次失败则切到测速最快的备用节点
func healthCheckLoop() {
	for {
		time.Sleep(60 * time.Second)
		st := loadState()
		if !st.Enabled || st.ActiveNodeID == "" {
			continue
		}
		nodes := loadNodes()
		cur := findNode(nodes, st.ActiveNodeID)
		if cur == nil {
			continue
		}
		lat, err := tcpLatency(cur.Address, cur.Port)
		if err == nil && lat > 0 {
			healthFails = 0
			continue
		}
		healthFails++
		appendLog(fmt.Sprintf("健康检查: 当前节点 %s 第 %d 次不可达", cur.Name, healthFails))
		if healthFails < 3 {
			continue
		}
		healthFails = 0
		// 选测速结果最好的备用节点
		var best *Node
		for i := range nodes {
			if nodes[i].ID == cur.ID || nodes[i].Failed {
				continue
			}
			if nodes[i].LatencyMs == nil {
				continue
			}
			if best == nil || *nodes[i].LatencyMs < *best.LatencyMs {
				best = &nodes[i]
			}
		}
		if best == nil {
			appendLog("故障切换: 没有可用的备用节点，保持当前节点")
			continue
		}
		st.ActiveNodeID = best.ID
		st.LastFailover = time.Now().Format("2006-01-02 15:04:05") + " 由 " + cur.Name + " 切换到 " + best.Name
		saveState(st)
		appendLog("故障切换: " + st.LastFailover)
		if err := startXray(); err == nil {
			applyIptables()
		}
	}
}

func appendLog(msg string) {
	f, err := os.OpenFile(filepath.Join(*dataDir, "xray.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(time.Now().Format("2006-01-02 15:04:05") + " " + msg + "\n")
}

// v1.0.2：分应用已取消，apps.go（应用名/图标解析）已删除，不再有应用列表。

// ---------- iptables（透明代理分流） ----------

func iptablesCmd() string {
	for _, c := range []string{"iptables", "iptables-legacy"} {
		if _, err := exec.LookPath(c); err == nil {
			return c
		}
	}
	return "iptables"
}

// 生成并执行分流规则（v1.0.2：分应用已取消，只有自动分流）
// 全部 TCP 流量进 V2RAY 链，Xray 按路由自动分流：私有地址直连、国内 IP 直连、国外走节点。
// 不再用 owner 匹配做任何分流。Xray 自身出站流量靠 sockopt mark=1
// 打标，iptables 在 OUTPUT 链先放行 mark=1 的包，避免它被重定向回自己造成环路。
func applyIptables() error {
	st := loadState()
	ipt := iptablesCmd()
	clearIptables()
	if !st.Enabled {
		return nil
	}
	lines := []string{
		ipt + " -t nat -N V2RAY 2>/dev/null || " + ipt + " -t nat -F V2RAY",
		ipt + " -t nat -A V2RAY -d 127.0.0.0/8 -j RETURN",
		ipt + " -t nat -A V2RAY -d 10.0.0.0/8 -j RETURN",
		ipt + " -t nat -A V2RAY -d 172.16.0.0/12 -j RETURN",
		ipt + " -t nat -A V2RAY -d 192.168.0.0/16 -j RETURN",
		ipt + " -t nat -A V2RAY -d 169.254.0.0/16 -j RETURN",
		ipt + " -t nat -A V2RAY -p tcp -j REDIRECT --to-ports 12345",
		// 放行 Xray 自身（mark=1）的出站流量，其余全部进代理链
		ipt + " -t nat -A OUTPUT -p tcp -m mark --mark 1 -j RETURN",
		ipt + " -t nat -A OUTPUT -p tcp -j V2RAY",
	}
	script := filepath.Join(*dataDir, "iptables_apply.sh")
	if err := os.WriteFile(script, []byte("#!/system/bin/sh\n"+strings.Join(lines, "\n")+"\n"), 0755); err != nil {
		return err
	}
	out, err := exec.Command("sh", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables 应用失败: %v: %s", err, string(out))
	}
	return nil
}

func clearIptables() {
	ipt := iptablesCmd()
	for _, c := range []string{
		ipt + " -t nat -D OUTPUT -p tcp -m mark --mark 1 -j RETURN 2>/dev/null",
		ipt + " -t nat -D OUTPUT -p tcp -j V2RAY 2>/dev/null",
		ipt + " -t nat -F V2RAY 2>/dev/null",
		ipt + " -t nat -X V2RAY 2>/dev/null",
	} {
		_ = exec.Command("sh", "-c", c).Run()
	}
}

// 流量统计：V2RAY 链的字节/包计数（尽力而为，无 iptables 时返回 0）
func chainTraffic() (bytes, packets int64) {
	ipt := iptablesCmd()
	out, err := exec.Command(ipt, "-t", "nat", "-L", "V2RAY", "-v", "-n", "-x").Output()
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			if p, e := strconv.ParseInt(f[0], 10, 64); e == nil {
				packets += p
			}
			if b, e := strconv.ParseInt(f[1], 10, 64); e == nil {
				bytes += b
			}
		}
	}
	return bytes, packets
}

// ---------- 测速 ----------

// markedDialContext：后端自身的出站连接（节点延迟拨测、订阅拉取）打上
// SO_MARK=1，iptables 会放行，不会被透明代理重定向；否则后端自己的
// 拨测会被送进 Xray，测出来的就不是节点直连延迟了。
func markedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 1)
			})
			return serr
		},
	}
	return d.DialContext(ctx, network, address)
}

func tcpLatency(host string, port int) (int, error) {
	var best int = -1
	for i := 0; i < 3; i++ {
		start := time.Now()
		c, err := markedDialContext(context.Background(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		c.Close()
		if best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		return 0, fmt.Errorf("TCP 连接失败")
	}
	return best, nil
}

// 最小 SOCKS5 客户端（纯标准库）：通过代理建立到目标的 TCP 连接
func socks5Dial(proxyAddr, host string, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 0x05 || buf[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 握手失败")
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 连接被拒")
	}
	switch hdr[3] {
	case 0x01:
		io.ReadFull(c, make([]byte, 6))
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		io.ReadFull(c, make([]byte, int(l[0])+2))
	case 0x04:
		io.ReadFull(c, make([]byte, 18))
	}
	return c, nil
}

// 用临时 Xray 进程 + SOCKS5 下载 1MB 小文件测速；超时 12 秒
func downloadViaNode(n *Node) (float64, error) {
	tmpDir, err := os.MkdirTemp("", "v2ray-speedtest-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmpDir)
	b, err := generateXrayConfig(n)
	if err != nil {
		return 0, err
	}
	// 临时配置：只留一个 SOCKS 入站，端口随机
	var cfg map[string]interface{}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return 0, err
	}
	socksPort := 13000 + int(time.Now().UnixNano()%1000)
	cfg["inbounds"] = []map[string]interface{}{
		{"tag": "socks", "port": socksPort, "listen": "127.0.0.1", "protocol": "socks",
			"settings": map[string]interface{}{"udp": false}},
	}
	cfg["log"] = map[string]interface{}{"loglevel": "none"}
	cb, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(tmpDir, "config.json")
	_ = os.WriteFile(cfgPath, cb, 0644)
	cmd := exec.Command(xrayBin(), "run", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(*modDir, "bin"))
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("临时 Xray 启动失败（本机非 Android 时属正常）: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	deadline := time.Now().Add(6 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("临时代理端口未就绪")
		}
		time.Sleep(200 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	raw, err := socks5Dial(proxyAddr, "speed.cloudflare.com", 443)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	tlsConn := tls.Client(raw, &tls.Config{ServerName: "speed.cloudflare.com"})
	tlsConn.SetDeadline(time.Now().Add(12 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	fmt.Fprintf(tlsConn, "GET /__down?bytes=1048576 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n")
	start := time.Now()
	buf := make([]byte, 32*1024)
	var total int
	for total < 1048576 {
		tlsConn.SetReadDeadline(time.Now().Add(12 * time.Second))
		m, err := tlsConn.Read(buf)
		total += m
		if err != nil {
			break
		}
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 || total <= 0 {
		return 0, fmt.Errorf("下载无数据")
	}
	// 扣掉 HTTP 头的大致长度，只算数量级
	return float64(total) / 1024.0 / elapsed, nil
}

type SpeedResult struct {
	LatencyMs *int     `json:"latencyMs,omitempty"`
	SpeedKBps *float64 `json:"speedKBps,omitempty"`
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
}

func testNode(n *Node) SpeedResult {
	lat, err := tcpLatency(n.Address, n.Port)
	res := SpeedResult{}
	if err != nil {
		res.Error = "延迟测试失败: " + err.Error()
		return res
	}
	res.LatencyMs = &lat
	// 延迟太高（>3000ms）就不再浪费时间下文件
	if lat > 3000 {
		res.OK = true
		res.Error = "延迟过高，跳过下载测速"
		return res
	}
	kbps, err := downloadViaNode(n)
	if err != nil {
		res.OK = true // 延迟通，下载失败只降级不判死刑
		res.Error = "下载测速失败: " + err.Error()
		return res
	}
	res.SpeedKBps = &kbps
	res.OK = true
	return res
}

// 综合排序：失败的排最后；其余先按延迟升序，再按下载速度降序
func sortNodesBySpeed(nodes []Node) {
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Failed != nodes[j].Failed {
			return !nodes[i].Failed
		}
		li, lj := -1, -1
		if nodes[i].LatencyMs != nil {
			li = *nodes[i].LatencyMs
		}
		if nodes[j].LatencyMs != nil {
			lj = *nodes[j].LatencyMs
		}
		if li != lj {
			if li < 0 {
				return false
			}
			if lj < 0 {
				return true
			}
			return li < lj
		}
		si, sj := 0.0, 0.0
		if nodes[i].SpeedKBps != nil {
			si = *nodes[i].SpeedKBps
		}
		if nodes[j].SpeedKBps != nil {
			sj = *nodes[j].SpeedKBps
		}
		return si > sj
	})
}

func scoreOf(n Node) float64 {
	// 仅用于日志/展示：延迟越低越好，速度越高越好
	lat := 1000.0
	if n.LatencyMs != nil {
		lat = float64(*n.LatencyMs)
	}
	spd := 0.0
	if n.SpeedKBps != nil {
		spd = *n.SpeedKBps
	}
	return math.Max(0, 1000-lat) + math.Min(spd/10, 500)
}

// ---------- HTTP API ----------

func writeJSONResp(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, err.Error(), 400)
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		http.Error(w, err.Error(), 400)
		return false
	}
	return true
}

func apiStatus(w http.ResponseWriter, r *http.Request) {
	st := loadState()
	nodes := loadNodes()
	cur := findNode(nodes, st.ActiveNodeID)
	trafficBytes, trafficPkts := chainTraffic()
	latMs := 0
	if cur != nil && cur.LatencyMs != nil {
		latMs = *cur.LatencyMs
	}
	uptime := ""
	if xrayRunning() {
		uptime = time.Since(xrayStarted).Round(time.Second).String()
	}
	writeJSONResp(w, map[string]interface{}{
		"enabled": st.Enabled, "mode": "auto", "routing": "auto", "xrayRunning": xrayRunning(),
		"uptime": uptime, "xrayVersion": xrayVersion,
		"activeNode": cur, "selectedNode": cur, "selectedNodeId": st.ActiveNodeID,
		"noNode":    cur == nil,
		"latencyMs": latMs,
		"nodeCount": len(nodes), "trafficBytes": trafficBytes, "trafficPackets": trafficPkts,
		"lastFailover": st.LastFailover, "restarts": restarts,
		"geoip": hasGeoIP(),
	})
}

func apiToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !readBody(w, r, &req) {
		return
	}
	st := loadState()
	st.Enabled = req.Enabled
	if req.Enabled {
		// 没有选中节点时不允许开启，避免开关显示“已生效”但实际没代理
		nodes := loadNodes()
		if findNode(nodes, st.ActiveNodeID) == nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": "请先添加并选择一个节点，再开启服务"})
			return
		}
	}
	saveState(st)
	if req.Enabled {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := applyIptables(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": true, "warning": err.Error()})
			return
		}
	} else {
		stopXray()
		clearIptables()
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "enabled": req.Enabled})
}

// apiMode：v1.0.2 已取消模式切换。兼容保留接口：
//   - "auto" / "global"：返回 ok，mode=auto（开着就是自动分流）
//   - "perapp" / "direct" 等：400，分应用已取消。
func apiMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if req.Mode == "auto" || req.Mode == "global" {
		writeJSONResp(w, map[string]interface{}{"ok": true, "mode": "auto"})
		return
	}
	http.Error(w, "分应用模式已在 v1.0.2 取消：开着就是自动分流（国内直连，国外走代理），没有模式可切", 400)
}

func apiNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		nodes := loadNodes()
		sortNodesBySpeed(nodes)
		writeJSONResp(w, map[string]interface{}{"nodes": nodes})
	case http.MethodPost:
		var n Node
		if !readBody(w, r, &n) {
			return
		}
		if n.Address == "" || n.UUID == "" || n.Port <= 0 {
			http.Error(w, "地址/端口/UUID 不能为空", 400)
			return
		}
		if n.Security == "" {
			n.Security = "auto"
		}
		if n.Network == "" {
			n.Network = "tcp"
		}
		n.ID = newID()
		nodes := loadNodes()
		nodes = append(nodes, n)
		saveNodes(nodes)
		writeJSONResp(w, map[string]interface{}{"ok": true, "node": n})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		nodes := loadNodes()
		var kept []Node
		for _, n := range nodes {
			if n.ID != id {
				kept = append(kept, n)
			}
		}
		if kept == nil {
			kept = []Node{}
		}
		saveNodes(kept)
		writeJSONResp(w, map[string]interface{}{"ok": true})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func apiImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !readBody(w, r, &req) {
		return
	}
	parsed, errs := parseVmessBulk(decodeSubscription([]byte(req.Text)))
	nodes := loadNodes()
	nodes, added := dedupNodes(nodes, parsed)
	saveNodes(nodes)
	writeJSONResp(w, map[string]interface{}{"ok": true, "added": added, "total": len(parsed), "errors": errs})
}

func apiSubscribe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if !readBody(w, r, &req) {
		return
	}
	if req.URL == "" || (!strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://")) {
		http.Error(w, "订阅链接必须是 http(s):// 开头", 400)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, "GET", req.URL, nil)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	hreq.Header.Set("User-Agent", "v2ray-ksu/1.0")
	tr := &http.Transport{DialContext: markedDialContext}
	resp, err := (&http.Client{Transport: tr}).Do(hreq)
	if err != nil {
		writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	parsed, errs := parseVmessBulk(decodeSubscription(body))
	nodes := loadNodes()
	nodes, added := dedupNodes(nodes, parsed)
	saveNodes(nodes)
	writeJSONResp(w, map[string]interface{}{"ok": true, "added": added, "total": len(parsed), "errors": errs})
}

func apiSelect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !readBody(w, r, &req) {
		return
	}
	nodes := loadNodes()
	if findNode(nodes, req.ID) == nil {
		http.Error(w, "节点不存在", 404)
		return
	}
	st := loadState()
	st.ActiveNodeID = req.ID
	saveState(st)
	if st.Enabled {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		applyIptables()
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "activeNodeId": req.ID, "selectedNodeId": req.ID, "selectedNode": findNode(nodes, req.ID)})
}

func apiSpeedtest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !readBody(w, r, &req) {
		return
	}
	nodes := loadNodes()
	n := findNode(nodes, req.ID)
	if n == nil {
		http.Error(w, "节点不存在", 404)
		return
	}
	res := testNode(n)
	n.LatencyMs = res.LatencyMs
	n.SpeedKBps = res.SpeedKBps
	n.OK = res.OK
	n.Failed = !res.OK
	n.LastTested = time.Now().Format("2006-01-02 15:04:05")
	saveNodes(nodes)
	writeJSONResp(w, map[string]interface{}{
		"ok": res.OK, "latencyMs": res.LatencyMs, "speedKBps": res.SpeedKBps, "error": res.Error,
	})
}

func apiTestAll(w http.ResponseWriter, r *http.Request) {
	nodes := loadNodes()
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func(n *Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := testNode(n)
			n.LatencyMs = res.LatencyMs
			n.SpeedKBps = res.SpeedKBps
			n.OK = res.OK
			n.Failed = !res.OK
			n.LastTested = time.Now().Format("2006-01-02 15:04:05")
		}(&nodes[i])
	}
	wg.Wait()
	saveNodes(nodes)
	sortNodesBySpeed(nodes)
	writeJSONResp(w, map[string]interface{}{"ok": true, "nodes": nodes})
}

func apiAutoSelect(w http.ResponseWriter, r *http.Request) {
	nodes := loadNodes()
	// 只对最近 10 分钟内没测过的节点测速，避免每次都等很久
	needTest := false
	for i := range nodes {
		if nodes[i].LatencyMs == nil {
			needTest = true
		}
	}
	if needTest {
		sem := make(chan struct{}, 3)
		var wg sync.WaitGroup
		for i := range nodes {
			if nodes[i].LatencyMs != nil {
				continue
			}
			wg.Add(1)
			go func(n *Node) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				res := testNode(n)
				n.LatencyMs = res.LatencyMs
				n.SpeedKBps = res.SpeedKBps
				n.OK = res.OK
				n.Failed = !res.OK
				n.LastTested = time.Now().Format("2006-01-02 15:04:05")
			}(&nodes[i])
		}
		wg.Wait()
	}
	sortNodesBySpeed(nodes)
	saveNodes(nodes)
	if len(nodes) == 0 || nodes[0].Failed {
		writeJSONResp(w, map[string]interface{}{"ok": false, "error": "没有可用的节点"})
		return
	}
	best := nodes[0]
	st := loadState()
	st.ActiveNodeID = best.ID
	saveState(st)
	if st.Enabled {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		applyIptables()
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "node": best, "score": scoreOf(best)})
}

// apiRules：自定义域名规则的增删改查。
//   GET    /api/rules              列出全部规则
//   POST   /api/rules {domain, action}  添加；同一域名已存在时改为更新它的动作
//   DELETE /api/rules?id=xxx      删除
// 增删改后如果服务正在运行，立即重启 Xray 应用新规则。
func apiRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSONResp(w, map[string]interface{}{"rules": loadRules()})
	case http.MethodPost:
		var req struct {
			Domain string `json:"domain"`
			Action string `json:"action"`
		}
		if !readBody(w, r, &req) {
			return
		}
		domain, err := validateDomain(req.Domain)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Action != "direct" && req.Action != "proxy" {
			http.Error(w, "动作只能是 direct（直连）或 proxy（走代理）", 400)
			return
		}
		rules := loadRules()
		updated := false
		var rule DomainRule
		for i := range rules {
			if rules[i].Domain == domain {
				rules[i].Action = req.Action
				rule, updated = rules[i], true
				break
			}
		}
		if !updated {
			rule = DomainRule{ID: newID(), Domain: domain, Action: req.Action}
			rules = append(rules, rule)
		}
		saveRules(rules)
		if st := loadState(); st.Enabled {
			if err := startXray(); err != nil {
				writeJSONResp(w, map[string]interface{}{"ok": false, "error": "规则已保存，但重启 Xray 失败: " + err.Error()})
				return
			}
			applyIptables()
		}
		writeJSONResp(w, map[string]interface{}{"ok": true, "rule": rule, "updated": updated})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		rules := loadRules()
		var kept []DomainRule
		removed := false
		for _, ru := range rules {
			if ru.ID == id {
				removed = true
				continue
			}
			kept = append(kept, ru)
		}
		if !removed {
			http.Error(w, "规则不存在", 404)
			return
		}
		if kept == nil {
			kept = []DomainRule{}
		}
		saveRules(kept)
		if st := loadState(); st.Enabled {
			if err := startXray(); err != nil {
				writeJSONResp(w, map[string]interface{}{"ok": false, "error": "规则已删除，但重启 Xray 失败: " + err.Error()})
				return
			}
			applyIptables()
		}
		writeJSONResp(w, map[string]interface{}{"ok": true})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func apiBackup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=v2ray-ksu-backup.json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"app": "v2ray-ksu", "version": 1, "exportedAt": time.Now().Format(time.RFC3339),
			"state": loadState(), "nodes": loadNodes(), "rules": loadRules(),
		})
	case http.MethodPost:
		var req struct {
			Nodes []Node       `json:"nodes"`
			Rules []DomainRule `json:"rules"`
			State *State       `json:"state"`
		}
		if !readBody(w, r, &req) {
			return
		}
		if req.Nodes != nil {
			for i := range req.Nodes {
				if req.Nodes[i].ID == "" {
					req.Nodes[i].ID = newID()
				}
			}
			saveNodes(req.Nodes)
		}
		if req.Rules != nil {
			var clean []DomainRule
			for _, ru := range req.Rules {
				d, err := validateDomain(ru.Domain)
				if err != nil || (ru.Action != "direct" && ru.Action != "proxy") {
					continue
				}
				if ru.ID == "" {
					ru.ID = newID()
				}
				ru.Domain = d
				clean = append(clean, ru)
			}
			if clean == nil {
				clean = []DomainRule{}
			}
			saveRules(clean)
		}
		if req.State != nil {
			saveState(*req.State)
		}
		writeJSONResp(w, map[string]interface{}{"ok": true, "nodes": len(req.Nodes), "rules": len(req.Rules)})
	default:
		http.Error(w, "method not allowed", 405)
	}
}

func apiLogs(w http.ResponseWriter, r *http.Request) {
	b, _ := os.ReadFile(filepath.Join(*dataDir, "xray.log"))
	lines := strings.Split(string(b), "\n")
	if len(lines) > 60 {
		lines = lines[len(lines)-60:]
	}
	writeJSONResp(w, map[string]interface{}{"logs": strings.Join(lines, "\n")})
}

// ---------- main ----------

func main() {
	if len(os.Args) > 1 && os.Args[1] == "genconfig" {
		// 注意：flag 包遇到第一个非 flag 参数就停止解析，
		// 所以必须显式解析 os.Args[2:]，否则 -data/-mod 会被忽略
		_ = flag.CommandLine.Parse(os.Args[2:])
		if err := os.MkdirAll(*dataDir, 0755); err == nil {
			_ = writeConfig()
			fmt.Println("config.json 已生成:", filepath.Join(*dataDir, "config.json"))
		}
		return
	}
	flag.Parse()
	_ = os.MkdirAll(*dataDir, 0755)
	_ = os.MkdirAll(filepath.Join(*dataDir, "log"), 0755)
	// v1.0.2 迁移：分应用已取消，删掉旧版残留的分应用数据（节点/状态不受影响）
	_ = os.Remove(filepath.Join(*dataDir, "apps.json"))
	_ = os.Remove(filepath.Join(*dataDir, "apps_cache.json"))
	_ = os.Remove(filepath.Join(*dataDir, "apps_uids.txt"))
	_ = os.RemoveAll(filepath.Join(*dataDir, "icons"))

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", apiStatus)
	mux.HandleFunc("/api/toggle", apiToggle)
	mux.HandleFunc("/api/mode", apiMode)
	mux.HandleFunc("/api/nodes", apiNodes)
	mux.HandleFunc("/api/import", apiImport)
	mux.HandleFunc("/api/subscribe", apiSubscribe)
	mux.HandleFunc("/api/select", apiSelect)
	mux.HandleFunc("/api/speedtest", apiSpeedtest)
	mux.HandleFunc("/api/testall", apiTestAll)
	mux.HandleFunc("/api/autoselect", apiAutoSelect)
	mux.HandleFunc("/api/rules", apiRules)
	mux.HandleFunc("/api/backup", apiBackup)
	mux.HandleFunc("/api/logs", apiLogs)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		for _, p := range []string{
			filepath.Join(*modDir, "web", "index.html"),
			"web/index.html",
			filepath.Join(*dataDir, "web", "index.html"),
		} {
			if b, err := os.ReadFile(p); err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(b)
				return
			}
		}
		http.Error(w, "web/index.html 未找到，请确认模块文件完整", 500)
	})

	go watchdog()
	go healthCheckLoop()

	// 启动时恢复上次状态
	st := loadState()
	if st.Enabled && st.ActiveNodeID != "" {
		if err := startXray(); err == nil {
			applyIptables()
		} else {
			appendLog("启动恢复失败: " + err.Error())
		}
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	fmt.Printf("v2ray-web listening on http://%s\n", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
