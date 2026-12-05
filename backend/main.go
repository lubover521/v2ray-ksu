// v2ray-web: KernelSU 模块 V2Ray KSU 的管理后端
// 只监听 127.0.0.1:2019，不对外暴露。纯 Go 标准库，无第三方依赖。
package main

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	Network    string   `json:"network"`               // tcp / ws / grpc / kcp / h2
	HeaderType string   `json:"headerType,omitempty"`  // tcp 的伪装头类型：none / http
	GrpcSvc    string   `json:"grpcService,omitempty"` // grpc 的 serviceName（取自链接 path）
	ALPN       string   `json:"alpn,omitempty"`        // tls 的 alpn，如 h2,http/1.1
	WsPath     string   `json:"wsPath"`
	WsHost     string   `json:"wsHost"`
	TLS        bool     `json:"tls"`
	SNI        string   `json:"sni"`
	LatencyMs  *int     `json:"latencyMs,omitempty"`
	SpeedKBps  *float64 `json:"speedKBps,omitempty"`
	LastTested string   `json:"lastTested,omitempty"`
	LastError  string   `json:"lastError,omitempty"` // 最近一次测速/诊断的真实错误原因
	OK         bool     `json:"ok"`
	Failed     bool     `json:"failed"`
}

type State struct {
	Enabled      bool   `json:"enabled"`
	ActiveNodeID string `json:"activeNodeId"`
	LastFailover string `json:"lastFailover,omitempty"`
	Restarts     int    `json:"restarts"`
	// Mode：代理模式。v1.0.5 起三个模式（用户 2026-12-06 追加需求）：
	//   auto（代理，默认）：自定义域名规则优先，私有地址直连，geoip:cn 直连，其余走节点；
	//   global（全局）：除私有地址外全部 TCP 流量走节点；
	//   direct（直连）：全部流量直连，不走节点（路由全部指向 direct 出站）。
	// 空值 / 非法值一律按 auto 处理（老版本 state.json 没有这个字段）。
	Mode string `json:"mode"`
	// Mux：vmess 出站多路复用。v1.0.4 起默认关闭——x-ui / 旧版 Xray 服务端
	// 未必支持 mux，v2rayNG 的默认 mux 行为也和模块不同；先保证能连通，
	// 再谈速度。用户可以在 Web 里手动打开。
	Mux bool `json:"mux"`
	// UseMark：是否启用 SO_MARK=1（调试开关，默认关闭）。
	// v1.0.5：Android 上 mark=1 会命中策略路由，把包送进一张没有默认路由
	// 的表，拨号直接报 network is unreachable（用户 2026-12-06 实测：
	// dial tcp 158.180.79.16:45037: connect: network is unreachable）。
	// setsockopt 成功不等于路由正常。默认关闭后，后端拨号和 Xray 出站
	// 都不再打标，防环路只靠 iptables UID 0/1000/1001 放行规则。
	UseMark bool `json:"useMark"`
}

// normalizeMode：模式归一化。空值/非法值一律回落到 auto（默认模式）。
func normalizeMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "global":
		return "global"
	case "direct":
		return "direct"
	default:
		return "auto"
	}
}

// stateMode：当前模式（归一化后，永不为空）。
func stateMode() string { return normalizeMode(loadState().Mode) }

// markEnabled：SO_MARK 调试开关是否打开（默认关）。
func markEnabled() bool { return loadState().UseMark }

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
	s.Mode = normalizeMode(s.Mode)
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
//
//	example.com   -> "full:example.com"（只匹配这个域名本身）
//	*.example.com -> "domain:example.com"（匹配该域名及其全部子域名）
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

// flexInt：vmess JSON 里 port / aid 既可能是字符串 "443"，也可能是数字 443，
// 两种都要接受。v2rayNG / 各类订阅两种格式都在用，只认字符串会让整条节点解析失败。
func flexInt(raw json.RawMessage) (int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, err
	}
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	return strconv.Atoi(strings.TrimSpace(s))
}

// flexBool：tls 既可能是布尔 true/false，也可能是字符串 "tls" / ""。
func flexBool(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return false, nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false, err
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "tls" || s == "true" || s == "1", nil
}

func flexString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String()
	}
	return ""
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
	b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
	// 用 map + 灵活类型解析：真实订阅里 port/aid/tls 的类型并不统一，
	// 用固定 struct 一处类型不对就会导致整条节点解析失败。
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("节点 JSON 解析失败: %v", err)
	}
	get := func(k string) string { return flexString(m[k]) }
	add, id := get("add"), get("id")
	if add == "" || id == "" {
		return nil, fmt.Errorf("节点缺少地址或 UUID")
	}
	p, err := flexInt(m["port"])
	if err != nil || p <= 0 {
		p = 443
	}
	aid, _ := flexInt(m["aid"])
	tls, _ := flexBool(m["tls"])
	scy := get("scy")
	if scy == "" {
		scy = "auto"
	}
	netw := get("net")
	if netw == "" {
		netw = "tcp"
	}
	typ := get("type")
	path, host := get("path"), get("host")
	name := get("ps")
	if name == "" {
		name = add
	}
	n := &Node{
		ID: newID(), Name: name, Address: add, Port: p, UUID: id,
		AlterID: aid, Security: scy, Network: netw, WsPath: path,
		WsHost: host, TLS: tls, SNI: get("sni"), ALPN: get("alpn"),
		HeaderType: typ,
	}
	// grpc 的 path 是 serviceName，不是 ws 路径；单独记下来，生成配置时用 grpcSettings。
	if netw == "grpc" {
		n.GrpcSvc = path
		n.WsPath = ""
	}
	return n, nil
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

// geoIPDirectRule：国内 IP 直连规则。geoip.dat 存在时用 geoip:cn，
// 否则用内置的国内三大运营商常见大段兜底（不完全，仅作近似分流）。
func geoIPDirectRule() map[string]interface{} {
	if hasGeoIP() {
		return map[string]interface{}{
			"type": "field", "ip": []string{"geoip:cn"}, "outboundTag": "direct",
		}
	}
	return map[string]interface{}{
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
	}
}

// generateXrayConfig：按当前模式（state.json 的 Mode，默认 auto）生成配置。
func generateXrayConfig(node *Node) ([]byte, error) {
	return generateXrayConfigMode(node, stateMode())
}

// generateXrayConfigMode：按指定模式生成配置。测速用的临时 Xray 固定走
// auto 模式（见 downloadViaNode），否则直连模式下测速会绕开节点、测到的是直连速度。
func generateXrayConfigMode(node *Node, mode string) ([]byte, error) {
	if node == nil {
		return nil, fmt.Errorf("没有选中节点")
	}
	mode = normalizeMode(mode)
	// v1.0.5：SO_MARK 默认不再设置。Android 上 mark=1 会命中策略路由，
	// 把包送进一张没有默认路由的表，出站拨号直接报 network is unreachable
	//（用户 2026-12-06 实测，v2rayNG 不打标所以正常）。防环路只靠
	// iptables UID 0/1000/1001 放行规则。UseMark 是默认关的调试开关，
	// 只有手动打开时才恢复打标。
	sockopt := map[string]interface{}{"tcpKeepAliveIdle": 60}
	if markEnabled() {
		sockopt["mark"] = 1
	}
	stream := map[string]interface{}{
		"network": node.Network,
		"security": func() string {
			if node.TLS {
				return "tls"
			}
			return "none"
		}(),
		"sockopt": sockopt,
	}
	switch node.Network {
	case "ws":
		wsHost := node.WsHost
		if wsHost == "" {
			wsHost = node.Address
		}
		// Xray 26.11.9 已提示 headers.Host 写法过时，改用 wsSettings.host；
		// dump 验证 host 字段会被正常解析，headers.Host 只会多一条过时警告。
		stream["wsSettings"] = map[string]interface{}{
			"path": node.WsPath,
			"host": wsHost,
		}
	case "grpc":
		// v1.0.2 的 bug：grpc 节点没有 grpcSettings，Xray 用默认 serviceName ""，
		// 服务器端对不上 serviceName 会直接拒绝，grpc 节点在 v2rayNG 能用、在模块里全挂。
		svc := node.GrpcSvc
		if svc == "" {
			svc = node.WsPath
		}
		stream["grpcSettings"] = map[string]interface{}{
			"serviceName": svc,
			"multiMode":   false,
		}
	case "tcp":
		// v1.0.2 的 bug：tcp + http 伪装头（type=http）的 host/path 全被丢弃，
		// 这类节点发出去的是裸 TCP，服务器不认。补上 tcpSettings。
		if node.HeaderType == "http" {
			host := node.WsHost
			if host == "" {
				host = node.Address
			}
			path := node.WsPath
			if path == "" {
				path = "/"
			}
			stream["tcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{
					"type": "http",
					"request": map[string]interface{}{
						"version": "1.1",
						"method":  "GET",
						"path":    []string{path},
						"headers": map[string]interface{}{
							"Host": []string{host},
						},
					},
				},
			}
		}
	case "kcp":
		if node.HeaderType != "" && node.HeaderType != "none" {
			stream["kcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{"type": node.HeaderType},
			}
		}
	case "h2":
		host := node.WsHost
		if host == "" {
			host = node.Address
		}
		stream["httpSettings"] = map[string]interface{}{
			"host": []string{host},
			"path": node.WsPath,
		}
	}
	if node.TLS {
		sni := node.SNI
		if sni == "" {
			sni = node.Address
		}
		tlsSettings := map[string]interface{}{
			"serverName":    sni,
			"allowInsecure": false,
		}
		if node.ALPN != "" {
			var alpn []string
			for _, a := range strings.Split(node.ALPN, ",") {
				if a = strings.TrimSpace(a); a != "" {
					alpn = append(alpn, a)
				}
			}
			if len(alpn) > 0 {
				tlsSettings["alpn"] = alpn
			}
		}
		stream["tlsSettings"] = tlsSettings
	}
	// 路由（v1.0.5 三种模式，见 State.Mode）：
	//   auto（代理，默认）：自定义域名规则（最高优先）→ 私有地址直连 →
	//     国内 IP 直连（geoip:cn；无 geoip.dat 时用内置大段 IP 兜底）→ 其余走节点。
	//   global（全局）：只留私有地址直连，其余全部走节点。自定义域名规则
	//     在全局模式下不生效——定义的字面意思就是“除局域网外全部走代理”。
	//   direct（直连）：下面整套规则的 outboundTag 全是 direct，再把
	//     direct 出站排到第一位当默认出站，双保险，任何流量都不走节点。
	privateRule := map[string]interface{}{
		"type": "field", "ip": []string{
			"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
			"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
			"::1/128", "fc00::/7", "fe80::/10",
		}, "outboundTag": "direct",
	}
	var rules []map[string]interface{}
	switch mode {
	case "global":
		rules = append(rules, privateRule)
	case "direct":
		rules = append(rules, privateRule, geoIPDirectRule())
	default: // auto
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
		rules = append(rules, privateRule, geoIPDirectRule())
	}
	proxyOutbound := map[string]interface{}{
		"tag": "proxy", "protocol": "vmess",
		"settings": map[string]interface{}{"vnext": []map[string]interface{}{{
			"address": node.Address, "port": node.Port,
			"users": []map[string]interface{}{{
				"id": node.UUID, "alterId": node.AlterID, "security": node.Security,
			}},
		}}},
		"streamSettings": stream,
		// 注意：出站级 "sockopt" 不是 Xray 的有效字段，26.11.9 的配置 dump
		// 证实它会被静默丢弃——v1.0.2 里 direct 出站靠它防环路实际完全没生效，
		// 直连流量因此被重定向回自己造成环路。防环路改走 iptables UID 放行
		//（root/system 进程的出站流量直接 RETURN），见 applyIptables。
	}
	// mux：v1.0.4 起默认关闭，只有用户在 Web 里手动打开时才加。
	// x-ui / 旧版 Xray 服务端未必支持 mux，v2rayNG 的默认 mux 行为也和
	// 模块不同；先保证能连通，再谈速度。
	if loadState().Mux {
		proxyOutbound["mux"] = map[string]interface{}{"enabled": true, "concurrency": 8}
	}
	// 出站顺序就是默认出站：直连模式下 direct 排第一，任何没匹配上规则的
	// 流量也直连；其余模式 proxy 排第一，没匹配上规则的流量走节点。
	directOutbound := map[string]interface{}{"tag": "direct", "protocol": "freedom"}
	blockOutbound := map[string]interface{}{"tag": "block", "protocol": "blackhole"}
	var outbounds []map[string]interface{}
	if mode == "direct" {
		outbounds = []map[string]interface{}{directOutbound, proxyOutbound, blockOutbound}
	} else {
		outbounds = []map[string]interface{}{proxyOutbound, directOutbound, blockOutbound}
	}
	cfg := map[string]interface{}{
		// v1.0.4：Xray 也要显式配 DNS。Xray 默认解析器同样读 /etc/resolv.conf，
		// Android 上没有这个文件，域名节点 / 测速目标在 Xray 侧会解析失败，
		// SOCKS 连接被 Xray 关闭，测速只能读到一个裸 EOF。这里用和后端同一套
		// 系统 DNS（getprop net.dns*，读不到才回落 1.1.1.1/8.8.8.8）。
		"dns": map[string]interface{}{"servers": dnsServersForXray()},
		"log": map[string]interface{}{"loglevel": "warning"},
		"inbounds": []map[string]interface{}{
			{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
				"settings": map[string]interface{}{"udp": true}},
			{"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
			{"tag": "tproxy", "port": 12345, "listen": "0.0.0.0", "protocol": "dokodemo-door",
				"settings": map[string]interface{}{"network": "tcp", "followRedirect": true}},
		},
		"outbounds": outbounds,
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// dnsServersForXray：给 Xray 配置用的 DNS 列表。Xray 的 dns.servers 只接受
// IP（字符串），这里直接复用 systemDNSServers 的结果；万一为空（理论上
// 不会，systemDNSServers 一定有内置备用），回落到 1.1.1.1。
func dnsServersForXray() []string {
	servers, _ := systemDNSServers()
	var out []string
	for _, s := range servers {
		if net.ParseIP(s) != nil {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1"}
	}
	return out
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

// validateConfig：用 Xray 自带的 `run -test` 校验刚生成的配置。
// v1.0.2 之前开启服务从不校验配置，Xray 启动失败时用户只能看到
// “节点不可用”，不知道是配置写错了还是节点挂了。这里把 Xray 的
// 真实报错原样返回，Web 诊断卡也会展示。
func validateConfig() (bool, string) {
	cfgPath := filepath.Join(*dataDir, "config.json")
	cmd := exec.Command(xrayBin(), "run", "-test", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(*modDir, "bin"))
	out, err := cmd.CombinedOutput()
	s := string(out)
	if len(s) > 800 {
		s = s[len(s)-800:]
	}
	if err != nil {
		return false, strings.TrimSpace(s)
	}
	return true, "Configuration OK"
}

// apiDiag：Web 诊断卡的数据源——Xray 是否在跑、配置校验结果、
// SO_MARK 探测结果、iptables 规则快照、最近日志。用户节点再出问题时，
// 把这里的内容发过来就能直接定位，不用猜。
// v1.0.4 新增：DNS 解析结果（当前节点地址 + 用了哪个 DNS）、SOCKS 探活
// 结果、最近一次测速死在哪一步、iptables 顺序校验结果（带行号的完整链），
// 以及只含报错行的日志——以前只取最后 30 行，里面全是 accepted，
// vmess 出站的报错早被刷掉了。
func apiDiag(w http.ResponseWriter, r *http.Request) {
	// 链快照用探测到的主用 iptables（规则可能在 legacy 表里，只看
	// iptables 会读到一条空链——v1.0.4 的诊断就可能看错了表）。
	ipt, iptBackendSummary := detectIptablesBackend()
	iptOut := ""
	if out, err := exec.Command("sh", "-c", ipt+" -t nat -L OUTPUT --line-numbers -n -v 2>&1; echo ---; "+ipt+" -t nat -S OUTPUT 2>&1; echo ---; "+ipt+" -t nat -L V2RAY -n -v 2>&1").CombinedOutput(); err == nil {
		iptOut = string(out)
	} else {
		iptOut = "iptables 不可用: " + err.Error()
	}
	if len(iptOut) > 4000 {
		iptOut = iptOut[:4000]
	}
	iptOK, iptDetail := verifyIptables()
	cfgOK, cfgMsg := validateConfig()
	logB, _ := os.ReadFile(filepath.Join(*dataDir, "xray.log"))
	logLines := strings.Split(string(logB), "\n")
	if len(logLines) > 100 {
		logLines = logLines[len(logLines)-100:]
	}
	// 只含报错/失败的行：Xray 日志里 accepted 刷屏时，vmess 出站的真实
	// 报错（failed / EOF / timeout / 被拒）就靠这个字段找。
	// v1.0.5：把 VMess deprecated 警告（每次启动都刷两条）排除掉，
	// 否则 30 行的上限全被它占了，真正的拨号报错反而看不到；补上
	// unreachable / dial / connection reset 等出站拨号失败的关键词。
	var errLines []string
	for _, l := range logLines {
		ll := strings.ToLower(l)
		if strings.Contains(ll, "deprecated") {
			continue
		}
		if strings.Contains(ll, "failed") || strings.Contains(ll, "error") ||
			strings.Contains(ll, "rejected") || strings.Contains(ll, "eof") ||
			strings.Contains(ll, "timeout") || strings.Contains(ll, "refused") ||
			strings.Contains(ll, "closed") || strings.Contains(ll, "denied") ||
			strings.Contains(ll, "unreachable") || strings.Contains(ll, "dial tcp") ||
			strings.Contains(ll, "dial udp") || strings.Contains(ll, "connection reset") ||
			strings.Contains(ll, "no route") || strings.Contains(ll, "no such host") ||
			strings.Contains(ll, "warning") {
			errLines = append(errLines, l)
		}
	}
	if len(errLines) > 30 {
		errLines = errLines[len(errLines)-30:]
	}
	dnsServers, dnsSource := systemDNSServers()
	// 当前节点的 DNS 解析结果（节点是 IP 时直接返回 IP，无需解析）。
	nodeDNS := "未选择节点"
	st := loadState()
	if n := findNode(loadNodes(), st.ActiveNodeID); n != nil {
		if ips, desc, err := resolveHost(n.Address); err != nil {
			nodeDNS = n.Address + " → 解析失败（" + desc + "）: " + err.Error()
		} else {
			nodeDNS = n.Address + " → " + strings.Join(ips, ", ") + "（" + desc + "）"
		}
	}
	proxyOK, proxyErr := proxyAliveErr()
	// mux 的 ground truth：config.json 里到底有没有 mux。state 说关、
	// 配置里却有（或反过来），说明开关没生效或 state 是旧残留，
	// 诊断卡上直接标出来，不用猜。
	muxInConfig := false
	if cfgB, err := os.ReadFile(filepath.Join(*dataDir, "config.json")); err == nil {
		muxInConfig = strings.Contains(string(cfgB), "\"mux\"")
	}
	writeJSONResp(w, map[string]interface{}{
		"xrayRunning":     xrayRunning(),
		"xrayVersion":     xrayVersion,
		"configValid":     cfgOK,
		"configError":     cfgMsg,
		"configPath":      filepath.Join(*dataDir, "config.json"),
		"geoip":           hasGeoIP(),
		"mode":            st.Mode,
		"markWorks":       markWorks,
		"markError":       markLastErr,
		"useMark":         st.UseMark,
		"iptables":        iptOut,
		"iptablesOK":      iptOK,
		"iptablesErr":     iptDetail,
		"iptablesBackend": iptBackendSummary,
		"iptablesCleanup": lastIptablesCleanup,
		"lastLogs":        strings.Join(logLines, "\n"),
		"errorLogs":       strings.Join(errLines, "\n"),
		"dnsServers":      dnsServers,
		"dnsSource":       dnsSource,
		"nodeDNS":         nodeDNS,
		"proxyAlive":      proxyOK,
		"proxyError":      proxyErr,
		"lastSpeed":       getSpeedStep(),
		"mux":             st.Mux,
		"muxInConfig":     muxInConfig,
		"dataDir":         *dataDir,
		"modDir":          *modDir,
	})
}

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
	// 先校验配置：Xray 启动失败时把它的真实报错返回，而不是让用户
	// 只看到“节点不可用”。校验本身约 0.1 秒，不影响正常开启。
	if ok, msg := validateConfig(); !ok {
		return fmt.Errorf("Xray 配置校验失败: %s", msg)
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

// proxyAlive：通过正在运行的 Xray 的 SOCKS 入站（127.0.0.1:10808）
// 向 1.1.1.1:443 做一次真实数据面探活（SOCKS CONNECT + TLS 握手）。
// 只看 SOCKS CONNECT 会假阳性（见 probeViaSocks），两个都通才算节点可用。
func proxyAlive() bool {
	ok, _ := proxyAliveErr()
	return ok
}

// probeViaSocks：经 SOCKS 代理做一次真实数据面探活：SOCKS CONNECT +
// TLS 握手，两个都通才算代理可用。
// v1.0.5：只看 SOCKS CONNECT 会假阳性——用户 2026-12-06 实测，
// Xray 的 vmess 出站拨号已经报 network is unreachable，诊断卡的探活
// 却显示“SOCKS CONNECT 成功”，而测速死在 TLS 握手。SOCKS 握手成功
// 只证明 Xray 的入站收到了请求，不证明出站真的连通了；TLS 握手要
// 走完 vmess 整条链路、拿到对端回包，才算真通。
func probeViaSocks(proxyAddr, host string, port int, sni string) (bool, string) {
	c, err := socks5Dial(proxyAddr, host, port)
	if err != nil {
		return false, err.Error() // socks5Dial 内部已经带了步骤名
	}
	defer c.Close()
	if sni == "" {
		sni = host
	}
	tlsConn := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false, fmt.Sprintf("TLS 握手失败（SOCKS CONNECT 已成功，代理链路有响应但数据不通，目标 %s:%d）: %v", host, port, err)
	}
	return true, fmt.Sprintf("SOCKS CONNECT + TLS 握手成功（经当前节点到 %s:%d）", host, port)
}

// proxyAliveErr：proxyAlive 的带错误版本。诊断卡要看到底死在哪一步：
// SOCKS 连接不上（Xray 没跑 / vmess 没连通）和 TLS 握手失败是两回事。
func proxyAliveErr() (bool, string) {
	if !xrayRunning() {
		return false, "Xray 未运行"
	}
	ok, msg := probeViaSocks("127.0.0.1:10808", "1.1.1.1", 443, "one.one.one.one")
	if !ok {
		appendLog("代理探活失败: " + msg)
	}
	return ok, msg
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
		// v1.0.2 的回归：这里只看直连拨测，直连一失败就记一次，
		// 3 次就切换——直连被过滤时节点明明是好的也会被换掉。
		// v1.0.3：先走代理探活，代理还通就不计数、不切换。
		if proxyAlive() {
			healthFails = 0
			appendLog("健康检查: 当前节点 " + cur.Name + " 直连拨测失败（" + err.Error() + "），但代理探活成功，节点可用，不切换")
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

// canonRule：把一条 -S 输出的规则写法归一化，专治“同一条规则两种写法”
// 造成比对失败。已知的坑：iptables -S 把 mark 打印成十六进制 `--mark 0x1`，
// 而代码里写的是十进制 `--mark 1`——v1.0.4 的清理和校验都用精确字符串
// 比对，结果 mark 规则永远认不出来，越攒越多，校验还误报“缺少规则”
// （用户 2026-12-06 截图：链里明明有 3 条 mark RETURN，校验却说缺失）。
func canonRule(spec string) string {
	f := strings.Fields(spec)
	for i, tok := range f {
		if tok == "--mark" && i+1 < len(f) {
			if n, err := strconv.ParseInt(f[i+1], 0, 64); err == nil {
				f[i+1] = strconv.FormatInt(n, 10)
			}
		}
	}
	return strings.Join(f, " ")
}

// 本模块在 nat OUTPUT 链里的规则（归一化后的写法）。顺序有要求：
// RETURN 放行必须在最后的 -j V2RAY 之前。mark 规则只有调试开关
// UseMark 打开时才有，默认没有。
func expectedOutputRules(useMark bool) []string {
	rules := []string{
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
	}
	if useMark {
		rules = append(rules, "-p tcp -m mark --mark 1 -j RETURN")
	}
	return append(rules, "-p tcp -j V2RAY")
}

var uidOwnerRe = regexp.MustCompile(`^-p tcp -m owner --uid-owner (\d+) -j RETURN$`)
var markReturnRe = regexp.MustCompile(`^-p tcp -m mark --mark (\S+) -j RETURN$`)

// isExpectedRule：归一化后等于当前应有规则之一。
func isExpectedRule(spec string, useMark bool) bool {
	c := canonRule(spec)
	for _, r := range expectedOutputRules(useMark) {
		if c == r {
			return true
		}
	}
	return false
}

// isLegacyRule：历史残留规则，清理时必须删掉：
//   - 任何 mark RETURN（v1.0.4 之前每个 apply 都追加一条，-S 打印成 0x1
//     导致旧清理认不出来；v1.0.5 默认也不再建 mark 规则）；
//   - 非 0/1000/1001 的 UID RETURN（v1.0.1 银行排除功能留下的应用 UID，
//     每个 apply 追加一次，用户实测攒了约 30 条）。
func isLegacyRule(spec string) bool {
	c := canonRule(spec)
	if markReturnRe.MatchString(c) {
		return true
	}
	if m := uidOwnerRe.FindStringSubmatch(c); m != nil {
		uid := m[1]
		if uid != "0" && uid != "1000" && uid != "1001" {
			return true
		}
	}
	return false
}

// isDeletableRule：清理时要删的规则 = 应有规则（重建前先清干净）+ 历史残留。
func isDeletableRule(spec string, useMark bool) bool {
	return isExpectedRule(spec, useMark) || isLegacyRule(spec)
}

// iptablesBinaries：本机可用的 iptables 工具。Android 上 iptables（nft）和
// iptables-legacy（xtables）是两套独立的规则表，规则可能被写进其中任何一套；
// 清理时两套都要扫，否则另一套里的旧规则永远清不掉，只会越攒越多。
func iptablesBinaries() []string {
	var out []string
	for _, c := range []string{"iptables", "iptables-legacy"} {
		if _, err := exec.LookPath(c); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		out = []string{"iptables"}
	}
	return out
}

// readOutputChain：用 -S 读出 OUTPUT 链的全部规则（按链内顺序），返回每条
// 规则 "-A OUTPUT " 后面的精确写法。-S 不依赖 -C 检查，是清理的唯一可信来源。
func readOutputChain(ipt string) []string {
	out, err := exec.Command(ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return nil
	}
	var specs []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-A OUTPUT ") {
			specs = append(specs, strings.TrimPrefix(line, "-A OUTPUT "))
		}
	}
	return specs
}

// chainHasModuleRules：某套 iptables 的 OUTPUT 链里是否含有本模块/历史残留规则。
func chainHasModuleRules(ipt string) bool {
	useMark := markEnabled()
	for _, s := range readOutputChain(ipt) {
		if isDeletableRule(s, useMark) {
			return true
		}
	}
	return false
}

// detectIptablesBackend：探测到底是哪套 iptables 真正持有规则。
// Android 上 iptables（nft）和 iptables-legacy 是两套独立规则表；
// v1.0.4 只认 PATH 里第一个（iptables），如果规则实际在另一套表里，
// 清理和校验就全在和空气打架。返回（主用工具，各套的探测摘要）。
// 规则：含 -j V2RAY 的那套优先；其次含任意本模块/残留规则的那套；
// 都没有则用 iptablesCmd()（PATH 里第一个）。
func detectIptablesBackend() (string, string) {
	bins := iptablesBinaries()
	var summary []string
	active := ""
	for _, ipt := range bins {
		specs := readOutputChain(ipt)
		hasJump, hasAny := false, false
		for _, s := range specs {
			if canonRule(s) == "-p tcp -j V2RAY" {
				hasJump = true
			}
			if isDeletableRule(s, markEnabled()) {
				hasAny = true
			}
		}
		status := "无本模块规则"
		if hasJump {
			status = "持有 -j V2RAY"
			if active == "" {
				active = ipt
			}
		} else if hasAny {
			status = "有残留规则"
			if active == "" {
				active = ipt
			}
		}
		summary = append(summary, ipt+"："+status+"（OUTPUT 链 "+strconv.Itoa(len(specs))+" 条）")
	}
	if active == "" {
		active = iptablesCmd()
	}
	return active, strings.Join(summary, "；")
}

// verifyChainOrder：纯函数，给定 OUTPUT 链的规则顺序，检查本模块的规则
// 是否“每条恰好一份、且所有 RETURN 都在 -j V2RAY 之前”，并揪出历史残留。
// 全部比对都走归一化后的写法（--mark 0x1 和 --mark 1 是同一条规则）。
// 返回是否通过和带行号的链快照，供诊断卡展示。
func verifyChainOrder(specs []string, useMark bool) (bool, string) {
	expected := expectedOutputRules(useMark)
	var lines []string
	counts := map[string]int{}
	firstJump := -1
	var legacy []string
	for i, s := range specs {
		lines = append(lines, fmt.Sprintf("%d: -A OUTPUT %s", i+1, s))
		c := canonRule(s)
		if c == "-p tcp -j V2RAY" {
			counts[c]++
			if firstJump < 0 {
				firstJump = i
			}
			continue
		}
		matched := false
		for _, r := range expected {
			if c == r {
				counts[c]++
				matched = true
			}
		}
		// 应有规则之外的 mark / 应用 UID RETURN 就是历史残留。
		if !matched && isLegacyRule(s) {
			legacy = append(legacy, fmt.Sprintf("第 %d 行残留旧规则: %s", i+1, s))
		}
	}
	var problems []string
	for _, r := range expected {
		if counts[r] == 0 {
			problems = append(problems, "缺少规则: "+r)
		} else if counts[r] > 1 {
			problems = append(problems, fmt.Sprintf("规则重复 %d 次: %s", counts[r], r))
		}
	}
	if firstJump >= 0 {
		for _, r := range expected[:len(expected)-1] {
			pos := -1
			for i, s := range specs {
				if canonRule(s) == r {
					pos = i
					break
				}
			}
			if pos >= 0 && pos > firstJump {
				problems = append(problems, "顺序错误：放行规则在 -j V2RAY 之后: "+r)
			}
		}
	}
	problems = append(problems, legacy...)
	if len(problems) > 0 {
		return false, strings.Join(problems, "；") + "\n" + strings.Join(lines, "\n")
	}
	return true, strings.Join(lines, "\n")
}

var (
	lastIptablesOK      bool
	lastIptablesCheck   string
	lastIptablesBackend string
	lastIptablesCleanup string
)

// verifyIptables：对当前 OUTPUT 链做一次顺序校验，并把结果记下来供诊断卡展示。
// 主用哪套 iptables 由 detectIptablesBackend 决定；其他套表里如果还有
// 本模块残留规则，也一并报出来（v1.0.4 的教训：只看一套表会漏）。
func verifyIptables() (bool, string) {
	active, backendSummary := detectIptablesBackend()
	lastIptablesBackend = active + "（" + backendSummary + "）"
	specs := readOutputChain(active)
	ok, detail := verifyChainOrder(specs, markEnabled())
	for _, ipt := range iptablesBinaries() {
		if ipt == active {
			continue
		}
		if chainHasModuleRules(ipt) {
			ok = false
			detail = "另一套 " + ipt + " 的 OUTPUT 链里还有本模块残留规则（两套 iptables 规则表不一致）\n" + detail
		}
	}
	lastIptablesOK = ok
	lastIptablesCheck = detail
	return ok, detail
}

// 生成并执行分流规则（v1.0.5：先探测哪套 iptables 真正持有规则，再清理重建）
// 全部 TCP 流量进 V2RAY 链，Xray 按当前模式分流；直连模式下 Xray 路由
// 全部指向 direct 出站（见 generateXrayConfigMode）。
//
// v1.0.3/v1.0.4 的教训（用户实测）：OUTPUT 链攒了约 30 条重复的 RETURN
// 规则，大部分 0 packets。根因有两个：
//  1. mark 规则的写法：-S 打印成 `--mark 0x1`，旧代码拿 `--mark 1` 精确
//     比对，清理永远认不出 mark 规则，校验还误报“缺少规则”；
//  2. v1.0.1 留下的应用 UID RETURN 规则根本不在清理名单里。
//
// 新做法：应用前先探测主用 iptables，再以 -S 扫描为准逐条删干净
// （上限 500 次，两套 iptables 工具都扫），应用后再校验顺序，
// 校验失败就直接报错、把带行号的链快照写进诊断。
func applyIptables() error {
	st := loadState()
	// 先探测哪套表真正持有规则，再清理——顺序不能反，清理完就探测不到了。
	active, _ := detectIptablesBackend()
	clearIptables()
	if !st.Enabled {
		return nil
	}
	ipt := active
	lines := []string{
		ipt + " -t nat -N V2RAY 2>/dev/null || " + ipt + " -t nat -F V2RAY",
		ipt + " -t nat -A V2RAY -d 127.0.0.0/8 -j RETURN",
		ipt + " -t nat -A V2RAY -d 10.0.0.0/8 -j RETURN",
		ipt + " -t nat -A V2RAY -d 172.16.0.0/12 -j RETURN",
		ipt + " -t nat -A V2RAY -d 192.168.0.0/16 -j RETURN",
		ipt + " -t nat -A V2RAY -d 169.254.0.0/16 -j RETURN",
		ipt + " -t nat -A V2RAY -p tcp -j REDIRECT --to-ports 12345",
		// 防环路的唯一防线（v1.0.5：SO_MARK 已默认关闭）：Xray/后端以 root
		// 运行，system/radio 的流量也不进代理，它们的出站直接放行，
		// 绝不会被重定向回 Xray。
		ipt + " -t nat -A OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN",
		ipt + " -t nat -A OUTPUT -p tcp -m owner --uid-owner 1000 -j RETURN",
		ipt + " -t nat -A OUTPUT -p tcp -m owner --uid-owner 1001 -j RETURN",
	}
	// SO_MARK 调试开关打开时才建 mark 放行规则（默认没有，见 State.UseMark）。
	if st.UseMark {
		lines = append(lines, ipt+" -t nat -A OUTPUT -p tcp -m mark --mark 1 -j RETURN")
	}
	lines = append(lines, ipt+" -t nat -A OUTPUT -p tcp -j V2RAY")
	script := filepath.Join(*dataDir, "iptables_apply.sh")
	if err := os.WriteFile(script, []byte("#!/system/bin/sh\n"+strings.Join(lines, "\n")+"\n"), 0755); err != nil {
		return err
	}
	out, err := exec.Command("sh", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables 应用失败: %v: %s", err, string(out))
	}
	// 应用完立即校验顺序：RETURN 必须在 -j V2RAY 之前、每条恰好一份。
	// 校验失败说明链里还有旧规则残留，直接报错，别让用户在环路里上不了网。
	if ok, detail := verifyIptables(); !ok {
		appendLog("iptables 顺序校验失败: " + detail)
		return fmt.Errorf("iptables 顺序校验失败（放行规则不在 -j V2RAY 之前或有重复）: %s", detail)
	}
	return nil
}

// clearIptables：彻底清理本模块的规则。以 -S 扫描为准，逐条删本模块规则
// 直到扫不到为止（上限 500 次，防死循环），两套 iptables 工具都扫；
// 不再依赖 -C 检查、不再有“只删 10 次”的上限。
// v1.0.5 修掉两个导致清理失效的 bug：mark 规则的 `--mark 0x1` 写法认不出、
// v1.0.1 的应用 UID RETURN 规则不在清理名单里（见 isLegacyRule）。
// 返回删掉的规则条数，写进日志和诊断卡。
func clearIptables() int {
	useMark := markEnabled()
	total := 0
	for _, ipt := range iptablesBinaries() {
		deleted := 0
		for iter := 0; iter < 500; iter++ {
			specs := readOutputChain(ipt)
			var target string
			for _, s := range specs {
				if isDeletableRule(s, useMark) {
					target = s
					break
				}
			}
			if target == "" {
				break
			}
			// 用 -S 打印的原始写法删（--mark 0x1 这种写法 -D 照样认），
			// 参数拆成字段传，不走 sh -c 拼接，避免引号问题。
			args := append([]string{"-t", "nat", "-D", "OUTPUT"}, strings.Fields(target)...)
			if err := exec.Command(ipt, args...).Run(); err != nil {
				// 删不动就停，避免同一条规则死循环 500 次。
				break
			}
			deleted++
		}
		_ = exec.Command(ipt, "-t", "nat", "-F", "V2RAY").Run()
		_ = exec.Command(ipt, "-t", "nat", "-X", "V2RAY").Run()
		if deleted > 0 {
			appendLog(fmt.Sprintf("iptables 清理：%s 删掉 %d 条本模块/残留规则", ipt, deleted))
		}
		total += deleted
	}
	lastIptablesCleanup = fmt.Sprintf("最近一次清理删掉 %d 条规则", total)
	return total
}

// 流量统计：V2RAY 链的字节/包计数（尽力而为，无 iptables 时返回 0）。
// 用探测到的主用 iptables（规则可能在 legacy 表里，只看 iptables 会读到空链）。
func chainTraffic() (bytes, packets int64) {
	ipt, _ := detectIptablesBackend()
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

// ---------- 流量累计（v1.0.11） ----------
//
// 流量来源和以前一样：V2RAY 链的 iptables 计数（chainTraffic），即走
// 透明代理的全部 TCP 流量。以前 /api/status 直接返回即时计数，链一重建
// （开关服务、重启 Xray、重启后端、手机重启）计数就归零，用户看到的
// 流量永远是从上次重建开始算的。
// v1.0.11 改成累计制，基线 + 累计，持久化到 traffic.json：
//   - 每次更新读当前计数，增量 = 当前值 - 上次基线，累加到累计值；
//   - 计数器归零/重建导致当前值小于基线时，增量按 0 算并重设基线
//     （累计值绝不会被扣回去，也不会出现负数）；
//   - 每月 1 号 0 点清零：存的月份（YYYY-MM）与当前月份不同时累计值
//     归零、月份更新为当前月；1 号 0 点时后端没运行，下次启动/更新
//     时看到月份变了同样清零；
//   - 写盘节流：最多每 30 秒写一次。崩溃/重启最多丢 30 秒的增量，
//     且因为基线也一起存盘，重启后按“当前值 - 存盘基线”补算，
//     不会重复计，也不会丢已存盘的部分。
//
// 后台每 30 秒跑一次，即使 Web 页面没打开也在累计。
type TrafficStat struct {
	TotalBytes    int64  `json:"totalBytes"`
	TotalPackets  int64  `json:"totalPackets"`
	BaselineBytes int64  `json:"baselineBytes"`
	BaselinePkts  int64  `json:"baselinePackets"`
	Month         string `json:"month"` // "2006-01"，跨月清零的依据
}

// chainTrafficFunc：流量计数的来源函数，生产上就是 chainTraffic；
// 测试时可替换成假计数，验证累计/归零/跨月逻辑。
var chainTrafficFunc = chainTraffic

var (
	trafficMu       sync.Mutex
	trafficCache    TrafficStat
	trafficLoaded   bool
	trafficLastSave time.Time
)

func trafficPath() string { return filepath.Join(*dataDir, "traffic.json") }

func loadTrafficLocked() TrafficStat {
	var ts TrafficStat
	if err := readJSON(trafficPath(), &ts); err != nil {
		return TrafficStat{Month: time.Now().Format("2006-01")}
	}
	if ts.Month == "" {
		ts.Month = time.Now().Format("2006-01")
	}
	return ts
}

func saveTrafficLocked() {
	_ = writeJSON(trafficPath(), trafficCache)
	trafficLastSave = time.Now()
}

// updateTraffic：读一次当前计数，折算成累计值并返回。
// 月份变了就清零（并立即写盘）；计数器归零就重设基线、增量记 0。
func updateTraffic() TrafficStat {
	trafficMu.Lock()
	defer trafficMu.Unlock()
	if !trafficLoaded {
		trafficCache = loadTrafficLocked()
		trafficLoaded = true
	}
	curBytes, curPkts := chainTrafficFunc()
	nowMonth := time.Now().Format("2006-01")
	if trafficCache.Month != nowMonth {
		trafficCache.TotalBytes = 0
		trafficCache.TotalPackets = 0
		trafficCache.Month = nowMonth
		trafficCache.BaselineBytes = curBytes
		trafficCache.BaselinePkts = curPkts
		saveTrafficLocked()
		return trafficCache
	}
	if curBytes < trafficCache.BaselineBytes || curPkts < trafficCache.BaselinePkts {
		// 计数器归零/重建（链被 flush、服务开关、手机重启）：增量记 0，
		// 基线重设为当前值，累计值不动。
		trafficCache.BaselineBytes = curBytes
		trafficCache.BaselinePkts = curPkts
	} else {
		trafficCache.TotalBytes += curBytes - trafficCache.BaselineBytes
		trafficCache.TotalPackets += curPkts - trafficCache.BaselinePkts
		trafficCache.BaselineBytes = curBytes
		trafficCache.BaselinePkts = curPkts
	}
	if time.Since(trafficLastSave) >= 30*time.Second {
		saveTrafficLocked()
	}
	return trafficCache
}

// trafficLoop：后台每 30 秒累计一次流量，Web 页面没打开也在累计。
func trafficLoop() {
	for {
		time.Sleep(30 * time.Second)
		updateTraffic()
	}
}

// ---------- 测速 ----------

var (
	markWorks     = true // SO_MARK 是否可用（启动时探测一次）
	markWorksOnce sync.Once
	markLastErr   string
	markLogAt     time.Time
)

// probeMark：启动时探测一次 SO_MARK 能不能设。Android 上 root 不一定有
// CAP_NET_ADMIN，设不上是正常情况，不代表节点有问题。
func probeMark() {
	markWorksOnce.Do(func() {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer l.Close()
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		if rc, err := c.(*net.TCPConn).SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 1); err != nil {
					markWorks = false
					markLastErr = err.Error()
				}
			})
		}
	})
}

func markLogErr(err error) {
	// 失败日志节流：最多每分钟记一次，避免把 xray.log 刷爆。
	if time.Since(markLogAt) < time.Minute {
		return
	}
	markLogAt = time.Now()
	appendLog("SO_MARK 设置失败（" + err.Error() + "），已回落到不打标直连；后端以 root 运行，UID 放行规则会保护拨测流量不被重定向")
}

// ---------- Android 系统 DNS（v1.0.4） ----------
//
// v1.0.3 仍全挂的根因：后端（Go）和 Xray 都用默认解析器，Go 的纯解析器
// 只读 /etc/resolv.conf，而 Android 上根本没有这个文件——DNS 服务器地址
// 存在系统属性里（net.dns1 / net.dns2），由 netd 管理。于是：
//   - 后端 tcpLatency 拨域名节点时解析失败，只剩一句“TCP 连接失败”；
//   - Xray 出站拨域名节点时同样解析失败，SOCKS 连接被 Xray 关闭，
//     测速里 TLS 握手读到对端关闭就只剩一个裸 EOF。
// v2rayNG 走 Android 原生解析，所以同样的节点在它那里完全正常。
// 修复：后端和 Xray 都改用从 getprop 读到的系统 DNS；读不到时才回落到
// 1.1.1.1 / 8.8.8.8，并把“用的是哪个解析器”记下来、展示在诊断卡里。

var (
	dnsServersOnce sync.Once
	dnsServers     []string
	dnsSource      string
)

// systemDNSServers：按优先级返回 DNS 服务器列表和来源说明。
//  1. Android 系统属性 getprop（net.dns1/net.dns2 及各网卡的 dns1/dns2）；
//  2. /etc/resolv.conf 的 nameserver（Linux/VM 上走这条）；
//  3. 实在都没有时才用内置备用 1.1.1.1 / 8.8.8.8。
func systemDNSServers() ([]string, string) {
	dnsServersOnce.Do(func() {
		seen := map[string]bool{}
		add := func(ip string) {
			ip = strings.TrimSpace(ip)
			if net.ParseIP(ip) == nil || seen[ip] {
				return
			}
			seen[ip] = true
			dnsServers = append(dnsServers, ip)
		}
		// 1. getprop：Android 的 DNS 就在这里。v1.0.5：后端由 service.sh
		// 启动，PATH 里未必有 /system/bin，之前只试 "getprop" 一个名字，
		// 找不到就直接回落到内置 DNS——用户截图里“未读取到系统 DNS”
		// 就是这么来的。现在把绝对路径也都试一遍，并把失败原因记进日志。
		getpropOK := false
		for _, gp := range []string{"getprop", "/system/bin/getprop", "/vendor/bin/getprop"} {
			out, err := exec.Command(gp).Output()
			if err != nil {
				continue
			}
			getpropOK = true
			re := regexp.MustCompile(`^\[([^\]]+)\]: \[([^\]]*)\]\s*$`)
			for _, line := range strings.Split(string(out), "\n") {
				m := re.FindStringSubmatch(strings.TrimSpace(line))
				if m == nil {
					continue
				}
				k := m[1]
				if k == "net.dns1" || k == "net.dns2" || k == "net.dns3" || k == "net.dns4" ||
					strings.HasSuffix(k, ".dns1") || strings.HasSuffix(k, ".dns2") {
					add(m[2])
				}
			}
			if len(dnsServers) > 0 {
				dnsSource = "系统 DNS（getprop net.dns*，经 " + gp + "）"
			}
			break
		}
		if !getpropOK {
			appendLog("诊断: getprop 不可用（PATH 和 /system/bin/getprop 都找不到），DNS 无法读取系统配置")
		}
		// 2. /etc/resolv.conf：Linux/VM 上走这条；Android 上一般没有这个文件。
		if len(dnsServers) == 0 {
			if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
				for _, line := range strings.Split(string(b), "\n") {
					f := strings.Fields(line)
					if len(f) >= 2 && f[0] == "nameserver" {
						add(f[1])
					}
				}
				if len(dnsServers) > 0 {
					dnsSource = "/etc/resolv.conf"
				}
			}
		}
		// 3. 内置备用：只有系统 DNS 完全找不到时才用，并明确告诉用户。
		if len(dnsServers) == 0 {
			dnsServers = []string{"1.1.1.1", "8.8.8.8"}
			dnsSource = "内置备用 1.1.1.1/8.8.8.8（未找到系统 DNS）"
		}
		if len(dnsServers) > 4 {
			dnsServers = dnsServers[:4]
		}
	})
	return dnsServers, dnsSource
}

// androidResolver：用系统 DNS 做解析的 Go 解析器。Android 上默认解析器
// 读 /etc/resolv.conf 会直接失败，凡是后端自己要解析域名的地方都必须走它。
func androidResolver() *net.Resolver {
	servers, _ := systemDNSServers()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, s := range servers {
				c, err := d.DialContext(ctx, "udp", net.JoinHostPort(s, "53"))
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("没有可用的 DNS 服务器")
			}
			return nil, lastErr
		},
	}
}

// resolveHost：解析一个主机名，返回 IP 列表、解析器说明和错误。
// 是 IP 的直接返回，不走 DNS；解析失败时错误里带上“用的是哪个 DNS”。
func resolveHost(host string) ([]string, string, error) {
	servers, source := systemDNSServers()
	desc := "DNS 服务器 " + strings.Join(servers, "/") + "（" + source + "）"
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, "IP 地址，无需解析", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := androidResolver().LookupHost(ctx, host)
	if err != nil {
		return nil, desc, err
	}
	if len(ips) == 0 {
		return nil, desc, fmt.Errorf("DNS 返回了空结果")
	}
	return ips, desc, nil
}

// markedDialContext：后端自身的出站连接（节点延迟拨测、订阅拉取）。
// v1.0.5：SO_MARK 默认不再设置——Android 上 mark=1 会命中策略路由，
// 拨号直接报 network is unreachable（用户 2026-12-06 实测），
// setsockopt 成功不等于路由正常。防环路只靠 iptables UID 0 放行规则
// （后端以 root 运行，它的出站流量本来就不会被重定向）。
// UseMark 是默认关的调试开关，只有手动打开时才恢复打标。
func markedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:  5 * time.Second,
		Resolver: androidResolver(), // v1.0.4：域名解析必须走系统 DNS，默认解析器在 Android 上读不到 DNS
		Control: func(network, address string, c syscall.RawConn) error {
			if !markEnabled() {
				return nil
			}
			_ = c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 1); err != nil {
					markWorks = false
					markLastErr = err.Error()
					markLogErr(err)
				}
			})
			return nil // 绝不因打标失败而取消拨号
		},
	}
	return d.DialContext(ctx, network, address)
}

// plainDialContext：不打标的直连拨号（SO_MARK 不可用时的备用路径）。
func plainDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second, Resolver: androidResolver()}
	return d.DialContext(ctx, network, address)
}

func tcpLatency(host string, port int) (int, error) {
	// v1.0.4：先解析域名再拨 IP。以前直接拨域名，Android 上 Go 默认解析器
	// 读不到 DNS，解析失败后只剩一句没头没尾的“TCP 连接失败”，用户和我们
	// 都看不出是 DNS 的问题。现在解析失败就明说“DNS 解析失败”，并带上
	// 用的是哪个 DNS；解析成功但连不上，才说 TCP 连接失败，并带上解析到的 IP。
	ips, desc, err := resolveHost(host)
	if err != nil {
		return 0, fmt.Errorf("DNS 解析失败（%s）: %w", desc, err)
	}
	best := -1
	var lastErr error
	for _, ip := range ips {
		start := time.Now()
		c, err := markedDialContext(context.Background(), "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			lastErr = err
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
		if len(ips) > 1 && best > 0 {
			break // 有一个 IP 通了就够了，不用把解析到的每个 IP 都拨一遍
		}
	}
	if best < 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("无可用连接")
		}
		return 0, fmt.Errorf("TCP 连接失败（已解析到 %s）: %w", strings.Join(ips, ","), lastErr)
	}
	return best, nil
}

// 最小 SOCKS5 客户端（纯标准库）：通过代理建立到目标的 TCP 连接。
// v1.0.4：每一步失败都带上步骤名。以前这里直接返回裸错误，Xray 在 vmess
// 拨不通时关闭连接，TLS 握手读到的就是一个裸 EOF，用户只看到“EOF”两个字，
// 根本不知道死在哪一步。
func socks5Dial(proxyAddr, host string, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 连接代理端口失败（%s）: %w", proxyAddr, err)
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 发送握手失败: %w", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 读取握手响应失败: %w", err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 握手被拒（响应 %d %d）", buf[0], buf[1])
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 发送连接请求失败（目标 %s:%d）: %w", host, port, err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 读取连接响应失败（目标 %s:%d，代理可能已关闭连接）: %w", host, port, err)
	}
	if hdr[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 连接被拒（目标 %s:%d，响应码 %d）", host, port, hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
			c.Close()
			return nil, fmt.Errorf("SOCKS5 读取连接响应地址失败: %w", err)
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			c.Close()
			return nil, fmt.Errorf("SOCKS5 读取连接响应地址失败: %w", err)
		}
		if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
			c.Close()
			return nil, fmt.Errorf("SOCKS5 读取连接响应地址失败: %w", err)
		}
	case 0x04:
		if _, err := io.ReadFull(c, make([]byte, 18)); err != nil {
			c.Close()
			return nil, fmt.Errorf("SOCKS5 读取连接响应地址失败: %w", err)
		}
	default:
		c.Close()
		return nil, fmt.Errorf("SOCKS5 连接响应地址类型未知（%d）", hdr[3])
	}
	return c, nil
}

// ---------- 测速 ----------

// lastSpeedStep：最近一次测速进行到的步骤（成功或失败），供 /api/diag 展示。
var (
	lastSpeedStep   string
	lastSpeedStepMu sync.Mutex
)

func setSpeedStep(s string) {
	lastSpeedStepMu.Lock()
	lastSpeedStep = s
	lastSpeedStepMu.Unlock()
}

func getSpeedStep() string {
	lastSpeedStepMu.Lock()
	defer lastSpeedStepMu.Unlock()
	return lastSpeedStep
}

// speedTarget：一个测速目标。bytes==0 表示只做连通性探测（读到响应头就够了）。
type speedTarget struct {
	host  string
	port  int
	path  string
	bytes int
}

var defaultSpeedTargets = []speedTarget{
	{host: "www.google.com", port: 443, path: "/generate_204", bytes: 0},
	{host: "speed.cloudflare.com", port: 443, path: "/__down?bytes=1048576", bytes: 1048576},
	{host: "www.google.com", port: 443, path: "/", bytes: 0},
}

// tlsGetViaProxy：经 SOCKS 代理向目标发一次 TLS GET，返回状态码、读到的字节数、耗时。
// 每一步失败都带上步骤名——v1.0.3 的裸 EOF 就是从这里漏出去的（socks5Dial、
// TLS 握手、HTTP 响应三处都可能返回裸 EOF，现在每处都标明了步骤）。
func tlsGetViaProxy(proxyAddr string, t speedTarget) (status int, total int, elapsed float64, err error) {
	setSpeedStep(fmt.Sprintf("SOCKS 连接（目标 %s:%d）", t.host, t.port))
	raw, err := socks5Dial(proxyAddr, t.host, t.port)
	if err != nil {
		return 0, 0, 0, err // socks5Dial 内部已经带了步骤名
	}
	defer raw.Close()
	setSpeedStep(fmt.Sprintf("TLS 握手（目标 %s）", t.host))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	tlsConn := tls.Client(raw, &tls.Config{ServerName: t.host})
	tlsConn.SetDeadline(time.Now().Add(12 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, 0, 0, fmt.Errorf("TLS 握手失败（目标 %s）: %w", t.host, err)
	}
	setSpeedStep(fmt.Sprintf("HTTP GET（目标 https://%s%s）", t.host, t.path))
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+t.host+t.path, nil)
	if err := req.Write(tlsConn); err != nil {
		return 0, 0, 0, fmt.Errorf("HTTP 请求发送失败（目标 %s）: %w", t.host, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("HTTP 响应读取失败（目标 %s）: %w", t.host, err)
	}
	defer resp.Body.Close()
	start := time.Now()
	if t.bytes > 0 {
		n, _ := io.CopyN(io.Discard, resp.Body, int64(t.bytes))
		total = int(n)
	} else {
		// 探活目标只要读到响应头就够了。
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp.StatusCode, total, time.Since(start).Seconds(), nil
}

// downloadSpeed：经指定 SOCKS 代理测速。返回（速度 KB/s，代理是否连通，错误）。
// 代理是否连通只看 SOCKS CONNECT 有没有成功：CONNECT 成功了，说明 vmess
// 整条链路是通的（Xray 会在出站 vmess 拨号失败时关闭 SOCKS 连接，CONNECT
// 拿不到成功响应）；之后测速站点挂了、TLS 握手被站点掐了，都不代表节点死了，
// 只能算“速度未知”，不能判 Failed。
func downloadSpeed(proxyAddr string, targets []speedTarget) (float64, bool, error) {
	if len(targets) == 0 {
		targets = defaultSpeedTargets
	}
	// 1. 探活：SOCKS CONNECT + TLS + GET generate_204。
	probe := targets[0]
	status, _, _, err := tlsGetViaProxy(proxyAddr, probe)
	if err != nil {
		if strings.Contains(err.Error(), "SOCKS5") {
			return 0, false, fmt.Errorf("代理 SOCKS 连接失败: %w", err)
		}
		return 0, true, fmt.Errorf("代理已连通，但连通性探测失败（目标 %s）: %w", probe.host, err)
	}
	_ = status
	setSpeedStep("代理已连通，开始下载测速")
	// 2. 下载测速：依次试各目标，拿到字节就按实测速度算。
	var errs []string
	for _, t := range targets[1:] {
		status, total, elapsed, err := tlsGetViaProxy(proxyAddr, t)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", t.host, err))
			continue
		}
		if status >= 400 {
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", t.host, status))
			continue
		}
		if total <= 0 || elapsed <= 0 {
			errs = append(errs, fmt.Sprintf("%s: 下载无数据", t.host))
			continue
		}
		setSpeedStep(fmt.Sprintf("下载测速完成（目标 %s，%d 字节）", t.host, total))
		return float64(total) / 1024.0 / elapsed, true, nil
	}
	return 0, true, fmt.Errorf("代理已连通，但下载测速失败: %s", strings.Join(errs, "；"))
}

// 用临时 Xray 进程 + SOCKS5 下载测速。返回（速度 KB/s，代理是否连通，错误）。
// v1.0.4 改动：
//   - 临时目录改到数据目录下（Android 上 /tmp 可能不存在或不可写）；
//   - 临时 Xray 的 stderr 写进日志文件，启动失败时把最后几行带回错误里，
//     不再静默丢弃；
//   - 测速目标改成先 google generate_204 探活、再 cloudflare 下载、
//     再 google 首页备用；下载失败不再直接判节点死刑，见 downloadSpeed。
func downloadViaNode(n *Node) (float64, bool, error) {
	setSpeedStep("创建测速临时目录")
	tmpDir, err := os.MkdirTemp(*dataDir, "speedtest-*")
	if err != nil {
		tmpDir, err = os.MkdirTemp("", "v2ray-speedtest-*")
		if err != nil {
			return 0, false, fmt.Errorf("创建测速临时目录失败: %w", err)
		}
	}
	defer os.RemoveAll(tmpDir)
	setSpeedStep("生成测速配置")
	// 测速配置固定走 auto 模式：测速就是要测“节点本身通不通、多快”。
	// 如果继承用户当前的直连模式，临时 Xray 会把流量全部直连，测到的
	// 是直连速度而不是节点速度；全局模式倒是没影响（本来就全走节点）。
	b, err := generateXrayConfigMode(n, "auto")
	if err != nil {
		return 0, false, fmt.Errorf("生成测速配置失败: %w", err)
	}
	// 临时配置：只留一个 SOCKS 入站，端口随机
	var cfg map[string]interface{}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return 0, false, fmt.Errorf("测速配置解析失败: %w", err)
	}
	socksPort := 13000 + int(time.Now().UnixNano()%1000)
	cfg["inbounds"] = []map[string]interface{}{
		{"tag": "socks", "port": socksPort, "listen": "127.0.0.1", "protocol": "socks",
			"settings": map[string]interface{}{"udp": false}},
	}
	cfg["log"] = map[string]interface{}{"loglevel": "warning"}
	cb, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, cb, 0644); err != nil {
		return 0, false, fmt.Errorf("写入测速配置文件失败: %w", err)
	}
	setSpeedStep("启动临时 Xray")
	logPath := filepath.Join(tmpDir, "xray-speedtest.log")
	logF, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0644)
	cmd := exec.Command(xrayBin(), "run", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join(*modDir, "bin"))
	if logF != nil {
		cmd.Stdout = logF
		cmd.Stderr = logF
		defer logF.Close()
	}
	if err := cmd.Start(); err != nil {
		return 0, false, fmt.Errorf("临时 Xray 启动失败: %w", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))
	setSpeedStep("等待临时 Xray 的 SOCKS 端口就绪")
	deadline := time.Now().Add(6 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			return 0, false, fmt.Errorf("临时 Xray 的 SOCKS 端口未就绪（6 秒内无响应）: %v；临时 Xray 日志尾部：%s", err, tailFile(logPath, 8))
		}
		time.Sleep(200 * time.Millisecond)
	}
	speed, proxyOK, err := downloadSpeed(proxyAddr, nil)
	if err != nil {
		return speed, proxyOK, err
	}
	setSpeedStep("测速完成")
	return speed, true, nil
}

// tailFile：读文件最后 n 行（测速日志、诊断用），文件不存在返回空提示。
func tailFile(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "（无日志）"
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

type SpeedResult struct {
	LatencyMs *int     `json:"latencyMs,omitempty"`
	SpeedKBps *float64 `json:"speedKBps,omitempty"`
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
}

func testNode(n *Node) SpeedResult {
	res := SpeedResult{}
	lat, err := tcpLatency(n.Address, n.Port)
	if err == nil {
		res.LatencyMs = &lat
		// 延迟太高（>3000ms）就不再浪费时间下文件
		if lat > 3000 {
			res.OK = true
			res.Error = "延迟过高，跳过下载测速"
			return res
		}
		kbps, _, derr := downloadViaNode(n)
		if derr != nil {
			res.OK = true // 延迟通，下载失败只降级不判死刑
			res.Error = "下载测速失败: " + derr.Error()
			return res
		}
		res.SpeedKBps = &kbps
		res.OK = true
		return res
	}
	// v1.0.2 的回归：直连 TCP 拨测一失败就直接判节点死刑。但直连拨测失败
	// 不等于节点不可用——DNS、直连端口被运营商过滤都可能让直连失败，
	// 而走代理的 vmess 连接本身是通的（v2rayNG 就是这么连的）。
	// v1.0.3：直连失败后改走代理实测（临时 Xray + SOCKS5 下载），下载通了
	// 就算节点可用；两个都失败才判不可用，并把真实错误原因存下来给 UI 展示。
	latErr := err
	kbps, proxyOK, derr := downloadViaNode(n)
	if derr == nil {
		res.OK = true
		res.SpeedKBps = &kbps
		res.Error = "直连延迟失败（" + latErr.Error() + "），但代理下载成功，节点可用"
		return res
	}
	if proxyOK {
		// v1.0.4：SOCKS 已连通，说明 vmess 整条链路是通的，只是测速站点/
		// 下载环节出了问题（比如目标站点被掐、TLS 握手 EOF）。节点本身可用，
		// 不能判死刑——否则 v2rayNG 能用的节点在这里全被标成不可用。
		res.OK = true
		if kbps > 0 {
			res.SpeedKBps = &kbps
		}
		res.Error = "直连失败（" + latErr.Error() + "），但代理已连通，节点可用；下载测速失败：" + derr.Error()
		return res
	}
	res.Error = "直连失败: " + latErr.Error() + "；代理下载也失败: " + derr.Error()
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
	// v1.0.11：流量改累计制。updateTraffic 返回持久化的累计值
	//（基线 + 累计，traffic.json），重启服务不清零，每月 1 号清零；
	//字段名不变，前端照常读 trafficBytes / trafficPackets。
	ts := updateTraffic()
	trafficBytes, trafficPkts := ts.TotalBytes, ts.TotalPackets
	latMs := 0
	if cur != nil && cur.LatencyMs != nil {
		latMs = *cur.LatencyMs
	}
	uptime := ""
	if xrayRunning() {
		uptime = time.Since(xrayStarted).Round(time.Second).String()
	}
	writeJSONResp(w, map[string]interface{}{
		"enabled": st.Enabled, "mode": st.Mode, "routing": st.Mode, "xrayRunning": xrayRunning(),
		"uptime": uptime, "xrayVersion": xrayVersion,
		"activeNode": cur, "selectedNode": cur, "selectedNodeId": st.ActiveNodeID,
		"noNode":    cur == nil,
		"latencyMs": latMs,
		"nodeCount": len(nodes), "trafficBytes": trafficBytes, "trafficPackets": trafficPkts,
		"lastFailover": st.LastFailover, "restarts": restarts,
		"mux": st.Mux, "useMark": st.UseMark,
		"geoip": hasGeoIP(),
	})
}

// apiMux：开关 vmess 出站多路复用。默认关闭（State.Mux 注释）；打开后立即
// 重启 Xray 生效。x-ui / 旧版 Xray 服务端未必支持 mux，v2rayNG 的默认
// mux 行为也和模块不同，开启后若连不上请关掉，先保证能连通再谈速度。
func apiMux(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !readBody(w, r, &req) {
		return
	}
	st := loadState()
	st.Mux = req.Enabled
	saveState(st)
	if xrayRunning() {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "mux": st.Mux})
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

// apiMode：v1.0.5 起三个模式：global（全局）/ auto（代理，默认）/ direct（直连）。
// 切换后立即重生成配置并重启 Xray 生效，模式持久化到 state.json，重启后保持。
//
//	global：除私有地址外全部 TCP 流量走节点；
//	auto：自定义域名规则优先，私有地址直连，geoip:cn 直连，其余走节点；
//	direct：全部流量直连，不走节点（路由全部指向 direct 出站）。
func apiMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !readBody(w, r, &req) {
		return
	}
	m := strings.ToLower(strings.TrimSpace(req.Mode))
	if m != "global" && m != "auto" && m != "direct" {
		writeJSONResp(w, map[string]interface{}{"ok": false, "error": "模式只能是 global / auto / direct"})
		return
	}
	st := loadState()
	st.Mode = m
	saveState(st)
	if xrayRunning() {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "mode": st.Mode})
}

// apiMark：SO_MARK 调试开关。默认关闭（State.UseMark 注释）；打开后重生成
// 配置并重启 Xray 生效，同时 iptables 会补一条 mark 放行规则。
// Android 上 mark=1 会命中策略路由导致 network is unreachable，
// 平时不要打开，只在排查时用。
func apiMark(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !readBody(w, r, &req) {
		return
	}
	st := loadState()
	st.UseMark = req.Enabled
	saveState(st)
	if xrayRunning() {
		if err := startXray(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if err := applyIptables(); err != nil {
			writeJSONResp(w, map[string]interface{}{"ok": true, "warning": err.Error()})
			return
		}
	}
	writeJSONResp(w, map[string]interface{}{"ok": true, "useMark": st.UseMark})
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
	writeJSONResp(w, map[string]interface{}{"ok": true, "activeNodeId": req.ID, "selectedNodeId": req.ID, "selectedNode": func() *Node {
		sel := findNode(nodes, req.ID)
		return sel
	}()})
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
	n.LastError = res.Error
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
			n.LastError = res.Error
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
				n.LastError = res.Error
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
	writeJSONResp(w, map[string]interface{}{"ok": true, "node": func() Node {
		return best
	}(), "score": scoreOf(best)})
}

// apiRules：自定义域名规则的增删改查。
//
//	GET    /api/rules              列出全部规则
//	POST   /api/rules {domain, action}  添加；同一域名已存在时改为更新它的动作
//	DELETE /api/rules?id=xxx      删除
//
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
	probeMark() // 启动时探测一次 SO_MARK 是否可用（失败只记日志，不影响服务）
	if !markWorks {
		appendLog("诊断: SO_MARK 设置失败（" + markLastErr + "），已回落到 UID 放行 + 不打标拨测，属正常情况")
	}
	// v1.0.4：启动时把 DNS 来源记进日志——Android 上默认解析器读不到
	// /etc/resolv.conf，后端和 Xray 都改走系统 DNS（getprop net.dns*）。
	servers, dnsSource := systemDNSServers()
	appendLog("诊断: DNS 服务器 " + strings.Join(servers, "/") + "（" + dnsSource + "）")
	// v1.0.4：启动时校验一次 iptables 顺序。旧版本攒下的重复规则 / 排错的
	// -j V2RAY 会在下一次 applyIptables 时被清干净，这里先记一笔，方便
	// 用户在诊断卡里确认“升级前链里到底是什么样子”。
	if ok, detail := verifyIptables(); !ok {
		appendLog("诊断: 启动时 iptables 顺序校验未通过（下次开启服务时自动清理重建）: " + detail)
	}
	// v1.0.5：启动时把当前模式和 SO_MARK 开关记进日志；state 里的 mux
	// 开关和磁盘上 config.json 里的实际值不一致时记一笔（开关没生效 /
	// state 旧残留都能在这里看到，诊断卡也会同时显示两边的值）。
	st0 := loadState()
	markState := "关闭"
	if st0.UseMark {
		markState = "开启（调试）"
	}
	appendLog("诊断: 代理模式 " + st0.Mode + "（global 全局 / auto 代理 / direct 直连），SO_MARK 调试开关 " + markState)
	if cfgB, err := os.ReadFile(filepath.Join(*dataDir, "config.json")); err == nil {
		inCfg := strings.Contains(string(cfgB), "\"mux\"")
		if inCfg != st0.Mux {
			cfgMux := "无 mux"
			if inCfg {
				cfgMux = "有 mux"
			}
			appendLog(fmt.Sprintf("诊断: mux 开关与配置文件不一致（state=%v，config.json 里%s），下次重启 Xray 时以开关为准重建配置", st0.Mux, cfgMux))
		}
	}
	// v1.0.2 迁移：分应用已取消，删掉旧版残留的分应用数据（节点/状态不受影响）
	_ = os.Remove(filepath.Join(*dataDir, "apps.json"))
	_ = os.Remove(filepath.Join(*dataDir, "apps_cache.json"))
	_ = os.Remove(filepath.Join(*dataDir, "apps_uids.txt"))
	_ = os.RemoveAll(filepath.Join(*dataDir, "icons"))

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", apiStatus)
	mux.HandleFunc("/api/toggle", apiToggle)
	mux.HandleFunc("/api/mode", apiMode)
	mux.HandleFunc("/api/mark", apiMark)
	mux.HandleFunc("/api/mux", apiMux)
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
	mux.HandleFunc("/api/diag", apiDiag)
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
	go trafficLoop() // v1.0.11：后台每 30 秒累计一次流量，页面没打开也在累计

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
