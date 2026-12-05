package main

// v1.0.5 新增测试：SO_MARK 默认关闭、三模式路由、探活假阳性回归、
// iptables 归一化比对与残留清理。

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeMode(t *testing.T) {
	cases := map[string]string{
		"": "auto", "auto": "auto", "AUTO": "auto", " global ": "global",
		"direct": "direct", "Direct": "direct", "perapp": "auto", "xxx": "auto",
	}
	for in, want := range cases {
		if got := normalizeMode(in); got != want {
			t.Errorf("normalizeMode(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestCanonRule(t *testing.T) {
	if got := canonRule("-p tcp -m mark --mark 0x1 -j RETURN"); got != "-p tcp -m mark --mark 1 -j RETURN" {
		t.Errorf("0x1 应归一化成 1，得到 %q", got)
	}
	if got := canonRule("-p tcp -m mark --mark 1 -j RETURN"); got != "-p tcp -m mark --mark 1 -j RETURN" {
		t.Errorf("十进制写法不应变，得到 %q", got)
	}
	if got := canonRule("-p tcp -m owner --uid-owner 0 -j RETURN"); got != "-p tcp -m owner --uid-owner 0 -j RETURN" {
		t.Errorf("UID 规则不应变，得到 %q", got)
	}
}

func TestLegacyRules(t *testing.T) {
	if !isLegacyRule("-p tcp -m mark --mark 0x1 -j RETURN") {
		t.Error("0x1 写法的 mark 规则应被识别为残留")
	}
	if !isLegacyRule("-p tcp -m mark --mark 1 -j RETURN") {
		t.Error("十进制写法的 mark 规则也应被识别为残留")
	}
	if !isLegacyRule("-p tcp -m owner --uid-owner 10373 -j RETURN") {
		t.Error("应用 UID 规则应被识别为残留")
	}
	if isLegacyRule("-p tcp -m owner --uid-owner 0 -j RETURN") {
		t.Error("UID 0 不是残留")
	}
	if isLegacyRule("-p tcp -m owner --uid-owner 1000 -j RETURN") {
		t.Error("UID 1000 不是残留")
	}
	if !isDeletableRule("-p tcp -m owner --uid-owner 1000 -j RETURN", false) {
		t.Error("应有规则在清理时应被删（重建前清干净）")
	}
}

// 用户 2026-12-06 截图里的链：约 30 条重复应用 UID 规则 + 3 条 mark
// 规则（0x1 写法）+ UID 0/1000/1001 + -j V2RAY。必须校验失败，
// 并且指出残留旧规则（v1.0.4 的校验器对这条链误报的是“缺少 mark 规则”）。
func TestVerifyChainOrderUserScreenshot(t *testing.T) {
	var chain []string
	for i := 0; i < 5; i++ {
		for _, uid := range []string{"10423", "10373", "10386", "10375", "10392", "10396"} {
			chain = append(chain, "-p tcp -m owner --uid-owner "+uid+" -j RETURN")
		}
	}
	chain = append(chain,
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
		"-p tcp -j V2RAY",
	)
	if ok, detail := verifyChainOrder(chain, false); ok {
		t.Fatal("截图里的链应校验失败")
	} else if !strings.Contains(detail, "残留") {
		t.Fatalf("应指出残留旧规则，得到：%s", detail)
	} else if strings.Contains(detail, "缺少规则") {
		t.Fatalf("不应再误报缺少规则，得到：%s", detail)
	}
}

// v1.0.5 默认：生成的配置里不能有 sockopt.mark；UseMark 调试开关打开时才有。
func TestGenerateConfigMarkDefaultOff(t *testing.T) {
	orig := *dataDir
	tmp := t.TempDir()
	*dataDir = tmp
	t.Cleanup(func() { *dataDir = orig })
	n := &Node{Address: "203.0.113.10", Port: 45037, UUID: "11111111-1111-1111-1111-111111111111", AlterID: 0, Security: "auto", Network: "tcp"}
	m := genConfigMap(t, n)
	ss := streamSettings(m)["sockopt"].(map[string]interface{})
	if _, hasMark := ss["mark"]; hasMark {
		t.Fatalf("默认不应设置 sockopt.mark，得到 %v", ss["mark"])
	}
}

func TestGenerateConfigMarkOn(t *testing.T) {
	orig := *dataDir
	tmp := t.TempDir()
	*dataDir = tmp
	t.Cleanup(func() { *dataDir = orig })
	if err := os.WriteFile(filepath.Join(tmp, "state.json"), []byte(`{"enabled":false,"useMark":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	n := &Node{Address: "203.0.113.10", Port: 45037, UUID: "11111111-1111-1111-1111-111111111111", AlterID: 0, Security: "auto", Network: "tcp"}
	m := genConfigMap(t, n)
	ss := streamSettings(m)["sockopt"].(map[string]interface{})
	if ss["mark"] != float64(1) {
		t.Fatalf("useMark=true 时 sockopt.mark 应为 1，得到 %v", ss["mark"])
	}
}

// 三种模式的路由规则必须符合定义。
func TestGenerateConfigModes(t *testing.T) {
	orig := *dataDir
	tmp := t.TempDir()
	*dataDir = tmp
	t.Cleanup(func() { *dataDir = orig })
	// 自定义域名规则各一条 direct / proxy，auto 模式下应排在最前面。
	if err := os.WriteFile(filepath.Join(tmp, "rules.json"), []byte(`[{"id":"1","domain":"example.com","action":"direct"},{"id":"2","domain":"*.proxy.test","action":"proxy"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	n := &Node{Address: "203.0.113.10", Port: 45037, UUID: "11111111-1111-1111-1111-111111111111", AlterID: 0, Security: "auto", Network: "tcp"}
	rulesOf := func(m map[string]interface{}) []map[string]interface{} {
		routing := m["routing"].(map[string]interface{})
		raw := routing["rules"].([]interface{})
		var out []map[string]interface{}
		for _, r := range raw {
			out = append(out, r.(map[string]interface{}))
		}
		return out
	}
	firstOutbound := func(m map[string]interface{}) string {
		obs := m["outbounds"].([]interface{})
		return obs[0].(map[string]interface{})["tag"].(string)
	}
	tagsOf := func(rules []map[string]interface{}) []string {
		var tags []string
		for _, r := range rules {
			tags = append(tags, r["outboundTag"].(string))
		}
		return tags
	}

	// auto（代理，默认）：自定义域名规则优先（direct、proxy 各一），
	// 再是私有地址直连、国内 IP 直连；默认出站是 proxy。
	b, err := generateXrayConfigMode(n, "auto")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	autoRules := rulesOf(m)
	if len(autoRules) != 4 {
		t.Fatalf("auto 模式应有 4 条路由规则，得到 %d 条", len(autoRules))
	}
	if got := tagsOf(autoRules); strings.Join(got, ",") != "direct,proxy,direct,direct" {
		t.Fatalf("auto 模式规则指向应为 direct,proxy,direct,direct，得到 %v", got)
	}
	if _, hasDomain := autoRules[0]["domain"]; !hasDomain {
		t.Fatal("auto 模式第一条规则应是自定义域名规则")
	}
	if firstOutbound(m) != "proxy" {
		t.Fatalf("auto 模式默认出站应为 proxy，得到 %s", firstOutbound(m))
	}

	// global（全局）：只有私有地址直连一条规则，自定义域名规则不生效，
	// 其余全部走节点（默认出站 proxy）。
	b, err = generateXrayConfigMode(n, "global")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	globalRules := rulesOf(m)
	if len(globalRules) != 1 {
		t.Fatalf("global 模式应只有 1 条路由规则（私有地址直连），得到 %d 条", len(globalRules))
	}
	if globalRules[0]["outboundTag"] != "direct" {
		t.Fatal("global 模式唯一的规则应指向 direct")
	}
	if _, hasDomain := globalRules[0]["domain"]; hasDomain {
		t.Fatal("global 模式下自定义域名规则不应出现在路由里")
	}
	if firstOutbound(m) != "proxy" {
		t.Fatalf("global 模式默认出站应为 proxy，得到 %s", firstOutbound(m))
	}

	// direct（直连）：全部规则指向 direct，且 direct 出站排第一当默认出站。
	b, err = generateXrayConfigMode(n, "direct")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	directRules := rulesOf(m)
	if len(directRules) == 0 {
		t.Fatal("direct 模式应至少有一条路由规则")
	}
	for i, r := range directRules {
		if r["outboundTag"] != "direct" {
			t.Fatalf("direct 模式第 %d 条规则应指向 direct，得到 %v", i, r["outboundTag"])
		}
	}
	if firstOutbound(m) != "direct" {
		t.Fatalf("direct 模式默认出站应为 direct，得到 %s", firstOutbound(m))
	}

	// 非法模式值回落到 auto。
	b, err = generateXrayConfigMode(n, "whatever")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if len(rulesOf(m)) != 4 {
		t.Fatal("非法模式值应回落到 auto（4 条规则）")
	}
}

// fakeSocksTLSServer：假 SOCKS5 服务器，CONNECT 成功后在该连接上完成一次
// 真实 TLS 握手（自签名证书），模拟“代理链路真的通了”。
func fakeSocksTLSServer(t *testing.T) string {
	t.Helper()
	cert := selfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				switch hdr[3] {
				case 0x01:
					if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
						return
					}
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(c, l); err != nil {
						return
					}
					if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(c, make([]byte, 18)); err != nil {
						return
					}
				}
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				_ = tc.Handshake()
				// 握手完就关，探活只要握手成功。
			}(c)
		}
	}()
	return ln.Addr().String()
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// v1.0.5 探活假阳性回归：SOCKS CONNECT 成功、随后 TLS 握手 EOF 时，
// 探活必须判失败并指明死在 TLS 握手——只看 SOCKS CONNECT 的旧探活
// 在这种情况下会报“通过”（用户 2026-12-06 实测）。
func TestProbeViaSocksFalsePositive(t *testing.T) {
	proxy := fakeSocksServer(t, "connect-ok-then-eof")
	ok, msg := probeViaSocks(proxy, "1.1.1.1", 443, "one.one.one.one")
	if ok {
		t.Fatal("SOCKS 通但 TLS 握手 EOF 时探活应判失败")
	}
	if !strings.Contains(msg, "TLS 握手") {
		t.Fatalf("错误应指明死在 TLS 握手，得到：%s", msg)
	}
}

func TestProbeViaSocksTLSOK(t *testing.T) {
	proxy := fakeSocksTLSServer(t)
	ok, msg := probeViaSocks(proxy, "1.1.1.1", 443, "one.one.one.one")
	if !ok {
		t.Fatalf("SOCKS 通且 TLS 握手成功时探活应判通过，得到：%s", msg)
	}
}

// fakeIptablesPy：模拟真机 iptables 的最小实现，专用于测试清理/重建逻辑。
// 关键行为和真机一致：-A 时 --mark N 会被 -S 打印成十六进制 --mark 0xN，
// -D 按 -S 打印的写法匹配；iptables 和 iptables-legacy 是两套独立规则表
// （按 argv[0] 的名字用不同的状态文件）。
const fakeIptablesPy = `#!/usr/bin/env python3
import sys, os, json

def state_path():
    d = os.environ.get("FAKE_IPT_STATE_DIR", "/tmp")
    name = os.path.basename(sys.argv[0])
    return os.path.join(d, "fake-ipt-%s.json" % name)

def load():
    try:
        with open(state_path()) as f:
            return json.load(f)
    except Exception:
        return {"chains": {"OUTPUT": [], "V2RAY": None}}

def save(st):
    with open(state_path(), "w") as f:
        json.dump(st, f)

def norm(spec):
    toks = spec.split()
    out = []
    i = 0
    while i < len(toks):
        out.append(toks[i])
        if toks[i] == "--mark" and i + 1 < len(toks):
            try:
                out.append("0x%x" % int(toks[i + 1], 0))
            except ValueError:
                out.append(toks[i + 1])
            i += 2
        else:
            i += 1
    return " ".join(out)

def main():
    args = sys.argv[1:]
    if len(args) < 3 or args[0] != "-t" or args[1] != "nat":
        print("fake iptables: unsupported args", file=sys.stderr)
        return 2
    op, rest = args[2], args[3:]
    st = load()
    chains = st["chains"]
    if op == "-S":
        chain = rest[0]
        print("-P %s ACCEPT" % chain)
        for r in chains.get(chain) or []:
            print("-A %s %s" % (chain, r))
        return 0
    if op == "-A":
        chain, spec = rest[0], " ".join(rest[1:])
        if chains.get(chain) is None:
            print("No chain/target/match by that name.", file=sys.stderr)
            return 1
        chains[chain].append(norm(spec))
        save(st)
        return 0
    if op == "-D":
        chain, spec = rest[0], " ".join(rest[1:])
        rules = chains.get(chain)
        if not rules:
            return 1
        target = norm(spec)
        for i, r in enumerate(rules):
            if r == target:
                del rules[i]
                save(st)
                return 0
        return 1
    if op == "-N":
        chain = rest[0]
        if chains.get(chain) is not None:
            return 1
        chains[chain] = []
        save(st)
        return 0
    if op == "-F":
        chain = rest[0]
        if chains.get(chain) is None:
            return 1
        chains[chain] = []
        save(st)
        return 0
    if op == "-X":
        chain = rest[0]
        if chains.get(chain) is None or chains[chain]:
            return 1
        chains[chain] = None
        save(st)
        return 0
    if op == "-L":
        chain = rest[0]
        print("Chain %s (policy ACCEPT 0 packets, 0 bytes)" % chain)
        print("num   pkts bytes target     prot opt in     out     source               destination")
        for i, r in enumerate(chains.get(chain) or [], 1):
            toks = r.split()
            tgt = toks[toks.index("-j") + 1] if "-j" in toks else "RETURN"
            print("%d %5d %5d %-10s tcp  --  *      *       0.0.0.0/0            0.0.0.0/0" % (i, 0, 0, tgt))
        return 0
    print("fake iptables: unsupported op %s" % op, file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main())
`

func setupFakeIptables(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"iptables", "iptables-legacy"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(fakeIptablesPy), 0755); err != nil {
			t.Fatal(err)
		}
	}
	stateDir := t.TempDir()
	oldPath, oldState := os.Getenv("PATH"), os.Getenv("FAKE_IPT_STATE_DIR")
	os.Setenv("PATH", dir+":"+oldPath)
	os.Setenv("FAKE_IPT_STATE_DIR", stateDir)
	t.Cleanup(func() {
		os.Setenv("PATH", oldPath)
		os.Setenv("FAKE_IPT_STATE_DIR", oldState)
	})
}

func seedFakeChain(t *testing.T, bin string, rules []string) {
	t.Helper()
	for _, r := range rules {
		args := append([]string{"-t", "nat", "-A", "OUTPUT"}, strings.Fields(r)...)
		cmd := exec.Command(bin, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("seed %s %s 失败: %v %s", bin, r, err, out)
		}
	}
}

// v1.0.5 核心回归：用假 iptables 复现用户截图里的链（约 30 条重复应用 UID
// 规则 + 3 条 --mark 0x1 + UID 0/1000/1001 + -j V2RAY），再在另一套表
// （iptables-legacy）里放几条残留，验证清理能删干净、重建后恰好 4 条
// 规则且校验通过、重复应用幂等。
func TestClearAndApplyWithFakeIptables(t *testing.T) {
	setupFakeIptables(t)
	origData := *dataDir
	tmp := t.TempDir()
	*dataDir = tmp
	t.Cleanup(func() { *dataDir = origData })
	if err := os.WriteFile(filepath.Join(tmp, "state.json"), []byte(`{"enabled":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	// 种子：nft 表 = 用户截图的链；legacy 表 = 几条残留。
	var shot []string
	for i := 0; i < 5; i++ {
		for _, uid := range []string{"10423", "10373", "10386", "10375", "10392", "10396"} {
			shot = append(shot, "-p tcp -m owner --uid-owner "+uid+" -j RETURN")
		}
	}
	shot = append(shot,
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
		"-p tcp -j V2RAY",
	)
	seedFakeChain(t, "iptables", shot)
	seedFakeChain(t, "iptables-legacy", []string{
		"-p tcp -m owner --uid-owner 10373 -j RETURN",
		"-p tcp -m owner --uid-owner 10373 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
	})
	// 1. 清理必须删干净两套表。
	n := clearIptables()
	if n < len(shot)+3 {
		t.Fatalf("清理应删掉 %d 条规则，实际删了 %d 条", len(shot)+3, n)
	}
	for _, ipt := range []string{"iptables", "iptables-legacy"} {
		for _, s := range readOutputChain(ipt) {
			if isDeletableRule(s, false) {
				t.Fatalf("清理后 %s 链里还有残留规则: %s", ipt, s)
			}
		}
	}
	// 2. 重建：成功，校验通过，nft 表里恰好 4 条规则。
	if err := applyIptables(); err != nil {
		t.Fatalf("applyIptables 失败: %v", err)
	}
	if ok, detail := verifyIptables(); !ok {
		t.Fatalf("重建后校验应通过，得到：%s", detail)
	}
	got := readOutputChain("iptables")
	want := expectedOutputRules(false)
	if len(got) != len(want) {
		t.Fatalf("重建后链里应恰好 %d 条规则，得到 %d 条：%v", len(want), len(got), got)
	}
	for i, r := range want {
		if canonRule(got[i]) != r {
			t.Fatalf("第 %d 条规则应为 %q，得到 %q", i+1, r, got[i])
		}
	}
	if got := readOutputChain("iptables-legacy"); len(got) != 0 {
		t.Fatalf("legacy 表应为空，得到 %v", got)
	}
	// 3. 再应用一次：幂等，仍是 4 条。
	if err := applyIptables(); err != nil {
		t.Fatalf("第二次 applyIptables 失败: %v", err)
	}
	if got := readOutputChain("iptables"); len(got) != len(want) {
		t.Fatalf("重复应用后链里应仍是 %d 条规则，得到 %d 条：%v", len(want), len(got), got)
	}
	if ok, _ := verifyIptables(); !ok {
		t.Fatal("重复应用后校验应仍通过")
	}
}
