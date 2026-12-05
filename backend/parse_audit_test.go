package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mkLink(t *testing.T, raw string) string {
	t.Helper()
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(raw))
}

// genConfigMap：给节点生成配置并解析成 map，方便断言字段。
func genConfigMap(t *testing.T, n *Node) map[string]interface{} {
	t.Helper()
	b, err := generateXrayConfig(n)
	if err != nil {
		t.Fatalf("genconfig failed: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("config not valid JSON: %v", err)
	}
	return m
}

func outbound(m map[string]interface{}) map[string]interface{} {
	obs := m["outbounds"].([]interface{})
	return obs[0].(map[string]interface{})
}

func streamSettings(m map[string]interface{}) map[string]interface{} {
	return outbound(m)["streamSettings"].(map[string]interface{})
}

func TestParseRealWorld(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		// A: numeric port/aid, tls boolean — common from many subscription generators
		{"numeric-port-aid-tls-bool", `{"v":"2","ps":"HK-01","add":"hk01.example.com","port":443,"id":"11111111-2222-3333-4444-555566667777","aid":0,"scy":"auto","net":"ws","type":"none","host":"hk01.example.com","path":"/abc","tls":true,"sni":"hk01.example.com"}`},
		// B: classic string fields, ws+tls
		{"string-fields-ws-tls", `{"v":"2","ps":"JP-01","add":"jp01.example.com","port":"443","id":"11111111-2222-3333-4444-555566667777","aid":"0","scy":"auto","net":"ws","type":"none","host":"jp01.example.com","path":"/ws","tls":"tls","sni":"jp01.example.com","alpn":"h2,http/1.1"}`},
		// C: tcp + http header
		{"tcp-http", `{"v":"2","ps":"US-01","add":"1.2.3.4","port":"80","id":"11111111-2222-3333-4444-555566667777","aid":"0","scy":"auto","net":"tcp","type":"http","host":"us01.example.com","path":"/","tls":""}`},
		// D: grpc
		{"grpc", `{"v":"2","ps":"SG-01","add":"sg01.example.com","port":"443","id":"11111111-2222-3333-4444-555566667777","aid":0,"scy":"auto","net":"grpc","type":"gun","host":"","path":"myservice","tls":"tls","sni":"sg01.example.com"}`},
		// E: plain tcp, no tls, numeric port
		{"tcp-plain", `{"v":"2","ps":"TW-01","add":"5.6.7.8","port":10000,"id":"11111111-2222-3333-4444-555566667777","aid":0,"scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":false}`},
		// F: kcp
		{"kcp", `{"v":"2","ps":"KR-01","add":"9.9.9.9","port":"4000","id":"11111111-2222-3333-4444-555566667777","aid":"0","scy":"auto","net":"kcp","type":"none","host":"","path":"","tls":""}`},
		// G: tls as empty string + missing optional fields
		{"minimal", `{"ps":"MIN","add":"127.0.0.1","port":"10000","id":"11111111-2222-3333-4444-555566667777","aid":"0","net":"tcp","tls":""}`},
	}
	for _, tc := range cases {
		n, err := parseVmess(mkLink(t, tc.json))
		if err != nil {
			t.Errorf("%s: parse FAILED: %v", tc.name, err)
			continue
		}
		t.Logf("%s: OK name=%s addr=%s port=%d tls=%v net=%s type=%q grpcSvc=%q", tc.name, n.Name, n.Address, n.Port, n.TLS, n.Network, n.HeaderType, n.GrpcSvc)
		genConfigMap(t, n)
	}
}

// v1.0.2 回归点：grpc 必须带 grpcSettings.serviceName，tcp+http 必须带
// tcpSettings，ws 必须带 host，出站级 sockopt 必须不存在（Xray 会静默丢弃）。
func TestConfigDetails(t *testing.T) {
	grpc, _ := parseVmess(mkLink(t, `{"ps":"SG","add":"sg01.example.com","port":443,"id":"11111111-2222-3333-4444-555566667777","aid":0,"net":"grpc","path":"myservice","tls":"tls","sni":"sg01.example.com"}`))
	m := genConfigMap(t, grpc)
	gs, ok := streamSettings(m)["grpcSettings"].(map[string]interface{})
	if !ok {
		t.Fatal("grpc: missing grpcSettings")
	}
	if gs["serviceName"] != "myservice" {
		t.Errorf("grpc: serviceName=%v, want myservice", gs["serviceName"])
	}

	tcpHTTP, _ := parseVmess(mkLink(t, `{"ps":"US","add":"1.2.3.4","port":80,"id":"11111111-2222-3333-4444-555566667777","aid":0,"net":"tcp","type":"http","host":"us01.example.com","path":"/"}`))
	m = genConfigMap(t, tcpHTTP)
	ts, ok := streamSettings(m)["tcpSettings"].(map[string]interface{})
	if !ok {
		t.Fatal("tcp-http: missing tcpSettings")
	}
	hdr := ts["header"].(map[string]interface{})
	if hdr["type"] != "http" {
		t.Errorf("tcp-http: header type=%v, want http", hdr["type"])
	}

	ws, _ := parseVmess(mkLink(t, `{"ps":"JP","add":"jp01.example.com","port":"443","id":"11111111-2222-3333-4444-555566667777","aid":"0","net":"ws","host":"jp01.example.com","path":"/ws","tls":"tls"}`))
	m = genConfigMap(t, ws)
	wsSet := streamSettings(m)["wsSettings"].(map[string]interface{})
	if wsSet["host"] != "jp01.example.com" {
		t.Errorf("ws: host=%v, want jp01.example.com", wsSet["host"])
	}
	if _, bad := outbound(m)["sockopt"]; bad {
		t.Error("outbound must not carry top-level sockopt (Xray silently drops it)")
	}
	obs := m["outbounds"].([]interface{})
	if _, bad := obs[1].(map[string]interface{})["sockopt"]; bad {
		t.Error("direct outbound must not carry top-level sockopt")
	}
	// v1.0.5：SO_MARK 默认关闭——streamSettings.sockopt 里不能再有 mark，
	// 否则 Android 策略路由会让出站拨号报 network is unreachable。
	ss := streamSettings(m)["sockopt"].(map[string]interface{})
	if _, hasMark := ss["mark"]; hasMark {
		t.Errorf("默认不应设置 sockopt.mark，得到 %v", ss["mark"])
	}
	if ss["tcpKeepAliveIdle"] == nil {
		t.Error("sockopt.tcpKeepAliveIdle 不应丢失")
	}
}

// markedDialContext：打标成功时能正常拨号；关键是 Control 绝不返回错误，
// 即使 SO_MARK 设不上也不会取消拨号（v1.0.2 回归点）。
func TestMarkedDialSucceeds(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no listener: " + err.Error())
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := markedDialContext(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("markedDialContext failed on loopback: %v", err)
	}
	c.Close()
	if !strings.Contains(l.Addr().String(), "127.0.0.1") {
		t.Fatal("unexpected listener")
	}
}

// testNode：直连失败 + 代理下载失败时才判 Failed，且错误原因要真实、具体。
func TestTestNodeBothFail(t *testing.T) {
	n := &Node{ID: "x", Name: "BAD", Address: "127.0.0.1", Port: 1, UUID: "11111111-2222-3333-4444-555566667777", Network: "tcp"}
	res := testNode(n)
	if res.OK {
		t.Fatal("expected failure for unreachable node")
	}
	if res.Error == "" || !strings.Contains(res.Error, "直连失败") || !strings.Contains(res.Error, "代理下载") {
		t.Errorf("error should name both failures, got: %q", res.Error)
	}
}

// ---------- v1.0.4 ----------

// fakeSocksServer：一个最小的假 SOCKS5 服务器。
// mode "close-on-connect"：握手后读掉 CONNECT 请求头就直接关闭，
// 模拟 Xray 在 vmess 没连通时关闭 SOCKS 连接（CONNECT 拿不到响应）。
// mode "connect-ok-then-eof"：正常回 CONNECT 成功，然后立即关闭连接，
// 模拟 SOCKS 已连通、但之后 TLS 握手读到 EOF（用户 v1.0.3 报的裸 EOF）。
func fakeSocksServer(t *testing.T, mode string) string {
	t.Helper()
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
				if mode == "close-on-connect" {
					return
				}
				// CONNECT 成功响应，然后关闭。
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				// v1.0.5：先把客户端发来的 ClientHello 读掉再关，否则内核会
				// 因为接收缓冲区里还有未读数据而发 RST，客户端读到的是
				// "connection reset by peer" 而不是 EOF，测试会偶发失败。
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = c.Read(make([]byte, 4096))
			}(c)
		}
	}()
	return ln.Addr().String()
}

// v1.0.3 的裸 EOF：SOCKS 已连通、TLS 握手读到 EOF 时，错误必须指明
// 是哪一步、保留 EOF，且不能判代理不通（节点本身没死）。
func TestDownloadSpeedEOFNamesStep(t *testing.T) {
	proxy := fakeSocksServer(t, "connect-ok-then-eof")
	targets := []speedTarget{
		{host: "example.com", port: 443, path: "/generate_204", bytes: 0},
		{host: "example.com", port: 443, path: "/", bytes: 0},
	}
	_, proxyOK, err := downloadSpeed(proxy, targets)
	if err == nil {
		t.Fatal("期望返回错误")
	}
	if !proxyOK {
		t.Fatal("SOCKS 已连通，不应判代理不通")
	}
	if !strings.Contains(err.Error(), "TLS 握手失败") {
		t.Fatalf("错误应指明步骤（TLS 握手失败），得到：%v", err)
	}
	if !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "connection reset by peer") {
		t.Fatalf("错误应保留连接被关闭的原始原因（EOF 或 connection reset），得到：%v", err)
	}
}

// SOCKS CONNECT 本身失败时，proxyOK 必须为 false（这是唯一能判节点死刑的情况）。
func TestDownloadSpeedConnectFail(t *testing.T) {
	proxy := fakeSocksServer(t, "close-on-connect")
	targets := []speedTarget{
		{host: "example.com", port: 443, path: "/generate_204", bytes: 0},
		{host: "example.com", port: 443, path: "/", bytes: 0},
	}
	_, proxyOK, err := downloadSpeed(proxy, targets)
	if err == nil {
		t.Fatal("期望返回错误")
	}
	if proxyOK {
		t.Fatal("SOCKS CONNECT 已失败，不应判代理连通")
	}
	if !strings.Contains(err.Error(), "SOCKS5") {
		t.Fatalf("错误应指出 SOCKS 步骤，得到：%v", err)
	}
}

// v1.0.4 第一优先级：iptables 顺序校验。正确顺序通过；旧的 -j V2RAY
// 排在 RETURN 前面（环路场景）必须失败；用户实测的约 30 条重复规则也必须失败。
// v1.0.5：校验改走归一化比对——iptables -S 把 mark 打印成十六进制 `--mark 0x1`，
// 旧代码拿十进制 `--mark 1` 精确比对，永远认不出来还误报“缺少规则”；
// v1.0.1 留下的应用 UID RETURN 规则也要被揪出来。
func TestVerifyChainOrder(t *testing.T) {
	good := []string{
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
		"-p tcp -j V2RAY",
	}
	if ok, detail := verifyChainOrder(good, false); !ok {
		t.Fatalf("正确顺序应通过校验，得到：%s", detail)
	}
	// mark 调试开关打开时，链里应有 mark 规则（-S 打印的 0x1 写法也要认）。
	goodMark := []string{
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
		"-p tcp -m mark --mark 0x1 -j RETURN",
		"-p tcp -j V2RAY",
	}
	if ok, detail := verifyChainOrder(goodMark, true); !ok {
		t.Fatalf("--mark 0x1 写法应被认成 mark 规则，得到：%s", detail)
	}
	if ok, detail := verifyChainOrder(goodMark, false); ok {
		t.Fatal("mark 开关关闭时，链里的 mark 规则应被当成残留报出来")
	} else if !strings.Contains(detail, "残留") {
		t.Fatalf("应指出残留旧规则，得到：%s", detail)
	}
	badOrder := []string{
		"-p tcp -j V2RAY",
		"-p tcp -m owner --uid-owner 0 -j RETURN",
		"-p tcp -m owner --uid-owner 1000 -j RETURN",
		"-p tcp -m owner --uid-owner 1001 -j RETURN",
	}
	if ok, detail := verifyChainOrder(badOrder, false); ok {
		t.Fatal("跳规则在 RETURN 前面应校验失败")
	} else if !strings.Contains(detail, "顺序错误") {
		t.Fatalf("应指出顺序错误，得到：%s", detail)
	}
	dup := append(append([]string{}, good...), "-p tcp -m owner --uid-owner 0 -j RETURN")
	if ok, detail := verifyChainOrder(dup, false); ok {
		t.Fatal("重复规则应校验失败")
	} else if !strings.Contains(detail, "重复") {
		t.Fatalf("应指出重复，得到：%s", detail)
	}
	if ok, _ := verifyChainOrder(good[:3], false); ok {
		t.Fatal("缺少 -j V2RAY 应校验失败")
	}
	// v1.0.1 的银行排除残留：应用 UID RETURN 规则必须被揪出来。
	legacyUID := append(append([]string{}, good...), "-p tcp -m owner --uid-owner 10373 -j RETURN")
	if ok, detail := verifyChainOrder(legacyUID, false); ok {
		t.Fatal("应用 UID 残留规则应校验失败")
	} else if !strings.Contains(detail, "残留") {
		t.Fatalf("应指出残留旧规则，得到：%s", detail)
	}
	// 非本模块的规则不影响校验。
	withOther := append([]string{"-p tcp --dport 53 -j RETURN"}, good...)
	if ok, detail := verifyChainOrder(withOther, false); !ok {
		t.Fatalf("其他规则不应影响校验，得到：%s", detail)
	}
}

// mux 默认关闭；配置里要带 dns 一节（Xray 在 Android 上也要走系统 DNS）。
func TestGenerateConfigMuxDefaultOff(t *testing.T) {
	n := &Node{Address: "203.0.113.10", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", AlterID: 0, Security: "auto", Network: "tcp"}
	m := genConfigMap(t, n)
	if _, hasMux := outbound(m)["mux"]; hasMux {
		t.Fatal("默认不应开启 mux")
	}
	dns, ok := m["dns"].(map[string]interface{})
	if !ok {
		t.Fatal("配置应包含 dns 一节")
	}
	servers, _ := dns["servers"].([]interface{})
	if len(servers) == 0 {
		t.Fatal("dns.servers 不应为空")
	}
}

// state.json 里 mux=true 时，配置才带 mux。
func TestGenerateConfigMuxOn(t *testing.T) {
	orig := *dataDir
	tmp := t.TempDir()
	*dataDir = tmp
	t.Cleanup(func() { *dataDir = orig })
	if err := os.WriteFile(filepath.Join(tmp, "state.json"), []byte(`{"enabled":false,"mux":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	n := &Node{Address: "203.0.113.10", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", AlterID: 0, Security: "auto", Network: "tcp"}
	m := genConfigMap(t, n)
	mux, ok := outbound(m)["mux"].(map[string]interface{})
	if !ok || mux["enabled"] != true {
		t.Fatal("state.json 里 mux=true 时配置应开启 mux")
	}
}
