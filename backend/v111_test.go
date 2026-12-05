package main

// v1.0.11 新增测试：流量累计制（基线 + 累计，traffic.json 持久化，
// 重启不清零、计数器归零不扣数、跨月清零、同月不清零）。

import (
	"path/filepath"
	"testing"
	"time"
)

// fakeCounter：测试用的假 iptables 计数来源。
type fakeCounter struct {
	bytes, pkts int64
}

func (f *fakeCounter) read() (int64, int64) { return f.bytes, f.pkts }
func (f *fakeCounter) set(b, p int64)       { f.bytes, f.pkts = b, p }

// resetTrafficTest：每用例开始时复位流量状态：dataDir 指到 t.TempDir()，
// 计数来源换成假函数，内存缓存清零。结束时恢复原值。
func resetTrafficTest(t *testing.T, fc *fakeCounter) {
	t.Helper()
	origDir := *dataDir
	origFn := chainTrafficFunc
	*dataDir = t.TempDir()
	chainTrafficFunc = fc.read
	trafficMu.Lock()
	trafficCache = TrafficStat{}
	trafficLoaded = false
	trafficLastSave = time.Time{}
	trafficMu.Unlock()
	t.Cleanup(func() {
		*dataDir = origDir
		chainTrafficFunc = origFn
	})
}

func TestTrafficAccumulate(t *testing.T) {
	fc := &fakeCounter{}
	resetTrafficTest(t, fc)
	fc.set(1000, 10)
	if ts := updateTraffic(); ts.TotalBytes != 1000 || ts.TotalPackets != 10 {
		t.Fatalf("第一次累计应为 1000B/10 包，得到 %+v", ts)
	}
	fc.set(2500, 25)
	if ts := updateTraffic(); ts.TotalBytes != 2500 || ts.TotalPackets != 25 {
		t.Fatalf("第二次累计应为 2500B/25 包，得到 %+v", ts)
	}
	// 模拟后端重启：内存状态清零，计数器本身还在涨（内核计数不丢）。
	trafficMu.Lock()
	trafficLoaded = false
	trafficCache = TrafficStat{}
	trafficMu.Unlock()
	fc.set(3000, 30)
	if ts := updateTraffic(); ts.TotalBytes != 3000 || ts.TotalPackets != 30 {
		t.Fatalf("后端重启后应从存盘值继续累计到 3000B/30 包，得到 %+v", ts)
	}
}

func TestTrafficCounterReset(t *testing.T) {
	fc := &fakeCounter{}
	resetTrafficTest(t, fc)
	fc.set(5000, 50)
	updateTraffic()
	// 计数器归零/重建（链被 flush、服务开关、手机重启）。
	fc.set(100, 1)
	if ts := updateTraffic(); ts.TotalBytes != 5000 || ts.TotalPackets != 50 {
		t.Fatalf("计数器归零后累计值应保持 5000B/50 包，得到 %+v", ts)
	}
	fc.set(300, 3)
	if ts := updateTraffic(); ts.TotalBytes != 5200 || ts.TotalPackets != 52 {
		t.Fatalf("归零后继续累计应为 5200B/52 包，得到 %+v", ts)
	}
}

func TestTrafficMonthRollover(t *testing.T) {
	fc := &fakeCounter{}
	resetTrafficTest(t, fc)
	// 手写一份上月的存盘数据（模拟 1 号 0 点时后端没运行的情况）。
	prev := time.Now().AddDate(0, -1, 0).Format("2006-01")
	if err := writeJSON(filepath.Join(*dataDir, "traffic.json"), TrafficStat{
		TotalBytes: 99999, TotalPackets: 999,
		BaselineBytes: 5000, BaselinePkts: 50, Month: prev,
	}); err != nil {
		t.Fatalf("写测试用 traffic.json 失败: %v", err)
	}
	fc.set(6000, 60)
	ts := updateTraffic()
	if ts.TotalBytes != 0 || ts.TotalPackets != 0 {
		t.Fatalf("跨月应清零，得到 %+v", ts)
	}
	if ts.Month != time.Now().Format("2006-01") {
		t.Fatalf("月份应更新为当前月，得到 %q", ts.Month)
	}
	fc.set(6500, 65)
	if ts := updateTraffic(); ts.TotalBytes != 500 || ts.TotalPackets != 5 {
		t.Fatalf("清零后新月应从 0 开始累计，得到 %+v", ts)
	}
}

func TestTrafficSameMonthNoReset(t *testing.T) {
	fc := &fakeCounter{}
	resetTrafficTest(t, fc)
	if err := writeJSON(filepath.Join(*dataDir, "traffic.json"), TrafficStat{
		TotalBytes: 777, TotalPackets: 7,
		BaselineBytes: 100, BaselinePkts: 1,
		Month: time.Now().Format("2006-01"),
	}); err != nil {
		t.Fatalf("写测试用 traffic.json 失败: %v", err)
	}
	fc.set(200, 2)
	if ts := updateTraffic(); ts.TotalBytes != 877 || ts.TotalPackets != 8 {
		t.Fatalf("同月不应清零，应为 877B/8 包，得到 %+v", ts)
	}
}

func TestTrafficPersisted(t *testing.T) {
	fc := &fakeCounter{}
	resetTrafficTest(t, fc)
	fc.set(1234, 12)
	updateTraffic() // 首次更新会立即写盘（trafficLastSave 为零值）
	var saved TrafficStat
	if err := readJSON(filepath.Join(*dataDir, "traffic.json"), &saved); err != nil {
		t.Fatalf("traffic.json 应已写盘: %v", err)
	}
	if saved.TotalBytes != 1234 || saved.BaselineBytes != 1234 {
		t.Fatalf("存盘值不对，得到 %+v", saved)
	}
	if saved.Month != time.Now().Format("2006-01") {
		t.Fatalf("存盘月份不对，得到 %q", saved.Month)
	}
}
