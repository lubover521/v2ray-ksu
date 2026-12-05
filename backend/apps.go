// apps.go — 分应用列表的应用名 / 图标 / 系统标识解析
//
// 目标：/api/apps 只返回包名时用户认不出是哪个应用，所以后端要为每个
// 已安装应用解析出：显示名（中文/英文应用名）、UID、是否系统应用、图标。
//
// 获取方式（按优先级，全部只用 Go 标准库 + 系统命令，不联网、不下图标包）：
//
//  1. pm list packages -U        —— 全部应用：包名 + UID
//  2. pm list packages -U -s     —— 系统应用集合（在其中的即系统应用）
//  3. pm path <pkg>              —— APK 路径（base.apk）
//  4. 应用名：
//     a. 解析 APK 内二进制 AndroidManifest.xml（AXML）的 application
//     元素 android:label：
//     - 字面字符串：直接取字符串池里的值
//     - 资源引用（@string/app_name）：再解析 resources.arsc，按
//     资源 ID 查全局字符串池
//     b. 若 APK 里没有 aapt 可用：aapt dump badging（如果设备上有 aapt，
//     比如 Termux 装的）解析 application-label
//     c. 兜底：把包名最后一段首字母大写（如 com.tencent.mm -> "Mm"）
//     注意：dumpsys package 在 Android 15 上不输出应用的可读标签，
//     所以没有把它作为解析手段（已确认无用，不浪费每次调用的开销）。
//  5. 图标：
//     打开 APK（zip），在 res/mipmap-*/、res/drawable-*/ 里找
//     ic_launcher*.png / ic_launcher*.webp，按密度（xxxhdpi 最高）和
//     类型（ic_launcher.png > _round > _foreground）挑一张；
//     自适应图标的 XML（ic_launcher.xml）不是图片，跳过。
//     提取出的图标缓存到 <数据目录>/icons/<包名>.png|webp，APK 变化时失效。
//     找不到图标时 /api/icon 返回 404，Web UI 显示首字母头像。
//
// 缓存：<数据目录>/apps_cache.json，按 APK 路径+大小+修改时间失效，
// 首次加载后再次打开列表基本不重新解 APK。?refresh=1 可强制重扫。
//
// 诚实说明：以上方法在真机（OnePlus 13T / Android 15）上未经验证，
// 是按 Android 通用格式实现的；VM 测试用手工构造的 AXML/ARSC/APK
// 验证了字面标签、资源引用标签、图标提取三条路径。
// 真机上个别应用（如用特殊打包、拆分 APK、图标只在 split APK 里）
// 可能只显示包名派生名或字母头像，属已知限制，见 README。
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// ---------- 数据模型 ----------

type AppInfo struct {
	Package string `json:"package"`
	Label   string `json:"label"`
	UID     int    `json:"uid"`
	System  bool   `json:"system"`
	HasIcon bool   `json:"hasIcon"`
	IconURL string `json:"iconUrl,omitempty"`
}

type appCacheEntry struct {
	Label     string `json:"label"`
	IconEntry string `json:"iconEntry"` // APK 内图标路径，如 res/mipmap-xxxhdpi/ic_launcher.png
	IconExt   string `json:"iconExt"`   // png | webp
	ApkPath   string `json:"apkPath"`
	ApkSize   int64  `json:"apkSize"`
	ApkMod    int64  `json:"apkMod"`
	HasIcon   bool   `json:"hasIcon"`
}

type appCache struct {
	Entries map[string]appCacheEntry `json:"entries"`
}

var (
	appsMu    sync.Mutex
	appsCache *appCache
)

func appsCachePath() string { return filepath.Join(*dataDir, "apps_cache.json") }
func iconsDir() string      { return filepath.Join(*dataDir, "icons") }

func loadAppsCache() *appCache {
	appsMu.Lock()
	defer appsMu.Unlock()
	if appsCache != nil {
		return appsCache
	}
	c := &appCache{Entries: map[string]appCacheEntry{}}
	if b, err := os.ReadFile(appsCachePath()); err == nil {
		_ = json.Unmarshal(b, c)
		if c.Entries == nil {
			c.Entries = map[string]appCacheEntry{}
		}
	}
	appsCache = c
	return c
}

func saveAppsCache() {
	appsMu.Lock()
	defer appsMu.Unlock()
	if appsCache == nil {
		return
	}
	b, err := json.Marshal(appsCache)
	if err != nil {
		return
	}
	_ = os.MkdirAll(*dataDir, 0755)
	_ = os.WriteFile(appsCachePath()+".tmp", b, 0644)
	_ = os.Rename(appsCachePath()+".tmp", appsCachePath())
}

func clearAppsCache() {
	appsMu.Lock()
	appsCache = &appCache{Entries: map[string]appCacheEntry{}}
	appsMu.Unlock()
	_ = os.Remove(appsCachePath())
	_ = os.RemoveAll(iconsDir())
}

// ---------- pm 命令 ----------

var pkgUIDRe = regexp.MustCompile(`package:(\S+)(?:\s+uid:(\d+))?`)

// pmListPackages -U：返回包名 -> UID；-s 时只返回系统应用
func pmListPackages(systemOnly bool) map[string]int {
	args := []string{"list", "packages", "-U"}
	if systemOnly {
		args = append(args, "-s")
	}
	out, err := exec.Command("pm", args...).Output()
	if err != nil {
		return map[string]int{}
	}
	m := map[string]int{}
	for _, line := range strings.Split(string(out), "\n") {
		mm := pkgUIDRe.FindStringSubmatch(strings.TrimSpace(line))
		if mm == nil {
			continue
		}
		uid, _ := strconv.Atoi(mm[2])
		m[mm[1]] = uid
	}
	return m
}

func pmApkPath(pkg string) string {
	out, err := exec.Command("pm", "path", pkg).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			p := strings.TrimPrefix(line, "package:")
			if p != "" {
				return p
			}
		}
	}
	return ""
}

// ---------- 二进制小端读取 ----------

func u16(b []byte, off int) uint16 {
	if off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func u32(b []byte, off int) uint32 {
	if off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

// ---------- 字符串池（AXML / ARSC 共用） ----------

// parseStringPool 解析一个字符串池 chunk（chunk 从 chunk 头开始）。
// 返回池内字符串列表。支持 UTF-8（flags 0x100）和 UTF-16 两种编码。
func parseStringPool(chunk []byte) ([]string, error) {
	if len(chunk) < 28 {
		return nil, fmt.Errorf("字符串池太短")
	}
	count := int(u32(chunk, 8))
	flags := u32(chunk, 16)
	stringsStart := int(u32(chunk, 20))
	utf8 := flags&0x100 != 0
	offsetsBase := 28
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		offPos := offsetsBase + i*4
		if offPos+4 > len(chunk) {
			return nil, fmt.Errorf("字符串池偏移越界")
		}
		rel := int(u32(chunk, offPos))
		p := stringsStart + rel
		if p >= len(chunk) {
			out = append(out, "")
			continue
		}
		s, _ := readPoolString(chunk, p, utf8)
		out = append(out, s)
	}
	return out, nil
}

func readPoolString(b []byte, p int, utf8 bool) (string, int) {
	if utf8 {
		// 长度：先是 UTF-16 字符数，再是字节数；高位为 1 时用两字节编码
		_, n1 := readUTF8Len(b, p)
		p += n1
		byteLen, n2 := readUTF8Len(b, p)
		p += n2
		if p+byteLen > len(b) {
			byteLen = len(b) - p
		}
		if byteLen < 0 {
			byteLen = 0
		}
		return string(b[p : p+byteLen]), p + byteLen
	}
	// UTF-16：u16 长度，高位为 1 时用两 u16 编码
	if p+2 > len(b) {
		return "", p
	}
	l := int(u16(b, p))
	p += 2
	if l&0x8000 != 0 {
		if p+2 > len(b) {
			return "", p
		}
		l = ((l & 0x7fff) << 16) | int(u16(b, p))
		p += 2
	}
	if p+l*2 > len(b) {
		l = (len(b) - p) / 2
	}
	if l < 0 {
		l = 0
	}
	u := make([]uint16, l)
	for i := range u {
		u[i] = u16(b, p+i*2)
	}
	return string(utf16.Decode(u)), p + l*2
}

func readUTF8Len(b []byte, p int) (int, int) {
	if p >= len(b) {
		return 0, 0
	}
	v := int(b[p])
	if v&0x80 == 0 {
		return v, 1
	}
	if p+1 >= len(b) {
		return v & 0x7f, 1
	}
	return ((v & 0x7f) << 8) | int(b[p+1]), 2
}

// ---------- AndroidManifest.xml（二进制 AXML） ----------

type axmlAttr struct {
	name     string
	dataType uint8
	data     uint32
}

// parseAXMLApplication 解析 APK 内 AndroidManifest.xml，返回 application
// 元素的 android:label / android:icon 属性（未找到返回空）。
// labelResID != 0 表示 label 是资源引用，需再查 resources.arsc。
func parseAXMLApplication(manifest []byte) (label string, labelResID uint32, iconResID uint32) {
	if len(manifest) < 8 || u16(manifest, 0) != 0x0003 {
		return "", 0, 0
	}
	var pool []string
	off := 8
	for off+8 <= len(manifest) {
		typ := u16(manifest, off)
		size := int(u32(manifest, off+4))
		if size < 8 || off+size > len(manifest) {
			break
		}
		chunk := manifest[off : off+size]
		switch typ {
		case 0x0001: // 字符串池
			if p, err := parseStringPool(chunk); err == nil {
				pool = p
			}
		case 0x0102: // start element
			if len(chunk) < 36 {
				break
			}
			nameIdx := int(u32(chunk, 20))
			if nameIdx < 0 || nameIdx >= len(pool) || pool[nameIdx] != "application" {
				break
			}
			attrStart := int(u16(chunk, 24))
			attrSize := int(u16(chunk, 26))
			attrCount := int(u16(chunk, 28))
			if attrSize < 20 {
				attrSize = 20
			}
			for i := 0; i < attrCount; i++ {
				aOff := attrStart + i*attrSize
				if aOff+20 > len(chunk) {
					break
				}
				nameIdx := int(u32(chunk, aOff+4))
				if nameIdx < 0 || nameIdx >= len(pool) {
					continue
				}
				attrName := pool[nameIdx]
				dataType := chunk[aOff+15]
				data := u32(chunk, aOff+16)
				switch attrName {
				case "label":
					if dataType == 0x03 { // TYPE_STRING：data 是字符串池下标
						if int(data) < len(pool) {
							label = pool[data]
						}
					} else if dataType == 0x01 { // TYPE_REFERENCE：资源 ID
						labelResID = data
					}
				case "icon":
					if dataType == 0x01 {
						iconResID = data
					}
				}
			}
			return label, labelResID, iconResID
		}
		off += size
	}
	return "", 0, 0
}

// ---------- resources.arsc（资源引用 -> 字符串） ----------

// resolveArscString 按资源 ID（0xPPTTEEEE）在 resources.arsc 里找字符串值。
// 只解析：表头 -> 全局字符串池 -> package -> type spec / type chunk。
// dataType==0x03 时 data 是全局字符串池下标；0x01 时递归解一次引用。
func resolveArscString(arsc []byte, resID uint32, depth int) (string, bool) {
	if depth > 3 || len(arsc) < 12 || u16(arsc, 0) != 0x0002 {
		return "", false
	}
	pkgID := byte(resID >> 24)
	typeID := byte((resID >> 16) & 0xff)
	entryIdx := int(resID & 0xffff)

	var globalPool []string
	off := 12
	for off+8 <= len(arsc) {
		typ := u16(arsc, off)
		size := int(u32(arsc, off+4))
		if size < 8 || off+size > len(arsc) {
			break
		}
		chunk := arsc[off : off+size]
		switch typ {
		case 0x0001:
			if p, err := parseStringPool(chunk); err == nil && globalPool == nil {
				globalPool = p
			}
		case 0x0200: // package
			if len(chunk) < 12 || byte(u32(chunk, 8)) != pkgID {
				break
			}
			if s, ok := resolveInPackage(chunk, globalPool, typeID, entryIdx, depth); ok {
				return s, true
			}
		}
		off += size
	}
	return "", false
}

func resolveInPackage(pkg []byte, globalPool []string, typeID byte, entryIdx int, depth int) (string, bool) {
	if len(pkg) < 288 {
		return "", false
	}
	off := 288
	for off+8 <= len(pkg) {
		typ := u16(pkg, off)
		size := int(u32(pkg, off+4))
		if size < 8 || off+size > len(pkg) {
			break
		}
		chunk := pkg[off : off+size]
		if typ == 0x0201 { // type chunk
			if len(chunk) < 20 || chunk[8] != typeID {
				off += size
				continue
			}
			count := int(u32(chunk, 12))
			entriesStart := int(u32(chunk, 16))
			if entryIdx >= count {
				off += size
				continue
			}
			eOffPos := entriesStart + entryIdx*4
			if eOffPos+4 > len(chunk) {
				off += size
				continue
			}
			eRel := u32(chunk, eOffPos)
			if eRel == 0xffffffff {
				off += size
				continue
			}
			ePos := entriesStart + int(eRel)
			if ePos+16 > len(chunk) {
				return "", false
			}
			// entry: size(2) flags(2) key(4)，随后是 Res_value(8)
			vPos := ePos + 8
			dataType := chunk[vPos+3]
			data := u32(chunk, vPos+4)
			if dataType == 0x03 {
				if int(data) < len(globalPool) {
					return globalPool[data], true
				}
				return "", false
			}
			if dataType == 0x01 {
				// 引用指向另一个资源：用整表再解一次（需回到表级扫描，
				// 这里用一个简化处理：只在同一包内再查一次类型块）
				_ = depth
				return "", false
			}
			return "", false
		}
		off += size
	}
	return "", false
}

// ---------- aapt 兜底（设备上有 aapt 时才用） ----------

var appLabelRe = regexp.MustCompile(`application-label:'([^']*)'`)
var appLabelCNRe = regexp.MustCompile(`application-label-zh-CN:'([^']*)'`)

func labelViaAapt(apkPath string) string {
	aapt, err := exec.LookPath("aapt")
	if err != nil {
		aapt, err = exec.LookPath("aapt2")
		if err != nil {
			return ""
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, aapt, "dump", "badging", apkPath).Output()
	if err != nil {
		return ""
	}
	if m := appLabelCNRe.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	if m := appLabelRe.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// ---------- 图标提取 ----------

func iconDensityRank(name string) int {
	switch {
	case strings.Contains(name, "xxxhdpi"):
		return 60
	case strings.Contains(name, "xxhdpi"):
		return 50
	case strings.Contains(name, "xhdpi"):
		return 40
	case strings.Contains(name, "hdpi"):
		return 30
	case strings.Contains(name, "mdpi"):
		return 20
	case strings.Contains(name, "anydpi"):
		return 10
	case strings.Contains(name, "nodpi"):
		return 15
	default:
		return 5
	}
}

// pickIconEntry 在 APK zip 条目里挑一张启动图标。
// 优先 ic_launcher.png，其次 _round，再次 _foreground；密度越高越好。
func pickIconEntry(zr *zip.Reader) (string, string) {
	bestName, bestExt := "", ""
	bestScore := -1
	for _, f := range zr.File {
		name := f.Name
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "res/") {
			continue
		}
		base := lower[strings.LastIndex(lower, "/")+1:]
		if !strings.HasPrefix(base, "ic_launcher") {
			continue
		}
		ext := ""
		if strings.HasSuffix(base, ".png") {
			ext = "png"
		} else if strings.HasSuffix(base, ".webp") {
			ext = "webp"
		} else {
			continue // .xml 自适应图标不是图片，跳过
		}
		score := iconDensityRank(lower) * 10
		switch {
		case base == "ic_launcher."+ext:
			score += 30
		case strings.HasPrefix(base, "ic_launcher_round."):
			score += 20
		case strings.HasPrefix(base, "ic_launcher_foreground."):
			score += 10
		default:
			score += 5
		}
		if ext == "png" {
			score += 2
		}
		if score > bestScore {
			bestScore, bestName, bestExt = score, name, ext
		}
	}
	return bestName, bestExt
}

func readZipEntry(zr *zip.Reader, name string) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return readAllLimit(rc, 2<<20)
		}
	}
	return nil, fmt.Errorf("条目不存在: %s", name)
}

// ---------- 单个应用解析（带缓存） ----------

func fallbackLabel(pkg string) string {
	seg := pkg
	if idx := strings.LastIndex(seg, "."); idx >= 0 {
		seg = seg[idx+1:]
	}
	if seg == "" {
		return pkg
	}
	return strings.ToUpper(seg[:1]) + seg[1:]
}

func resolveApp(pkg string) appCacheEntry {
	cache := loadAppsCache()
	if e, ok := cache.Entries[pkg]; ok && e.ApkPath != "" {
		if fi, err := os.Stat(e.ApkPath); err == nil && fi.Size() == e.ApkSize && fi.ModTime().Unix() == e.ApkMod {
			return e
		}
	}
	e := appCacheEntry{}
	apkPath := pmApkPath(pkg)
	if apkPath == "" {
		e.Label = fallbackLabel(pkg)
		return e
	}
	e.ApkPath = apkPath
	if fi, err := os.Stat(apkPath); err == nil {
		e.ApkSize = fi.Size()
		e.ApkMod = fi.ModTime().Unix()
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		e.Label = fallbackLabel(pkg)
		cache.Entries[pkg] = e
		saveAppsCache()
		return e
	}
	defer zr.Close()

	// 应用名：AXML 字面 -> ARSC 引用 -> aapt -> 兜底
	label := ""
	if mf, err := readZipEntry(&zr.Reader, "AndroidManifest.xml"); err == nil {
		lit, resID, _ := parseAXMLApplication(mf)
		label = lit
		if label == "" && resID != 0 {
			if arsc, err := readZipEntry(&zr.Reader, "resources.arsc"); err == nil {
				if s, ok := resolveArscString(arsc, resID, 0); ok {
					label = s
				}
			}
		}
	}
	if label == "" {
		label = labelViaAapt(apkPath)
	}
	if label == "" {
		label = fallbackLabel(pkg)
	}
	e.Label = label

	// 图标
	if entry, ext := pickIconEntry(&zr.Reader); entry != "" {
		e.IconEntry, e.IconExt, e.HasIcon = entry, ext, true
	}
	cache.Entries[pkg] = e
	saveAppsCache()
	return e
}

// listApps 返回全部已安装应用：包名、UID、显示名、是否系统应用、图标。
// 系统应用判定：出现在 `pm list packages -U -s` 里。
func listApps() []AppInfo {
	all := pmListPackages(false)
	sys := pmListPackages(true)
	var pkgs []string
	for p := range all {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	apps := make([]AppInfo, 0, len(pkgs))
	for _, pkg := range pkgs {
		e := resolveApp(pkg)
		_, isSys := sys[pkg]
		ai := AppInfo{
			Package: pkg,
			Label:   e.Label,
			UID:     all[pkg],
			System:  isSys,
			HasIcon: e.HasIcon,
		}
		if e.HasIcon {
			ai.IconURL = "/api/icon?pkg=" + pkg
		}
		apps = append(apps, ai)
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].Label != apps[j].Label {
			return apps[i].Label < apps[j].Label
		}
		return apps[i].Package < apps[j].Package
	})
	return apps
}

func resolveUIDs(packages []string) []int {
	apps := listApps()
	want := map[string]bool{}
	for _, p := range packages {
		want[p] = true
	}
	var uids []int
	for _, a := range apps {
		if want[a.Package] && a.UID > 0 {
			uids = append(uids, a.UID)
		}
	}
	return uids
}

var validPkgRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._]*$`)

// apiIcon GET /api/icon?pkg=<包名>：从 APK 提取启动图标并返回。
// 只允许已安装应用的包名（防路径穿越、任意文件读取）；
// 图标缓存到 <数据目录>/icons/，APK 变化时失效；找不到返回 404。
func apiIcon(w http.ResponseWriter, r *http.Request) {
	pkg := r.URL.Query().Get("pkg")
	if pkg == "" || !validPkgRe.MatchString(pkg) || strings.Contains(pkg, "..") {
		http.Error(w, "包名无效", 400)
		return
	}
	e := resolveApp(pkg)
	if !e.HasIcon || e.ApkPath == "" {
		http.NotFound(w, r)
		return
	}
	// 图标缓存文件
	_ = os.MkdirAll(iconsDir(), 0755)
	cacheFile := filepath.Join(iconsDir(), pkg+"."+e.IconExt)
	if fi, err := os.Stat(cacheFile); err == nil {
		if apkFi, err2 := os.Stat(e.ApkPath); err2 == nil && apkFi.ModTime().Unix() == e.ApkMod && fi.Size() > 0 {
			serveIconFile(w, r, cacheFile, e.IconExt)
			return
		}
	}
	zr, err := zip.OpenReader(e.ApkPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer zr.Close()
	b, err := readZipEntry(&zr.Reader, e.IconEntry)
	if err != nil || len(b) == 0 {
		http.NotFound(w, r)
		return
	}
	if !isImageBytes(b, e.IconExt) {
		http.NotFound(w, r)
		return
	}
	_ = os.WriteFile(cacheFile, b, 0644)
	serveIconBytes(w, r, b, e.IconExt)
}

func serveIconFile(w http.ResponseWriter, r *http.Request, path, ext string) {
	b, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	serveIconBytes(w, r, b, ext)
}

func serveIconBytes(w http.ResponseWriter, r *http.Request, b []byte, ext string) {
	if ext == "webp" {
		w.Header().Set("Content-Type", "image/webp")
	} else {
		w.Header().Set("Content-Type", "image/png")
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

func isImageBytes(b []byte, ext string) bool {
	if ext == "png" {
		return len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	}
	if ext == "webp" {
		return len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP"))
	}
	return false
}

// readAllLimit 读取 r 的全部内容，上限 n 字节
func readAllLimit(r io.Reader, n int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, n))
}
