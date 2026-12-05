# V2Ray KSU — KernelSU 系统级代理模块

一加 13T / arm64 / Android 15 / KernelSU 32680-5 适用。Xray-core v26.11.9。

## v1.0.5 改动（修 v1.0.4 仍失败：开服务后无法访问外网 + 新增三个代理模式）

**现象**：v1.0.4 测速仍失败，用户 2026-12-06 00:29 截图：直连拨号终于露出真实错误 `dial tcp 158.180.79.16:45037: connect: network is unreachable`（ENETUNREACH，不是超时也不是拒绝）；开服务后手机无法访问外网；诊断卡显示 Xray 运行中、配置校验通过、SO_MARK 可用、geoip.dat 已找到；iptables OUTPUT 链仍有约 30 条重复 UID RETURN 规则；校验器却说“缺少 mark 规则”；mux 显示“开启”（v1.0.4 默认应关闭）；代理探活说 SOCKS CONNECT 成功，但测速死在 TLS 握手。

**根因 1（主因）：SO_MARK=1 触发 Android 策略路由，直接 ENETUNREACH。**
后端拨号器和 Xray 出站都打了 mark=1。setsockopt 成功不等于路由正常：Android 上 mark=1 的包会命中策略路由，被送进一张没有默认路由的表，connect 直接报 `network is unreachable`。证据：① 用户截图底部的 Xray 日志里，vmess 出站拨号失败的原话就是 `dial tcp 158.180.79.16:45037: connect: network is unreachable`；② 同一个节点在 v2rayNG 里正常，而 v2rayNG 不打 mark；③ 直连拨测（后端拨号器，同样打了 mark）报的是同一个 ENETUNREACH。v1.0.3 只修了“mark 设不上时不要取消拨号”，没处理“mark 设上了、但路由是坏的”。v1.0.5 起默认不再设置 SO_MARK：后端拨号器和 Xray 生成配置里都不再打标，防环路只靠 iptables UID 0/1000/1001 放行规则。留了一个默认关闭的调试开关（`/api/mark`，诊断卡显示状态），平时不要打开。

**根因 2：v1.0.4 的 iptables 清理在真机上根本没生效，有两个 bug。**
① mark 规则的写法：`iptables -S` 把 mark 打印成十六进制 `--mark 0x1`，而清理和校验都拿十进制 `--mark 1` 精确比对，mark 规则永远认不出来，越攒越多，校验还误报“缺少规则”（截图里链里明明有 3 条 mark RETURN）。② v1.0.1 银行排除功能留下的应用 UID RETURN 规则（10373/10375/10386/10392/10396/10423 各约 5 份）根本不在清理名单里。v1.0.5 的清理和校验全部改走归一化比对（`--mark 0x1` 和 `--mark 1` 视为同一条规则），清理范围扩大到任何 mark RETURN 和任何非 0/1000/1001 的 UID RETURN；应用前先探测到底是哪套 iptables 真正持有规则（nft / legacy 是两套独立规则表，v1.0.4 只认 PATH 里第一个），再清理、重建、校验，校验还要揪出另一套表里的残留；清理删了多少条规则会写进日志和诊断卡。验证：虚拟机上用模拟真机 `-S` 输出的假 iptables 复现了截图里的链（30 条应用 UID + 3 条 mark 0x1），清理后两套表全干净，重建后恰好 4 条规则且校验通过，重复应用幂等。

**根因 3：代理探活只看 SOCKS CONNECT，是假阳性。**
实测证明：用 Linux 版 Xray 26.11.9，vmess 出站指向一个根本连不上的地址（127.0.0.1:9，立即 refused），SOCKS 入站照样 0.00 秒回 `05 00` 成功——Xray 是在出站拨号完成之前就回了成功响应，mux 开和关都一样。v1.0.4 的探活只做到 SOCKS CONNECT，所以出站已死它还报“通过”。v1.0.5 的探活改成 SOCKS CONNECT + TLS 握手（到 1.1.1.1:443），握手要走完 vmess 整条链路、拿到对端回包才算真通；死在哪一步（SOCKS / TLS）都会写进诊断卡和日志。

**其他**：
- 诊断卡的报错日志不再被 VMess deprecated 警告刷屏（那两条警告每次启动都有，已排除），补了 unreachable / dial / connection reset 等出站拨号失败的关键词。
- mux 开关的真相：v1.0.4 的开关逻辑本身没问题（状态驱动、切换会重启 Xray），截图里显示“开启”最可能是按 v1.0.4 的测试建议手动打开过。v1.0.5 的诊断卡同时显示 state 里的开关值和 config.json 里的实际值，两边不一致会直接标出来；后端启动时也会把不一致记进日志。
- DNS：`getprop` 之前只试 PATH 里的名字，后端由 service.sh 启动时 PATH 里未必有 /system/bin，读不到就回落到内置 DNS。现在把 `/system/bin/getprop` 等绝对路径也都试一遍，失败原因记进日志。
- 诊断面板改成响应式：手机上 pre/表格不再溢出（横向滚动、字号适配），PC 上内容区加宽、诊断摘要两列排布；每节（iptables、报错日志、最近日志）各一个“复制”按钮，另有“复制全部诊断”按钮（纯文本，方便直接发过来排查），复制优先用 navigator.clipboard，失败时用隐藏 textarea 兜底；日志卡也加了复制按钮。深色/浅色主题不变。
- 测速用的临时 Xray 配置固定走 auto 模式：否则直连模式下测速会绕开节点，测到的是直连速度。

**新增：三个代理模式（用户 2026-12-06 追加需求）**：
- **全局（global）**：除局域网/私有地址和 UID 0/1000/1001 放行外，全部 TCP 流量走代理节点。
- **代理（auto，默认）**：即 v1.0.4 之前唯一的行为——自定义域名规则优先，私有地址直连，geoip:cn 直连，其余走代理节点。
- **直连（direct）**：全部流量直连，不走代理节点（路由全部指向 direct 出站，direct 出站排第一当默认出站）。
- Web 状态卡里三段切换（全局 / 代理 / 直连），切换后立即重生成配置并重启 Xray 生效；模式存在 state.json 里，重启后保持；默认是代理（auto），升级后行为不变。注意：全局模式下自定义域名规则不生效（定义的字面意思就是“除局域网外全部走代理”）。

## v1.0.4 改动（修 v1.0.3 仍失败：开服务后无法访问外网）

**现象**：v1.0.3 测速仍报“直连失败: TCP 连接失败；代理下载也失败: EOF”，同一批节点在 v2rayNG 里正常；而且不只是测速显示不可用——**打开服务后整个手机都无法访问外网**。v1.0.3 的诊断卡显示 Xray 运行中、配置校验通过、SO_MARK 可用、geoip.dat 已找到，看起来一切正常。

**关键新证据（用户提供）**：① 节点是 IP 地址，不是域名；② Xray 日志（截图前一分钟）里大量 `accepted tcp:... [tproxy >> proxy]`，流量确实进了 Xray、路由也走了 proxy，但就是上不了网，日志里看不到任何 vmess 报错行；③ iptables OUTPUT 链截图：约 30 条重复的 `RETURN tcp owner UID match` 规则，大部分 0 packets，其中一条 303 packets。

**根因 1（主因）：iptables 清理失效，旧规则越攒越多，-j V2RAY 排到了放行规则前面，造成环路。**
v1.0.3 的清理每条规则只删 10 次（`-D` 循环 cap 10），且全靠 `-C` 检查。一旦 `-C` 在设备上失效、或规则攒到 10 条以上，旧规则就永远清不干净，新规则又不断往后追加——30 条重复 RETURN 就是这么来的。更糟的是，旧的 `-p tcp -j V2RAY` 一旦排到 UID/mark 放行规则前面，所有 TCP（包括 Xray 自己的 vmess 出站和后端拨测）都会先跳进 V2RAY 被重定向回 12345，dokodemo-door 再把它送回 vmess 出站，无限循环：直连 TCP 失败、代理下载 EOF、日志只有 accepted 没有报错，全部对得上。v1.0.4 重写清理：应用前以 `iptables -t nat -S OUTPUT` 扫描为准，逐条删本模块规则直到扫不到为止（上限 500 次，不再依赖 `-C`、不再有 10 次上限），iptables（nft）和 iptables-legacy（xtables）两套规则表都扫；应用后立即校验顺序——4 条 RETURN 必须在 `-j V2RAY` 之前、每条恰好一份，校验失败直接报错、不让服务带着环路跑起来；诊断卡输出带行号的完整 OUTPUT 链（`-L OUTPUT --line-numbers` + `-S OUTPUT`），下次截图就能直接确认顺序。

**根因 2：测速的裸 EOF 把“测速站点挂了”误判成“节点死了”。**
v1.0.3 的下载测速只认 speed.cloudflare.com 一个目标，TLS 握手/下载任一步返回裸 EOF 就直接判节点死刑。v1.0.4 把测速拆成两步：先用 `https://www.google.com/generate_204` 探活（SOCKS CONNECT + TLS + GET），再用 speed.cloudflare.com 下载、google 首页备用；错误每一步都带步骤名（SOCKS 连接 / TLS 握手 / HTTP GET），不再有裸 EOF；只有 SOCKS CONNECT 本身失败才判节点死刑——CONNECT 成功说明 vmess 整条链路是通的（Xray 会在出站 vmess 拨号失败时关闭 SOCKS 连接，CONNECT 拿不到成功响应），之后测速站点出问题只能算“速度未知”，不能判死刑。临时 Xray 的临时目录改到数据目录下，stderr 写进日志文件，启动失败时把日志尾部带回错误里；临时配置的日志级别也从 none 改成 warning。

**根因 3（次要）：vmess 出站默认开了 mux。**
v1.0.3 的配置里 vmess 出站固定 `"mux": {"enabled": true, "concurrency": 8}`，但 x-ui / 旧版 Xray 服务端未必支持 mux，v2rayNG 的默认 mux 行为也和模块不同——这也是“v2rayNG 能用、模块不能用”的一个可能差异点。v1.0.4 起 mux 默认关闭，Web 状态卡里加了开关（打开后重启 Xray 生效），先保证能连通，再谈速度。

**DNS 补充（不是节点直连的原因，但影响测速目标和 Xray）**：节点是 IP，所以节点地址的 DNS 不是问题；但测速目标 speed.cloudflare.com 是域名，Android 上 Go 默认解析器和 Xray 默认解析器都读 `/etc/resolv.conf`，而 Android 上没有这个文件（DNS 在 getprop net.dns1/net.dns2，由 netd 管理）。v1.0.4 里后端解析改走系统 DNS（先读 getprop 的 DNS 服务器，读不到才回落 1.1.1.1/8.8.8.8，并记下用了哪个来源），Xray 生成配置也加了 `dns` 一节用同一套服务器。

**诊断改进**：Xray 主配置日志级别从 error 改成 warning（vmess 出站失败不再只留 accepted）；诊断卡新增：节点 DNS 解析结果、DNS 服务器及来源、代理探活结果（SOCKS CONNECT 到 1.1.1.1:443 成功与否及错误）、最近一次测速死在哪一步、iptables 顺序校验结果、只含报错行的日志（failed/error/EOF/timeout 等，以前只取最后 30 行，全是 accepted，报错早被刷掉了）；后端启动时把 DNS 来源和 iptables 顺序校验结果记进日志。

**如果 v1.0.4 还是不行**，请把 Web“诊断”卡的全部内容截图或复制发过来，重点是：节点 DNS、代理探活、最近测速步骤、iptables 顺序（是否正常）、报错日志。能定位到 DNS / TCP / vmess / 测速站点中的哪一步。

## v1.0.3 改动（修 v1.0.2 回归：节点全部不可用）

**现象**：v1.0.0 / v1.0.1 节点都正常，升到 v1.0.2 后全部节点显示“不可用”，但同一批节点在 v2rayNG 里正常。不是节点的问题，是 v1.0.2 的改动引入了两个回归。

**根因 1（主因）：拨测用的 SO_MARK 一失败就取消拨号。**
v1.0.2 新增的 `markedDialContext` 在 Go 的 `Control` 回调里直接返回了 `SetsockoptInt(SO_MARK)` 的错误，而 Go 的 Dialer 遇到 Control 错误会直接取消拨号。手机上临时 root 的环境经常没有 `CAP_NET_ADMIN`，SO_MARK 设不上就会报 `operation not permitted`，于是**所有节点的延迟拨测都会失败**，节点就全被标成“不可用”，自动选最快也拒绝工作。实测证据：本机以 root 身份跑旧逻辑连 127.0.0.1 也会报 `operation not permitted`，新逻辑（打标失败只记日志、继续用不打标的连接拨号）则正常连通。v1.0.3 改成：打标失败绝不取消拨号，只记一条日志；后端以 root 运行，OUTPUT 链的 uid-owner 0 放行规则本来就会放行它的流量。
**根因 2：直连流量的防环路失效。**
v1.0.2 把 v1.0.1 的 UID 放行（root/system/radio 的出站流量直接 RETURN）全删了，只留 mark=1 放行。但 Xray 的 direct 出站靠的是出站级 `"sockopt": {"mark": 1}`，用 Xray 26.11.9 的配置 dump 验证：这个字段会被**静默丢弃**，direct 出站实际没有任何 mark。于是所有走 direct 的流量（国内直连、私有地址）都会被 OUTPUT 链重定向回 Xray 自己，造成环路、一直转圈。v1.0.3 恢复 UID 放行作为第一道防线，mark 只作补充。
**根因 3（次要）：部分真实订阅解析失败。**
v1.0.2 的 vmess 解析只认字符串类型的 port/aid/tls，但很多订阅发的是数字 port/aid 和布尔 tls，一处类型不对整条节点就解析失败（实测 7 种真实格式里 3 种失败）。另外 grpc 节点没有生成 grpcSettings（serviceName 为空，服务器对不上会拒绝），tcp+http 伪装头的 host/path 也全被丢弃。v1.0.3 的解析接受字符串/数字/布尔三种写法，并按传输类型补全 grpcSettings、tcpSettings、kcpSettings、httpSettings 和 TLS ALPN；生成配置全部用 Linux 版 Xray 26.11.9 的 `run -test` 校验通过（tcp、ws+TLS、ws 不加密、tcp+http、grpc 共 5 种）。
**其他修复**：直连拨测失败后会再走代理实测（临时 Xray + SOCKS5 下载），下载通了就不判节点死刑，两个都失败才判，并把真实错误原因存在节点上、显示在节点卡片上；健康检查在切换前先走代理探活，代理还通就不切换；开启服务前先跑 Xray 配置校验，失败时把 Xray 的真实报错返回；Web 新增“诊断”卡（Xray 状态、配置校验、SO_MARK、iptables、最近日志）。
**Web 变化**：Web 端不再展示自动分流介绍文字（介绍卡已删除，自定义规则区的相关说明也已去掉）；分流本身仍在内部正常工作，只是不在页面上介绍。

## v1.0.2 改动

- **分应用已取消**：实测分应用慢——它要对每个包按应用 UID 匹配，流量多绕一层、每包都多一次匹配。v1.0.2 起不再有分应用，也不再有模式切换。
- **自动分流走全局快路径**：开着就是自动分流（国内直连，国外走代理）。iptables 只剩最简规则：OUTPUT 链一条跳转进 V2RAY 链，链里只做私有地址放行 + REDIRECT 到 12345，没有任何按应用匹配的规则；分流由 Xray 在进程内按 IP 自动完成。
- **新增自定义域名规则**：默认按 IP 分流，个别网站判错了可以在 Web 里按域名手动纠正，自定义域名规则优先级最高（见下文）。

## 安装

1. KernelSU Manager → 模块 → 从本地安装，选择 `v2ray-ksu.zip`
2. 重启手机（临时 root：重启后需重新获取 root，服务才会自动启动）
3. 手机浏览器打开 http://127.0.0.1:2019

## 用法

- **开关**：顶部大开关，启停 Xray 内核和透明代理。**没有选中节点时开关不可用**，避免误以为已生效；请先添加并点选一个节点。
- **当前节点**：状态卡里明确显示正在使用的节点——节点名/备注、地址:端口、vmess 协议、延迟和速度。节点列表里当前节点固定置顶，高亮边框 + “使用中”徽章 + 对勾；切换后状态卡和选中态立即更新。没选节点时状态卡明确显示“未选择节点”。
- **代理模式**：状态卡里三段切换，全局 / 代理 / 直连，切换后立即生效（重生成配置并重启 Xray），重启后保持；默认是代理。
  - **全局**：除局域网/私有地址和 UID 0/1000/1001 放行外，全部 TCP 流量走代理节点。自定义域名规则在全局模式下不生效。
  - **代理**：自定义域名规则优先 → 私有/局域网地址直连 → 国内 IP 直连（`geoip:cn`）→ 其余（国外）走节点。
  - **直连**：全部流量直连，不走代理节点。想彻底停掉代理就直接关掉顶部总开关，服务停掉也是直连。
  - 全部流量只走一条透明代理快路径：iptables 把 TCP 流量 REDIRECT 到 Xray（12345），Xray 再按当前模式的路由分流；没有分应用。
- **自定义规则**：Web 里「自定义规则」区可以手动添加域名，选直连还是走代理。
  - 支持精确域名（如 `example.com`，只匹配这个域名本身）和通配符子域名（如 `*.example.com`，匹配该域名及全部子域名）。
  - 输入会校验格式：空的、格式错的、IP 地址都保存不了，会直接提示原因。规则存在后端配置里（`rules.json`），和节点一起备份导出/导入，重启、切换节点后仍然有效。
  - 列表里可以删除，也可以点一下改直连/走代理，改完立即生效（后端会重启 Xray 应用新规则）。
  - 默认是 IP 分流，自定义域名是手动补充，适合纠正个别判错的网站；不引入 `geosite.dat`，体积不变。
- **测速**：先 TCP 延迟（3 次取最快），再用临时 Xray + SOCKS5 下载 1MB 小文件测速，超时 10–15 秒；失败节点标红。支持“一键测速全部节点”和“自动选最快节点”（按延迟升序、速度降序综合排序，自动切换）。
- **规则分流**：私有地址直连；国内 IP 直连（`geoip:cn`，用模块自带的 geoip.dat，约 2.9MB；不带 7.5MB 的 geosite.dat，域名分流不靠 geosite，只靠你手动加的自定义域名规则，以省体积）。
- **故障切换**：每 60 秒检查当前节点，连续 3 次不可达自动切到测速最快的备用节点。
- **服务守护**：Xray 挂了 30 秒内自动重启（5 分钟内最多 5 次）；Web 显示运行状态、流量（iptables 链计数）、日志。
- **备份**：导出 JSON 下载；导入支持上传 JSON 文件。

## 端口

| 用途 | 地址 |
|---|---|
| Web 管理 | 127.0.0.1:2019 |
| Socks5 | 127.0.0.1:10808 |
| HTTP 代理 | 127.0.0.1:10809 |
| 透明代理 | 12345（iptables REDIRECT） |

## 速度优化（已做）

mux 默认关闭（部分服务端不支持，先保证连通，需要时在 Web 里手动打开）；TCP keepalive 60s；代理模式下路由直连国内/私有地址，不走代理；日志只记 warning，无嗅探。节点列表默认按测速结果排序，最快的置顶。

**诚实说明**：节点速度上限取决于节点服务器和线路，模块只能选最快、减少本地损耗，不能把慢节点变快。

## Systemless 说明

纯 systemless，不写 `/system`，不替换系统文件，不改 boot。文件在 `/data/adb/modules/v2rayksu`，数据（节点/配置/日志）在 `/data/adb/v2rayksu`。禁用/卸载时自动停 Xray、清 iptables V2RAY 链和 ip rule/route。卸载默认**保留**节点配置（`nodes.json`），彻底清除请手动删除 `/data/adb/v2rayksu`。

## 卸载

KernelSU Manager 里删除模块并重启；或在 Web 里先关掉服务再卸载。

## 限制

- 仅 IPv4 透明代理，IPv6 流量直连（不经过代理）。
- 仅支持 vmess 节点（vless/trojan 等不在本次范围）。
- 临时 root：重启后必须重新 root，服务才会自动恢复。
- 不保证任何用户自备节点可用；节点失效请换节点或重新测速。
- 国家图标是根据备注/地址推断的简化标记，不是 IP 归属地查询；推断不出时显示通用地球图标。
- 自定义域名规则只按你填的域名匹配，不做 IP 归属地查询；`example.com` 只匹配本身，`*.example.com` 才匹配子域名。

## 排障

- 打不开 127.0.0.1:2019：确认已 root 且模块已启用、重启过；看 `/data/adb/v2rayksu/log/web.log`。
- 节点连不上：先在 Web 里点“测速”，延迟失败就是节点本身不可达；换节点或检查 UUID/地址/端口。
- **节点显示“不可用”但 v2rayNG 能用**：先点 Web 里的「诊断」→「刷新诊断」，看这几项：
  - `SO_MARK`：v1.0.5 起默认显示“已关闭（默认）”，这是正常的——mark 在 Android 上会触发策略路由导致 network is unreachable，所以默认不用。只有手动打开调试开关时才会显示可用/不可用。
  - `代理探活`：v1.0.5 起是 SOCKS CONNECT + TLS 握手都通过才算通过；如果显示 TLS 握手失败，说明 Xray 的 vmess 出站没连通。
  - `iptables 顺序`：如果显示异常，把诊断卡里的 iptables 链和“iptables 后端”那行一起发过来；也可以直接点“复制全部诊断”发过来。
  - `配置校验`：如果显示“未通过”，把里面的 Xray 报错原文发过来。
  - `最近日志`：看 Xray 有没有报错。
  - 节点卡片上现在会直接显示失败原因（如“直连失败：…；代理下载也失败：…”），把那行字发过来就能定位。
  - 另外可以把这三个文件发过来：`/data/adb/v2rayksu/xray.log`、`/data/adb/v2rayksu/log/web.log`、`/data/adb/v2rayksu/config.json`（config 里只有你自己的节点信息，发之前确认能接受）。
 - 某个网站走了错误的路（该直连的走了代理、该代理的直连了）：先确认是不是 IP 分流判错——在「自定义规则」里按域名加一条纠正规则，优先级最高，立即生效。
- 速度慢：点“自动选最快节点”；慢节点本身无法靠模块变快。

## 包体积

v1.0.5 最终 zip 15,935,385 字节（约 15.2MB，未压缩约 39.3MB），未超 20MB 上限。占比：Xray 内核 32MB（官方 arm64 二进制，无法再小）、geoip.dat 2.9MB（geoip:cn 规则必需的最小文件，已省掉 7.5MB 的 geosite.dat）、后端 2.69MB（Go 编译 `-s -w` + UPX 压缩，原 7.2MB）、Web UI 约 44KB（单文件内联，无图片/字体/CDN，含主题与国旗 SVG）。

进一步瘦身办法：去掉 geoip.dat（改用内置 IP 段近似分流，可省约 0.6MB 压缩后体积，但国内直连会变不准）；或换用更小的核心（如 sing-box，需重写配置生成逻辑，不在本次范围）。

## 示例节点（假数据，仅作格式参考，不能用）

```
vmess://eyJ2IjogIjIiLCAicHMiOiAi56S65L6L6IqC54K577yI5YGH5pWw5o2u77yJIiwgImlkIjogIjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU2NjY2Nzc4OCIsICJhaWQiOiAiMCIsICJzY3kiOiAiYXV0byIsICJuZXQiOiAidGNwIiwgInR5cGUiOiAibm9uZSIsICJob3N0IjogIiIsICJwYXRoIjogIiIsICJ0bHMiOiAiIiwgImFkZCI6ICIxMjcuMC4wLjEiLCAicG9ydCI6ICIxMDAwMCJ9
```
