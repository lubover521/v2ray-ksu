# V2Ray KSU — KernelSU 系统级代理模块

一加 13T / arm64 / Android 15 / KernelSU 32680-5 适用。Xray-core v26.11.9。

## 安装

1. KernelSU Manager → 模块 → 从本地安装，选择 `v2ray-ksu.zip`
2. 重启手机（临时 root：重启后需重新获取 root，服务才会自动启动）
3. 手机浏览器打开 http://127.0.0.1:2019

## 用法

- **开关**：顶部大开关，启停 Xray 内核和透明代理。**没有选中节点时开关不可用**，避免误以为已生效；请先添加并点选一个节点。
- **当前节点**：状态卡里明确显示正在使用的节点——节点名/备注、地址:端口、vmess 协议、延迟和速度。节点列表里当前节点固定置顶，高亮边框 + “使用中”徽章 + 对勾；切换后状态卡和选中态立即更新。没选节点时状态卡明确显示“未选择节点”。
- **模式**：只有两个——全局代理 / 分应用，一键切换。
  - 全局：除排除应用外全部走代理；分应用：仅勾选的应用走代理。
  - **直连模式已取消（v1.0.1）**：想直连就直接关掉顶部总开关，服务停掉就是直连。
- **节点**：粘贴 `vmess://` 链接一键解析，也可手动填地址/端口/UUID/AlterID/加密/传输/TLS；支持多行批量粘贴和订阅链接导入（base64 订阅，自动去重）。
- **国家图标**：每个节点卡片和状态卡上都有国家/地区图标，根据节点备注/地址里的国家名或域名后缀推断（如香港、日本、新加坡、美国、英国、德国、韩国等 20 个常见国家/地区，用内联 SVG 简化国旗，不用 emoji、不联网）；推断不出来显示通用地球图标，不乱猜。卡片上同时保留节点名、地址、延迟、速度和选中态。
- **日间 / 夜间模式**：右上角太阳/月亮按钮切换，默认跟随系统，手动选择后记在浏览器 localStorage（纯前端偏好）。浅色和深色两套配色都完整覆盖卡片、文字、输入框、按钮、开关、列表和弹窗。
- **分应用**：列表直接显示**应用名 + 图标**，包名只作小字副标题；系统应用带“系统”徽章，可按 全部 / 用户应用 / 系统应用 筛选、按应用名或包名搜索。
  - 应用名获取：`pm list packages -U` 拿包名+UID，`pm list packages -U -s` 判定系统应用；再解析 APK 内二进制 AndroidManifest.xml 的 label（字面字符串直接取，`@string/app_name` 引用再查 resources.arsc），设备上有 aapt 时作兜底，最后才用包名最后一段派生。
  - 图标获取：从 APK（zip）里找 `res/mipmap-*/ic_launcher*.png|webp`，按密度挑一张，通过 `GET /api/icon?pkg=包名` 返回；找不到图标时显示首字母彩色头像。图标不联网下载、不打包图标库。
  - 首次加载会逐个解 APK（几百个应用约需十几秒），结果缓存到 `/data/adb/v2rayksu/apps_cache.json`，之后打开基本秒开；APK 更新后缓存自动失效；如需强制重扫可用后端 `GET /api/apps?refresh=1`。
  - **已知限制**：个别应用（特殊打包、拆分 APK、图标只在 split APK 里、标签用了非常规资源）可能只显示包名派生名或字母头像；这是真机未验证的已知限制，不是 bug，见下文“限制”。
- **测速**：先 TCP 延迟（3 次取最快），再用临时 Xray + SOCKS5 下载 1MB 小文件测速，超时 10–15 秒；失败节点标红。支持“一键测速全部节点”和“自动选最快节点”（按延迟升序、速度降序综合排序，自动切换）。
- **分应用**：搜索应用列表勾选；全局模式下银行/支付类默认排除（支付宝、微信、云闪付、各大银行等，可在 Web 里改）。
- **规则分流**：私有地址直连；国内 IP 直连（`geoip:cn`，用模块自带的 geoip.dat，约 2.9MB；不带 7.5MB 的 geosite.dat，域名分流未启用，以省体积）。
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

Xray 配置开启 mux（并发 8）、TCP keepalive（60s）；路由直连国内/私有地址，不走代理；日志只记 error，无嗅探。节点列表默认按测速结果排序，最快的置顶。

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
- 应用名/图标在真机（OnePlus 13T / Android 15）上未经验证：解析按 Android 通用格式实现（AXML 字面标签、resources.arsc 资源引用、APK 内 ic_launcher 图标），VM 上用手工构造的 APK 验证通过（字面标签、资源引用标签、图标提取、无图标 404、无标签兜底均正常）。真机上个别应用可能只显示包名派生名或字母头像；`dumpsys package` 在 Android 15 上不输出可读标签，故未用作解析手段。
- 国家图标是根据备注/地址推断的简化标记，不是 IP 归属地查询；推断不出时显示通用地球图标。

## 排障

- 打不开 127.0.0.1:2019：确认已 root 且模块已启用、重启过；看 `/data/adb/v2rayksu/log/web.log`。
- 节点连不上：先在 Web 里点“测速”，延迟失败就是节点本身不可达；换节点或检查 UUID/地址/端口。
- 某应用不走代理：确认模式是分应用且已勾选该应用，或全局模式下该应用不在排除列表。
- 速度慢：点“自动选最快节点”；慢节点本身无法靠模块变快。

## 包体积

v1.0.1 最终 zip 约 15.2 MiB（约 1596 万字节，未压缩 39.3MB），未超 20MB 上限。占比：Xray 内核 32MB（85%，官方 arm64 二进制，无法再小）、geoip.dat 2.9MB（geoip:cn 规则必需的最小文件，已省掉 7.5MB 的 geosite.dat）、后端 2.7MB（Go 编译 `-s -w` + UPX 压缩，原 7.3MB；比 v1.0.0 的 1.9MB 大了约 0.8MB，原因是新增的应用名/图标解析代码——AXML 与 resources.arsc 解析器）、Web UI 39KB（单文件内联，无图片/字体/CDN，含主题与国旗 SVG）。

进一步瘦身办法：去掉 geoip.dat（改用内置 IP 段近似分流，可省约 0.6MB 压缩后体积，但国内直连会变不准）；或换用更小的核心（如 sing-box，需重写配置生成逻辑，不在本次范围）。

## 示例节点（假数据，仅作格式参考，不能用）

```
vmess://eyJ2IjogIjIiLCAicHMiOiAi56S65L6L6IqC54K577yI5YGH5pWw5o2u77yJIiwgImlkIjogIjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU2NjY2Nzc4OCIsICJhaWQiOiAiMCIsICJzY3kiOiAiYXV0byIsICJuZXQiOiAidGNwIiwgInR5cGUiOiAibm9uZSIsICJob3N0IjogIiIsICJwYXRoIjogIiIsICJ0bHMiOiAiIiwgImFkZCI6ICIxMjcuMC4wLjEiLCAicG9ydCI6ICIxMDAwMCJ9
```
