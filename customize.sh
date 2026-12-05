#!/system/bin/sh
# customize.sh - KernelSU 模块安装脚本（仅安装时运行一次）
# 纯 systemless：只写模块目录和 /data/adb/v2rayksu，不写 /system，不改 boot。

ui_print "------------------------------"
ui_print " V2Ray KSU v1.0.2"
ui_print " Xray-core v26.11.9 (arm64)"
ui_print "------------------------------"

# 1. 架构检查：只支持 arm64
ABI=$(getprop ro.product.cpu.abi 2>/dev/null)
if [ "$ABI" != "arm64-v8a" ]; then
  ui_print "! 错误：本模块只支持 arm64-v8a，当前是 $ABI"
  abort "不支持的架构：$ABI"
fi
ui_print "- 架构检查通过：$ABI"

# 2. KernelSU 检查
if [ -z "$KSU" ] && [ ! -d /data/adb/ksu ]; then
  ui_print "! 警告：未检测到 KernelSU 环境，仍继续安装"
else
  ui_print "- KernelSU 环境正常"
fi

# 3. 权限（systemless，全部在模块目录内）
ui_print "- 设置文件权限"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/xray" 0 0 0755
set_perm "$MODPATH/bin/v2ray-web" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/scripts/apply_iptables.sh" 0 0 0755
set_perm "$MODPATH/scripts/clear_iptables.sh" 0 0 0755
set_perm "$MODPATH/scripts/generate_xray_config.sh" 0 0 0755

# 4. 数据目录（节点配置存在这里，卸载模块时默认保留）
mkdir -p /data/adb/v2rayksu/log
chmod 0755 /data/adb/v2rayksu

ui_print "- 安装完成，重启后生效"
ui_print "- 管理地址：http://127.0.0.1:2019"
ui_print "------------------------------"
