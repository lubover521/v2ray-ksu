#!/system/bin/sh
# uninstall.sh - 模块卸载时执行：停服务、清分流规则、恢复原状
# 注意：为安全起见，默认不删除 /data/adb/v2rayksu/nodes.json（你的节点配置），
# 如需彻底清除，卸载后手动删除 /data/adb/v2rayksu 即可。
MODDIR=${0%/*}
DATADIR=/data/adb/v2rayksu

pkill -f "$MODDIR/bin/xray" 2>/dev/null
pkill -f "$MODDIR/bin/v2ray-web" 2>/dev/null
pkill -f "bin/xray" 2>/dev/null
sleep 1

# 清理 iptables 分流（调用模块自带的清理脚本）
if [ -x "$MODDIR/scripts/clear_iptables.sh" ]; then
  sh "$MODDIR/scripts/clear_iptables.sh" 2>/dev/null
else
  for ipt in iptables iptables-legacy; do
    $ipt -t nat -D OUTPUT -p tcp -j V2RAY 2>/dev/null
    $ipt -t nat -F V2RAY 2>/dev/null
    $ipt -t nat -X V2RAY 2>/dev/null
  done
fi

# 清理 ip rule / 路由表（本模块使用时如有残留）
ip rule del fwmark 1 table 100 2>/dev/null
ip route flush table 100 2>/dev/null
