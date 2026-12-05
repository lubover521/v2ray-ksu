#!/system/bin/sh
# apply_iptables.sh - 手动应用分流规则（后端平时会自动调用）
# 用法：sh apply_iptables.sh [global|perapp]
# 依赖后端生成的 /data/adb/v2rayksu/apps_uids.txt（每行一个 UID）和 mode.txt
MODDIR=${0%/*}
MODDIR=${MODDIR%/scripts}
DATADIR=/data/adb/v2rayksu
MODE=${1:-$(cat "$DATADIR/mode.txt" 2>/dev/null)}
[ -z "$MODE" ] && MODE=global
IPT=iptables
command -v iptables >/dev/null 2>&1 || IPT=iptables-legacy

sh "$MODDIR/scripts/clear_iptables.sh" 2>/dev/null
# v1.0.1 起取消直连模式：想直连请关掉总开关（服务停掉即直连）

$IPT -t nat -N V2RAY 2>/dev/null || $IPT -t nat -F V2RAY
$IPT -t nat -A V2RAY -d 127.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 10.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 172.16.0.0/12 -j RETURN
$IPT -t nat -A V2RAY -d 192.168.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -d 169.254.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -p tcp -j REDIRECT --to-ports 12345

if [ "$MODE" = "global" ]; then
  $IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN
  $IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 1000 -j RETURN
  $IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 1001 -j RETURN
  $IPT -t nat -A OUTPUT -p tcp -j V2RAY
else
  # perapp：只把 apps_uids.txt 里的 UID 送进代理
  while read -r UID; do
    [ -n "$UID" ] && $IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner "$UID" -j V2RAY
  done < "$DATADIR/apps_uids.txt" 2>/dev/null
fi
echo "iptables 已应用，模式：$MODE"
