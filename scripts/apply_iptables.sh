#!/system/bin/sh
# apply_iptables.sh - 手动应用透明代理规则（后端平时会自动调用）
# v1.0.2：分应用已取消，只有自动分流——全部 TCP 流量进 V2RAY 链，
# Xray 按路由自动分流（私有地址直连、国内 IP 直连、国外走节点）。
# 不再用 owner 匹配做任何分流。Xray 自身出站流量靠 sockopt mark=1 打标，
# 这里在 OUTPUT 链先放行 mark=1 的包，避免它被重定向回自己造成环路。
# 用法：sh apply_iptables.sh
MODDIR=${0%/*}
MODDIR=${MODDIR%/scripts}
IPT=iptables
command -v iptables >/dev/null 2>&1 || IPT=iptables-legacy

sh "$MODDIR/scripts/clear_iptables.sh" 2>/dev/null

$IPT -t nat -N V2RAY 2>/dev/null || $IPT -t nat -F V2RAY
$IPT -t nat -A V2RAY -d 127.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 10.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 172.16.0.0/12 -j RETURN
$IPT -t nat -A V2RAY -d 192.168.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -d 169.254.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -p tcp -j REDIRECT --to-ports 12345
# 放行 Xray 自身（mark=1）的出站流量，其余全部进代理链
$IPT -t nat -A OUTPUT -p tcp -m mark --mark 1 -j RETURN
$IPT -t nat -A OUTPUT -p tcp -j V2RAY
echo "iptables 已应用：自动分流（国内直连，国外走代理）"
