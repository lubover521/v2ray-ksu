#!/system/bin/sh
# clear_iptables.sh - 清理本模块创建的 V2RAY 链和 OUTPUT 跳转规则
for IPT in iptables iptables-legacy; do
  command -v "$IPT" >/dev/null 2>&1 || continue
  # 先删 OUTPUT 里指向 V2RAY 的规则（循环删，直到没有）
  while $IPT -t nat -C OUTPUT -p tcp -j V2RAY 2>/dev/null; do
    $IPT -t nat -D OUTPUT -p tcp -j V2RAY 2>/dev/null
  done
  $IPT -t nat -F V2RAY 2>/dev/null
  $IPT -t nat -X V2RAY 2>/dev/null
done
ip rule del fwmark 1 table 100 2>/dev/null
ip route flush table 100 2>/dev/null
echo "iptables 已清理"
