#!/system/bin/sh
# apply_iptables.sh - 手动应用透明代理规则（后端平时会自动调用）
# v1.0.5：SO_MARK 默认关闭，不再建 mark 放行规则；防环路只靠 UID 0/1000/1001
# 放行（v1.0.1 验证过的办法）。主用哪套 iptables 由探测决定：优先用持有
# -j V2RAY 的那套（nft / legacy 是两套独立规则表，v1.0.4 只认 PATH 里第
# 一个，一旦规则在另一套表里，清理和校验就全在和空气打架）。
# 用法：sh apply_iptables.sh
MODDIR=${0%/*}
MODDIR=${MODDIR%/scripts}

# 探测主用 iptables：含 -j V2RAY 的那套优先，其次含任意本模块/残留规则的那套，
# 都没有则用 PATH 里第一个可用的。
IPT=""
for C in iptables iptables-legacy; do
  command -v "$C" >/dev/null 2>&1 || continue
  if [ -z "$IPT" ]; then IPT="$C"; fi
  if $C -t nat -S OUTPUT 2>/dev/null | grep -qF -- "-A OUTPUT -p tcp -j V2RAY"; then IPT="$C"; break; fi
  if $C -t nat -S OUTPUT 2>/dev/null | grep -qE -- '-A OUTPUT -p tcp (-m owner --uid-owner [0-9]+|-m mark --mark [^ ]+) -j RETURN'; then IPT="$C"; fi
done
[ -z "$IPT" ] && IPT=iptables
echo "主用 iptables：$IPT"

sh "$MODDIR/scripts/clear_iptables.sh" 2>/dev/null

$IPT -t nat -N V2RAY 2>/dev/null || $IPT -t nat -F V2RAY
$IPT -t nat -A V2RAY -d 127.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 10.0.0.0/8 -j RETURN
$IPT -t nat -A V2RAY -d 172.16.0.0/12 -j RETURN
$IPT -t nat -A V2RAY -d 192.168.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -d 169.254.0.0/16 -j RETURN
$IPT -t nat -A V2RAY -p tcp -j REDIRECT --to-ports 12345
# 防环路的唯一防线：Xray/后端以 root 运行，system/radio 的流量也不进代理
$IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN
$IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 1000 -j RETURN
$IPT -t nat -A OUTPUT -p tcp -m owner --uid-owner 1001 -j RETURN
$IPT -t nat -A OUTPUT -p tcp -j V2RAY

# 校验：本模块 4 条规则每条恰好一份，且 3 条 RETURN 都在 -j V2RAY 之前；
# 链里也不能再有 mark RETURN 或应用 UID RETURN 残留。
fail=0
for R in "-p tcp -m owner --uid-owner 0 -j RETURN" "-p tcp -m owner --uid-owner 1000 -j RETURN" "-p tcp -m owner --uid-owner 1001 -j RETURN" "-p tcp -j V2RAY"; do
  n=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -cF -- "-A OUTPUT $R")
  [ "$n" -ne 1 ] && { echo "校验失败：规则出现 $n 次（应为 1 次）：$R"; fail=1; }
done
leftover=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -cE -- '-A OUTPUT -p tcp -m mark --mark [^ ]+ -j RETURN')
[ "$leftover" -ne 0 ] && { echo "校验失败：链里还有 $leftover 条 mark 残留规则"; fail=1; }
leftover=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -E -- '-A OUTPUT -p tcp -m owner --uid-owner [0-9]+ -j RETURN' | grep -vcE -- '--uid-owner (0|1000|1001) -j RETURN')
[ "$leftover" -ne 0 ] && { echo "校验失败：链里还有 $leftover 条应用 UID 残留规则"; fail=1; }
jump=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -nF -- "-A OUTPUT -p tcp -j V2RAY" | head -n 1 | cut -d: -f1)
for R in "-p tcp -m owner --uid-owner 0 -j RETURN" "-p tcp -m owner --uid-owner 1000 -j RETURN" "-p tcp -m owner --uid-owner 1001 -j RETURN"; do
  pos=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -nF -- "-A OUTPUT $R" | head -n 1 | cut -d: -f1)
  if [ -n "$pos" ] && [ -n "$jump" ] && [ "$pos" -gt "$jump" ]; then
    echo "校验失败：放行规则在 -j V2RAY 之后：$R"; fail=1
  fi
done
$IPT -t nat -L OUTPUT --line-numbers -n 2>/dev/null
[ "$fail" -eq 1 ] && { echo "iptables 顺序校验失败，请先运行 clear_iptables.sh 再重试"; exit 1; }
echo "iptables 已应用，顺序校验通过"
