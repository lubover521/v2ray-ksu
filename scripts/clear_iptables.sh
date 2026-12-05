#!/system/bin/sh
# clear_iptables.sh - 清理本模块创建的 V2RAY 链和 OUTPUT 跳转规则
# v1.0.5：清理范围扩大到全部历史残留——
#   1. 任何 mark RETURN 规则（-S 打印成 --mark 0x1，v1.0.4 的清理拿
#      --mark 1 精确匹配，永远认不出来，mark 规则越攒越多）；
#   2. 任何应用 UID RETURN 规则（v1.0.1 银行排除功能留下的 UID，
#      每个 apply 追加一次，用户实测攒了约 30 条）；
#   3. 本模块的 UID 0/1000/1001 RETURN 和 -j V2RAY。
# 两套 iptables 工具（nft / legacy 是两套独立规则表）都要扫。
for IPT in iptables iptables-legacy; do
  command -v "$IPT" >/dev/null 2>&1 || continue
  i=0
  while [ "$i" -lt 500 ]; do
    i=$((i + 1))
    # 从 -S 输出里取第一条属于本模块/历史残留的规则（精确写法），删掉；扫不到就停。
    # 注意：-S 输出里 mark 是十六进制（--mark 0x1），这里按“任意值”匹配；
    # UID 规则按“任意 UID”匹配，重建前本来就要全清。
    RULE=$($IPT -t nat -S OUTPUT 2>/dev/null | grep -E '^-A OUTPUT -p tcp (-m owner --uid-owner [0-9]+|-m mark --mark [^ ]+) -j RETURN$|^-A OUTPUT -p tcp -j V2RAY$' | head -n 1 | sed 's/^-A OUTPUT //')
    [ -z "$RULE" ] && break
    $IPT -t nat -D OUTPUT $RULE 2>/dev/null || break
  done
  $IPT -t nat -F V2RAY 2>/dev/null
  $IPT -t nat -X V2RAY 2>/dev/null
done
echo "iptables 已清理"
