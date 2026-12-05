#!/system/bin/sh
# generate_xray_config.sh - 根据当前选中节点重新生成 Xray 配置
# 用法：sh generate_xray_config.sh
# 实际生成逻辑在后端里（v2ray-web genconfig），本脚本只是入口。
MODDIR=${0%/*}
MODDIR=${MODDIR%/scripts}
DATADIR=/data/adb/v2rayksu
exec "$MODDIR/bin/v2ray-web" genconfig -data "$DATADIR" -mod "$MODDIR"
