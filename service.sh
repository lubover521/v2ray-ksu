#!/system/bin/sh
# service.sh - 开机后由 KernelSU 以 root 身份执行
# 只启动本模块的后端和 Xray，不修改任何系统文件。
MODDIR=${0%/*}
DATADIR=/data/adb/v2rayksu
LOGDIR=$DATADIR/log
mkdir -p "$LOGDIR"

# 等待开机完成（最多 120 秒；临时 root 下每次重新 root 后才会再次执行）
i=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
  sleep 2
  i=$((i + 1))
  [ "$i" -ge 60 ] && break
done

# 清掉上一次的残留进程（只杀本模块的两个进程）
pkill -f "$MODDIR/bin/v2ray-web" 2>/dev/null
pkill -f "$MODDIR/bin/xray" 2>/dev/null
sleep 1

# 启动 Web 后端（后端启动时会按上次状态恢复 Xray 和 iptables）
nohup "$MODDIR/bin/v2ray-web" -data "$DATADIR" -mod "$MODDIR" -port 2019 >> "$LOGDIR/web.log" 2>&1 &
echo "$(date '+%Y-%m-%d %H:%M:%S') service.sh: v2ray-web 已启动，管理地址 http://127.0.0.1:2019" >> "$LOGDIR/web.log"
