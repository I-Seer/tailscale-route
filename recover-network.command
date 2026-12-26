#!/bin/zsh
# 双击恢复网络：解除防直连保护并移除分流。
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
"$SCRIPT_DIR/scripts/recover-network.sh"
code=$?
if [[ -e "/Library/Application Support/tailscale-route/kill-switch-emergency-hold" ]]; then
  print "\ntailscale-route 目前处于应急暂停，不会自动启动。"
  print "检查好节点、要重新使用时，在终端执行："
  print "sudo '$SCRIPT_DIR/scripts/resume-after-recovery.sh'"
fi
print; read -r "?按回车关闭…"
exit "$code"
