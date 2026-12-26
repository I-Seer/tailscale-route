#!/bin/zsh
# Run only deliberately after the owner has verified emergency recovery.
# Does not start/re-register Helper, open the app, change PF or routes.
set -euo pipefail
[[ "$EUID" == 0 ]] || { print -u2 "管理员必须明确执行恢复。"; exit 2; }
ROOT="/Library/Application Support/tailscale-route"
HOLD="$ROOT/kill-switch-emergency-hold"
[[ -f "$HOLD" && ! -L "$HOLD" ]] || { print -u2 "没有可识别的应急暂停标记。"; exit 1; }
[[ ! -e "$ROOT/kill-switch-lock-v2.json" && ! -e /var/run/tailscale-route-killswitch.json && ! -e /var/run/tailscale-route-trusted-pf.json && ! -e "$ROOT/trusted-exit-intent.json" && ! -e "$ROOT/trusted-exit-lock.json" ]] || {
  print -u2 "仍有锁定或引用记录，必须人工核实之后再恢复。"; exit 1
}
if /bin/launchctl print system/com.tailscale-route.helper >/dev/null 2>&1; then
  print -u2 "项目 Helper 尚注册；不要自动恢复。"; exit 1
fi
# An anchor that was never loaded, or vanished once emptied, has no rules. Only a failed
# read of an anchor that its parent still lists is an error.
own_rules() {
  local scope="$1" out listed
  if out="$(/sbin/pfctl -a "$scope" -sr 2>/dev/null)"; then
    # macOS keeps emptied anchors listed as bare "anchor … {" / "}" lines: not rules.
    print -r -- "$out" | /usr/bin/sed -E '/^[[:space:]]*(anchor "[^"]*" all \{|\})?[[:space:]]*$/d'; return 0
  fi
  listed="$(/sbin/pfctl -a com.apple -s Anchors 2>/dev/null)" || return 1
  [[ "$listed" != *"${${scope%/\*}#com.apple/}"* ]] || return 1
}
for a in com.apple/250.TailscaleRouteKillSwitch com.apple/000.TailscaleRouteDenyOnly; do
  rules="$(own_rules "$a/*")" || exit 1
  [[ -z "$rules" ]] || { print -u2 "项目锚非空，停止。"; exit 1; }
done
/bin/launchctl enable system/com.tailscale-route.helper
/bin/rm -f "$HOLD"
print "已解除应急暂停。未启动程序；确认后由用户手动打开 App。"
