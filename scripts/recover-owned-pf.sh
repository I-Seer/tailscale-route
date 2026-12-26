#!/bin/zsh
# Explicit local emergency operation for this project only. Never used by installer.
# Must be intentionally run by the machine owner, not as a startup hook.
set -euo pipefail
setopt EXTENDED_GLOB

[[ "$EUID" == 0 ]] || { print -u2 "本机应急恢复必须由管理员明确授权。"; exit 2; }
ROOT="/Library/Application Support/tailscale-route"
HOLD="$ROOT/kill-switch-emergency-hold"
LOCK="$ROOT/kill-switch-lock-v2.json"
RUNTIME="/var/run/tailscale-route-killswitch.json"
NATIVE_RUNTIME="/var/run/tailscale-route-trusted-pf.json"
NATIVE_INTENT="$ROOT/trusted-exit-intent.json"
# Sticky "locked" record of the native controller; cleared only after its rules are gone.
NATIVE_LOCK="$ROOT/trusted-exit-lock.json"
# The controllers are mutually exclusive. Ambiguous double ownership must not be guessed.
if [[ -e "$NATIVE_RUNTIME" || -e "$NATIVE_INTENT" ]]; then
  [[ ! -e "$RUNTIME" && ! -e "$LOCK" ]] || { print -u2 "同时存在旧/新保护记录，须人工核实。"; exit 1; }
  RUNTIME="$NATIVE_RUNTIME"
  LOCK="$NATIVE_INTENT"
fi
LABEL="com.tailscale-route.helper"
OLD_ANCHOR="com.apple/250.TailscaleRouteKillSwitch"
DENY_ANCHOR="com.apple/000.TailscaleRouteDenyOnly"
ANCHOR="$OLD_ANCHOR"

[[ -d "$ROOT" && ! -L "$ROOT" ]] || { print -u2 "项目系统目录不存在或不安全，停止。"; exit 2; }
# Clip re-entry at both layers: persistent project hold for new Helper, launchd
# disable + bootout for installed old/new Helper. Require both to succeed before
# clearing anything. The hold stays until a separate, intentional administrator resume.
umask 077
[[ ! -L "$HOLD" ]] || { print -u2 "应急标记为符号链接，停止。"; exit 2; }
echo "emergency-recovery; rearm explicitly after verified cleanup" > "$HOLD"
/bin/launchctl disable system/"$LABEL" || { print -u2 "无法禁止项目 Helper 重启；未清除规则。"; exit 1; }
disabled="$(/bin/launchctl print-disabled system)" || { print -u2 "无法核实禁止启动状态，未清除规则。"; exit 1; }
if ! /usr/bin/printf '%s\n' "$disabled" | /usr/bin/awk -v label="$LABEL" '$1 == "\"" label "\"" && $2 == "=>" && ($3 == "disabled" || $3 == "true") { found=1 } END { exit !found }'; then
  print -u2 "未确认项目 Helper 已禁止自动启动；未清规则。"; exit 1
fi
if /bin/launchctl print system/"$LABEL" >/dev/null 2>&1; then
  /bin/launchctl bootout system/"$LABEL" || { print -u2 "无法停止项目 Helper；未清除规则。"; exit 1; }
fi
stopped=0
for i in {1..30}; do
  if ! /bin/launchctl print system/"$LABEL" >/dev/null 2>&1; then
    processes="$(/bin/ps -axo comm=)" || { print -u2 "无法核实项目进程；未清除规则。"; exit 1; }
    if ! /usr/bin/printf '%s\n' "$processes" | /usr/bin/awk 'BEGIN{running=0} /(^|\/)tailscale-route-helper[[:space:]]*$/ {running=1} END{exit !running}'; then
      stopped=1; break
    fi
  fi
  /bin/sleep 0.2
done
[[ "${stopped:-0}" == 1 ]] || { print -u2 "项目 Helper 仍可能在运行；保留应急暂停及规则。"; exit 1; }

# An anchor that was never loaded, or vanished once emptied, has no rules. Only a failed
# read of an anchor that its parent still lists is an error.
own_rules() {
  local scope="$1" out listed
  if out="$(/sbin/pfctl -a "$scope" -sr 2>/dev/null)"; then
    # macOS keeps emptied anchors listed as bare "anchor … {" / "}" lines: not rules.
    print -r -- "$out" | /usr/bin/sed -E '/^[[:space:]]*(anchor "[^"]*" all \{|\})?[[:space:]]*$/d'; return 0
  fi
  scope="${scope%/\*}"
  listed="$(/sbin/pfctl -a "${scope%/*}" -s Anchors 2>/dev/null)" || return 0
  [[ "$listed" != *"${scope##*/}"* ]] || return 1
}

# Select only the previously recorded owned anchor. v73 legacy receipt has
# no explicit runtime anchorName; v74 records it. Never infer an unrelated name.
if [[ "$LOCK" == "$NATIVE_INTENT" ]]; then
  intent_anchor="$(/usr/bin/plutil -extract anchor raw -o - "$LOCK" 2>/dev/null || true)"
  runtime_anchor="$(/usr/bin/plutil -extract anchorName raw -o - "$RUNTIME" 2>/dev/null || true)"
  if [[ -n "$intent_anchor" && -n "$runtime_anchor" && "$intent_anchor" != "$runtime_anchor" ]]; then
    print -u2 "新旧自身锚记录不一致；不清理，保留暂停。"; exit 1
  fi
  recorded="${intent_anchor:-$runtime_anchor}"
  if [[ "$recorded" == "$DENY_ANCHOR" || "$recorded" == "$OLD_ANCHOR" ]]; then
    ANCHOR="$recorded"
  else
    print -u2 "无可靠自身锚归属记录；不猜测。"; exit 1
  fi
fi
# A second owned anchor with live rules would be ambiguous, not permission to flush it.
other="$OLD_ANCHOR"
[[ "$ANCHOR" == "$OLD_ANCHOR" ]] && other="$DENY_ANCHOR"
other_rules="$(own_rules "$other/*")" || exit 1
[[ -z "$other_rules" ]] || { print -u2 "另一项目锚仍有规则，归属不明，保留暂停。"; exit 1; }

# Capture *only* this project's own runtime receipt; never enumerate unrelated tokens.
token=""
uncertain=0
if [[ -e "$RUNTIME" ]]; then
  [[ -f "$RUNTIME" && ! -L "$RUNTIME" ]] || { print -u2 "PF 引用记录类型异常，停止。"; exit 1; }
  # -lint accepts property lists only and rejects every valid JSON file.
  /usr/bin/plutil -convert json -o /dev/null "$RUNTIME" >/dev/null || { print -u2 "PF 引用记录损坏，停止。"; exit 1; }
  token="$(/usr/bin/plutil -extract pfToken raw -o - "$RUNTIME" 2>/dev/null || true)"
  ambiguous="$(/usr/bin/plutil -extract acquisitionUncertain raw -o - "$RUNTIME" 2>/dev/null || true)"
  [[ "$ambiguous" != true || -n "$token" ]] || uncertain=1
  if [[ -n "$token" && "$token" != <-> ]]; then print -u2 "PF 引用格式不明，停止。"; exit 1; fi
elif [[ -e "$LOCK" ]]; then
  # A root-owned native receipt can prove a different kernel boot, in which
  # case prior volatile PF references no longer exist. Same/unknown boot is uncertain.
  prior_boot="$(/usr/bin/plutil -extract boot raw -o - "$LOCK" 2>/dev/null || true)"
  current_boot="$(/usr/sbin/sysctl -n kern.boottime 2>/dev/null || true)"
  if [[ "$LOCK" == "$NATIVE_INTENT" && -n "$prior_boot" && -n "$current_boot" && "$prior_boot" != "$current_boot" ]]; then
    uncertain=0
  else
    uncertain=1
  fi
fi

# Enumerate and validate only descendant anchors of the recorded project.
# Plan first, then clear ONLY filter rules, children before parent. Never -F all
# or -F states: state ownership is global, not guaranteed by anchor scope.
typeset -a owned_scopes=()
collect_own() {
  local scope="$1" depth="$2" rows line full rest
  [[ "$depth" -le 16 && ( "$scope" == "$ANCHOR" || "$scope" == "$ANCHOR/"* ) ]] || return 1
  rows="$(/sbin/pfctl -a "$scope" -s Anchors)" || return 1
  while IFS= read -r line; do
    line="${line##[[:space:]]#}"
    line="${line%%[[:space:]]#}"
    [[ -n "$line" ]] || continue
    full="$line"
    [[ "$full" == "$scope/"* ]] || full="$scope/$line"
    rest="${full#"$scope/"}"
    [[ -n "$rest" && "$rest" != */* && "$rest" != *[^A-Za-z0-9_.-]* && "$rest" != .* ]] || return 1
    collect_own "$full" "$((depth+1))" || return 1
  done <<< "$rows"
  owned_scopes+=("$scope")
}
collect_own "$ANCHOR" 0 || { print -u2 "自身嵌套锚目录无法核实，未清规则。"; exit 1; }
for scope in "${owned_scopes[@]}"; do
  /sbin/pfctl -a "$scope" -F rules || { print -u2 "自身过滤规则清理失败；保留恢复记录。"; exit 1; }
  rules="$(own_rules "$scope")" || exit 1
  [[ -z "$rules" ]] || { print -u2 "自身锚仍有过滤规则，保留恢复记录。"; exit 1; }
done
# Best effort, never blocks recovery: the pseudo-interface a crashed Helper created for
# its rejection log. Name and kernel index must both match this project's own record.
PFLOG_RECORD="/var/run/tailscale-route-pflog.json"
if [[ -f "$PFLOG_RECORD" && ! -L "$PFLOG_RECORD" && "$(/usr/bin/stat -f %u "$PFLOG_RECORD")" == 0 ]]; then
  log_name="$(/usr/bin/plutil -extract name raw -o - "$PFLOG_RECORD" 2>/dev/null || true)"
  log_index="$(/usr/bin/plutil -extract index raw -o - "$PFLOG_RECORD" 2>/dev/null || true)"
  if [[ "$log_name" == pflog(<1-15>) && "$log_index" == <1-> ]]; then
    live_index="$(/sbin/ifconfig -v "$log_name" 2>/dev/null | /usr/bin/sed -nE '1s/.* index ([0-9]+).*/\1/p' || true)"
    if [[ -z "$live_index" || "$live_index" != "$log_index" ]] || /sbin/ifconfig "$log_name" destroy; then
      /bin/rm -f "$PFLOG_RECORD"
    else
      print -u2 "日志接口 $log_name 未能移除（不影响网络，重启后消失）。"
    fi
  fi
fi
if [[ -n "$token" ]]; then
  if ! /sbin/pfctl -X "$token"; then
    print -u2 "本项目规则已清，但自身 PF 引用释放未确认；保留恢复记录。"; exit 1
  fi
elif [[ "$uncertain" == 1 ]]; then
  print -u2 "仅本项目规则已清；无可靠引用记录，不猜测 token，不禁用全局 PF。保留应急暂停和记录，请人工核对。"
  exit 1
fi

# No pending known/uncertain project reference. Remove only project receipts.
# Keep HOLD & launchd disabled until explicit verified rearm. Routes and other
# protections are untouched by this *minimal emergency* path.
/bin/rm -f "$RUNTIME" "$LOCK" "$NATIVE_LOCK"
print "项目专用 PF 锚点已清，已知项目引用已释放；Helper 暂停并禁止自动启动。"
print "尚未清除分流路由等设置。不要自动恢复 Helper；核对后由管理员明确恢复。"
