#!/bin/zsh -f
# Build only. Run deliberately as the local user, never as root.
set -euo pipefail
umask 022
ROOT_DIR="${0:A:h:h}"
SCRATCH="$ROOT_DIR/.build/v83-b42"
OUT_DIR="$ROOT_DIR/dist/guard-v83-b42"
[[ "$EUID" != 0 ]] || { print -u2 "请用普通用户构建。"; exit 2; }
if (( $# > 1 )) || [[ $# == 1 && "${1:a}" != "$OUT_DIR" ]]; then
  print -u2 "输出目录固定为 $OUT_DIR"; exit 2
fi
[[ "${OUT_DIR:A}" == "$OUT_DIR" && "${SCRATCH:A}" == "$SCRATCH" ]] || { print -u2 "构建路径含符号链接，停止。"; exit 2; }
cd "$ROOT_DIR"
if /usr/bin/grep -Fq 'TailscaleRouteSingleProcess' scripts/recover-network.sh; then
  print -u2 "不能打包 b38 旧恢复入口，请使用 b42 的后台恢复脚本。"; exit 2
fi
/usr/bin/plutil -lint Resources/AppInfo.plist Resources/com.tailscale-route.helper.plist
swift build --disable-sandbox -c release --product tailscale-route --scratch-path "$SCRATCH"
swift build --disable-sandbox -c release --product tailscale-route-helper --scratch-path "$SCRATCH"
BIN="$(swift build --disable-sandbox -c release --scratch-path "$SCRATCH" --show-bin-path)"
/bin/mkdir -p "$OUT_DIR"
work="$(/usr/bin/mktemp -d "$SCRATCH/package.XXXXXXXX")"
APP="$work/tailscale-route.app"
/bin/mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/Recovery" "$APP/Contents/Library/LaunchDaemons"
/usr/bin/install -m 0644 Resources/AppInfo.plist "$APP/Contents/Info.plist"
/usr/bin/install -m 0644 Resources/com.tailscale-route.helper.plist "$APP/Contents/Library/LaunchDaemons/"
/usr/bin/install -m 0755 "$BIN/tailscale-route" "$APP/Contents/MacOS/tailscale-route"
/usr/bin/install -m 0755 "$BIN/tailscale-route-helper" "$APP/Contents/MacOS/tailscale-route-helper"
/usr/bin/install -m 0755 scripts/{recover-network,recover-owned-pf,resume-after-recovery}.sh "$APP/Contents/Resources/Recovery/"

sign_options=(--force --options runtime)
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  sign_options+=(--timestamp --sign "$CODESIGN_IDENTITY")
else
  sign_options+=(--sign -)
fi
/usr/bin/codesign "${sign_options[@]}" --identifier com.tailscale-route.helper "$APP/Contents/MacOS/tailscale-route-helper"
/usr/bin/codesign "${sign_options[@]}" "$APP"
/usr/bin/codesign --verify --all-architectures --strict --test-requirement='=identifier "com.tailscale-route.helper"' "$APP/Contents/MacOS/tailscale-route-helper"
/usr/bin/codesign --verify --all-architectures --strict --deep --test-requirement='=identifier "com.tailscale-route.app"' "$APP"
(
  cd "$work"
  /usr/bin/shasum -a 256 tailscale-route.app/Contents/{Info.plist,MacOS/tailscale-route,MacOS/tailscale-route-helper} \
    tailscale-route.app/Contents/Library/LaunchDaemons/com.tailscale-route.helper.plist \
    tailscale-route.app/Contents/Resources/Recovery/{recover-network,recover-owned-pf,resume-after-recovery}.sh \
    tailscale-route.app/Contents/_CodeSignature/CodeResources > SHA256SUMS.txt
)
# Replace only the fixed output from this builder. Keep the prior build in
# the scratch directory until both new artifacts have been produced.
for name in tailscale-route.app SHA256SUMS.txt; do
  [[ ! -L "$OUT_DIR/$name" ]] || { print -u2 "拒绝替换链接 $name"; exit 1; }
  if [[ -e "$OUT_DIR/$name" ]]; then /bin/mv "$OUT_DIR/$name" "$work/previous-$name"; fi
  /bin/mv "$work/$name" "$OUT_DIR/$name"
done
print "已生成 b42 菜单程序与随包后台服务 $OUT_DIR/tailscale-route.app"
