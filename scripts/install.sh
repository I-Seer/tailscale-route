#!/bin/zsh -f
# Manual installation. An explicitly confirmed install provisions only the
# DNS identity and the bundle. No service registration or network changes.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
unset CDPATH PERL5LIB PERL5OPT
umask 077
ROOT_DIR="${0:A:h:h}"
OUT_DIR="$ROOT_DIR/dist/guard-v83-b42"
SOURCE="$OUT_DIR/tailscale-route.app"
DEST="/Applications/tailscale-route.app"
APP_ROOT="/Library/Application Support/tailscale-route"

fail_install() { print -u2 -r -- "$1"; exit 1; }
upgrade_pid=""
upgrade_version=""
if [[ $# == 4 && ( "$1" == --upgrade-b41 || "$1" == --upgrade-b42 ) && "$4" == --confirm-local-maintenance ]]; then
  upgrade_version="${1#--upgrade-b}"
  [[ "$2" == <2-999999> ]] || fail_install "未指定有效的菜单进程。"
  upgrade_pid="$2"
  set -- --install-only "$3" "$4"
fi
if [[ $# == 1 && "$1" == "--verify-only" ]]; then
  check_only=1
else
  check_only=0
if [[ $# != 3 || "${1:-}" != --install-only || "${3:-}" != --confirm-local-maintenance ]]; then
  print -u2 "未安装。首次安装会创建本机 DNS 服务账户 _tsroute_dns，无登录密码、无交互式终端，仅使用 nobody 主组。"
  print -u2 "确认创建账户、旧版已退出且候选包通过核对后，管理员可执行"
  print -u2 "sudo '$ROOT_DIR/scripts/install.sh' --install-only '$SOURCE' --confirm-local-maintenance"
  exit 2
fi
[[ "$EUID" == 0 ]] || fail_install "请由本机管理员明确执行安装。"
[[ "${2:a}" == "$SOURCE" && "${2:A}" == "$SOURCE" && ! -L "$SOURCE" ]] ||
  fail_install "只接受本项目的 dist/guard-v83-b42/tailscale-route.app，路径不能包含链接。"
[[ -d /Applications && ! -L /Applications && ! -L "$DEST" && ( ! -e "$DEST" || -d "$DEST" ) ]] ||
  fail_install "安装目标路径异常。"

fi

# The allowlist includes every directory and file in the signed bundle.
# Never recursively copy an unprivileged directory into /Applications.
daemon_plist=Contents/Library/LaunchDaemons/com.tailscale-route.helper.plist
bundle_dirs=(Contents Contents/MacOS Contents/Library Contents/Library/LaunchDaemons
             Contents/Resources Contents/Resources/Recovery Contents/_CodeSignature)
bundle_files=(Contents/Info.plist Contents/MacOS/tailscale-route Contents/MacOS/tailscale-route-helper
              "$daemon_plist" Contents/Resources/Recovery/{recover-network,recover-owned-pf,resume-after-recovery}.sh
              Contents/_CodeSignature/CodeResources)

bundle_mode() {
  case "$1" in
    Contents/Info.plist|"$daemon_plist"|Contents/_CodeSignature/CodeResources) print 644 ;;
    *) print 755 ;;
  esac
}

verify_bundle() {
  local app="$1" phase="$2" item entry mode perms listing plist
  local -a entries
  [[ -d "$app" && ! -L "$app" ]] || fail_install "应用包不存在或为链接。"
  for item in "${bundle_dirs[@]}"; do
    [[ -d "$app/$item" && ! -L "$app/$item" ]] || fail_install "目录缺失或为链接 $item"
  done
  for item in "${bundle_files[@]}"; do
    entry="$app/$item"
    [[ -f "$entry" && ! -L "$entry" && "$(/usr/bin/stat -f '%l' "$entry")" == 1 ]] ||
      fail_install "文件缺失、为链接或有多个硬链接 $item"
  done
  entries=("$app"/**/*(DN))
  (( ${#entries} == ${#bundle_dirs} + ${#bundle_files} )) || fail_install "应用包中有额外文件或目录。"
  if [[ "$phase" == installed ]]; then
    for item in '' "${bundle_dirs[@]}" "${bundle_files[@]}"; do
      entry="$app${item:+/$item}"
      mode="$(bundle_mode "$item")"
      perms="$(/usr/bin/stat -f '%u:%g:%OLp' "$entry")" || fail_install "无法读取权限 $entry"
      [[ "$perms" == "0:0:$mode" ]] || fail_install "属主、属组或权限异常 $entry ($perms)"
      # ls -e prints each ACL entry on its own line. All paths are fixed.
      listing="$(/bin/ls -lde "$entry")" || fail_install "无法核对 ACL $entry"
      [[ "$listing" != *$'\n'* ]] || fail_install "安装目录或文件仍有 ACL $entry"
    done
  fi
  plist="$app/Contents/Info.plist"
  [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$plist")" == com.tailscale-route.app &&
     "$(/usr/bin/plutil -extract CFBundleExecutable raw -o - "$plist")" == tailscale-route &&
     "$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$plist")" == 42 ]] ||
    fail_install "应用标识、主程序或版本不符合 b42。"
  plist="$app/$daemon_plist"
  [[ "$(/usr/bin/plutil -extract Label raw -o - "$plist")" == com.tailscale-route.helper &&
     "$(/usr/bin/plutil -extract BundleProgram raw -o - "$plist")" == Contents/MacOS/tailscale-route-helper &&
     "$(/usr/bin/plutil -extract RunAtLoad raw -expect bool -o - "$plist")" == true &&
     "$(/usr/bin/plutil -extract KeepAlive json -o - "$plist")" == '{"SuccessfulExit":false}' ]] ||
    fail_install "随包后台服务的路径、标识或启动条件不符合 b42。"
  /usr/bin/codesign --verify --strict --all-architectures --test-requirement='=identifier "com.tailscale-route.helper"' "$app/Contents/MacOS/tailscale-route-helper" ||
    fail_install "后台服务签名校验失败 $app"
  /usr/bin/codesign --verify --deep --strict --all-architectures --test-requirement='=identifier "com.tailscale-route.app"' "$app" ||
    fail_install "应用签名校验失败 $app"
  # Compare only fixed, known files. Never let a user-supplied checksum file
  # choose paths for a privileged process to read.
  local actual
  actual="$(cd "${app:h}" && /usr/bin/shasum -a 256 "${(@)bundle_files/#/tailscale-route.app/}")" ||
    fail_install "无法计算应用文件摘要。"
  [[ "$actual" == "$manifest" ]] || fail_install "文件与本次构建的 SHA256SUMS.txt 不符。"
}

# Only inspect the previous release. Even on failure the installer never
# disables launchd jobs or clears anchors, tokens, states or configuration.
check_old_installation() {
  local record info service_status processes scope out parent name list ledger
  [[ ! -L "$APP_ROOT" ]] || fail_install "系统配置目录为链接，停止安装。"
  for record in "$APP_ROOT"/{kill-switch-lock-v2.json,kill-switch-emergency-hold,trusted-exit-intent.json,trusted-exit-lock.json} \
                /var/run/tailscale-route-{killswitch,trusted-pf,pflog}.json; do
    [[ ! -e "$record" && ! -L "$record" ]] || fail_install "仍有旧版保护或应急记录，请先完成原版恢复 $record"
  done
  if info="$(/bin/launchctl print system/com.tailscale-route.helper 2>&1)"; then
    fail_install "旧版后台服务仍在注册，请先通过旧版菜单退出并移除分流。"
  else
    service_status=$?
  fi
  # A clean b37 exit unregisters the helper. The not-found status is
  # independent of the console user's localization.
  [[ "$service_status" == 113 || "$info" == *'Could not find service'* || "$info" == *'No such process'* ]] ||
    fail_install "无法确认旧版后台服务已退出 $info"
  processes="$(/bin/ps -axo comm=)" || fail_install "无法读取进程列表。"
  if /usr/bin/awk '/(^|\/)tailscale-route(-helper)?[[:space:]]*$/ {found=1} END {exit !found}' <<< "$processes"; then
    fail_install "旧版程序或后台服务仍在运行，请先完成退出。"
  fi
  ledger="$APP_ROOT/last-success.json"
  if [[ -e "$ledger" || -L "$ledger" ]]; then
    [[ -f "$ledger" && ! -L "$ledger" ]] || fail_install "旧版路由账本类型异常。"
    /usr/bin/plutil -convert json -o /dev/null "$ledger" || fail_install "旧版路由账本不可读。"
    for name in managedRoutes managedIPv6Routes managedDomainIPv4Routes managedDomainIPv6Routes \
                managedExitNodeEndpointRoutes managedDNSServerRoutes managedExternalGatewayRoutes pendingExternalRouteRestorations; do
      if list="$(/usr/bin/plutil -extract "$name" json -o - "$ledger" 2>/dev/null)" && [[ "$list" != '[]' ]]; then
        fail_install "旧版账本仍有待清理的路由 $name"
      fi
    done
    if /usr/bin/plutil -extract tailscalePreferenceLease json -o /dev/null "$ledger" 2>/dev/null; then
      fail_install "旧版尚未恢复 Tailscale 偏好，请先完成恢复。"
    fi
  fi
  ledger="$APP_ROOT/resolved-domain-routes.json"
  if [[ -e "$ledger" || -L "$ledger" ]]; then
    [[ -f "$ledger" && ! -L "$ledger" && "$(/usr/bin/plutil -convert json -o - "$ledger")" == '[]' ]] ||
      fail_install "整域 DNS 路由账本仍有残留或无法核实，请先完成旧版清理。"
  fi
  for scope in com.apple/250.TailscaleRouteKillSwitch com.apple/000.TailscaleRouteDenyOnly; do
    for name in "$scope" "$scope/*"; do
      if out="$(/sbin/pfctl -a "$name" -sr 2>/dev/null)"; then
        # Empty children may remain listed until reboot.
        list="$(/usr/bin/sed -E '/^[[:space:]]*(anchor "[^"]*" all \{|\})?[[:space:]]*$/d' <<< "$out")"
        [[ -z "$list" ]] || fail_install "旧版仍有过滤规则，请先完成恢复 $name"
      else
        parent="$(/sbin/pfctl -a com.apple -s Anchors 2>/dev/null)" || fail_install "无法读取防火墙锚点，停止安装。"
        [[ "$parent" != *"${scope#com.apple/}"* ]] || fail_install "旧版锚点状态无法确认 $name"
      fi
    done
  done
}

# DNS identity. Only the administrator-confirmed branch below calls these
# functions. A previous installation is verified, never repaired in place.
dns_name=_tsroute_dns
dns_record="/Users/$dns_name"
dns_real_name="tailscale-route DNS resolver"
dns_marker="com.tailscale-route.dns-resolver.v1"

dns_attribute() {
  local key="dsAttrTypeStandard:$1"
  [[ "$(/usr/bin/plutil -extract "$key" raw -expect array -o - - <<< "$dns_plist")" == 1 ]] || return 1
  /usr/bin/plutil -extract "$key.0" raw -expect string -o - - <<< "$dns_plist"
}

dns_has_attribute() {
  /usr/bin/plutil -type "dsAttrTypeStandard:$1" - <<< "$dns_plist" >/dev/null 2>&1 ||
    /usr/bin/plutil -type "dsAttrTypeNative:$1" - <<< "$dns_plist" >/dev/null 2>&1
}

dns_search() {
  /usr/bin/dscl . -search "$1" "$2" "$3" || return 1
}

dns_only_match() {
  local matches
  matches="$(dns_search /Users "$1" "$2")" || return 1
  /usr/bin/awk -v name="$dns_name" -v key="$1" '
    match($0, "[[:space:]]+" key "[[:space:]]*=") {
      n++; if (substr($0, 1, RSTART-1) != name) wrong = 1
    }
    END { exit !(n == 1 && !wrong) }
  ' <<< "$matches"
}

dns_uid_free() {
  local matches
  matches="$(dns_search /Users UniqueID "$1")" || fail_install "无法核对本机 UID。"
  [[ -z "$matches" ]] && /usr/bin/perl -e 'exit defined getpwuid($ARGV[0]) ? 1 : 0' "$1"
}

verify_dns_identity() {
  local dns_plist uid_value guid field groups
  dns_plist="$(/usr/bin/dscl -plist . -read "$dns_record" RecordName RealName Comment GeneratedUID \
    UniqueID PrimaryGroupID NFSHomeDirectory UserShell AuthenticationAuthority IsHidden Password)" ||
    fail_install "无法核实本机 DNS 账户。未修改已有账户。"
  uid_value="$(dns_attribute UniqueID)" || fail_install "DNS 账户 UID 不唯一或无法确认。"
  guid="$(dns_attribute GeneratedUID)" || fail_install "无法确认 DNS 账户的目录标识。"
  [[ "$uid_value" == [34][0-9][0-9] && "$uid_value" == "$1" &&
     "$(dns_attribute RecordName)" == "$dns_name" && "$(dns_attribute RealName)" == "$dns_real_name" &&
     "$(dns_attribute Comment)" == "$dns_marker" && "$(dns_attribute PrimaryGroupID)" == "-2" &&
     "$(dns_attribute NFSHomeDirectory)" == /var/empty && "$(dns_attribute UserShell)" == /usr/bin/false &&
     "$(dns_attribute Password)" == '*' && "$guid" =~ '^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$' ]] ||
    fail_install "同名账户的标识或权限不符合专用 DNS 账户要求，拒绝使用或改写。"
  for field in AuthenticationAuthority IsHidden; do
    if dns_has_attribute "$field"; then
      fail_install "DNS 账户存在未预期的目录属性 $field，拒绝使用。"
    fi
  done
  dns_only_match UniqueID "$uid_value" && dns_only_match Comment "$dns_marker" &&
    dns_only_match GeneratedUID "$guid" || fail_install "DNS 账户的 UID 或标识与其他本机记录冲突。"
  groups="$(dns_search /Groups GroupMembership "$dns_name")" || fail_install "无法核实账户组成员。"
  [[ -z "$groups" ]] || fail_install "DNS 账户存在额外组成员关系。"
  groups="$(dns_search /Groups GroupMembers "$guid")" || fail_install "无法核实目录组成员。"
  [[ -z "$groups" ]] || fail_install "DNS 账户存在额外目录组成员关系。"
  # Directory registrations can take a moment to become visible in libc.
  for attempt in {1..12}; do
    if /usr/bin/perl -e '
      my ($name, $id, $marker) = @ARGV;
      my @byname = getpwnam($name);
      my @byid = getpwuid($id);
      for my $u (\@byname, \@byid) {
        exit 1 unless @$u && $u->[0] eq $name && $u->[2] == $id && $u->[3] == 4294967294
          && $u->[6] eq $marker && $u->[7] eq "/var/empty" && $u->[8] eq "/usr/bin/false";
      }
    ' "$dns_name" "$uid_value" "$dns_real_name"; then
      groups="$(/usr/bin/id -G "$dns_name")" || fail_install "无法确认 DNS 账户有效组。"
      [[ " $groups " != *" 0 "* && " $groups " != *" 80 "* ]] || fail_install "DNS 账户具有管理权限，停止安装。"
      return 0
    fi
    /bin/sleep 0.25
  done
  fail_install "系统尚未按名称和 UID 一致识别 DNS 账户，未确认安装。"
}

ensure_dns_identity() {
  [[ "$check_only" == 0 && "$EUID" == 0 ]] || fail_install "无管理员安装确认，跳过账户操作。"
  [[ -d /var/empty && ! -L /var/empty && -x /usr/bin/false && ! -L /usr/bin/false &&
     "$(/usr/bin/dscl . -read /Groups/nobody PrimaryGroupID)" == 'PrimaryGroupID: -2' ]] ||
    fail_install "系统 nobody 组、空主目录或禁用登录的 shell 不符合要求。"
  local dns_plist uid_value candidate result field guid
  if result="$(/usr/bin/dscl -plist . -read "$dns_record" RecordName UniqueID 2>&1)"; then
    dns_plist="$result"
    uid_value="$(dns_attribute UniqueID)" || fail_install "同名账户缺少唯一 UID，未改写。"
  else
    [[ "$result" == *'eDSRecordNotFound'* ]] || fail_install "本机目录查询失败，未创建账户。"
    # Reject renamed installations, aliases and any reserved memberships.
    for field in RecordName Comment RealName; do
      case "$field" in
        RecordName) candidate="$dns_name" ;;
        Comment) candidate="$dns_marker" ;;
        RealName) candidate="$dns_real_name" ;;
      esac
      result="$(dns_search /Users "$field" "$candidate")" || fail_install "无法确认账户标识是否可用。"
      [[ -z "$result" ]] || fail_install "DNS 服务名称或标记已属于另一账户，不改写已有记录。"
    done
    result="$(dns_search /Groups GroupMembership "$dns_name")" || fail_install "无法核实预留组成员关系。"
    [[ -z "$result" ]] || fail_install "DNS 服务名称已有组成员关系。"
    /usr/bin/perl -e 'exit defined getpwnam($ARGV[0]) ? 1 : 0' "$dns_name" ||
      fail_install "系统已占用 DNS 服务名称，未创建本机账户。"
    uid_value=""
    for candidate in {499..300}; do
      if dns_uid_free "$candidate"; then uid_value="$candidate"; break; fi
    done
    [[ -n "$uid_value" ]] || fail_install "300–499 范围内没有可用的独立 UID。"
    print "将创建 DNS 专用账户 $dns_name，UID $uid_value，主组 nobody，主目录 /var/empty，无交互登录。"
    # Create a bare record first, with no UID. Never write any field of an
    # already populated account. Commit the UID last, after a second check.
    /usr/bin/dscl . -create "$dns_record" || fail_install "无法创建 DNS 账户，未替换应用。"
    dns_plist="$(/usr/bin/dscl -plist . -read "$dns_record" RecordName UniqueID RealName Comment PrimaryGroupID \
      UserShell NFSHomeDirectory AuthenticationAuthority IsHidden Password GeneratedUID)" || fail_install "无法确认新建记录，停止安装。"
    [[ "$(dns_attribute RecordName)" == "$dns_name" ]] || fail_install "新建目录记录的名称无法确认。"
    for field in UniqueID RealName Comment PrimaryGroupID UserShell NFSHomeDirectory AuthenticationAuthority IsHidden; do
      if dns_has_attribute "$field"; then
        fail_install "检测到已有账户属性，停止安装，保留记录。"
      fi
    done
    if dns_has_attribute Password; then
      [[ "$(dns_attribute Password)" == '*' ]] || fail_install "新建记录已有认证信息，未改写。"
    else
      /usr/bin/dscl . -create "$dns_record" Password '*'
    fi
    if ! dns_has_attribute GeneratedUID; then
      guid="$(/usr/bin/uuidgen)"
      /usr/bin/dscl . -create "$dns_record" GeneratedUID "$guid"
    fi
    /usr/bin/dscl . -create "$dns_record" UserShell /usr/bin/false
    /usr/bin/dscl . -create "$dns_record" NFSHomeDirectory /var/empty
    /usr/bin/dscl . -create "$dns_record" PrimaryGroupID -2
    /usr/bin/dscl . -create "$dns_record" RealName "$dns_real_name"
    /usr/bin/dscl . -create "$dns_record" Comment "$dns_marker"
    dns_uid_free "$uid_value" || fail_install "UID 选择后已被占用，未分配冲突 UID。"
    /usr/bin/dscl . -create "$dns_record" UniqueID "$uid_value"
  fi
  verify_dns_identity "$uid_value"
  print "已核实本机 DNS 账户 $dns_name，UID $uid_value。"
}

[[ -f "$OUT_DIR/SHA256SUMS.txt" && ! -L "$OUT_DIR/SHA256SUMS.txt" ]] || fail_install "缺少构建摘要。"
manifest="$(<"$OUT_DIR/SHA256SUMS.txt")"
verify_bundle "$SOURCE" source
if [[ "$check_only" == 1 ]]; then
  print "候选包、后台配置、恢复资源、签名和文件摘要核对通过。未安装或启动。"
  exit 0
fi
check_upgrade_target() {
  if [[ -z "$upgrade_pid" ]]; then check_old_installation; return; fi
  [[ "$(/bin/ps -p "$upgrade_pid" -o comm=)" == "$DEST/Contents/MacOS/tailscale-route" &&
     "$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$DEST/Contents/Info.plist")" == "$upgrade_version" &&
     "$(/usr/bin/stat -f '%u' "$DEST/Contents/MacOS/tailscale-route")" == 0 ]] ||
    fail_install "当前运行的菜单进程与待升级的版本不符。"
  /usr/bin/codesign --verify --deep --strict --test-requirement='=identifier "com.tailscale-route.app"' "$DEST" ||
    fail_install "无法确认待升级版本的签名，未退出旧版。"
}
check_upgrade_target

# Only newly-created paths under a private, same-volume directory are changed.
# The previous app stays intact for rollback. Settings are never replaced.
workspace="$(/usr/bin/mktemp -d /Applications/.tailscale-route-rollback-XXXXXXXX)"
/bin/chmod -N "$workspace"
/usr/sbin/chown root:wheel "$workspace"
/bin/chmod 700 "$workspace"
staged="$workspace/tailscale-route.app"
backup="$workspace/previous.app"
for item in '' "${bundle_dirs[@]}"; do
  entry="$staged${item:+/$item}"
  /usr/bin/install -d -o root -g wheel -m 0755 "$entry"
  /bin/chmod -N "$entry"
done
for item in "${bundle_files[@]}"; do
  /usr/bin/install -o root -g wheel -m "$(bundle_mode "$item")" "$SOURCE/$item" "$staged/$item"
  /bin/chmod -N "$staged/$item"
done
verify_bundle "$staged" installed
check_upgrade_target

# Serialize local provisioning. The lock is ours only if mkdir succeeds.
# A failed installation never removes an account, even a partial record.
dns_lock=/private/var/db/com.tailscale-route.dns-install.lock
/bin/mkdir "$dns_lock" || fail_install "另一次安装正在进行或安装锁仍在，未修改账户。"
trap '/bin/rmdir "$dns_lock"; print -u2 "账户核验未完成，未替换应用。保留已有记录供管理员核对。"' EXIT
trap 'exit 1' HUP INT TERM
ensure_dns_identity
"$staged/Contents/MacOS/tailscale-route-helper" --check-dns-identity ||
  fail_install "专用进程降权或读取配置失败，未退出旧版。"
/bin/rmdir "$dns_lock"
trap - EXIT HUP INT TERM
if [[ -n "$upgrade_pid" ]]; then
  check_upgrade_target
  /bin/kill -TERM "$upgrade_pid" || fail_install "旧版未能正常退出。"
  n=0
  while /bin/kill -0 "$upgrade_pid" 2>/dev/null || /bin/launchctl print system/com.tailscale-route.helper >/dev/null 2>&1; do
    (( ++n < 160 )) || fail_install "旧版清理尚未完成，未替换应用。"
    /bin/sleep 0.2
  done
fi
check_old_installation

rollback_install() {
  set +e
  if [[ ! -e "$staged" && -d "$DEST" && ! -L "$DEST" ]]; then
    /bin/mv "$DEST" "$workspace/rejected.app"
  fi
  if [[ -d "$backup" && ! -L "$backup" && ! -e "$DEST" && ! -L "$DEST" ]]; then
    /bin/mv "$backup" "$DEST" || print -u2 "自动回退失败，请保留 $backup"
  fi
  print -u2 "安装未完成，未启动任何程序。DNS 账户记录已保留。请核对 $workspace"
}
trap rollback_install EXIT
trap 'exit 1' HUP INT TERM
if [[ -e "$DEST" ]]; then /bin/mv "$DEST" "$backup"; fi
/bin/mv "$staged" "$DEST"
verify_bundle "$DEST" installed
trap - EXIT HUP INT TERM

print "b42 菜单程序与随包后台服务安装和校验完成 $DEST"
if [[ -d "$backup" ]]; then
  print "旧版回退副本 $backup"
else
  /bin/rmdir "$workspace"
fi
print "原设置已保留。未启动程序，未改动路由、PF 或后台服务。"
