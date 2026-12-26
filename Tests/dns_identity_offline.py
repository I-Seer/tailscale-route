"""Offline checks for the installer's DNS identity. No installer or dscl is run."""
from pathlib import Path
import re
import subprocess

script = (Path(__file__).resolve().parents[1] / "scripts/install.sh").read_text()
start = script.index("dns_name=_tsroute_dns")
end = script.index('[[ -f "$OUT_DIR/SHA256SUMS.txt"', start)
body = script[start:end]
for program, replacement in {
    "/usr/bin/dscl": "fake_dscl",
    "/usr/bin/perl": "fake_lookup",
    "/usr/bin/id": "fake_groups",
    "/usr/bin/uuidgen": "fake_uuid",
    "/bin/sleep": ":",
}.items():
    body = body.replace(program, replacement)
body = body.replace('"$EUID" == 0', '"$fake_uid" == 0')
# Never evaluate the install flow. Restrict the extracted functions to
# plist parsing, awk and our local test doubles even if the script changes.
allowed = {"/usr/bin/plutil", "/usr/bin/awk", "/usr/bin/false"}
if set(re.findall(r"/(?:usr/)?s?bin/[a-z0-9_-]+", body)) - allowed or "dscl ." in body.replace("fake_dscl .", ""):
    raise RuntimeError("Unexpected system command in mock harness")
assert script.index('if [[ "$check_only" == 1 ]]') < script.index("\nensure_dns_identity\n")
assert script.index('verify_bundle "$staged" installed') < script.index("\nensure_dns_identity\n")

mock = r"""
set -euo pipefail
case_name="$1"
fake_uid=0
check_only=0
exists=0
typeset -A attrs
fail_install() { print -u2 -- "$1"; exit 1; }
fake_uuid() { print "AABBCCDD-AABB-CCDD-ABCD-000000000001" }
fake_groups() {
  if [[ "$case_name" == admin ]]; then print '4294967294 80'
  else print '4294967294 12 61 100'; fi
}
fake_lookup() {
  if [[ "$2" == *'@byid'* ]]; then [[ "$case_name" != reverse_fail ]]; return; fi
  if [[ "$2" == *getpwnam* ]]; then [[ "$case_name" != other_name ]]; return; fi
  [[ "$3" != 499 ]]
}
fake_dscl() {
  if [[ "$1" == -plist ]]; then
    (( exists )) || { print -u2 'eDSRecordNotFound'; return 56; }
    print '<plist version="1.0"><dict>'
    local key
    for key in "${(@k)attrs}"; do
      print -r -- "<key>dsAttrTypeStandard:$key</key><array><string>${attrs[$key]}</string></array>"
    done
    print '</dict></plist>'
    return 0
  fi
  case "$2" in
    -read) print 'PrimaryGroupID: -2' ;;
    -search)
      if [[ "$case_name" == directory_error ]]; then return 5; fi
      if [[ "$4" == UniqueID && "$5" == 499 ]]; then print 'busy UniqueID = 499'; fi
      if [[ "$case_name" == renamed && "$4" == Comment ]]; then print 'other Comment = marker'; fi
      if [[ "$case_name" == extra_group && "$4" == GroupMembers ]]; then print 'staff GroupMembers = guid'; fi
      if [[ "$case_name" == duplicate && "$4" == UniqueID ]]; then print 'other user UniqueID = 498'; fi
      if [[ -n "${attrs[$4]:-}" && "${attrs[$4]}" == "$5" ]]; then print -r -- "_tsroute_dns $4 = $5"; fi
      ;;
    -create)
      print -u2 "MOCK_WRITE ${4:-new}"
      if [[ "$#" == 3 ]]; then
        exists=1; attrs[RecordName]=_tsroute_dns
        if [[ "$case_name" == race ]]; then attrs[UniqueID]=401; fi
      else
        attrs[$4]="$5"
      fi ;;
    *) exit 98 ;;
  esac
}
"""
exercise = r"""
case "$case_name" in
  verify) check_only=1 ;;
  ordinary) fake_uid=501 ;;
  new|race|renamed|other_name|directory_error) ;;
  *)
    exists=1
    attrs=(RecordName _tsroute_dns UniqueID 498 PrimaryGroupID -2 UserShell /usr/bin/false
           NFSHomeDirectory /var/empty Password '*' RealName "$dns_real_name" Comment "$dns_marker"
           GeneratedUID "$(fake_uuid)")
    case "$case_name" in
      occupied) attrs[Comment]=unrelated ;;
      unsafe) attrs[UserShell]=/bin/zsh ;;
      login) attrs[AuthenticationAuthority]=other ;;
      invalid_uid) attrs[UniqueID]=501 ;;
      invalid_group) attrs[PrimaryGroupID]=80 ;;
      invalid_home) attrs[NFSHomeDirectory]='/tmp' ;;
      wrong_password) attrs[Password]='x' ;;
      hidden) attrs[IsHidden]=1 ;;
    esac ;;
esac
ensure_dns_identity
[[ "${attrs[UniqueID]}" == 498 ]]
"""

for scenario in ("new", "existing", "occupied", "duplicate", "invalid_uid", "admin", "unsafe", "login",
                 "invalid_group", "invalid_home", "wrong_password", "hidden", "extra_group", "renamed",
                 "race", "directory_error", "other_name", "reverse_fail", "ordinary", "verify"):
    result = subprocess.run(["/bin/zsh", "-f", "-c", mock + body + exercise, "mock-dns", scenario],
                            capture_output=True, text=True, timeout=15)
    writes = [line for line in result.stderr.splitlines() if line.startswith("MOCK_WRITE ")]
    assert (result.returncode == 0) == (scenario in {"new", "existing"}), (scenario, result.stderr)
    if scenario == "new":
        assert writes[-1] == "MOCK_WRITE UniqueID"
    elif scenario == "race":
        assert writes == ["MOCK_WRITE new"]
    else:
        assert not writes, (scenario, writes)
    print("PASS", scenario)
