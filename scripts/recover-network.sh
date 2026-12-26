#!/bin/zsh -f
# No service startup, preference changes or automatic privilege escalation here.
set -uo pipefail
if (( $# == 1 )) && [[ "$1" == --local-pf-only ]]; then
  exec /usr/bin/sudo "${0:A:h}/recover-owned-pf.sh"
fi
if (( $# != 0 )); then
  print -u2 "用法：${(q)0} [--local-pf-only]"
  exit 2
fi

request_id="$(/usr/bin/uuidgen)" || exit 2
/usr/bin/perl -T - "$request_id" <<'PERL'
use strict;
use warnings;
use utf8;
use IO::Socket::UNIX;
use Socket qw(SOCK_STREAM);
use JSON::PP;
binmode STDOUT, ':encoding(UTF-8)';
binmode STDERR, ':encoding(UTF-8)';
$| = 1;
sub fail { print STDERR "$_[0]\n"; exit 2 }
$SIG{ALRM} = sub { print STDERR "等待后台清理超时，清理可能仍在进行。\n"; exit 124 };
$SIG{PIPE} = 'IGNORE';
alarm 30;
my $expected_uid = 0;
my $id = uc(shift @ARGV);
my $json = JSON::PP->new->utf8->max_depth(64);
my $sock = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => '/var/run/tailscale-route-helper.sock')
    or fail("未连接到系统后台。");
# Darwin SOL_LOCAL / LOCAL_PEERCRED returns an xucred (version, uid, ...).
my $cred = getsockopt($sock, 0, 1);
defined($cred) && length($cred) >= 8 or fail("无法核实后台身份。");
my ($version, $uid) = unpack('L2', $cred);
$version == 0 && $uid == $expected_uid or fail("后台身份不符，未发送请求。");
my $line = $json->encode({requestID => $id, action => 'shutdown',
                          shutdownIntent => 'emergencyRecovery'}) . "\n";
while (length $line) {
    my $n = syswrite($sock, $line);
    defined($n) && $n > 0 or fail("发送恢复请求失败。");
    substr($line, 0, $n, '');
}
my $buffer = '';
my $total = 0;
while (1) {
    my $n = sysread($sock, my $chunk, 16384);
    defined($n) && $n > 0 or fail("未收到完整的最终响应。");
    $total += $n;
    $total <= 8 * 1024 * 1024 or fail("后台响应过大。");
    $buffer .= $chunk;
    while ((my $end = index($buffer, "\n")) >= 0) {
        my $frame = substr($buffer, 0, $end + 1, '');
        my $r = eval { $json->decode($frame) };
        ref($r) eq 'HASH' && defined($r->{requestID}) && !ref($r->{requestID})
            && uc($r->{requestID}) eq $id && JSON::PP::is_bool($r->{isFinal})
            && JSON::PP::is_bool($r->{success}) or fail("后台响应无效或请求编号不符。");
        if (!$r->{isFinal}) {
            if (ref($r->{progress}) eq 'HASH') {
                my $done = $r->{progress}{completed};
                print "后台正在清理，进度 $done\n" if defined($done) && !ref($done) && $done =~ /\A[0-9]+\z/;
            }
            next;
        }
        alarm 0;
        my $message = defined($r->{message}) && !ref($r->{message}) ? $r->{message} : '';
        $message =~ s/[[:cntrl:]]/ /g;
        if ($r->{success}) {
            print "已确认完整恢复。$message\n";
            exit 0;
        }
        print STDERR "网络恢复未完成。$message\n";
        exit 1;
    }
}
PERL
result=$?
if (( result != 0 )); then
  print -u2 "尚未确认完全恢复。若仍被本项目的防火墙规则阻断，可在本机明确执行"
  print -ru2 -- "${(q)0} --local-pf-only"
  print -u2 "这一步只清理本项目的防火墙规则并暂停后台，不能清除路由和 DNS。"
fi
exit "$result"
