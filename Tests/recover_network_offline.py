"""只用临时 Unix socket 和脚本副本验证恢复客户端，无需管理员权限。"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import uuid


class RecoveryClientTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="tr-recovery-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.client = self.root / "offline client.sh"
        self.peer = self.root / "helper.sock"
        self.sudo_marker = self.root / "sudo-called"
        stub = self.root / "sudo-stub"
        stub.write_text(f'#!/bin/zsh\nprint -r -- "$@" > "{self.sudo_marker}"\nexit 23\n')
        stub.chmod(0o700)
        original = Path(__file__).resolve().parents[1] / "scripts" / "recover-network.sh"
        script = original.read_text()
        for old, new in [
            ("/var/run/tailscale-route-helper.sock", str(self.peer)),
            ("/usr/bin/sudo", str(stub)),
            ("my $expected_uid = 0;", f"my $expected_uid = {os.geteuid()};"),
            ("alarm 30;", "alarm 2;"),
        ]:
            self.assertEqual(script.count(old), 1, old)
            script = script.replace(old, new)
        for forbidden in ["/var/run/", "/usr/bin/sudo", "launchctl", "pfctl", "$HOME", "/usr/bin/nc"]:
            self.assertNotIn(forbidden, script)
        self.client.write_text(script)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(self.peer))
        self.listener.listen(1)
        self.listener.settimeout(4)

    def start(self, *args):
        proc = subprocess.Popen(
            ["/bin/zsh", "-f", str(self.client), *args],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env={"HOME": str(self.root), "PATH": "/usr/bin:/bin"},
        )
        self.addCleanup(self.stop_client, proc)
        return proc

    @staticmethod
    def stop_client(proc):
        if proc.poll() is None:
            proc.kill()
            proc.communicate()

    def request(self):
        proc = self.start()
        peer, _ = self.listener.accept()
        self.addCleanup(peer.close)
        peer.settimeout(4)
        raw = peer.makefile("rb").readline()
        if not raw:
            self.fail(proc.communicate(timeout=4)[0])
        request = json.loads(raw)
        self.assertEqual(request["action"], "shutdown")
        self.assertEqual(request["shutdownIntent"], "emergencyRecovery")
        self.assertIsNone(request.get("configuration"))
        self.assertEqual(uuid.UUID(request["requestID"]).version, 4)
        return proc, peer, {"requestID": request["requestID"], "success": True, "isFinal": True}

    def check(self, proc, code):
        output = proc.communicate(timeout=4)[0]
        self.assertEqual(proc.returncode, code, output)
        self.assertFalse(self.sudo_marker.exists())
        if code:
            self.assertIn("--local-pf-only", output)
            self.assertNotIn("已确认完整恢复", output)
        return output

    @staticmethod
    def frame(response):
        return (json.dumps(response) + "\n").encode()

    def test_progress_then_matching_final_without_eof(self):
        proc, peer, response = self.request()
        progress = dict(response, isFinal=False, progress={"completed": 4})
        final = self.frame(dict(response, message='已恢复 "测试"'))
        peer.sendall(self.frame(progress) + final[:23])
        peer.sendall(final[23:])
        output = self.check(proc, 0)
        self.assertIn("进度 4", output)
        self.assertIn('已恢复 "测试"', output)

    def test_nested_success_never_overrides_failure(self):
        proc, peer, response = self.request()
        peer.sendall(self.frame(dict(response, success=False, operation=response)))
        self.check(proc, 1)

    def test_pending_preferences_are_not_reported_as_a_full_recovery(self):
        proc, peer, response = self.request()
        peer.sendall(self.frame(dict(response, success=False, message="等待恢复偏好",
                                     layeredStatus={"route": "ok", "externalProtection": "ok"},
                                     state={"tailscalePreferenceLease": {}})))
        self.assertIn("等待恢复偏好", self.check(proc, 1))

    def test_wrong_progress_id_stops_before_matching_final(self):
        proc, peer, response = self.request()
        wrong = dict(response, isFinal=False, requestID=str(uuid.uuid4()))
        peer.sendall(self.frame(wrong) + self.frame(response))
        self.check(proc, 2)

    def test_oversized_line_is_rejected_before_eof(self):
        proc, peer, _ = self.request()
        peer.sendall(b" " * (8 * 1024 * 1024 + 1))
        self.assertIn("响应过大", self.check(proc, 2))

    def test_reject_wrong_id_non_boolean_nested_final_and_truncated_results(self):
        for case in ("wrongID", "number", "string", "nested", "truncated", "malformed"):
            with self.subTest(case=case):
                proc, peer, response = self.request()
                body = {
                    "wrongID": self.frame(dict(response, requestID=str(uuid.uuid4()))),
                    "number": self.frame(dict(response, success=1)),
                    "string": self.frame(dict(response, isFinal="true")),
                    "nested": self.frame(dict(response, isFinal=False, operation=response)),
                    "truncated": self.frame(response)[:-1],
                    "malformed": b"broken\n",
                }[case]
                peer.sendall(body)
                peer.shutdown(socket.SHUT_WR)
                self.check(proc, 2)

    def test_no_socket_does_not_run_sudo(self):
        self.peer.unlink()
        output = self.check(self.start(), 2)
        self.assertIn(str(self.client).replace(" ", "\\ ") + " --local-pf-only", output)

    def test_wrong_peer_uid_never_sends_request(self):
        uid = os.geteuid()
        self.client.write_text(self.client.read_text().replace(
            f"my $expected_uid = {uid};", f"my $expected_uid = {uid + 1};"))
        proc = self.start()
        with self.listener.accept()[0] as peer:
            peer.settimeout(4)
            self.assertEqual(peer.recv(1000), b"")
            self.assertIn("身份不符", self.check(proc, 2))

    def test_deadline_includes_progress_and_partial_frames(self):
        proc, peer, response = self.request()
        progress = self.frame(dict(response, isFinal=False))
        started = time.monotonic()
        for _ in range(5):
            peer.sendall(progress)
            time.sleep(0.25)
        peer.sendall(b'{"requestID":')
        self.assertIn("超时", self.check(proc, 124))
        self.assertLess(time.monotonic() - started, 3.1)

    def test_only_explicit_pf_only_calls_stub_and_preserves_its_result(self):
        self.check(self.start("--invalid"), 2)
        self.check(self.start("--local-pf-only", "unexpected"), 2)
        proc = self.start("--local-pf-only")
        output = proc.communicate(timeout=4)[0]
        self.assertEqual(proc.returncode, 23, output)
        self.assertEqual(self.sudo_marker.read_text().strip(), str(self.root / "recover-owned-pf.sh"))
        self.assertNotIn("已确认完整恢复", output)


if __name__ == "__main__":
    unittest.main()
