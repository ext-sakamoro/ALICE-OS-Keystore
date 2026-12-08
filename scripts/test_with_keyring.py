#!/usr/bin/env python3
"""Tests for scripts/with_keyring.sh on Linux, against a real gnome-keyring in the
script's private D-Bus session: the command runs with the daemon owning
org.freedesktop.secrets (and its pid exported), a failing command's exit code is
returned, a daemon that exits during a command fails the run even when the command
succeeds, and once the daemon is gone the name has no owner (nothing is started in
its place by activation), the run's D-Bus record is printed with the daemon log, and a
daemon that fails to start fails the run before the command (not a skip). Each of the
safeguards is also run against a copy of the
script with that safeguard removed, which must let the failure through, so the
tests are known to detect it. Elsewhere the script runs the command unchanged and
these tests are skipped; on Linux a missing dbus or gnome-keyring is a failure,
not a skip."""
import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "with_keyring.sh"
LINUX = platform.system() == "Linux"

OWNER = ("dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus "
         "org.freedesktop.DBus.GetConnectionUnixProcessID string:org.freedesktop.secrets")
PING = ("dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets "
        "org.freedesktop.DBus.Peer.Ping")
KILL = 'kill "$ALICE_KEYRING_PID"; while kill -0 "$ALICE_KEYRING_PID" 2>/dev/null; do sleep 0.1; done'
# gnome-keyring-daemon handles SIGTERM and exits 0, so the signal branch needs SIGKILL
KILL9 = 'kill -9 "$ALICE_KEYRING_PID"; while kill -0 "$ALICE_KEYRING_PID" 2>/dev/null; do sleep 0.1; done'
# a Secret Service call that names itself in the bus record
CALL = ("dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets "
        "org.freedesktop.Secret.Service.ReadAlias string:{}")
# after the daemon is gone each call adds about 11 lines to the record (the call, its error, the sender leaving):
# 150 of them push anything said before the daemon left out of the last 400 lines, as a session's closing did on CI
NOISE = "for i in $(seq 150); do " + CALL.format("noise") + " >/dev/null 2>&1; done"


def sections(stderr):
    """the lines of the window around the daemon leaving the bus ("~") and of the record's tail (">")"""
    window = [l for l in stderr.splitlines() if l.startswith("  ~ ")]
    tail = [l for l in stderr.splitlines() if l.startswith("  > ")]
    return "\n".join(window), "\n".join(tail)


def run(command, script=SCRIPT, env=None):
    return subprocess.run(["bash", str(script), "bash", "-c", command],
                          capture_output=True, text=True, timeout=120, env=env)


def without_a_daemon():
    """an environment whose gnome-keyring-daemon exits at once without starting anything (a stand-in placed
    first on PATH)"""
    d = Path(tempfile.mkdtemp())
    stub = d / "gnome-keyring-daemon"
    stub.write_text("#!/bin/sh\necho 'stand-in: not starting' >&2\nexit 1\n")
    stub.chmod(0o755)
    return {**os.environ, "PATH": f"{d}{os.pathsep}{os.environ['PATH']}"}


def mutant(*edits):
    """A copy of the script with safeguards replaced: each (old, new) pair, where `old`
    occurs exactly once."""
    text = SCRIPT.read_text()
    for old, new in edits:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path = Path(tempfile.mkdtemp()) / "with_keyring.sh"
    path.write_text(text)
    path.chmod(0o755)
    return path


@unittest.skipUnless(LINUX, "with_keyring.sh only starts a keyring on Linux")
class WithKeyring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = [t for t in ("dbus-run-session", "dbus-send", "dbus-monitor", "gnome-keyring-daemon") if shutil.which(t) is None]
        if missing:
            raise AssertionError(f"missing on Linux: {', '.join(missing)} (install dbus and gnome-keyring)")

    def test_the_command_runs_with_the_started_daemon_owning_the_name(self):
        r = run(f'test -n "$ALICE_KEYRING_PID" && {OWNER} | grep -q "uint32 $ALICE_KEYRING_PID$"')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_failing_command_returns_its_exit_code(self):
        r = run("exit 3")
        self.assertEqual(r.returncode, 3, r.stderr)

    def test_a_daemon_that_exits_during_the_command_fails_the_run(self):
        r = run(f"{KILL}; exit 0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exited during the command", r.stderr)
        self.assertIn("gnome-keyring-daemon log", r.stderr)
        # the bus record names the connections: the daemon leaving the bus is a NameOwnerChanged
        self.assertIn("D-Bus messages", r.stderr)
        self.assertIn("NameOwnerChanged", r.stderr)
        # how it ended: gnome-keyring-daemon answers SIGTERM with a clean exit
        self.assertIn("(exit status 0)", r.stderr)

    def test_a_daemon_killed_by_a_signal_is_reported_with_the_signal(self):
        r = run(f"{KILL9}; exit 0")
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("(exit status 137, signal 9)", r.stderr)
        self.assertIn("leaving the bus, lines", r.stderr)

    def test_the_calls_before_the_daemon_left_are_printed_after_later_traffic(self):
        r = run(f"{CALL.format('marker-before-death')} >/dev/null; {KILL}; {NOISE}; exit 0")
        self.assertNotEqual(r.returncode, 0)
        window, tail = sections(r.stderr)
        self.assertIn("marker-before-death", window, r.stderr[-3000:])
        # the scene is the one the window is for: the tail alone no longer holds the call
        self.assertNotIn("marker-before-death", tail)
        self.assertGreater(tail.count("noise"), 10)

    def test_without_the_window_the_calls_before_the_daemon_left_are_lost(self):
        m = mutant(('if [ -n "${daemon_name:-}" ] && [ -n "$at" ]; then', 'if false; then'))
        r = run(f"{CALL.format('marker-before-death')} >/dev/null; {KILL}; {NOISE}; exit 0", script=m)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("marker-before-death", r.stderr)

    def test_without_the_wait_the_exit_status_is_not_known(self):
        m = mutant(('  wait "$daemon" || status=$?\n', ''))
        r = run(f"{KILL9}; exit 0", script=m)
        self.assertIn("exited during the command", r.stderr)
        self.assertNotIn("signal 9", r.stderr)

    def test_the_keyring_files_stay_out_of_the_callers_home(self):
        # a machine user's login keyring would not open with the throwaway password ("locked"), and the tests'
        # items do not belong in it: the daemon keeps its files under the session's own data directory
        with tempfile.TemporaryDirectory() as home:
            env = {**os.environ, "HOME": home}
            env.pop("XDG_DATA_HOME", None)
            r = run('test "$XDG_DATA_HOME" != "$HOME/.local/share" && test -d "$XDG_DATA_HOME/keyrings"', env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((Path(home) / ".local" / "share" / "keyrings").exists(),
                             "the keyring was written into the caller's home")

    def test_a_daemon_that_does_not_start_fails_before_the_command(self):
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "ran"
            r = run(f"touch {marker}", env=without_a_daemon())
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertFalse(marker.exists(), "the command ran without a Secret Service")
            self.assertIn("not the daemon started here", r.stderr)

    def test_without_the_owner_check_the_command_runs_without_a_daemon(self):
        m = mutant(('if [ "$owner" != "$daemon" ]; then\n  echo "with_keyring: org.freedesktop.secrets is owned by',
                    'if false; then\n  echo "with_keyring: org.freedesktop.secrets is owned by'))
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "ran"
            run(f"touch {marker}", script=m, env=without_a_daemon())
            self.assertTrue(marker.exists(), "the mutant still refused: the test would not detect a missing check")

    def test_a_dead_daemon_is_not_replaced(self):
        r = run(f"{KILL}; if {PING}; then echo REPLACED; fi")
        self.assertNotIn("REPLACED", r.stdout, r.stderr)

    def test_without_the_liveness_check_a_dead_daemon_goes_unnoticed(self):
        m = mutant(('if ! kill -0 "$daemon" 2>/dev/null; then\n  status=0',
                    'if false; then\n  status=0'),
                   ('if [ "$owner" != "$daemon" ]; then\n  echo "with_keyring: org.freedesktop.secrets moved',
                    'if false; then\n  echo "with_keyring: org.freedesktop.secrets moved'))
        r = run(f"{KILL}; exit 0", script=m)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_with_activation_allowed_a_dead_daemon_is_replaced(self):
        m = mutant(("  <type>session</type>\n", "  <type>session</type>\n  <standard_session_servicedirs/>\n"))
        r = run(f"{KILL}; if {PING}; then echo REPLACED; fi", script=m)
        self.assertIn("REPLACED", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
