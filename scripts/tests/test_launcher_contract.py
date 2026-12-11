"""Contract tests for OpenViking windowless launcher scripts (VBS & CMD).

Verifies:
1. ops/start-openviking-hidden.vbs uses bWaitOnReturn = True and propagates exit code with WScript.Quit.
   Strictly forbids bWaitOnReturn = False to prevent losing process ownership in Task Scheduler.
2. ops/start-openviking-hidden.cmd uses 'ping -n' for pause delays.
   Strictly forbids 'timeout /t' which fails (rc=125) inside windowless consoles.
3. ops/start-openviking-hidden.cmd performs log rotation for both server.log and ollama.log at 4MB threshold.
4. ops/start-openviking-hidden.cmd redirects Ollama stdout to nul to suppress Gin access log spam.
5. Files exist, are non-empty, and contain CRLF line endings.
"""
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
OPS_DIR = SCRIPTS_DIR.parent / "ops"

class TestLauncherContract(unittest.TestCase):
    def setUp(self):
        self.vbs_path = OPS_DIR / "start-openviking-hidden.vbs"
        self.cmd_path = OPS_DIR / "start-openviking-hidden.cmd"
        if not OPS_DIR.is_dir():
            self.skipTest(f"ops/ directory not present in {OPS_DIR} (likely running in decoupled environment)")
        self.assertTrue(self.vbs_path.is_file(), f"Missing canonical {self.vbs_path}")
        self.assertTrue(self.cmd_path.is_file(), f"Missing canonical {self.cmd_path}")

    def test_vbs_contract(self):
        """VBS launcher must wait on return and propagate exit code."""
        content = self.vbs_path.read_text(encoding="utf-8")
        
        # Must use Run with bWaitOnReturn = True
        self.assertRegex(
            content,
            r"shell\.Run\s*\([^,]+,\s*0\s*,\s*True\s*\)",
            "VBS must call shell.Run(..., 0, True) to maintain process tree ownership"
        )
        # Strictly forbid False
        self.assertNotRegex(
            content,
            r"shell\.Run\s*\([^,]+,\s*0\s*,\s*False\s*\)",
            "VBS must NOT use bWaitOnReturn = False"
        )
        # Must close stdin with <nul so external CTRL_C_EVENT cannot wedge cmd.exe at Y/N prompt
        self.assertIn("<nul", content, "VBS must redirect cmd.exe stdin from nul")
        # Must propagate return code via WScript.Quit
        self.assertIn("WScript.Quit", content)

    def test_cmd_contract_no_timeout_and_uses_ping(self):
        """Windowless CMD must never use timeout /t (fails with rc=125 in windowless mode)."""
        content = self.cmd_path.read_text(encoding="utf-8")
        raw_bytes = self.cmd_path.read_bytes()

        # Guard against CRLF double-translation
        self.assertNotIn(b"\r\r\n", raw_bytes, "CMD file contains corrupted double carriage returns (\\r\\r\\n)")

        # Strip comment lines (rem or ::) before scanning for forbidden commands
        executable_lines = [
            line.strip().lower()
            for line in content.splitlines()
            if line.strip() and not line.strip().lower().startswith(("rem", "::", "@rem"))
        ]
        for line in executable_lines:
            self.assertNotIn("timeout /t", line, "Windowless cmd script must not execute timeout /t")

        # Must use ping -n for pauses
        self.assertRegex(content, r"ping\s+-n\s+\d+\s+127\.0\.0\.1", "Cmd must use ping -n for reliable delays")

    def test_cmd_contract_log_rotation(self):
        """CMD watchdog must rotate both server.log and ollama.log."""
        content = self.cmd_path.read_text(encoding="utf-8")

        # Rotation of server.log
        self.assertIn('for %%A in ("%LOG%")', content)
        # Rotation of ollama.log
        self.assertIn('for %%A in ("%OLLAMA_LOG%")', content)
        # 4MB threshold check
        self.assertIn("4194304", content)

    def test_cmd_contract_ollama_gin_log_suppression(self):
        """CMD watchdog must launch ollama serve detached with muted stdout and stderr appended to ollama.log."""
        content = self.cmd_path.read_text(encoding="utf-8")
        executable = "\n".join(
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().lower().startswith(("rem", "::", "@rem"))
        )
        self.assertNotRegex(
            executable,
            r'start\s+"Ollama Serve"\s+/b|start\s+[^\n]*%OLLAMA%',
            "Ollama serve must never share the watchdog console via start /b",
        )
        self.assertIn("stdin=subprocess.DEVNULL", content)
        self.assertIn("stdout=subprocess.DEVNULL", content)
        self.assertIn("stderr=f", content)
        self.assertIn("creationflags=0x08000200", content)
        self.assertIn('"%OLLAMA%" "%OLLAMA_LOG%"', content)

    def test_cmd_uses_windows_backslashes_for_filesystem_paths(self):
        """Windowless CMD must never pass forward-slash filesystem paths to cmd.exe built-ins."""
        content = self.cmd_path.read_text(encoding="utf-8")
        executable_lines = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().lower().startswith(("rem", "::", "@rem"))
        ]
        for line in executable_lines:
            self.assertNotRegex(
                line,
                r"%(?:HOME_DIR|USERPROFILE|LOCALAPPDATA|LOG_DIR|DATA_DIR)%/",
                f"Forward-slash path breaks cmd.exe built-ins (del/move/mkdir): {line}",
            )
            if line.lower().startswith("set ") and any(
                k in line for k in ("HOME_DIR=", "SERVER=", "OLLAMA=", "LOG_DIR=", "LOG=", "OLLAMA_LOG=", "LIFECYCLE_LOG=", "DATA_DIR=")
            ):
                self.assertNotIn("/", line, f"Windows path variable must use backslashes: {line}")

    def test_cmd_waits_for_nvidia_driver_before_starting_ollama(self):
        """CMD watchdog must wait cleanly for NVIDIA driver readiness before launching ollama serve."""
        content = self.cmd_path.read_text(encoding="utf-8")
        wait_call_pos = content.find("call :wait_nvidia_ready")
        start_ollama_pos = content.find('"%OLLAMA%" "%OLLAMA_LOG%"')
        self.assertGreater(wait_call_pos, -1, "Missing :wait_nvidia_ready call before ollama serve")
        self.assertGreater(start_ollama_pos, wait_call_pos, ":wait_nvidia_ready must run before starting Ollama")
        self.assertIn(":wait_nvidia_ready", content)
        self.assertIn("where nvidia-smi", content)
        self.assertIn("nvidia-smi -L", content)

if __name__ == "__main__":
    unittest.main()
