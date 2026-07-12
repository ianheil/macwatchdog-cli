"""Remote login (SSH) check.

Uses launchctl to check whether the com.openssh.sshd service is loaded.
This avoids systemsetup, which is deprecated on macOS 15 (Sequoia) and
internally uses System Events — triggering a TCC automation permission dialog.
"""

from __future__ import annotations

from ..proc import run
from ..result import CheckResult
from ..severity import Severity


def check_remote_management() -> CheckResult:
    # launchctl list <label> exits 0 if the service is loaded, 1 if not.
    # "Loaded" means Remote Login is enabled in System Settings.
    result = run(["launchctl", "list", "com.openssh.sshd"], timeout=10)

    if result.missing:
        return CheckResult(
            label="Remote Login (SSH)",
            status="UNKNOWN",
            severity=Severity.INFO,
            info="`launchctl` binary not found.",
        )

    enabled = result.ok  # exit 0 → service loaded → SSH enabled
    return CheckResult(
        label="Remote Login (SSH)",
        status="ALERT" if enabled else "OK",
        severity=Severity.MEDIUM if enabled else Severity.OK,
        info="enabled" if enabled else "disabled",
        tip="SSH should only be enabled when you actively use it." if enabled else "",
    )
