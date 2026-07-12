"""MDM and DEP enrollment check."""

from __future__ import annotations

import os

from ..proc import run
from ..result import CheckResult
from ..severity import Severity


def check_mdm_and_dep() -> CheckResult:
    cmd = ["profiles", "status", "-type", "enrollment"]
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd

    result = run(cmd, timeout=10)

    stderr_lower = result.stderr.lower()
    profiles_ok = (
        not result.missing
        and result.ok
        and "a password is required" not in stderr_lower
        and "sudo" not in stderr_lower
        and "MDM enrollment:" in result.stdout
    )

    if profiles_ok:
        output = result.stdout.strip()
        enrolled = "MDM enrollment: Yes" in output
        dep = "Enrolled via DEP: Yes" in output
        info = [line.strip() for line in output.splitlines() if "MDM enrollment:" in line or "Enrolled via DEP:" in line]
        return CheckResult(
            label="MDM & DEP Enrollment",
            status="ALERT" if enrolled else "OK",
            severity=Severity.MEDIUM if enrolled else Severity.OK,
            info=info if info else "",
            extras={"dep_enrolled": dep, "mdm_enrolled": enrolled},
        )

    # profiles command unavailable or returned no usable output (common when run via
    # osascript elevation — AuthorizationExecuteWithPrivileges uses a different session
    # context than terminal sudo). Fall back to launchctl service detection, which works
    # from any root context without special entitlements.
    if os.geteuid() == 0:
        mdm_services = [
            "com.apple.mdm.agent",
            "com.apple.mdm.agent.maintenance",
            "com.apple.mdm.client",
        ]
        for svc in mdm_services:
            svc_result = run(["launchctl", "list", svc], timeout=5)
            if svc_result.ok:
                return CheckResult(
                    label="MDM & DEP Enrollment",
                    status="ALERT",
                    severity=Severity.MEDIUM,
                    info=f"enrolled ({svc} service active)",
                    extras={"dep_enrolled": False, "mdm_enrolled": True},
                )
        # Root, no MDM services found — not enrolled
        return CheckResult(
            label="MDM & DEP Enrollment",
            status="OK",
            severity=Severity.OK,
            info="not enrolled",
            extras={"dep_enrolled": False, "mdm_enrolled": False},
        )

    return CheckResult(
        label="MDM & DEP Enrollment",
        status="UNKNOWN",
        severity=Severity.INFO,
        tip="Couldn't fully verify MDM enrollment. If this is a personal Mac, you're likely not enrolled.",
    )
