"""Local AI agent and MCP configuration audit.

AI coding agents (Claude Code, Cursor, Windsurf, Claude Desktop) and local
model servers are a new attack surface: MCP servers run arbitrary commands
with the user's privileges, agent permission modes can disable approval
prompts, and API keys tend to accumulate in dotfiles. These checks audit
that configuration the same way the rest of macWatchdog audits launchd or
TCC. Everything is read locally. Results name credentials and where they
are; MCP server output is limited to name, executable, package and URL host,
so env/header values, arguments and URL paths are never printed.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, Iterable

from ..proc import run
from ..result import CheckResult
from ..severity import Severity

# Commands that download and execute a package at MCP-server start time.
_RUNTIME_FETCHERS = frozenset({"npx", "uvx", "bunx", "pnpx"})

# Env var / header names that indicate an embedded credential.
_SECRET_NAME = re.compile(
    r"(API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH_?TOKEN|AUTHORIZATION"
    r"|COOKIE|PRIVATE_?KEY|ACCESS_?KEY|(^|[_-])KEY$|(^|[_-])PAT$|DSN$)",
    re.IGNORECASE,
)

# Credential patterns searched anywhere in an MCP server's command, args and
# URL. Detection only: those fields are never printed, so a miss here means a
# missed alert, not a leak.
_CREDENTIAL_PATTERNS = [
    re.compile(r"://[^/\s@:]*:[^/\s@]+@"),                       # URL userinfo with password
    re.compile(r"[?&;][\w.-]*(key|token|secret|password|passwd|auth|sig)[\w.-]*=[^&\s]+", re.I),
    re.compile(r"\b[\w-]*(api[_-]?key|token|secret|password|passwd)[\w-]*\s*[=:]\s*[^\s\-$][^\s]*", re.I),
    re.compile(r"(^|\s)--?(api[_-]?key|token|access[_-]token|auth[_-]token|secret|password|passwd|pat|bearer)(\s+|=)[^\s\-$]", re.I),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(sk-[A-Za-z0-9_-]{8,}|sk_(live|test)_\w{8,}|ghp_\w{20,}|gho_\w{20,}|github_pat_\w{20,}"
               r"|glpat-[\w-]{16,}|xox[abposr]-[\w-]{10,}|AKIA[0-9A-Z]{16}|AIza[\w-]{30,}|hf_\w{20,}"
               r"|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*)"),
]

# Runner flags that take no value (npx, uvx, bunx, pnpx).
_NO_VALUE_FLAGS = frozenset({"-y", "--yes", "-q", "--quiet", "-s", "--silent",
                             "--no-install", "--prefer-offline", "--offline", "--isolated"})

# What the output may show of an MCP server: an executable basename and a
# package spec for runtime fetchers. Anything not matching is replaced.
_SAFE_EXE = re.compile(r"^[\w.+-]{1,64}$")
_PACKAGE_SPEC = re.compile(r"^(@[a-z0-9][\w.-]{0,63}/)?[a-z0-9][\w.-]{0,127}(@[\w.^~<>=*-]{1,32})?$", re.I)

# AI-vendor prefixes we look for in shell profiles (paired with _SECRET_NAME).
_AI_VENDOR = re.compile(
    r"(ANTHROPIC|OPENAI|OPENROUTER|GEMINI|GOOGLE_AI|MISTRAL|GROQ|COHERE|TOGETHER"
    r"|DEEPSEEK|XAI|HUGGING|HF_|PERPLEXITY|REPLICATE|STABILITY|ELEVENLABS)",
)

_SHELL_PROFILES = (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile")

# Ports and process names of common local model servers.
_LLM_PORTS = {"11434": "Ollama", "1234": "LM Studio"}
_LLM_PROCS = ("ollama", "lmstudio", "lm studio", "llama", "vllm", "koboldcpp")

_LOOPBACK_ADDRS = {"localhost", "[::1]", "::1"}


def _is_loopback(addr: str) -> bool:
    """True only for loopback binds. Anything else (wildcard, LAN, VPN or
    Tailscale address) is reachable from outside this Mac."""
    a = addr.lower()
    return a in _LOOPBACK_ADDRS or a.startswith("127.") or a.startswith("[::ffff:127.")


_APPLICATIONS = Path("/Applications")


def _home() -> Path:
    return Path.home()


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _tilde(path: Path) -> str:
    try:
        return "~/" + str(path.relative_to(_home()))
    except ValueError:
        return str(path)


# --------------------------------------------------------------------------
# Check 1: inventory of installed agent tooling


def check_ai_agent_inventory() -> CheckResult:
    """List AI agent tools present on this Mac."""
    home = _home()
    candidates: list[tuple[str, Path]] = [
        ("Claude Code", home / ".claude"),
        ("Claude Desktop", _APPLICATIONS / "Claude.app"),
        ("Cursor", _APPLICATIONS / "Cursor.app"),
        ("Cursor CLI/config", home / ".cursor"),
        ("Windsurf", _APPLICATIONS / "Windsurf.app"),
        ("Continue", home / ".continue"),
        ("Aider", home / ".aider.conf.yml"),
        ("Ollama", home / ".ollama"),
        ("LM Studio", home / ".lmstudio"),
    ]
    found = [f"{name}  ({_tilde(path)})" for name, path in candidates if path.exists()]
    if not found:
        return CheckResult(
            label="AI Agent Tools", status="OK",
            info="no AI agent tools detected", category="AI Agents",
        )
    return CheckResult(
        label="AI Agent Tools", status="INFO",
        info=found, category="AI Agents",
        tip="Each agent tool can run commands and read files as you. The checks "
            "below audit MCP servers for Claude Code, Claude Desktop, Cursor and "
            "Windsurf, and Claude Code permission modes.",
    )


# --------------------------------------------------------------------------
# Check 2: MCP server configurations


def _mcp_config_files() -> list[Path]:
    home = _home()
    return [
        home / ".claude.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
    ]


def _iter_mcp_servers(config: dict[str, Any]) -> Iterable[tuple[str, dict[str, Any]]]:
    servers = config.get("mcpServers")
    if isinstance(servers, dict):
        for name, spec in servers.items():
            if isinstance(spec, dict):
                yield name, spec
    # Claude Code keeps per-project servers under "projects".
    projects = config.get("projects")
    if isinstance(projects, dict):
        for proj in projects.values():
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                for name, spec in proj["mcpServers"].items():
                    if isinstance(spec, dict):
                        yield name, spec


def _literal_secret(value: Any) -> bool:
    """True when an env value looks like an embedded literal credential
    rather than a reference the shell resolves at runtime."""
    if not isinstance(value, str) or len(value) < 8:
        return False
    if value.startswith(("/", "~/", "./")):
        return False  # a path to a credentials file, not the credential
    return not (value.startswith("$") or "${" in value or "`" in value)


def _flatten(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return " ".join(_flatten(v) for v in value)
    if isinstance(value, dict):
        return " ".join(f"{k}={_flatten(v)}" for k, v in value.items())
    return str(value) if value is not None else ""


def _has_credential(*values: Any) -> bool:
    text = " ".join(_flatten(v) for v in values if v)
    return any(p.search(text) for p in _CREDENTIAL_PATTERNS)


def _shown_url(url: Any) -> str:
    """scheme://host[:port] only. Paths, queries and userinfo can carry
    tokens (e.g. per-user MCP endpoint URLs), so they are never shown."""
    if not isinstance(url, str):
        return "<url>"
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "<url>"
    if not parts.scheme or not host or not re.fullmatch(r"[\w.:-]+", host):
        return "<url>"
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def _shown_command(command: Any, args: Any) -> tuple[str, bool]:
    """Executable basename, plus the package for runtime fetchers. Returns
    the display string and whether the command is a runtime fetcher."""
    argv: list[str] = []
    if isinstance(command, list):
        argv = [str(c) for c in command]
    elif isinstance(command, str):
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = command.split()
    if isinstance(args, list):
        argv += [a if isinstance(a, str) else "" for a in args]
    elif isinstance(args, str):
        argv.append(args)
    if not argv:
        return "<command>", False
    exe = Path(argv[0]).name
    if not _SAFE_EXE.match(exe):
        return "<command>", False
    if exe not in _RUNTIME_FETCHERS:
        extra = len(argv) - 1
        return exe + (f" (+{extra} args)" if extra else ""), False
    # Show the package only when it is the first positional argument after
    # flags known to take no value. Any other flag may be followed by its
    # value (possibly a credential), so the package is not shown.
    package = ""
    for a in argv[1:]:
        if a in _NO_VALUE_FLAGS:
            continue
        if not a.startswith("-"):
            package = a
        break
    if not _PACKAGE_SPEC.match(package) or _has_credential(command, args):
        package = "<package>"
    return f"{exe} {package}", True


def check_mcp_servers() -> CheckResult:
    """Enumerate configured MCP servers and flag risky patterns."""
    entries: list[str] = []
    runtime_fetched: list[str] = []
    embedded_secrets: list[str] = []
    seen: set[str] = set()

    for path in _mcp_config_files():
        config = _read_json(path)
        if config is None:
            continue
        for name, spec in _iter_mcp_servers(config):
            command = spec.get("command")
            args = spec.get("args")
            url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
            key = f"{name}|{json.dumps(spec, sort_keys=True, default=str)}"
            if key in seen:
                continue
            seen.add(key)

            where = _tilde(path)
            if url:
                entries.append(f"{name}: remote {_shown_url(url)}  [{where}]")
            else:
                shown, fetched = _shown_command(command, args)
                entries.append(f"{name}: {shown}  [{where}]")
                if fetched:
                    runtime_fetched.append(name)
            if _has_credential(command, args, url):
                embedded_secrets.append(f"{name}: in command, args or URL  [{where}]")

            for block in ("env", "headers"):
                values = spec.get(block)
                if isinstance(values, dict):
                    for var, value in values.items():
                        named = _SECRET_NAME.search(str(var)) and _literal_secret(value)
                        if named or _has_credential(value):
                            embedded_secrets.append(f"{name}: {block} {var}  [{where}]")

    if not entries:
        return CheckResult(
            label="MCP Servers", status="OK",
            info="no MCP servers in user-level Claude Code, Claude Desktop, Cursor or Windsurf configs",
            category="AI Agents",
        )

    if embedded_secrets:
        return CheckResult(
            label="MCP Servers", status="ALERT",
            info=[f"credential stored in config: {s}" for s in embedded_secrets] + entries,
            category="AI Agents",
            tip="MCP config files are plain JSON readable by any process running "
                "as you. Rotate exposed keys and keep credentials out of the config "
                "where the client supports that. Treat each server as code that runs "
                "with your privileges."
                + (f" Also fetched at launch, unpinned: {', '.join(sorted(runtime_fetched))}."
                   if runtime_fetched else ""),
        )
    if runtime_fetched:
        return CheckResult(
            label="MCP Servers", status="SUGGESTION",
            info=entries, category="AI Agents",
            tip=f"{len(runtime_fetched)} server(s) are fetched at launch "
                f"({', '.join(sorted(runtime_fetched))}) via npx/uvx-style runners: "
                "each start may pull a new package version unless pinned. Pin versions or "
                "install locally to control what actually runs.",
        )
    return CheckResult(
        label="MCP Servers", status="INFO",
        info=entries, category="AI Agents",
        tip="Each MCP server runs with your privileges. Remove any you no longer use.",
    )


# --------------------------------------------------------------------------
# Check 3: agent permission modes (Claude Code)


def _broad_bash_rule(rule: str) -> bool:
    rule = rule.strip()
    if rule == "Bash":
        return True
    match = re.fullmatch(r"Bash\((.*)\)", rule)
    if not match:
        return False
    inner = match.group(1).replace(":", "").replace("*", "").strip()
    return inner == ""


def check_agent_permission_modes() -> CheckResult:
    """Flag agent configurations that disable command approval."""
    home = _home()
    findings: list[str] = []
    checked = 0

    settings_paths = [
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
    ]
    for path in settings_paths:
        config = _read_json(path)
        if config is None:
            continue
        checked += 1
        perms = config.get("permissions")
        if not isinstance(perms, dict):
            continue
        mode = perms.get("defaultMode")
        if mode == "bypassPermissions":
            findings.append(f"approval prompts bypassed (defaultMode)  [{_tilde(path)}]")
        allow = perms.get("allow")
        if isinstance(allow, list):
            for rule in allow:
                if isinstance(rule, str) and _broad_bash_rule(rule):
                    findings.append(f"unrestricted shell allowed: {rule}  [{_tilde(path)}]")

    if checked == 0:
        return CheckResult(
            label="Agent Permission Modes", status="OK",
            info="no agent permission settings found", category="AI Agents",
        )
    if findings:
        return CheckResult(
            label="Agent Permission Modes", status="ALERT",
            info=findings, category="AI Agents",
            tip="An agent with unrestricted shell approval runs whatever it "
                "decides to, including anything a prompt injection convinces it "
                "of. Scope allow rules to specific commands.",
        )
    return CheckResult(
        label="Agent Permission Modes", status="OK",
        info=f"no bypass mode or blanket Bash rule in {checked} Claude Code user settings file(s)",
        category="AI Agents",
    )


# --------------------------------------------------------------------------
# Check 4: credentials in shell profiles + exposed local model servers


_EXPORT_LINE = re.compile(
    r"""^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*["']?([^\s"']+)""",
)


def _check_shell_profile_keys() -> CheckResult:
    home = _home()
    findings: list[str] = []
    for name in _SHELL_PROFILES:
        path = home / name
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            match = _EXPORT_LINE.match(line)
            if not match:
                continue
            var, value = match.groups()
            if _AI_VENDOR.search(var) and _SECRET_NAME.search(var) and _literal_secret(value):
                findings.append(f"{var} in ~/{name}")

    if findings:
        return CheckResult(
            label="AI Credentials in Shell Profiles", status="SUGGESTION",
            info=findings, category="AI Agents",
            tip="Keys exported in shell profiles are readable by every process "
                "you run. Store them in the keychain (security add-generic-password) "
                "and load them on demand instead.",
        )
    return CheckResult(
        label="AI Credentials in Shell Profiles", status="OK",
        info="no AI API keys found in shell profiles", category="AI Agents",
    )


def _check_llm_exposure() -> CheckResult:
    result = run(["lsof", "+c", "0", "-i", "-n", "-P"], timeout=15)
    if not result.ok:
        return CheckResult(
            label="Local Model Servers", status="UNKNOWN",
            info="could not enumerate listeners (lsof failed)", category="AI Agents",
        )

    listeners: list[str] = []
    exposed: list[str] = []
    for line in result.stdout.splitlines():
        if "LISTEN" not in line:
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        proc_name, addr_port = parts[0].replace("\\x20", " ").lower(), parts[8]
        addr, _, port = addr_port.rpartition(":")
        is_llm = port in _LLM_PORTS or any(p in proc_name for p in _LLM_PROCS)
        if not is_llm:
            continue
        label = f"{parts[0]} (port {port}, {_LLM_PORTS[port]} default)" if port in _LLM_PORTS else parts[0]
        desc = f"{label} on {addr_port}"
        if desc in listeners:
            continue
        listeners.append(desc)
        if not _is_loopback(addr):
            exposed.append(desc)

    if exposed:
        return CheckResult(
            label="Local Model Servers", status="ALERT",
            info=[f"exposed to the network: {e}" for e in exposed], category="AI Agents",
            tip="A model server bound to a non-loopback address answers anyone "
                "who can reach that address, with no authentication by default. "
                "Bind it to 127.0.0.1 (Ollama: check OLLAMA_HOST in your shell, "
                "`launchctl getenv OLLAMA_HOST`, and the app's network exposure setting).",
        )
    if listeners:
        return CheckResult(
            label="Local Model Servers", status="OK",
            info=[f"{l} (loopback only)" for l in listeners], category="AI Agents",
        )
    return CheckResult(
        label="Local Model Servers", status="OK",
        info="no model server found on ports 11434/1234 or by process name "
             "(without root, only your own processes are visible)",
        category="AI Agents",
    )


def check_ai_credentials_and_exposure() -> list[CheckResult]:
    """Shell-profile credential scan plus local model server exposure."""
    return [_check_shell_profile_keys(), _check_llm_exposure()]
