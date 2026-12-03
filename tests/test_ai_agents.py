import json

from macwatchdog.audit import ai_agents


def _fake_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(ai_agents, "_APPLICATIONS", tmp_path / "Applications")
    return tmp_path


def test_inventory_empty(tmp_path, monkeypatch):
    _fake_home(monkeypatch, tmp_path)
    result = ai_agents.check_ai_agent_inventory()
    assert result.status == "OK"


def test_inventory_detects_claude_code(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude").mkdir()
    result = ai_agents.check_ai_agent_inventory()
    assert result.status == "INFO"
    assert any("Claude Code" in line for line in result.info)


def test_mcp_none_configured(tmp_path, monkeypatch):
    _fake_home(monkeypatch, tmp_path)
    assert ai_agents.check_mcp_servers().status == "OK"


def test_mcp_runtime_fetched_flagged(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"github": {"command": "npx", "args": ["-y", "@mcp/github"]}},
    }))
    result = ai_agents.check_mcp_servers()
    assert result.status == "SUGGESTION"
    assert "github" in result.tip


def test_mcp_embedded_secret_alerts(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".cursor").mkdir()
    (home / ".cursor" / "mcp.json").write_text(json.dumps({
        "mcpServers": {"db": {
            "command": "/usr/local/bin/db-mcp",
            "env": {"DB_API_KEY": "sk-live-abcdef123456"},
        }},
    }))
    result = ai_agents.check_mcp_servers()
    assert result.status == "ALERT"
    assert any("DB_API_KEY" in line for line in result.info)
    # Secret value must never appear in output.
    assert not any("sk-live" in line for line in result.info)


def test_mcp_env_reference_not_flagged(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"db": {
            "command": "/usr/local/bin/db-mcp",
            "env": {"DB_API_KEY": "${DB_API_KEY}"},
        }},
    }))
    assert ai_agents.check_mcp_servers().status == "INFO"


def test_mcp_project_servers_found(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude.json").write_text(json.dumps({
        "projects": {"/Users/x/proj": {
            "mcpServers": {"local": {"command": "/opt/mcp/server"}},
        }},
    }))
    result = ai_agents.check_mcp_servers()
    assert result.status == "INFO"
    assert any("local" in line for line in result.info)


def test_permission_bypass_alerts(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "permissions": {"defaultMode": "bypassPermissions"},
    }))
    result = ai_agents.check_agent_permission_modes()
    assert result.status == "ALERT"


def test_permission_broad_bash_rule(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "permissions": {"allow": ["Bash(*)", "Read(~/docs/**)"]},
    }))
    result = ai_agents.check_agent_permission_modes()
    assert result.status == "ALERT"
    assert any("Bash(*)" in line for line in result.info)


def test_permission_scoped_rules_ok(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({
        "permissions": {"allow": ["Bash(git status)", "Bash(npm test:*)"]},
    }))
    assert ai_agents.check_agent_permission_modes().status == "OK"


def test_broad_bash_matcher():
    assert ai_agents._broad_bash_rule("Bash")
    assert ai_agents._broad_bash_rule("Bash(*)")
    assert ai_agents._broad_bash_rule("Bash(*:*)")
    assert not ai_agents._broad_bash_rule("Bash(git status)")
    assert not ai_agents._broad_bash_rule("Bash(npm run *)")
    assert not ai_agents._broad_bash_rule("Read(*)")


def test_shell_profile_key_found(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".zshrc").write_text(
        'export ANTHROPIC_API_KEY="sk-ant-abcdef1234567890"\n'
        "export PATH=$PATH:/opt/bin\n"
    )
    result = ai_agents._check_shell_profile_keys()
    assert result.status == "SUGGESTION"
    assert result.info == ["ANTHROPIC_API_KEY in ~/.zshrc"]


def test_shell_profile_reference_ignored(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    (home / ".zshrc").write_text(
        'export OPENAI_API_KEY="$(security find-generic-password -w -s openai)"\n'
    )
    assert ai_agents._check_shell_profile_keys().status == "OK"


def test_mcp_credentials_in_url_args_headers_are_redacted(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    secrets = [
        "FAKEQUERYTOKEN123",
        "FAKEUSERPASS456",
        "FAKEFLAGVALUE789",
        "FAKEEQUALSVALUE000",
        "FAKEBEARERVALUE111",
        "sk-FAKEPREFIXVALUE222",
        "FAKEHEADERVALUE333",
    ]
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {
            "remote": {"url": "https://api.example.com/mcp?api_key=FAKEQUERYTOKEN123"},
            "pg": {"command": "pg-mcp", "args": ["postgres://u:FAKEUSERPASS456@db.local/x"]},
            "cli": {"command": "tool", "args": ["--api-key", "FAKEFLAGVALUE789", "--token=FAKEEQUALSVALUE000"]},
            "hdr": {"command": "mcp-remote", "args": ["--header", "Authorization: Bearer FAKEBEARERVALUE111"]},
            "raw": {"command": "tool2", "args": ["sk-FAKEPREFIXVALUE222"]},
            "h2": {"url": "https://h.example.com/mcp", "headers": {"Authorization": "Bearer FAKEHEADERVALUE333"}},
        },
    }))
    result = ai_agents.check_mcp_servers()
    assert result.status == "ALERT"
    dumped = json.dumps(result.to_dict(), default=str)
    for secret in secrets:
        assert secret not in dumped
    for name in ("remote", "pg", "cli", "hdr", "raw", "h2"):
        assert any(line.startswith(f"credential stored in config — {name}:") for line in result.info), name


def test_mcp_plain_args_and_paths_kept(tmp_path, monkeypatch):
    home = _fake_home(monkeypatch, tmp_path)
    path_arg = "/Users/x/projects/some-very-long-directory-name/server"
    (home / ".claude.json").write_text(json.dumps({
        "mcpServers": {"fs": {"command": "node", "args": [path_arg, "--port", "8080"]}},
    }))
    result = ai_agents.check_mcp_servers()
    assert result.status == "INFO"
    assert any(path_arg in line for line in result.info)


def _fake_lsof(monkeypatch, lines):
    from macwatchdog.proc import ProcResult

    header = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME"
    out = "\n".join([header, *lines])
    monkeypatch.setattr(ai_agents, "run", lambda *a, **k: ProcResult(returncode=0, stdout=out, stderr=""))


def test_llm_lan_bind_is_exposed(monkeypatch):
    _fake_lsof(monkeypatch, [
        "ollama 1 u 3u IPv4 0x1 0t0 TCP 192.168.1.20:11434 (LISTEN)",
    ])
    result = ai_agents._check_llm_exposure()
    assert result.status == "ALERT"


def test_llm_loopback_bind_is_ok(monkeypatch):
    _fake_lsof(monkeypatch, [
        "ollama 1 u 3u IPv4 0x1 0t0 TCP 127.0.0.1:11434 (LISTEN)",
        "ollama 1 u 4u IPv6 0x2 0t0 TCP [::1]:11434 (LISTEN)",
    ])
    result = ai_agents._check_llm_exposure()
    assert result.status == "OK"
    assert all("loopback only" in line for line in result.info)
