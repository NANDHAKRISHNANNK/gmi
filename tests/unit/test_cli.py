"""Unit tests for the gmi command-line interface."""

from __future__ import annotations

import pytest

from gmi import __version__, cli


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])

    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"gmi {__version__}"


def test_cli_help_lists_commands(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])

    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "serve" in out
    assert "migrate" in out


def test_cli_defaults_to_serve(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, object] = {}
    sentinel_app = object()

    monkeypatch.setattr(cli, "get_settings", lambda: "settings")
    monkeypatch.setattr(cli, "create_app", lambda settings: sentinel_app)

    def fake_run(app: object, *, host: str, port: int) -> None:
        calls.update(app=app, host=host, port=port)

    monkeypatch.setattr(cli.uvicorn, "run", fake_run)

    cli.main([])

    assert calls == {"app": sentinel_app, "host": "0.0.0.0", "port": 8000}


def test_cli_serve_custom_host_port(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, object] = {}

    monkeypatch.setattr(cli, "get_settings", lambda: "settings")
    monkeypatch.setattr(cli, "create_app", lambda settings: "app")

    def fake_run(app: object, *, host: str, port: int) -> None:
        calls.update(app=app, host=host, port=port)

    monkeypatch.setattr(cli.uvicorn, "run", fake_run)

    cli.main(["serve", "--host", "127.0.0.1", "--port", "9001"])

    assert calls == {"app": "app", "host": "127.0.0.1", "port": 9001}


def test_cli_migrate(monkeypatch: pytest.MonkeyPatch) -> None:
    called: list[bool] = []

    monkeypatch.setattr("gmi.migrations_runner.run_migrations", lambda: called.append(True))
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: pytest.fail("server must not start"))

    cli.main(["migrate"])

    assert called == [True]
