from pathlib import Path

import asyncssh
import pytest

from src.core.config import HoneypotConfig
from src.protocols.ssh_server import SSHHoneypotServer


class DummyEventLogger:
    """Logger în memorie pentru verificarea evenimentelor SSH."""

    def __init__(self) -> None:
        self.auth_events: list[dict] = []
        self.shell_events: list[dict] = []

    def log_auth_attempt(
        self,
        protocol: str,
        source_ip: str,
        source_port: int,
        username: str,
        password: str,
        status: str,
    ) -> None:
        self.auth_events.append(
            {
                "protocol": protocol,
                "source_ip": source_ip,
                "source_port": source_port,
                "username": username,
                "password": password,
                "status": status,
            }
        )

    def log_shell_command(
        self,
        protocol: str,
        session_id: str,
        source_ip: str,
        username: str,
        command: str,
    ) -> None:
        self.shell_events.append(
            {
                "protocol": protocol,
                "session_id": session_id,
                "source_ip": source_ip,
                "username": username,
                "command": command,
            }
        )


@pytest.mark.asyncio
async def test_ssh_auth_success_and_command_execution(tmp_path: Path) -> None:
    logger = DummyEventLogger()
    config = HoneypotConfig(host="127.0.0.1", ssh_port=0)
    host_key = tmp_path / "ssh_host_rsa_key"
    honeypot = SSHHoneypotServer(
        config=config,
        event_logger=logger,
        host_key_path=host_key,
    )

    acceptor = await honeypot.start_listening()
    port = acceptor.get_port()

    async with (
        acceptor,
        asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="root",
            password="123456",
            known_hosts=None,
        ) as conn,
    ):
        result = await conn.run("whoami", check=True)
        assert result.stdout.strip() == "root"

    assert len(logger.auth_events) == 1
    assert logger.auth_events[0]["protocol"] == "ssh"
    assert logger.auth_events[0]["username"] == "root"
    assert logger.auth_events[0]["status"] == "SUCCESS"

    assert len(logger.shell_events) == 1
    assert logger.shell_events[0]["command"] == "whoami"


@pytest.mark.asyncio
async def test_ssh_failed_auth_logged(tmp_path: Path) -> None:
    logger = DummyEventLogger()
    config = HoneypotConfig(host="127.0.0.1", ssh_port=0)
    host_key = tmp_path / "ssh_host_rsa_key"
    honeypot = SSHHoneypotServer(
        config=config,
        event_logger=logger,
        host_key_path=host_key,
    )

    acceptor = await honeypot.start_listening()
    port = acceptor.get_port()

    async with acceptor:
        with pytest.raises(asyncssh.PermissionDenied):
            async with asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="admin",
                password="wrongpassword",
                known_hosts=None,
            ):
                pass

    assert any(
        ev["username"] == "admin" and ev["status"] == "FAILED"
        for ev in logger.auth_events
    )
    assert logger.shell_events == []
