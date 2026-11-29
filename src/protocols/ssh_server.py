import asyncio
import logging
from pathlib import Path
from typing import Any

import asyncssh

from src.core.config import EventLogger, HoneypotConfig

logger = logging.getLogger(__name__)

SSH_SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
DEFAULT_HOST_KEY_PATH = Path("data/ssh_host_rsa_key")

VALID_CREDENTIALS: set[tuple[str, str]] = {
    ("root", "root"),
    ("root", "123456"),
    ("root", "admin"),
    ("admin", "admin"),
    ("admin", "1234"),
    ("user", "user"),
}


class HoneypotSSHServer(asyncssh.SSHServer):
    """Gestionează conexiunile și autentificarea pentru fiecare client SSH."""

    def __init__(self, event_logger: EventLogger | None = None) -> None:
        self.event_logger = event_logger
        self._source_ip: str = "unknown"
        self._source_port: int = 0
        self._username: str = ""

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        if peer:
            self._source_ip = str(peer[0])
            self._source_port = int(peer[1]) if len(peer) > 1 else 0
        logger.info(
            "Conexiune SSH nouă de la %s:%s",
            self._source_ip,
            self._source_port,
        )

    def connection_lost(self, exc: Exception | None) -> None:
        if exc:
            logger.warning(
                "Conexiune SSH închisă cu eroare de la %s:%s: %s",
                self._source_ip,
                self._source_port,
                exc,
            )
        else:
            logger.info(
                "Conexiune SSH închisă de la %s:%s",
                self._source_ip,
                self._source_port,
            )

    def begin_auth(self, username: str) -> bool:
        self._username = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._username = username
        is_valid = (username, password) in VALID_CREDENTIALS
        status = "SUCCESS" if is_valid else "FAILED"

        if self.event_logger is not None:
            self.event_logger.log_auth_attempt(
                protocol="ssh",
                source_ip=self._source_ip,
                source_port=self._source_port,
                username=username,
                password=password,
                status=status,
            )

        logger.info(
            "Autentificare SSH %s pentru '%s' de la %s:%s",
            status,
            username,
            self._source_ip,
            self._source_port,
        )
        return is_valid


class SSHHoneypotServer:
    """Server SSH asincron bazat pe asyncssh pentru capturarea atacurilor."""

    def __init__(
        self,
        config: HoneypotConfig,
        event_logger: EventLogger | None = None,
        host_key_path: Path = DEFAULT_HOST_KEY_PATH,
    ) -> None:
        self.config = config
        self.event_logger = event_logger
        self.host_key_path = host_key_path
        self._server: asyncssh.SSHAcceptor | None = None

    def _ensure_host_key(self) -> Path:
        """Generează o cheie privată RSA pentru server dacă nu există deja."""
        if not self.host_key_path.exists():
            self.host_key_path.parent.mkdir(parents=True, exist_ok=True)
            key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
            key.write_private_key(str(self.host_key_path))
            logger.info("Cheie host SSH generată la %s", self.host_key_path)
        return self.host_key_path

    def _server_factory(self) -> HoneypotSSHServer:
        return HoneypotSSHServer(event_logger=self.event_logger)

    async def start_listening(self) -> asyncssh.SSHAcceptor:
        """Pornește listener-ul SSH și returnează obiectul acceptor."""
        key_path = self._ensure_host_key()
        ssh_port = getattr(self.config, "ssh_port", 2222)
        self._server = await asyncssh.create_server(
            self._server_factory,
            host=self.config.host,
            port=ssh_port,
            server_host_keys=[str(key_path)],
            server_version=SSH_SERVER_VERSION,
            process_factory=self._handle_session,
        )
        logger.info(
            "Serverul SSH ascultă pe %s:%s",
            self.config.host,
            ssh_port,
        )
        return self._server

    async def _handle_session(self, process: asyncssh.SSHServerProcess[Any]) -> None:
        """Placeholder de sesiune (va fi extins cu shell-ul interactiv în Commit 8)."""
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS\r\n")
        await process.stdout.drain()
        process.exit(0)

    async def start(self) -> None:
        server = await self.start_listening()
        async with server:
            await server.wait_closed()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ssh_server = SSHHoneypotServer(HoneypotConfig())
    asyncio.run(ssh_server.start())