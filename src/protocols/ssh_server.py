from __future__ import annotations

import asyncio
import logging
import uuid
from pathlib import Path
from typing import Any

import asyncssh

from src.core.config import EventLogger, HoneypotConfig
from src.core.rate_limiter import ConnectionRateLimiter

logger = logging.getLogger(__name__)

SSH_SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
DEFAULT_HOST_KEY_PATH = Path("data/ssh_host_rsa_key")
SHELL_PROMPT = "root@honeypot-srv:~# "

VALID_CREDENTIALS: set[tuple[str, str]] = {
    ("root", "root"),
    ("root", "123456"),
    ("root", "admin"),
    ("admin", "admin"),
    ("admin", "1234"),
    ("user", "user"),
}


def execute_ssh_fake_command(command: str) -> str:
    """Generează răspunsuri Linux realiste pentru comenzile rulate în SSH."""
    cmd = command.strip()
    if not cmd:
        return ""
    if cmd in {"ls", "ls -la", "ls -l"}:
        return "backup.tar.gz  notes.txt  deploy.sh\r\n"
    if cmd == "pwd":
        return "/root\r\n"
    if cmd == "whoami":
        return "root\r\n"
    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\r\n"
    if cmd.startswith("uname"):
        return (
            "Linux honeypot-srv 5.15.0-89-generic #99-Ubuntu SMP x86_64 GNU/Linux\r\n"
        )
    if cmd == "cat notes.txt":
        return "TODO: rotate db_admin password before Friday\r\n"
    if cmd.startswith("cat "):
        target = cmd[4:].strip()
        return f"cat: {target}: Permission denied\r\n"
    if cmd == "help":
        return "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\r\n"

    binary = cmd.split()[0]
    return f"bash: {binary}: command not found\r\n"


class HoneypotSSHServer(asyncssh.SSHServer):
    """Gestionează conexiunile și autentificarea pentru fiecare client SSH."""

    def __init__(
        self,
        event_logger: EventLogger | None = None,
        rate_limiter: ConnectionRateLimiter | None = None,
    ) -> None:
        self.event_logger = event_logger
        self.rate_limiter = rate_limiter or ConnectionRateLimiter()
        self._source_ip: str = "unknown"
        self._source_port: int = 0
        self._username: str = ""
        self._slot_acquired: bool = False

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        peer = conn.get_extra_info("peername")
        if peer:
            self._source_ip = str(peer[0])
            self._source_port = int(peer[1]) if len(peer) > 1 else 0

        loop = asyncio.get_running_loop()
        task = loop.create_task(self.rate_limiter.allow_connection(self._source_ip))
        task.add_done_callback(self._on_conn_check_done)

        logger.info(
            "Conexiune SSH nouă de la %s:%s",
            self._source_ip,
            self._source_port,
        )

    def _on_conn_check_done(self, task: asyncio.Task[bool]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.debug("Verificarea rate limit SSH oprită: %s", exc)
            return
        if not task.result():
            logger.warning(
                "Conexiune SSH respinsă prin rate limit de la %s:%s",
                self._source_ip,
                self._source_port,
            )
            return
        self._slot_acquired = True

    def connection_lost(self, exc: Exception | None) -> None:
        if self._slot_acquired:
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(self.rate_limiter.release_connection(self._source_ip))
            except RuntimeError:
                logger.debug(
                    "Nu s-a putut elibera slotul SSH pentru %s: loop-ul este închis",
                    self._source_ip,
                )
            self._slot_acquired = False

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
        try:
            loop = asyncio.get_running_loop()
            if not loop.is_running():
                allowed = loop.run_until_complete(
                    self.rate_limiter.allow_attempt(self._source_ip)
                )
                if not allowed:
                    logger.warning(
                        "Rată autentificare SSH depășită pentru '%s' de la %s:%s",
                        username,
                        self._source_ip,
                        self._source_port,
                    )
                    return False
        except RuntimeError:
            logger.debug(
                "Verificarea rate limit la autentificare SSH sărită: niciun loop activ"
            )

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
    """Server SSH asincron bazat pe asyncssh cu shell interactiv simulat."""

    def __init__(
        self,
        config: HoneypotConfig,
        event_logger: EventLogger | None = None,
        host_key_path: Path = DEFAULT_HOST_KEY_PATH,
        rate_limiter: ConnectionRateLimiter | None = None,
    ) -> None:
        self.config = config
        self.event_logger = event_logger
        self.host_key_path = host_key_path
        self.rate_limiter = rate_limiter or ConnectionRateLimiter()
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
        return HoneypotSSHServer(
            event_logger=self.event_logger,
            rate_limiter=self.rate_limiter,
        )

    def _record_shell_command(
        self,
        session_id: str,
        source_ip: str,
        username: str,
        command: str,
    ) -> None:
        """Trimite comanda rulată în sesiunea SSH către EventLogger dacă există."""
        if self.event_logger is None:
            return
        self.event_logger.log_shell_command(
            protocol="ssh",
            session_id=session_id,
            source_ip=source_ip,
            username=username,
            command=command,
        )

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
        """Gestionează atât execuția non-interactivă (`ssh host cmd`), cât și shell-ul."""
        session_id = str(uuid.uuid4())
        peer = process.get_extra_info("peername")
        source_ip = str(peer[0]) if peer else "unknown"
        username = str(process.get_extra_info("username") or "unknown")

        if process.command:
            cmd = str(process.command).strip()
            if cmd:
                self._record_shell_command(
                    session_id=session_id,
                    source_ip=source_ip,
                    username=username,
                    command=cmd,
                )
                output = execute_ssh_fake_command(cmd)
                if output:
                    process.stdout.write(output)
                    await process.stdout.drain()
            process.exit(0)
            return

        process.stdout.write(f"Welcome to Ubuntu 22.04.3 LTS\r\n{SHELL_PROMPT}")
        await process.stdout.drain()

        async for line in process.stdin:
            cmd = line.strip()
            if not cmd:
                process.stdout.write(SHELL_PROMPT)
                await process.stdout.drain()
                continue

            self._record_shell_command(
                session_id=session_id,
                source_ip=source_ip,
                username=username,
                command=cmd,
            )

            if cmd in {"exit", "logout"}:
                process.stdout.write("logout\r\n")
                await process.stdout.drain()
                break

            output = execute_ssh_fake_command(cmd)
            process.stdout.write(f"{output}{SHELL_PROMPT}")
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