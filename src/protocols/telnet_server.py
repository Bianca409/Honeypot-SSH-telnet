from __future__ import annotations

import asyncio
import logging
import uuid
from enum import Enum

from src.core.config import EventLogger, HoneypotConfig
from src.core.rate_limiter import ConnectionRateLimiter

logger = logging.getLogger(__name__)

TELNET_BANNER = "\r\nUbuntu 22.04.3 LTS\r\n"
LOGIN_PROMPT = "login: "
PASSWORD_PROMPT = "Password: "
AUTH_FAILED_MSG = "\r\nLogin incorrect\r\n"
RATE_LIMIT_MSG = "\r\nToo many connections or requests. Try again later.\r\n"
SHELL_PROMPT = "root@honeypot-srv:~# "
MAX_AUTH_ATTEMPTS = 3
MAX_LINE_BYTES = 4096
MAX_LINE_CHARS = 1024
DEFAULT_READ_TIMEOUT = 30.0


class TelnetAuthState(str, Enum):
    """Stările mașinii de stări pentru autentificarea Telnet."""

    LOGIN_PROMPT = "LOGIN_PROMPT"
    PASSWORD_PROMPT = "PASSWORD_PROMPT"
    SHELL_SESSION = "SHELL_SESSION"


class TelnetHoneypotServer:
    """Server TCP asincron pentru serviciul Telnet cu shell interactiv simulat."""

    def __init__(
        self,
        config: HoneypotConfig,
        event_logger: EventLogger | None = None,
        rate_limiter: ConnectionRateLimiter | None = None,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> None:
        self.config = config
        self.event_logger = event_logger
        self.rate_limiter = rate_limiter or ConnectionRateLimiter()
        self.read_timeout = read_timeout
        self._server: asyncio.AbstractServer | None = None

    def _clean_input(self, raw_data: bytes) -> str:
        """Curăță bytes Telnet (inclusiv comenzi IAC 0xFF) și limitează lungimea."""
        filtered = bytearray()
        idx = 0
        length = len(raw_data)
        while idx < length:
            byte = raw_data[idx]
            if byte == 0xFF:  # IAC
                idx += 3 if idx + 2 < length else length
                continue
            filtered.append(byte)
            idx += 1
        cleaned = filtered.decode("utf-8", errors="ignore").strip("\r\n\x00")
        return cleaned[:MAX_LINE_CHARS]

    def _verify_credentials(self, username: str, password: str) -> bool:
        """Acceptă o listă realistă de credențiale de test/atacatori."""
        if not username:
            return False
        valid_pairs = {
            ("root", "root"),
            ("root", "123456"),
            ("root", "admin"),
            ("admin", "admin"),
            ("admin", "1234"),
            ("user", "user"),
        }
        return (username, password) in valid_pairs

    def _record_auth_attempt(
        self,
        source_ip: str,
        source_port: int,
        username: str,
        password: str,
        status: str,
    ) -> None:
        """Trimite tentativa de autentificare către EventLogger dacă este configurat."""
        if self.event_logger is None:
            return
        self.event_logger.log_auth_attempt(
            protocol="telnet",
            source_ip=source_ip,
            source_port=source_port,
            username=username,
            password=password,
            status=status,
        )

    def _record_shell_command(
        self,
        session_id: str,
        source_ip: str,
        username: str,
        command: str,
    ) -> None:
        """Trimite comanda rulată în shell către EventLogger dacă este configurat."""
        if self.event_logger is None:
            return
        self.event_logger.log_shell_command(
            protocol="telnet",
            session_id=session_id,
            source_ip=source_ip,
            username=username,
            command=command,
        )

    def _execute_fake_command(self, command: str) -> str:
        """Generează răspunsuri Linux realiste pentru comenzile atacatorilor."""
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
                "Linux honeypot-srv 5.15.0-89-generic #99-Ubuntu SMP "
                "x86_64 GNU/Linux\r\n"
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

    async def _send_line(self, writer: asyncio.StreamWriter, text: str) -> None:
        writer.write(text.encode("utf-8"))
        await writer.drain()

    async def _drain_overrun(self, reader: asyncio.StreamReader, consumed: int) -> None:
        """Consumă octeții în exces după un LimitOverrunError fără a bloca loop-ul."""
        to_discard = max(consumed, MAX_LINE_BYTES)
        while to_discard > 0:
            chunk = await reader.read(min(to_discard, MAX_LINE_BYTES))
            if not chunk:
                break
            to_discard -= len(chunk)
        # Consumă și restul până la următorul \n dacă există
        while True:
            chunk = await reader.read(MAX_LINE_BYTES)
            if not chunk or b"\n" in chunk:
                break

    async def _read_line(self, reader: asyncio.StreamReader) -> str | None:
        """Citește o linie cu timeout (Slowloris) și protecție la linii foarte lungi."""
        try:
            raw = await asyncio.wait_for(
                reader.readline(), timeout=self.read_timeout
            )
        except TimeoutError:
            logger.info("Timeout la citirea liniei Telnet (posibil Slowloris)")
            return None
        except asyncio.LimitOverrunError as err:
            logger.warning(
                "Linie Telnet prea lungă (LimitOverrunError, consumed=%s); se trunchiază",
                err.consumed,
            )
            await self._drain_overrun(reader, err.consumed)
            return ""

        if not raw:
            return None
        return self._clean_input(raw)

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        source_ip = str(peer[0]) if peer else "unknown"
        source_port = int(peer[1]) if peer and len(peer) > 1 else 0
        session_id = str(uuid.uuid4())

        if not await self.rate_limiter.allow_connection(source_ip):
            logger.warning(
                "Conexiune Telnet respinsă prin rate limit de la %s:%s",
                source_ip,
                source_port,
            )
            try:
                await self._send_line(writer, RATE_LIMIT_MSG)
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            writer.close()
            await writer.wait_closed()
            return

        logger.info(
            "Conexiune Telnet nouă (%s) de la %s:%s",
            session_id,
            source_ip,
            source_port,
        )

        state = TelnetAuthState.LOGIN_PROMPT
        current_username = ""
        attempts = 0

        try:
            await self._send_line(writer, TELNET_BANNER)

            while state != TelnetAuthState.SHELL_SESSION:
                if state == TelnetAuthState.LOGIN_PROMPT:
                    await self._send_line(writer, LOGIN_PROMPT)
                    line = await self._read_line(reader)
                    if line is None:
                        break
                    current_username = line
                    state = TelnetAuthState.PASSWORD_PROMPT

                elif state == TelnetAuthState.PASSWORD_PROMPT:
                    await self._send_line(writer, PASSWORD_PROMPT)
                    line = await self._read_line(reader)
                    if line is None:
                        break
                    password = line
                    attempts += 1

                    if self._verify_credentials(current_username, password):
                        self._record_auth_attempt(
                            source_ip=source_ip,
                            source_port=source_port,
                            username=current_username,
                            password=password,
                            status="SUCCESS",
                        )
                        state = TelnetAuthState.SHELL_SESSION
                    else:
                        self._record_auth_attempt(
                            source_ip=source_ip,
                            source_port=source_port,
                            username=current_username,
                            password=password,
                            status="FAILED",
                        )
                        if attempts >= MAX_AUTH_ATTEMPTS:
                            await self._send_line(writer, AUTH_FAILED_MSG)
                            break
                        await self._send_line(writer, AUTH_FAILED_MSG)
                        state = TelnetAuthState.LOGIN_PROMPT

            if state == TelnetAuthState.SHELL_SESSION:
                await self._handle_shell_session(
                    reader=reader,
                    writer=writer,
                    session_id=session_id,
                    source_ip=source_ip,
                    username=current_username,
                )

        except (ConnectionResetError, BrokenPipeError):
            logger.warning(
                "Conexiune întreruptă de clientul %s:%s",
                source_ip,
                source_port,
            )
        finally:
            await self.rate_limiter.release_connection(source_ip)
            writer.close()
            await writer.wait_closed()
            logger.info("Conexiune Telnet închisă de la %s:%s", source_ip, source_port)

    async def _handle_shell_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        source_ip: str,
        username: str,
    ) -> None:
        """Bucla interactivă a shell-ului simulat după autentificare."""
        logger.info(
            "Sesiune Telnet autentificată (%s) pentru '%s' de la %s",
            session_id,
            username,
            source_ip,
        )
        await self._send_line(
            writer, f"\r\nWelcome to Ubuntu 22.04.3 LTS\r\n{SHELL_PROMPT}"
        )
        while True:
            cmd = await self._read_line(reader)
            if cmd is None:
                break

            if cmd.strip():
                self._record_shell_command(
                    session_id=session_id,
                    source_ip=source_ip,
                    username=username,
                    command=cmd,
                )

            if cmd.strip() in {"exit", "logout"}:
                await self._send_line(writer, "logout\r\n")
                break

            output = self._execute_fake_command(cmd)
            await self._send_line(writer, f"{output}{SHELL_PROMPT}")

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self.handle_client,
            host=self.config.host,
            port=self.config.telnet_port,
            limit=MAX_LINE_BYTES,
        )
        logger.info(
            "Serverul Telnet ascultă pe %s:%s",
            self.config.host,
            self.config.telnet_port,
        )
        async with self._server:
            await self._server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    server = TelnetHoneypotServer(HoneypotConfig())
    asyncio.run(server.start())