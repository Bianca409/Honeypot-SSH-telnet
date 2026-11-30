import asyncio
import contextlib
import logging
from typing import Any

import uvicorn

from src.core.config import HoneypotConfig
from src.protocols.ssh_server import SSHHoneypotServer
from src.protocols.telnet_server import TelnetHoneypotServer
from src.storage import db

logger = logging.getLogger(__name__)


class DatabaseEventLogger:
    """Adaptează apelurile din protocoale către funcțiile din src.storage.db."""

    def log_auth_attempt(
        self,
        protocol: str,
        source_ip: str,
        source_port: int,
        username: str,
        password: str,
        status: str,
    ) -> None:
        db.save_auth_attempt(
            protocol=protocol.upper(),
            source_ip=source_ip,
            source_port=source_port,
            username=username,
            password=password,
            status=status,
        )

    def log_shell_command(
        self,
        session_id: str,
        source_ip: str,
        command: str,
        username: str = "",
        protocol: str = "",
    ) -> None:
        _ = (username, protocol)
        db.save_shell_command(
            session_id=session_id,
            source_ip=source_ip,
            command=command,
        )


async def _run_api_server(config: HoneypotConfig) -> None:
    """Pornește aplicația FastAPI din src/web/app.py."""
    from src.web.app import app as web_app

    api_port = getattr(config, "api_port", 8000)
    server_config = uvicorn.Config(
        web_app,
        host=config.host,
        port=api_port,
        log_level="info",
    )
    server = uvicorn.Server(server_config)
    logger.info("Serverul Web/API ascultă pe %s:%s", config.host, api_port)
    await server.serve()


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    config = HoneypotConfig()
    event_logger = DatabaseEventLogger()

    ssh_server = SSHHoneypotServer(config=config, event_logger=event_logger)
    telnet_server = TelnetHoneypotServer(config=config, event_logger=event_logger)

    tasks: list[asyncio.Task[Any]] = [
        asyncio.create_task(ssh_server.start(), name="ssh-server"),
        asyncio.create_task(telnet_server.start(), name="telnet-server"),
        asyncio.create_task(_run_api_server(config), name="web-api"),
    ]

    logger.info("Honeypot-ul a pornit (SSH, Telnet și Web/API).")
    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        logger.info("Oprire serviciu honeypot...")
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())
