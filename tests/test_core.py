import asyncio
import threading
from unittest.mock import patch

import pytest

from src.core.config import HoneypotConfig
from src.main import DatabaseEventLogger


def test_honeypot_config_defaults():
    """Verifică valorile implicite pentru configurația honeypot."""
    config = HoneypotConfig()
    assert config.ssh_port == 2222
    assert config.telnet_port == 2323
    assert config.db_host == "honeypot_mysql"


@pytest.mark.asyncio
async def test_database_event_logger_offloads_off_event_loop():
    main_thread_id = threading.get_ident()
    seen_threads: list[int] = []
    done = asyncio.Event()
    loop = asyncio.get_running_loop()

    def fake_save_auth(**_kwargs):
        seen_threads.append(threading.get_ident())
        loop.call_soon_threadsafe(done.set)
        return True

    event_logger = DatabaseEventLogger(max_workers=1)
    try:
        with patch("src.storage.db.save_auth_attempt", side_effect=fake_save_auth):
            event_logger.log_auth_attempt("ssh", "10.0.0.5", 4444, "root", "pass", "FAILED")
            await asyncio.wait_for(done.wait(), timeout=2.0)
    finally:
        event_logger.shutdown()

    assert len(seen_threads) == 1
    assert seen_threads[0] != main_thread_id
