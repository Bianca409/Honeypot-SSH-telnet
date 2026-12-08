from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque


class ConnectionRateLimiter:
    """Limitează conexiunile concurente (global și per IP) și rata pe minut."""

    def __init__(
        self,
        max_global_connections: int = 50,
        max_per_ip_connections: int = 5,
        max_attempts_per_minute: int = 20,
        window_seconds: float = 60.0,
    ) -> None:
        self.max_global_connections = max_global_connections
        self.max_per_ip_connections = max_per_ip_connections
        self.max_attempts_per_minute = max_attempts_per_minute
        self.window_seconds = window_seconds

        self._lock = asyncio.Lock()
        self._active_global = 0
        self._active_per_ip: dict[str, int] = defaultdict(int)
        self._attempts_per_ip: dict[str, deque[float]] = defaultdict(deque)

    async def allow_connection(self, ip: str) -> bool:
        """Verifică și rezervă un slot de conexiune + rată pe minut pentru IP."""
        now = time.monotonic()
        async with self._lock:
            if self._active_global >= self.max_global_connections:
                return False
            if self._active_per_ip[ip] >= self.max_per_ip_connections:
                return False

            history = self._attempts_per_ip[ip]
            cutoff = now - self.window_seconds
            while history and history[0] < cutoff:
                history.popleft()

            if len(history) >= self.max_attempts_per_minute:
                return False

            history.append(now)
            self._active_global += 1
            self._active_per_ip[ip] += 1
            return True

    async def release_connection(self, ip: str) -> None:
        """Eliberează slotul activ la închiderea conexiunii."""
        async with self._lock:
            if self._active_global > 0:
                self._active_global -= 1
            if self._active_per_ip[ip] > 0:
                self._active_per_ip[ip] -= 1
                if self._active_per_ip[ip] == 0:
                    del self._active_per_ip[ip]

    async def allow_attempt(self, ip: str) -> bool:
        """Verifică rata de încercări pe minut (ex. autentificare SSH)."""
        now = time.monotonic()
        async with self._lock:
            history = self._attempts_per_ip[ip]
            cutoff = now - self.window_seconds
            while history and history[0] < cutoff:
                history.popleft()

            if len(history) >= self.max_attempts_per_minute:
                return False

            history.append(now)
            return True