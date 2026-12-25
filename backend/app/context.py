"""アプリ全体で共有する部品。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.clock import Clock
from app.config import Settings
from app.db import Database
from app.hub import Hub
from app.scanner import Scanner
from app.security import SecretBox
from app.throttle import FailureThrottle, RateCounter, RecentlySeen


@dataclass
class Context:
    settings: Settings
    clock: Clock
    db: Database
    box: SecretBox
    hub: Hub
    scanner: Scanner
    login_throttle: FailureThrottle
    token_throttle: FailureThrottle
    downloads: RateCounter
    partial_reads: RecentlySeen

    def now(self) -> datetime:
        return self.clock.now()
