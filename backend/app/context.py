"""アプリ全体で共有する部品。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.clock import Clock
from app.config import Settings
from app.db import Database
from app.hub import Hub
from app.inspector import Inspector
from app.scanner import Scanner
from app.security import SecretBox
from app.throttle import FailureThrottle, Quota, RateCounter, RecentlySeen
from app.uploads import UploadGate
from app.views import ViewBuffer


@dataclass
class Context:
    settings: Settings
    clock: Clock
    db: Database
    box: SecretBox
    hub: Hub
    scanner: Scanner
    inspector: Inspector
    login_throttle: FailureThrottle
    reauth_throttle: FailureThrottle
    reauth_daily_throttle: FailureThrottle
    token_throttle: FailureThrottle
    password_checks: FailureThrottle
    password_change_throttle: FailureThrottle
    registration_conflicts: FailureThrottle
    downloads: RateCounter
    previews: RateCounter
    new_channels: Quota
    invitations: Quota
    channel_changes: Quota
    uploads: UploadGate
    partial_reads: RecentlySeen
    views: ViewBuffer

    def now(self) -> datetime:
        return self.clock.now()
