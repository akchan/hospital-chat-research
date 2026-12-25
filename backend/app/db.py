"""SQLiteへの接続。読み取り用と書き込み用のトランザクションを分ける。"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker


def make_engine(path: Path, *, write: bool) -> Engine:
    engine = create_engine(
        f"sqlite:///{path}",
        connect_args={"timeout": 15, "check_same_thread": False},
        pool_size=1 if write else 20,
        max_overflow=0 if write else 30,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(conn: Any, _: Any) -> None:
        # トランザクションの開始をSQLAlchemy側で制御する
        conn.isolation_level = None
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=FULL")
        cursor.execute("PRAGMA foreign_keys=ON")
        # 削除した本文をDBの空き領域に残さない
        cursor.execute("PRAGMA secure_delete=ON")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE" if write else "BEGIN")

    return engine


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.write_engine = make_engine(path, write=True)
        self.read_engine = make_engine(path, write=False)
        self._writer = sessionmaker(self.write_engine, expire_on_commit=False)
        self._reader = sessionmaker(self.read_engine, expire_on_commit=False)

    @contextmanager
    def write(self) -> Iterator[Session]:
        """書き込み用。最初からロックを取るので、確認と更新の間に割り込まれない。"""
        with self._writer.begin() as session:
            yield session

    @contextmanager
    def read(self) -> Iterator[Session]:
        with self._reader() as session:
            yield session

    def purge_wal(self) -> None:
        """WALに残る古い内容を消す。読み取り中の接続があれば次の機会に回す。"""
        with self.write_engine.connect() as conn:
            raw = conn.connection.driver_connection
            assert raw is not None
            raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def close(self) -> None:
        self.read_engine.dispose()
        self.write_engine.dispose()
