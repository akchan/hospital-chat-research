"""SQLiteへの接続。読み取り用と書き込み用のトランザクションを分ける。"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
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
        # 例外の文字列に、本文などの値を含めない
        hide_parameters=True,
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
        # 前回の終了までに消せなかった分があるかもしれないため、起動後に1回は実行する
        self._purge_requested = True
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

    def request_purge(self) -> None:
        """削除した内容がWALに残っているため、purge_walで消すまで覚えておく。"""
        self._purge_requested = True

    def purge_wal(self) -> bool:
        """WALに残る古い内容を消す。読み取り中の接続があれば待たず、次の定期処理で再び試す。"""
        if not self._purge_requested:
            return True
        self._purge_requested = False
        with closing(sqlite3.connect(self.path, timeout=0, isolation_level=None)) as conn:
            try:
                busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
            except sqlite3.OperationalError:
                busy = 1
        if busy:
            self._purge_requested = True
        return not busy

    def close(self) -> None:
        self.read_engine.dispose()
        self.write_engine.dispose()
