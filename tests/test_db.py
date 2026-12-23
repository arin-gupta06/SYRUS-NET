from __future__ import annotations

import sqlite3
import threading
import time

from syrus.server.db import Database


def test_audit_detects_tampering_and_tail_truncation(tmp_path):
    path = tmp_path / "s.db"
    db = Database(path)
    db.audit("test", "one", {"n": 1})
    db.audit("test", "two", {"n": 2})
    assert db.audit_verify()["ok"]
    raw = sqlite3.connect(path)
    raw.execute("UPDATE audit SET data='{\"n\":99}' WHERE seq=1")
    raw.commit()
    assert db.audit_verify()["ok"] is False

    db2 = Database(tmp_path / "t.db")
    db2.audit("test", "one")
    db2.audit("test", "two")
    raw2 = sqlite3.connect(tmp_path / "t.db")
    raw2.execute("DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
    raw2.commit()
    result = db2.audit_verify()
    assert result["ok"] is False
    assert "tail" in result["reason"]


def test_token_cannot_be_consumed_by_concurrent_connections(tmp_path):
    path = tmp_path / "c.db"
    setup = Database(path)
    setup.add_token("hash", ["tag"], time.time() + 60)
    setup.close()
    results = []
    lock = threading.Lock()

    def consume():
        db = Database(path)
        got = db.consume_token("hash")
        with lock:
            results.append(got)
        db.close()

    threads = [threading.Thread(target=consume) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(["tag"]) == 1
    assert results.count(None) == 11
