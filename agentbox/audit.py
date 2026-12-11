"""해시 체인 감사 로그 (AU-1 ~ AU-4).

- 모든 항목은 직전 항목의 해시를 포함해 SHA-256으로 묶인다.
- 테이블은 추가 전용이다. UPDATE·DELETE는 트리거가 막는다.
- 기록이 실행보다 먼저다. append()가 실패하면 호출자는 실행하지 않는다.
- verify()는 체인을 처음부터 다시 계산해 처음 깨진 지점을 돌려준다.
- 오래된 항목은 운영자가 retention.prune으로만 덜어낸다. 덜어낸 행은 아카이브 파일로 내보내고, 마지막 행의
  id와 해시를 기준점(audit_anchor)으로 남긴다. verify()는 기준점부터 검사하고, 아카이브를 주면 처음부터 잇는다.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    sandbox_id  TEXT,
    actor       TEXT NOT NULL,
    event       TEXT NOT NULL,
    tool        TEXT,
    payload     TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_sandbox_id ON audit (sandbox_id, id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS audit_anchor (
    seq             INTEGER PRIMARY KEY,
    ts              TEXT NOT NULL,
    last_id         INTEGER NOT NULL,
    last_hash       TEXT NOT NULL,
    rows            INTEGER NOT NULL,
    archive         TEXT NOT NULL,
    archive_sha256  TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_anchor_no_update BEFORE UPDATE ON audit_anchor
BEGIN SELECT RAISE(ABORT, 'audit anchors are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_anchor_no_delete BEFORE DELETE ON audit_anchor
BEGIN SELECT RAISE(ABORT, 'audit anchors are append-only'); END;
"""
# 정리(retention.prune)가 잠깐 지웠다가 되돌리는 트리거
NO_DELETE_TRIGGER = "audit_no_delete"
NO_DELETE_SQL = SCHEMA[SCHEMA.index("CREATE TRIGGER IF NOT EXISTS audit_no_delete"):
                     SCHEMA.index("CREATE TABLE IF NOT EXISTS audit_anchor")]
ARCHIVE_FORMAT = "agentbox-audit-archive/1"


# AU-4 비밀값 가림. 값만 *** 로 바꾸고 이름은 남긴다. 등록된 토큰은 register_secret()으로 추가.
# 에이전트가 정한 긴 문자열에도 선형으로 돌게, 이름 길이를 제한하고 왼쪽 끝을 고정한다.
#
# 1) 이름=값: 이름에 비밀 낱말이 있으면 값을 가린다.
#    DB_PASSWORD=…, GITHUB_TOKEN=…, "api_key": "…", password='…', --client-secret …, X-Api-Key: …
_SECRET_NAME = re.compile(
    r"(?i)passw(?:or)?d|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential"
    r"|(?:^|[_.-])key$")
_VALUE = r"""(?:"(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?|[^\s'"&;,|)]+)"""   # 닫히지 않은 따옴표도 줄 끝까지
_ASSIGN = re.compile(r"""(?<![\w.-])([\w.-]{1,100})(["'\]]{0,2}\s*[=:]\s*)(""" + _VALUE + ")")
_FLAG = re.compile(r"(?<![\w-])(--?[\w-]{1,100})(\s+)(" + _VALUE + ")")
# 2) 이름 없이 모양으로 아는 것
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]{0,40}PRIVATE KEY-----|[\s\S]*)")
_URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,20}://[^\s:/@]{1,100}):[^\s@/]{1,200}@")
_USER_PASS_FLAG = re.compile(r"(?<![\w-])(-u|--user)(\s+|=)([^\s:'\"]{1,100}):[^\s'\"]+")   # curl -u user:pass
_AUTH_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|token|digest)\s+)?[^\s'\"]+")
_TOKENS = [
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),                      # OpenAI·Anthropic
    re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),        # Stripe
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                 # AWS 키 ID
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"),                   # GitLab
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),               # Slack
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"),                      # Google API
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),   # JWT
    re.compile(r"\b(agt|hum)_[A-Za-z0-9_\-]{16,}"),
]


def _hide_named(m: re.Match) -> str:
    name, sep, val = m.groups()
    if not _SECRET_NAME.search(name.lstrip("-")):
        return m.group(0)
    q = val[0] if val[:1] in ("'", '"') else ""
    return f"{name}{sep}{q}***{q}"


def mask_text(text: str) -> str:
    text = _PRIVATE_KEY.sub("-----PRIVATE KEY ***-----", text)
    text = _URL_CRED.sub(r"\1:***@", text)
    text = _USER_PASS_FLAG.sub(r"\1\2\3:***", text)
    text = _AUTH_HEADER.sub(lambda m: m.group(1) + "***", text)
    for pat in _TOKENS:
        text = pat.sub("***", text)
    text = _FLAG.sub(_hide_named, text)
    return _ASSIGN.sub(_hide_named, text)


class AuditWriteError(RuntimeError):
    """감사 기록 실패. 이 예외가 나면 도구 호출을 실행하지 않는다."""


# 감사 로그는 지울 수 없어서, 에이전트가 고른 문자열(승인 미리보기, 오류 메시지 속 경로 등)이 그대로 들어가면
# 되돌릴 수 없이 커진다. 어디서 기록하든 해시를 계산하기 전에 여기서 크기를 묶는다 (보안 검수 run-4 F3).
AUDIT_STR_MAX = 64 * 1024        # 문자열 하나 (도구 인자 원문 상한 LOGGED_ARGS_MAX와 같다)
AUDIT_LIST_MAX = 200             # 목록 하나의 항목 수 (승인 미리보기의 영향 표 상한과 같다)
AUDIT_PAYLOAD_MAX = 128 * 1024   # 한 항목 전체 (JSON 바이트)
AUDIT_PAYLOAD_HEAD = 16 * 1024   # 넘으면 남기는 앞부분


def _bound(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) <= AUDIT_STR_MAX:
            return value
        return value[:AUDIT_STR_MAX] + f"…(+{len(value) - AUDIT_STR_MAX}자 생략)"
    if isinstance(value, dict):
        return {_bound(str(k)): _bound(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        out = [_bound(v) for v in value[:AUDIT_LIST_MAX]]
        if len(value) > AUDIT_LIST_MAX:
            out.append(f"…(+{len(value) - AUDIT_LIST_MAX}개 생략)")
        return out
    return value


def bound_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """문자열·목록을 자르고, 그래도 크면 작은 최상위 값(request, approval_id 등)만 남기고 앞부분과 크기·해시로 바꾼다."""
    payload = _bound(payload)
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    if len(blob) <= AUDIT_PAYLOAD_MAX:
        return payload
    kept = {k: v for k, v in payload.items()
            if len(json.dumps(v, ensure_ascii=False, default=str).encode("utf-8")) <= 1024}
    return kept | {"payload_truncated": True, "payload_bytes": len(blob),
                   "payload_sha256": hashlib.sha256(blob).hexdigest(),
                   "payload_head": blob[:AUDIT_PAYLOAD_HEAD].decode("utf-8", errors="replace")}


@dataclass
class VerifyResult:
    ok: bool
    checked: int
    broken_at: int | None = None
    reason: str | None = None
    pruned_through: int | None = None   # 이 id까지는 정리해 아카이브로 옮겼다 (기준점부터 검사함)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "checked": self.checked, "broken_at": self.broken_at, "reason": self.reason,
                "pruned_through": self.pruned_through}


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def compute_hash(prev_hash: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + b"\n" + _canonical(record)).hexdigest()


AUDIT_COLUMNS = "id, ts, sandbox_id, actor, event, tool, payload, prev_hash, hash"


def latest_anchor(conn: sqlite3.Connection) -> tuple[int, str] | None:
    """마지막 정리의 기준점 (지운 마지막 행의 id, 해시). 정리한 적이 없으면 None."""
    r = conn.execute("SELECT last_id, last_hash FROM audit_anchor ORDER BY seq DESC LIMIT 1").fetchone()
    return (r[0], r[1]) if r else None


def check_chain(rows, prev: str, expected_id: int) -> tuple[VerifyResult | None, str, int, int]:
    """rows(DB 행 순서의 튜플)를 prev·expected_id부터 잇는다.
    (깨졌으면 결과 아니면 None, 마지막 해시, 다음 id, 확인한 개수)를 돌려준다."""
    n = 0
    for r in rows:
        rid, why = r[0], None
        if rid != expected_id:
            why = f"id가 {expected_id} 다음에 {rid}로 건너뜀 (항목 삭제 의심)"
        elif r[7] != prev:
            why = "prev_hash가 직전 항목의 해시와 다름"
        else:
            try:
                record = {"id": rid, "ts": r[1], "sandbox_id": r[2], "actor": r[3], "event": r[4], "tool": r[5],
                          "payload": json.loads(r[6])}
                if compute_hash(prev, record) != r[8]:
                    why = "내용이 기록 당시와 다름 (해시 불일치)"
            except (ValueError, TypeError, RecursionError):
                why = "payload를 읽을 수 없음"
        if why:
            return VerifyResult(False, n, rid, why), prev, expected_id, n
        prev, expected_id, n = r[8], expected_id + 1, n + 1
    return None, prev, expected_id, n


def read_archive(path: Path | str) -> tuple[dict[str, Any], list[tuple], list[dict[str, Any]]]:
    """정리 아카이브를 읽는다: (머리, 감사 행 튜플 목록, 승인 행 목록)."""
    head: dict[str, Any] = {}
    rows: list[tuple] = []
    approvals: list[dict[str, Any]] = []
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            kind = d.pop("kind", None)
            if kind == "header":
                head = d
            elif kind == "audit":
                rows.append(tuple(d[c] for c in AUDIT_COLUMNS.split(", ")))
            elif kind == "approval":
                approvals.append(d)
    if head.get("format") != ARCHIVE_FORMAT:
        raise ValueError(f"감사 아카이브가 아님: {path}")
    return head, rows, approvals


def insert_record(conn: sqlite3.Connection, actor: str, event: str, sandbox_id: str | None, tool: str | None,
                  payload: dict[str, Any]) -> int:
    """열린 쓰기 트랜잭션 안에서 체인 끝에 한 항목을 잇는다. 정리로 표가 비었으면 기준점에서 잇는다."""
    row = conn.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone() or latest_anchor(conn)
    prev_hash = row[1] if row else GENESIS
    new_id = (row[0] + 1) if row else 1
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    record = {"id": new_id, "ts": ts, "sandbox_id": sandbox_id, "actor": actor, "event": event, "tool": tool,
              "payload": payload}
    conn.execute(
        "INSERT INTO audit (id, ts, sandbox_id, actor, event, tool, payload, prev_hash, hash)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (new_id, ts, sandbox_id, actor, event, tool, json.dumps(payload, ensure_ascii=False, sort_keys=True),
         prev_hash, compute_hash(prev_hash, record)),
    )
    return new_id


def _row(r: tuple) -> dict[str, Any]:
    return {
        "id": r[0], "ts": r[1], "sandbox_id": r[2], "actor": r[3], "event": r[4],
        "tool": r[5], "payload": json.loads(r[6]), "prev_hash": r[7], "hash": r[8],
    }


class AuditLog:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    # ---- 비밀값 가림 -------------------------------------------------
    def register_secret(self, value: str) -> None:
        if value and len(value) >= 8:
            self._secrets.add(value)

    def _mask(self, value: Any) -> Any:
        if isinstance(value, str):
            out = value
            for s in self._secrets:
                out = out.replace(s, "***")
            return mask_text(out)
        if isinstance(value, dict):
            return {k: self._mask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._mask(v) for v in value]
        return value

    # ---- 기록 ---------------------------------------------------------
    def append(
        self,
        *,
        actor: str,
        event: str,
        sandbox_id: str | None = None,
        tool: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> int:
        """한 항목을 기록하고 id를 돌려준다. 실패하면 AuditWriteError."""
        payload = bound_payload(self._mask(payload or {}))
        try:
            with self._lock:
                self.conn.execute("BEGIN IMMEDIATE")
                try:
                    new_id = insert_record(self.conn, actor, event, sandbox_id, tool, payload)
                    self.conn.execute("COMMIT")
                    return new_id
                except BaseException:
                    try:
                        self.conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
        except sqlite3.Error as e:
            raise AuditWriteError(f"감사 로그 기록 실패: {e}") from e

    # ---- 조회·검증 ----------------------------------------------------
    def list(self, sandbox_id: str | None = None, limit: int = 500, after_id: int = 0) -> list[dict[str, Any]]:
        q = "SELECT id, ts, sandbox_id, actor, event, tool, payload, prev_hash, hash FROM audit WHERE id > ?"
        args: list[Any] = [after_id]
        if sandbox_id:
            q += " AND sandbox_id = ?"
            args.append(sandbox_id)
        q += " ORDER BY id LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        return [_row(r) for r in rows]

    def recent(self, sandbox_id: str | None = None, limit: int = 400) -> tuple[list[dict[str, Any]], int]:
        """최신 limit개(새것부터)와 같은 조건의 실제 전체 개수. list()는 오래된 것부터라 화면용으로 못 쓴다."""
        where, args = (" WHERE sandbox_id = ?", [sandbox_id]) if sandbox_id else ("", [])
        with self._lock:
            total = self.conn.execute("SELECT COUNT(*) FROM audit" + where, args).fetchone()[0]
            rows = self.conn.execute(
                "SELECT id, ts, sandbox_id, actor, event, tool, payload, prev_hash, hash FROM audit" + where
                + " ORDER BY id DESC LIMIT ?", args + [limit]).fetchall()
        return [_row(r) for r in rows], total

    def belongs_to(self, rid: int, sandbox_id: str) -> bool:
        with self._lock:
            return self.conn.execute("SELECT 1 FROM audit WHERE id = ? AND sandbox_id = ?",
                                     (rid, sandbox_id)).fetchone() is not None

    _VERIFY_BATCH = 200

    def _verify_live(self, anchor: tuple[int, str] | None, prev: str, expected: int,
                     total: int = 0) -> VerifyResult | None:
        """현재 audit 표를 _VERIFY_BATCH 행씩 끊어 검사한다. 해시 계산은 _lock 밖에서 돌려 다른 요청의
        append()가 길게 막히지 않게 하고, 한꺼번에 전체 표를 메모리에 올리지 않는다 (보안 검수 run-6 F2)."""
        through = anchor[0] if anchor and anchor[0] > 0 else None
        cursor_id = anchor[0] if anchor else 0
        cur_prev, cur_exp, cur_total = prev, expected, total
        saw_any = False
        while True:
            with self._lock:
                if latest_anchor(self.conn) != anchor:
                    return None  # 검사 도중 retention.prune이 기준점을 바꿨다
                if saw_any:
                    rows = self.conn.execute(
                        f"SELECT {AUDIT_COLUMNS} FROM audit WHERE id > ? ORDER BY id LIMIT ?",
                        (cursor_id, self._VERIFY_BATCH),
                    ).fetchall()
                else:
                    # 기준점 이하의 행도 실제 표에 남아 있으면 체인이 깨진 것이다.
                    rows = self.conn.execute(
                        f"SELECT {AUDIT_COLUMNS} FROM audit ORDER BY id LIMIT ?", (self._VERIFY_BATCH,),
                    ).fetchall()
            if not rows:
                break
            saw_any = True
            broken, cur_prev, cur_exp, n = check_chain(rows, cur_prev, cur_exp)
            cur_total += n
            if broken:
                broken.checked = cur_total
                broken.pruned_through = through
                return broken
            cursor_id = rows[-1][0]
            if len(rows) < self._VERIFY_BATCH:
                break
        if anchor and not saw_any:   # 정리는 같은 트랜잭션에서 audit_pruned 항목을 남기므로 비어 있을 수 없다
            return VerifyResult(False, total, expected, "정리 뒤의 항목이 하나도 없음 (항목 삭제 의심)", through)
        return VerifyResult(True, cur_total, pruned_through=through)

    def verify(self) -> VerifyResult:
        """기준점(마지막 정리)부터 체인을 다시 계산한다. 정리한 적이 없으면 처음부터."""
        while True:
            with self._lock:
                anchor = latest_anchor(self.conn)
            prev, start = (anchor[1], anchor[0] + 1) if anchor else (GENESIS, 1)
            res = self._verify_live(anchor, prev, start)
            if res is not None:
                return res

    def verify_archives(self, paths: list[Path | str]) -> VerifyResult:
        """아카이브(오래된 것부터)와 지금 표를 처음부터 이어 검사한다. 아카이브마다 정리 기록(기준점)의
        sha256과 마지막 행이 맞아야 한다."""
        with self._lock:
            anchors = self.conn.execute(
                "SELECT last_id, last_hash, archive_sha256 FROM audit_anchor ORDER BY seq").fetchall()
        if len(paths) != len(anchors):
            return VerifyResult(False, 0, None, f"정리 기록은 {len(anchors)}번인데 아카이브는 {len(paths)}개")
        prev, expected, total = GENESIS, 1, 0
        for path, (last_id, last_hash, sha) in zip(paths, anchors):
            try:
                digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            except OSError:
                return VerifyResult(False, total, None, f"아카이브를 읽을 수 없음: {path}")
            if digest != sha:
                return VerifyResult(False, total, None, f"아카이브가 정리 기록과 다름 (sha256): {path}")
            _, arows, _ = read_archive(path)
            broken, prev, expected, n = check_chain(arows, prev, expected)
            total += n
            if broken:
                broken.checked = total
                return broken
            if expected - 1 != last_id or prev != last_hash:
                return VerifyResult(False, total, None, f"아카이브의 마지막 행이 기준점과 다름: {path}")
        anchor = (anchors[-1][0], anchors[-1][1]) if anchors else None
        res = self._verify_live(anchor, prev, expected, total)
        if res is None:
            return VerifyResult(False, total, None, "검사하는 사이 정리 기록이 바뀜. 다시 실행할 것")
        return res
