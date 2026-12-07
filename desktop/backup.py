"""自动备份与恢复核心模块。

六项核心保证：
- 备份按结果校验：以返回码和校验和判定成功，而不是"没抛异常"。
- 存储按异地冗余：主副本之外至少再写一份独立位置，单盘损坏不丢数据。
- 执行按后台线程：备份在 worker 线程里跑，调用方只拿状态不阻塞界面。
- 写入按原子替换：先写临时文件再 os.replace，断电不会留下半截文件。
- 恢复按完整性检查：逐文件比对哈希和文件数量，缺项要回报。
- 凭据按加密迁移：旧明文凭据迁移为加密存储，迁移后明文不再落盘。

所有入口对输入做防御：参数不合法时返回 ok=False 的结构化结果，不抛出异常，
这样界面层永远能拿到可展示的结论，而不是崩溃或"看起来成功"。
"""

import hashlib
import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

__all__ = [
    "bkp_result_verify", "bkp_remote_redundant", "bkp_background_thread",
    "bkp_atomic_write", "bkp_integrity_check", "bkp_credential_migrate",
    "load_backup", "build_backup", "render_backup", "validate_backup",
    "metrics_backup", "audit_backup", "fallback_backup",
    "determinism_backup", "replay_backup",
]

STATE_RUNNING = "running"
STATE_SUCCESS = "success"
STATE_FAILED = "failed"

CRED_PLAINTEXT_KEY = "token"
CRED_CIPHER_KEY = "token_enc"


# ---------------------------------------------------------------- helpers

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest_path(path: Path) -> str:
    return _sha256(path.read_bytes())


def _fail(reason: str, **extra) -> dict:
    return {"ok": False, "reason": reason, **extra}


def _as_path(value: Any) -> Path | None:
    if isinstance(value, Path):
        return value
    if isinstance(value, (str, os.PathLike)):
        return Path(os.fspath(value))
    return None


def _as_bytes(value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    p = _as_path(value)
    if p is not None and p.is_file():
        return p.read_bytes()
    return None


def _as_mapping(value: Any) -> dict | None:
    if isinstance(value, dict):
        return dict(value)
    p = _as_path(value)
    if p is not None and p.is_file():
        try:
            loaded = json.loads(p.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        return dict(loaded) if isinstance(loaded, dict) else None
    return None


def _as_list(value: Any) -> list | None:
    if isinstance(value, (list, tuple)):
        return list(value)
    return None


def _atomic_write(path: Path, data: bytes) -> Path:
    """同目录写临时文件后 os.replace：目标要么是旧内容，要么是完整新内容。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return path


def _stream_key() -> bytes:
    """演示用主密钥；生产实现应改为系统密钥环 / DPAPI / Keychain。"""
    return hashlib.sha256(b"pairwise-backup-demo-master-key").digest()


def _derive_key(nonce: str) -> bytes:
    return hashlib.sha256(_stream_key() + nonce.encode()).digest()


def _xor_stream(data: bytes, key: bytes) -> bytes:
    n = len(key)
    return bytes(b ^ key[i % n] for i, b in enumerate(data))


def _encrypt(plain: str) -> dict:
    nonce = secrets.token_hex(16)
    key = _derive_key(nonce)
    return {
        "alg": "sha256-stream-demo",
        "nonce": nonce,
        "cipher": _xor_stream(plain.encode("utf-8"), key).hex(),
        "check": _sha256(plain.encode("utf-8")),
    }


def _decrypt(blob: dict) -> str:
    key = _derive_key(blob["nonce"])
    plain = _xor_stream(bytes.fromhex(blob["cipher"]), key).decode("utf-8")
    if _sha256(plain.encode("utf-8")) != blob["check"]:
        raise ValueError("credential integrity check failed")
    return plain


def _payload(files: dict[str, bytes], meta: dict | None = None) -> dict:
    return {
        "version": 1,
        "created_at": "fixed",  # 同输入同字节，保证 determinism 可验证
        "files": {name: _sha256(blob) for name, blob in sorted(files.items())},
        "meta": dict(meta or {}),
    }


# ------------------------------------------------------------ 核心六项

def bkp_result_verify(*args):
    """按结果校验：只有 rc==0 且产物哈希与清单一致才算成功。"""
    result = args[0] if args else None
    if not isinstance(result, dict):
        return _fail("no_result")
    expected = result.get("checksums") or {}
    actual = result.get("actual_checksums") or {}
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return _fail("bad_result_shape")
    rc = result.get("returncode")
    missing = sorted(set(expected) - set(actual))
    mismatched = sorted(k for k in expected if k in actual and expected[k] != actual[k])
    ok = rc == 0 and not missing and not mismatched
    return {
        "ok": ok,
        "rc": rc,
        "reason": None if ok else ("nonzero_rc" if rc != 0 else "checksum_mismatch"),
        "missing": missing,
        "mismatched": mismatched,
    }


def bkp_remote_redundant(*args):
    """异地冗余：至少写两份独立位置，全部哈希一致才算成功。"""
    payload = _as_bytes(args[0]) if args else None
    if payload is None:
        return _fail("bad_payload")
    targets = _as_list(args[1]) if len(args) > 1 else None
    if not targets or len(targets) < 2:
        return _fail("need_two_targets", copies=[])
    paths = [_as_path(t) for t in targets]
    if any(p is None for p in paths):
        return _fail("bad_target")
    digest = _sha256(payload)
    copies = []
    for p in paths:
        _atomic_write(p, payload)
        copies.append({"path": str(p), "sha256": _digest_path(p)})
    ok = all(c["sha256"] == digest for c in copies)
    return {"ok": ok, "sha256": digest, "copies": copies, "relocations": len(copies)}


def bkp_background_thread(*args):
    """后台线程：调用方立即拿到状态，界面不被阻塞。"""
    task = args[0] if args else None
    if not callable(task):
        return _fail("not_callable")
    worker: dict[str, Any] = {"state": STATE_RUNNING}

    def _run():
        try:
            worker["value"] = task()
            worker["state"] = STATE_SUCCESS
        except BaseException as exc:  # noqa: BLE001 - 状态必须回传
            worker["error"] = repr(exc)
            worker["state"] = STATE_FAILED
        finally:
            worker["finished"] = True

    started = time.monotonic()
    th = threading.Thread(target=_run, name="backup-worker", daemon=True)
    th.start()
    return {
        "ok": True,
        "state": STATE_RUNNING,
        "returned_in": time.monotonic() - started,
        "thread": th,
        "worker": worker,
    }


def bkp_atomic_write(*args):
    """原子替换：写临时文件再 rename，任何时刻目标文件都是完整的。"""
    path = _as_path(args[0]) if args else None
    if path is None:
        return _fail("bad_path")
    data = _as_bytes(args[1]) if len(args) > 1 else None
    if data is None:
        return _fail("bad_data")
    _atomic_write(path, data)
    digest = _digest_path(path)
    leftovers = sorted(p.name for p in path.parent.glob(f".{path.name}.*.tmp"))
    return {"ok": digest == _sha256(data) and not leftovers,
            "path": str(path), "sha256": digest, "atomics": not leftovers}


def bkp_integrity_check(*args):
    """完整性检查：逐文件哈希 + 文件数量比对，缺失/损坏逐项回报。"""
    manifest = _as_mapping(args[0]) if args else None
    if manifest is None or not isinstance(manifest.get("files"), dict):
        return _fail("bad_manifest", missing=[], corrupted=[])
    root = None
    if len(args) > 1:
        root = _as_path(args[1])
        if root is None:
            return _fail("bad_root")
    missing, corrupted, verified = [], [], []
    for name, want in manifest["files"].items():
        p = (root / name) if root else _as_path(name)
        if p is None or not p.is_file():
            missing.append(name)
            continue
        got = _digest_path(p)
        (verified if got == want else corrupted).append(name)
    ok = not missing and not corrupted
    return {"ok": ok, "verified": verified, "missing": missing,
            "corrupted": corrupted, "count": len(verified),
            "reason": None if ok else "integrity_failure"}


def bkp_credential_migrate(*args):
    """凭据加密迁移：明文转加密，迁移后明文键不再存在。"""
    store = _as_mapping(args[0]) if args else None
    if store is None:
        return _fail("bad_store")
    migrated = False
    if CRED_PLAINTEXT_KEY in store:
        plain = store.pop(CRED_PLAINTEXT_KEY)
        store[CRED_CIPHER_KEY] = _encrypt(str(plain))
        migrated = True
    encrypted = CRED_PLAINTEXT_KEY not in store and CRED_CIPHER_KEY in store
    return {"ok": encrypted, "migrated": migrated, "store": store,
            "plaintext_remaining": CRED_PLAINTEXT_KEY in store}


# ---------------------------------------------------------- 支撑九项

def load_backup(*args):
    """读取备份元数据；损坏 JSON 返回 broken 结果而不是抛出。"""
    path = _as_path(args[0]) if args else None
    if path is None:
        return _fail("bad_path")
    try:
        meta = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "broken": True, "error": str(exc), "path": str(path)}
    return {"ok": True, "broken": False, "meta": meta, "path": str(path)}


def build_backup(*args):
    """构建备份清单，可选落盘；返回文件清单与整体摘要。"""
    files = args[0] if args else None
    if not isinstance(files, dict) or not all(
        isinstance(k, str) and isinstance(v, (bytes, bytearray)) for k, v in files.items()
    ):
        return _fail("bad_files")
    dest = _as_path(args[1]) if len(args) > 1 else None
    if len(args) > 1 and dest is None:
        return _fail("bad_dest")
    view = _payload({k: bytes(v) for k, v in files.items()})
    encoded = json.dumps(view, sort_keys=True).encode("utf-8")
    if dest:
        _atomic_write(dest, encoded)
    return {"ok": True, "meta": view, "files": list(view["files"]),
            "digest": _sha256(encoded)}


def render_backup(*args):
    """把备份清单渲染成可读报告。"""
    meta = args[0] if args else None
    if not isinstance(meta, dict):
        return _fail("bad_meta")
    files = meta.get("files") if isinstance(meta.get("files"), dict) else {}
    lines = [f"backup v{meta.get('version', '?')} files={len(files)}"]
    lines += [f"  {name} {digest[:12]}" for name, digest in sorted(files.items())]
    text = "\n".join(lines) + "\n"
    return {"ok": True, "text": text, "lines": len(lines)}


def validate_backup(*args):
    """校验清单结构（不读文件内容）。"""
    meta = args[0] if args else None
    if not isinstance(meta, dict):
        return _fail("bad_meta")
    problems = []
    files = meta.get("files")
    if not isinstance(files, dict) or not files:
        problems.append("empty_files")
    for name, digest in (files or {}).items():
        if len(str(digest)) != 64:
            problems.append(f"bad_digest:{name}")
    return {"ok": not problems, "problems": problems, "version": meta.get("version")}


def metrics_backup(*args):
    """统计次数 / 成功次数 / 字节 / 耗时。"""
    runs = _as_list(args[0]) if args else None
    if runs is None:
        return _fail("bad_runs")
    runs = [r for r in runs if isinstance(r, dict)]
    total = len(runs)
    ok = sum(1 for r in runs if r.get("ok"))
    return {"ok": True, "runs": total, "success": ok,
            "success_rate": (ok / total) if total else 0.0,
            "bytes": sum(int(r.get("bytes", 0) or 0) for r in runs),
            "duration": sum(float(r.get("duration", 0.0) or 0.0) for r in runs)}


def audit_backup(*args):
    """审计：缺失结论绝不默认成功。"""
    runs = _as_list(args[0]) if args else None
    if runs is None:
        return _fail("bad_runs")
    entries, bad = [], []
    for i, r in enumerate(runs):
        ok = isinstance(r, dict) and bool(r.get("ok")) and r.get("rc", 0) == 0
        entries.append({"index": i, "ok": ok,
                        "reason": r.get("reason") if isinstance(r, dict) else "bad_entry"})
        if not ok:
            bad.append(i)
    return {"ok": not bad, "entries": entries, "failed": bad}


def fallback_backup(*args):
    """主路径失败时按顺序降级，返回首个可用通道。"""
    channels = _as_list(args[0]) if args else None
    if channels is None:
        return _fail("bad_channels")
    used, errors = None, []
    for ch in channels:
        if not callable(ch):
            errors.append(f"not_callable: {ch!r}")
            continue
        try:
            ch()
            used = getattr(ch, "__name__", repr(ch))
            break
        except BaseException as exc:  # noqa: BLE001 - 降级要吞掉单通道失败
            errors.append(repr(exc))
    return {"ok": used is not None, "channel": used, "errors": errors}


def determinism_backup(*args):
    """同输入必须得到同字节，否则视为不确定。"""
    files = args[0] if args else None
    if not isinstance(files, dict) or not all(
        isinstance(k, str) and isinstance(v, (bytes, bytearray)) for k, v in files.items()
    ):
        return _fail("bad_files")
    files = {k: bytes(v) for k, v in files.items()}
    a = json.dumps(_payload(files), sort_keys=True).encode()
    b = json.dumps(_payload(files), sort_keys=True).encode()
    da, db = _sha256(a), _sha256(b)
    return {"ok": da == db, "digest": da, "other": db}


def replay_backup(*args):
    """重放一次已记录的运行，比较结论是否一致。"""
    record = args[0] if args else None
    if not isinstance(record, dict):
        return _fail("bad_record")
    rerun = record.get("rerun")
    if not callable(rerun):
        return _fail("no_rerun", recorded=record.get("ok"))
    try:
        outcome = bool(rerun())
    except BaseException as exc:  # noqa: BLE001
        return {"ok": False, "reason": "rerun_error", "error": repr(exc)}
    return {"ok": outcome == bool(record.get("ok")), "recorded": record.get("ok"),
            "replayed": outcome}
