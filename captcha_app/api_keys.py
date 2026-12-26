"""API Key CRUD（每次校验同时核对 Key 与所属用户状态，避免撤销延迟）"""
import secrets
import time

from . import config
from .db import backend, get_db
from .utils import now

DEMO_PREFIX = "cg-demo-"

def _invalidate_api_key(key):
    # 演示 Key 页面注入缓存最多 15 秒；删除/禁用时立即失效，避免继续发已撤销 Key。
    if _demo_key_cache.get("key") == key:
        _demo_key_cache["key"] = None
        _demo_key_cache["at"] = 0.0


def ensure_demo_key() -> str:
    """演示页专用 Key：多实例共享同一持久化 Key；缺失或被禁用时才新建。

    不再在实例启动时删除其他实例正在使用的 demo Key。
    """
    conn = get_db()
    row = conn.execute(
        "SELECT key FROM api_keys WHERE key LIKE ? AND owner = 'demo' AND enabled = 1 "
        "ORDER BY created_at DESC LIMIT 1",
        (DEMO_PREFIX + "%",),
    ).fetchone()
    if row:
        _demo_key_cache["key"] = row["key"]
        _demo_key_cache["at"] = time.time()
        return row["key"]
    key = DEMO_PREFIX + secrets.token_hex(8)
    conn.execute(
        "INSERT INTO api_keys (key, name, owner, created_at, enabled, note) "
        "VALUES (?, ?, 'demo', ?, 1, ?)",
        (key, "演示页 Key（受限）", now(), "仅供演示页使用，受限流保护"),
    )
    conn.commit()
    _demo_key_cache["key"] = key
    _demo_key_cache["at"] = time.time()
    return key


# 演示 Key 短缓存：避免每个页面请求都查库；TTL 兜底，后台删除/禁用后最多 N 秒生效
_demo_key_cache = {"key": None, "at": 0.0}
_DEMO_KEY_CACHE_TTL = 15


def get_demo_key() -> str:
    """获取当前演示 Key；不存在（被删除）时重新生成。结果缓存 _DEMO_KEY_CACHE_TTL 秒。"""
    now_t = time.time()
    if _demo_key_cache["key"] and (now_t - _demo_key_cache["at"]) < _DEMO_KEY_CACHE_TTL:
        return _demo_key_cache["key"]
    conn = get_db()
    row = conn.execute(
        "SELECT key FROM api_keys WHERE key LIKE ? AND owner = 'demo' AND enabled = 1 "
        "ORDER BY created_at DESC LIMIT 1",
        (DEMO_PREFIX + "%",),
    ).fetchone()
    key = row["key"] if row else ensure_demo_key()
    _demo_key_cache["key"] = key
    _demo_key_cache["at"] = now_t
    return key

def check_api_key(key):
    if not key or not isinstance(key, str) or len(key) > 256:
        return False
    conn = get_db()
    row = conn.execute(
        "SELECT k.enabled, k.owner, u.enabled AS owner_enabled "
        "FROM api_keys k LEFT JOIN users u ON u.username = k.owner "
        "WHERE k.key = ?",
        (key,),
    ).fetchone()
    if not row or not row["enabled"]:
        return False
    owner = row.get("owner") or ""
    if (owner == "demo" and key.startswith(DEMO_PREFIX)) or owner == config.ADMIN_USER:
        return True
    # 普通用户名下 Key 必须随账号启停；用户已删除时 owner_enabled 为 NULL。
    return bool(row.get("owner_enabled"))

def list_api_keys():
    conn = get_db()
    rows = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]

def create_api_key(name, note="", owner="admin"):
    key = "ak-" + secrets.token_hex(16)
    conn = get_db()
    conn.execute(
        "INSERT INTO api_keys (key, name, owner, created_at, enabled, note) VALUES (?, ?, ?, ?, 1, ?)",
        (key, name or "未命名", owner or "admin", now(), note or "")
    )
    conn.commit()
    return key


def create_api_key_with_quota(name, note, owner, quota):
    """在单个写事务内完成账号校验、配额计数和插入。

    返回 (key, error_msg)；超配额/账号无效不创建。SQLite 通过 BEGIN IMMEDIATE
    串行化，PostgreSQL 通过锁定用户行串行化同一账号的并发创建。
    """
    conn = get_db()
    try:
        with conn.transaction():
            if backend() == "postgres":
                user = conn.execute(
                    "SELECT enabled FROM users WHERE username = ? FOR UPDATE",
                    (owner,),
                ).fetchone()
            else:
                user = conn.execute(
                    "SELECT enabled FROM users WHERE username = ?",
                    (owner,),
                ).fetchone()
            if not user or not user["enabled"]:
                return None, "用户不存在或已禁用"
            cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM api_keys WHERE owner = ?", (owner,)
            ).fetchone()["c"]
            if cnt >= max(0, int(quota)):
                return None, f"已达到 API Key 数量上限（{max(0, int(quota))} 个），请联系管理员"
            key = "ak-" + secrets.token_hex(16)
            conn.execute(
                "INSERT INTO api_keys (key, name, owner, created_at, enabled, note) "
                "VALUES (?, ?, ?, ?, 1, ?)",
                (key, name or "未命名", owner, now(), note or ""),
            )
        return key, ""
    except Exception as e:
        print("[WARN] create_api_key_with_quota failed:", type(e).__name__)
        return None, "创建失败，请稍后重试"

def set_api_key_enabled(key, enabled):
    conn = get_db()
    exists = conn.execute("SELECT 1 FROM api_keys WHERE key = ?", (key,)).fetchone()
    if not exists:
        return False
    conn.execute("UPDATE api_keys SET enabled = ? WHERE key = ?", (1 if enabled else 0, key))
    conn.commit()
    _invalidate_api_key(key)
    return True

def update_api_key(key, name, note):
    conn = get_db()
    exists = conn.execute("SELECT 1 FROM api_keys WHERE key = ?", (key,)).fetchone()
    if not exists:
        return False
    conn.execute(
        "UPDATE api_keys SET name = ?, note = ? WHERE key = ?",
        (name, note, key)
    )
    conn.commit()
    return True

def delete_api_key(key):
    if key == config.DEFAULT_API_KEY:
        return False
    conn = get_db()
    exists = conn.execute("SELECT 1 FROM api_keys WHERE key = ?", (key,)).fetchone()
    if not exists:
        return False
    conn.execute("DELETE FROM api_keys WHERE key = ?", (key,))
    conn.commit()
    _invalidate_api_key(key)
    return True
