"""抗自动化：轨迹/时序分析与失败锁定（Redis 共享 / 内存兜底）"""
import random
import math
from collections import defaultdict

from . import config
from .redis_client import get_redis
from .utils import now

# 内存兜底（无 Redis 时使用；Redis 模式下计数器与锁均存 Redis，多实例共享）
_fail_counter = defaultdict(int)
_fail_lock_until = {}


def _client_key(ip, api_key=""):
    return f"{ip}|{(api_key or '')[:16]}"


# ---------- Redis 共享锁定 ----------
# 计数器键：failc:{k}（TTL 窗口内滑动衰减）；锁键：faill:{k}（EX 过期即解锁）
# 登录锁定使用独立前缀（loginl:/loginc:），与业务锁定互不影响。

def _rcnt_key(k, login=False):
    return f"loginc:{k}" if login else f"failc:{k}"


def _rlock_key(k, login=False):
    return f"loginl:{k}" if login else f"faill:{k}"


def _redis_locked(r, k, login=False) -> tuple:
    """Redis 锁定查询，返回 (locked, remaining_seconds)。"""
    try:
        ttl = r.ttl(_rlock_key(k, login))
        if ttl == -2:  # 键不存在
            return False, 0
        if ttl == -1:  # 异常的无 TTL 键，清理
            r.delete(_rlock_key(k, login))
            return False, 0
        return True, ttl + 1
    except Exception:
        return False, 0


def _cleanup_expired():
    """清理内存模式下已过期的锁定记录和计数器，防止内存无限增长。"""
    now_t = now()
    expired = [k for k, v in _fail_lock_until.items() if v < now_t]
    for k in expired:
        _fail_lock_until.pop(k, None)
        _fail_counter.pop(k, None)
    # 清理计数器为 0 且无锁定记录的孤立条目
    stale = [k for k, c in _fail_counter.items() if c == 0 and k not in _fail_lock_until]
    for k in stale:
        _fail_counter.pop(k, None)


def is_locked(ip, api_key="") -> tuple:
    """返回 (locked, remaining_seconds)"""
    now_t = now()
    # 概率触发全局过期清理（避免内存无限增长）
    if len(_fail_lock_until) > 500 and random.random() < 0.05:
        _cleanup_expired()

    k = _client_key(ip, api_key)
    r = get_redis()
    if r:
        locked, remain = _redis_locked(r, k)
        if locked:
            return True, remain
        return False, 0

    until = _fail_lock_until.get(k, 0)
    if until > now_t:
        return True, int(until - now_t) + 1
    # 该 key 的锁定已过期，清理相关计数器
    if k in _fail_lock_until:
        _fail_lock_until.pop(k, None)
        _fail_counter.pop(k, None)
    return False, 0


def record_fail(ip, api_key=""):
    k = _client_key(ip, api_key)
    r = get_redis()
    if r:
        try:
            ck = _rcnt_key(k)
            cnt = r.incr(ck)
            if cnt == 1:
                r.expire(ck, config.FAIL_LOCK_SECONDS + 60)
            if cnt >= config.FAIL_LOCK_THRESHOLD:
                r.set(_rlock_key(k), "1", ex=config.FAIL_LOCK_SECONDS)
                r.delete(ck)
            return
        except Exception:
            pass
    _fail_counter[k] += 1
    if _fail_counter[k] >= config.FAIL_LOCK_THRESHOLD:
        _fail_lock_until[k] = now() + config.FAIL_LOCK_SECONDS
        _fail_counter[k] = 0


def record_success(ip, api_key=""):
    k = _client_key(ip, api_key)
    r = get_redis()
    if r:
        try:
            r.delete(_rcnt_key(k), _rlock_key(k))
            return
        except Exception:
            pass
    _fail_counter[k] = 0
    _fail_lock_until.pop(k, None)


def _login_key(ip):
    return f"login|{ip}"


def login_locked(ip) -> tuple:
    """管理登录失败锁定，返回 (locked, remaining_seconds)"""
    now_t = now()
    k = _login_key(ip)
    r = get_redis()
    if r:
        locked, remain = _redis_locked(r, k, login=True)
        if locked:
            return True, remain
        return False, 0

    until = _fail_lock_until.get(k, 0)
    if until > now_t:
        return True, int(until - now_t) + 1
    if k in _fail_lock_until:
        _fail_lock_until.pop(k, None)
        _fail_counter.pop(k, None)
    return False, 0


def record_login_fail(ip):
    k = _login_key(ip)
    r = get_redis()
    if r:
        try:
            ck = _rcnt_key(k, login=True)
            cnt = r.incr(ck)
            if cnt == 1:
                r.expire(ck, config.LOGIN_LOCK_SECONDS + 60)
            if cnt >= config.LOGIN_LOCK_THRESHOLD:
                r.set(_rlock_key(k, login=True), "1", ex=config.LOGIN_LOCK_SECONDS)
                r.delete(ck)
            return
        except Exception:
            pass
    _fail_counter[k] += 1
    if _fail_counter[k] >= config.LOGIN_LOCK_THRESHOLD:
        _fail_lock_until[k] = now() + config.LOGIN_LOCK_SECONDS
        _fail_counter[k] = 0


def record_login_success(ip):
    k = _login_key(ip)
    r = get_redis()
    if r:
        try:
            r.delete(_rcnt_key(k, login=True), _rlock_key(k, login=True))
            return
        except Exception:
            pass
    _fail_counter.pop(k, None)
    _fail_lock_until.pop(k, None)


def analyze_slider_track(track, offset_x, duration_ms) -> tuple:
    """
    分析滑动轨迹是否像真人。
    track: [{"x": float, "t": float}, ...]  t 为相对毫秒
    返回 (ok: bool, reason: str)
    """
    if isinstance(duration_ms, bool) or duration_ms is None:
        return False, "invalid_duration"
    try:
        duration_ms = float(duration_ms)
    except (TypeError, ValueError):
        return False, "invalid_duration"
    if not math.isfinite(duration_ms):
        return False, "invalid_duration"
    if duration_ms < config.SLIDER_MIN_MS:
        return False, "slide_too_fast"
    if duration_ms > config.SLIDER_MAX_MS:
        return False, "slide_too_slow"

    if not isinstance(track, list) or not track:
        return False, "missing_track"

    if len(track) < config.SLIDER_MIN_TRACK:
        return False, "track_too_short"

    xs, ts = [], []
    for p in track:
        if not isinstance(p, dict):
            continue
        try:
            if isinstance(p.get("x"), bool) or isinstance(p.get("t"), bool):
                continue
            xs.append(float(p.get("x", 0)))
            ts.append(float(p.get("t", 0)))
        except Exception:
            continue
    if not all(math.isfinite(x) for x in xs) or not all(math.isfinite(t) for t in ts):
        xs, ts = [], []
    if len(xs) < config.SLIDER_MIN_TRACK:
        return False, "track_invalid"

    if ts[0] < 0 or ts[0] > 20 or abs(xs[0]) > 2:
        return False, "track_invalid"
    if ts[-1] > duration_ms + 100:
        return False, "track_time_mismatch"

    # 时间必须单调递增
    for i in range(1, len(ts)):
        if ts[i] < ts[i - 1]:
            return False, "time_not_monotonic"

    # 终点应接近提交的 offset
    if abs(xs[-1] - float(offset_x)) > 15:
        return False, "track_end_mismatch"

    # 线性度：拟合直线后的平均残差，完全直线像脚本
    n = len(xs)
    if n >= 6 and ts[-1] > ts[0]:
        t0, t1 = ts[0], ts[-1]
        x0, x1 = xs[0], xs[-1]
        if abs(t1 - t0) > 1e-6:
            residuals = []
            for i in range(n):
                ratio = (ts[i] - t0) / (t1 - t0)
                expected = x0 + ratio * (x1 - x0)
                residuals.append(abs(xs[i] - expected))
            avg_res = sum(residuals) / len(residuals)
            # 残差极小且采样点多 → 机器人匀速直线
            if avg_res < 0.35 and n >= 8 and duration_ms < 800:
                return False, "too_linear"

    # 速度突变检测：瞬间跳变过大
    for i in range(1, len(xs)):
        dt = max(ts[i] - ts[i - 1], 1)
        speed = abs(xs[i] - xs[i - 1]) / dt * 1000  # px/s
        if speed > 5000:  # 异常高速跳变
            return False, "speed_anomaly"

    return True, "ok"


def analyze_click_timing(timings, points) -> tuple:
    """
    timings: [t0, t1, ...] 相对毫秒，与 points 一一对应
    """
    if not timings or not isinstance(timings, list) or not isinstance(points, list):
        return False, "missing_timing"
    if len(timings) != len(points):
        return False, "timing_count_mismatch"
    try:
        if any(isinstance(t, bool) for t in timings):
            return False, "timing_invalid"
        ts = [float(t) for t in timings]
    except Exception:
        return False, "timing_invalid"
    if not all(math.isfinite(t) for t in ts):
        return False, "timing_invalid"
    if ts[0] < 0 or ts[0] > 20:
        return False, "timing_invalid"
    if ts[-1] < config.CLICK_MIN_TOTAL_MS:
        return False, "click_too_fast"
    for i in range(1, len(ts)):
        if ts[i] - ts[i - 1] < config.CLICK_MIN_GAP_MS:
            return False, "click_gap_too_small"
        if ts[i] < ts[i - 1]:
            return False, "time_not_monotonic"
    return True, "ok"
