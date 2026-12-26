"""配置项（支持环境变量覆盖）"""
import os
import secrets
import sys
from . import __version__

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
APP_VERSION = __version__
_SECRET_KEY_RAW = os.environ.get("SECRET_KEY")
SECRET_KEY = _SECRET_KEY_RAW if _SECRET_KEY_RAW is not None else "change-me-in-production-" + secrets.token_hex(8)
# 业务 pass_token 独立签发密钥（未设置时回退 SECRET_KEY；生产建议单独设置，减小密钥扩散面）
_PASS_TOKEN_SECRET_RAW = os.environ.get("PASS_TOKEN_SECRET", "")
PASS_TOKEN_SECRET_EXPLICIT = bool(str(_PASS_TOKEN_SECRET_RAW or "").strip())
PASS_TOKEN_SECRET = str(_PASS_TOKEN_SECRET_RAW).strip() if PASS_TOKEN_SECRET_EXPLICIT else SECRET_KEY
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin123")
JWT_EXPIRE_HOURS = 24
# JWT 用途/受众隔离：管理会话、2FA 预令牌、业务验证凭证不能互相替代
ADMIN_TOKEN_AUDIENCE = "captcha-system-admin"
PASS_TOKEN_AUDIENCE = "captcha-system-pass"
CAPTCHA_EXPIRE_SECONDS = int(os.environ.get("CAPTCHA_EXPIRE", "120"))
# 业务 pass_token 独立短时效（秒）
PASS_TOKEN_EXPIRE_SECONDS = int(os.environ.get("PASS_TOKEN_EXPIRE", "60"))
SLIDER_TOLERANCE = 8
DB_PATH = os.environ.get("DB_PATH", "/tmp/captcha_system.db")
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
DEFAULT_API_KEY = os.environ.get("DEFAULT_API_KEY", "demo-api-key-captcha-2026")

# 运行环境：development / production（production 下使用默认凭据将拒绝启动）
ENV = os.environ.get("ENV", "development").lower()
# 显式允许不安全默认值（仅建议本地开发调试用）
ALLOW_INSECURE_DEFAULTS = os.environ.get("ALLOW_INSECURE_DEFAULTS", "").lower() in ("1", "true", "yes")

# 请求体大小上限（字节），防内存耗尽 DoS
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", "65536"))
# 单连接请求读取超时（秒），防 slowloris
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "15"))
# 最大并发连接数，超限直接拒绝新连接（防连接洪水耗尽句柄/线程）
MAX_CONCURRENT = int(os.environ.get("MAX_CONCURRENT", "64"))
# 单个来源 IP 的最大并发连接数；防止一个来源占满全部槽位（0 表示不限制）
MAX_CONCURRENT_PER_IP = int(os.environ.get("MAX_CONCURRENT_PER_IP", "16"))

RATE_LIMIT_GENERATE = int(os.environ.get("RATE_LIMIT_GENERATE", "30"))
RATE_LIMIT_WINDOW = 60
# 演示 Key 独立全局限流（次/分钟，所有 IP 合计；demo 页面专用 Key 的恶意调用防护）
DEMO_KEY_RATE = int(os.environ.get("DEMO_KEY_RATE", "100"))

SLIDER_MIN_MS = int(os.environ.get("SLIDER_MIN_MS", "280"))
SLIDER_MAX_MS = int(os.environ.get("SLIDER_MAX_MS", "30000"))
SLIDER_MIN_TRACK = int(os.environ.get("SLIDER_MIN_TRACK", "5"))
CLICK_MIN_TOTAL_MS = int(os.environ.get("CLICK_MIN_TOTAL_MS", "600"))
CLICK_MIN_GAP_MS = int(os.environ.get("CLICK_MIN_GAP_MS", "120"))
FAIL_LOCK_THRESHOLD = int(os.environ.get("FAIL_LOCK_THRESHOLD", "8"))
FAIL_LOCK_SECONDS = int(os.environ.get("FAIL_LOCK_SECONDS", "300"))

# 管理登录失败锁定（IP 维度）
LOGIN_LOCK_THRESHOLD = int(os.environ.get("LOGIN_LOCK_THRESHOLD", "5"))
LOGIN_LOCK_SECONDS = int(os.environ.get("LOGIN_LOCK_SECONDS", "300"))
# 登录接口验证码（所有登录用户共用，防暴力破解）
LOGIN_CAPTCHA = os.environ.get("LOGIN_CAPTCHA", "1").lower() in ("1", "true", "yes")
LOGIN_CAPTCHA_RATE = int(os.environ.get("LOGIN_CAPTCHA_RATE", "10"))

REDIS_URL = os.environ.get("REDIS_URL", "")

# PostgreSQL 连接串（如 postgresql://user:pass@host:5432/dbname）；为空则使用 SQLite
DATABASE_URL = os.environ.get("DATABASE_URL", "")

# 可信代理 IP / CIDR 列表（逗号分隔），仅当请求真实来源 IP 命中该列表时才信任 X-Forwarded-For
# 例如: "192.168.1.0/24,10.0.0.1" 或 "127.0.0.1"
TRUSTED_PROXIES = os.environ.get("TRUSTED_PROXIES", "")

_KNOWN_PLACEHOLDERS = {
    "change-me-please-openssl-rand-hex-32",
    "change-me-please-strong-password",
    "change-me-please-api-key",
}


def _cred_insecure(v, bad_default, min_length=1):
    """凭据不安全判定：空白、已知默认值、示例占位符或长度不足。"""
    s = str(v or "").strip()
    low = s.lower()
    return (
        not s
        or s == bad_default
        or low in _KNOWN_PLACEHOLDERS
        or low.startswith("change-me")
        or (min_length > 1 and len(s) < min_length)
    )


INSECURE_DEFAULTS = {
    # ADMIN_USER 仅校验非空（"admin" 默认名配强密码可接受，不强制改名）
    "ADMIN_USER": not (ADMIN_USER and str(ADMIN_USER).strip()),
    "ADMIN_PASS": _cred_insecure(ADMIN_PASS, "admin123", min_length=12),
    "DEFAULT_API_KEY": _cred_insecure(DEFAULT_API_KEY, "demo-api-key-captcha-2026", min_length=16),
    "SECRET_KEY": _cred_insecure(SECRET_KEY, "change-me-in-production-", min_length=32),
    # 生产环境必须单独配置且不得与 SECRET_KEY 相同
    "PASS_TOKEN_SECRET": (
        not PASS_TOKEN_SECRET_EXPLICIT
        or PASS_TOKEN_SECRET == SECRET_KEY
        or _cred_insecure(PASS_TOKEN_SECRET, "change-me-in-production-", min_length=32)
    ),
}


def validate_config():
    """凭据校验：production 环境使用默认/占位/空凭据时拒绝启动（fail-fast）。"""
    insecure = [k for k, v in INSECURE_DEFAULTS.items() if v]
    if not insecure:
        return
    msg = ("检测到不安全配置（未设置或为默认值）: " + ", ".join(insecure) +
           "。请通过环境变量设置强随机值（SECRET_KEY 可用 `openssl rand -hex 32` 生成）。")
    if config_is_production() and not ALLOW_INSECURE_DEFAULTS:
        print("[FATAL] " + msg, file=sys.stderr)
        sys.exit(1)
    print("[WARN] " + msg + "（当前为开发环境，仅警告；生产环境将拒绝启动）")


def config_is_production():
    return ENV == "production"
