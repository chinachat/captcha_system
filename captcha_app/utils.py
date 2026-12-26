"""通用工具"""
import io
import base64
import secrets
import time
from datetime import datetime, timedelta, timezone

from PIL import Image
import jwt

from . import config

JWT_ALGORITHM = "HS256"
PURPOSE_SESSION = "session"
PURPOSE_PRE_2FA = "pre_2fa"
PURPOSE_CAPTCHA_PASS = "captcha_pass"
PURPOSE_CONNECTION_TEST = "connection_test"


def now():
    return time.time()


def b64_image(img: Image.Image, fmt="PNG") -> str:
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return "data:image/{};base64,{}".format(fmt.lower(), base64.b64encode(buf.getvalue()).decode())


def random_color(low=40, high=200):
    return tuple(secrets.randbelow(high - low) + low for _ in range(3))


def create_jwt(payload: dict, expires_seconds: int = None, secret: str = None,
               purpose: str = None, audience: str = None) -> str:
    secret = secret or config.SECRET_KEY
    if not secret or not str(secret).strip():
        raise ValueError("JWT 签名密钥为空：请设置 SECRET_KEY（生产环境必须为强随机值）")
    if not purpose:
        raise ValueError("JWT 必须声明 purpose，禁止跨用途复用")
    audience = audience or config.ADMIN_TOKEN_AUDIENCE
    payload = payload.copy()
    now_utc = datetime.now(timezone.utc)
    payload["iat"] = now_utc
    expire_seconds = expires_seconds if expires_seconds is not None else config.JWT_EXPIRE_HOURS * 3600
    payload["exp"] = now_utc + timedelta(seconds=expire_seconds)
    payload["purpose"] = purpose
    payload["aud"] = audience
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def decode_jwt(token: str, secret: str = None, purpose: str = None, audience: str = None):
    if not token or not isinstance(token, str) or not purpose:
        return None
    try:
        payload = jwt.decode(
            token,
            secret or config.SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            audience=audience or config.ADMIN_TOKEN_AUDIENCE,
            options={"require": ["exp", "iat", "aud", "purpose"]},
        )
    except Exception:
        return None
    if payload.get("purpose") != purpose:
        return None
    return payload
