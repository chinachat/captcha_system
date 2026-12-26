#!/usr/bin/env python3
"""动态验证码管理系统 - 入口"""
import threading
import time
from http.server import ThreadingHTTPServer

from captcha_app import config
from captcha_app.api_keys import ensure_demo_key
from captcha_app.db import init_db
from captcha_app.handler import CaptchaHandler
from captcha_app.redis_client import get_redis
from captcha_app.tokens import cleanup_expired
from captcha_app.users import ensure_default_group


class CaptchaHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # 最大并发连接数（信号量覆盖整个连接生命周期，超限直接关闭新连接，防连接洪水耗尽线程/句柄）
    _slots = threading.BoundedSemaphore(config.MAX_CONCURRENT)
    _peer_slots_lock = threading.Lock()
    _peer_connections = {}

    def _reject(self, request, client_address, reason):
        try:
            request.close()
        except OSError:
            pass
        print(f"[WARN] {reason}，拒绝 {client_address}")

    def process_request(self, request, client_address):
        peer = client_address[0]
        if not self._slots.acquire(blocking=False):
            self._reject(request, client_address, f"并发连接超限({config.MAX_CONCURRENT})")
            return
        over_peer_limit = False
        with self._peer_slots_lock:
            current = self._peer_connections.get(peer, 0)
            if config.MAX_CONCURRENT_PER_IP > 0 and current >= config.MAX_CONCURRENT_PER_IP:
                over_peer_limit = True
            else:
                self._peer_connections[peer] = current + 1
        if over_peer_limit:
            self._slots.release()
            self._reject(request, client_address, f"单来源并发连接超限({config.MAX_CONCURRENT_PER_IP})")
            return
        try:
            t = threading.Thread(target=self._request_thread, args=(request, client_address))
            t.daemon = True
            t.start()
        except Exception:
            with self._peer_slots_lock:
                self._release_peer(peer)
            self._slots.release()
            self._reject(request, client_address, "连接线程创建失败")
            raise

    def _release_peer(self, peer):
        count = self._peer_connections.get(peer, 0) - 1
        if count > 0:
            self._peer_connections[peer] = count
        else:
            self._peer_connections.pop(peer, None)

    def _request_thread(self, request, client_address):
        peer = client_address[0]
        try:
            self.process_request_thread(request, client_address)
        finally:
            with self._peer_slots_lock:
                self._release_peer(peer)
            self._slots.release()


def run_cleanup_loop():
    while True:
        try:
            cleanup_expired()
        except Exception as e:
            print("cleanup error:", e)
        time.sleep(300)


def main():
    config.validate_config()
    init_db()
    ensure_default_group()
    ensure_demo_key()  # 演示页专用 Key：持久化并由多实例共享，禁用/删除后重建
    get_redis()
    t = threading.Thread(target=run_cleanup_loop, daemon=True)
    t.start()
    server = CaptchaHTTPServer((config.HOST, config.PORT), CaptchaHandler)
    print("=" * 56)
    print(f"  动态验证码管理系统 v{config.APP_VERSION}（模块化）已启动")
    print(f"  演示页面:  http://127.0.0.1:{config.PORT}/")
    print(f"  管理后台:  http://127.0.0.1:{config.PORT}/admin")
    print(f"  API 文档:  http://127.0.0.1:{config.PORT}/api/v1/docs")
    print(f"  环境: {config.ENV}   管理员: {config.ADMIN_USER}（密码已隐藏）")
    print(f"  限流: 生成接口 {config.RATE_LIMIT_GENERATE} 次/分钟/IP")
    print(f"  存储: {'Redis' if get_redis() else 'SQLite'}")
    print("=" * 56)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
        server.server_close()


if __name__ == "__main__":
    main()
