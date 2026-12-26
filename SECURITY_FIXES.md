# Security Fixes — captcha_system v2.5.0

- **基线**：`05a0e913245bdca51dd874cf4fccfe23995a4835`
- **修复分支**：`fix/security-audit`
- **插件**：`wordpress/captcha-guard` v1.1.0（安装包 `captcha-guard-1.1.0.zip`）
- **验证**：新增 `tests/test_security.py`，16 项回归测试全部通过；另执行 Python `compileall`、Node `--check`（SDK、插件 JS、后台内联脚本）与 ZIP/源码一致性检查（文本统一 LF 比较）。

## 修复对照

| 审查编号 | 状态 | 修复内容 | 回归覆盖 |
|---|---|---|---|
| C-01 | 已修复 | JWT 增加 `purpose`/`aud`；`_auth_data` 仅接受 `purpose=session` 的正式会话，拒绝 2FA `pre_token`；pre_token 独立用途、受众、版本校验且成功后原子消费 | `test_pre_token_cannot_authenticate_and_is_single_use` |
| C-02 | 已修复 | 连接测试令牌改为 `purpose=connection_test`、`captcha=test_only`；服务端 `/validate` 与 WordPress 本地/在线校验只接受 `purpose=captcha_pass`、`aud=captcha-system-pass`、`captcha=passed`、合法题型（插件还要求与本站配置题型一致） | `test_connection_test_token_is_not_business_pass`、WordPress 静态契约测试 |
| C-03 | 已修复 | pass_token 不再可当登录态；缺少合法 `user` 不回退管理员；生产必须显式配置独立 `PASS_TOKEN_SECRET` | `test_pass_token_never_authenticates_even_with_fallback_secret`、`test_config_rejects_placeholders_missing_and_reused_secret` |
| C-04 | 已修复 | JSON 解析拒绝 `NaN`/`Infinity` 及非对象根；坐标、偏移、时长、时序全部做有限数字/类型检查；比较改为显式有效才通过 | `test_nan_and_missing_track_are_rejected`、`test_legitimate_click_and_slider_answers_still_pass` |
| C-05 | 已修复 | 后台用户/Key 按钮改用数字索引，不再把用户名/Key 拼进内联 JS 字符串；用户名限制为 `[\w.-]{1,32}`；保留文本上下文转义 | `test_username_validation_and_no_untrusted_inline_js`、Node 内联脚本语法检查 |
| H-01 | 已修复 | 普通用户增加 `token_version`，管理员增加设置态会话版本；改密、改组、启停、删除、2FA 重绑立即吊销旧会话；停用用户同步停用其 Key；`check_api_key` 每请求核对 Key 与 owner 状态；禁止为不存在用户建 Key | `test_user_revocation_disable_delete_and_password_change` |
| H-02 | 已修复 | 基础 schema 移除依赖新列的索引；先补 `api_key`/`token_version`/`totp_secret`/`expires_at` 列，再建索引并初始化默认 Key；迁移可重复执行 | `test_legacy_schema_migrates_before_creating_dependent_index` |
| H-03 | 已修复 | 请求行+请求头、请求体读取增加绝对截止时间（`REQUEST_TIMEOUT`），滴流也会被定时关闭；新增 `MAX_CONCURRENT_PER_IP`（默认 16），单来源不能占满全局槽位 | `test_absolute_header_timeout_and_per_ip_connection_limit` |
| H-04 | 已修复 | `_client_ip` 从 XFF 右侧向左跳过可信代理取第一个不可信地址；左侧客户端预填值不再生效 | `test_xff_uses_rightmost_untrusted_address` |
| H-05 | 已修复 | `.env.example` 必填凭据留空；Compose 强制 `PASS_TOKEN_SECRET`；生产校验拒绝示例占位符、过短凭据、缺失或复用密钥 | `test_config_rejects_placeholders_missing_and_reused_secret` |
| H-06 | 已修复 | 路由前统一读取并限定请求体；拒绝 Transfer-Encoding/冲突或非法 Content-Length；413/不完整/非法 framing 返回 `Connection: close` 并关闭连接；无长度写请求不复用连接 | `test_oversized_body_closes_connection_without_processing_embedded_request` |
| M-01 | 已修复 | 新增真实 logout：吊销 jti、清 HttpOnly Cookie；后台退出调用后端；2FA 重绑后要求重新登录 | `test_logout_revokes_jwt_and_clears_cookie` |
| M-02 | 已修复 | 滑块必须提供合法非空 track 和有限 duration；校验首点、时间顺序、终点、耗时与轨迹时间一致性；不再有“只有时间”放行分支 | `test_nan_and_missing_track_are_rejected`、合法路径测试 |
| M-03 | 已修复 | captcha token 先原子 claim（SQLite/Postgres 条件 UPDATE、Redis Lua 检查 used），失败即拒绝；文字验证接入失败锁定/计数/成功清理；通过 jti 消费在 DB 异常时 fail-closed | `test_captcha_token_is_atomically_single_attempt` |
| M-04 | 已修复 | WordPress 本地 jti 改为自定义表主键 + `INSERT IGNORE` 原子消费，TTL 跟随 `exp`；服务端 DB/Redis 通过 jti 记录也按实际剩余有效期设置并清理 | WordPress 静态契约、一次性验证与退出测试 |
| M-05 | 已修复 | 新增事务化配额创建：SQLite `BEGIN IMMEDIATE`，PostgreSQL 锁用户行后 count+insert | `test_api_key_quota_is_atomic_under_concurrency` |
| M-06 | 已修复 | PostgreSQL 小时/天分桶改为 `FLOOR(...)::BIGINT`，SQLite 保持整数截断 | 代码路径核对（本机无 PostgreSQL 实例） |
| M-07 | 已修复 | 评论保护启用时通过 `xmlrpc_methods` 移除 `wp.newComment`，覆盖 XML-RPC 评论入口 | WordPress 静态契约测试 |
| M-08 | 已修复 | 移除 Key 状态内存缓存；每次查询同时核对 Key 与 owner 状态，不再缓存无效 Key，也不存在匿名刷缓存条目问题 | 失效 Key 与用户撤销测试 |
| L-01 | 已修复 | 删除从未生效的“服务不可用时放行”选项及 JS 分支，明确且统一为 fail-closed | WordPress 静态契约测试 |
| L-02 | 已修复 | “归属用户”下拉改用用户列表传 username；服务端校验归属用户必须存在 | 管理员 Key 创建路径回归 |
| L-03 | 已修复 | 新增自动化回归与 CI test job；版本统一为 2.5.0；更新指南/README/归档名并为旧报告加历史提示；用户密码至少 8 位并保留管理员用户名；演示 Key 多实例共享不再启动互删；GitHub Actions 固定 commit SHA | 测试套件与 CI 配置审阅 |

## 关键设计变更

### JWT 契约

- 管理会话：`purpose=session`、`aud=captcha-system-admin`，含 `user`/`role`/`ver`/`jti`。
- 2FA 预令牌：`purpose=pre_2fa`，仅 `/api/v1/admin/login/2fa` 接受；成功 TOTP 后消费 jti。
- 业务通过令牌：`purpose=captcha_pass`、`aud=captcha-system-pass`、`captcha=passed`、`type∈{slider,click,text}`。
- 连接测试令牌：`purpose=connection_test`、`captcha=test_only`，不满足业务校验。
- 旧版本令牌没有新声明，升级后统一失效，需要重新登录/重新验证。

### 数据与兼容性

- SQLite/PostgreSQL 旧库启动时先补列再建索引；新增 `revoked_tokens` 表与 `users.token_version`、`captcha_passes.expires_at`。
- WordPress 插件首次使用自动创建 `{prefix}captcha_guard_jti` 表；卸载时删除。
- 生产环境现在**必须**分别设置不同的 `SECRET_KEY` 与 `PASS_TOKEN_SECRET`（各至少 32 字符）；`ADMIN_PASS` 至少 12 字符，`DEFAULT_API_KEY` 至少 16 字符，且拒绝 `change-me` 示例值。
- 生产部署需使用服务端 v2.5.0+ 与插件 v1.1.0+ 配套升级。
- 删除旧插件包 `captcha-guard-1.0.10.zip`，新增 `captcha-guard-1.1.0.zip`。
- 演示 Key 不再在每次进程启动时删除轮换，而是持久化、多实例共享；禁用/删除后下次页面访问自动重建。

## 验证命令

```powershell
# 安装 requirements.txt 后
python -m unittest discover -s tests -v
```

本次环境结果：

```text
Ran 16 tests in 12.878s
OK
```

- `python -m compileall -q app.py captcha_app tests/test_security.py`：通过。
- `node --check static/captcha-sdk.js`、两个 WordPress JS 文件、后台内联脚本：通过。
- PHP 运行时在本机不可用，未执行 `php -l`；已按 WordPress PHP 7.4 语法人工复核，并在测试中校验插件安全契约、ZIP 与源码一致（统一 LF 换行后逐字节比较）。

## 上线前建议人工确认

1. 在真实反向代理（Nginx/Caddy）后验证 XFF 链与 `MAX_CONCURRENT_PER_IP` 配置；反向代理共享来源地址时可调高该值。
2. 在测试环境用 WordPress 实际跑一遍本地验签与在线校验、评论、XML-RPC、2FA 和退出登录流程。
3. 若使用 PostgreSQL，实际执行一次旧库升级与统计图表检查（本机仅 SQLite 动态回归）。
4. 更新线上 `.env`：新增独立 `PASS_TOKEN_SECRET`，移除示例占位凭据后重启。

## Dependabot 告警处置记录

### 2026-12-27 — #60 / GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940

- **依赖**：`Pillow`，`requirements.txt` 锁定 `13.0.0`；GitHub 告警范围为 `<= 13.0.0`，当前 PyPI 最新版本仍为 `13.0.0`，上游尚未发布修复版本（`first_patched_version` 为空）。
- **漏洞条件**：对攻击者可影响的 mode-`I` 图像执行 `PIL.ImageMath` 的整数除法或取模，且除数为 `-1`、被除数为 `INT32_MIN`，可触发 SIGFPE/进程崩溃。
- **实际可达性**：本服务不导入、不调用 `PIL.ImageMath`。所有 Pillow 使用仅限 `Image`、`ImageDraw`、`ImageFilter`、`ImageFont`（生成验证码、绘制、字体测量和 SMOOTH 滤镜），不会触发该代码路径。
- **处置**：登记为“攻击代码路径未使用（not used）”风险接受；在 `tests/test_security.py` 增加回归守卫，告警范围未解除前若新增 `ImageMath` 用法将导致测试失败，强制先升级 Pillow 并重新审计。待 Pillow 发布修复版本后应升级并撤销风险接受。
