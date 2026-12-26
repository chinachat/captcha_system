<?php
/**
 * pass_token（JWT, HS256）校验：签名 + 过期 + 一次性使用。
 *
 * @package Captcha_Guard
 */

defined( 'ABSPATH' ) || exit;

class Captcha_Guard_Verify {
	const PASS_AUDIENCE = 'captcha-system-pass';
	const PASS_PURPOSE  = 'captcha_pass';
	private static $schema_ready = false;

	/**
	 * 核心实例。
	 *
	 * @var Captcha_Guard
	 */
	private $guard;

	public function __construct( $guard ) {
		$this->guard = $guard;
	}

	/**
	 * 校验请求携带的 pass_token。
	 *
	 * 两种模式：
	 * 1. 已配置 PASS_TOKEN_SECRET → 本地验签（离线、快速）；
	 * 2. 未配置（普通用户场景）→ 调用服务端 /api/v1/captcha/validate 在线校验。
	 *
	 * @param string $token pass_token（JWT）。
	 * @return true|WP_Error
	 */
	public function check( $token ) {
		$message = (string) $this->guard->option( 'fail_message', '安全验证未通过，请重试。' );

		if ( ! is_string( $token ) || '' === $token ) {
			return new WP_Error( 'cg_captcha', $message );
		}

		$expected_type = (string) $this->guard->option( 'captcha_type', 'slider' );
		// 两种模式都先核对声明用途：连接测试/管理会话等 JWT 不能当业务通过凭证。
		$claims = self::decode_payload( $token );
		if ( ! self::is_business_payload( $claims, $expected_type ) ) {
			return new WP_Error( 'cg_captcha', $message );
		}

		$secret = (string) $this->guard->option( 'pass_token_secret' );
		if ( '' !== $secret ) {
			$payload = self::verify_jwt( $token, $secret );
			if ( ! self::is_business_payload( $payload, $expected_type ) ) {
				return new WP_Error( 'cg_captcha', $message );
			}
			// 一次性使用：数据库主键唯一约束保证并发请求只有一个能消费成功。
			$jti = (string) $payload['jti'];
			$expires_at = (int) $payload['exp'] + 60;
			if ( ! self::consume_jti( $jti, $expires_at ) ) {
				return new WP_Error( 'cg_captcha', __( '验证码已使用，请重新验证。', 'captcha-guard' ) );
			}
			return true;
		}

		// 在线校验模式：服务端验签 + 一次性消费（普通用户无需密钥）。
		$base = rtrim( (string) $this->guard->option( 'api_base_url' ), '/' );
		$key  = (string) $this->guard->option( 'api_key' );
		if ( '' === $base || '' === $key ) {
			return new WP_Error( 'cg_captcha', __( '请填写 API 服务地址与 API Key（PASS_TOKEN_SECRET 可留空使用在线校验）', 'captcha-guard' ) );
		}
		$resp = wp_remote_post(
			$base . '/api/v1/captcha/validate',
			array(
				'timeout' => 10,
				'headers' => array(
					'X-API-Key'    => $key,
					'Content-Type' => 'application/json',
				),
				'body'    => wp_json_encode( array( 'pass_token' => $token ) ),
			)
		);
		if ( is_wp_error( $resp ) ) {
			return new WP_Error( 'cg_captcha', __( '验证码服务校验失败：', 'captcha-guard' ) . $resp->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $resp );
		$body = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( 200 === $code && is_array( $body ) && ! empty( $body['ok'] ) ) {
			return true;
		}
		if ( 404 === $code ) {
			return new WP_Error( 'cg_captcha', __( '验证码服务版本过低，请升级到 v2.5.0+ 以使用在线校验', 'captcha-guard' ) );
		}
		return new WP_Error( 'cg_captcha', $message );
	}

	/**
	 * 业务验证通过令牌的声明白名单。
	 *
	 * @param mixed       $payload       JWT 载荷。
	 * @param string|null $expected_type 当前站点配置的验证方式。
	 * @return bool
	 */
	public static function is_business_payload( $payload, $expected_type = null ) {
		return is_array( $payload )
			&& isset( $payload['captcha'], $payload['purpose'], $payload['aud'], $payload['type'], $payload['jti'], $payload['exp'] )
			&& 'passed' === $payload['captcha']
			&& self::PASS_PURPOSE === $payload['purpose']
			&& self::PASS_AUDIENCE === $payload['aud']
			&& in_array( $payload['type'], Captcha_Guard::CAPTCHA_TYPES, true )
			&& ( null === $expected_type || $payload['type'] === $expected_type )
			&& is_string( $payload['jti'] ) && '' !== $payload['jti']
			&& is_numeric( $payload['exp'] );
	}

	/**
	 * 连接测试令牌声明（只用于核对 API Key 与签名密钥，不授予业务通过）。
	 *
	 * @param mixed $payload JWT 载荷。
	 * @return bool
	 */
	public static function is_connection_payload( $payload ) {
		return is_array( $payload )
			&& isset( $payload['captcha'], $payload['purpose'], $payload['aud'], $payload['exp'] )
			&& 'test_only' === $payload['captcha']
			&& 'connection_test' === $payload['purpose']
			&& self::PASS_AUDIENCE === $payload['aud']
			&& is_numeric( $payload['exp'] );
	}

	/**
	 * 校验 HS256 JWT 签名与过期时间（纯 PHP 实现，无第三方依赖）。
	 *
	 * @param string $token  JWT 字符串。
	 * @param string $secret 签名密钥。
	 * @return array|null 载荷数组，无效返回 null。
	 */
	public static function verify_jwt( $token, $secret ) {
		if ( ! is_string( $token ) || ! is_string( $secret ) || '' === $secret ) {
			return null;
		}
		$parts = explode( '.', $token );
		if ( 3 !== count( $parts ) ) {
			return null;
		}
		$header = json_decode( self::b64url_decode( $parts[0] ), true );
		if ( ! is_array( $header ) || ! isset( $header['alg'] ) || 'HS256' !== $header['alg'] ) {
			return null;
		}
		$payload = json_decode( self::b64url_decode( $parts[1] ), true );
		if ( ! is_array( $payload ) ) {
			return null;
		}
		if ( ! isset( $payload['exp'] ) || ! is_numeric( $payload['exp'] ) || (int) $payload['exp'] <= time() ) {
			return null;
		}
		$signing_input = $parts[0] . '.' . $parts[1];
		$expected      = self::b64url_encode( hash_hmac( 'sha256', $signing_input, $secret, true ) );
		if ( ! hash_equals( $expected, $parts[2] ) ) {
			return null;
		}
		return $payload;
	}

	/**
	 * 仅解析载荷（不验签）；用于在本地/在线校验前统一执行用途白名单。
	 *
	 * @param string $token JWT。
	 * @return array|null
	 */
	private static function decode_payload( $token ) {
		if ( ! is_string( $token ) ) {
			return null;
		}
		$parts = explode( '.', $token );
		if ( 3 !== count( $parts ) ) {
			return null;
		}
		$payload = json_decode( self::b64url_decode( $parts[1] ), true );
		return is_array( $payload ) ? $payload : null;
	}

	/**
	 * 创建一次性 jti 表（激活钩子及首次使用时幂等执行）。
	 */
	public static function install_schema() {
		global $wpdb;
		$table = $wpdb->prefix . 'captcha_guard_jti';
		$charset = $wpdb->get_charset_collate();
		$sql = "CREATE TABLE IF NOT EXISTS `{$table}` (
			`jti_hash` char(64) NOT NULL,
			`expires_at` bigint(20) NOT NULL,
			PRIMARY KEY  (`jti_hash`),
			KEY `expires_at` (`expires_at`)
		) {$charset}";
		$wpdb->query( $sql );
		self::$schema_ready = empty( $wpdb->last_error );
		return self::$schema_ready;
	}

	/**
	 * 原子消费 jti：INSERT IGNORE + 主键唯一约束，数据库异常时 fail-closed。
	 *
	 * @param string $jti        JWT 唯一标识。
	 * @param int    $expires_at 令牌过期时间戳。
	 * @return bool
	 */
	private static function consume_jti( $jti, $expires_at ) {
		if ( ! self::$schema_ready && ! self::install_schema() ) {
			return false;
		}
		global $wpdb;
		$table = $wpdb->prefix . 'captcha_guard_jti';
		$hash = hash( 'sha256', (string) $jti );
		$expires_at = max( time() + 60, (int) $expires_at );
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO `{$table}` (`jti_hash`, `expires_at`) VALUES (%s, %d)",
				$hash,
				$expires_at
			)
		);
		if ( false === $inserted || 1 !== (int) $inserted ) {
			return false;
		}
		if ( 1 === random_int( 1, 50 ) ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM `{$table}` WHERE `expires_at` < %d", time() ) );
		}
		return true;
	}

	/**
	 * base64url 解码。
	 *
	 * @param string $data base64url 字符串。
	 * @return string
	 */
	private static function b64url_decode( $data ) {
		$raw = base64_decode( strtr( $data, '-_', '+/' ), true );
		return false === $raw ? '' : $raw;
	}

	/**
	 * base64url 编码。
	 *
	 * @param string $raw 原始字节。
	 * @return string
	 */
	private static function b64url_encode( $raw ) {
		return rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' );
	}
}
