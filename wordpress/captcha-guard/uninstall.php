<?php
/**
 * 卸载时清理配置。
 *
 * @package Captcha_Guard
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'captcha_guard_options' );
global $wpdb;
$wpdb->query( "DROP TABLE IF EXISTS `{$wpdb->prefix}captcha_guard_jti`" );
