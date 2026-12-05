<?php

	if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
		exit;
	}

	if ( ! function_exists( 'WP_Filesystem' ) ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
	}
	if ( ! function_exists( 'insert_with_markers' ) ) {
		require_once ABSPATH . 'wp-admin/includes/misc.php';
	}

	global $wpdb, $wp_filesystem;

	$frankwall_options = [
		'frankwall_settings',
		'frankwall_stats',
		'frankwall_daily_stats',
		'frankwall_geo_log',
		'frankwall_lockouts',
		'frankwall_suspects',
		'frankwall_fim_report',
		'frankwall_wpcontent_baseline',
	];

	foreach ( $frankwall_options as $frankwall_opt ) {
		delete_option( $frankwall_opt );
		delete_site_option( $frankwall_opt );
	}

	$frankwall_user_meta_keys = [
		'_frankwall_totp_secret',
		'_frankwall_totp_enabled',
		'_frankwall_totp_last_slice',
		'_frankwall_totp_verified_ts',
		'_frankwall_perceptron',
		'_frankwall_known_ips',
		'_frankwall_last_activity',
		'_frankwall_last_ip',
		'_frankwall_last_geo',
		'_frankwall_last_admin_req',
	];

	foreach ( $frankwall_user_meta_keys as $frankwall_meta_key ) {
		delete_metadata( 'user', 0, $frankwall_meta_key, '', true );
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_frankwall_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_frankwall_' ) . '%'
		)
	);

	wp_clear_scheduled_hook( 'frankwall_weekly_digest_event' );

	WP_Filesystem();
	if ( $wp_filesystem ) {
		$frankwall_root_htaccess = ABSPATH . '.htaccess';
		if ( $wp_filesystem->exists( $frankwall_root_htaccess ) && $wp_filesystem->is_writable( $frankwall_root_htaccess ) ) {
			insert_with_markers( $frankwall_root_htaccess, 'FrankWallCamouflage', [] );
		}

		$frankwall_uploads          = wp_upload_dir();
		$frankwall_uploads_basedir  = $frankwall_uploads['basedir'] ?? ( WP_CONTENT_DIR . '/uploads' );
		$frankwall_uploads_htaccess = trailingslashit( $frankwall_uploads_basedir ) . '.htaccess';
		if ( $wp_filesystem->exists( $frankwall_uploads_htaccess ) && $wp_filesystem->is_writable( $frankwall_uploads_htaccess ) ) {
			insert_with_markers( $frankwall_uploads_htaccess, 'FrankWall', [] );
		}
	}