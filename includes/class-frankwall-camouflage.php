<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Camouflage {

	private FrankWall_Config $config;
	private FrankWall_Perimeter $perimeter;

	public function __construct( FrankWall_Config $config, FrankWall_Perimeter $perimeter ) {
		$this->config    = $config;
		$this->perimeter = $perimeter;
	}

	public function register_hooks(): void {
		if ( $this->config->is_enabled( 'enable_fake_stack' ) ) {
			add_action( 'send_headers', [ $this, 'send_fake_stack_headers' ] );
			add_action( 'init', [ $this, 'set_decoy_cookie' ], 1 );
		}

		if ( $this->config->is_enabled( 'enable_camouflage' ) ) {
			add_action( 'plugins_loaded', [ $this, 'resolve_decoy_asset' ], 1 );
			add_action( 'template_redirect', [ $this, 'start_output_buffer' ], 1 );
		}

		if ( $this->config->is_enabled( 'hide_wp_footprints' ) ) {
			remove_action( 'template_redirect', 'rest_output_link_header', 11 );
			remove_action( 'wp_head', 'rest_output_link_wp_head', 10 );
			remove_action( 'wp_head', 'wp_oembed_add_discovery_links', 10 );
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
			remove_action( 'wp_head', 'wp_shortlink_wp_head', 10 );
			remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
			remove_action( 'wp_print_styles', 'print_emoji_styles' );
			add_filter( 'emoji_svg_url', '__return_false' );
		}
	}

	private function init_wp_filesystem() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! $wp_filesystem ) {
			WP_Filesystem();
		}
		return $wp_filesystem;
	}

	public function get_decoy_map(): array {
		$uploads = wp_upload_dir();
		return [
			'assets/templates/' => [
				'url' => trailingslashit( get_theme_root_uri() ),
				'dir' => trailingslashit( wp_normalize_path( get_theme_root() ) ),
				'rel' => 'wp-content/themes/',
			],
			'assets/modules/'   => [
				'url' => trailingslashit( plugins_url() ),
				'dir' => trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ),
				'rel' => 'wp-content/plugins/',
			],
			'media/'            => [
				'url' => trailingslashit( $uploads['baseurl'] ?? content_url( 'uploads' ) ),
				'dir' => trailingslashit( wp_normalize_path( $uploads['basedir'] ?? ( WP_CONTENT_DIR . '/uploads' ) ) ),
				'rel' => 'wp-content/uploads/',
			],
			'assets/content/'   => [
				'url' => trailingslashit( content_url() ),
				'dir' => trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) ),
				'rel' => 'wp-content/',
			],
			'core/'             => [
				'url' => trailingslashit( includes_url() ),
				'dir' => trailingslashit( wp_normalize_path( ABSPATH . WPINC ) ),
				'rel' => 'wp-includes/',
			],
		];
	}

	public function send_fake_stack_headers(): void {
		if ( headers_sent() || is_admin() ) {
			return;
		}
		if ( function_exists( 'header_remove' ) ) {
			header_remove( 'X-Powered-By' );
		}
		header( 'X-Powered-By: ASP.NET' );
		header( 'X-AspNet-Version: 4.0.30319' );
		header( 'X-Generator: Drupal 10 (https://www.drupal.org)' );
	}

	public function set_decoy_cookie(): void {
		if ( headers_sent() || is_admin() || is_user_logged_in() || wp_doing_ajax() || wp_doing_cron() ) {
			return;
		}
		if ( empty( $_COOKIE['ASP.NET_SessionId'] ) ) {
			$fake_id = bin2hex( random_bytes( 12 ) );
			setcookie(
				'ASP.NET_SessionId',
				$fake_id,
				[
					'expires'  => 0,
					'path'     => '/',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				]
			);
		}
	}

	public function start_output_buffer(): void {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return;
		}

		if ( version_compare( get_bloginfo( 'version' ), '6.9', '>=' ) ) {
			add_filter( 'wp_final_output_buffer', [ $this, 'transform_html' ] );
		}
	}

	public function transform_html( string $html ): string {
		if ( trim( $html ) === '' ) {
			return $html;
		}

		$home_url = trailingslashit( home_url() );
		$mappa    = $this->get_decoy_map();

		$search  = [];
		$replace = [];

		foreach ( $mappa as $decoy => $target ) {
			$real_url  = $target['url'];
			$decoy_url = $home_url . $decoy;

			$search[]  = $real_url;
			$replace[] = $decoy_url;

			$search[]  = str_replace( '/', '\\/', $real_url );
			$replace[] = str_replace( '/', '\\/', $decoy_url );

			$real_path = (string) wp_parse_url( $real_url, PHP_URL_PATH );
			$home_path = trailingslashit( (string) wp_parse_url( $home_url, PHP_URL_PATH ) );
			if ( $real_path !== '' ) {
				$search[]  = '"' . $real_path;
				$replace[] = '"' . $home_path . $decoy;

				$search[]  = "'" . $real_path;
				$replace[] = "'" . $home_path . $decoy;
			}
		}

		$html = str_replace( $search, $replace, $html );

		if ( $this->config->is_enabled( 'hide_wp_footprints' ) ) {
			$html = preg_replace( '/\bid=(["\'])wp-([a-zA-Z0-9_-]+)\1/', 'id=$1app-$2$1', $html );
		}

		return $html;
	}

	public function resolve_decoy_asset(): void {
		$raw_uri      = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$request_path = ltrim( (string) wp_parse_url( $raw_uri, PHP_URL_PATH ), '/' );
		$home_path    = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );

		if ( $home_path !== '' && strpos( $request_path, $home_path . '/' ) === 0 ) {
			$request_path = substr( $request_path, strlen( $home_path ) + 1 );
		}

		$mappa          = $this->get_decoy_map();
		$base_dir       = null;
		$relative_asset = null;

		foreach ( $mappa as $decoy => $target ) {
			if ( strpos( $request_path, $decoy ) === 0 ) {
				$base_dir       = $target['dir'];
				$relative_asset = substr( $request_path, strlen( $decoy ) );
				break;
			}
		}

		if ( $base_dir === null || $relative_asset === null || $relative_asset === '' ) {
			return;
		}

		if ( strpos( $relative_asset, '..' ) !== false || strpos( $relative_asset, "\0" ) !== false ) {
			$this->perimeter->respond_hostile( __( 'Invalid path.', 'frankwall' ), 403 );
		}

		$ext          = strtolower( pathinfo( $relative_asset, PATHINFO_EXTENSION ) );
		$blocked_exts = [ 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pl', 'py', 'cgi', 'sh', 'sql', 'log', 'bak', 'env' ];
		if ( in_array( $ext, $blocked_exts, true ) ) {
			$this->perimeter->respond_hostile( __( 'Access denied.', 'frankwall' ), 403 );
		}

		$full_path = wp_normalize_path( $base_dir . ltrim( $relative_asset, '/' ) );
		$fs        = $this->init_wp_filesystem();

		if ( strpos( $full_path, $base_dir ) !== 0 || ! $fs || ! $fs->is_file( $full_path ) || ! $fs->is_readable( $full_path ) ) {
			status_header( 404 );
			nocache_headers();
			exit;
		}

		$contents = $fs->get_contents( $full_path );
		if ( $contents === false ) {
			status_header( 404 );
			nocache_headers();
			exit;
		}

		$mime_map = [
			'css'   => 'text/css; charset=UTF-8',
			'js'    => 'application/javascript; charset=UTF-8',
			'mjs'   => 'application/javascript; charset=UTF-8',
			'json'  => 'application/json; charset=UTF-8',
			'svg'   => 'image/svg+xml',
			'png'   => 'image/png',
			'jpg'   => 'image/jpeg',
			'jpeg'  => 'image/jpeg',
			'gif'   => 'image/gif',
			'webp'  => 'image/webp',
			'avif'  => 'image/avif',
			'ico'   => 'image/x-icon',
			'woff'  => 'font/woff',
			'woff2' => 'font/woff2',
			'ttf'   => 'font/ttf',
			'eot'   => 'application/vnd.ms-fontobject',
			'map'   => 'application/json',
			'pdf'   => 'application/pdf',
			'mp4'   => 'video/mp4',
			'webm'  => 'video/webm',
		];

		$content_type = $mime_map[ $ext ] ?? ( function_exists( 'mime_content_type' ) ? ( mime_content_type( $full_path ) ?: 'application/octet-stream' ) : 'application/octet-stream' );

		header( 'Content-Type: ' . $content_type );
		header( 'Content-Length: ' . strlen( $contents ) );
		header( 'Cache-Control: public, max-age=31536000, immutable' );
		header( 'X-Content-Type-Options: nosniff' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo $contents;
		exit;
	}

	public function update_root_htaccess( bool $enable ): void {
		$file   = ABSPATH . '.htaccess';
		$marker = 'FrankWallCamouflage';
		$fs     = $this->init_wp_filesystem();

		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}

		if ( ! $fs || ! $fs->exists( $file ) || ! $fs->is_writable( $file ) ) {
			return;
		}

		if ( $enable ) {
			$rules = [
				'<IfModule mod_rewrite.c>',
				'RewriteEngine On',
				'RewriteRule ^assets/templates/(.*)$ wp-content/themes/$1 [L]',
				'RewriteRule ^assets/modules/(.*)$ wp-content/plugins/$1 [L]',
				'RewriteRule ^media/(.*)$ wp-content/uploads/$1 [L]',
				'RewriteRule ^assets/content/(.*)$ wp-content/$1 [L]',
				'RewriteRule ^core/(.*)$ wp-includes/$1 [L]',
				'</IfModule>',
			];
			insert_with_markers( $file, $marker, $rules );
		} else {
			insert_with_markers( $file, $marker, [] );
		}
	}
}