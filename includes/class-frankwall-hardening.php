<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Hardening {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private FrankWall_Telemetry $telemetry;

	public function __construct( FrankWall_Config $config, FrankWall_Geo $geo, FrankWall_Telemetry $telemetry ) {
		$this->config    = $config;
		$this->geo       = $geo;
		$this->telemetry = $telemetry;
	}

	public function register_hooks(): void {
		if ( $this->config->is_enabled( 'disable_xmlrpc' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'wp_headers', [ $this, 'remove_pingback_header' ] );
			add_filter( 'bloginfo_url', [ $this, 'remove_pingback_url' ], 10, 2 );
		}

		if ( $this->config->is_enabled( 'disallow_file_edit' ) ) {
			add_filter( 'map_meta_cap', [ $this, 'disable_file_edit_caps' ], 10, 2 );
		}

		if ( $this->config->is_enabled( 'hide_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', [ $this, 'remove_asset_version' ], 9999 );
			add_filter( 'script_loader_src', [ $this, 'remove_asset_version' ], 9999 );
		}

		if ( $this->config->is_enabled( 'disable_comments' ) ) {
			add_action( 'admin_init', [ $this, 'disable_comments_admin' ] );
			add_filter( 'comments_open', '__return_false', 20, 2 );
			add_filter( 'pings_open', '__return_false', 20, 2 );
			add_filter( 'comments_array', '__return_empty_array', 10, 2 );
			add_action( 'admin_menu', [ $this, 'remove_comments_menu' ] );
			add_action( 'wp_before_admin_bar_render', [ $this, 'remove_comments_admin_bar' ] );
			add_filter( 'rest_endpoints', [ $this, 'disable_comments_rest' ] );
		}

		if ( $this->config->is_enabled( 'block_double_ext' ) ) {
			add_filter( 'wp_handle_upload_prefilter', [ $this, 'check_double_extension_upload' ] );
		}

		if ( $this->config->is_enabled( 'security_headers' ) ) {
			add_action( 'send_headers', [ $this, 'send_security_headers' ] );
		}

		if ( $this->config->is_enabled( 'protect_default_role' ) ) {
			add_filter( 'pre_update_option_default_role', [ $this, 'prevent_admin_default_role' ], 10, 2 );
			add_filter( 'pre_update_option_users_can_register', [ $this, 'prevent_unauthenticated_registration_toggle' ], 10, 2 );
			add_action( 'user_register', [ $this, 'guard_rogue_admin_creation' ], 10, 1 );
			add_action( 'set_user_role', [ $this, 'guard_rogue_admin_promotion' ], 10, 3 );
		}

		if ( $this->config->is_enabled( 'block_user_enum' ) ) {
			add_action( 'template_redirect', [ $this, 'block_author_query_enum' ] );
			add_filter( 'rest_endpoints', [ $this, 'block_users_rest_enum' ] );
			add_filter( 'oembed_response_data', [ $this, 'strip_oembed_author' ], 10, 4 );
		}
	}

	public function disable_file_edit_caps( array $caps, string $cap ): array {
		if ( in_array( $cap, [ 'edit_themes', 'edit_plugins' ], true ) ) {
			return [ 'do_not_allow' ];
		}
		return $caps;
	}

	public function update_uploads_htaccess( bool $enable ): void {
		$upload_dir = wp_upload_dir();
		$file       = trailingslashit( $upload_dir['basedir'] ) . '.htaccess';
		$marker     = 'FrankWall';

		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}

		if ( $enable ) {
			$rules = [
				'<FilesMatch "\.(?i:php|php3|php4|php5|php7|php8|phtml|phar|pl|py|jsp|asp|sh|cgi)$">',
				'    <IfModule mod_authz_core.c>',
				'        Require all denied',
				'    </IfModule>',
				'    <IfModule !mod_authz_core.c>',
				'        Order allow,deny',
				'        Deny from all',
				'    </IfModule>',
				'</FilesMatch>',
			];
			insert_with_markers( $file, $marker, $rules );
		} elseif ( file_exists( $file ) ) {
			insert_with_markers( $file, $marker, [] );
		}
	}

	public function remove_pingback_header( array $headers ): array {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	public function remove_pingback_url( string $output, string $show ): string {
		return $show === 'pingback_url' ? '' : $output;
	}

	public function remove_asset_version( string $src ): string {
		global $wp_version;
		if ( strpos( $src, 'ver=' . $wp_version ) !== false ) {
			$src = remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	public function check_double_extension_upload( array $file ): array {
		$filename = (string) ( $file['name'] ?? '' );
		if ( strpos( $filename, "\0" ) !== false || preg_match( '/\.(php|php\d|phtml|phar|pl|py|cgi|sh|exe|jsp|asp|aspx)\./i', $filename ) ) {
			$this->telemetry->record_event( 'double_ext', sanitize_file_name( $filename ) );
			$file['error'] = __( 'FrankWall blocked upload: executable double file extension detected.', 'frankwall' );
		}
		return $file;
	}

	public function send_security_headers(): void {
		if ( headers_sent() ) {
			return;
		}
		header( "Content-Security-Policy: frame-ancestors 'self'" );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: geolocation=(), microphone=(), camera=()' );
	}

	public function prevent_admin_default_role( $new_value, $old_value ) {
		if ( $new_value === 'administrator' ) {
			return $old_value !== 'administrator' ? $old_value : 'subscriber';
		}
		return $new_value;
	}

	public function prevent_unauthenticated_registration_toggle( $new_value, $old_value ) {
		if ( (int) $new_value === 1 && ! current_user_can( 'manage_options' ) && ! wp_doing_cron() ) {
			return $old_value;
		}
		return $new_value;
	}

	public function guard_rogue_admin_creation( int $user_id ): void {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}
		if ( current_user_can( 'promote_users' ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			$user->set_role( 'subscriber' );
			$this->telemetry->record_event( 'user_enum', 'Rogue admin creation neutralized: ' . $user->user_login );
			$this->telemetry->send_alert(
				'rogue_admin',
				__( 'Unauthorized Administrator Account Neutralized', 'frankwall' ),
				sprintf( 'Account "%s" was created with administrator privileges outside an authenticated admin session and was immediately downgraded to subscriber.', $user->user_login )
			);
		}
	}

	public function guard_rogue_admin_promotion( int $user_id, string $new_role, array $old_roles ): void {
		if ( $new_role !== 'administrator' || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( current_user_can( 'promote_users' ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user ) {
			$fallback_role = ! empty( $old_roles ) && $old_roles[0] !== 'administrator' ? $old_roles[0] : 'subscriber';
			$user->set_role( $fallback_role );
			$this->telemetry->record_event( 'user_enum', 'Rogue admin escalation neutralized: ' . $user->user_login );
			$this->telemetry->send_alert(
				'rogue_admin',
				__( 'Unauthorized Privilege Escalation Neutralized', 'frankwall' ),
				sprintf( 'Account "%s" was promoted to administrator outside an authenticated admin session and was reverted.', $user->user_login )
			);
		}
	}

	public function disable_comments_admin(): void {
		global $pagenow;
		if ( $pagenow === 'edit-comments.php' ) {
			wp_safe_redirect( admin_url() );
			exit;
		}
		foreach ( get_post_types() as $post_type ) {
			if ( post_type_supports( $post_type, 'comments' ) ) {
				remove_post_type_support( $post_type, 'comments' );
				remove_post_type_support( $post_type, 'trackbacks' );
			}
		}
	}

	public function remove_comments_menu(): void {
		remove_menu_page( 'edit-comments.php' );
	}

	public function remove_comments_admin_bar(): void {
		global $wp_admin_bar;
		$wp_admin_bar->remove_menu( 'comments' );
	}

	public function disable_comments_rest( array $endpoints ): array {
		unset( $endpoints['/wp/v2/comments'] );
		unset( $endpoints['/wp/v2/comments/(?P<id>[\d]+)'] );
		return $endpoints;
	}

	public function block_author_query_enum(): void {
		if ( $this->config->is_whitelisted_ip( $this->geo->get_client_ip() ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! is_admin() && isset( $_GET['author'] ) && ! current_user_can( 'list_users' ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$author_val = sanitize_text_field( wp_unslash( $_GET['author'] ) );
			$this->telemetry->record_event( 'user_enum', '?author=' . $author_val );
			status_header( 404 );
			nocache_headers();
			if ( file_exists( get_404_template() ) ) {
				include get_404_template();
			} else {
				wp_die( esc_html__( 'Page not found.', 'frankwall' ), '404 Not Found', [ 'response' => 404 ] );
			}
			exit;
		}
	}

	public function block_users_rest_enum( array $endpoints ): array {
		if ( ! current_user_can( 'list_users' ) ) {
			unset( $endpoints['/wp/v2/users'] );
			unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}

	public function strip_oembed_author( array $data, $post, int $width, int $height ): array {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}
}