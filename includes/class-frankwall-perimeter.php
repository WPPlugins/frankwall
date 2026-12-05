<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Perimeter {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private FrankWall_Telemetry $telemetry;
	private string $lockouts_option = 'frankwall_lockouts';

	public function __construct( FrankWall_Config $config, FrankWall_Geo $geo, FrankWall_Telemetry $telemetry ) {
		$this->config    = $config;
		$this->geo       = $geo;
		$this->telemetry = $telemetry;
	}

	public function register_hooks(): void {
		add_action( 'plugins_loaded', [ $this, 'run_perimeter_checks' ], 0 );

		if ( $this->config->is_enabled( 'enable_spider_trap' ) ) {
			add_filter( 'robots_txt', [ $this, 'append_robots_trap' ], 10, 2 );
			add_action( 'wp_footer', [ $this, 'render_footer_trap_link' ], 99 );
		}
	}

	public function get_loopback_target(): string {
		return 'http://' . implode( '.', [ 127, 0, 0, 1 ] ) . '/';
	}

	public function respond_hostile( string $messaggio = '', int $http_code = 403 ): void {
		nocache_headers();

		if ( $messaggio === '' ) {
			$messaggio = __( 'Access denied.', 'frankwall' );
		}

		$action = $this->config->get( 'ban_action', 'loopback' );
		$ip     = $this->geo->get_client_ip();

		if ( $action === 'loopback' && ! $this->geo->is_private_ip( $ip ) ) {
			header( 'Location: ' . $this->get_loopback_target(), true, 302 );
			exit;
		}

		status_header( $http_code );
		$title = $http_code === 405 ? '405 Method Not Allowed' : '403 Forbidden';
		wp_die( esc_html( $messaggio ), esc_html( $title ), [ 'response' => absint( $http_code ) ] );
	}

	public function get_lockout_key( string $identifier ): string {
		return 'frankwall_lock_' . md5( strtolower( trim( $identifier ) ) );
	}

	public function ban_ip_immediately( string $ip, string $motivo, string $type = 'Decoy / Ban', int $custom_duration_seconds = 0 ): void {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || $this->config->is_whitelisted_ip( $ip ) || $this->geo->is_private_ip( $ip ) ) {
			return;
		}

		$duration = $custom_duration_seconds > 0
			? $custom_duration_seconds
			: ( (int) $this->config->get( 'lockout_duration', 15 ) * MINUTE_IN_SECONDS );
		$key      = $this->get_lockout_key( 'ip_' . $ip );

		set_transient( $key, [ 'attempts' => 999, 'locked' => true ], $duration );
		$this->register_lockout_record( $key, $ip . ' (' . $motivo . ')', $type, time() + $duration, $ip );
	}

	public function register_lockout_record( string $key, string $label, string $type, int $expires_at, ?string $override_ip = null ): void {
		$lockouts = get_option( $this->lockouts_option, [] );
		if ( ! is_array( $lockouts ) ) {
			$lockouts = [];
		}

		$ip       = $override_ip ? $override_ip : $this->geo->get_client_ip();
		$geo_info = $this->geo->resolve_ip( $ip );

		$lockouts[ $key ] = [
			'label'      => $label,
			'type'       => $type,
			'ip'         => $ip,
			'country'    => $geo_info['country'],
			'city'       => $geo_info['city'],
			'lat'        => $geo_info['lat'],
			'lon'        => $geo_info['lon'],
			'expires_at' => $expires_at,
		];
		update_option( $this->lockouts_option, $lockouts, false );
	}

	public function get_active_lockouts(): array {
		$lockouts        = get_option( $this->lockouts_option, [] );
		$active_lockouts = [];
		$dirty           = false;

		if ( is_array( $lockouts ) ) {
			foreach ( $lockouts as $key => $info ) {
				if ( ( $info['expires_at'] ?? 0 ) > time() && get_transient( $key ) !== false ) {
					$active_lockouts[ $key ] = $info;
				} else {
					$dirty = true;
				}
			}
			if ( $dirty ) {
				update_option( $this->lockouts_option, $active_lockouts, false );
			}
		}
		return $active_lockouts;
	}

	public function unlock_key( string $key ): void {
		$key = sanitize_key( $key );
		if ( 0 !== strpos( $key, 'frankwall_lock_' ) ) {
			return;
		}
		delete_transient( $key );
		$lockouts = get_option( $this->lockouts_option, [] );
		if ( is_array( $lockouts ) && isset( $lockouts[ $key ] ) ) {
			unset( $lockouts[ $key ] );
			update_option( $this->lockouts_option, $lockouts, false );
		}
	}

	public function append_robots_trap( string $output, bool $public ): string {
		$output .= "\nUser-agent: *\nDisallow: /" . $this->config->get_spider_trap_slug() . "/\n";
		return $output;
	}

	public function render_footer_trap_link(): void {
		if ( is_user_logged_in() ) {
			return;
		}
		$trap_url = trailingslashit( home_url() ) . $this->config->get_spider_trap_slug() . '/';
		echo '<a href="' . esc_url( $trap_url ) . '" style="display:none !important; visibility:hidden;" rel="nofollow" aria-hidden="true" tabindex="-1">.</a>';
	}

	public function run_perimeter_checks(): void {
		$client_ip = $this->geo->get_client_ip();

		if ( $this->config->is_whitelisted_ip( $client_ip ) ) {
			return;
		}

		if ( ! wp_doing_cron() && ! $this->geo->is_private_ip( $client_ip ) ) {
			$ip_lock_data = get_transient( $this->get_lockout_key( 'ip_' . $client_ip ) );
			if ( is_array( $ip_lock_data ) && ! empty( $ip_lock_data['locked'] ) ) {
				$this->respond_hostile( __( 'Your IP address is temporarily quarantined by FrankWall.', 'frankwall' ), 403 );
			}
		}

		$method       = strtoupper( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET' );
		$raw_uri      = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$decoded_uri  = urldecode( $raw_uri );
		$request_path = trim( (string) wp_parse_url( $raw_uri, PHP_URL_PATH ), '/' );
		$home_path    = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		$rel_path     = ( $home_path !== '' && strpos( $request_path, $home_path ) === 0 )
						? trim( substr( $request_path, strlen( $home_path ) ), '/' )
						: $request_path;
		$login_slug   = trim( (string) $this->config->get( 'login_slug', 'safe-harbor' ), '/' );
		$target_slug  = $home_path ? $home_path . '/' . $login_slug : $login_slug;
		$trap_slug    = $this->config->get_spider_trap_slug();

		if ( $this->config->is_enabled( 'enable_spider_trap' ) && ! is_user_logged_in() ) {
			if ( $rel_path === $trap_slug || strpos( $rel_path, $trap_slug . '/' ) === 0 ) {
				$this->telemetry->record_event( 'decoy_trap', 'Spider Trap: /' . $rel_path );
				$this->ban_ip_immediately( $client_ip, 'Spider Trap' );
				$this->telemetry->send_alert(
					'decoy_trap',
					__( 'Spider Trap Triggered', 'frankwall' ),
					sprintf( 'A hostile crawler ignored robots.txt and followed the hidden trap link: /%s', $rel_path )
				);
				$this->respond_hostile( __( 'Trap triggered.', 'frankwall' ), 403 );
			}
		}

		if ( $this->config->is_enabled( 'enable_canary_paths' ) && ! is_user_logged_in() ) {
			$canary_paths = [
				'.env', '.git/config', '.svn/entries', 'wp-config.php.bak', 'wp-config.save',
				'backup.zip', 'db_backup.sql', 'database.sql', 'dump.sql',
				'phpmyadmin', 'phpmyadmin/index.php', 'admin/login.aspx', 'wp-admin/setup-config.php',
			];
			$lower_rel    = strtolower( $rel_path );
			foreach ( $canary_paths as $canary ) {
				if ( $lower_rel === $canary || substr( $lower_rel, -strlen( '/' . $canary ) ) === '/' . $canary ) {
					$this->telemetry->record_event( 'decoy_trap', 'Canary: /' . $rel_path );
					$this->ban_ip_immediately( $client_ip, 'Canary: ' . $canary );
					$this->telemetry->send_alert(
						'decoy_trap',
						__( 'Canary Endpoint Intercepted', 'frankwall' ),
						sprintf( 'A scanner probed the decoy path: /%s', $rel_path )
					);
					$this->respond_hostile( __( 'Access denied.', 'frankwall' ), 403 );
				}
			}
		}

		if ( $this->config->is_enabled( 'block_bad_methods' ) ) {
			$allowed_methods = [ 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE' ];
			if ( ! in_array( $method, $allowed_methods, true ) ) {
				$this->telemetry->record_event( 'http_method', 'Method: ' . $method );
				$this->respond_hostile( __( 'HTTP method not allowed.', 'frankwall' ), 405 );
			}
		}

		if ( $this->config->is_enabled( 'disable_xmlrpc' ) ) {
			$script = basename( isset( $_SERVER['SCRIPT_FILENAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) : '' );
			if ( $script === 'xmlrpc.php' || strpos( $request_path, 'xmlrpc.php' ) !== false ) {
				$this->telemetry->record_event( 'xmlrpc', 'xmlrpc.php' );
				$this->respond_hostile( __( 'XML-RPC is disabled on this server.', 'frankwall' ), 403 );
			}
		}

		if ( $this->config->is_enabled( 'hide_version' ) ) {
			$file = strtolower( basename( $request_path ) );
			if ( in_array( $file, [ 'readme.html', 'license.txt' ], true ) ) {
				status_header( 404 );
				nocache_headers();
				exit;
			}
		}

		if ( $this->config->is_enabled( 'block_bad_queries' ) && ! is_admin() ) {
			$bad_patterns = [
				'../', '..\\', "\0", '%00', '/etc/passwd', 'boot.ini', 'win.ini',
				'GLOBALS[', '_REQUEST[', 'base64_encode(', 'eval(',
				'union select', 'union+select', 'union all select', 'concat(',
				'wp-config.php.bak', 'wp-config.save', '.env', '.git/config', '.svn/entries', 'phpmyadmin',
			];

			foreach ( $bad_patterns as $pattern ) {
				if ( stripos( $raw_uri, $pattern ) !== false || stripos( $decoded_uri, $pattern ) !== false ) {
					$this->telemetry->record_event( 'bad_query', 'Pattern: ' . $pattern );
					$this->respond_hostile( __( 'Request intercepted and blocked by FrankWall.', 'frankwall' ), 403 );
				}
			}
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$is_custom_login_req = ( $this->config->is_enabled( 'rename_login' ) && $login_slug !== '' && ( $request_path === $target_slug || array_key_exists( $login_slug, $_GET ) ) );

		$is_sensitive_route = (
			strpos( $request_path, 'wp-login.php' ) !== false ||
			strpos( $request_path, 'wp-admin' ) !== false ||
			$is_custom_login_req
		);

		if ( $this->config->is_enabled( 'block_bad_ua' ) && ! wp_doing_cron() ) {
			$ua = trim( isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '' );

			$scanner_signatures = [
				'wpscan', 'sqlmap', 'nikto', 'masscan', 'zgrab', 'nmap',
				'libwww-perl', 'scrapy', 'havij', 'acunetix', 'nessus', 'openvas',
			];

			foreach ( $scanner_signatures as $sig ) {
				if ( stripos( $ua, $sig ) !== false ) {
					$this->telemetry->record_event( 'bad_ua', 'Scanner UA: ' . substr( $ua, 0, 60 ) );
					$this->respond_hostile( __( 'Access denied.', 'frankwall' ), 403 );
				}
			}

			if ( $is_sensitive_route && ! is_user_logged_in() && ! wp_doing_ajax() ) {
				$cli_signatures = [ 'curl/', 'wget/', 'python-requests', 'python-urllib', 'go-http-client', 'java/', 'httpclient' ];
				if ( strlen( $ua ) < 10 ) {
					$this->telemetry->record_event( 'bad_ua', 'Empty/short UA on login' );
					$this->respond_hostile( __( 'Unrecognized browser.', 'frankwall' ), 403 );
				}
				foreach ( $cli_signatures as $cli ) {
					if ( stripos( $ua, $cli ) !== false ) {
						$this->telemetry->record_event( 'bad_ua', 'CLI UA on login: ' . substr( $ua, 0, 60 ) );
						$this->respond_hostile( __( 'Automated access not allowed.', 'frankwall' ), 403 );
					}
				}
			}
		}

		if ( $this->config->is_enabled( 'enable_external_geoip' ) && $this->config->is_enabled( 'enable_geoip' ) && $is_sensitive_route && ! is_user_logged_in() && ! wp_doing_ajax() && ! wp_doing_cron() ) {
			$geo_info = $this->geo->resolve_ip( $client_ip );
			$country  = $geo_info['country'];

			if ( $country !== 'LOCAL' && $country !== 'UNKNOWN' ) {
				$allowed = array_filter( array_map( 'trim', explode( ',', strtoupper( (string) $this->config->get( 'allowed_countries', 'IT' ) ) ) ) );
				if ( ! in_array( $country, $allowed, true ) ) {
					$this->telemetry->record_event( 'geoip', 'Blocked country: ' . $country );
					$this->respond_hostile( __( 'Geographic region outside authorized perimeter.', 'frankwall' ), 403 );
				}
			}
		}
	}
}