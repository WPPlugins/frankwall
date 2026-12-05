<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Auth {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private FrankWall_Telemetry $telemetry;
	private FrankWall_Perimeter $perimeter;
	private string $honeypot_field = 'user_website_url_check';
	private bool $is_custom_login  = false;

	public function __construct( FrankWall_Config $config, FrankWall_Geo $geo, FrankWall_Telemetry $telemetry, FrankWall_Perimeter $perimeter ) {
		$this->config    = $config;
		$this->geo       = $geo;
		$this->telemetry = $telemetry;
		$this->perimeter = $perimeter;
	}

	public function register_hooks(): void {
		add_action( 'init', [ $this, 'handle_session_and_activity' ], 5 );
		add_action( 'wp_logout', [ $this, 'clear_user_activity' ] );
		add_filter( 'login_message', [ $this, 'show_idle_login_notice' ] );
		add_action( 'login_form', [ $this, 'render_login_protected_badge' ], 99 );
		add_action( 'wp_login', [ $this, 'check_new_admin_ip' ], 20, 2 );

		if ( $this->config->is_enabled( 'generic_login_errors' ) ) {
			add_filter( 'login_errors', [ $this, 'normalize_login_errors' ] );
		}

		if ( $this->config->is_enabled( 'enable_honeypot' ) ) {
			add_action( 'login_form', [ $this, 'render_honeypot' ] );
			add_filter( 'authenticate', [ $this, 'verify_honeypot' ], 15, 3 );
		}

		if ( $this->config->is_enabled( 'rename_login' ) && ! empty( $this->config->get( 'login_slug' ) ) ) {
			add_action( 'plugins_loaded', [ $this, 'detect_and_guard_login_route' ], 2 );
			add_action( 'wp_loaded', [ $this, 'render_custom_login_screen' ], 1 );
			add_filter( 'site_url', [ $this, 'filter_login_url' ], 10, 4 );
			add_filter( 'network_site_url', [ $this, 'filter_login_url' ], 10, 3 );
			add_filter( 'wp_redirect', [ $this, 'filter_login_redirect' ], 10, 2 );
		}

		if ( $this->config->is_enabled( 'enable_rate_limit' ) ) {
			add_filter( 'authenticate', [ $this, 'check_rate_limit' ], 20, 3 );
			add_action( 'wp_login_failed', [ $this, 'record_failed_attempt' ], 10, 2 );
			add_action( 'wp_login', [ $this, 'reset_login_attempts' ], 10, 2 );
		}

		if ( $this->config->is_enabled( 'enable_totp' ) ) {
			add_action( 'login_form', [ $this, 'render_totp_login_field' ] );
			add_filter( 'authenticate', [ $this, 'verify_totp_authentication' ], 40, 3 );
			add_action( 'show_user_profile', [ $this, 'render_totp_profile_section' ] );
			add_action( 'edit_user_profile', [ $this, 'render_totp_profile_section' ] );
			add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_profile_totp_assets' ] );
			add_action( 'personal_options_update', [ $this, 'save_totp_profile' ] );
			add_action( 'edit_user_profile_update', [ $this, 'save_totp_profile' ] );
			add_action( 'admin_notices', [ $this, 'show_admin_totp_enforcement_notice' ] );
			add_action( 'wp_dashboard_setup', [ $this, 'maybe_register_totp_dashboard_widget' ] );
			add_action( 'admin_post_frankwall_activate_totp_widget', [ $this, 'handle_widget_totp_activation' ] );

			if ( $this->config->is_enabled( 'enable_sudo_mode' ) ) {
				add_action( 'admin_init', [ $this, 'enforce_sudo_mode_on_sensitive_screens' ], 5 );
			}
		}
	}

	private function needs_admin_totp_onboarding( ?int $user_id = null ): bool {
		if ( ! $this->config->is_enabled( 'enable_totp' ) || ! $this->config->is_enabled( 'enforce_admin_totp' ) ) {
			return false;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		$uid = $user_id ?? get_current_user_id();
		if ( $uid <= 0 ) {
			return false;
		}
		return ( (int) get_user_meta( $uid, '_frankwall_totp_enabled', true ) !== 1 );
	}

	public function enqueue_profile_totp_assets( string $hook_suffix ): void {
		$is_profile   = in_array( $hook_suffix, [ 'profile.php', 'user-edit.php' ], true );
		$is_dashboard = ( $hook_suffix === 'index.php' && $this->needs_admin_totp_onboarding() );

		if ( ! $is_profile && ! $is_dashboard ) {
			return;
		}

		if ( ! wp_script_is( 'frankwall-qrcode', 'registered' ) ) {
			wp_register_script(
				'frankwall-qrcode',
				plugins_url( 'assets/vendor/qrcode.js', FRANKWALL_PLUGIN_FILE ),
				[],
				'1.4.4',
				true
			);
		}

		wp_enqueue_script(
			'frankwall-totp-profile',
			plugins_url( 'assets/js/frankwall-totp-profile.js', FRANKWALL_PLUGIN_FILE ),
			[ 'frankwall-qrcode' ],
			FRANKWALL_VERSION,
			true
		);
	}

	private function get_sudo_transient_key( int $user_id, string $token ): string {
		return 'frankwall_sudo_' . substr( hash_hmac( 'sha256', $user_id . '|' . $token, wp_salt( 'nonce' ) ), 0, 32 );
	}

	public function render_login_protected_badge(): void {
		?>
		<p style="clear:both; margin:16px 0 0; padding-top:12px; border-top:1px solid #dcdcde; text-align:center; font-size:11px; color:#1C352D; letter-spacing:0.3px;">
			<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#C84B31" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px; margin-right:4px;" aria-hidden="true">
				<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
			</svg>
			<strong><?php esc_html_e( 'Protected by FrankWall', 'frankwall' ); ?></strong>
		</p>
		<?php
	}

	public function get_online_users(): array {
		$threshold = time() - ( 15 * MINUTE_IN_SECONDS );
		return get_users(
			[
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'meta_key'     => '_frankwall_last_activity',
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
				'meta_value'   => $threshold,
				'meta_compare' => '>=',
				'orderby'      => 'meta_value_num',
				'order'        => 'DESC',
			]
		);
	}

	public function normalize_login_errors( string $error ): string {
		return '<strong>' . esc_html__( 'Access denied:', 'frankwall' ) . '</strong> ' . esc_html__( 'Invalid credentials or security code.', 'frankwall' );
	}

	public function render_honeypot(): void {
		echo '<p style="display:none !important;" aria-hidden="true">';
		echo '<label for="' . esc_attr( $this->honeypot_field ) . '">' . esc_html__( 'Do not fill this field', 'frankwall' ) . '</label>';
		echo '<input type="text" name="' . esc_attr( $this->honeypot_field ) . '" id="' . esc_attr( $this->honeypot_field ) . '" value="" tabindex="-1" autocomplete="off" />';
		echo '</p>';
	}

	public function verify_honeypot( $user, string $username, string $password ) {
		if ( $this->config->is_whitelisted_ip( $this->geo->get_client_ip() ) ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! empty( $_POST[ $this->honeypot_field ] ) ) {
			$this->telemetry->record_event( 'honeypot', sanitize_user( $username ) ?: 'Bot Login' );
			return new WP_Error( 'bot_detected', __( 'FrankWall: automated activity detected. Access rejected.', 'frankwall' ) );
		}
		return $user;
	}

	public function detect_and_guard_login_route(): void {
		$login_slug   = trim( (string) $this->config->get( 'login_slug', 'safe-harbor' ), '/' );
		$raw_uri      = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$request_path = trim( (string) wp_parse_url( $raw_uri, PHP_URL_PATH ), '/' );
		$home_path    = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
		$target_slug  = $home_path ? $home_path . '/' . $login_slug : $login_slug;

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$has_query_slug = ( $login_slug !== '' && array_key_exists( $login_slug, $_GET ) );
		$has_path_slug  = ( $login_slug !== '' && $request_path === $target_slug );

		if ( $has_query_slug || $has_path_slug ) {
			$this->is_custom_login = true;
			return;
		}

		if ( ! is_user_logged_in() && ! $this->is_custom_login ) {
			if ( strpos( $request_path, 'wp-login.php' ) !== false || ( strpos( $request_path, 'wp-admin' ) !== false && ! wp_doing_ajax() ) ) {
				if ( $this->config->get( 'ban_action', 'loopback' ) === 'loopback' && ! $this->geo->is_private_ip( $this->geo->get_client_ip() ) ) {
					$this->perimeter->respond_hostile( __( 'Page not found.', 'frankwall' ), 404 );
				}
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
	}

	public function render_custom_login_screen(): void {
		if ( ! $this->is_custom_login ) {
			return;
		}

		global $pagenow, $error, $interim_login, $action, $user_login, $redirect_to;
		$pagenow = 'wp-login.php';

		require_once ABSPATH . 'wp-login.php';
		exit;
	}

	public function filter_login_url( string $url, string $path, ?string $scheme = null, ?int $blog_id = null ): string {
		if ( strpos( $url, 'wp-login.php' ) !== false ) {
			$slug = trim( (string) $this->config->get( 'login_slug', 'safe-harbor' ), '/' );
			if ( $slug !== '' ) {
				if ( strpos( $url, 'wp-login.php?' ) !== false ) {
					$url = str_replace( 'wp-login.php?', '?' . $slug . '&', $url );
				} else {
					$url = str_replace( 'wp-login.php', '?' . $slug, $url );
				}
			}
		}
		return $url;
	}

	public function filter_login_redirect( string $location, int $status ): string {
		if ( strpos( $location, 'wp-login.php' ) !== false ) {
			$slug = trim( (string) $this->config->get( 'login_slug', 'safe-harbor' ), '/' );
			if ( $slug !== '' ) {
				$base = trailingslashit( home_url() );
				if ( strpos( $location, 'wp-login.php?' ) === 0 ) {
					$location = $base . '?' . $slug . '&' . substr( $location, strlen( 'wp-login.php?' ) );
				} elseif ( $location === 'wp-login.php' ) {
					$location = $base . '?' . $slug;
				} elseif ( strpos( $location, 'wp-login.php?' ) !== false ) {
					$location = str_replace( 'wp-login.php?', '?' . $slug . '&', $location );
				} else {
					$location = str_replace( 'wp-login.php', '?' . $slug, $location );
				}
			}
		}
		return $location;
	}

	public function check_rate_limit( $user, string $username, string $password ) {
		if ( empty( $username ) && empty( $password ) ) {
			return $user;
		}

		$ip = $this->geo->get_client_ip();
		if ( $this->config->is_whitelisted_ip( $ip ) ) {
			return $user;
		}

		$ip_data  = get_transient( $this->perimeter->get_lockout_key( 'ip_' . $ip ) );
		$usr_data = ! empty( $username ) ? get_transient( $this->perimeter->get_lockout_key( 'usr_' . $username ) ) : false;

		if ( ( is_array( $ip_data ) && ! empty( $ip_data['locked'] ) ) || ( is_array( $usr_data ) && ! empty( $usr_data['locked'] ) ) ) {
			$this->telemetry->record_event( 'rate_limit', sanitize_user( $username ) ?: $ip );
			return new WP_Error(
				'too_many_retries',
				sprintf(
					/* translators: %d: lockout duration in minutes */
					__( 'FrankWall: too many failed attempts. Please try again in %d minutes.', 'frankwall' ),
					(int) $this->config->get( 'lockout_duration', 15 )
				)
			);
		}

		return $user;
	}

	public function record_failed_attempt( string $username, $error = null ): void {
		$ip = $this->geo->get_client_ip();
		if ( $this->config->is_whitelisted_ip( $ip ) ) {
			return;
		}

		$max      = (int) $this->config->get( 'max_login_attempts', 5 );
		$duration = (int) $this->config->get( 'lockout_duration', 15 ) * MINUTE_IN_SECONDS;

		$this->increment_attempt_counter( 'ip_' . $ip, $ip, 'IP', $max, $duration );

		if ( ! empty( $username ) ) {
			$clean_user = sanitize_user( $username );
			$this->increment_attempt_counter( 'usr_' . $clean_user, $clean_user, 'User', $max, $duration );
		}
	}

	private function increment_attempt_counter( string $raw_key, string $label, string $type, int $max, int $duration ): void {
		$transient_key = $this->perimeter->get_lockout_key( $raw_key );
		$data          = get_transient( $transient_key );

		if ( ! is_array( $data ) ) {
			$data = [ 'attempts' => 0, 'locked' => false ];
		}

		$data['attempts']++;

		if ( $data['attempts'] >= $max && ! $data['locked'] ) {
			$data['locked'] = true;
			$this->perimeter->register_lockout_record( $transient_key, $label, $type, time() + $duration );
		}

		set_transient( $transient_key, $data, $duration );
	}

	public function reset_login_attempts( string $user_login, WP_User $user ): void {
		$ip = $this->geo->get_client_ip();
		delete_transient( $this->perimeter->get_lockout_key( 'ip_' . $ip ) );
		delete_transient( $this->perimeter->get_lockout_key( 'usr_' . $user_login ) );
	}

	public function check_new_admin_ip( string $user_login, WP_User $user ): void {
		if ( ! user_can( $user, 'manage_options' ) ) {
			return;
		}
		$ip    = $this->geo->get_client_ip();
		$known = get_user_meta( $user->ID, '_frankwall_known_ips', true );
		if ( ! is_array( $known ) ) {
			$known = [];
		}

		if ( ! in_array( $ip, $known, true ) ) {
			$known[] = $ip;
			if ( count( $known ) > 15 ) {
				$known = array_slice( $known, -15 );
			}
			update_user_meta( $user->ID, '_frankwall_known_ips', $known );

			if ( ! $this->geo->is_private_ip( $ip ) ) {
				$this->telemetry->send_alert(
					'admin_new_ip',
					__( 'Administrator Login from New IP', 'frankwall' ),
					sprintf(
						/* translators: %s: administrator username */
						__( 'Administrator "%s" logged in from an IP address not yet seen.', 'frankwall' ),
						$user_login
					)
				);
			}
		}
	}

	public function handle_session_and_activity(): void {
		if ( ! is_user_logged_in() ) {
			return;
		}

		$user_id   = get_current_user_id();
		$last_seen = (int) get_user_meta( $user_id, '_frankwall_last_activity', true );
		$now       = time();

		// Promote recent TOTP login verification to active session Sudo Mode grant.
		$just_totp = (int) get_user_meta( $user_id, '_frankwall_totp_verified_ts', true );
		if ( $just_totp > 0 && ( $now - $just_totp ) < 30 ) {
			$token = wp_get_session_token();
			if ( $token !== '' ) {
				set_transient( $this->get_sudo_transient_key( $user_id, $token ), $now, 15 * MINUTE_IN_SECONDS );
				delete_user_meta( $user_id, '_frankwall_totp_verified_ts' );
			}
		}

		if ( $this->config->is_enabled( 'enable_idle_timeout' ) && $last_seen > 0 ) {
			$max_idle = (int) $this->config->get( 'idle_timeout_minutes', 60 ) * MINUTE_IN_SECONDS;
			if ( ( $now - $last_seen ) > $max_idle ) {
				delete_user_meta( $user_id, '_frankwall_last_activity' );
				wp_logout();
				$login_url = add_query_arg( 'frankwall_idle', '1', wp_login_url() );
				wp_safe_redirect( $login_url );
				exit;
			}
		}

		if ( ( $now - $last_seen ) > 60 ) {
			$ip       = $this->geo->get_client_ip();
			$geo_info = $this->geo->resolve_ip( $ip );

			update_user_meta( $user_id, '_frankwall_last_activity', $now );
			update_user_meta( $user_id, '_frankwall_last_ip', $ip );
			update_user_meta( $user_id, '_frankwall_last_geo', $geo_info );
		}
	}

	public function show_idle_login_notice( string $message ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['frankwall_idle'] ) && sanitize_text_field( wp_unslash( $_GET['frankwall_idle'] ) ) === '1' ) {
			$message .= '<p class="message"><strong>FrankWall:</strong> ' . esc_html__( 'Session terminated due to inactivity. Please log in again.', 'frankwall' ) . '</p>';
		}
		return $message;
	}

	public function clear_user_activity( int $user_id ): void {
		delete_user_meta( $user_id, '_frankwall_last_activity' );
		delete_user_meta( $user_id, '_frankwall_totp_verified_ts' );
	}

	private function generate_totp_secret( int $length = 20 ): string {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bytes    = random_bytes( $length );
		$secret   = '';
		for ( $i = 0; $i < $length; $i++ ) {
			$secret .= $alphabet[ ord( $bytes[ $i ] ) & 31 ];
		}
		return $secret;
	}

	private function decode_base32( string $secret ): string {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret   = strtoupper( preg_replace( '/[^A-Z2-7]/', '', $secret ) );
		$bits     = '';
		$binary   = '';

		for ( $i = 0, $len = strlen( $secret ); $i < $len; $i++ ) {
			$val = strpos( $alphabet, $secret[ $i ] );
			if ( $val === false ) {
				continue;
			}
			$bits .= str_pad( decbin( $val ), 5, '0', STR_PAD_LEFT );
		}

		for ( $i = 0, $len = strlen( $bits ); $i + 8 <= $len; $i += 8 ) {
			$binary .= chr( bindec( substr( $bits, $i, 8 ) ) );
		}

		return $binary;
	}

	private function compute_totp_code( string $secret, int $time_slice ): string {
		$key     = $this->decode_base32( $secret );
		$counter = pack( 'N*', 0 ) . pack( 'N*', $time_slice );
		$hash    = hash_hmac( 'sha1', $counter, $key, true );
		$offset  = ord( substr( $hash, -1 ) ) & 0x0F;
		$part    = substr( $hash, $offset, 4 );
		$value   = unpack( 'N', $part )[1] & 0x7FFFFFFF;
		$modulo  = $value % 1000000;
		return str_pad( (string) $modulo, 6, '0', STR_PAD_LEFT );
	}

	private function verify_totp_code( string $secret, string $code, int $user_id = 0, int $window = 1 ): bool {
		$code = preg_replace( '/\s+/', '', $code );
		if ( ! preg_match( '/^\d{6}$/', $code ) ) {
			return false;
		}

		$current_slice = (int) floor( time() / 30 );
		$last_slice    = $user_id > 0 ? (int) get_user_meta( $user_id, '_frankwall_totp_last_slice', true ) : 0;

		for ( $i = -$window; $i <= $window; $i++ ) {
			$slice = $current_slice + $i;
			if ( $user_id > 0 && $slice <= $last_slice ) {
				continue;
			}
			$expected = $this->compute_totp_code( $secret, $slice );
			if ( hash_equals( $expected, $code ) ) {
				if ( $user_id > 0 ) {
					update_user_meta( $user_id, '_frankwall_totp_last_slice', $slice );
				}
				return true;
			}
		}
		return false;
	}

	public function render_totp_login_field(): void {
		?>
		<p>
			<label for="frankwall_totp_code"><?php esc_html_e( 'Authenticator Code', 'frankwall' ); ?> <span style="font-weight:normal; color:#646970;"><?php esc_html_e( '(if enabled)', 'frankwall' ); ?></span></label>
			<input type="text" name="frankwall_totp_code" id="frankwall_totp_code" class="input" value="" size="20" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" placeholder="<?php esc_attr_e( '6 digits', 'frankwall' ); ?>" />
		</p>
		<?php
	}

	public function verify_totp_authentication( $user, string $username, string $password ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		$secret  = (string) get_user_meta( $user->ID, '_frankwall_totp_secret', true );
		$enabled = (int) get_user_meta( $user->ID, '_frankwall_totp_enabled', true );

		if ( $enabled !== 1 || empty( $secret ) ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$code = isset( $_POST['frankwall_totp_code'] ) ? sanitize_text_field( wp_unslash( $_POST['frankwall_totp_code'] ) ) : '';
		if ( empty( $code ) || ! $this->verify_totp_code( $secret, $code, $user->ID, 1 ) ) {
			$this->telemetry->record_event( 'totp_fail', '2FA failed: ' . $user->user_login );
			$this->telemetry->send_alert(
				'totp_fail',
				__( 'Failed 2FA Verification Attempt', 'frankwall' ),
				sprintf(
					/* translators: %s: username */
					__( 'Valid password entered for "%s", but TOTP verification failed.', 'frankwall' ),
					$user->user_login
				)
			);
			return new WP_Error( 'frankwall_totp_invalid', '<strong>FrankWall:</strong> ' . esc_html__( 'Missing or invalid Authenticator code.', 'frankwall' ) );
		}

		update_user_meta( $user->ID, '_frankwall_totp_verified_ts', time() );
		return $user;
	}

	public function enforce_sudo_mode_on_sensitive_screens(): void {
		if ( ! is_user_logged_in() || wp_doing_ajax() ) {
			return;
		}

		$user_id = get_current_user_id();
		$enabled = (int) get_user_meta( $user_id, '_frankwall_totp_enabled', true );
		$secret  = (string) get_user_meta( $user_id, '_frankwall_totp_secret', true );

		if ( $enabled !== 1 || $secret === '' ) {
			return;
		}

		global $pagenow;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page_param   = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$is_sensitive = in_array( $pagenow, [ 'user-new.php', 'plugin-install.php', 'plugin-editor.php', 'theme-editor.php', 'options-general.php', 'export.php' ], true )
						|| ( $pagenow === 'admin.php' && $page_param === 'frankwall' );

		if ( ! $is_sensitive ) {
			return;
		}

		$token    = wp_get_session_token();
		$sudo_key = $this->get_sudo_transient_key( $user_id, $token );

		if ( get_transient( $sudo_key ) !== false ) {
			return;
		}

		$error_msg = '';
		if ( isset( $_POST['frankwall_sudo_submit'] ) ) {
			check_admin_referer( 'frankwall_sudo_verify_action', 'frankwall_sudo_nonce' );
			$code = isset( $_POST['frankwall_sudo_code'] ) ? sanitize_text_field( wp_unslash( $_POST['frankwall_sudo_code'] ) ) : '';
			if ( $this->verify_totp_code( $secret, $code, $user_id, 1 ) ) {
				set_transient( $sudo_key, time(), 15 * MINUTE_IN_SECONDS );
				$req_uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : admin_url();
				wp_safe_redirect( $req_uri );
				exit;
			}
			$error_msg = __( 'Invalid 6-digit Authenticator code. Please try again.', 'frankwall' );
		}

		nocache_headers();
		$raw_action_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$action_url     = $raw_action_uri !== '' ? esc_url( $raw_action_uri ) : esc_url( admin_url() );
		$nonce_html     = wp_nonce_field( 'frankwall_sudo_verify_action', 'frankwall_sudo_nonce', true, false );
		$html           = '<div style="max-width:420px; margin:20px auto; font-family:system-ui,sans-serif;">';
		$html          .= '<h2 style="margin-top:0; color:#1d2327;">FrankWall — ' . esc_html__( 'Sudo Mode Verification', 'frankwall' ) . '</h2>';
		$html          .= '<p style="color:#50575e;">' . esc_html__( 'For your protection against session hijacking, please re-confirm your 6-digit Authenticator code before accessing this sensitive administrative area (valid for 15 minutes).', 'frankwall' ) . '</p>';
		if ( $error_msg !== '' ) {
			$html .= '<p style="color:#d63638; font-weight:600;">' . esc_html( $error_msg ) . '</p>';
		}
		$html .= '<form method="post" action="' . $action_url . '">';
		$html .= $nonce_html;
		$html .= '<p><input type="text" name="frankwall_sudo_code" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" autofocus required placeholder="123456" style="font-size:20px; letter-spacing:4px; padding:8px 12px; width:180px; text-align:center;" /></p>';
		$html .= '<p><button type="submit" name="frankwall_sudo_submit" value="1" class="button button-primary button-large">' . esc_html__( 'Verify & Continue', 'frankwall' ) . '</button></p>';
		$html .= '</form></div>';

		$allowed_sudo_html = [
			'div'    => [ 'style' => true ],
			'h2'     => [ 'style' => true ],
			'p'      => [ 'style' => true ],
			'form'   => [
				'method' => true,
				'action' => true,
			],
			'input'  => [
				'type'         => true,
				'id'           => true,
				'name'         => true,
				'value'        => true,
				'inputmode'    => true,
				'pattern'      => true,
				'autocomplete' => true,
				'autofocus'    => true,
				'required'     => true,
				'placeholder'  => true,
				'style'        => true,
			],
			'button' => [
				'type'  => true,
				'name'  => true,
				'value' => true,
				'class' => true,
			],
		];

		wp_die( wp_kses( $html, $allowed_sudo_html ), esc_html__( 'FrankWall — Sudo Mode Verification', 'frankwall' ), [ 'response' => 403 ] );
	}

	private function build_totp_provisioning_data( WP_User $user ): array {
		$secret = (string) get_user_meta( $user->ID, '_frankwall_totp_secret', true );
		if ( empty( $secret ) ) {
			$secret = $this->generate_totp_secret( 20 );
			update_user_meta( $user->ID, '_frankwall_totp_secret', $secret );
		}

		$raw_site_name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$clean_issuer  = trim( str_replace( [ ':', '/', '\\' ], ' ', $raw_site_name ) );
		if ( $clean_issuer === '' ) {
			$clean_issuer = 'WordPress';
		}

		$raw_account = trim( (string) ( $user->user_email ?: $user->user_login ) );
		$issuer_enc  = rawurlencode( $clean_issuer );
		$account_enc = rawurlencode( $raw_account );
		$otpauth_uri = sprintf( 'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30', $issuer_enc, $account_enc, $secret, $issuer_enc );

		return [
			'secret'      => $secret,
			'otpauth_uri' => $otpauth_uri,
		];
	}

	public function render_totp_setup_box( WP_User $user, bool $compact = false ): void {
		$data        = $this->build_totp_provisioning_data( $user );
		$secret      = $data['secret'];
		$otpauth_uri = $data['otpauth_uri'];
		$input_id    = $compact ? 'frankwall_widget_totp_verify_code' : 'frankwall_totp_verify_code';
		?>
		<div style="display:flex; flex-wrap:wrap; gap:14px; align-items:flex-start;">
			<a href="<?php echo esc_url( $otpauth_uri, [ 'otpauth' ] ); ?>" title="<?php esc_attr_e( 'Open directly in Authenticator App', 'frankwall' ); ?>" style="display:inline-block; text-decoration:none; border:1px solid #c3c4c7; background:#fff; padding:6px;">
				<div id="frankwall-totp-qr" class="frankwall-totp-qr-box" data-otpauth="<?php echo esc_attr( $otpauth_uri ); ?>"></div>
			</a>
			<div style="flex:1; min-width:200px;">
				<p style="margin-top:0;">
					<a href="<?php echo esc_url( $otpauth_uri, [ 'otpauth' ] ); ?>" class="button button-secondary"><?php esc_html_e( 'Open in Authenticator App (Mobile)', 'frankwall' ); ?></a>
				</p>
				<p style="margin-bottom:8px;">
					<?php esc_html_e( 'Manual key (Base32):', 'frankwall' ); ?><br>
					<code style="font-size:13px; letter-spacing:1px; word-break:break-all;"><?php echo esc_html( $secret ); ?></code>
				</p>
				<p style="margin:0;">
					<label for="<?php echo esc_attr( $input_id ); ?>"><strong><?php esc_html_e( 'Verification code (6 digits):', 'frankwall' ); ?></strong></label><br>
					<input type="text" name="frankwall_totp_verify_code" id="<?php echo esc_attr( $input_id ); ?>" class="regular-text" style="max-width:150px; margin-top:4px;" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" placeholder="123456" />
				</p>
			</div>
		</div>
		<?php
	}

	public function maybe_register_totp_dashboard_widget(): void {
		if ( ! $this->needs_admin_totp_onboarding() ) {
			return;
		}
		wp_add_dashboard_widget(
			'frankwall_totp_onboarding_widget',
			__( 'FrankWall — Mandatory 2FA Setup (Google Authenticator)', 'frankwall' ),
			[ $this, 'render_totp_dashboard_widget' ]
		);
	}

	public function render_totp_dashboard_widget(): void {
		if ( ! $this->needs_admin_totp_onboarding() ) {
			return;
		}
		$user = wp_get_current_user();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$has_error = ( isset( $_GET['frankwall_totp_widget_err'] ) && sanitize_text_field( wp_unslash( $_GET['frankwall_totp_widget_err'] ) ) === '1' );
		?>
		<p style="margin-top:0; color:#1d2327;">
			<?php esc_html_e( 'Two-factor authentication is mandatory for administrators on this site. Scan the QR code with Google Authenticator (iOS/Android) and enter the 6-digit code below to activate it immediately:', 'frankwall' ); ?>
		</p>
		<?php if ( $has_error ) : ?>
			<div class="notice notice-error inline" style="margin:0 0 10px;">
				<p><?php esc_html_e( 'Invalid 6-digit TOTP code. Please verify your smartphone clock and try again.', 'frankwall' ); ?></p>
			</div>
		<?php endif; ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="frankwall_activate_totp_widget" />
			<?php wp_nonce_field( 'frankwall_activate_totp_widget_action', 'frankwall_totp_widget_nonce' ); ?>
			<?php $this->render_totp_setup_box( $user, true ); ?>
			<p style="margin:12px 0 0;">
				<button type="submit" class="button button-primary"><?php esc_html_e( 'Verify & Activate 2FA', 'frankwall' ); ?></button>
			</p>
		</form>
		<?php
	}

	public function handle_widget_totp_activation(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized.', 'frankwall' ), 403 );
		}
		check_admin_referer( 'frankwall_activate_totp_widget_action', 'frankwall_totp_widget_nonce' );

		$user_id = get_current_user_id();
		$code    = isset( $_POST['frankwall_totp_verify_code'] ) ? sanitize_text_field( wp_unslash( $_POST['frankwall_totp_verify_code'] ) ) : '';
		$secret  = (string) get_user_meta( $user_id, '_frankwall_totp_secret', true );

		if ( $secret !== '' && $this->verify_totp_code( $secret, $code, $user_id, 1 ) ) {
			update_user_meta( $user_id, '_frankwall_totp_enabled', 1 );
			$token = wp_get_session_token();
			if ( $token !== '' ) {
				set_transient( $this->get_sudo_transient_key( $user_id, $token ), time(), 15 * MINUTE_IN_SECONDS );
			}
			wp_safe_redirect( remove_query_arg( 'frankwall_totp_widget_err', admin_url( 'index.php' ) ) );
			exit;
		}

		wp_safe_redirect( add_query_arg( 'frankwall_totp_widget_err', '1', admin_url( 'index.php' ) ) );
		exit;
	}

	public function render_totp_profile_section( WP_User $user ): void {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}

		$enabled = (int) get_user_meta( $user->ID, '_frankwall_totp_enabled', true );
		?>
		<h2><?php esc_html_e( 'FrankWall — Two-Factor Authentication (TOTP)', 'frankwall' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th><?php esc_html_e( '2FA Status', 'frankwall' ); ?></th>
				<td>
					<?php if ( $enabled === 1 ) : ?>
						<span style="display:inline-block; background:#00a32a; color:#fff; padding:3px 10px; font-weight:600; border-radius:2px;"><?php esc_html_e( 'ACTIVE & PROTECTED', 'frankwall' ); ?></span>
						<p class="description" style="margin-top:8px;">
							<label><input type="checkbox" name="frankwall_totp_disable" value="1" /> <?php esc_html_e( 'Disable two-factor authentication and regenerate a new secret key on save.', 'frankwall' ); ?></label>
						</p>
					<?php else : ?>
						<span style="display:inline-block; background:#dba617; color:#1d2327; padding:3px 10px; font-weight:600; border-radius:2px;"><?php esc_html_e( 'INACTIVE', 'frankwall' ); ?></span>
						<p class="description" style="margin-top:6px;"><?php esc_html_e( 'Scan the QR code with your Authenticator app (or tap the QR / button below on mobile), then enter the 6-digit code to confirm.', 'frankwall' ); ?></p>
					<?php endif; ?>
				</td>
			</tr>
			<?php if ( $enabled !== 1 ) : ?>
			<tr>
				<th><?php esc_html_e( 'Authenticator Setup', 'frankwall' ); ?></th>
				<td>
					<?php $this->render_totp_setup_box( $user, false ); ?>
				</td>
			</tr>
			<?php endif; ?>
		</table>
		<?php
	}

	public function save_totp_profile( int $user_id ): void {
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! empty( $_POST['frankwall_totp_disable'] ) ) {
			delete_user_meta( $user_id, '_frankwall_totp_enabled' );
			delete_user_meta( $user_id, '_frankwall_totp_last_slice' );
			update_user_meta( $user_id, '_frankwall_totp_secret', $this->generate_totp_secret( 20 ) );
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! empty( $_POST['frankwall_totp_verify_code'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing
			$code   = sanitize_text_field( wp_unslash( $_POST['frankwall_totp_verify_code'] ) );
			$secret = (string) get_user_meta( $user_id, '_frankwall_totp_secret', true );
			if ( ! empty( $secret ) && $this->verify_totp_code( $secret, $code, $user_id, 1 ) ) {
				update_user_meta( $user_id, '_frankwall_totp_enabled', 1 );
			} else {
				add_action(
					'user_profile_update_errors',
					function ( $errors ): void {
						$errors->add( 'frankwall_totp_err', '<strong>FrankWall 2FA:</strong> ' . esc_html__( 'Invalid TOTP verification code. Please check your device clock and try again.', 'frankwall' ) );
					}
				);
			}
		}
	}

	public function show_admin_totp_enforcement_notice(): void {
		if ( ! $this->needs_admin_totp_onboarding() ) {
			return;
		}
		$profile_url = admin_url( 'profile.php#frankwall-totp-qr' );
		echo '<div class="notice notice-error"><p><strong>FrankWall Security Alert:</strong> ' . esc_html__( 'Two-factor authentication is mandatory for administrators.', 'frankwall' ) . ' <a href="' . esc_url( $profile_url ) . '">' . esc_html__( 'Configure it now in your profile', 'frankwall' ) . '</a>.</p></div>';
	}
}