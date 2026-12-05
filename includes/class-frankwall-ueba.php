<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_UEBA {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private FrankWall_Telemetry $telemetry;
	private FrankWall_Perimeter $perimeter;
	private string $suspects_option = 'frankwall_suspects';
	private array $pending_login_baselines = [];

	public function __construct( FrankWall_Config $config, FrankWall_Geo $geo, FrankWall_Telemetry $telemetry, FrankWall_Perimeter $perimeter ) {
		$this->config    = $config;
		$this->geo       = $geo;
		$this->telemetry = $telemetry;
		$this->perimeter = $perimeter;
	}

	public function register_hooks(): void {
		if ( $this->config->is_enabled( 'enable_ueba' ) ) {
			add_action( 'login_enqueue_scripts', [ $this, 'enqueue_login_sensor_assets' ] );
			add_action( 'login_form', [ $this, 'render_login_telemetry_sensors' ] );
			add_filter( 'authenticate', [ $this, 'evaluate_login_risk' ], 35, 3 );
			add_action( 'wp_login', [ $this, 'commit_verified_login_baseline' ], 15, 2 );
			add_action( 'set_logged_in_cookie', [ $this, 'bind_session_on_cookie_set' ], 10, 6 );
			add_action( 'clear_auth_cookie', [ $this, 'clear_session_canary_cookie' ] );
			add_action( 'init', [ $this, 'verify_active_session_integrity' ], 4 );
			add_filter( 'rest_authentication_errors', [ $this, 'verify_rest_session_integrity' ], 99 );
			add_action( 'admin_init', [ $this, 'evaluate_active_session_behavior' ], 20 );
		}
	}

	public function enqueue_login_sensor_assets(): void {
		wp_enqueue_script(
			'frankwall-login-sensors',
			plugins_url( 'assets/js/frankwall-login-sensors.js', FRANKWALL_PLUGIN_FILE ),
			[],
			FRANKWALL_VERSION,
			true
		);
	}

	private function get_canary_cookie_name(): string {
		return is_ssl() ? '__Host-frankwall_bind' : 'frankwall_bind';
	}

	private function get_client_hints_signature(): string {
		$platform = isset( $_SERVER['HTTP_SEC_CH_UA_PLATFORM'] ) ? trim( sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA_PLATFORM'] ) ), '"' ) : '';
		$mobile   = isset( $_SERVER['HTTP_SEC_CH_UA_MOBILE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA_MOBILE'] ) ) : '';
		if ( $platform === '' && $mobile === '' ) {
			return '';
		}
		return $platform . '|' . $mobile;
	}

	private function get_ip_subnet( string $ip ): string {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$parts = explode( '.', $ip );
			return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0/24';
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$bin = @inet_pton( $ip );
			if ( $bin !== false && strlen( $bin ) === 16 ) {
				return bin2hex( substr( $bin, 0, 6 ) ) . '::/48';
			}
		}
		return '';
	}

	private function compute_canary_hmac( int $user_id, string $bind_id, string $ch_sig ): string {
		return hash_hmac( 'sha256', $user_id . '|' . $bind_id . '|' . $ch_sig, wp_salt( 'auth' ) );
	}

	public function clear_session_canary_cookie(): void {
		$cookie_name = $this->get_canary_cookie_name();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$raw_cookie = isset( $_COOKIE[ $cookie_name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $cookie_name ] ) ) : '';
		$user_id    = get_current_user_id();
		if ( $user_id > 0 && strpos( $raw_cookie, '.' ) !== false ) {
			$bind_id = explode( '.', $raw_cookie, 2 )[0];
			if ( preg_match( '/^[a-f0-9]{32}$/', $bind_id ) ) {
				delete_transient( 'frankwall_sess_bind_' . $user_id . '_' . $bind_id );
			}
		}

		if ( headers_sent() ) {
			return;
		}
		setcookie(
			$cookie_name,
			'',
			[
				'expires'  => time() - YEAR_IN_SECONDS,
				'path'     => '/',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Strict',
			]
		);
	}

	public function bind_session_on_cookie_set( string $logged_in_cookie, int $expire, int $expiration, int $user_id, string $scheme, string $token ): void {
		if ( $user_id <= 0 ) {
			return;
		}

		$ip       = $this->geo->get_client_ip();
		$geo_info = $this->geo->resolve_ip( $ip );
		$raw_ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$ua_sig   = $this->parse_ua_signature( $raw_ua );
		$ch_sig   = $this->get_client_hints_signature();
		$subnet   = $this->get_ip_subnet( $ip );
		$bind_id  = bin2hex( random_bytes( 16 ) );

		$canary_issued = false;
		if ( ! headers_sent() ) {
			$cookie_name = $this->get_canary_cookie_name();
			$canary_sig  = $this->compute_canary_hmac( $user_id, $bind_id, $ch_sig );
			setcookie(
				$cookie_name,
				$bind_id . '.' . $canary_sig,
				[
					'expires'  => $expire,
					'path'     => '/',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Strict',
				]
			);
			$canary_issued = true;
		}

		if ( ! $canary_issued ) {
			return;
		}

		$ttl     = max( DAY_IN_SECONDS, $expiration - time() );
		$binding = [
			'country'       => (string) ( $geo_info['country'] ?? 'UNKNOWN' ),
			'asn'           => (string) ( $geo_info['asn'] ?? '' ),
			'ua_sig'        => $ua_sig,
			'ch_sig'        => $ch_sig,
			'subnet'        => $subnet,
			'ip'            => $ip,
			'canary_issued' => true,
			'bound'         => time(),
		];

		set_transient( 'frankwall_sess_bind_' . $user_id . '_' . $bind_id, $binding, $ttl );
	}

	private function validate_current_session_binding(): ?array {
		if ( ! is_user_logged_in() || wp_doing_cron() ) {
			return null;
		}

		$user_id = get_current_user_id();
		if ( $user_id <= 0 ) {
			return null;
		}

		$ip = $this->geo->get_client_ip();
		if ( $this->config->is_whitelisted_ip( $ip ) ) {
			return null;
		}

		$cookie_name = $this->get_canary_cookie_name();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$cookie_val = isset( $_COOKIE[ $cookie_name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $cookie_name ] ) ) : '';
		if ( $cookie_val === '' || strpos( $cookie_val, '.' ) === false ) {
			return null;
		}

		list( $bind_id, $provided_sig ) = explode( '.', $cookie_val, 2 );
		if ( ! preg_match( '/^[a-f0-9]{32}$/', $bind_id ) ) {
			return [
				'bind_key' => '',
				'user_id'  => $user_id,
				'ip'       => $ip,
				'reasons'  => [ __( 'Malformed SameSite=Strict session canary', 'frankwall' ) => 1.60 ],
			];
		}

		$bind_key = 'frankwall_sess_bind_' . $user_id . '_' . $bind_id;
		$binding  = get_transient( $bind_key );
		if ( ! is_array( $binding ) ) {
			return null;
		}

		$reasons = [];
		$ch_sig  = $this->get_client_hints_signature();

		// 1. Cryptographic SameSite=Strict Canary Cookie check.
		$expected = $this->compute_canary_hmac( $user_id, $bind_id, (string) ( $binding['ch_sig'] ?? '' ) );
		if ( ! hash_equals( $expected, $provided_sig ) ) {
			$reasons[ __( 'Missing or forged SameSite=Strict session canary', 'frankwall' ) ] = 1.60;
		}

		if ( ! $this->geo->is_private_ip( $ip ) ) {
			$raw_ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
			$ua_sig   = $this->parse_ua_signature( $raw_ua );
			$geo_info = $this->geo->resolve_ip( $ip );

			// 2. Client Hints platform/mobile mismatch.
			if ( ( $binding['ch_sig'] ?? '' ) !== '' && $ch_sig !== '' && $binding['ch_sig'] !== $ch_sig ) {
				$reasons[ __( 'Mid-session Client Hints platform shift', 'frankwall' ) ] = 1.35;
			}

			// 3. Browser/OS signature shift.
			if ( ( $binding['ua_sig'] ?? '' ) !== '' && $binding['ua_sig'] !== $ua_sig ) {
				$reasons[ __( 'Mid-session Browser/OS hijack', 'frankwall' ) ] = 1.25;
			}

			// 4. Simultaneous Country + ISP/ASN shift.
			$country_changed = ( ( $binding['country'] ?? 'UNKNOWN' ) !== 'UNKNOWN' && ( $geo_info['country'] ?? 'UNKNOWN' ) !== 'UNKNOWN' && $binding['country'] !== $geo_info['country'] );
			$asn_changed     = ( ( $binding['asn'] ?? '' ) !== '' && ( $geo_info['asn'] ?? '' ) !== '' && $binding['asn'] !== $geo_info['asn'] );
			if ( $country_changed && $asn_changed ) {
				$reasons[ __( 'Mid-session Country shift', 'frankwall' ) ] = 1.35;
				$reasons[ __( 'Mid-session ISP/ASN shift', 'frankwall' ) ] = 0.85;
			}

			// 5. Optional Strict Subnet Lock (/24 IPv4 / /48 IPv6).
			if ( $this->config->is_enabled( 'strict_session_subnet' ) ) {
				$curr_subnet = $this->get_ip_subnet( $ip );
				if ( ( $binding['subnet'] ?? '' ) !== '' && $curr_subnet !== '' && $binding['subnet'] !== $curr_subnet ) {
					$reasons[ __( 'Strict Subnet Lock violation (/24 or /48 shift)', 'frankwall' ) ] = 1.40;
				}
			}
		}

		if ( empty( $reasons ) ) {
			return null;
		}

		return [
			'bind_key' => $bind_key,
			'user_id'  => $user_id,
			'ip'       => $ip,
			'reasons'  => $reasons,
		];
	}

	private function terminate_hijacked_session( array $violation, bool $redirect_to_login = true ): void {
		$user     = get_userdata( (int) $violation['user_id'] );
		$login    = $user ? $user->user_login : 'unknown';
		$ip       = (string) $violation['ip'];
		$geo_info = $this->geo->resolve_ip( $ip );
		$raw_ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$ua_sig   = $this->parse_ua_signature( $raw_ua );

		$this->record_suspect(
			[
				'id'         => uniqid( 'hijack_', true ),
				'user_id'    => (int) $violation['user_id'],
				'user_login' => $login,
				'ip'         => $ip,
				'country'    => $geo_info['country'],
				'city'       => $geo_info['city'],
				'isp'        => $geo_info['isp'] ?? '',
				'ua_sig'     => $ua_sig,
				'screen'     => __( 'Active session', 'frankwall' ),
				'tz_info'    => '-',
				'dist_km'    => 0,
				'speed_kmh'  => 0,
				'fill_ms'    => 0,
				'score'      => 0.96,
				'score_pct'  => 96,
				'reasons'    => $violation['reasons'],
				'features'   => [ 0, 0, 0, 0, 0, 1.0, 1.0, 1.0, 0, 0, 0, 0, 0, 1.0, 0 ],
				'status'     => 'blocked',
				'trained'    => false,
				'time'       => time(),
			]
		);

		$this->telemetry->record_event( 'ueba_block', sprintf( 'Cookie/session hijack terminated for %s (%s)', $login, $ip ) );
		$this->telemetry->send_alert(
			'ueba_block',
			__( 'Session Hijacking Terminated', 'frankwall' ),
			sprintf( 'Active session for "%s" failed cryptographic/fingerprint binding (%s). Session destroyed.', $login, $ip )
		);

		if ( ! empty( $violation['bind_key'] ) ) {
			delete_transient( (string) $violation['bind_key'] );
		}
		wp_destroy_current_session();
		wp_clear_auth_cookie();
		$this->clear_session_canary_cookie();

		if ( $redirect_to_login && ! wp_doing_ajax() ) {
			wp_safe_redirect( add_query_arg( 'frankwall_idle', '1', wp_login_url() ) );
			exit;
		}
	}

	public function verify_active_session_integrity(): void {
		$violation = $this->validate_current_session_binding();
		if ( $violation !== null ) {
			$this->terminate_hijacked_session( $violation, true );
			if ( wp_doing_ajax() ) {
				wp_send_json_error( __( 'Session fingerprint mismatch.', 'frankwall' ), 403 );
			}
		}
	}

	public function verify_rest_session_integrity( $result ) {
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$violation = $this->validate_current_session_binding();
		if ( $violation !== null ) {
			$this->terminate_hijacked_session( $violation, false );
			return new WP_Error(
				'frankwall_session_hijack',
				__( 'Session fingerprint mismatch. Please log in again.', 'frankwall' ),
				[ 'status' => 403 ]
			);
		}
		return $result;
	}

	public function get_suspects(): array {
		$list = get_option( $this->suspects_option, [] );
		if ( ! is_array( $list ) ) {
			return [];
		}

		$cutoff  = time() - ( 14 * DAY_IN_SECONDS );
		$cleaned = [];
		$dirty   = false;

		foreach ( $list as $item ) {
			if ( ! is_array( $item ) || ! empty( $item['trained'] ) || (int) ( $item['time'] ?? 0 ) < $cutoff ) {
				$dirty = true;
				continue;
			}
			$cleaned[] = $item;
		}

		if ( count( $cleaned ) > 30 ) {
			$cleaned = array_slice( $cleaned, 0, 30 );
			$dirty   = true;
		}

		if ( $dirty ) {
			update_option( $this->suspects_option, $cleaned, false );
		}

		return $cleaned;
	}

	public function clear_suspects_queue(): void {
		update_option( $this->suspects_option, [], false );
	}

	private function get_prior_weights(): array {
		return [
			0.30, // 0: Unusual day of week.
			0.40, // 1: Unusual hour of day.
			0.90, // 2: Recent failed logins.
			0.65, // 3: Large geographic distance.
			1.40, // 4: Travel speed (Impossible Travel).
			0.75, // 5: ISP / ASN change.
			0.25, // 6: New IP address.
			0.75, // 7: Browser / OS change.
			0.50, // 8: Unseen screen resolution.
			1.10, // 9: Timezone mismatch (Browser vs GeoIP).
			0.85, // 10: Bot-like navigation speed.
			0.70, // 11: Direct access to sensitive page.
			0.80, // 12: Anomalous form completion time.
			1.35, // 13: Cross-feature synergy: Multi-signal device & network identity shift.
			1.15, // 14: Cross-feature synergy: Credential stuffing + automated submission.
		];
	}

	private function normalize_weighted_map( $raw ): array {
		if ( ! is_array( $raw ) ) {
			return [];
		}
		$map = [];
		foreach ( $raw as $k => $v ) {
			if ( is_int( $k ) && is_string( $v ) && $v !== '' ) {
				$map[ $v ] = 1.0;
			} elseif ( is_string( $k ) && $k !== '' && is_numeric( $v ) ) {
				$map[ $k ] = (float) $v;
			}
		}
		return $map;
	}

	private function decay_and_reinforce_map( array $map, string $key, float $decay = 0.92, int $max_items = 8 ): array {
		foreach ( $map as $k => $score ) {
			$new_score = round( (float) $score * $decay, 4 );
			if ( $new_score < 0.15 ) {
				unset( $map[ $k ] );
			} else {
				$map[ $k ] = $new_score;
			}
		}
		if ( $key !== '' ) {
			$map[ $key ] = round( ( $map[ $key ] ?? 0.0 ) + 1.0, 4 );
		}
		arsort( $map );
		return array_slice( $map, 0, $max_items, true );
	}

	public function get_user_model( int $user_id ): array {
		$prior = $this->get_prior_weights();
		$saved = get_user_meta( $user_id, '_frankwall_perceptron', true );

		if ( ! is_array( $saved ) || empty( $saved['weights'] ) || ! is_array( $saved['weights'] ) ) {
			return [
				'weights'  => $prior,
				'bias'     => -2.35,
				'samples'  => 0,
				'baseline' => [
					'days'        => [],
					'hour_sin'    => null,
					'hour_cos'    => null,
					'last_lat'    => null,
					'last_lon'    => null,
					'last_ts'     => 0,
					'asns'        => [],
					'last_isp'    => '',
					'ua_sigs'     => [],
					'screens'     => [],
					'avg_fill_ms' => 4500,
				],
			];
		}

		$weights = array_values( array_map( 'floatval', $saved['weights'] ) );
		while ( count( $weights ) < 15 ) {
			$idx       = count( $weights );
			$weights[] = $prior[ $idx ] ?? 0.5;
		}
		$saved['weights'] = array_slice( $weights, 0, 15 );

		$base                = is_array( $saved['baseline'] ?? null ) ? $saved['baseline'] : [];
		$base['asns']        = $this->normalize_weighted_map( $base['asns'] ?? [] );
		$base['ua_sigs']     = $this->normalize_weighted_map( $base['ua_sigs'] ?? [] );
		$base['screens']     = $this->normalize_weighted_map( $base['screens'] ?? [] );
		$base['days']        = is_array( $base['days'] ?? null ) ? $base['days'] : [];
		$base['hour_sin']    = $base['hour_sin'] ?? null;
		$base['hour_cos']    = $base['hour_cos'] ?? null;
		$base['last_lat']    = $base['last_lat'] ?? null;
		$base['last_lon']    = $base['last_lon'] ?? null;
		$base['last_ts']     = (int) ( $base['last_ts'] ?? 0 );
		$base['last_isp']    = (string) ( $base['last_isp'] ?? '' );
		$base['avg_fill_ms'] = (int) ( $base['avg_fill_ms'] ?? 4500 );
		$saved['baseline']   = $base;

		return $saved;
	}

	public function reset_user_model( int $user_id ): void {
		if ( $user_id > 0 ) {
			delete_user_meta( $user_id, '_frankwall_perceptron' );
		}
	}

	private function compute_perceptron_score( array $model, array $features ): float {
		$z = (float) ( $model['bias'] ?? -2.35 );
		foreach ( $features as $i => $x ) {
			$w  = (float) ( $model['weights'][ $i ] ?? 0.0 );
			$z += $w * (float) $x;
		}
		$z = max( -20.0, min( 20.0, $z ) );
		return 1.0 / ( 1.0 + exp( -$z ) );
	}

	public function train_sgd( int $user_id, array $features, float $target_y, float $lr = 0.20 ): array {
		$model   = $this->get_user_model( $user_id );
		$prior   = $this->get_prior_weights();
		$y_hat   = $this->compute_perceptron_score( $model, $features );
		$error   = $target_y - $y_hat;
		$l2_pull = 0.015;

		for ( $i = 0; $i < 15; $i++ ) {
			$x_i                    = (float) ( $features[ $i ] ?? 0.0 );
			$w_curr                 = (float) $model['weights'][ $i ];
			$w_prior                = (float) $prior[ $i ];
			$w_next                 = $w_curr - ( $l2_pull * ( $w_curr - $w_prior ) ) + ( $lr * $error * $x_i );
			$model['weights'][ $i ] = round( max( -2.0, min( 3.5, $w_next ) ), 4 );
		}
		$model['bias']    = round( max( -5.0, min( 1.0, (float) $model['bias'] + $lr * $error ) ), 4 );
		$model['samples'] = (int) $model['samples'] + 1;

		update_user_meta( $user_id, '_frankwall_perceptron', $model );
		return $model;
	}

	public function train_suspect_by_id( string $suspect_id, bool $is_intruder ): void {
		$label     = $is_intruder ? 1.0 : 0.0;
		$list      = $this->get_suspects();
		$remaining = [];

		foreach ( $list as $item ) {
			if ( ( $item['id'] ?? '' ) === $suspect_id ) {
				$uid      = (int) ( $item['user_id'] ?? 0 );
				$features = is_array( $item['features'] ?? null ) ? $item['features'] : [];
				if ( $uid > 0 && count( $features ) >= 13 ) {
					while ( count( $features ) < 15 ) {
						$features[] = 0.0;
					}
					$this->train_sgd( $uid, array_slice( $features, 0, 15 ), $label, 0.25 );
				}

				if ( $is_intruder && ! empty( $item['ip'] ) ) {
					$this->perimeter->ban_ip_immediately( (string) $item['ip'], 'Confirmed UEBA Intruder', 'UEBA Ban', DAY_IN_SECONDS );
				}
				continue;
			}
			$remaining[] = $item;
		}

		update_option( $this->suspects_option, $remaining, false );
	}

	private function parse_ua_signature( string $ua ): string {
		$browser = 'Other';
		if ( stripos( $ua, 'Edg/' ) !== false ) {
			$browser = 'Edge';
		} elseif ( stripos( $ua, 'Firefox/' ) !== false ) {
			$browser = 'Firefox';
		} elseif ( stripos( $ua, 'Chrome/' ) !== false ) {
			$browser = 'Chrome';
		} elseif ( stripos( $ua, 'Safari/' ) !== false ) {
			$browser = 'Safari';
		}

		$os = 'Other';
		if ( stripos( $ua, 'Windows' ) !== false ) {
			$os = 'Windows';
		} elseif ( stripos( $ua, 'Android' ) !== false ) {
			$os = 'Android';
		} elseif ( stripos( $ua, 'iPhone' ) !== false || stripos( $ua, 'iPad' ) !== false ) {
			$os = 'iOS';
		} elseif ( stripos( $ua, 'Mac OS X' ) !== false ) {
			$os = 'macOS';
		} elseif ( stripos( $ua, 'Linux' ) !== false ) {
			$os = 'Linux';
		}

		return $browser . ' / ' . $os;
	}

	private function get_feature_labels(): array {
		return [
			__( 'Unusual day of week', 'frankwall' ),
			__( 'Unusual hour of day', 'frankwall' ),
			__( 'Recent failed logins', 'frankwall' ),
			__( 'Large geographic distance', 'frankwall' ),
			__( 'Travel speed (Impossible Travel)', 'frankwall' ),
			__( 'ISP / ASN change', 'frankwall' ),
			__( 'New IP address', 'frankwall' ),
			__( 'Browser / OS change', 'frankwall' ),
			__( 'Unseen screen resolution', 'frankwall' ),
			__( 'Timezone mismatch (Browser vs GeoIP)', 'frankwall' ),
			__( 'Bot-like navigation speed', 'frankwall' ),
			__( 'Direct access to sensitive page', 'frankwall' ),
			__( 'Anomalous form completion time', 'frankwall' ),
			__( 'Multi-signal device & network shift', 'frankwall' ),
			__( 'Automated credential stuffing pattern', 'frankwall' ),
		];
	}

	public function render_login_telemetry_sensors(): void {
		$render_ts = (int) round( microtime( true ) * 1000 );
		wp_nonce_field( 'frankwall_login_sensors', 'frankwall_login_sensors_nonce', false );
		?>
		<input type="hidden" name="frankwall_screen_res" id="frankwall_screen_res" value="" />
		<input type="hidden" name="frankwall_tz_name" id="frankwall_tz_name" value="" />
		<input type="hidden" name="frankwall_render_ts" value="<?php echo esc_attr( (string) $render_ts ); ?>" />
		<input type="hidden" name="frankwall_fill_ms" id="frankwall_fill_ms" value="0" />
		<?php
	}

	public function evaluate_login_risk( $user, string $username, string $password ) {
		if ( ! ( $user instanceof WP_User ) ) {
			return $user;
		}

		$ip       = $this->geo->get_client_ip();
		$model    = $this->get_user_model( $user->ID );
		$base     = $model['baseline'];
		$now      = time();
		$geo_info = $this->geo->resolve_ip( $ip );

		$has_valid_sensor_nonce = isset( $_POST['frankwall_login_sensors_nonce'] )
			&& wp_verify_nonce(
				sanitize_text_field( wp_unslash( $_POST['frankwall_login_sensors_nonce'] ) ),
				'frankwall_login_sensors'
			);

		$dow   = (int) gmdate( 'N', $now );
		$f_day = 0.0;
		if ( ! empty( $base['days'] ) ) {
			$freq  = (int) ( $base['days'][ $dow ] ?? 0 );
			$total = max( 1, array_sum( $base['days'] ) );
			$f_day = 1.0 - min( 1.0, ( $freq / $total ) * 3.5 );
		}

		$hour_float = (int) gmdate( 'G', $now ) + ( (int) gmdate( 'i', $now ) / 60.0 );
		$angle      = 2.0 * M_PI * ( $hour_float / 24.0 );
		$h_sin      = sin( $angle );
		$h_cos      = cos( $angle );
		$f_hour     = 0.0;
		if ( $base['hour_sin'] !== null && $base['hour_cos'] !== null ) {
			$dist_circ = sqrt( pow( $h_sin - (float) $base['hour_sin'], 2 ) + pow( $h_cos - (float) $base['hour_cos'], 2 ) ) / 2.0;
			$f_hour    = min( 1.0, $dist_circ );
		}

		$ip_fail  = get_transient( $this->perimeter->get_lockout_key( 'ip_' . $ip ) );
		$usr_fail = get_transient( $this->perimeter->get_lockout_key( 'usr_' . $user->user_login ) );
		$fails    = max(
			is_array( $ip_fail ) ? (int) ( $ip_fail['attempts'] ?? 0 ) : 0,
			is_array( $usr_fail ) ? (int) ( $usr_fail['attempts'] ?? 0 ) : 0
		);
		$f_fails  = min( 1.0, $fails / 4.0 );

		$f_dist  = 0.0;
		$f_speed = 0.0;
		$dist_km = 0.0;
		$kmh     = 0.0;

		if ( is_numeric( $geo_info['lat'] ) && is_numeric( $geo_info['lon'] ) && is_numeric( $base['last_lat'] ) && is_numeric( $base['last_lon'] ) ) {
			$dist_km = $this->geo->distance_haversine_km( (float) $base['last_lat'], (float) $base['last_lon'], (float) $geo_info['lat'], (float) $geo_info['lon'] );
			$f_dist  = min( 1.0, $dist_km / 1000.0 );

			$dt_hours = max( 0.05, ( $now - (int) ( $base['last_ts'] ?? $now ) ) / 3600.0 );
			$kmh      = $dist_km / $dt_hours;
			if ( $dist_km > 80.0 && $kmh > 250.0 ) {
				$f_speed = min( 1.0, ( $kmh - 250.0 ) / 650.0 );
			}
		}

		$asn   = (string) ( $geo_info['asn'] ?? '' );
		$isp   = (string) ( $geo_info['isp'] ?? '' );
		$f_asn = 0.0;
		if ( $asn !== '' && ! empty( $base['asns'] ) ) {
			$f_asn = isset( $base['asns'][ $asn ] ) ? 0.0 : 1.0;
		}

		$known_ips = get_user_meta( $user->ID, '_frankwall_known_ips', true );
		$f_new_ip  = ( is_array( $known_ips ) && ! empty( $known_ips ) && ! in_array( $ip, $known_ips, true ) && ! $this->geo->is_private_ip( $ip ) ) ? 1.0 : 0.0;

		$raw_ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$ua_sig = $this->parse_ua_signature( $raw_ua );
		$f_ua   = ( ! empty( $base['ua_sigs'] ) && ! isset( $base['ua_sigs'][ $ua_sig ] ) ) ? 1.0 : 0.0;

		$screen   = ( $has_valid_sensor_nonce && isset( $_POST['frankwall_screen_res'] ) )
			? sanitize_text_field( wp_unslash( $_POST['frankwall_screen_res'] ) )
			: '';
		$f_screen = 0.0;
		if ( $screen === '' ) {
			$f_screen = 0.6;
		} elseif ( ! empty( $base['screens'] ) && ! isset( $base['screens'][ $screen ] ) ) {
			$f_screen = 1.0;
		}

		$browser_tz = ( $has_valid_sensor_nonce && isset( $_POST['frankwall_tz_name'] ) )
			? sanitize_text_field( wp_unslash( $_POST['frankwall_tz_name'] ) )
			: '';
		$geo_tz     = (string) ( $geo_info['timezone'] ?? '' );
		$f_tz       = 0.0;
		if ( $browser_tz !== '' && $geo_tz !== '' && $browser_tz !== $geo_tz ) {
			$b_area = explode( '/', $browser_tz )[0] ?? '';
			$g_area = explode( '/', $geo_tz )[0] ?? '';
			$f_tz   = ( $b_area !== $g_area ) ? 1.0 : 0.5;
		}

		$nav_key  = 'frankwall_nav_' . md5( $ip );
		$last_req = (float) get_transient( $nav_key );
		$now_f    = microtime( true );
		$f_nav    = 0.0;
		if ( $last_req > 0 && ( $now_f - $last_req ) < 0.8 ) {
			$f_nav = 1.0;
		}
		set_transient( $nav_key, $now_f, 10 * MINUTE_IN_SECONDS );

		$referer  = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		$f_direct = ( $referer === '' || strpos( $referer, (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) === false ) ? 1.0 : 0.0;

		$fill_ms   = ( $has_valid_sensor_nonce && isset( $_POST['frankwall_fill_ms'] ) )
			? absint( wp_unslash( $_POST['frankwall_fill_ms'] ) )
			: 0;
		$render_ts = ( $has_valid_sensor_nonce && isset( $_POST['frankwall_render_ts'] ) )
			? absint( wp_unslash( $_POST['frankwall_render_ts'] ) )
			: 0;
		$total_ms  = $render_ts > 0 ? ( (int) round( $now_f * 1000 ) - $render_ts ) : $fill_ms;
		$f_fill    = 0.0;
		if ( $fill_ms > 0 && $fill_ms < 350 ) {
			$f_fill = 1.0;
		} elseif ( $total_ms > 0 && $total_ms < 900 ) {
			$f_fill = 0.85;
		} elseif ( $fill_ms > 45000 ) {
			$f_fill = 0.5;
		}

		$f_synergy_identity = ( $f_new_ip > 0.5 && $f_ua > 0.5 && ( $f_screen > 0.5 || $f_tz > 0.4 || $f_asn > 0.5 ) ) ? 1.0 : 0.0;
		$f_synergy_stuffing = ( $f_fails > 0.25 && ( $f_fill > 0.5 || $f_direct > 0.5 ) ) ? 1.0 : 0.0;

		$features = [
			round( $f_day, 3 ),
			round( $f_hour, 3 ),
			round( $f_fails, 3 ),
			round( $f_dist, 3 ),
			round( $f_speed, 3 ),
			round( $f_asn, 3 ),
			round( $f_new_ip, 3 ),
			round( $f_ua, 3 ),
			round( $f_screen, 3 ),
			round( $f_tz, 3 ),
			round( $f_nav, 3 ),
			round( $f_direct, 3 ),
			round( $f_fill, 3 ),
			$f_synergy_identity,
			$f_synergy_stuffing,
		];

		$score       = $this->compute_perceptron_score( $model, $features );
		$score_pct   = (int) round( $score * 100 );
		$block_limit = max( 50, min( 99, (int) $this->config->get( 'ueba_block_threshold', 80 ) ) );

		$labels        = $this->get_feature_labels();
		$contributions = [];
		foreach ( $features as $idx => $val ) {
			$c = $val * (float) $model['weights'][ $idx ];
			if ( $c > 0.05 ) {
				$contributions[ $labels[ $idx ] ] = round( $c, 2 );
			}
		}
		arsort( $contributions );
		$top_reasons = array_slice( $contributions, 0, 3, true );

		$totp_enabled = ( (int) get_user_meta( $user->ID, '_frankwall_totp_enabled', true ) === 1 );

		if ( $score_pct >= 45 && ! $this->config->is_whitelisted_ip( $ip ) && ! $this->geo->is_private_ip( $ip ) ) {
			$will_block = ( $score_pct >= $block_limit && ! $totp_enabled );

			$this->record_suspect(
				[
					'id'         => uniqid( 'susp_', true ),
					'user_id'    => $user->ID,
					'user_login' => $user->user_login,
					'ip'         => $ip,
					'country'    => $geo_info['country'],
					'city'       => $geo_info['city'],
					'isp'        => $isp,
					'ua_sig'     => $ua_sig,
					'screen'     => $screen !== '' ? $screen : 'N/A',
					'tz_info'    => ( $browser_tz !== '' ? $browser_tz : '?' ) . ' vs ' . ( $geo_tz !== '' ? $geo_tz : '?' ),
					'dist_km'    => round( $dist_km, 1 ),
					'speed_kmh'  => round( $kmh, 0 ),
					'fill_ms'    => $fill_ms,
					'score'      => $score,
					'score_pct'  => $score_pct,
					'reasons'    => $top_reasons,
					'features'   => $features,
					'status'     => $will_block ? 'blocked' : 'flagged',
					'trained'    => false,
					'time'       => $now,
				]
			);

			if ( $will_block ) {
				$this->telemetry->record_event( 'ueba_block', sprintf( 'Risk %d%% on %s (%s)', $score_pct, $user->user_login, implode( ', ', array_keys( $top_reasons ) ) ) );
				$this->telemetry->send_alert(
					'ueba_block',
					sprintf(
						/* translators: %d: risk score percentage */
						__( 'Suspicious Login Blocked by Perceptron (%d%%)', 'frankwall' ),
						$score_pct
					),
					sprintf( 'Account "%s" blocked due to high behavioral risk. Factors: %s', $user->user_login, implode( ', ', array_keys( $top_reasons ) ) )
				);
				return new WP_Error(
					'frankwall_ueba_blocked',
					'<strong>FrankWall UEBA:</strong> ' . sprintf(
						/* translators: %d: risk score percentage */
						esc_html__( 'Login blocked due to behavioral anomaly (Risk index: %d%%).', 'frankwall' ),
						$score_pct
					)
				);
			}
		}

		// Defer behavioral baseline update until wp_login fires (after password AND TOTP 2FA verification succeed).
		if ( $score_pct < 45 || $totp_enabled ) {
			$this->pending_login_baselines[ $user->ID ] = [
				'score_pct'    => $score_pct,
				'totp_enabled' => $totp_enabled,
				'features'     => $features,
				'dow'          => $dow,
				'h_sin'        => $h_sin,
				'h_cos'        => $h_cos,
				'lat'          => $geo_info['lat'],
				'lon'          => $geo_info['lon'],
				'now'          => $now,
				'asn'          => $asn,
				'isp'          => $isp,
				'ua_sig'       => $ua_sig,
				'screen'       => $screen,
				'fill_ms'      => $fill_ms,
			];
		}

		return $user;
	}

	public function commit_verified_login_baseline( string $user_login, WP_User $user ): void {
		$ctx = $this->pending_login_baselines[ $user->ID ] ?? null;
		if ( ! is_array( $ctx ) ) {
			return;
		}
		unset( $this->pending_login_baselines[ $user->ID ] );

		$model = $this->get_user_model( $user->ID );
		$base  = $model['baseline'];

		if ( ! empty( $ctx['totp_enabled'] ) && (int) ( $ctx['score_pct'] ?? 0 ) >= 45 ) {
			$model = $this->train_sgd( $user->ID, (array) $ctx['features'], 0.0, 0.12 );
			$base  = $model['baseline'];
		}

		$dow                  = (int) $ctx['dow'];
		$h_sin                = (float) $ctx['h_sin'];
		$h_cos                = (float) $ctx['h_cos'];
		$base['days'][ $dow ] = (int) ( $base['days'][ $dow ] ?? 0 ) + 1;
		$base['hour_sin']     = $base['hour_sin'] === null ? $h_sin : round( 0.8 * (float) $base['hour_sin'] + 0.2 * $h_sin, 4 );
		$base['hour_cos']     = $base['hour_cos'] === null ? $h_cos : round( 0.8 * (float) $base['hour_cos'] + 0.2 * $h_cos, 4 );

		if ( is_numeric( $ctx['lat'] ) && is_numeric( $ctx['lon'] ) ) {
			$base['last_lat'] = (float) $ctx['lat'];
			$base['last_lon'] = (float) $ctx['lon'];
		}
		$base['last_ts'] = (int) $ctx['now'];

		$asn = (string) ( $ctx['asn'] ?? '' );
		$isp = (string) ( $ctx['isp'] ?? '' );
		if ( $asn !== '' ) {
			$base['asns'] = $this->decay_and_reinforce_map( $base['asns'], $asn, 0.92, 10 );
		}
		if ( $isp !== '' ) {
			$base['last_isp'] = $isp;
		}
		$base['ua_sigs'] = $this->decay_and_reinforce_map( $base['ua_sigs'], (string) $ctx['ua_sig'], 0.92, 6 );

		$screen = (string) ( $ctx['screen'] ?? '' );
		if ( $screen !== '' ) {
			$base['screens'] = $this->decay_and_reinforce_map( $base['screens'], $screen, 0.92, 6 );
		}

		$fill_ms = (int) ( $ctx['fill_ms'] ?? 0 );
		if ( $fill_ms > 350 && $fill_ms < 60000 ) {
			$base['avg_fill_ms'] = (int) round( 0.8 * (int) $base['avg_fill_ms'] + 0.2 * $fill_ms );
		}

		$model['baseline'] = $base;
		update_user_meta( $user->ID, '_frankwall_perceptron', $model );
	}

	public function evaluate_active_session_behavior(): void {
		if ( ! is_user_logged_in() || wp_doing_ajax() ) {
			return;
		}

		$user_id  = get_current_user_id();
		$ip       = $this->geo->get_client_ip();
		$raw_ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$ua_sig   = $this->parse_ua_signature( $raw_ua );
		$geo_info = $this->geo->resolve_ip( $ip );

		$now_f  = microtime( true );
		$last_f = (float) get_user_meta( $user_id, '_frankwall_last_admin_req', true );
		update_user_meta( $user_id, '_frankwall_last_admin_req', $now_f );

		global $pagenow;
		$sensitive_pages = [ 'plugins.php', 'plugin-install.php', 'user-new.php', 'options-general.php', 'export.php', 'theme-editor.php', 'plugin-editor.php' ];
		$referer         = isset( $_SERVER['HTTP_REFERER'] ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		$is_direct_sens  = ( in_array( $pagenow, $sensitive_pages, true ) && $referer === '' );
		$is_fast_scrape  = ( $last_f > 0 && ( $now_f - $last_f ) < 0.25 );

		if ( $is_direct_sens || $is_fast_scrape ) {
			$cd_key = 'frankwall_sess_anom_' . $user_id;
			if ( get_transient( $cd_key ) !== false ) {
				return;
			}
			set_transient( $cd_key, 1, 15 * MINUTE_IN_SECONDS );

			$user    = wp_get_current_user();
			$reasons = [];
			if ( $is_fast_scrape ) {
				$reasons[ __( 'Bot-like navigation speed', 'frankwall' ) ] = 0.50;
			}
			if ( $is_direct_sens ) {
				$reasons[ __( 'Direct access to', 'frankwall' ) . ' ' . $pagenow ] = 0.45;
			}

			$this->record_suspect(
				[
					'id'         => uniqid( 'sess_', true ),
					'user_id'    => $user_id,
					'user_login' => $user->user_login,
					'ip'         => $ip,
					'country'    => $geo_info['country'],
					'city'       => $geo_info['city'],
					'isp'        => $geo_info['isp'] ?? '',
					'ua_sig'     => $ua_sig,
					'screen'     => __( 'Active session', 'frankwall' ),
					'tz_info'    => '-',
					'dist_km'    => 0,
					'speed_kmh'  => 0,
					'fill_ms'    => 0,
					'score'      => 0.62,
					'score_pct'  => 62,
					'reasons'    => $reasons,
					'features'   => [ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, $is_fast_scrape ? 1.0 : 0.0, $is_direct_sens ? 1.0 : 0.0, 0, 0, 0 ],
					'status'     => 'session_anomaly',
					'trained'    => false,
					'time'       => time(),
				]
			);
		}
	}

	private function record_suspect( array $record ): void {
		$list = $this->get_suspects();
		array_unshift( $list, $record );
		if ( count( $list ) > 30 ) {
			$list = array_slice( $list, 0, 30 );
		}
		update_option( $this->suspects_option, $list, false );
	}
}