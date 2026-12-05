<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Config {

	private string $option_name = 'frankwall_settings';

	public function get_option_name(): string {
		return $this->option_name;
	}

	public function get_spider_trap_slug(): string {
		return 'trap-door-sys';
	}

	public static function get_threat_categories(): array {
		return [
			'decoy_trap'  => [
				'name'  => __( 'Spider Trap / Canary Decoy', 'frankwall' ),
				'short' => __( 'Spider Trap / Canary', 'frankwall' ),
				'hex'   => '#1d2327',
				'rgb'   => [ 28, 53, 45 ],
			],
			'rate_limit'  => [
				'name'  => __( 'Brute-Force / Rate Limit', 'frankwall' ),
				'short' => __( 'Brute-Force / Rate Limit', 'frankwall' ),
				'hex'   => '#d63638',
				'rgb'   => [ 200, 75, 49 ],
			],
			'ueba_block'  => [
				'name'  => __( 'UEBA Perceptron High Risk', 'frankwall' ),
				'short' => __( 'UEBA High Risk', 'frankwall' ),
				'hex'   => '#b32d2e',
				'rgb'   => [ 168, 46, 36 ],
			],
			'bad_ua'      => [
				'name'  => __( 'Scanner / Hostile User-Agent', 'frankwall' ),
				'short' => __( 'Scanner / User-Agent', 'frankwall' ),
				'hex'   => '#2271b1',
				'rgb'   => [ 34, 113, 177 ],
			],
			'bad_query'   => [
				'name'  => __( 'URL Probing / SQLi', 'frankwall' ),
				'short' => __( 'URL Probing / SQLi', 'frankwall' ),
				'hex'   => '#dba617',
				'rgb'   => [ 219, 166, 23 ],
			],
			'xmlrpc'      => [
				'name'  => __( 'XML-RPC Blocked', 'frankwall' ),
				'short' => __( 'XML-RPC', 'frankwall' ),
				'hex'   => '#8c564b',
				'rgb'   => [ 140, 86, 75 ],
			],
			'honeypot'    => [
				'name'  => __( 'Login Honeypot Bot', 'frankwall' ),
				'short' => __( 'Login Honeypot Bot', 'frankwall' ),
				'hex'   => '#e377c2',
				'rgb'   => [ 127, 162, 178 ],
			],
			'geoip'       => [
				'name'  => __( 'GeoIP Out-of-Perimeter', 'frankwall' ),
				'short' => __( 'GeoIP Out-of-Perimeter', 'frankwall' ),
				'hex'   => '#ff7f0e',
				'rgb'   => [ 230, 126, 34 ],
			],
			'user_enum'   => [
				'name'  => __( 'User Enumeration', 'frankwall' ),
				'short' => __( 'User Enumeration', 'frankwall' ),
				'hex'   => '#9467bd',
				'rgb'   => [ 148, 103, 189 ],
			],
			'totp_fail'   => [
				'name'  => __( '2FA / TOTP Rejected', 'frankwall' ),
				'short' => __( '2FA / TOTP Rejected', 'frankwall' ),
				'hex'   => '#17becf',
				'rgb'   => [ 23, 162, 184 ],
			],
			'http_method' => [
				'name'  => __( 'Anomalous HTTP Methods', 'frankwall' ),
				'short' => __( 'Anomalous HTTP Methods', 'frankwall' ),
				'hex'   => '#7f7f7f',
				'rgb'   => [ 108, 117, 125 ],
			],
			'double_ext'  => [
				'name'  => __( 'Double-Extension Upload', 'frankwall' ),
				'short' => __( 'Double-Extension Upload', 'frankwall' ),
				'hex'   => '#2ca02c',
				'rgb'   => [ 40, 167, 69 ],
			],
		];
	}

	public static function get_storage_schema(): array {
		return [
			'options'            => [
				'frankwall_settings',
				'frankwall_stats',
				'frankwall_daily_stats',
				'frankwall_geo_log',
				'frankwall_lockouts',
				'frankwall_suspects',
				'frankwall_fim_report',
				'frankwall_wpcontent_baseline',
			],
			'user_meta'          => [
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
			],
			'transient_prefixes' => [
				'frankwall_lock_',
				'frankwall_geo_',
				'frankwall_sess_bind_',
				'frankwall_sudo_',
				'frankwall_nav_',
				'frankwall_sess_anom_',
				'frankwall_alert_cd_',
			],
			'cron_hooks'         => [
				'frankwall_weekly_digest_event',
			],
		];
	}

	public function get_defaults(): array {
		return [
			'ban_action'            => 'loopback',
			'block_bad_methods'     => 1,
			'block_bad_ua'          => 1,
			'block_bad_queries'     => 1,
			'disable_xmlrpc'        => 1,
			'security_headers'      => 1,
			'hide_version'          => 1,
			'block_php_uploads'     => 1,
			'block_double_ext'      => 1,
			'disallow_file_edit'    => 1,
			'disable_comments'      => 0,
			'block_user_enum'       => 1,
			'protect_default_role'  => 1,
			'generic_login_errors'  => 1,
			'enable_honeypot'       => 1,
			'rename_login'          => 0,
			'login_slug'            => 'safe-harbor',
			'enable_rate_limit'     => 1,
			'max_login_attempts'    => 5,
			'lockout_duration'      => 15,
			'whitelist_ips'         => '',
			'enable_external_geoip' => 0,
			'enable_geoip'          => 0,
			'allowed_countries'     => 'IT',
			'enable_totp'           => 1,
			'enforce_admin_totp'    => 0,
			'enable_sudo_mode'      => 1,
			'enable_idle_timeout'   => 1,
			'idle_timeout_minutes'  => 60,
			'strict_session_subnet' => 0,
			'enable_email_alerts'   => 1,
			'enable_weekly_digest'  => 1,
			'alert_email'           => get_option( 'admin_email', '' ),
			'enable_camouflage'     => 0,
			'hide_wp_footprints'    => 1,
			'enable_fake_stack'     => 0,
			'enable_canary_paths'   => 1,
			'enable_spider_trap'    => 1,
			'enable_ueba'           => 1,
			'ueba_block_threshold'  => 80,
		];
	}

	public function get_all(): array {
		$saved = get_option( $this->option_name, [] );
		if ( ! is_array( $saved ) ) {
			$saved = [];
		}
		return wp_parse_args( $saved, $this->get_defaults() );
	}

	public function get( string $key, $default = null ) {
		$all = $this->get_all();
		return $all[ $key ] ?? $default;
	}

	public function is_enabled( string $key ): bool {
		return (int) $this->get( $key, 0 ) === 1;
	}

	public function get_tab_checkbox_keys( string $tab ): array {
		$map = [
			'perimeter' => [
				'enable_camouflage',
				'hide_wp_footprints',
				'enable_fake_stack',
				'enable_canary_paths',
				'enable_spider_trap',
				'block_bad_methods',
				'block_bad_ua',
				'block_bad_queries',
				'disable_xmlrpc',
				'security_headers',
			],
			'surface'   => [
				'hide_version',
				'block_php_uploads',
				'block_double_ext',
				'disallow_file_edit',
				'disable_comments',
				'block_user_enum',
				'protect_default_role',
			],
			'auth'      => [
				'enable_totp',
				'enforce_admin_totp',
				'enable_sudo_mode',
				'enable_ueba',
				'strict_session_subnet',
				'generic_login_errors',
				'enable_honeypot',
				'rename_login',
				'enable_idle_timeout',
				'enable_rate_limit',
			],
			'alerts'    => [
				'enable_external_geoip',
				'enable_geoip',
				'enable_email_alerts',
				'enable_weekly_digest',
			],
		];

		return $map[ $tab ] ?? array_merge( $map['perimeter'], $map['surface'], $map['auth'], $map['alerts'] );
	}

	public function sanitize( $input, FrankWall_Geo $geo, ?callable $post_save_callback = null ): array {
		$defaults    = $this->get_defaults();
		$existing    = $this->get_all();
		$output      = $existing;
		$input       = is_array( $input ) ? $input : [];
		$active_tab  = isset( $input['_active_tab'] ) ? sanitize_key( (string) $input['_active_tab'] ) : 'all';
		$bool_fields = $this->get_tab_checkbox_keys( $active_tab );

		foreach ( $bool_fields as $field ) {
			$output[ $field ] = ! empty( $input[ $field ] ) ? 1 : 0;
		}

		if ( empty( $output['enable_external_geoip'] ) ) {
			$output['enable_geoip'] = 0;
		}

		if ( array_key_exists( 'ban_action', $input ) ) {
			$ban_action           = sanitize_key( (string) $input['ban_action'] );
			$output['ban_action'] = in_array( $ban_action, [ 'loopback', '403' ], true ) ? $ban_action : 'loopback';
		}

		if ( array_key_exists( 'login_slug', $input ) ) {
			$slug      = sanitize_title( (string) $input['login_slug'] );
			$forbidden = [ 'wp-admin', 'wp-login', 'wp-login-php', 'login', 'admin', 'dashboard', 'wp-content', 'wp-includes' ];
			if ( $slug === '' || in_array( $slug, $forbidden, true ) ) {
				add_settings_error( 'frankwall_messages', 'invalid_slug', __( 'Invalid or reserved login slug. Previous value restored.', 'frankwall' ), 'error' );
				$output['login_slug'] = (string) ( $existing['login_slug'] ?? $defaults['login_slug'] );
			} else {
				$output['login_slug'] = $slug;
			}
		}

		if ( array_key_exists( 'max_login_attempts', $input ) ) {
			$output['max_login_attempts'] = max( 2, min( 20, absint( $input['max_login_attempts'] ) ) );
		}
		if ( array_key_exists( 'lockout_duration', $input ) ) {
			$output['lockout_duration'] = max( 1, min( 1440, absint( $input['lockout_duration'] ) ) );
		}
		if ( array_key_exists( 'idle_timeout_minutes', $input ) ) {
			$output['idle_timeout_minutes'] = max( 5, min( 1440, absint( $input['idle_timeout_minutes'] ) ) );
		}
		if ( array_key_exists( 'ueba_block_threshold', $input ) ) {
			$output['ueba_block_threshold'] = max( 50, min( 99, absint( $input['ueba_block_threshold'] ) ) );
		}

		if ( array_key_exists( 'whitelist_ips', $input ) ) {
			$raw_ips     = explode( "\n", (string) $input['whitelist_ips'] );
			$clean_lines = [];
			foreach ( $raw_ips as $line ) {
				$line = trim( $line );
				if ( $line === '' ) {
					continue;
				}
				if ( strpos( $line, '/' ) !== false ) {
					$parts    = explode( '/', $line, 2 );
					$ip       = trim( $parts[0] );
					$raw_mask = trim( $parts[1] );
					$mask     = filter_var( $raw_mask, FILTER_VALIDATE_INT );
					if ( $mask === false ) {
						continue;
					}
					if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) && $mask >= 0 && $mask <= 32 ) {
						$clean_lines[] = $ip . '/' . $mask;
					} elseif ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) && $mask >= 0 && $mask <= 128 ) {
						$clean_lines[] = $ip . '/' . $mask;
					}
				} elseif ( filter_var( $line, FILTER_VALIDATE_IP ) ) {
					$clean_lines[] = $line;
				}
			}
			$output['whitelist_ips'] = implode( "\n", array_unique( $clean_lines ) );
		}

		if ( array_key_exists( 'allowed_countries', $input ) ) {
			$raw_countries = explode( ',', strtoupper( sanitize_text_field( (string) $input['allowed_countries'] ) ) );
			$valid_codes   = [];
			foreach ( $raw_countries as $code ) {
				$code = trim( $code );
				if ( preg_match( '/^[A-Z]{2}$/', $code ) ) {
					$valid_codes[] = $code;
				}
			}

			if ( ! empty( $output['enable_geoip'] ) && ! empty( $output['enable_external_geoip'] ) ) {
				$my_ip  = $geo->get_client_ip();
				$my_geo = $geo->resolve_ip( $my_ip, true );
				$my_cc  = $my_geo['country'];
				if ( preg_match( '/^[A-Z]{2}$/', $my_cc ) && ! in_array( $my_cc, $valid_codes, true ) ) {
					$valid_codes[] = $my_cc;
					add_settings_error(
						'frankwall_messages',
						'geoip_self_guard',
						sprintf(
							/* translators: %s: two-letter country code */
							__( 'Your current country (%s) was automatically added to prevent self-lockout.', 'frankwall' ),
							$my_cc
						),
						'warning'
					);
				}
			}

			$output['allowed_countries'] = ! empty( $valid_codes ) ? implode( ', ', array_unique( $valid_codes ) ) : 'IT';
		}

		if ( array_key_exists( 'alert_email', $input ) ) {
			$email                 = sanitize_email( (string) $input['alert_email'] );
			$output['alert_email'] = is_email( $email ) ? $email : get_option( 'admin_email', '' );
		}

		if ( $post_save_callback !== null ) {
			$post_save_callback( $output );
		}

		return $output;
	}

	public function is_whitelisted_ip( string $ip ): bool {
		if ( $ip === '' ) {
			return false;
		}
		$raw = (string) $this->get( 'whitelist_ips', '' );
		if ( trim( $raw ) === '' ) {
			return false;
		}

		$entries = explode( "\n", $raw );
		foreach ( $entries as $entry ) {
			$entry = trim( $entry );
			if ( $entry === '' ) {
				continue;
			}
			if ( $entry === $ip ) {
				return true;
			}
			if ( strpos( $entry, '/' ) !== false && $this->ip_in_cidr( $ip, $entry ) ) {
				return true;
			}
		}

		return false;
	}

	private function ip_in_cidr( string $ip, string $cidr ): bool {
		$parts = explode( '/', $cidr, 2 );
		if ( count( $parts ) !== 2 ) {
			return false;
		}
		$subnet   = trim( $parts[0] );
		$raw_mask = trim( $parts[1] );
		$mask     = filter_var( $raw_mask, FILTER_VALIDATE_INT );
		if ( $mask === false ) {
			return false;
		}

		$ip_bin     = @inet_pton( $ip );
		$subnet_bin = @inet_pton( $subnet );
		if ( $ip_bin === false || $subnet_bin === false || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}

		$max_bits = strlen( $ip_bin ) * 8;
		if ( $mask < 0 || $mask > $max_bits ) {
			return false;
		}

		$full_bytes = intdiv( $mask, 8 );
		$rem_bits   = $mask % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
			return false;
		}

		if ( $rem_bits > 0 ) {
			$bitmask = ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF;
			if ( ( ord( $ip_bin[ $full_bytes ] ) & $bitmask ) !== ( ord( $subnet_bin[ $full_bytes ] ) & $bitmask ) ) {
				return false;
			}
		}

		return true;
	}

	public function export_json_payload( string $version ): array {
		return [
			'plugin'      => 'FrankWall',
			'version'     => $version,
			'exported_at' => gmdate( 'c' ),
			'options'     => $this->get_all(),
		];
	}
}