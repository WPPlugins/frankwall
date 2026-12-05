<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Geo {

	private ?FrankWall_Config $config;

	public function __construct( ?FrankWall_Config $config = null ) {
		$this->config = $config;
	}

	public function is_external_lookup_enabled(): bool {
		if ( $this->config === null ) {
			return false;
		}
		return $this->config->is_enabled( 'enable_external_geoip' );
	}

	public function get_client_ip(): string {
		$raw_ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
		return filter_var( $raw_ip, FILTER_VALIDATE_IP ) ? $raw_ip : '0.0.0.0';
	}

	public function is_private_ip( string $ip ): bool {
		return filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) === false;
	}

	public function resolve_ip( string $ip, bool $force_opted_in = false ): array {
		$fallback = [
			'country'  => 'UNKNOWN',
			'city'     => '',
			'lat'      => null,
			'lon'      => null,
			'asn'      => '',
			'isp'      => '',
			'timezone' => '',
		];

		if ( $this->is_private_ip( $ip ) ) {
			return [
				'country'  => 'LOCAL',
				'city'     => __( 'Local Network', 'frankwall' ),
				'lat'      => null,
				'lon'      => null,
				'asn'      => 'LOCAL',
				'isp'      => __( 'Private Network', 'frankwall' ),
				'timezone' => '',
			];
		}

		if ( ! $force_opted_in && ! $this->is_external_lookup_enabled() ) {
			return $fallback;
		}

		$cache_key = 'frankwall_geo_' . md5( $ip );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) && isset( $cached['country'] ) ) {
			return $cached;
		}

		$response = wp_remote_get(
			'https://ipwho.is/' . rawurlencode( $ip ),
			[
				'timeout'    => 2,
				'user-agent' => 'FrankWall/' . ( defined( 'FRANKWALL_VERSION' ) ? FRANKWALL_VERSION : '1.0.2' ),
			]
		);

		if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
			set_transient( $cache_key, $fallback, 10 * MINUTE_IN_SECONDS );
			return $fallback;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['success'] ) ) {
			set_transient( $cache_key, $fallback, 10 * MINUTE_IN_SECONDS );
			return $fallback;
		}

		$code = strtoupper( trim( (string) ( $body['country_code'] ?? '' ) ) );
		if ( ! preg_match( '/^[A-Z]{2}$/', $code ) ) {
			set_transient( $cache_key, $fallback, 10 * MINUTE_IN_SECONDS );
			return $fallback;
		}

		$asn_raw = $body['connection']['asn'] ?? '';
		$result  = [
			'country'  => $code,
			'city'     => sanitize_text_field( (string) ( $body['city'] ?? '' ) ),
			'lat'      => ( isset( $body['latitude'] ) && is_numeric( $body['latitude'] ) ) ? round( (float) $body['latitude'], 4 ) : null,
			'lon'      => ( isset( $body['longitude'] ) && is_numeric( $body['longitude'] ) ) ? round( (float) $body['longitude'], 4 ) : null,
			'asn'      => $asn_raw !== '' ? 'AS' . preg_replace( '/\D/', '', (string) $asn_raw ) : '',
			'isp'      => sanitize_text_field( (string) ( $body['connection']['isp'] ?? '' ) ),
			'timezone' => sanitize_text_field( (string) ( $body['timezone']['id'] ?? '' ) ),
		];

		set_transient( $cache_key, $result, DAY_IN_SECONDS );
		return $result;
	}

	public function distance_haversine_km( float $lat1, float $lon1, float $lat2, float $lon2 ): float {
		$r    = 6371.0;
		$dlat = deg2rad( $lat2 - $lat1 );
		$dlon = deg2rad( $lon2 - $lon1 );
		$a    = sin( $dlat / 2 ) * sin( $dlat / 2 )
			  + cos( deg2rad( $lat1 ) ) * cos( deg2rad( $lat2 ) ) * sin( $dlon / 2 ) * sin( $dlon / 2 );
		$c    = 2 * atan2( sqrt( $a ), sqrt( 1 - $a ) );
		return $r * $c;
	}
}