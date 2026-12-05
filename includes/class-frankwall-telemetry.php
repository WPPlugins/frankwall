<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Telemetry {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private string $stats_option   = 'frankwall_stats';
	private string $daily_option   = 'frankwall_daily_stats';
	private string $geo_log_option = 'frankwall_geo_log';
	private string $cron_hook      = 'frankwall_weekly_digest_event';

	public function __construct( FrankWall_Config $config, FrankWall_Geo $geo ) {
		$this->config = $config;
		$this->geo    = $geo;
	}

	public function get_cron_hook(): string {
		return $this->cron_hook;
	}

	public function get_category_labels(): array {
		$labels = [];
		foreach ( FrankWall_Config::get_threat_categories() as $key => $meta ) {
			$labels[ $key ] = $meta['name'];
		}
		return $labels;
	}

	private function get_category_rgb_colors(): array {
		$colors = [];
		foreach ( FrankWall_Config::get_threat_categories() as $key => $meta ) {
			$colors[ $key ] = $meta['rgb'];
		}
		return $colors;
	}

	private function capture_normalized_uri(): string {
		$raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( $raw_uri === '' ) {
			return '/';
		}

		$path = (string) wp_parse_url( $raw_uri, PHP_URL_PATH );
		if ( $path === '' ) {
			$path = '/';
		}

		$query = (string) wp_parse_url( $raw_uri, PHP_URL_QUERY );
		if ( $query !== '' ) {
			parse_str( $query, $params );
			if ( isset( $params['author'] ) ) {
				$path .= '?author=*';
			} elseif ( isset( $params['rest_route'] ) ) {
				$path .= '?rest_route=' . sanitize_text_field( (string) $params['rest_route'] );
			}
		}

		return substr( $path, 0, 160 );
	}

	public function record_event( string $categoria, string $dettaglio = '' ): void {
		$stats = get_option( $this->stats_option, [] );
		if ( ! is_array( $stats ) ) {
			$stats = [];
		}
		$stats[ $categoria ]      = (int) ( $stats[ $categoria ] ?? 0 ) + 1;
		$stats['last_blocked_at'] = time();
		update_option( $this->stats_option, $stats, false );

		$today = gmdate( 'Y-m-d' );
		$daily = get_option( $this->daily_option, [] );
		if ( ! is_array( $daily ) ) {
			$daily = [];
		}
		if ( ! isset( $daily[ $today ] ) || ! is_array( $daily[ $today ] ) ) {
			$daily[ $today ] = [];
		}
		$daily[ $today ][ $categoria ] = (int) ( $daily[ $today ][ $categoria ] ?? 0 ) + 1;

		if ( count( $daily ) > 30 ) {
			ksort( $daily );
			$daily = array_slice( $daily, -30, null, true );
		}
		update_option( $this->daily_option, $daily, false );

		$ip       = $this->geo->get_client_ip();
		$geo_info = $this->geo->resolve_ip( $ip );

		$log = get_option( $this->geo_log_option, [] );
		if ( ! is_array( $log ) ) {
			$log = [];
		}

		array_unshift(
			$log,
			[
				'category' => $categoria,
				'detail'   => $dettaglio !== '' ? $dettaglio : $ip,
				'uri'      => $this->capture_normalized_uri(),
				'ip'       => $ip,
				'country'  => $geo_info['country'],
				'city'     => $geo_info['city'],
				'lat'      => $geo_info['lat'],
				'lon'      => $geo_info['lon'],
				'time'     => time(),
			]
		);

		if ( count( $log ) > 250 ) {
			$log = array_slice( $log, 0, 250 );
		}

		update_option( $this->geo_log_option, $log, false );
	}

	public function get_stats(): array {
		$stats = get_option( $this->stats_option, [] );
		return is_array( $stats ) ? $stats : [];
	}

	public function get_total_blocked(): int {
		$stats = $this->get_stats();
		$total = 0;
		foreach ( array_keys( $this->get_category_labels() ) as $cat ) {
			$total += (int) ( $stats[ $cat ] ?? 0 );
		}
		return $total;
	}

	public function get_daily_stats(): array {
		$daily = get_option( $this->daily_option, [] );
		return is_array( $daily ) ? $daily : [];
	}

	public function get_history_log(): array {
		$log = get_option( $this->geo_log_option, [] );
		return is_array( $log ) ? $log : [];
	}

	public function reset_all(): void {
		delete_option( $this->stats_option );
		delete_option( $this->daily_option );
		delete_option( $this->geo_log_option );
	}

	private function load_email_template( string $filename ): string {
		$clean_name = basename( $filename );
		$upload_dir = wp_upload_dir();
		$custom     = trailingslashit( $upload_dir['basedir'] ) . 'frankwall-templates/' . $clean_name;
		$default    = FRANKWALL_PLUGIN_DIR . 'templates/' . $clean_name;

		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! $wp_filesystem ) {
			WP_Filesystem();
		}

		if ( $wp_filesystem ) {
			if ( $wp_filesystem->is_readable( $custom ) ) {
				$raw = $wp_filesystem->get_contents( $custom );
				if ( is_string( $raw ) && $raw !== '' ) {
					return $raw;
				}
			}
			if ( $wp_filesystem->is_readable( $default ) ) {
				$raw = $wp_filesystem->get_contents( $default );
				if ( is_string( $raw ) && $raw !== '' ) {
					return $raw;
				}
			}
		}

		return '<html><body><h2>{{report_title}}</h2><p>{{site_name}}</p></body></html>';
	}

	private function send_html_mail( $to, string $subject, string $html_body, string $alt_text, array $embedded_images = [] ): bool {
		$hook = function ( $phpmailer ) use ( $alt_text, $embedded_images ): void {
			$phpmailer->isHTML( true );
			$phpmailer->AltBody = $alt_text;
			foreach ( $embedded_images as $img ) {
				if ( ! empty( $img['binary'] ) && ! empty( $img['cid'] ) ) {
					$phpmailer->addStringEmbeddedImage(
						$img['binary'],
						$img['cid'],
						$img['filename'] ?? ( $img['cid'] . '.png' ),
						'base64',
						'image/png'
					);
				}
			}
		};

		add_action( 'phpmailer_init', $hook, 20 );
		$sent = wp_mail( $to, $subject, $html_body );
		remove_action( 'phpmailer_init', $hook, 20 );

		return (bool) $sent;
	}

	private function generate_7d_trend_png( array $dates_7d, array $daily_totals ): ?string {
		if ( ! function_exists( 'imagecreatetruecolor' ) || ! function_exists( 'imagepng' ) ) {
			return null;
		}

		$w  = 620;
		$h  = 210;
		$im = imagecreatetruecolor( $w, $h );
		if ( ! $im ) {
			return null;
		}

		$white    = imagecolorallocate( $im, 255, 255, 255 );
		$bg_plot  = imagecolorallocate( $im, 247, 245, 240 );
		$border   = imagecolorallocate( $im, 213, 221, 217 );
		$grid     = imagecolorallocate( $im, 226, 232, 229 );
		$pine     = imagecolorallocate( $im, 28, 53, 45 );
		$rust     = imagecolorallocate( $im, 200, 75, 49 );
		$ash      = imagecolorallocate( $im, 127, 162, 178 );
		$text_dim = imagecolorallocate( $im, 80, 87, 94 );

		imagefilledrectangle( $im, 0, 0, $w - 1, $h - 1, $white );
		imagerectangle( $im, 0, 0, $w - 1, $h - 1, $border );

		$pad_l  = 46;
		$pad_r  = 20;
		$pad_t  = 24;
		$pad_b  = 34;
		$plot_w = $w - $pad_l - $pad_r;
		$plot_h = $h - $pad_t - $pad_b;

		imagefilledrectangle( $im, $pad_l, $pad_t, $w - $pad_r, $h - $pad_b, $bg_plot );

		$max_val = max( 1, max( $daily_totals ) );
		$steps   = 4;
		for ( $s = 0; $s <= $steps; $s++ ) {
			$y = (int) round( $pad_t + $plot_h - ( ( $s / $steps ) * $plot_h ) );
			imageline( $im, $pad_l, $y, $w - $pad_r, $y, $grid );
			$tick_val = (int) round( ( $s / $steps ) * $max_val );
			$lbl      = (string) $tick_val;
			imagestring( $im, 2, max( 4, $pad_l - ( strlen( $lbl ) * 6 ) - 6 ), $y - 6, $lbl, $text_dim );
		}

		$count  = max( 1, count( $dates_7d ) );
		$slot_w = $plot_w / $count;
		$bar_w  = (int) max( 18, min( 46, $slot_w * 0.56 ) );
		$peak   = max( $daily_totals );

		foreach ( $dates_7d as $idx => $d ) {
			$val   = (int) ( $daily_totals[ $idx ] ?? 0 );
			$cx    = (int) round( $pad_l + ( $idx + 0.5 ) * $slot_w );
			$x1    = (int) round( $cx - ( $bar_w / 2 ) );
			$x2    = $x1 + $bar_w;
			$y_bot = $pad_t + $plot_h;

			if ( $val > 0 ) {
				$bar_h = (int) max( 4, round( ( $val / $max_val ) * ( $plot_h - 14 ) ) );
				$y_top = $y_bot - $bar_h;
				$col   = ( $val === $peak && $peak > 0 ) ? $rust : $pine;
				imagefilledrectangle( $im, $x1, $y_top, $x2, $y_bot, $col );
			} else {
				imageline( $im, $x1, $y_bot - 1, $x2, $y_bot - 1, $ash );
			}

			$val_str = (string) $val;
			$vy      = $val > 0 ? max( 4, $y_bot - (int) round( ( $val / $max_val ) * ( $plot_h - 14 ) ) - 15 ) : ( $y_bot - 15 );
			imagestring( $im, 3, (int) round( $cx - ( strlen( $val_str ) * 7 ) / 2 ), $vy, $val_str, $pine );

			$day_lbl = substr( $d, 8, 2 ) . '/' . substr( $d, 5, 2 );
			imagestring( $im, 2, (int) round( $cx - ( strlen( $day_lbl ) * 6 ) / 2 ), $y_bot + 9, $day_lbl, $text_dim );
		}

		imageline( $im, $pad_l, $pad_t + $plot_h, $w - $pad_r, $pad_t + $plot_h, $pine );

		ob_start();
		imagepng( $im );
		$binary = ob_get_clean();
		$im     = null;

		return is_string( $binary ) && $binary !== '' ? $binary : null;
	}

	private function generate_category_breakdown_png( array $by_category, array $labels, int $total_7d ): ?string {
		if ( ! function_exists( 'imagecreatetruecolor' ) || ! function_exists( 'imagepng' ) ) {
			return null;
		}

		$top = array_slice( $by_category, 0, 5, true );
		$w   = 620;
		$h   = empty( $top ) ? 84 : ( 28 + count( $top ) * 34 );
		$im  = imagecreatetruecolor( $w, $h );
		if ( ! $im ) {
			return null;
		}

		$white   = imagecolorallocate( $im, 255, 255, 255 );
		$bg_bar  = imagecolorallocate( $im, 240, 238, 232 );
		$border  = imagecolorallocate( $im, 213, 221, 217 );
		$pine    = imagecolorallocate( $im, 28, 53, 45 );
		$ash     = imagecolorallocate( $im, 127, 162, 178 );
		$rgb_map = $this->get_category_rgb_colors();

		imagefilledrectangle( $im, 0, 0, $w - 1, $h - 1, $white );
		imagerectangle( $im, 0, 0, $w - 1, $h - 1, $border );

		if ( empty( $top ) || $total_7d <= 0 ) {
			$msg = '0 THREATS RECORDED IN THE LAST 7 DAYS - PERIMETER QUIET';
			imagestring( $im, 3, (int) round( ( $w - strlen( $msg ) * 7 ) / 2 ), 34, $msg, $pine );
			ob_start();
			imagepng( $im );
			$binary = ob_get_clean();
			$im     = null;
			return is_string( $binary ) && $binary !== '' ? $binary : null;
		}

		$label_x = 14;
		$bar_x   = 235;
		$bar_max = 285;
		$row_y   = 18;

		foreach ( $top as $cat => $cnt ) {
			$raw_lbl = (string) ( $labels[ $cat ] ?? strtoupper( $cat ) );
			$ascii   = preg_replace( '/[^\x20-\x7E]/', '', $raw_lbl );
			if ( strlen( $ascii ) > 30 ) {
				$ascii = substr( $ascii, 0, 27 ) . '...';
			}

			imagestring( $im, 3, $label_x, $row_y + 4, $ascii, $pine );
			imagefilledrectangle( $im, $bar_x, $row_y + 2, $bar_x + $bar_max, $row_y + 20, $bg_bar );

			$rgb   = $rgb_map[ $cat ] ?? [ 28, 53, 45 ];
			$color = imagecolorallocate( $im, $rgb[0], $rgb[1], $rgb[2] );
			$fill  = (int) max( 6, round( ( (int) $cnt / $total_7d ) * $bar_max ) );
			imagefilledrectangle( $im, $bar_x, $row_y + 2, $bar_x + $fill, $row_y + 20, $color );

			$pct     = round( ( (int) $cnt / $total_7d ) * 100, 1 );
			$val_txt = sprintf( '%d (%s%%)', (int) $cnt, $pct );
			imagestring( $im, 3, $bar_x + $bar_max + 10, $row_y + 4, $val_txt, $ash );

			$row_y += 34;
		}

		ob_start();
		imagepng( $im );
		$binary = ob_get_clean();
		$im     = null;

		return is_string( $binary ) && $binary !== '' ? $binary : null;
	}

	private function generate_hourly_distribution_png( array $hourly_counts ): ?string {
		if ( ! function_exists( 'imagecreatetruecolor' ) || ! function_exists( 'imagepng' ) ) {
			return null;
		}

		$w  = 620;
		$h  = 180;
		$im = imagecreatetruecolor( $w, $h );
		if ( ! $im ) {
			return null;
		}

		$white    = imagecolorallocate( $im, 255, 255, 255 );
		$bg_plot  = imagecolorallocate( $im, 247, 245, 240 );
		$border   = imagecolorallocate( $im, 213, 221, 217 );
		$grid     = imagecolorallocate( $im, 226, 232, 229 );
		$pine     = imagecolorallocate( $im, 28, 53, 45 );
		$rust     = imagecolorallocate( $im, 200, 75, 49 );
		$ash      = imagecolorallocate( $im, 127, 162, 178 );
		$text_dim = imagecolorallocate( $im, 80, 87, 94 );

		imagefilledrectangle( $im, 0, 0, $w - 1, $h - 1, $white );
		imagerectangle( $im, 0, 0, $w - 1, $h - 1, $border );

		$pad_l  = 40;
		$pad_r  = 16;
		$pad_t  = 18;
		$pad_b  = 30;
		$plot_w = $w - $pad_l - $pad_r;
		$plot_h = $h - $pad_t - $pad_b;

		imagefilledrectangle( $im, $pad_l, $pad_t, $w - $pad_r, $h - $pad_b, $bg_plot );

		$max_val = max( 1, max( $hourly_counts ) );
		$peak    = max( $hourly_counts );

		for ( $s = 0; $s <= 3; $s++ ) {
			$y = (int) round( $pad_t + $plot_h - ( ( $s / 3 ) * $plot_h ) );
			imageline( $im, $pad_l, $y, $w - $pad_r, $y, $grid );
			$lbl = (string) (int) round( ( $s / 3 ) * $max_val );
			imagestring( $im, 2, max( 4, $pad_l - ( strlen( $lbl ) * 6 ) - 5 ), $y - 6, $lbl, $text_dim );
		}

		$slot_w = $plot_w / 24.0;
		$bar_w  = (int) max( 10, floor( $slot_w * 0.65 ) );

		for ( $hr = 0; $hr < 24; $hr++ ) {
			$val   = (int) ( $hourly_counts[ $hr ] ?? 0 );
			$cx    = (int) round( $pad_l + ( $hr + 0.5 ) * $slot_w );
			$x1    = (int) round( $cx - ( $bar_w / 2 ) );
			$x2    = $x1 + $bar_w;
			$y_bot = $pad_t + $plot_h;

			if ( $val > 0 ) {
				$bar_h = (int) max( 3, round( ( $val / $max_val ) * ( $plot_h - 10 ) ) );
				$y_top = $y_bot - $bar_h;
				$col   = ( $val === $peak && $peak > 0 ) ? $rust : $pine;
				imagefilledrectangle( $im, $x1, $y_top, $x2, $y_bot, $col );
			} else {
				imageline( $im, $x1, $y_bot - 1, $x2, $y_bot - 1, $ash );
			}

			if ( $hr % 2 === 0 ) {
				$hr_lbl = str_pad( (string) $hr, 2, '0', STR_PAD_LEFT );
				imagestring( $im, 2, (int) round( $cx - 6 ), $y_bot + 7, $hr_lbl, $text_dim );
			}
		}

		imageline( $im, $pad_l, $pad_t + $plot_h, $w - $pad_r, $pad_t + $plot_h, $pine );

		ob_start();
		imagepng( $im );
		$binary = ob_get_clean();
		$im     = null;

		return is_string( $binary ) && $binary !== '' ? $binary : null;
	}

	private function render_html_bar_fallback( array $items, int $max_value ): string {
		if ( empty( $items ) ) {
			return '<p style="margin:0; font-size:12px; color:#50575E;">' . esc_html__( 'No attacks recorded in the last 7 days — perimeter remained quiet.', 'frankwall' ) . '</p>';
		}
		$denom = max( 1, $max_value );
		$html  = '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="font-size:12px;">';
		foreach ( $items as $row ) {
			$pct  = (int) max( 3, min( 100, round( ( $row['value'] / $denom ) * 100 ) ) );
			$col  = $row['color'] ?? '#1C352D';
			$html .= '<tr>';
			$html .= '<td width="38%" style="padding:5px 8px 5px 0; color:#1C352D; font-weight:600;">' . esc_html( $row['label'] ) . '</td>';
			$html .= '<td width="47%" style="padding:5px 8px;"><div style="background-color:#EAE8E1; height:12px; width:100%; border-radius:2px;"><div style="background-color:' . esc_attr( $col ) . '; height:12px; width:' . esc_attr( (string) $pct ) . '%; border-radius:2px;"></div></div></td>';
			$html .= '<td width="15%" align="right" style="padding:5px 0; color:#1C352D; font-weight:700;">' . esc_html( $row['badge'] ) . '</td>';
			$html .= '</tr>';
		}
		$html .= '</table>';
		return $html;
	}

	public function send_alert( string $categoria, string $oggetto, string $dettagli ): void {
		if ( ! $this->config->is_enabled( 'enable_email_alerts' ) ) {
			return;
		}
		$to = sanitize_email( (string) $this->config->get( 'alert_email', '' ) );
		if ( empty( $to ) || ! is_email( $to ) ) {
			return;
		}

		$cooldown_key = 'frankwall_alert_cd_' . sanitize_key( $categoria );
		if ( get_transient( $cooldown_key ) !== false ) {
			return;
		}
		set_transient( $cooldown_key, 1, 30 * MINUTE_IN_SECONDS );

		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$ip        = $this->geo->get_client_ip();
		$geo_info  = $this->geo->resolve_ip( $ip );
		$loc       = trim( ( $geo_info['city'] ? $geo_info['city'] . ', ' : '' ) . $geo_info['country'] );
		$coords    = ( is_numeric( $geo_info['lat'] ) && is_numeric( $geo_info['lon'] ) )
			? sprintf( '%.4f, %.4f', $geo_info['lat'], $geo_info['lon'] )
			: 'N/A';
		$ts_utc    = gmdate( 'Y-m-d H:i:s' );
		$labels    = $this->get_category_labels();
		$cat_label = $labels[ $categoria ] ?? strtoupper( $categoria );

		$alt_body  = __( 'FrankWall — Operational Security Report', 'frankwall' ) . "\n";
		$alt_body .= "==================================================\n";
		$alt_body .= __( 'Site:', 'frankwall' ) . ' ' . $site_name . ' (' . home_url() . ")\n";
		$alt_body .= __( 'Event:', 'frankwall' ) . ' ' . $oggetto . "\n";
		$alt_body .= __( 'Details:', 'frankwall' ) . ' ' . $dettagli . "\n";
		$alt_body .= __( 'Source IP:', 'frankwall' ) . ' ' . $ip . ' (' . $loc . ")\n";
		$alt_body .= 'WGS84 Coordinates: ' . $coords . "\n";
		$alt_body .= 'UTC Timestamp: ' . $ts_utc . "\n";
		$alt_body .= "==================================================\n";
		$alt_body .= __( 'Note: Alerts for this category are muted for the next 30 minutes (anti-flood protection).', 'frankwall' ) . "\n";

		$template = $this->load_email_template( 'email-alert.html' );
		$vars     = [
			'{{alert_header_title}}' => esc_html__( 'Operational Security Incident Flash', 'frankwall' ),
			'{{category_label}}'     => esc_html( $cat_label ),
			'{{site_name}}'          => esc_html( $site_name ),
			'{{site_url}}'           => esc_url( home_url() ),
			'{{event_title}}'        => esc_html( $oggetto ),
			'{{timestamp_utc}}'      => esc_html( $ts_utc ),
			'{{label_ip}}'           => esc_html__( 'Source IP:', 'frankwall' ),
			'{{source_ip}}'          => esc_html( $ip ),
			'{{label_location}}'     => esc_html__( 'Origin / WGS84', 'frankwall' ),
			'{{location}}'           => esc_html( $loc !== '' ? $loc : 'UNKNOWN' ),
			'{{label_coords}}'       => esc_html( 'WGS84:' ),
			'{{coordinates}}'        => esc_html( $coords ),
			'{{label_details}}'      => esc_html__( 'Details:', 'frankwall' ),
			'{{details}}'            => esc_html( $dettagli ),
			'{{cta_label}}'          => esc_html__( 'Inspect Full Engagement Logs', 'frankwall' ),
			'{{logs_url}}'           => esc_url( admin_url( 'admin.php?page=frankwall-logs' ) ),
			'{{antiflood_note}}'     => esc_html__( 'Note: Alerts for this category are muted for the next 30 minutes (anti-flood protection).', 'frankwall' ),
			'{{footer_brand}}'       => esc_html__( 'Protected by FrankWall — Engineered by POYA.IT (better place for your data)', 'frankwall' ),
		];

		$html_body = strtr( $template, $vars );
		$this->send_html_mail( $to, '[FrankWall Alert] ' . $site_name . ' — ' . $oggetto, $html_body, $alt_body );
	}

	public function sync_weekly_cron(): void {
		$enabled   = $this->config->is_enabled( 'enable_weekly_digest' );
		$scheduled = wp_next_scheduled( $this->cron_hook );

		if ( $enabled && ! $scheduled ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'weekly', $this->cron_hook );
		} elseif ( ! $enabled && $scheduled ) {
			wp_clear_scheduled_hook( $this->cron_hook );
		}
	}

	public function unschedule_cron(): void {
		wp_clear_scheduled_hook( $this->cron_hook );
	}

	public function build_weekly_digest( ?array $fim_report = null ): array {
		$daily   = $this->get_daily_stats();
		$history = $this->get_history_log();
		$labels  = $this->get_category_labels();

		$cutoff_ts    = time() - ( 7 * DAY_IN_SECONDS );
		$dates_7d     = [];
		$daily_totals = [];
		for ( $i = 6; $i >= 0; $i-- ) {
			$dates_7d[] = gmdate( 'Y-m-d', strtotime( "-{$i} days" ) );
		}

		$by_category = [];
		$total_7d    = 0;

		foreach ( $dates_7d as $d ) {
			$day_sum = 0;
			if ( ! empty( $daily[ $d ] ) && is_array( $daily[ $d ] ) ) {
				foreach ( $daily[ $d ] as $cat => $cnt ) {
					$c                   = (int) $cnt;
					$by_category[ $cat ] = ( $by_category[ $cat ] ?? 0 ) + $c;
					$total_7d           += $c;
					$day_sum            += $c;
				}
			}
			$daily_totals[] = $day_sum;
		}
		arsort( $by_category );

		$recent_events = [];
		$ip_counts     = [];
		$ip_origins    = [];
		$path_counts   = [];
		$hourly_counts = array_fill( 0, 24, 0 );
		$sin_sum       = 0.0;
		$cos_sum       = 0.0;
		$angle_samples = 0;

		foreach ( $history as $ev ) {
			$ev_ts = (int) ( $ev['time'] ?? 0 );
			if ( $ev_ts >= $cutoff_ts ) {
				$recent_events[] = $ev;
				$ip              = (string) ( $ev['ip'] ?? '' );
				if ( $ip !== '' ) {
					$ip_counts[ $ip ] = ( $ip_counts[ $ip ] ?? 0 ) + 1;
					if ( ! isset( $ip_origins[ $ip ] ) ) {
						$ip_origins[ $ip ] = trim( ( $ev['city'] ?? '' ) . ' (' . ( $ev['country'] ?? '' ) . ')' );
					}
				}

				$uri = isset( $ev['uri'] ) ? trim( (string) $ev['uri'] ) : '';
				if ( $uri !== '' ) {
					$path_counts[ $uri ] = ( $path_counts[ $uri ] ?? 0 ) + 1;
				}

				$hr                  = (int) gmdate( 'G', $ev_ts );
				$hourly_counts[ $hr ] = ( $hourly_counts[ $hr ] ?? 0 ) + 1;

				$hour_frac = $hr + ( (int) gmdate( 'i', $ev_ts ) / 60.0 );
				$theta     = 2.0 * M_PI * ( $hour_frac / 24.0 );
				$sin_sum  += sin( $theta );
				$cos_sum  += cos( $theta );
				$angle_samples++;
			}
		}
		arsort( $ip_counts );
		arsort( $path_counts );

		$peak_time_window = __( 'N/A (No events)', 'frankwall' );
		if ( $angle_samples > 0 ) {
			$mean_angle = atan2( $sin_sum / $angle_samples, $cos_sum / $angle_samples );
			if ( $mean_angle < 0 ) {
				$mean_angle += 2.0 * M_PI;
			}
			$mean_hour = ( $mean_angle / ( 2.0 * M_PI ) ) * 24.0;
			$mean_h    = (int) floor( $mean_hour ) % 24;
			$mean_m    = (int) round( ( $mean_hour - floor( $mean_hour ) ) * 60 ) % 60;

			$best_start = 0;
			$best_sum   = -1;
			for ( $h = 0; $h < 24; $h++ ) {
				$w_sum = $hourly_counts[ $h ] + $hourly_counts[ ( $h + 1 ) % 24 ] + $hourly_counts[ ( $h + 2 ) % 24 ];
				if ( $w_sum > $best_sum ) {
					$best_sum   = $w_sum;
					$best_start = $h;
				}
			}
			$best_end         = ( $best_start + 3 ) % 24;
			$peak_time_window = sprintf(
				'%02d:00–%02d:00 UTC (Circular Mean: %02d:%02d UTC)',
				$best_start,
				$best_end,
				$mean_h,
				$mean_m
			);
		}

		return [
			'from'             => $dates_7d[0],
			'to'               => end( $dates_7d ),
			'dates_7d'         => $dates_7d,
			'daily_totals'     => $daily_totals,
			'total_7d'         => $total_7d,
			'unique_ips'       => count( $ip_counts ),
			'by_category'      => $by_category,
			'labels'           => $labels,
			'top_ips'          => array_slice( $ip_counts, 0, 5, true ),
			'ip_origins'       => $ip_origins,
			'top_paths'        => array_slice( $path_counts, 0, 5, true ),
			'hourly_counts'    => $hourly_counts,
			'peak_time_window' => $peak_time_window,
			'recent_events'    => $recent_events,
			'fim'              => $fim_report,
		];
	}

	public function send_weekly_digest_email( ?array $fim_report = null, bool $force_test = false ): bool {
		if ( ! $force_test && ! $this->config->is_enabled( 'enable_weekly_digest' ) ) {
			return false;
		}

		$digest    = $this->build_weekly_digest( $fim_report );
		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		$recipients = [];
		$custom_to  = sanitize_email( (string) $this->config->get( 'alert_email', '' ) );
		if ( is_email( $custom_to ) ) {
			$recipients[] = $custom_to;
		}
		foreach ( get_users( [ 'role' => 'administrator' ] ) as $admin ) {
			if ( is_email( $admin->user_email ) ) {
				$recipients[] = $admin->user_email;
			}
		}
		$recipients = array_unique( $recipients );

		if ( empty( $recipients ) ) {
			return false;
		}

		$alt_body  = __( 'FrankWall — Weekly Security Digest', 'frankwall' ) . "\n";
		$alt_body .= sprintf( "Period: %s -> %s (UTC)\n", $digest['from'], $digest['to'] );
		$alt_body .= 'Site: ' . $site_name . ' (' . home_url() . ")\n";
		$alt_body .= "============================================================\n\n";
		$alt_body .= sprintf( "TOTAL THREATS NEUTRALIZED (LAST 7 DAYS): %d\n", $digest['total_7d'] );
		$alt_body .= sprintf( "PEAK ATTACK WINDOW: %s\n\n", $digest['peak_time_window'] );

		$embedded   = [];
		$png_7d     = $this->generate_7d_trend_png( $digest['dates_7d'], $digest['daily_totals'] );
		$png_cat    = $this->generate_category_breakdown_png( $digest['by_category'], $digest['labels'], $digest['total_7d'] );
		$png_hourly = $this->generate_hourly_distribution_png( $digest['hourly_counts'] );

		if ( $png_7d !== null ) {
			$embedded[]     = [
				'binary'   => $png_7d,
				'cid'      => 'frankwall_7d_chart',
				'filename' => 'frankwall-7d-trend.png',
			];
			$chart_7d_block = '<img src="cid:frankwall_7d_chart" alt="' . esc_attr__( '7-Day Neutralized Threats Trend', 'frankwall' ) . '" style="width:100%; max-width:620px; height:auto; display:block; border:0;" />';
		} else {
			$rows_7d = [];
			foreach ( $digest['dates_7d'] as $idx => $d ) {
				$v         = (int) ( $digest['daily_totals'][ $idx ] ?? 0 );
				$rows_7d[] = [
					'label' => $d,
					'value' => $v,
					'badge' => (string) $v,
					'color' => '#1C352D',
				];
			}
			$chart_7d_block = $this->render_html_bar_fallback( $rows_7d, max( 1, max( $digest['daily_totals'] ) ) );
		}

		if ( $png_cat !== null ) {
			$embedded[]      = [
				'binary'   => $png_cat,
				'cid'      => 'frankwall_cat_chart',
				'filename' => 'frankwall-categories.png',
			];
			$chart_cat_block = '<img src="cid:frankwall_cat_chart" alt="' . esc_attr__( 'Attack Vector Distribution (Last 7 Days)', 'frankwall' ) . '" style="width:100%; max-width:620px; height:auto; display:block; border:0;" />';
		} else {
			$rows_cat = [];
			foreach ( array_slice( $digest['by_category'], 0, 5, true ) as $cat => $cnt ) {
				$pct        = $digest['total_7d'] > 0 ? round( ( $cnt / $digest['total_7d'] ) * 100, 1 ) : 0;
				$rows_cat[] = [
					'label' => $digest['labels'][ $cat ] ?? strtoupper( $cat ),
					'value' => (int) $cnt,
					'badge' => $cnt . ' (' . $pct . '%)',
					'color' => '#C84B31',
				];
			}
			$chart_cat_block = $this->render_html_bar_fallback( $rows_cat, max( 1, $digest['total_7d'] ) );
		}

		if ( $png_hourly !== null ) {
			$embedded[]         = [
				'binary'   => $png_hourly,
				'cid'      => 'frankwall_hourly_chart',
				'filename' => 'frankwall-hourly.png',
			];
			$hourly_chart_block = '<img src="cid:frankwall_hourly_chart" alt="' . esc_attr__( '24-Hour Attack Distribution (UTC)', 'frankwall' ) . '" style="width:100%; max-width:620px; height:auto; display:block; border:0;" />';
		} else {
			$hourly_chart_block = '<p style="margin:0; font-size:12px; color:#1C352D;"><strong>' . esc_html( $digest['peak_time_window'] ) . '</strong></p>';
		}

		if ( empty( $digest['top_ips'] ) ) {
			$top_ips_rows = '<tr><td colspan="4" style="padding:10px; color:#50575E; border-bottom:1px solid #DCE2DF;">' . esc_html__( 'No hostile IPs recorded in the reporting window.', 'frankwall' ) . '</td></tr>';
		} else {
			$top_ips_rows = '';
			$row_idx      = 0;
			foreach ( $digest['top_ips'] as $ip => $cnt ) {
				$bg           = ( $row_idx % 2 === 1 ) ? '#F7F5F0' : '#FFFFFF';
				$origin       = $digest['ip_origins'][ $ip ] ?? '-';
				$share        = $digest['total_7d'] > 0 ? round( ( (int) $cnt / $digest['total_7d'] ) * 100, 1 ) . '%' : '0%';
				$top_ips_rows .= '<tr style="background-color:' . $bg . ';">';
				$top_ips_rows .= '<td style="padding:8px 10px; border-bottom:1px solid #DCE2DF;"><code>' . esc_html( $ip ) . '</code></td>';
				$top_ips_rows .= '<td style="padding:8px 10px; border-bottom:1px solid #DCE2DF;">' . esc_html( $origin !== '()' ? $origin : '-' ) . '</td>';
				$top_ips_rows .= '<td align="right" style="padding:8px 10px; border-bottom:1px solid #DCE2DF; font-weight:700;">' . esc_html( number_format_i18n( (int) $cnt ) ) . '</td>';
				$top_ips_rows .= '<td align="right" style="padding:8px 10px; border-bottom:1px solid #DCE2DF; color:#50575E;">' . esc_html( $share ) . '</td>';
				$top_ips_rows .= '</tr>';
				$row_idx++;
			}
		}

		$logged_total = max( 1, count( $digest['recent_events'] ) );
		if ( empty( $digest['top_paths'] ) ) {
			$top_paths_rows = '<tr><td colspan="3" style="padding:10px; color:#50575E; border-bottom:1px solid #DCE2DF;">' . esc_html__( 'No targeted endpoints recorded in the reporting window.', 'frankwall' ) . '</td></tr>';
		} else {
			$top_paths_rows = '';
			$p_idx          = 0;
			foreach ( $digest['top_paths'] as $uri => $cnt ) {
				$bg              = ( $p_idx % 2 === 1 ) ? '#F7F5F0' : '#FFFFFF';
				$share           = round( ( (int) $cnt / $logged_total ) * 100, 1 ) . '%';
				$top_paths_rows .= '<tr style="background-color:' . $bg . ';">';
				$top_paths_rows .= '<td style="padding:8px 10px; border-bottom:1px solid #DCE2DF;"><code>' . esc_html( $uri ) . '</code></td>';
				$top_paths_rows .= '<td align="right" style="padding:8px 10px; border-bottom:1px solid #DCE2DF; font-weight:700;">' . esc_html( number_format_i18n( (int) $cnt ) ) . '</td>';
				$top_paths_rows .= '<td align="right" style="padding:8px 10px; border-bottom:1px solid #DCE2DF; color:#50575E;">' . esc_html( $share ) . '</td>';
				$top_paths_rows .= '</tr>';
				$p_idx++;
			}
		}

		$top_cat_key     = array_key_first( $digest['by_category'] );
		$top_vector_name = $top_cat_key !== null
			? ( $digest['labels'][ $top_cat_key ] ?? strtoupper( $top_cat_key ) )
			: __( 'None (Quiet)', 'frankwall' );

		$fim_status_badge  = __( 'NOT SCANNED YET', 'frankwall' );
		$fim_status_bg     = '#7FA2B2';
		$fim_status_color  = '#FFFFFF';
		$fim_footer_detail = __( 'No FIM scan performed yet.', 'frankwall' );

		if ( is_array( $digest['fim'] ) ) {
			$st = (string) ( $digest['fim']['status'] ?? '' );
			$dt = gmdate( 'Y-m-d H:i', (int) ( $digest['fim']['checked'] ?? time() ) ) . ' UTC';
			if ( $st === 'clean' ) {
				$fim_status_badge  = __( 'VERIFIED CLEAN', 'frankwall' );
				$fim_status_bg     = '#1C352D';
				$fim_status_color  = '#FFFFFF';
				$fim_footer_detail = $fim_status_badge . ' (' . $dt . ')';
			} elseif ( $st === 'warning' ) {
				$fim_status_badge  = __( 'ANOMALY DETECTED', 'frankwall' );
				$fim_status_bg     = '#C84B31';
				$fim_status_color  = '#FFFFFF';
				$fim_footer_detail = $fim_status_badge . ' (' . $dt . ')';
			}
		}

		$template = $this->load_email_template( 'email-digest.html' );
		$vars     = [
			'{{report_title}}'       => esc_html__( 'Weekly Executive Security Report', 'frankwall' ),
			'{{site_name}}'          => esc_html( $site_name ),
			'{{site_url}}'           => esc_url( home_url() ),
			'{{period_label}}'       => esc_html__( 'Reporting Period (UTC)', 'frankwall' ),
			'{{period_range}}'       => esc_html( $digest['from'] . ' -> ' . $digest['to'] ),
			'{{kpi_threats_label}}'  => esc_html__( 'Threats Neutralized (7d)', 'frankwall' ),
			'{{total_7d}}'           => esc_html( number_format_i18n( $digest['total_7d'] ) ),
			'{{kpi_ips_label}}'      => esc_html__( 'Unique Hostile IPs', 'frankwall' ),
			'{{unique_ips_7d}}'      => esc_html( number_format_i18n( $digest['unique_ips'] ) ),
			'{{kpi_vector_label}}'   => esc_html__( 'Primary Attack Vector', 'frankwall' ),
			'{{top_vector_name}}'    => esc_html( $top_vector_name ),
			'{{kpi_fim_label}}'      => esc_html__( 'Core Integrity (FIM)', 'frankwall' ),
			'{{fim_status_badge}}'   => esc_html( $fim_status_badge ),
			'{{fim_status_bg}}'      => esc_attr( $fim_status_bg ),
			'{{fim_status_color}}'   => esc_attr( $fim_status_color ),
			'{{chart_7d_title}}'     => esc_html__( '7-Day Neutralized Threats Trend', 'frankwall' ),
			'{{chart_7d_block}}'     => $chart_7d_block,
			'{{chart_cat_title}}'    => esc_html__( 'Attack Vector Distribution (Last 7 Days)', 'frankwall' ),
			'{{chart_cat_block}}'    => $chart_cat_block,
			'{{top_ips_title}}'      => esc_html__( 'Top Most Active Source IPs', 'frankwall' ),
			'{{col_ip}}'             => esc_html__( 'IP Address', 'frankwall' ),
			'{{col_origin}}'         => esc_html__( 'Origin / WGS84', 'frankwall' ),
			'{{col_events}}'         => esc_html__( 'Events', 'frankwall' ),
			'{{col_share}}'          => esc_html__( 'Share', 'frankwall' ),
			'{{top_ips_rows}}'       => $top_ips_rows,
			'{{hourly_chart_title}}' => esc_html__( '24-Hour Attack Distribution & Peak Window (UTC)', 'frankwall' ),
			'{{peak_time_window}}'   => esc_html( $digest['peak_time_window'] ),
			'{{hourly_chart_block}}' => $hourly_chart_block,
			'{{top_paths_title}}'    => esc_html__( 'Top 5 Targeted Endpoints / URIs', 'frankwall' ),
			'{{col_uri}}'            => esc_html__( 'Target URI', 'frankwall' ),
			'{{top_paths_rows}}'     => $top_paths_rows,
			'{{fim_footer_label}}'   => esc_html__( 'Last Core Integrity Scan:', 'frankwall' ),
			'{{fim_footer_detail}}'  => esc_html( $fim_footer_detail ),
			'{{cta_label}}'          => esc_html__( 'Open FrankWall Security Console', 'frankwall' ),
			'{{dashboard_url}}'      => esc_url( admin_url( 'admin.php?page=frankwall-telemetry' ) ),
			'{{footer_brand}}'       => esc_html__( 'Protected by FrankWall — Engineered by POYA.IT (better place for your data)', 'frankwall' ),
		];

		$html_body = strtr( $template, $vars );
		$prefix    = $force_test ? '[FrankWall Weekly Digest - TEST]' : '[FrankWall Weekly Digest]';

		return $this->send_html_mail(
			$recipients,
			sprintf( '%s %s — %d threats neutralized', $prefix, $site_name, $digest['total_7d'] ),
			$html_body,
			$alt_body,
			$embedded
		);
	}
}