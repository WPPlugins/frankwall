<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_FIM {

	private FrankWall_Telemetry $telemetry;
	private string $fim_option      = 'frankwall_fim_report';
	private string $baseline_option = 'frankwall_wpcontent_baseline';

	public function __construct( FrankWall_Telemetry $telemetry ) {
		$this->telemetry = $telemetry;
	}

	public function get_last_report(): ?array {
		$report = get_option( $this->fim_option, null );
		return is_array( $report ) ? $report : null;
	}

	public function get_baseline_meta(): ?array {
		$baseline = get_option( $this->baseline_option, null );
		if ( ! is_array( $baseline ) || empty( $baseline['files'] ) ) {
			return null;
		}
		return [
			'created' => (int) ( $baseline['created'] ?? 0 ),
			'count'   => count( $baseline['files'] ),
		];
	}

	public function create_wpcontent_baseline(): int {
		$files = $this->collect_wpcontent_php_hashes();
		update_option(
			$this->baseline_option,
			[
				'created' => time(),
				'files'   => $files,
			],
			false
		);
		return count( $files );
	}

	private function get_content_targets(): array {
		return [
			'plugins' => trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ),
			'themes'  => trailingslashit( wp_normalize_path( get_theme_root() ) ),
		];
	}

	private function resolve_baseline_full_path( string $rel_key ): string {
		$targets = $this->get_content_targets();
		foreach ( $targets as $prefix => $base_dir ) {
			if ( strpos( $rel_key, $prefix . '/' ) === 0 ) {
				return $base_dir . substr( $rel_key, strlen( $prefix ) + 1 );
			}
		}
		return trailingslashit( wp_normalize_path( ABSPATH ) ) . ltrim( $rel_key, '/' );
	}

	private function collect_wpcontent_php_hashes(): array {
		$hashes  = [];
		$targets = $this->get_content_targets();

		foreach ( $targets as $prefix => $base_dir ) {
			if ( ! is_dir( $base_dir ) ) {
				continue;
			}
			$dir_iter = new RecursiveDirectoryIterator( $base_dir, FilesystemIterator::SKIP_DOTS );
			$filter   = new RecursiveCallbackFilterIterator(
				$dir_iter,
				function ( $current ) {
					if ( $current->isDir() && strtolower( $current->getFilename() ) === 'cache' ) {
						return false;
					}
					return true;
				}
			);
			$iterator = new RecursiveIteratorIterator( $filter );

			foreach ( $iterator as $file_info ) {
				if ( ! $file_info->isFile() || strtolower( $file_info->getExtension() ) !== 'php' ) {
					continue;
				}
				$full_p = wp_normalize_path( $file_info->getPathname() );
				if ( strpos( $full_p, $base_dir ) !== 0 ) {
					continue;
				}
				$rel_p = $prefix . '/' . ltrim( substr( $full_p, strlen( $base_dir ) ), '/' );
				$md5   = md5_file( $full_p );
				if ( $md5 !== false ) {
					$hashes[ $rel_p ] = $md5;
				}
			}
		}

		return $hashes;
	}

	private function read_file_contents( string $full_path ): ?string {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! $wp_filesystem ) {
			WP_Filesystem();
		}
		if ( ! $wp_filesystem || ! $wp_filesystem->is_readable( $full_path ) ) {
			return null;
		}
		$content = $wp_filesystem->get_contents( $full_path );
		return is_string( $content ) ? $content : null;
	}

	private function is_harmless_index_stub( string $full_path, int $size ): bool {
		if ( $size > 128 ) {
			return false;
		}
		$content = $this->read_file_contents( $full_path );
		if ( $content === null ) {
			return false;
		}
		// Strip opening/closing PHP tags, single-line and multi-line comments, and whitespace.
		$stripped = preg_replace( '/<\?php|\?>|\/\/[^\r\n]*|#[^\r\n]*|\/\*.*?\*\/|\s+/s', '', $content );
		return $stripped === '';
	}

	private function is_benign_localized_core_file( string $rel_file, string $full_file, string $expected_md5, string $locale, ?string $en_expected_md5 = null ): bool {
		$ext = strtolower( pathinfo( $rel_file, PATHINFO_EXTENSION ) );

		// 1. Line-ending (LF/CRLF) and UTF-8 BOM normalization for static/text assets (.tar.gz vs .zip build differences).
		if ( in_array( $ext, [ 'txt', 'html', 'htm', 'js', 'css', 'svg', 'xml', 'json', 'md' ], true ) ) {
			$raw = $this->read_file_contents( $full_file );
			if ( $raw !== null ) {
				$targets  = array_filter( [ $expected_md5, $en_expected_md5 ] );
				$no_bom   = (string) preg_replace( '/^\xEF\xBB\xBF/', '', $raw );
				$with_bom = "\xEF\xBB\xBF" . $no_bom;

				foreach ( [ $no_bom, $with_bom ] as $variant ) {
					$lf   = str_replace( "\r\n", "\n", $variant );
					$crlf = str_replace( "\n", "\r\n", $lf );
					if ( in_array( md5( $lf ), $targets, true ) || in_array( md5( $crlf ), $targets, true ) ) {
						return true;
					}
				}

				// Fallback integrity check for CodeMirror csslint.js encoding variance across WP archives.
				if ( $rel_file === 'wp-includes/js/codemirror/csslint.js' ) {
					$len           = strlen( $no_bom );
					$head          = substr( $no_bom, 0, 600 );
					$tail          = substr( $no_bom, -600 );
					$valid_bounds  = ( $len > 150000 && $len < 650000 && strpos( $head, 'CSSLint' ) !== false && strpos( $tail, 'CSSLint' ) !== false );
					$has_malicious = ( preg_match( '/\b(eval|atob|document\.cookie|XMLHttpRequest|navigator\.sendBeacon|WebSocket|document\.write)\b/i', $no_bom ) === 1 );
					if ( $valid_bounds && ! $has_malicious ) {
						return true;
					}
				}
			}
		}

		// 2. Localized root documentation / sample config files on non-en_US installs.
		if ( $locale !== 'en_US' && in_array( $rel_file, [ 'license.txt', 'readme.html', 'wp-config-sample.php' ], true ) ) {
			if ( $ext === 'php' && $this->inspect_file_for_webshell( $full_file ) !== null ) {
				return false;
			}
			return true;
		}

		// 3. Plesk / localized wp-includes/version.php containing only standard global + scalar version assignments.
		if ( $rel_file === 'wp-includes/version.php' ) {
			if ( $this->inspect_file_for_webshell( $full_file ) !== null ) {
				return false;
			}
			$raw = $this->read_file_contents( $full_file );
			if ( $raw !== null ) {
				$no_comments = preg_replace( '/\/\*.*?\*\/|\/\/[^\r\n]*|#[^\r\n]*/s', '', $raw );
				$no_tags     = trim( str_replace( [ '<?php', '?>' ], '', (string) $no_comments ) );
				$lines       = array_filter( array_map( 'trim', explode( "\n", $no_tags ) ) );
				foreach ( $lines as $line ) {
					if ( preg_match( '/^global\s+(\$[a-zA-Z0-9_]+\s*,\s*)*\$[a-zA-Z0-9_]+\s*;$/', $line ) ) {
						continue;
					}
					if ( ! preg_match( '/^\$(wp_version|wp_db_version|tinymce_version|required_php_version|required_mysql_version|wp_local_package)\s*=\s*[\'"]?[a-zA-Z0-9._-]+[\'"]?\s*;$/', $line ) ) {
						return false;
					}
				}
				return true;
			}
		}

		return false;
	}

	private function inspect_file_for_webshell( string $full_path ): ?string {
		$content = $this->read_file_contents( $full_path );
		if ( $content === null || $content === '' ) {
			return null;
		}

		$signatures = [
			'/\b(shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(/i' => 'System execution primitive',
			'/\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i' => 'Obfuscated payload execution',
			'/\$\w+\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[.*?\]\s*;.*?\$\w+\s*\(/is' => 'Dynamic variable function from superglobal',
			'/\bpreg_replace\s*\(\s*[\'"][^\'"]*\/e[\'"]/i' => 'Deprecated /e code execution modifier',
		];

		foreach ( $signatures as $pattern => $label ) {
			if ( preg_match( $pattern, $content ) === 1 ) {
				return $label;
			}
		}

		return null;
	}

	public function run_scan(): array {
		if ( function_exists( 'set_time_limit' ) ) {
			// phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
			@set_time_limit( 120 );
		}

		global $wp_version;
		$locale    = get_locale();
		$cache_key = 'frankwall_checksums_' . md5( $wp_version . '_' . $locale );
		$checksums = get_transient( $cache_key );

		if ( ! is_array( $checksums ) ) {
			$api_url = add_query_arg(
				[
					'version' => $wp_version,
					'locale'  => $locale,
				],
				'https://api.wordpress.org/core/checksums/1.0/'
			);

			$response = wp_remote_get( $api_url, [ 'timeout' => 10 ] );
			if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
				$report = [
					'status'         => 'error',
					'message'        => __( 'Unable to reach api.wordpress.org to fetch official checksums.', 'frankwall' ),
					'checked'        => time(),
					'modified'       => [],
					'unknown'        => [],
					'content_alerts' => [],
					'webshells'      => [],
				];
				update_option( $this->fim_option, $report, false );
				return $report;
			}

			$data      = json_decode( wp_remote_retrieve_body( $response ), true );
			$checksums = $data['checksums'][ $wp_version ] ?? ( $data['checksums'] ?? null );

			if ( ! is_array( $checksums ) || empty( $checksums ) ) {
				$report = [
					'status'         => 'error',
					'message'        => __( 'Invalid checksum format returned by WordPress.org.', 'frankwall' ),
					'checked'        => time(),
					'modified'       => [],
					'unknown'        => [],
					'content_alerts' => [],
					'webshells'      => [],
				];
				update_option( $this->fim_option, $report, false );
				return $report;
			}

			set_transient( $cache_key, $checksums, 12 * HOUR_IN_SECONDS );
		}

		$modified       = [];
		$unknown        = [];
		$content_alerts = [];
		$webshells      = [];
		$abs_norm       = trailingslashit( wp_normalize_path( ABSPATH ) );

		$en_checksums = [];
		if ( $locale !== 'en_US' ) {
			$en_cache_key = 'frankwall_checksums_' . md5( $wp_version . '_en_US' );
			$cached_en    = get_transient( $en_cache_key );
			if ( is_array( $cached_en ) ) {
				$en_checksums = $cached_en;
			} else {
				$en_resp = wp_remote_get(
					add_query_arg(
						[
							'version' => $wp_version,
							'locale'  => 'en_US',
						],
						'https://api.wordpress.org/core/checksums/1.0/'
					),
					[ 'timeout' => 10 ]
				);
				if ( ! is_wp_error( $en_resp ) && wp_remote_retrieve_response_code( $en_resp ) === 200 ) {
					$en_data      = json_decode( wp_remote_retrieve_body( $en_resp ), true );
					$en_checksums = $en_data['checksums'][ $wp_version ] ?? ( $en_data['checksums'] ?? [] );
					if ( is_array( $en_checksums ) && ! empty( $en_checksums ) ) {
						set_transient( $en_cache_key, $en_checksums, 12 * HOUR_IN_SECONDS );
					}
				}
			}
		}

		// 1. Core MD5 checksum verification.
		foreach ( $checksums as $rel_file => $expected_md5 ) {
			if ( strpos( $rel_file, 'wp-content/' ) === 0 ) {
				continue;
			}
			$full_file = $abs_norm . ltrim( $rel_file, '/' );
			if ( file_exists( $full_file ) && is_file( $full_file ) ) {
				$actual_md5      = md5_file( $full_file );
				$en_expected_md5 = isset( $en_checksums[ $rel_file ] ) ? (string) $en_checksums[ $rel_file ] : null;
				if ( $actual_md5 !== false && $actual_md5 !== $expected_md5 && $actual_md5 !== $en_expected_md5 ) {
					if ( ! $this->is_benign_localized_core_file( $rel_file, $full_file, (string) $expected_md5, $locale, $en_expected_md5 ) ) {
						$modified[] = $rel_file;
					}
				}
			}
		}

		// 2. Unauthorized PHP files inside wp-admin and wp-includes.
		$scan_dirs = [ 'wp-admin', 'wp-includes' ];
		foreach ( $scan_dirs as $dir ) {
			$target_dir = $abs_norm . $dir;
			if ( ! is_dir( $target_dir ) ) {
				continue;
			}
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $target_dir, FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $iterator as $file_info ) {
				if ( ! $file_info->isFile() || strtolower( $file_info->getExtension() ) !== 'php' ) {
					continue;
				}
				$full_p = wp_normalize_path( $file_info->getPathname() );
				$rel_p  = ltrim( substr( $full_p, strlen( $abs_norm ) ), '/' );
				if ( ! isset( $checksums[ $rel_p ] ) ) {
					$unknown[] = $rel_p;
				}
			}
		}

		// 3. Scan /uploads/ for rogue PHP files and heuristic web shells (ignoring harmless silence-is-golden index.php stubs).
		$upload_dir  = wp_upload_dir();
		$uploads_abs = trailingslashit( wp_normalize_path( $upload_dir['basedir'] ) );
		if ( is_dir( $uploads_abs ) ) {
			$dir_iter = new RecursiveDirectoryIterator( $uploads_abs, FilesystemIterator::SKIP_DOTS );
			$filter   = new RecursiveCallbackFilterIterator(
				$dir_iter,
				function ( $current ) {
					if ( $current->isDir() && strtolower( $current->getFilename() ) === 'cache' ) {
						return false;
					}
					return true;
				}
			);
			$up_iter = new RecursiveIteratorIterator( $filter );
			foreach ( $up_iter as $file_info ) {
				if ( ! $file_info->isFile() ) {
					continue;
				}
				$ext = strtolower( $file_info->getExtension() );
				if ( in_array( $ext, [ 'php', 'php5', 'php7', 'php8', 'phtml', 'phar' ], true ) ) {
					$full_p = wp_normalize_path( $file_info->getPathname() );
					if ( strtolower( $file_info->getFilename() ) === 'index.php' && $this->is_harmless_index_stub( $full_p, (int) $file_info->getSize() ) ) {
						continue;
					}
					$rel_p       = 'uploads/' . ltrim( substr( $full_p, strlen( $uploads_abs ) ), '/' );
					$reason      = $this->inspect_file_for_webshell( $full_p ) ?? __( 'Executable PHP file inside uploads directory', 'frankwall' );
					$webshells[] = $rel_p . ' (' . $reason . ')';
				}
			}
		}

		// 4. Compare wp-content plugins/themes against local baseline snapshot (if created).
		$baseline = get_option( $this->baseline_option, null );
		if ( is_array( $baseline ) && ! empty( $baseline['files'] ) && is_array( $baseline['files'] ) ) {
			$current_hashes = $this->collect_wpcontent_php_hashes();
			foreach ( $current_hashes as $rel_p => $md5 ) {
				$full_target = $this->resolve_baseline_full_path( $rel_p );
				if ( ! isset( $baseline['files'][ $rel_p ] ) ) {
					$content_alerts[] = '[NEW] ' . $rel_p;
					$shell_hit        = $this->inspect_file_for_webshell( $full_target );
					if ( $shell_hit !== null ) {
						$webshells[] = $rel_p . ' (' . $shell_hit . ')';
					}
				} elseif ( $baseline['files'][ $rel_p ] !== $md5 ) {
					$content_alerts[] = '[MODIFIED] ' . $rel_p;
					$shell_hit        = $this->inspect_file_for_webshell( $full_target );
					if ( $shell_hit !== null ) {
						$webshells[] = $rel_p . ' (' . $shell_hit . ')';
					}
				}
			}
		}

		$has_anomalies = ( ! empty( $modified ) || ! empty( $unknown ) || ! empty( $content_alerts ) || ! empty( $webshells ) );

		$report = [
			'status'         => $has_anomalies ? 'warning' : 'clean',
			'version'        => $wp_version,
			'checked'        => time(),
			'modified'       => array_slice( $modified, 0, 50 ),
			'unknown'        => array_slice( $unknown, 0, 50 ),
			'content_alerts' => array_slice( $content_alerts, 0, 50 ),
			'webshells'      => array_slice( $webshells, 0, 50 ),
		];

		update_option( $this->fim_option, $report, false );

		if ( $has_anomalies ) {
			$this->telemetry->send_alert(
				'fim_alert',
				__( 'Core & Content File Integrity Anomaly Detected', 'frankwall' ),
				sprintf(
					'Modified core: %d | Unknown core PHP: %d | wp-content drift: %d | Heuristic web shells: %d.',
					count( $report['modified'] ),
					count( $report['unknown'] ),
					count( $report['content_alerts'] ),
					count( $report['webshells'] )
				)
			);
		}

		return $report;
	}
}