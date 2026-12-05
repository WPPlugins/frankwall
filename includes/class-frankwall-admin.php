<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class FrankWall_Admin {

	private FrankWall_Config $config;
	private FrankWall_Geo $geo;
	private FrankWall_Telemetry $telemetry;
	private FrankWall_Perimeter $perimeter;
	private FrankWall_Camouflage $camouflage;
	private FrankWall_Hardening $hardening;
	private FrankWall_Auth $auth;
	private FrankWall_UEBA $ueba;
	private FrankWall_FIM $fim;
	private string $plugin_file;
	private string $version;

	public function __construct(
		string $plugin_file,
		string $version,
		FrankWall_Config $config,
		FrankWall_Geo $geo,
		FrankWall_Telemetry $telemetry,
		FrankWall_Perimeter $perimeter,
		FrankWall_Camouflage $camouflage,
		FrankWall_Hardening $hardening,
		FrankWall_Auth $auth,
		FrankWall_UEBA $ueba,
		FrankWall_FIM $fim
	) {
		$this->plugin_file = $plugin_file;
		$this->version     = $version;
		$this->config      = $config;
		$this->geo         = $geo;
		$this->telemetry   = $telemetry;
		$this->perimeter   = $perimeter;
		$this->camouflage  = $camouflage;
		$this->hardening   = $hardening;
		$this->auth        = $auth;
		$this->ueba        = $ueba;
		$this->fim         = $fim;
	}

	public function register_hooks(): void {
		add_action( 'admin_menu', [ $this, 'register_menu' ] );
		add_action( 'admin_init', [ $this, 'register_settings' ] );
		add_action( 'admin_init', [ $this, 'handle_logs_bulk_action' ] );
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_assets' ] );
		add_filter( 'plugin_action_links_' . plugin_basename( $this->plugin_file ), [ $this, 'add_plugin_links' ] );
		add_action( 'wp_dashboard_setup', [ $this, 'register_dashboard_widget' ] );

		add_action( 'wp_ajax_frankwall_telemetry_data', [ $this, 'ajax_telemetry_data' ] );

		add_action( 'admin_post_frankwall_unlock', [ $this, 'handle_manual_unlock' ] );
		add_action( 'admin_post_frankwall_ban_ip', [ $this, 'handle_manual_ban' ] );
		add_action( 'admin_post_frankwall_reset_stats', [ $this, 'handle_reset_stats' ] );
		add_action( 'admin_post_frankwall_run_fim', [ $this, 'handle_run_fim' ] );
		add_action( 'admin_post_frankwall_snapshot_wpcontent', [ $this, 'handle_snapshot_wpcontent' ] );
		add_action( 'admin_post_frankwall_export_json', [ $this, 'handle_export_json' ] );
		add_action( 'admin_post_frankwall_import_json', [ $this, 'handle_import_json' ] );
		add_action( 'admin_post_frankwall_download_digest', [ $this, 'handle_download_digest' ] );
		add_action( 'admin_post_frankwall_send_test_digest', [ $this, 'handle_send_test_digest' ] );
		add_action( 'admin_post_frankwall_train_suspect', [ $this, 'handle_train_suspect' ] );
		add_action( 'admin_post_frankwall_clear_suspects', [ $this, 'handle_clear_suspects' ] );
		add_action( 'admin_post_frankwall_reset_user_model', [ $this, 'handle_reset_user_model' ] );
	}

	private function get_threat_palette(): array {
		$palette = [];
		foreach ( FrankWall_Config::get_threat_categories() as $key => $meta ) {
			$palette[ $key ] = [
				'name'  => $meta['name'],
				'color' => $meta['hex'],
			];
		}
		return $palette;
	}

	public function add_plugin_links( array $links ): array {
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall' ) ) . '">' . esc_html__( 'Rules of Engagement', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-investigations' ) ) . '">' . esc_html__( 'Investigations & Suspects', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-telemetry' ) ) . '">' . esc_html__( 'Telemetry', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-fim' ) ) . '">' . esc_html__( 'Core Integrity', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-logs' ) ) . '">' . esc_html__( 'Engagement Logs', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-matrix' ) ) . '">' . esc_html__( 'Threat Matrix', 'frankwall' ) . '</a>';
		$links[] = '<a href="' . esc_url( admin_url( 'admin.php?page=frankwall-help' ) ) . '">' . esc_html__( 'Help & Guide', 'frankwall' ) . '</a>';
		return $links;
	}

	public function register_menu(): void {
		add_menu_page(
			__( 'FrankWall — Rules of Engagement', 'frankwall' ),
			'FrankWall',
			'manage_options',
			'frankwall',
			[ $this, 'render_rules_page' ],
			'dashicons-shield-alt',
			26
		);

		add_submenu_page( 'frankwall', __( 'Rules of Engagement', 'frankwall' ), __( 'Rules of Engagement', 'frankwall' ), 'manage_options', 'frankwall', [ $this, 'render_rules_page' ] );
		add_submenu_page( 'frankwall', __( 'Investigations & Suspects', 'frankwall' ), __( 'Investigations & Suspects', 'frankwall' ), 'manage_options', 'frankwall-investigations', [ $this, 'render_investigations_page' ] );
		add_submenu_page( 'frankwall', __( 'Telemetry & WGS84 Radar', 'frankwall' ), __( 'Telemetry & Radar', 'frankwall' ), 'manage_options', 'frankwall-telemetry', [ $this, 'render_telemetry_page' ] );
		add_submenu_page( 'frankwall', __( 'Core File Integrity Monitor', 'frankwall' ), __( 'Core Integrity', 'frankwall' ), 'manage_options', 'frankwall-fim', [ $this, 'render_fim_page' ] );
		add_submenu_page( 'frankwall', __( 'Engagement Logs', 'frankwall' ), __( 'Engagement Logs', 'frankwall' ), 'manage_options', 'frankwall-logs', [ $this, 'render_logs_page' ] );
		add_submenu_page( 'frankwall', __( 'Threat & Countermeasure Matrix', 'frankwall' ), __( 'Threat Matrix', 'frankwall' ), 'manage_options', 'frankwall-matrix', [ $this, 'render_matrix_page' ] );
		add_submenu_page( 'frankwall', __( 'Help, User Guide & Consulting', 'frankwall' ), __( 'Help & Guide', 'frankwall' ), 'manage_options', 'frankwall-help', [ $this, 'render_help_page' ] );
	}

	public function enqueue_assets( string $hook_suffix ): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		if ( strpos( $hook_suffix, 'frankwall' ) !== false ) {
			wp_enqueue_style(
				'frankwall-admin-css',
				plugins_url( 'assets/css/frankwall-admin.css', $this->plugin_file ),
				[],
				$this->version
			);
		}

		$maps_opted_in = $this->config->is_enabled( 'enable_external_geoip' );

		if ( $maps_opted_in && ( $hook_suffix === 'index.php' || $hook_suffix === 'frankwall_page_frankwall-telemetry' ) ) {
			wp_enqueue_style(
				'frankwall-leaflet-css',
				plugins_url( 'assets/vendor/leaflet.css', $this->plugin_file ),
				[],
				'1.9.4'
			);
			wp_enqueue_script(
				'frankwall-leaflet-js',
				plugins_url( 'assets/vendor/leaflet.js', $this->plugin_file ),
				[],
				'1.9.4',
				true
			);
		}

		if ( $maps_opted_in && $hook_suffix === 'index.php' ) {
			wp_enqueue_script(
				'frankwall-dashboard-map-js',
				plugins_url( 'assets/js/frankwall-dashboard-map.js', $this->plugin_file ),
				[ 'frankwall-leaflet-js' ],
				$this->version,
				true
			);
		}

		if ( $hook_suffix === 'frankwall_page_frankwall-telemetry' ) {
			wp_enqueue_script(
				'frankwall-plotly-js',
				plugins_url( 'assets/vendor/plotly.min.js', $this->plugin_file ),
				[],
				'2.35.2',
				true
			);

			$deps = [ 'frankwall-plotly-js' ];
			if ( $maps_opted_in ) {
				$deps[] = 'frankwall-leaflet-js';
			}

			wp_enqueue_script(
				'frankwall-telemetry-js',
				plugins_url( 'assets/js/frankwall-telemetry.js', $this->plugin_file ),
				$deps,
				$this->version,
				true
			);

			wp_localize_script(
				'frankwall-telemetry-js',
				'frankwallTelemetryConfig',
				[
					'initialData'   => $this->build_telemetry_payload(),
					'ajaxUrl'       => admin_url( 'admin-ajax.php' ),
					'ajaxNonce'     => wp_create_nonce( 'frankwall_telemetry_live_nonce' ),
					'mapsEnabled'   => $maps_opted_in,
					'timelineTitle' => __( 'Blocked Attacks Timeline (Last 14 Days) — Click a series to filter', 'frankwall' ),
					'timelineYAxis' => __( 'Blocked Requests', 'frankwall' ),
					'pieTitle'      => __( 'Category Distribution — Click slice to filter', 'frankwall' ),
				]
			);
		}
	}

	public function sanitize_settings_callback( $input ): array {
		return $this->config->sanitize(
			$input,
			$this->geo,
			function ( array $saved ): void {
				$this->hardening->update_uploads_htaccess( ! empty( $saved['block_php_uploads'] ) );
				$this->camouflage->update_root_htaccess( ! empty( $saved['enable_camouflage'] ) );
				$this->telemetry->sync_weekly_cron();
			}
		);
	}

	public function register_settings(): void {
		register_setting(
			'frankwall_group',
			$this->config->get_option_name(),
			[
				'type'              => 'array',
				'sanitize_callback' => [ $this, 'sanitize_settings_callback' ],
			]
		);

		add_settings_section( 'frankwall_sec_decoy', __( 'Camouflage & Active Decoys (CMS Cloaking & Traps)', 'frankwall' ), '__return_false', 'frankwall_tab_perimeter' );
		add_settings_section( 'frankwall_sec_perimeter', __( 'Perimeter Shield (Network, HTTP, User-Agent, Queries)', 'frankwall' ), '__return_false', 'frankwall_tab_perimeter' );

		add_settings_section( 'frankwall_sec_surface', __( 'Core Hardening & Attack Surface Reduction', 'frankwall' ), '__return_false', 'frankwall_tab_surface' );

		add_settings_section( 'frankwall_sec_totp', __( 'Two-Factor Authentication (TOTP / Authenticator)', 'frankwall' ), '__return_false', 'frankwall_tab_auth' );
		add_settings_section( 'frankwall_sec_ueba', __( 'Behavioral Analytics & Per-User Perceptron (UEBA)', 'frankwall' ), '__return_false', 'frankwall_tab_auth' );
		add_settings_section( 'frankwall_sec_login', __( 'Access Control, Honeypot & Session Timeout', 'frankwall' ), '__return_false', 'frankwall_tab_auth' );
		add_settings_section( 'frankwall_sec_ratelimit', __( 'Automated Retaliation (Rate Limiting & CIDR Safelist)', 'frankwall' ), '__return_false', 'frankwall_tab_auth' );

		add_settings_section( 'frankwall_sec_geoip', __( 'External Services Opt-In & Geographic Perimeter (GeoIP WGS84)', 'frankwall' ), '__return_false', 'frankwall_tab_alerts' );
		add_settings_section( 'frankwall_sec_alerts', __( 'Anti-Flood Email Alerts & Weekly Digest', 'frankwall' ), '__return_false', 'frankwall_tab_alerts' );

		add_settings_field(
			'enable_camouflage',
			__( 'Cloak wp-content & wp-includes paths', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_decoy',
			[
				'id'          => 'enable_camouflage',
				'description' => __( 'Rewrites public HTML paths wp-content/themes, plugins, uploads, and wp-includes into /assets/templates, /assets/modules, /media, and /core.', 'frankwall' ),
			]
		);
		add_settings_field(
			'hide_wp_footprints',
			__( 'Strip WordPress DOM & HTTP footprints', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_decoy',
			[
				'id'          => 'hide_wp_footprints',
				'description' => __( 'Removes wp-json Link header, RSD, WLW, WP emoji scripts, and renames id="wp-*" attributes to id="app-*".', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_fake_stack',
			__( 'Decoy Stack Fingerprint (ASP.NET / Drupal)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_decoy',
			[
				'id'          => 'enable_fake_stack',
				'description' => __( 'Sends decoy HTTP headers (X-Powered-By: ASP.NET, X-Generator: Drupal 10) and ASP.NET_SessionId cookie to mislead automated scanners.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_canary_paths',
			__( 'Canary Honey-Paths (Scanner Bait Routes)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_decoy',
			[
				'id'          => 'enable_canary_paths',
				'description' => __( 'Immediately quarantines any client requesting /.env, /backup.zip, /db_backup.sql, /phpmyadmin, or /wp-config.php.bak.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_spider_trap',
			__( 'robots.txt Spider Trap + Hidden DOM Link', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_decoy',
			[
				'id'          => 'enable_spider_trap',
				'description' => __( 'Adds Disallow: /trap-door-sys/ to robots.txt and places an invisible footer link: instantly bans crawlers that ignore robots.txt.', 'frankwall' ),
			]
		);

		add_settings_field( 'ban_action', __( 'Response to perimeter intruders', 'frankwall' ), [ $this, 'render_select_ban_action' ], 'frankwall_tab_perimeter', 'frankwall_sec_perimeter' );
		add_settings_field(
			'block_bad_methods',
			__( 'Block anomalous HTTP methods', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_perimeter',
			[
				'id'          => 'block_bad_methods',
				'description' => __( 'Rejects TRACE, TRACK, DEBUG, and non-standard HTTP verbs to prevent Cross-Site Tracing.', 'frankwall' ),
			]
		);
		add_settings_field(
			'block_bad_ua',
			__( 'Hostile User-Agent filter', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_perimeter',
			[
				'id'          => 'block_bad_ua',
				'description' => __( 'Blocks known scanners (WPScan, SQLMap, Nikto, Masscan) and CLI clients (curl, python, wget) on login routes.', 'frankwall' ),
			]
		);
		add_settings_field(
			'block_bad_queries',
			__( 'Query String & Probing Shield', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_perimeter',
			[
				'id'          => 'block_bad_queries',
				'description' => __( 'Neutralizes Path Traversal (../), URL SQL injection payloads, and Null Byte probing.', 'frankwall' ),
			]
		);
		add_settings_field(
			'disable_xmlrpc',
			__( 'Disable XML-RPC', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_perimeter',
			[
				'id'          => 'disable_xmlrpc',
				'description' => __( 'Blocks xmlrpc.php and removes X-Pingback headers without affecting Gutenberg or REST API.', 'frankwall' ),
			]
		);
		add_settings_field(
			'security_headers',
			__( 'Send HTTP Security Headers', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_perimeter',
			'frankwall_sec_perimeter',
			[
				'id'          => 'security_headers',
				'description' => __( 'Applies Content-Security-Policy (frame-ancestors), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.', 'frankwall' ),
			]
		);

		add_settings_field(
			'hide_version',
			__( 'Obscure WordPress version', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'hide_version',
				'description' => __( 'Strips generator meta tags, RSS version, ?ver= query strings, and blocks readme.html / license.txt.', 'frankwall' ),
			]
		);
		add_settings_field(
			'block_php_uploads',
			__( 'Block PHP execution in /uploads/', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'block_php_uploads',
				'description' => __( 'Writes .htaccess rules inside wp-content/uploads to prevent web shell execution.', 'frankwall' ),
			]
		);
		add_settings_field(
			'block_double_ext',
			__( 'Block double-extension uploads', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'block_double_ext',
				'description' => __( 'Rejects disguised file uploads such as image.php.jpg or document.phtml.png.', 'frankwall' ),
			]
		);
		add_settings_field(
			'disallow_file_edit',
			__( 'Disable Dashboard File Editor', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'disallow_file_edit',
				'description' => __( 'Disables theme/plugin PHP editing from wp-admin via capability filtering.', 'frankwall' ),
			]
		);
		add_settings_field(
			'disable_comments',
			__( 'Disable all comments', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'disable_comments',
				'description' => __( 'Removes comment forms, admin menus, and /wp/v2/comments REST endpoints.', 'frankwall' ),
			]
		);
		add_settings_field(
			'block_user_enum',
			__( 'Block user enumeration', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'block_user_enum',
				'description' => __( 'Blocks ?author=N scans, unauthenticated /wp/v2/users REST endpoints, and oEmbed author disclosure.', 'frankwall' ),
			]
		);
		add_settings_field(
			'protect_default_role',
			__( 'Lock default user role & privilege escalation', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_surface',
			'frankwall_sec_surface',
			[
				'id'          => 'protect_default_role',
				'description' => __( 'Prevents silent privilege escalation exploits from changing default_role, enabling public registration, or creating/promoting rogue administrators.', 'frankwall' ),
			]
		);

		add_settings_field(
			'enable_totp',
			__( 'Enable Authenticator App (TOTP)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_totp',
			[
				'id'          => 'enable_totp',
				'description' => __( 'Allows users to pair a TOTP app (RFC 6238) from their Profile (via QR or mobile deep-link) and adds the 6-digit code field at login.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enforce_admin_totp',
			__( 'Require 2FA for Administrators', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_totp',
			[
				'id'          => 'enforce_admin_totp',
				'description' => __( 'Displays a persistent high-priority notice and dashboard QR setup widget until every administrator enables TOTP on their account.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_sudo_mode',
			__( 'Sudo Mode (2FA Step-Up for Sensitive Admin Areas)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_totp',
			[
				'id'          => 'enable_sudo_mode',
				'description' => __( 'Requires re-confirming the 6-digit Authenticator code every 15 minutes before accessing user creation, plugin/theme editors, general settings, or FrankWall rules.', 'frankwall' ),
			]
		);

		add_settings_field(
			'enable_ueba',
			__( 'Enable Per-User Adaptive Perceptron (15 features)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_ueba',
			[
				'id'          => 'enable_ueba',
				'description' => __( 'Scores every login and session (Impossible Travel, ASN/ISP, timezone, screen size, form timing, multi-signal device shifts, and mid-session hijacking) and populates Investigations & Suspects.', 'frankwall' ),
			]
		);
		add_settings_field(
			'ueba_block_threshold',
			__( 'Automatic block threshold (%)', 'frankwall' ),
			[ $this, 'render_number' ],
			'frankwall_tab_auth',
			'frankwall_sec_ueba',
			[
				'id'          => 'ueba_block_threshold',
				'min'         => 50,
				'max'         => 99,
				'description' => __( 'Risk score percentage above which login is blocked even with a valid password (recommended: 80%).', 'frankwall' ),
			]
		);

		add_settings_field(
			'generic_login_errors',
			__( 'Generic login error messages', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'generic_login_errors',
				'description' => __( 'Never reveals whether a username exists or only the password was wrong.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_honeypot',
			__( 'Login Form Honeypot Trap', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'enable_honeypot',
				'description' => __( 'Invisible bait field in the login form to catch automated credential-stuffing bots immediately.', 'frankwall' ),
			]
		);
		add_settings_field(
			'rename_login',
			__( 'Custom Login URL Slug', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'rename_login',
				'description' => __( 'Hides /wp-login.php behind a secret slug and blocks direct standard login requests.', 'frankwall' ),
			]
		);
		add_settings_field( 'login_slug', __( 'Secret login slug', 'frankwall' ), [ $this, 'render_text_slug' ], 'frankwall_tab_auth', 'frankwall_sec_login' );
		add_settings_field(
			'enable_idle_timeout',
			__( 'Idle Session Logout', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'enable_idle_timeout',
				'description' => __( 'Automatically logs out authenticated sessions after prolonged inactivity.', 'frankwall' ),
			]
		);
		add_settings_field(
			'idle_timeout_minutes',
			__( 'Inactivity threshold (minutes)', 'frankwall' ),
			[ $this, 'render_number' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'idle_timeout_minutes',
				'min'         => 5,
				'max'         => 1440,
				'description' => __( 'Minutes of inactivity before automatic logout.', 'frankwall' ),
			]
		);
		add_settings_field(
			'strict_session_subnet',
			__( 'Strict Session Subnet Lock (/24 IPv4 / /48 IPv6)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_login',
			[
				'id'          => 'strict_session_subnet',
				'description' => __( 'Immediately terminates active sessions if the network subnet (/24 or /48) changes mid-session (recommended for fixed office/VPN connections).', 'frankwall' ),
			]
		);

		add_settings_field(
			'enable_rate_limit',
			__( 'Enable Rate Limiting', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_auth',
			'frankwall_sec_ratelimit',
			[
				'id'          => 'enable_rate_limit',
				'description' => __( 'Temporarily quarantines IPs and usernames after repeated failed login attempts.', 'frankwall' ),
			]
		);
		add_settings_field(
			'max_login_attempts',
			__( 'Max allowed attempts', 'frankwall' ),
			[ $this, 'render_number' ],
			'frankwall_tab_auth',
			'frankwall_sec_ratelimit',
			[
				'id'          => 'max_login_attempts',
				'min'         => 2,
				'max'         => 20,
				'description' => __( 'Consecutive failures tolerated before lockout.', 'frankwall' ),
			]
		);
		add_settings_field(
			'lockout_duration',
			__( 'Lockout duration (minutes)', 'frankwall' ),
			[ $this, 'render_number' ],
			'frankwall_tab_auth',
			'frankwall_sec_ratelimit',
			[
				'id'          => 'lockout_duration',
				'min'         => 1,
				'max'         => 1440,
				'description' => __( 'Quarantine duration in minutes before retrying.', 'frankwall' ),
			]
		);
		add_settings_field( 'whitelist_ips', __( 'Safelist — Whitelisted IPs / CIDR', 'frankwall' ), [ $this, 'render_textarea_whitelist' ], 'frankwall_tab_auth', 'frankwall_sec_ratelimit' );

		add_settings_field(
			'enable_external_geoip',
			__( 'Enable External GeoIP & OpenStreetMap Tiles (Opt-In)', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_alerts',
			'frankwall_sec_geoip',
			[
				'id'          => 'enable_external_geoip',
				'description' => __( 'Explicit consent: allows resolving public IP addresses via ipwho.is (24h local cache) and loading OpenStreetMap tiles in admin maps. Disabled by default.', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_geoip',
			__( 'Enable GeoIP Login Filter', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_alerts',
			'frankwall_sec_geoip',
			[
				'id'          => 'enable_geoip',
				'description' => __( 'Restricts login and wp-admin access to authorized countries only (requires External GeoIP opt-in above).', 'frankwall' ),
			]
		);
		add_settings_field( 'allowed_countries', __( 'Authorized countries (ISO codes)', 'frankwall' ), [ $this, 'render_text_countries' ], 'frankwall_tab_alerts', 'frankwall_sec_geoip' );

		add_settings_field(
			'enable_email_alerts',
			__( 'Instant anti-flood email alerts', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_alerts',
			'frankwall_sec_alerts',
			[
				'id'          => 'enable_email_alerts',
				'description' => __( 'Sends an alert on new admin IP login, decoy trap trigger, 2FA failure, high UEBA risk, or FIM anomaly (max 1 every 30 min per type).', 'frankwall' ),
			]
		);
		add_settings_field(
			'enable_weekly_digest',
			__( 'Automated weekly digest to administrators', 'frankwall' ),
			[ $this, 'render_checkbox' ],
			'frankwall_tab_alerts',
			'frankwall_sec_alerts',
			[
				'id'          => 'enable_weekly_digest',
				'description' => __( 'Sends a weekly summary of neutralized threats (last 7 days) via WP-Cron to site administrators.', 'frankwall' ),
			]
		);
		add_settings_field( 'alert_email', __( 'Primary alert email address', 'frankwall' ), [ $this, 'render_text_alert_email' ], 'frankwall_tab_alerts', 'frankwall_sec_alerts' );
	}

	public function render_select_ban_action(): void {
		$current = $this->config->get( 'ban_action', 'loopback' );
		$opt     = $this->config->get_option_name();
		?>
		<select name="<?php echo esc_attr( $opt ); ?>[ban_action]">
			<option value="loopback" <?php selected( $current, 'loopback' ); ?>><?php esc_html_e( 'Loopback Redirect (302 -> local loopback) — Return to sender', 'frankwall' ); ?></option>
			<option value="403" <?php selected( $current, '403' ); ?>><?php esc_html_e( 'Standard Block (HTTP 403 Forbidden)', 'frankwall' ); ?></option>
		</select>
		<p class="description"><?php esc_html_e( 'Action applied to perimeter blocks and decoy traps. Private networks automatically receive HTTP 403.', 'frankwall' ); ?></p>
		<?php
	}

	public function render_checkbox( array $args ): void {
		$id  = $args['id'];
		$opt = $this->config->get_option_name();
		echo '<label>';
		echo '<input type="checkbox" name="' . esc_attr( $opt ) . '[' . esc_attr( $id ) . ']" value="1" ' . checked( $this->config->is_enabled( $id ), true, false ) . ' />';
		echo ' ' . esc_html( $args['description'] );
		echo '</label>';
	}

	public function render_number( array $args ): void {
		$id  = $args['id'];
		$opt = $this->config->get_option_name();
		$val = (int) $this->config->get( $id, 5 );
		echo '<input type="number" class="small-text" min="' . esc_attr( (string) (int) $args['min'] ) . '" max="' . esc_attr( (string) (int) $args['max'] ) . '" name="' . esc_attr( $opt ) . '[' . esc_attr( $id ) . ']" value="' . esc_attr( (string) $val ) . '" />';
		echo '<p class="description">' . esc_html( $args['description'] ) . '</p>';
	}

	public function render_text_slug(): void {
		$slug        = (string) $this->config->get( 'login_slug', 'safe-harbor' );
		$opt         = $this->config->get_option_name();
		$preview_url = trailingslashit( home_url() ) . '?' . $slug;
		echo '<input type="text" class="regular-text" name="' . esc_attr( $opt ) . '[login_slug]" value="' . esc_attr( $slug ) . '" />';
		echo '<p class="description">' . esc_html__( 'Active login URL:', 'frankwall' ) . ' <code>' . esc_html( $preview_url ) . '</code></p>';
	}

	public function render_textarea_whitelist(): void {
		$val   = (string) $this->config->get( 'whitelist_ips', '' );
		$opt   = $this->config->get_option_name();
		$my_ip = $this->geo->get_client_ip();
		echo '<textarea class="large-text code" rows="4" style="max-width:460px;" name="' . esc_attr( $opt ) . '[whitelist_ips]" placeholder="203.0.113.10&#10;198.51.100.0/24">' . esc_textarea( $val ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'One IPv4, IPv6, or CIDR block per line. Listed IPs bypass blocks, traps, and GeoIP. Your current IP:', 'frankwall' ) . ' <code>' . esc_html( $my_ip ) . '</code></p>';
	}

	public function render_text_countries(): void {
		$val      = (string) $this->config->get( 'allowed_countries', 'IT' );
		$opt      = $this->config->get_option_name();
		$my_ip    = $this->geo->get_client_ip();
		$geo_info = $this->geo->resolve_ip( $my_ip );
		$loc      = $geo_info['city'] ? $geo_info['city'] . ', ' . $geo_info['country'] : $geo_info['country'];

		echo '<input type="text" class="regular-text" name="' . esc_attr( $opt ) . '[allowed_countries]" value="' . esc_attr( $val ) . '" placeholder="IT, CH, SM" />';
		echo '<p class="description">' . esc_html__( 'Comma-separated ISO 3166-1 alpha-2 codes. Detected current location:', 'frankwall' ) . ' <code>' . esc_html( $my_ip ) . '</code> (<strong>' . esc_html( $loc ) . '</strong>).</p>';
	}

	public function render_text_alert_email(): void {
		$val      = (string) $this->config->get( 'alert_email', get_option( 'admin_email', '' ) );
		$opt      = $this->config->get_option_name();
		$test_url = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_send_test_digest' ), 'frankwall_send_test_digest_action' );
		echo '<div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">';
		echo '<input type="email" class="regular-text" name="' . esc_attr( $opt ) . '[alert_email]" value="' . esc_attr( $val ) . '" />';
		echo '<a href="' . esc_url( $test_url ) . '" class="button button-secondary">' . esc_html__( 'Send Test Report Now', 'frankwall' ) . '</a>';
		echo '</div>';
		echo '<p class="description">' . esc_html__( 'Recipient email for instant alerts (weekly digests are also sent to all Administrator users).', 'frankwall' ) . '</p>';
	}

	private function render_header( string $sottotitolo ): void {
		?>
		<div style="background:#1d2327; color:#f0f0f1; padding:16px 22px; margin-bottom:18px; border-left:4px solid #d63638;">
			<h1 style="color:#ffffff; margin:0 0 4px; padding:0; font-size:22px;">
				<span class="dashicons dashicons-shield-alt" style="font-size:24px; width:24px; height:24px; margin-right:8px; vertical-align:middle; color:#d63638;"></span>
				FrankWall — <?php echo esc_html( $sottotitolo ); ?>
			</h1>
			<p style="margin:0; color:#c3c4c7; font-size:13px;">
				<?php esc_html_e( 'Zero compromise perimeter defense, behavioral UEBA analytics, and active counter-reconnaissance.', 'frankwall' ); ?>
			</p>
		</div>
		<?php
	}

	public function render_rules_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		$rules_tabs = [
			'perimeter' => __( '1. Perimeter & Decoys', 'frankwall' ),
			'surface'   => __( '2. Core & Surface', 'frankwall' ),
			'auth'      => __( '3. Auth, 2FA & UEBA', 'frankwall' ),
			'alerts'    => __( '4. GeoIP, Alerts & Backup', 'frankwall' ),
		];

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'perimeter';
		if ( ! isset( $rules_tabs[ $active_tab ] ) ) {
			$active_tab = 'perimeter';
		}

		$export_url = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_export_json' ), 'frankwall_export_json_action' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$import_status = isset( $_GET['import_status'] ) ? sanitize_key( wp_unslash( $_GET['import_status'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$digest_test = isset( $_GET['digest_test'] ) ? sanitize_key( wp_unslash( $_GET['digest_test'] ) ) : '';
		$opt_name    = $this->config->get_option_name();
		?>
		<div class="wrap">
			<?php
			$this->render_header(
				sprintf(
					/* translators: %s: plugin version */
					__( 'Rules of Engagement (v%s)', 'frankwall' ),
					$this->version
				)
			);
			?>
			<?php settings_errors(); ?>

			<?php if ( $import_status !== '' ) : ?>
				<?php if ( $import_status === 'ok' ) : ?>
					<div class="notice notice-success is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'JSON configuration imported and applied successfully.', 'frankwall' ); ?></p></div>
				<?php else : ?>
					<div class="notice notice-error is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'Invalid or corrupted JSON file. Import aborted.', 'frankwall' ); ?></p></div>
				<?php endif; ?>
			<?php endif; ?>

			<?php if ( $digest_test === 'sent' ) : ?>
				<div class="notice notice-success is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'Test executive security digest sent to configured administrators.', 'frankwall' ); ?></p></div>
			<?php elseif ( $digest_test === 'err' ) : ?>
				<div class="notice notice-error is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'Unable to send test digest. Verify the alert email address or server mail configuration.', 'frankwall' ); ?></p></div>
			<?php endif; ?>

			<?php if ( get_option( 'permalink_structure' ) === '' ) : ?>
				<div class="notice notice-warning">
					<p><strong><?php esc_html_e( 'Tactical Note (Permalinks):', 'frankwall' ); ?></strong> <?php esc_html_e( 'Permalinks are currently set to Plain. To use a custom login slug or path camouflage, enable pretty permalinks in', 'frankwall' ); ?> <a href="<?php echo esc_url( admin_url( 'options-permalink.php' ) ); ?>"><?php esc_html_e( 'Settings → Permalinks', 'frankwall' ); ?></a>.</p>
				</div>
			<?php endif; ?>

			<nav class="nav-tab-wrapper wp-clearfix" style="margin-bottom:18px;">
				<?php foreach ( $rules_tabs as $tab_key => $tab_label ) : ?>
					<a href="<?php echo esc_url( admin_url( 'admin.php?page=frankwall&tab=' . $tab_key ) ); ?>" class="nav-tab <?php echo $active_tab === $tab_key ? 'nav-tab-active' : ''; ?>">
						<?php echo esc_html( $tab_label ); ?>
					</a>
				<?php endforeach; ?>
			</nav>

			<form method="post" action="options.php">
				<?php settings_fields( 'frankwall_group' ); ?>
				<input type="hidden" name="<?php echo esc_attr( $opt_name ); ?>[_active_tab]" value="<?php echo esc_attr( $active_tab ); ?>" />
				<?php
				do_settings_sections( 'frankwall_tab_' . $active_tab );
				submit_button( __( 'Apply Rules of Engagement', 'frankwall' ) );
				?>
			</form>

			<?php if ( $active_tab === 'auth' ) : ?>
				<div style="background:#fff; border:1px solid #c3c4c7; border-left:4px solid #2271b1; padding:12px 16px; margin-top:16px;">
					<p style="margin:0;">
						<?php esc_html_e( 'Configure Two-Factor Authentication (including mobile deep-link) in your', 'frankwall' ); ?>
						<a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><strong><?php esc_html_e( 'User Profile', 'frankwall' ); ?></strong></a>.
					</p>
				</div>
			<?php endif; ?>

			<?php if ( $active_tab === 'alerts' ) : ?>
				<hr style="margin:28px 0;">
				<h2><?php esc_html_e( 'Export & Import Rules of Engagement (JSON)', 'frankwall' ); ?></h2>
				<p class="description" style="margin-bottom:14px;"><?php esc_html_e( 'Transfer this security profile across other WordPress installations protected by FrankWall.', 'frankwall' ); ?></p>
				<div style="background:#fff; border:1px solid #c3c4c7; padding:16px 20px; display:flex; gap:24px; align-items:center; flex-wrap:wrap;">
					<div>
						<a href="<?php echo esc_url( $export_url ); ?>" class="button button-secondary"><?php esc_html_e( 'Export Rules (.json)', 'frankwall' ); ?></a>
					</div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" enctype="multipart/form-data" style="display:flex; gap:10px; align-items:center;">
						<input type="hidden" name="action" value="frankwall_import_json" />
						<?php wp_nonce_field( 'frankwall_import_json_action' ); ?>
						<input type="file" name="frankwall_json_file" accept=".json,application/json" required />
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Import JSON', 'frankwall' ); ?></button>
					</form>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	public function render_investigations_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$trained_flag = isset( $_GET['trained'] ) ? sanitize_key( wp_unslash( $_GET['trained'] ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$queue_cleared = isset( $_GET['queue_cleared'] );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$model_reset = isset( $_GET['model_reset'] );

		$suspects  = $this->ueba->get_suspects();
		$clear_url = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_clear_suspects' ), 'frankwall_clear_suspects_action' );
		$users     = get_users(
			[
				'role__in' => [ 'administrator', 'editor', 'author' ],
				'orderby'  => 'ID',
				'order'    => 'ASC',
			]
		);
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Investigations & Suspects — Behavioral Perceptron', 'frankwall' ) ); ?>

			<?php if ( $trained_flag !== '' ) : ?>
				<div class="notice notice-success is-dismissible">
					<p><strong>FrankWall UEBA:</strong> <?php echo esc_html( $trained_flag === 'intruder' ? __( 'Perceptron weights updated via supervised feedback (Intrusion confirmed + IP banned for 24h). Event cleared from queue.', 'frankwall' ) : __( 'Perceptron weights updated via supervised feedback (Legitimate behavior learned). Event cleared from queue.', 'frankwall' ) ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( $queue_cleared ) : ?>
				<div class="notice notice-info is-dismissible">
					<p><strong>FrankWall UEBA:</strong> <?php esc_html_e( 'Pending suspect review queue cleared.', 'frankwall' ); ?></p>
				</div>
			<?php endif; ?>

			<?php if ( $model_reset ) : ?>
				<div class="notice notice-info is-dismissible">
					<p><strong>FrankWall UEBA:</strong> <?php esc_html_e( 'User behavioral model reset to initial prior weights.', 'frankwall' ); ?></p>
				</div>
			<?php endif; ?>

			<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:10px;">
				<h3 style="margin:0;"><?php esc_html_e( 'Pending Suspects & Behavioral Anomalies', 'frankwall' ); ?></h3>
				<?php if ( ! empty( $suspects ) ) : ?>
					<a href="<?php echo esc_url( $clear_url ); ?>" class="button button-secondary"><?php esc_html_e( 'Clear Queue', 'frankwall' ); ?></a>
				<?php endif; ?>
			</div>

			<?php if ( empty( $suspects ) ) : ?>
				<div style="background:#fff; border:1px solid #c3c4c7; border-left:4px solid #00a32a; padding:14px 18px; margin-bottom:24px;">
					<p style="margin:0; color:#00a32a;"><strong><?php esc_html_e( 'No suspects awaiting review.', 'frankwall' ); ?></strong> <?php esc_html_e( 'All recent logins and sessions match learned behavioral baselines.', 'frankwall' ); ?></p>
				</div>
			<?php else : ?>
				<table class="widefat striped" style="margin-bottom:28px;">
					<thead>
						<tr>
							<th style="width:14%;"><?php esc_html_e( 'Time / User', 'frankwall' ); ?></th>
							<th style="width:14%;"><?php esc_html_e( 'Risk Index', 'frankwall' ); ?></th>
							<th style="width:22%;"><?php esc_html_e( 'Origin / ISP / Timezone', 'frankwall' ); ?></th>
							<th style="width:28%;"><?php esc_html_e( 'Perceptron Risk Factors', 'frankwall' ); ?></th>
							<th style="width:22%;"><?php esc_html_e( 'Supervised Training', 'frankwall' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $suspects as $s ) : ?>
							<?php
							$pct       = (int) ( $s['score_pct'] ?? 0 );
							$bar_width = min( 100, max( 0, $pct ) );
							$bar_color = $pct >= 75 ? '#d63638' : '#dba617';
							$legit_url = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_train_suspect&verdict=legit&id=' . rawurlencode( (string) ( $s['id'] ?? '' ) ) ), 'frankwall_train_suspect_action' );
							$intr_url  = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_train_suspect&verdict=intruder&id=' . rawurlencode( (string) ( $s['id'] ?? '' ) ) ), 'frankwall_train_suspect_action' );
							$origin    = trim( ( $s['city'] ?? '' ) . ' (' . ( $s['country'] ?? '' ) . ')' );
							$ago_label = sprintf(
								/* translators: %s: human readable time difference */
								__( '%s ago', 'frankwall' ),
								human_time_diff( (int) ( $s['time'] ?? time() ), time() )
							);
							?>
							<tr>
								<td>
									<strong><?php echo esc_html( $s['user_login'] ?? '-' ); ?></strong><br>
									<span style="font-size:12px; color:#646970;"><?php echo esc_html( $ago_label ); ?></span>
								</td>
								<td>
									<strong style="color:<?php echo esc_attr( $bar_color ); ?>; font-size:15px;"><?php echo esc_html( (string) $pct ); ?>%</strong>
									<div style="background:#dcdcde; height:6px; width:100%; margin-top:4px;">
										<div style="background:<?php echo esc_attr( $bar_color ); ?>; height:6px; width:<?php echo esc_attr( (string) $bar_width ); ?>%;"></div>
									</div>
									<span style="font-size:11px; color:#50575e;"><?php echo esc_html( ( $s['status'] ?? '' ) === 'blocked' ? __( 'BLOCKED', 'frankwall' ) : __( 'FLAGGED', 'frankwall' ) ); ?></span>
								</td>
								<td>
									<code><?php echo esc_html( $s['ip'] ?? '-' ); ?></code><br>
									<span style="font-size:12px;"><?php echo esc_html( $origin !== '' ? $origin : '-' ); ?></span><br>
									<span style="font-size:11px; color:#646970;">ISP: <?php echo esc_html( ! empty( $s['isp'] ) ? $s['isp'] : '-' ); ?> | TZ: <?php echo esc_html( $s['tz_info'] ?? '-' ); ?></span>
								</td>
								<td>
									<?php if ( ! empty( $s['reasons'] ) && is_array( $s['reasons'] ) ) : ?>
										<ul style="margin:0; padding-left:16px; font-size:12px;">
											<?php foreach ( $s['reasons'] as $r_label => $r_weight ) : ?>
												<li><?php echo esc_html( $r_label ); ?> <strong>(+<?php echo esc_html( (string) $r_weight ); ?>)</strong></li>
											<?php endforeach; ?>
										</ul>
									<?php endif; ?>
									<div style="font-size:11px; color:#646970; margin-top:4px;">
										UA: <?php echo esc_html( $s['ua_sig'] ?? '-' ); ?> | <?php esc_html_e( 'Screen:', 'frankwall' ); ?> <?php echo esc_html( $s['screen'] ?? '-' ); ?>
										<?php if ( ( $s['dist_km'] ?? 0 ) > 0 ) : ?>
											| &Delta;: <?php echo esc_html( (string) $s['dist_km'] ); ?> km (<?php echo esc_html( (string) $s['speed_kmh'] ); ?> km/h)
										<?php endif; ?>
									</div>
								</td>
								<td>
									<a href="<?php echo esc_url( $legit_url ); ?>" class="button button-small" style="margin-bottom:4px;"><?php esc_html_e( 'Confirm Legitimate', 'frankwall' ); ?></a><br>
									<a href="<?php echo esc_url( $intr_url ); ?>" class="button button-small" style="color:#d63638; border-color:#d63638;"><?php esc_html_e( 'Intruder + Ban IP', 'frankwall' ); ?></a>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<h3><?php esc_html_e( 'Per-User Behavioral Dossier (Perceptron Baseline)', 'frankwall' ); ?></h3>
			<table class="widefat striped">
				<thead>
					<tr>
						<th><?php esc_html_e( 'User', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Learned Samples', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Usual ISPs (ASN)', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Typical Browser / OS', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Known Resolutions', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Avg Form Time', 'frankwall' ); ?></th>
						<th><?php esc_html_e( 'Action', 'frankwall' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $users as $u ) : ?>
						<?php
						$m        = $this->ueba->get_user_model( $u->ID );
						$b        = $m['baseline'];
						$reset_m  = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_reset_user_model&user_id=' . $u->ID ), 'frankwall_reset_model_action' );
						$asn_keys = is_array( $b['asns'] ?? null ) ? array_keys( $b['asns'] ) : [];
						$ua_keys  = is_array( $b['ua_sigs'] ?? null ) ? array_keys( $b['ua_sigs'] ) : [];
						$scr_keys = is_array( $b['screens'] ?? null ) ? array_keys( $b['screens'] ) : [];
						$asns_str = ! empty( $asn_keys ) ? implode( ', ', $asn_keys ) . ( ! empty( $b['last_isp'] ) ? ' (' . $b['last_isp'] . ')' : '' ) : __( 'Learning', 'frankwall' );
						$ua_str   = ! empty( $ua_keys ) ? implode( ', ', $ua_keys ) : '-';
						$scr_str  = ! empty( $scr_keys ) ? implode( ', ', $scr_keys ) : '-';
						$fill_sec = round( ( (int) ( $b['avg_fill_ms'] ?? 4500 ) ) / 1000, 1 ) . 's';
						?>
						<tr>
							<td><strong><?php echo esc_html( $u->user_login ); ?></strong></td>
							<td><code><?php echo esc_html( (string) (int) $m['samples'] ); ?></code></td>
							<td><?php echo esc_html( $asns_str ); ?></td>
							<td><?php echo esc_html( $ua_str ); ?></td>
							<td><?php echo esc_html( $scr_str ); ?></td>
							<td><?php echo esc_html( $fill_sec ); ?></td>
							<td><a href="<?php echo esc_url( $reset_m ); ?>" class="button button-small"><?php esc_html_e( 'Reset Baseline', 'frankwall' ); ?></a></td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	private function build_telemetry_payload(): array {
		$stats         = $this->telemetry->get_stats();
		$total_blocked = $this->telemetry->get_total_blocked();
		$daily_stats   = $this->telemetry->get_daily_stats();
		$labels_map    = $this->telemetry->get_category_labels();
		$series_meta   = $this->get_threat_palette();

		$dates = [];
		for ( $i = 13; $i >= 0; $i-- ) {
			$dates[] = gmdate( 'Y-m-d', strtotime( "-{$i} days" ) );
		}

		$traces     = [];
		$pie_labels = [];
		$pie_values = [];
		$pie_colors = [];
		$pie_keys   = [];

		foreach ( $series_meta as $key => $meta ) {
			$y_values = [];
			foreach ( $dates as $d ) {
				$y_values[] = (int) ( $daily_stats[ $d ][ $key ] ?? 0 );
			}
			$traces[] = [
				'x'        => $dates,
				'y'        => $y_values,
				'name'     => $meta['name'],
				'category' => $key,
				'type'     => 'scatter',
				'mode'     => 'lines+markers',
				'line'     => [ 'width' => 2.5, 'color' => $meta['color'] ],
				'marker'   => [ 'size' => 6 ],
			];

			$cat_total = (int) ( $stats[ $key ] ?? 0 );
			if ( $cat_total > 0 ) {
				$pie_labels[] = $labels_map[ $key ] ?? $meta['name'];
				$pie_values[] = $cat_total;
				$pie_colors[] = $meta['color'];
				$pie_keys[]   = $key;
			}
		}

		if ( empty( $pie_values ) ) {
			$pie_labels = [ __( 'No attacks recorded', 'frankwall' ) ];
			$pie_values = [ 1 ];
			$pie_colors = [ '#dcdcde' ];
			$pie_keys   = [ '' ];
			$pie_empty  = true;
		} else {
			$pie_empty = false;
		}

		if ( ! empty( $stats['last_blocked_at'] ) ) {
			$last_text = sprintf(
				/* translators: %s: human readable time difference */
				__( 'Last engagement: %s ago.', 'frankwall' ),
				'<strong>' . esc_html( human_time_diff( (int) $stats['last_blocked_at'], time() ) ) . '</strong>'
			);
		} else {
			$last_text = esc_html__( 'Perimeter quiet. No intruders logged since last reset.', 'frankwall' );
		}

		return [
			'total_formatted' => number_format_i18n( $total_blocked ),
			'last_text'       => $last_text,
			'markers'         => $this->collect_map_markers( true ),
			'timeline_traces' => $traces,
			'palette'         => $series_meta,
			'pie'             => [
				'labels' => $pie_labels,
				'values' => $pie_values,
				'colors' => $pie_colors,
				'keys'   => $pie_keys,
				'empty'  => $pie_empty,
			],
			'updated_utc'     => gmdate( 'H:i:s' ),
		];
	}

	public function ajax_telemetry_data(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( 'Forbidden', 403 );
		}
		check_ajax_referer( 'frankwall_telemetry_live_nonce', 'nonce' );

		wp_send_json_success( $this->build_telemetry_payload() );
	}

	public function render_telemetry_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$is_reset      = isset( $_GET['reset'] );
		$payload       = $this->build_telemetry_payload();
		$palette       = $this->get_threat_palette();
		$maps_opted_in = $this->config->is_enabled( 'enable_external_geoip' );
		$reset_url     = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_reset_stats' ), 'frankwall_reset_stats_action' );
		$digest_url    = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_download_digest' ), 'frankwall_download_digest_action' );
		$ban_label     = $this->config->get( 'ban_action', 'loopback' ) === 'loopback'
			? __( 'Redirect 302 -> Loopback', 'frankwall' )
			: __( 'HTTP 403 Forbidden', 'frankwall' );
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Telemetry & WGS84 Radar', 'frankwall' ) ); ?>

			<?php if ( $is_reset ) : ?>
				<div class="notice notice-success is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'Counters, Plotly series, and geographic log cleared.', 'frankwall' ); ?></p></div>
			<?php endif; ?>

			<div style="background:#fff; border:1px solid #1d2327; border-left:4px solid #00a32a; padding:14px 20px; margin-bottom:16px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
				<div>
					<h2 style="margin:0 0 4px;"><?php esc_html_e( 'Targets neutralized so far:', 'frankwall' ); ?> <strong id="frankwall-total-blocked"><?php echo esc_html( $payload['total_formatted'] ); ?></strong></h2>
					<p style="margin:0; color:#50575e;">
						<?php esc_html_e( 'Perimeter response:', 'frankwall' ); ?> <code><?php echo esc_html( $ban_label ); ?></code> &mdash;
						<span id="frankwall-last-engaged"><?php echo wp_kses_post( $payload['last_text'] ); ?></span>
					</p>
				</div>
				<div style="display:flex; gap:12px; align-items:center; flex-wrap:wrap;">
					<label style="background:#f6f7f7; border:1px solid #c3c4c7; padding:6px 12px; display:inline-flex; align-items:center; gap:6px; cursor:pointer; font-weight:600;">
						<input type="checkbox" id="frankwall-live-toggle" />
						<span><?php esc_html_e( 'Auto-refresh (10s)', 'frankwall' ); ?></span>
						<span id="frankwall-live-badge" style="font-size:11px; color:#646970; font-weight:normal;">(Off)</span>
					</label>
					<a href="<?php echo esc_url( $digest_url ); ?>" class="button button-primary"><?php esc_html_e( 'Download Digest (.csv)', 'frankwall' ); ?></a>
					<a href="<?php echo esc_url( $reset_url ); ?>" class="button"><?php esc_html_e( 'Reset Data', 'frankwall' ); ?></a>
				</div>
			</div>

			<div id="frankwall-drilldown-bar" style="display:none; background:#1d2327; color:#fff; padding:10px 16px; margin-bottom:14px; border-left:4px solid #dba617; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
				<div>
					<strong><?php esc_html_e( 'Active Drill-Down Filter:', 'frankwall' ); ?></strong>
					<span id="frankwall-drilldown-label" style="margin-left:6px;"></span>
				</div>
				<button type="button" id="frankwall-drilldown-reset" class="button button-small"><?php esc_html_e( 'Show All Categories (Reset Filter)', 'frankwall' ); ?></button>
			</div>

			<h3 style="margin-top:0;"><?php esc_html_e( 'WGS84 Geographic Radar — Active Allies & Color-Coded Threat Vectors', 'frankwall' ); ?></h3>
			<?php if ( $maps_opted_in ) : ?>
				<div id="frankwall-threats-map" style="width:100%; height:360px; border:1px solid #1d2327; margin-bottom:10px; z-index:1;"></div>
			<?php else : ?>
				<div style="background:#fff; border:1px solid #c3c4c7; border-left:4px solid #2271b1; padding:14px 18px; margin-bottom:12px;">
					<p style="margin:0;">
						<strong><?php esc_html_e( 'External GeoIP & OpenStreetMap Tiles Disabled (Privacy Default):', 'frankwall' ); ?></strong>
						<?php esc_html_e( 'To load interactive OpenStreetMap tiles and resolve public IP coordinates via ipwho.is, enable the explicit opt-in under', 'frankwall' ); ?>
						<a href="<?php echo esc_url( admin_url( 'admin.php?page=frankwall&tab=alerts' ) ); ?>"><strong><?php esc_html_e( 'Rules of Engagement → 4. GeoIP, Alerts & Backup', 'frankwall' ); ?></strong></a>.
					</p>
				</div>
			<?php endif; ?>

			<div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:20px;">
				<span style="font-size:12px; color:#50575e; margin-right:6px;">
					<?php if ( $maps_opted_in ) : ?>
						<span style="display:inline-block; width:10px; height:10px; background:#00a32a; border-radius:50%; margin-right:3px; border:1px solid #1d2327;"></span> <?php esc_html_e( 'Active ally', 'frankwall' ); ?> &nbsp;
						<span style="display:inline-block; width:10px; height:10px; background:#d63638; border-radius:50%; margin-right:3px; border:2px solid #ffffff; box-shadow:0 0 0 1px #d63638;"></span> <?php esc_html_e( 'Active quarantine', 'frankwall' ); ?> &nbsp;|&nbsp;
					<?php endif; ?>
					<strong><?php esc_html_e( 'Filter by vector:', 'frankwall' ); ?></strong>
				</span>
				<?php foreach ( $palette as $cat_key => $meta ) : ?>
					<button type="button" class="frankwall-legend-chip" data-category="<?php echo esc_attr( $cat_key ); ?>">
						<span style="display:inline-block; width:9px; height:9px; border-radius:50%; background:<?php echo esc_attr( $meta['color'] ); ?>;"></span>
						<span><?php echo esc_html( $meta['name'] ); ?></span>
					</button>
				<?php endforeach; ?>
			</div>

			<div class="frankwall-charts-grid">
				<div style="background:#fff; border:1px solid #1d2327; padding:8px; min-width:0;">
					<div id="frankwall-plotly-timeline" style="width:100%; height:380px;"></div>
				</div>
				<div style="background:#fff; border:1px solid #1d2327; padding:8px; min-width:0;">
					<div id="frankwall-plotly-pie" style="width:100%; height:380px;"></div>
				</div>
			</div>
		</div>
		<?php
	}

	public function render_fim_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$fim_done = isset( $_GET['fim_done'] );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$snap_count    = isset( $_GET['snap_done'] ) ? absint( wp_unslash( $_GET['snap_done'] ) ) : null;
		$fim_url       = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_run_fim' ), 'frankwall_run_fim_action' );
		$snap_url      = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_snapshot_wpcontent' ), 'frankwall_snapshot_wpcontent_action' );
		$fim_data      = $this->fim->get_last_report();
		$baseline_meta = $this->fim->get_baseline_meta();

		$disabled_raw  = (string) ini_get( 'disable_functions' );
		$disabled_list = array_filter( array_map( 'trim', explode( ',', $disabled_raw ) ) );
		$risky_funcs   = [ 'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen' ];
		$exposed_funcs = array_diff( $risky_funcs, $disabled_list );
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Core & Content File Integrity Monitor (FIM)', 'frankwall' ) ); ?>

			<?php if ( $fim_done ) : ?>
				<div class="notice notice-info is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'Core & content integrity scan completed.', 'frankwall' ); ?></p></div>
			<?php endif; ?>

			<?php if ( $snap_count !== null ) : ?>
				<div class="notice notice-success is-dismissible">
					<p>
						<strong>FrankWall:</strong>
						<?php
						printf(
							/* translators: %d: number of indexed PHP files */
							esc_html__( 'Local wp-content baseline snapshot updated (%d PHP files indexed).', 'frankwall' ),
							(int) $snap_count
						);
						?>
					</p>
				</div>
			<?php endif; ?>

			<div style="background:#fff; border:1px solid #1d2327; padding:18px 22px; margin-bottom:20px;">
				<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
					<div>
						<h3 style="margin:0 0 6px;"><?php esc_html_e( 'Cryptographic Core, Plugin/Theme Baseline & Web Shell Scanner', 'frankwall' ); ?></h3>
						<p style="margin:0; color:#50575e;"><?php esc_html_e( 'Compares core files against official WordPress.org MD5 checksums, checks wp-content against your local baseline snapshot, and scans uploads/modified files for web shell primitives.', 'frankwall' ); ?></p>
						<p style="margin:6px 0 0; font-size:12px; color:#646970;">
							<?php if ( is_array( $baseline_meta ) ) : ?>
								<?php
								printf(
									/* translators: %1$d: indexed file count, %2$s: human readable time difference */
									esc_html__( 'Local wp-content baseline: %1$d PHP files indexed (%2$s ago). Re-take snapshot after legitimate plugin/theme updates.', 'frankwall' ),
									(int) $baseline_meta['count'],
									esc_html( human_time_diff( (int) $baseline_meta['created'], time() ) )
								);
								?>
							<?php else : ?>
								<?php esc_html_e( 'Local wp-content baseline: Not initialized yet. Click "Snapshot wp-content" to monitor plugins and themes.', 'frankwall' ); ?>
							<?php endif; ?>
						</p>
					</div>
					<div style="display:flex; gap:10px; flex-wrap:wrap;">
						<a href="<?php echo esc_url( $snap_url ); ?>" class="button button-secondary"><?php esc_html_e( 'Snapshot wp-content', 'frankwall' ); ?></a>
						<a href="<?php echo esc_url( $fim_url ); ?>" class="button button-primary"><?php esc_html_e( 'Run Full Integrity Scan', 'frankwall' ); ?></a>
					</div>
				</div>

				<?php if ( is_array( $fim_data ) ) : ?>
					<hr style="margin:16px 0;">
					<p style="margin:0 0 10px; font-size:14px;">
						<?php
						printf(
							/* translators: %1$s: WordPress version, %2$s: human readable time difference */
							esc_html__( 'Last check (WP %1$s): %2$s ago', 'frankwall' ),
							esc_html( $fim_data['version'] ?? '' ),
							'<strong>' . esc_html( human_time_diff( (int) ( $fim_data['checked'] ?? time() ), time() ) ) . '</strong>'
						);
						?>
						&mdash;
						<?php if ( ( $fim_data['status'] ?? '' ) === 'clean' ) : ?>
							<span style="color:#00a32a; font-weight:600;"><?php esc_html_e( 'INTEGRITY VERIFIED (0 anomalies detected)', 'frankwall' ); ?></span>
						<?php elseif ( ( $fim_data['status'] ?? '' ) === 'error' ) : ?>
							<span style="color:#dba617; font-weight:600;"><?php echo esc_html( $fim_data['message'] ?? __( 'Verification error.', 'frankwall' ) ); ?></span>
						<?php else : ?>
							<span style="color:#d63638; font-weight:600;"><?php esc_html_e( 'ANOMALY DETECTED', 'frankwall' ); ?></span>
						<?php endif; ?>
					</p>

					<?php if ( ! empty( $fim_data['webshells'] ) ) : ?>
						<div style="background:#fcf0f1; border-left:4px solid #d63638; padding:12px 16px; margin-top:12px;">
							<p style="color:#d63638; margin:0 0 6px;"><strong><?php esc_html_e( 'Critical: Heuristic Web Shell or Rogue PHP in Uploads:', 'frankwall' ); ?></strong></p>
							<ul style="list-style:disc; margin:0 0 0 20px;">
								<?php foreach ( $fim_data['webshells'] as $f ) : ?>
									<li><code><?php echo esc_html( $f ); ?></code></li>
								<?php endforeach; ?>
							</ul>
						</div>
					<?php endif; ?>

					<?php if ( ! empty( $fim_data['modified'] ) ) : ?>
						<div style="background:#fcf0f1; border-left:4px solid #d63638; padding:12px 16px; margin-top:12px;">
							<p style="color:#d63638; margin:0 0 6px;"><strong><?php esc_html_e( 'Modified core files:', 'frankwall' ); ?></strong></p>
							<ul style="list-style:disc; margin:0 0 0 20px;">
								<?php foreach ( $fim_data['modified'] as $f ) : ?>
									<li><code><?php echo esc_html( $f ); ?></code></li>
								<?php endforeach; ?>
							</ul>
						</div>
					<?php endif; ?>

					<?php if ( ! empty( $fim_data['unknown'] ) ) : ?>
						<div style="background:#fcf0f1; border-left:4px solid #d63638; padding:12px 16px; margin-top:12px;">
							<p style="color:#d63638; margin:0 0 6px;"><strong><?php esc_html_e( 'Unauthorized PHP files detected in wp-admin / wp-includes:', 'frankwall' ); ?></strong></p>
							<ul style="list-style:disc; margin:0 0 0 20px;">
								<?php foreach ( $fim_data['unknown'] as $f ) : ?>
									<li><code><?php echo esc_html( $f ); ?></code></li>
								<?php endforeach; ?>
							</ul>
						</div>
					<?php endif; ?>

					<?php if ( ! empty( $fim_data['content_alerts'] ) ) : ?>
						<div style="background:#fcf9e8; border-left:4px solid #dba617; padding:12px 16px; margin-top:12px;">
							<p style="color:#8a6d3b; margin:0 0 6px;"><strong><?php esc_html_e( 'wp-content Drift vs Local Baseline Snapshot:', 'frankwall' ); ?></strong></p>
							<ul style="list-style:disc; margin:0 0 0 20px;">
								<?php foreach ( $fim_data['content_alerts'] as $f ) : ?>
									<li><code><?php echo esc_html( $f ); ?></code></li>
								<?php endforeach; ?>
							</ul>
						</div>
					<?php endif; ?>
				<?php else : ?>
					<hr style="margin:16px 0;">
					<p style="color:#646970; margin:0;"><?php esc_html_e( 'No scan performed yet. Click the button above to start the first integrity check.', 'frankwall' ); ?></p>
				<?php endif; ?>
			</div>

			<div style="background:#fff; border:1px solid #c3c4c7; padding:14px 20px;">
				<h4 style="margin:0 0 6px;"><?php esc_html_e( 'Server PHP Execution Hardening Diagnostics (php.ini)', 'frankwall' ); ?></h4>
				<?php if ( empty( $exposed_funcs ) ) : ?>
					<p style="margin:0; color:#00a32a;"><strong><?php esc_html_e( 'Hardened:', 'frankwall' ); ?></strong> <?php esc_html_e( 'All high-risk OS command execution primitives (exec, shell_exec, system, passthru, proc_open, popen) are disabled in disable_functions.', 'frankwall' ); ?></p>
				<?php else : ?>
					<p style="margin:0; color:#50575e;">
						<?php esc_html_e( 'Active OS execution functions in php.ini:', 'frankwall' ); ?>
						<code><?php echo esc_html( implode( ', ', $exposed_funcs ) ); ?></code>.
						<?php esc_html_e( 'Consider disabling unused shell primitives in your hosting PHP configuration for defense-in-depth.', 'frankwall' ); ?>
					</p>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	public function handle_logs_bulk_action(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( $page !== 'frankwall-logs' ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$req_action1 = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '-1';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$req_action2 = isset( $_GET['action2'] ) ? sanitize_key( wp_unslash( $_GET['action2'] ) ) : '-1';
		$bulk_action = $req_action1 !== '-1' ? $req_action1 : $req_action2;

		if ( $bulk_action !== 'bulk_ban_24h' ) {
			return;
		}

		check_admin_referer( 'bulk-engagements' );

		$raw_ips = ( isset( $_GET['bulk_ips'] ) && is_array( $_GET['bulk_ips'] ) ) ? array_map( 'sanitize_text_field', wp_unslash( $_GET['bulk_ips'] ) ) : [];
		$count   = 0;

		foreach ( array_unique( $raw_ips ) as $ip ) {
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) && ! $this->config->is_whitelisted_ip( $ip ) && ! $this->geo->is_private_ip( $ip ) ) {
				$this->perimeter->ban_ip_immediately( $ip, 'Bulk 24h Ban', 'Manual Ban', DAY_IN_SECONDS );
				$count++;
			}
		}

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-logs&bulk_banned=' . $count ) );
		exit;
	}

	public function render_logs_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$is_banned = isset( $_GET['banned'] );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$bulk_banned = isset( $_GET['bulk_banned'] ) ? absint( wp_unslash( $_GET['bulk_banned'] ) ) : null;

		$items      = $this->telemetry->get_history_log();
		$digest_url = wp_nonce_url( admin_url( 'admin-post.php?action=frankwall_download_digest' ), 'frankwall_download_digest_action' );

		$table = new FrankWall_Engagements_Table(
			$items,
			function ( string $ip ): bool {
				return $this->geo->is_private_ip( $ip ) || $this->config->is_whitelisted_ip( $ip );
			}
		);
		$table->prepare_items();
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Engagement Logs', 'frankwall' ) ); ?>

			<?php if ( $is_banned ) : ?>
				<div class="notice notice-success is-dismissible"><p><strong>FrankWall:</strong> <?php esc_html_e( 'IP address quarantined for 24 hours.', 'frankwall' ); ?></p></div>
			<?php endif; ?>

			<?php if ( $bulk_banned !== null ) : ?>
				<div class="notice notice-success is-dismissible">
					<p>
						<strong>FrankWall:</strong>
						<?php
						printf(
							/* translators: %d: number of quarantined IPs */
							esc_html__( '%d IP addresses quarantined for 24 hours.', 'frankwall' ),
							(int) $bulk_banned
						);
						?>
					</p>
				</div>
			<?php endif; ?>

			<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:10px;">
				<h3 style="margin:0;"><?php esc_html_e( 'Searchable Engagement Log (Last 250 Events)', 'frankwall' ); ?></h3>
				<a href="<?php echo esc_url( $digest_url ); ?>" class="button button-secondary"><?php esc_html_e( 'Download 7-Day Digest (.csv)', 'frankwall' ); ?></a>
			</div>

			<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="frankwall-logs" />
				<?php
				$table->search_box( __( 'Search IP, city, country, or detail', 'frankwall' ), 'frankwall-search' );
				$table->display();
				?>
			</form>
		</div>
		<?php
	}

	public function render_matrix_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}

		$stats     = $this->telemetry->get_stats();
		$ban_label = $this->config->get( 'ban_action', 'loopback' ) === 'loopback'
			? __( 'Redirect 302 -> Loopback', 'frankwall' )
			: __( 'HTTP 403 Forbidden', 'frankwall' );

		$threats = [
			[
				'title'   => __( 'UEBA Behavioral Analytics (15-Feature Perceptron)', 'frankwall' ),
				'vector'  => __( 'Compromised accounts or hijacked cookies used from anomalous locations, travel speeds, ISPs, or devices.', 'frankwall' ),
				'defense' => __( 'Per-user adaptive risk scoring, mid-session token binding, TOTP step-up, and supervised review.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_ueba' ),
				'count'   => (int) ( $stats['ueba_block'] ?? 0 ),
			],
			[
				'title'   => __( 'Active Decoys: Spider Trap & Canary Honey-Paths', 'frankwall' ),
				'vector'  => __( 'Bots ignoring robots.txt hidden links or scanners probing /.env, /backup.zip, /phpmyadmin.', 'frankwall' ),
				'defense' => __( 'Immediate capture, automatic IP quarantine, WGS84 logging, and hostile response.', 'frankwall' ) . ' (' . $ban_label . ')',
				'active'  => $this->config->is_enabled( 'enable_spider_trap' ) || $this->config->is_enabled( 'enable_canary_paths' ),
				'count'   => (int) ( $stats['decoy_trap'] ?? 0 ),
			],
			[
				'title'   => __( 'CMS Camouflage & Stack Deception (ASP.NET / Drupal)', 'frankwall' ),
				'vector'  => __( 'Passive and active fingerprinting via /wp-content/, wp-json headers, and X-Powered-By PHP.', 'frankwall' ),
				'defense' => __( 'Rewrites paths to /assets/... and /media/, strips DOM footprints, and emits decoy ASP.NET/Drupal headers.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_camouflage' ) || $this->config->is_enabled( 'enable_fake_stack' ),
				'count'   => null,
			],
			[
				'title'   => __( 'Brute-Force & Credential Stuffing', 'frankwall' ),
				'vector'  => __( 'Automated tools hammering /wp-login.php with thousands of username/password combinations.', 'frankwall' ),
				'defense' => __( 'IP and username rate limiting, hidden login slug, and generic login error messages.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_rate_limit' ),
				'count'   => (int) ( $stats['rate_limit'] ?? 0 ),
			],
			[
				'title'   => __( 'Two-Factor Authentication Enforcement (TOTP)', 'frankwall' ),
				'vector'  => __( 'Login attempts using stolen credentials without the time-based 6-digit Authenticator code.', 'frankwall' ),
				'defense' => __( 'RFC 6238 cryptographic verification with time-slice replay protection.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_totp' ),
				'count'   => (int) ( $stats['totp_fail'] ?? 0 ),
			],
			[
				'title'   => __( 'Automated Scanners & Hostile CLI Clients', 'frankwall' ),
				'vector'  => __( 'Reconnaissance tools (WPScan, SQLMap, Nikto, Masscan) or curl/Python scripts targeting login pages.', 'frankwall' ),
				'defense' => __( 'Early User-Agent inspection with immediate block.', 'frankwall' ) . ' (' . $ban_label . ')',
				'active'  => $this->config->is_enabled( 'block_bad_ua' ),
				'count'   => (int) ( $stats['bad_ua'] ?? 0 ),
			],
			[
				'title'   => __( 'URL Probing, SQL Injection & Path Traversal', 'frankwall' ),
				'vector'  => __( 'Crafted URLs probing sensitive files or injecting SQL/PHP payloads in query strings.', 'frankwall' ),
				'defense' => __( 'Pre-theme request interception and neutralisation.', 'frankwall' ) . ' (' . $ban_label . ')',
				'active'  => $this->config->is_enabled( 'block_bad_queries' ),
				'count'   => (int) ( $stats['bad_query'] ?? 0 ),
			],
			[
				'title'   => __( 'XML-RPC Brute-Force Amplification', 'frankwall' ),
				'vector'  => __( 'Abusing system.multicall on xmlrpc.php to test hundreds of passwords in one call or launch Pingback DDoS.', 'frankwall' ),
				'defense' => __( 'Full xmlrpc.php suppression and X-Pingback header removal while keeping Gutenberg intact.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'disable_xmlrpc' ),
				'count'   => (int) ( $stats['xmlrpc'] ?? 0 ),
			],
			[
				'title'   => __( 'Blind Form-Filling Bots', 'frankwall' ),
				'vector'  => __( 'Bots parsing login HTML and automatically filling every visible or hidden input field.', 'frankwall' ),
				'defense' => __( 'CSS-hidden honeypot input rejecting automated submissions before password validation.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_honeypot' ),
				'count'   => (int) ( $stats['honeypot'] ?? 0 ),
			],
			[
				'title'   => __( 'Out-of-Perimeter Geographic Incursions (GeoIP)', 'frankwall' ),
				'vector'  => __( 'Administrative login attempts originating from countries where your team does not operate.', 'frankwall' ),
				'defense' => __( 'WGS84 country check on login and wp-admin routes with 24h local caching.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'enable_geoip' ) && $this->config->is_enabled( 'enable_external_geoip' ),
				'count'   => (int) ( $stats['geoip'] ?? 0 ),
			],
			[
				'title'   => __( 'User Enumeration & Rogue Privilege Escalation', 'frankwall' ),
				'vector'  => __( 'Probing /?author=1, REST API users, or post-exploit creation/promotion of unauthorized administrator accounts.', 'frankwall' ),
				'defense' => __( '404 on author queries, REST user restriction, oEmbed cleanup, and automatic downgrade of rogue admins.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'block_user_enum' ) || $this->config->is_enabled( 'protect_default_role' ),
				'count'   => (int) ( $stats['user_enum'] ?? 0 ),
			],
			[
				'title'   => __( 'Dangerous HTTP Methods (Cross-Site Tracing)', 'frankwall' ),
				'vector'  => __( 'Using TRACE, TRACK, or DEBUG verbs to reflect request headers and session cookies.', 'frankwall' ),
				'defense' => __( 'Strict HTTP verb whitelist rejecting anomalous methods.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'block_bad_methods' ),
				'count'   => (int) ( $stats['http_method'] ?? 0 ),
			],
			[
				'title'   => __( 'Web Shell Uploads & Double Extensions', 'frankwall' ),
				'vector'  => __( 'Uploading disguised scripts (payload.php.jpg) or executing PHP inside /wp-content/uploads/.', 'frankwall' ),
				'defense' => __( 'Double-extension upload filter, /uploads/ .htaccess rules, and dashboard file editor capability restriction.', 'frankwall' ),
				'active'  => $this->config->is_enabled( 'block_php_uploads' ) || $this->config->is_enabled( 'block_double_ext' ),
				'count'   => (int) ( $stats['double_ext'] ?? 0 ),
			],
		];

		$active_count = 0;
		foreach ( $threats as $t ) {
			if ( $t['active'] ) {
				$active_count++;
			}
		}
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Threat & Countermeasure Matrix', 'frankwall' ) ); ?>

			<div style="background:#fff; border:1px solid #1d2327; border-left:4px solid #2271b1; padding:14px 20px; margin-bottom:18px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
				<div>
					<h3 style="margin:0 0 4px;"><?php esc_html_e( 'Defensive Posture & Vector Coverage', 'frankwall' ); ?></h3>
					<p style="margin:0; color:#50575e;">
						<?php
						printf(
							/* translators: %1$d: active vectors count, %2$d: total vectors count */
							esc_html__( 'Active defense layers: %1$d of %2$d threat vectors covered.', 'frankwall' ),
							(int) $active_count,
							count( $threats )
						);
						?>
					</p>
				</div>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=frankwall' ) ); ?>" class="button button-secondary"><?php esc_html_e( 'Configure Rules of Engagement', 'frankwall' ); ?></a>
			</div>

			<table class="widefat striped">
				<thead>
					<tr>
						<th style="width:22%;"><?php esc_html_e( 'Threat', 'frankwall' ); ?></th>
						<th style="width:32%;"><?php esc_html_e( 'Attack Vector', 'frankwall' ); ?></th>
						<th style="width:30%;"><?php esc_html_e( 'FrankWall Countermeasure', 'frankwall' ); ?></th>
						<th style="width:8%;"><?php esc_html_e( 'Status', 'frankwall' ); ?></th>
						<th style="width:8%;"><?php esc_html_e( 'Blocked', 'frankwall' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $threats as $t ) : ?>
						<tr>
							<td><strong><?php echo esc_html( $t['title'] ); ?></strong></td>
							<td><?php echo esc_html( $t['vector'] ); ?></td>
							<td><?php echo esc_html( $t['defense'] ); ?></td>
							<td>
								<?php if ( $t['active'] ) : ?>
									<span style="color:#00a32a; font-weight:600;"><?php esc_html_e( 'Active', 'frankwall' ); ?></span>
								<?php else : ?>
									<span style="color:#d63638; font-weight:600;"><?php esc_html_e( 'Disabled', 'frankwall' ); ?></span>
								<?php endif; ?>
							</td>
							<td>
								<?php
								if ( $t['count'] === null ) {
									echo '<span style="color:#646970;">' . esc_html__( 'Passive', 'frankwall' ) . '</span>';
								} else {
									echo '<strong>' . esc_html( number_format_i18n( $t['count'] ) ) . '</strong>';
								}
								?>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	public function render_help_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Restricted area.', 'frankwall' ) );
		}
		?>
		<div class="wrap">
			<?php $this->render_header( __( 'Operational Guide & Security Consulting', 'frankwall' ) ); ?>

			<div class="frankwall-help-grid">
				<div class="frankwall-help-card">
					<h3><?php esc_html_e( '1. Perimeter Shield & Active Decoys', 'frankwall' ); ?></h3>
					<p><?php esc_html_e( 'FrankWall inspects incoming traffic before WordPress themes or plugins load. Known vulnerability scanners, SQL injection probes, anomalous HTTP verbs (TRACE/DEBUG), and XML-RPC amplification calls are neutralized immediately.', 'frankwall' ); ?></p>
					<p><strong><?php esc_html_e( 'Recommended setup:', 'frankwall' ); ?></strong> <?php esc_html_e( 'Keep Canary Honey-Paths and Spider Trap enabled to automatically quarantine automated bots that ignore robots.txt or probe for /.env and backup archives.', 'frankwall' ); ?></p>
				</div>

				<div class="frankwall-help-card">
					<h3><?php esc_html_e( '2. Two-Factor Authentication (TOTP RFC 6238)', 'frankwall' ); ?></h3>
					<p><?php esc_html_e( 'Protects user accounts against credential stuffing and password leaks without relying on external SMS gateways or cloud APIs.', 'frankwall' ); ?></p>
					<p><strong><?php esc_html_e( 'How to activate:', 'frankwall' ); ?></strong> <?php esc_html_e( 'Go to Users → Profile, scan the QR code (or tap the mobile deep-link) with Google Authenticator, FreeOTP, or Bitwarden, and confirm with a 6-digit code.', 'frankwall' ); ?></p>
				</div>

				<div class="frankwall-help-card">
					<h3><?php esc_html_e( '3. Behavioral Perceptron (UEBA) & Session Binding', 'frankwall' ); ?></h3>
					<p><?php esc_html_e( 'Each user account builds a local, lightweight 15-feature behavioral model (travel speed, Haversine distance, ASN/ISP, timezone, screen size, form timing, and mid-session fingerprint binding) to detect stolen passwords or hijacked session cookies.', 'frankwall' ); ?></p>
					<p><strong><?php esc_html_e( 'Supervised review:', 'frankwall' ); ?></strong> <?php esc_html_e( 'Use Investigations & Suspects to confirm legitimate travel/devices or ban confirmed intruders with one click.', 'frankwall' ); ?></p>
				</div>

				<div class="frankwall-help-card">
					<h3><?php esc_html_e( '4. File Integrity Monitor (FIM) & Web Shell Scanner', 'frankwall' ); ?></h3>
					<p><?php esc_html_e( 'Verifies WordPress core files against official WordPress.org MD5 checksums, detects rogue PHP scripts inside /uploads/, and monitors changes in wp-content/plugins and themes against your local baseline snapshot.', 'frankwall' ); ?></p>
					<p><strong><?php esc_html_e( 'Best practice:', 'frankwall' ); ?></strong> <?php esc_html_e( 'Click "Snapshot wp-content" after every legitimate plugin or theme update to keep your local baseline current.', 'frankwall' ); ?></p>
				</div>
			</div>

			<div style="background:#1d2327; color:#f0f0f1; border-left:4px solid #00a32a; padding:22px 26px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:20px;">
				<div style="max-width:720px;">
					<h2 style="color:#ffffff; margin:0 0 8px; font-size:19px;">
						<?php esc_html_e( 'Need Enterprise Hardening, Security Audits, or Custom Software Architecture?', 'frankwall' ); ?>
					</h2>
					<p style="margin:0 0 8px; color:#dcdcde; font-size:14px; line-height:1.5;">
						<?php esc_html_e( 'FrankWall is engineered by POYA.IT — better place for your data. We help businesses, institutions, Developers and Web Agencies secure critical (not-only) WordPress infrastructures, perform forensic incident response, implement GDPR / NIS2 technical compliance, and build custom on-premise AI & .NET/Python/PHP solutions.', 'frankwall' ); ?>
					</p>
					<p style="margin:0; color:#a7aaad; font-size:12px;">
						<?php esc_html_e( 'Custom firewall rules • Penetration testing & code audit • Edge AI & sovereign cloud integration', 'frankwall' ); ?>
					</p>
				</div>
				<div>
					<a href="https://www.poya.it" target="_blank" rel="noopener noreferrer" class="button button-primary button-hero">
						<?php esc_html_e( 'Request a Consultation at POYA.IT', 'frankwall' ); ?>
					</a>
				</div>
			</div>
		</div>
		<?php
	}

	private function render_leaflet_map( string $container_id, array $markers, string $height = '300px' ): void {
		if ( ! $this->config->is_enabled( 'enable_external_geoip' ) ) {
			?>
			<div style="background:#f6f7f7; border:1px solid #c3c4c7; border-left:4px solid #2271b1; padding:10px 14px; margin-bottom:14px; font-size:12px;">
				<strong><?php esc_html_e( 'WGS84 Radar Map Disabled (Opt-In Required):', 'frankwall' ); ?></strong>
				<?php esc_html_e( 'OpenStreetMap tiles and external IP geolocation are disabled by default.', 'frankwall' ); ?>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=frankwall&tab=alerts' ) ); ?>"><?php esc_html_e( 'Enable in Rules of Engagement', 'frankwall' ); ?></a>.
			</div>
			<?php
			return;
		}
		?>
		<div id="<?php echo esc_attr( $container_id ); ?>" class="frankwall-leaflet-map" data-markers="<?php echo esc_attr( (string) wp_json_encode( $markers ) ); ?>" style="width:100%; height:<?php echo esc_attr( $height ); ?>; border:1px solid #1d2327; margin-bottom:10px; z-index:1;"></div>
		<div style="font-size:12px; color:#50575e; margin-bottom:16px;">
			<span style="display:inline-block; width:10px; height:10px; background:#00a32a; border-radius:50%; margin-right:4px;"></span> <?php esc_html_e( 'Active ally', 'frankwall' ); ?> &nbsp;&nbsp;
			<span style="display:inline-block; width:10px; height:10px; background:#d63638; border-radius:50%; margin-right:4px;"></span> <?php esc_html_e( 'Quarantined target', 'frankwall' ); ?> &nbsp;&nbsp;
			<span style="display:inline-block; width:10px; height:10px; background:#dba617; border-radius:50%; margin-right:4px;"></span> <?php esc_html_e( 'Neutralized target (history)', 'frankwall' ); ?>
		</div>
		<?php
	}

	private function collect_map_markers( bool $include_history = false ): array {
		$markers = [];
		$palette = $this->get_threat_palette();

		foreach ( $this->auth->get_online_users() as $u ) {
			$geo = get_user_meta( $u->ID, '_frankwall_last_geo', true );
			$ip  = (string) get_user_meta( $u->ID, '_frankwall_last_ip', true );
			if ( is_array( $geo ) && is_numeric( $geo['lat'] ?? null ) && is_numeric( $geo['lon'] ?? null ) ) {
				$loc       = trim( ( $geo['city'] ?? '' ) . ' (' . ( $geo['country'] ?? '' ) . ')' );
				$markers[] = [
					'lat'      => (float) $geo['lat'],
					'lon'      => (float) $geo['lon'],
					'status'   => 'online',
					'category' => 'online',
					'color'    => '#00a32a',
					'popup'    => sprintf(
						'<strong>%s: %s</strong><br>IP: %s<br>%s: %s<br>WGS84: %.4f, %.4f',
						esc_html__( 'Online ally', 'frankwall' ),
						esc_html( $u->user_login ),
						esc_html( $ip ),
						esc_html__( 'Area', 'frankwall' ),
						esc_html( $loc ),
						(float) $geo['lat'],
						(float) $geo['lon']
					),
				];
			}
		}

		foreach ( $this->perimeter->get_active_lockouts() as $info ) {
			if ( is_numeric( $info['lat'] ?? null ) && is_numeric( $info['lon'] ?? null ) ) {
				$loc       = trim( ( $info['city'] ?? '' ) . ' (' . ( $info['country'] ?? '' ) . ')' );
				$markers[] = [
					'lat'      => (float) $info['lat'],
					'lon'      => (float) $info['lon'],
					'status'   => 'locked',
					'category' => 'locked',
					'color'    => '#d63638',
					'popup'    => sprintf(
						'<strong>%s (%s): %s</strong><br>IP: %s<br>%s: %s<br>WGS84: %.4f, %.4f',
						esc_html__( 'Blocked target', 'frankwall' ),
						esc_html( $info['type'] ),
						esc_html( $info['label'] ),
						esc_html( $info['ip'] ?? '' ),
						esc_html__( 'Area', 'frankwall' ),
						esc_html( $loc ),
						(float) $info['lat'],
						(float) $info['lon']
					),
				];
			}
		}

		if ( $include_history ) {
			foreach ( $this->telemetry->get_history_log() as $ev ) {
				if ( is_numeric( $ev['lat'] ?? null ) && is_numeric( $ev['lon'] ?? null ) ) {
					$cat_key  = (string) ( $ev['category'] ?? '' );
					$cat_meta = $palette[ $cat_key ] ?? [ 'name' => strtoupper( $cat_key ), 'color' => '#dba617' ];
					$loc      = trim( ( $ev['city'] ?? '' ) . ' (' . ( $ev['country'] ?? '' ) . ')' );
					$when     = sprintf(
						/* translators: %s: human readable time difference */
						__( '%s ago', 'frankwall' ),
						human_time_diff( (int) ( $ev['time'] ?? time() ), time() )
					);
					$markers[] = [
						'lat'      => (float) $ev['lat'],
						'lon'      => (float) $ev['lon'],
						'status'   => 'history',
						'category' => $cat_key,
						'color'    => $cat_meta['color'],
						'popup'    => sprintf(
							'<span style="display:inline-block;width:9px;height:9px;border-radius:50%%;background:%s;margin-right:5px;"></span><strong>%s</strong><br>%s: %s<br>IP: %s (%s)<br>%s',
							esc_attr( $cat_meta['color'] ),
							esc_html( $cat_meta['name'] ),
							esc_html__( 'Detail', 'frankwall' ),
							esc_html( $ev['detail'] ?? '' ),
							esc_html( $ev['ip'] ?? '' ),
							esc_html( $loc ),
							esc_html( $when )
						),
					];
				}
			}
		}

		return $markers;
	}

	public function register_dashboard_widget(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		wp_add_dashboard_widget(
			'frankwall_status_widget',
			__( 'FrankWall — Active Sessions, Lockouts & WGS84 Radar', 'frankwall' ),
			[ $this, 'render_dashboard_widget' ]
		);
	}

	public function render_dashboard_widget(): void {
		$online_users    = $this->auth->get_online_users();
		$active_lockouts = $this->perimeter->get_active_lockouts();
		$markers         = $this->collect_map_markers( false );

		$this->render_leaflet_map( 'frankwall-dashboard-map', $markers, '250px' );

		echo '<h4 style="margin:0 0 8px;">' . esc_html__( 'Active allies (last 15 min)', 'frankwall' ) . '</h4>';
		if ( empty( $online_users ) ) {
			echo '<p style="color:#646970;">' . esc_html__( 'No active users detected.', 'frankwall' ) . '</p>';
		} else {
			echo '<table class="widefat striped" style="margin-bottom:16px;">';
			echo '<thead><tr><th>' . esc_html__( 'User', 'frankwall' ) . '</th><th>' . esc_html__( 'Role', 'frankwall' ) . '</th><th>' . esc_html__( 'IP / WGS84 Location', 'frankwall' ) . '</th><th>' . esc_html__( 'Last seen', 'frankwall' ) . '</th></tr></thead><tbody>';
			foreach ( $online_users as $u ) {
				$last_act = (int) get_user_meta( $u->ID, '_frankwall_last_activity', true );
				$last_ip  = (string) get_user_meta( $u->ID, '_frankwall_last_ip', true );
				$geo      = get_user_meta( $u->ID, '_frankwall_last_geo', true );
				$ruolo    = ! empty( $u->roles ) ? translate_user_role( ucfirst( $u->roles[0] ) ) : '-';
				$diff     = sprintf(
					/* translators: %s: human readable time difference */
					__( '%s ago', 'frankwall' ),
					human_time_diff( $last_act, time() )
				);

				$geo_str = '';
				if ( is_array( $geo ) ) {
					$place   = trim( ( $geo['city'] ? $geo['city'] . ', ' : '' ) . ( $geo['country'] ?? '' ) );
					$geo_str = $place ? ' — ' . $place : '';
					if ( is_numeric( $geo['lat'] ?? null ) && is_numeric( $geo['lon'] ?? null ) ) {
						$geo_str .= sprintf( ' [%.2f, %.2f]', $geo['lat'], $geo['lon'] );
					}
				}

				echo '<tr>';
				echo '<td><strong>' . esc_html( $u->user_login ) . '</strong></td>';
				echo '<td>' . esc_html( $ruolo ) . '</td>';
				echo '<td><code>' . esc_html( $last_ip !== '' ? $last_ip : '-' ) . '</code>' . esc_html( $geo_str ) . '</td>';
				echo '<td>' . esc_html( $diff ) . '</td>';
				echo '</tr>';
			}
			echo '</tbody></table>';
		}

		echo '<h4 style="margin:0 0 8px;">' . esc_html__( 'Quarantined targets', 'frankwall' ) . '</h4>';
		if ( empty( $active_lockouts ) ) {
			echo '<p style="color:#00a32a; margin-bottom:0;">' . esc_html__( 'No active lockouts.', 'frankwall' ) . '</p>';
		} else {
			echo '<table class="widefat striped">';
			echo '<thead><tr><th>' . esc_html__( 'Type', 'frankwall' ) . '</th><th>' . esc_html__( 'Identifier', 'frankwall' ) . '</th><th>' . esc_html__( 'Origin', 'frankwall' ) . '</th><th>' . esc_html__( 'Expires', 'frankwall' ) . '</th><th>' . esc_html__( 'Action', 'frankwall' ) . '</th></tr></thead><tbody>';
			foreach ( $active_lockouts as $key => $info ) {
				$remaining = sprintf(
					/* translators: %s: human readable remaining time */
					__( 'In %s', 'frankwall' ),
					human_time_diff( time(), (int) $info['expires_at'] )
				);
				$unlock_url = wp_nonce_url(
					admin_url( 'admin-post.php?action=frankwall_unlock&lock_key=' . rawurlencode( $key ) ),
					'frankwall_unlock_action'
				);
				$origin = trim( ( $info['city'] ?? '' ) . ' (' . ( $info['country'] ?? '' ) . ')' );

				echo '<tr>';
				echo '<td>' . esc_html( $info['type'] ) . '</td>';
				echo '<td><code>' . esc_html( $info['label'] ) . '</code></td>';
				echo '<td>' . esc_html( $origin !== '' ? $origin : '-' ) . '</td>';
				echo '<td>' . esc_html( $remaining ) . '</td>';
				echo '<td><a class="button button-small" href="' . esc_url( $unlock_url ) . '">' . esc_html__( 'Release', 'frankwall' ) . '</a></td>';
				echo '</tr>';
			}
			echo '</tbody></table>';
		}
	}

	public function handle_manual_unlock(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_unlock_action' );

		$key = isset( $_GET['lock_key'] ) ? sanitize_key( wp_unslash( $_GET['lock_key'] ) ) : '';
		$this->perimeter->unlock_key( $key );

		wp_safe_redirect( admin_url( 'index.php?frankwall_unlocked=1' ) );
		exit;
	}

	public function handle_manual_ban(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_ban_ip_action' );

		$ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';
		$this->perimeter->ban_ip_immediately( $ip, 'Manual 24h Ban', 'Manual Ban', DAY_IN_SECONDS );

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-logs&banned=1' ) );
		exit;
	}

	public function handle_reset_stats(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_reset_stats_action' );

		$this->telemetry->reset_all();
		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-telemetry&reset=1' ) );
		exit;
	}

	public function handle_run_fim(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_run_fim_action' );

		$this->fim->run_scan();
		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-fim&fim_done=1' ) );
		exit;
	}

	public function handle_snapshot_wpcontent(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_snapshot_wpcontent_action' );

		$count = $this->fim->create_wpcontent_baseline();
		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-fim&snap_done=' . $count ) );
		exit;
	}

	public function handle_export_json(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_export_json_action' );

		$payload  = $this->config->export_json_payload( $this->version );
		$filename = 'frankwall-rules-' . gmdate( 'Y-m-d' ) . '.json';

		nocache_headers();
		header( 'Content-Type: application/json; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		echo wp_json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
		exit;
	}

	public function handle_import_json(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_import_json_action' );

		$tmp_name = isset( $_FILES['frankwall_json_file']['tmp_name'] ) ? sanitize_text_field( $_FILES['frankwall_json_file']['tmp_name'] ) : '';
		if ( $tmp_name === '' || ! is_uploaded_file( $tmp_name ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=frankwall&tab=alerts&import_status=err_file' ) );
			exit;
		}

		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		WP_Filesystem();

		$raw  = $wp_filesystem ? $wp_filesystem->get_contents( $tmp_name ) : '';
		$data = json_decode( (string) $raw, true );

		if ( ! is_array( $data ) || ( $data['plugin'] ?? '' ) !== 'FrankWall' || ! is_array( $data['options'] ?? null ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=frankwall&tab=alerts&import_status=err_format' ) );
			exit;
		}

		$data['options']['_active_tab'] = 'all';
		$sanitized                      = $this->sanitize_settings_callback( $data['options'] );
		update_option( $this->config->get_option_name(), $sanitized, false );

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall&tab=alerts&import_status=ok' ) );
		exit;
	}

	private function format_csv_row( array $fields ): string {
		$escaped = array_map(
			function ( $val ): string {
				$str = str_replace( '"', '""', (string) $val );
				return '"' . $str . '"';
			},
			$fields
		);
		return implode( ';', $escaped ) . "\r\n";
	}

	public function handle_download_digest(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_download_digest_action' );

		$digest   = $this->telemetry->build_weekly_digest( $this->fim->get_last_report() );
		$filename = 'frankwall-digest-7d-' . gmdate( 'Y-m-d' ) . '.csv';

		$csv  = "\xEF\xBB\xBF";
		$csv .= $this->format_csv_row( [ 'FrankWall Weekly Digest', $digest['from'] . ' - ' . $digest['to'] ] );
		$csv .= $this->format_csv_row( [ 'Total Neutralized Threats (7d)', $digest['total_7d'] ] );
		$csv .= $this->format_csv_row( [] );

		$csv .= $this->format_csv_row( [ 'Category Summary', 'Count' ] );
		foreach ( $digest['by_category'] as $cat => $cnt ) {
			$csv .= $this->format_csv_row( [ $digest['labels'][ $cat ] ?? $cat, $cnt ] );
		}
		$csv .= $this->format_csv_row( [] );

		$csv .= $this->format_csv_row( [ 'UTC Timestamp', 'Category', 'IP Address', 'Country', 'City', 'Latitude', 'Longitude', 'Detail' ] );
		foreach ( $digest['recent_events'] as $ev ) {
			$csv .= $this->format_csv_row(
				[
					gmdate( 'Y-m-d H:i:s', (int) ( $ev['time'] ?? time() ) ),
					strtoupper( (string) ( $ev['category'] ?? '' ) ),
					(string) ( $ev['ip'] ?? '' ),
					(string) ( $ev['country'] ?? '' ),
					(string) ( $ev['city'] ?? '' ),
					(string) ( $ev['lat'] ?? '' ),
					(string) ( $ev['lon'] ?? '' ),
					(string) ( $ev['detail'] ?? '' ),
				]
			);
		}

		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo $csv;
		exit;
	}

	public function handle_send_test_digest(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_send_test_digest_action' );

		$sent = $this->telemetry->send_weekly_digest_email( $this->fim->get_last_report(), true );
		wp_safe_redirect( admin_url( 'admin.php?page=frankwall&tab=alerts&digest_test=' . ( $sent ? 'sent' : 'err' ) ) );
		exit;
	}

	public function handle_train_suspect(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_train_suspect_action' );

		$id          = isset( $_GET['id'] ) ? sanitize_text_field( wp_unslash( $_GET['id'] ) ) : '';
		$verdict     = isset( $_GET['verdict'] ) ? sanitize_key( wp_unslash( $_GET['verdict'] ) ) : 'legit';
		$is_intruder = ( $verdict === 'intruder' );

		$this->ueba->train_suspect_by_id( $id, $is_intruder );

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-investigations&trained=' . ( $is_intruder ? 'intruder' : 'legit' ) ) );
		exit;
	}

	public function handle_clear_suspects(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_clear_suspects_action' );

		$this->ueba->clear_suspects_queue();

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-investigations&queue_cleared=1' ) );
		exit;
	}

	public function handle_reset_user_model(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'frankwall' ) );
		}
		check_admin_referer( 'frankwall_reset_model_action' );

		$uid = isset( $_GET['user_id'] ) ? absint( wp_unslash( $_GET['user_id'] ) ) : 0;
		$this->ueba->reset_user_model( $uid );

		wp_safe_redirect( admin_url( 'admin.php?page=frankwall-investigations&model_reset=1' ) );
		exit;
	}
}