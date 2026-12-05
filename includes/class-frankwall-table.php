<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
}

class FrankWall_Engagements_Table extends WP_List_Table {

	private array $raw_items;
	private array $whitelist_checker;

	public function __construct( array $items, callable $is_immune_cb ) {
		parent::__construct(
			[
				'singular' => 'engagement',
				'plural'   => 'engagements',
				'ajax'     => false,
			]
		);
		$this->raw_items         = $items;
		$this->whitelist_checker = [ $is_immune_cb ];
	}

	public function get_columns(): array {
		return [
			'cb'       => '<input type="checkbox" />',
			'time'     => __( 'Date / Time (UTC)', 'frankwall' ),
			'category' => __( 'Category', 'frankwall' ),
			'ip'       => __( 'IP Address', 'frankwall' ),
			'origin'   => __( 'Origin / WGS84', 'frankwall' ),
			'detail'   => __( 'Detected Detail', 'frankwall' ),
			'actions'  => __( 'Quick Action', 'frankwall' ),
		];
	}

	protected function get_sortable_columns(): array {
		return [
			'time'     => [ 'time', true ],
			'category' => [ 'category', false ],
			'ip'       => [ 'ip', false ],
			'origin'   => [ 'country', false ],
		];
	}

	protected function get_bulk_actions(): array {
		return [
			'bulk_ban_24h' => __( 'Ban selected IPs for 24h', 'frankwall' ),
		];
	}

	protected function column_cb( $item ): string {
		$ip = (string) ( $item['ip'] ?? '' );
		return sprintf( '<input type="checkbox" name="bulk_ips[]" value="%s" />', esc_attr( $ip ) );
	}

	protected function column_time( $item ): string {
		$ts = (int) ( $item['time'] ?? time() );
		/* translators: %s: human readable time difference */
		$ago = sprintf( __( '%s ago', 'frankwall' ), human_time_diff( $ts, time() ) );
		return '<strong>' . esc_html( gmdate( 'Y-m-d H:i:s', $ts ) ) . '</strong><br><span style="color:#646970; font-size:12px;">' . esc_html( $ago ) . '</span>';
	}

	protected function column_category( $item ): string {
		return '<code>' . esc_html( strtoupper( (string) ( $item['category'] ?? '' ) ) ) . '</code>';
	}

	protected function column_ip( $item ): string {
		return '<code>' . esc_html( (string) ( $item['ip'] ?? '-' ) ) . '</code>';
	}

	protected function column_origin( $item ): string {
		$place  = trim( ( $item['city'] ?? '' ) . ' (' . ( $item['country'] ?? '' ) . ')' );
		$coords = '';
		if ( is_numeric( $item['lat'] ?? null ) && is_numeric( $item['lon'] ?? null ) ) {
			$coords = sprintf( '<br><span style="color:#646970; font-size:11px;">%.4f, %.4f</span>', $item['lat'], $item['lon'] );
		}
		return esc_html( $place !== '' ? $place : '-' ) . $coords;
	}

	protected function column_detail( $item ): string {
		return esc_html( (string) ( $item['detail'] ?? '' ) );
	}

	protected function column_actions( $item ): string {
		$ip = (string) ( $item['ip'] ?? '' );
		$cb = $this->whitelist_checker[0];
		if ( $cb( $ip ) ) {
			return '<span style="color:#646970;">' . esc_html__( 'Local / Immune', 'frankwall' ) . '</span>';
		}
		$ban_url = wp_nonce_url(
			admin_url( 'admin-post.php?action=frankwall_ban_ip&ip=' . rawurlencode( $ip ) ),
			'frankwall_ban_ip_action'
		);
		return '<a href="' . esc_url( $ban_url ) . '" class="button button-small">' . esc_html__( 'Ban 24h', 'frankwall' ) . '</a>';
	}

	protected function extra_tablenav( $which ): void {
		if ( $which !== 'top' ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$selected_cat = isset( $_GET['filter_cat'] ) ? sanitize_key( wp_unslash( $_GET['filter_cat'] ) ) : '';
		$categories   = FrankWall_Config::get_threat_categories();
		?>
		<div class="alignleft actions">
			<select name="filter_cat">
				<option value=""><?php esc_html_e( 'All categories', 'frankwall' ); ?></option>
				<?php foreach ( $categories as $k => $meta ) : ?>
					<option value="<?php echo esc_attr( $k ); ?>" <?php selected( $selected_cat, $k ); ?>><?php echo esc_html( $meta['short'] ); ?></option>
				<?php endforeach; ?>
			</select>
			<?php submit_button( __( 'Filter', 'frankwall' ), '', 'filter_action', false ); ?>
		</div>
		<?php
	}

	public function prepare_items(): void {
		$columns  = $this->get_columns();
		$hidden   = [];
		$sortable = $this->get_sortable_columns();

		$this->_column_headers = [ $columns, $hidden, $sortable ];

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$search = isset( $_GET['s'] ) ? strtolower( trim( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$filter_cat = isset( $_GET['filter_cat'] ) ? sanitize_key( wp_unslash( $_GET['filter_cat'] ) ) : '';

		$filtered = array_filter(
			$this->raw_items,
			function ( $item ) use ( $search, $filter_cat ) {
				if ( $filter_cat !== '' && $filter_cat !== 'all' && ( $item['category'] ?? '' ) !== $filter_cat ) {
					return false;
				}
				if ( $search !== '' ) {
					$haystack = strtolower(
						implode(
							' ',
							[
								$item['ip'] ?? '',
								$item['category'] ?? '',
								$item['country'] ?? '',
								$item['city'] ?? '',
								$item['detail'] ?? '',
							]
						)
					);
					if ( strpos( $haystack, $search ) === false ) {
						return false;
					}
				}
				return true;
			}
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$orderby = isset( $_GET['orderby'] ) ? sanitize_key( wp_unslash( $_GET['orderby'] ) ) : 'time';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$raw_order = isset( $_GET['order'] ) ? sanitize_key( wp_unslash( $_GET['order'] ) ) : 'desc';
		$order     = $raw_order === 'asc' ? 'asc' : 'desc';

		usort(
			$filtered,
			function ( $a, $b ) use ( $orderby, $order ) {
				$val_a = $a[ $orderby ] ?? '';
				$val_b = $b[ $orderby ] ?? '';
				if ( $orderby === 'time' ) {
					$cmp = (int) $val_a <=> (int) $val_b;
				} else {
					$cmp = strcasecmp( (string) $val_a, (string) $val_b );
				}
				return $order === 'asc' ? $cmp : -$cmp;
			}
		);

		$per_page     = 20;
		$current_page = $this->get_pagenum();
		$total_items  = count( $filtered );

		$this->set_pagination_args(
			[
				'total_items' => $total_items,
				'per_page'    => $per_page,
				'total_pages' => (int) ceil( $total_items / $per_page ),
			]
		);

		$this->items = array_slice( $filtered, ( $current_page - 1 ) * $per_page, $per_page );
	}
}