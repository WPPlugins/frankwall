document.addEventListener('DOMContentLoaded', function () {
	if (typeof frankwallTelemetryConfig === 'undefined') {
		return;
	}

	var cfg = frankwallTelemetryConfig;
	var currentData = cfg.initialData || {};
	var ajaxUrl = cfg.ajaxUrl;
	var ajaxNonce = cfg.ajaxNonce;
	var mapsEnabled = Boolean(cfg.mapsEnabled);
	var selectedCategory = null;

	var map = null;
	var markerLayer = null;
	var mapCentered = false;
	var chartEventsBound = false;

	function syncFilterBanner() {
		var barEl = document.getElementById('frankwall-drilldown-bar');
		var labelEl = document.getElementById('frankwall-drilldown-label');
		var chips = document.querySelectorAll('.frankwall-legend-chip');

		chips.forEach(function (chip) {
			if (selectedCategory && chip.getAttribute('data-category') === selectedCategory) {
				chip.classList.add('is-active');
			} else {
				chip.classList.remove('is-active');
			}
		});

		if (!barEl || !labelEl) {
			return;
		}
		if (selectedCategory && currentData.palette && currentData.palette[selectedCategory]) {
			var meta = currentData.palette[selectedCategory];
			labelEl.innerHTML = '<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:' + meta.color + ';margin-right:6px;border:1px solid #fff;"></span>' + meta.name;
			barEl.style.display = 'flex';
		} else {
			barEl.style.display = 'none';
		}
	}

	function toggleCategoryFilter(catKey) {
		if (!catKey) {
			return;
		}
		selectedCategory = (selectedCategory === catKey) ? null : catKey;
		syncFilterBanner();
		initOrUpdateMap(currentData.markers);
		renderCharts(currentData);
	}

	function initOrUpdateMap(markersData) {
		if (!mapsEnabled || typeof L === 'undefined') {
			return;
		}
		var el = document.getElementById('frankwall-threats-map');
		if (!el) {
			return;
		}

		if (!map) {
			map = L.map(el).setView([42.5, 12.5], 4);
			L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
				maxZoom: 18,
				attribution: '&copy; OpenStreetMap'
			}).addTo(map);
			markerLayer = L.layerGroup().addTo(map);
		}

		markerLayer.clearLayers();
		var bounds = [];

		(markersData || []).forEach(function (m) {
			if (typeof m.lat !== 'number' || typeof m.lon !== 'number') {
				return;
			}
			if (selectedCategory && m.status === 'history' && m.category !== selectedCategory) {
				return;
			}

			var fillColor = m.color || '#dba617';
			var borderColor = '#1d2327';
			var radius = 7;
			var weight = 2;

			if (m.status === 'online') {
				fillColor = '#00a32a';
				borderColor = '#ffffff';
				radius = 8;
				weight = 2.5;
			} else if (m.status === 'locked') {
				fillColor = '#d63638';
				borderColor = '#ffffff';
				radius = 8;
				weight = 2.5;
			}

			var marker = L.circleMarker([m.lat, m.lon], {
				radius: radius,
				fillColor: fillColor,
				color: borderColor,
				weight: weight,
				opacity: 1,
				fillOpacity: 0.92
			});
			marker.bindPopup(m.popup);
			markerLayer.addLayer(marker);
			bounds.push([m.lat, m.lon]);
		});

		if (!mapCentered && bounds.length > 0) {
			if (bounds.length === 1) {
				map.setView(bounds[0], 7);
			} else {
				map.fitBounds(bounds, { padding: [30, 30], maxZoom: 8 });
			}
			mapCentered = true;
		}
	}

	function renderCharts(data) {
		if (typeof Plotly === 'undefined') {
			return;
		}

		var timelineEl = document.getElementById('frankwall-plotly-timeline');
		if (timelineEl) {
			var traces = (data.timeline_traces || []).map(function (tr) {
				var isDimmed = selectedCategory && tr.category !== selectedCategory;
				var isActive = selectedCategory && tr.category === selectedCategory;
				return Object.assign({}, tr, {
					opacity: isDimmed ? 0.18 : 1.0,
					line: {
						width: isActive ? 4 : 2.5,
						color: tr.line ? tr.line.color : '#2271b1'
					},
					marker: {
						size: isActive ? 8 : 6
					}
				});
			});

			var timelineLayout = {
				title: { text: cfg.timelineTitle, font: { size: 13, color: '#1d2327' } },
				margin: { t: 44, r: 16, b: 44, l: 44 },
				xaxis: { title: 'UTC Date', type: 'category' },
				yaxis: { title: cfg.timelineYAxis, rangemode: 'tozero', dtick: 1 },
				hovermode: 'closest',
				legend: { orientation: 'h', y: -0.25 },
				paper_bgcolor: '#ffffff',
				plot_bgcolor: '#f6f7f7'
			};
			Plotly.react(timelineEl, traces, timelineLayout, { responsive: true, displayModeBar: false });
		}

		var pieEl = document.getElementById('frankwall-plotly-pie');
		if (pieEl && data.pie) {
			var pullValues = (data.pie.keys || []).map(function (k) {
				return (selectedCategory && k === selectedCategory) ? 0.10 : 0;
			});

			var pieTrace = [{
				type: 'pie',
				hole: 0.42,
				labels: data.pie.labels,
				values: data.pie.values,
				customdata: data.pie.keys,
				pull: pullValues,
				marker: {
					colors: data.pie.colors,
					line: { color: '#ffffff', width: 1.5 }
				},
				textinfo: data.pie.empty ? 'label' : 'percent',
				hoverinfo: data.pie.empty ? 'label' : 'label+value+percent',
				sort: false
			}];
			var pieLayout = {
				title: { text: cfg.pieTitle, font: { size: 13, color: '#1d2327' } },
				margin: { t: 44, r: 12, b: 36, l: 12 },
				showlegend: true,
				legend: { orientation: 'h', y: -0.2, font: { size: 11 } },
				paper_bgcolor: '#ffffff'
			};
			Plotly.react(pieEl, pieTrace, pieLayout, { responsive: true, displayModeBar: false });
		}

		if (!chartEventsBound && timelineEl && pieEl) {
			chartEventsBound = true;

			pieEl.on('plotly_click', function (ev) {
				if (!ev || !ev.points || !ev.points.length) {
					return;
				}
				var pt = ev.points[0];
				var idx = pt.pointNumber;
				var cat = (currentData.pie && currentData.pie.keys) ? currentData.pie.keys[idx] : null;
				if (cat) {
					toggleCategoryFilter(cat);
				}
			});

			timelineEl.on('plotly_click', function (ev) {
				if (!ev || !ev.points || !ev.points.length) {
					return;
				}
				var pt = ev.points[0];
				var cat = pt.data ? pt.data.category : null;
				if (cat) {
					toggleCategoryFilter(cat);
				}
			});

			timelineEl.on('plotly_legendclick', function (ev) {
				if (!ev || typeof ev.curveNumber !== 'number') {
					return true;
				}
				var tr = (currentData.timeline_traces || [])[ev.curveNumber];
				var cat = tr ? tr.category : null;
				if (cat) {
					toggleCategoryFilter(cat);
					return false;
				}
				return true;
			});
		}
	}

	function applyDashboardPayload(data) {
		currentData = data;
		var totalEl = document.getElementById('frankwall-total-blocked');
		var lastEl = document.getElementById('frankwall-last-engaged');
		if (totalEl && data.total_formatted !== undefined) {
			totalEl.textContent = data.total_formatted;
		}
		if (lastEl && data.last_text !== undefined) {
			lastEl.innerHTML = data.last_text;
		}
		syncFilterBanner();
		initOrUpdateMap(data.markers);
		renderCharts(data);
	}

	document.querySelectorAll('.frankwall-legend-chip').forEach(function (chip) {
		chip.addEventListener('click', function () {
			toggleCategoryFilter(this.getAttribute('data-category'));
		});
	});

	var resetBtn = document.getElementById('frankwall-drilldown-reset');
	if (resetBtn) {
		resetBtn.addEventListener('click', function () {
			selectedCategory = null;
			syncFilterBanner();
			initOrUpdateMap(currentData.markers);
			renderCharts(currentData);
		});
	}

	applyDashboardPayload(currentData);

	var toggleEl = document.getElementById('frankwall-live-toggle');
	var badgeEl = document.getElementById('frankwall-live-badge');
	var timerId = null;

	function fetchLiveTelemetry() {
		if (badgeEl) {
			badgeEl.textContent = '(Syncing...)';
		}
		var body = new URLSearchParams();
		body.append('action', 'frankwall_telemetry_data');
		body.append('nonce', ajaxNonce);

		fetch(ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
			body: body.toString()
		})
			.then(function (r) { return r.json(); })
			.then(function (res) {
				if (res && res.success && res.data) {
					applyDashboardPayload(res.data);
					if (badgeEl) {
						badgeEl.style.color = '#00a32a';
						badgeEl.textContent = '(Live ' + res.data.updated_utc + ' UTC)';
					}
				}
			})
			.catch(function () {
				if (badgeEl) {
					badgeEl.style.color = '#d63638';
					badgeEl.textContent = '(Network error)';
				}
			});
	}

	if (toggleEl) {
		toggleEl.addEventListener('change', function () {
			if (this.checked) {
				fetchLiveTelemetry();
				timerId = setInterval(fetchLiveTelemetry, 10000);
			} else {
				if (timerId) {
					clearInterval(timerId);
					timerId = null;
				}
				if (badgeEl) {
					badgeEl.style.color = '#646970';
					badgeEl.textContent = '(Off)';
				}
			}
		});
	}
});