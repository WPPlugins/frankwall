document.addEventListener('DOMContentLoaded', function () {
	if (typeof L === 'undefined') {
		return;
	}
	var containers = document.querySelectorAll('.frankwall-leaflet-map');
	containers.forEach(function (el) {
		var raw = el.getAttribute('data-markers');
		var markersData = [];
		try {
			markersData = raw ? JSON.parse(raw) : [];
		} catch (e) {
			markersData = [];
		}

		var map = L.map(el).setView([42.5, 12.5], 4);
		L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
			maxZoom: 18,
			attribution: '&copy; OpenStreetMap'
		}).addTo(map);

		var bounds = [];
		var colors = { online: '#00a32a', locked: '#d63638', history: '#dba617' };

		markersData.forEach(function (m) {
			if (typeof m.lat !== 'number' || typeof m.lon !== 'number') {
				return;
			}
			var marker = L.circleMarker([m.lat, m.lon], {
				radius: m.status === 'online' ? 8 : 7,
				fillColor: m.color || colors[m.status] || '#2271b1',
				color: '#1d2327',
				weight: 2,
				opacity: 1,
				fillOpacity: 0.9
			}).addTo(map);
			marker.bindPopup(m.popup);
			bounds.push([m.lat, m.lon]);
		});

		if (bounds.length === 1) {
			map.setView(bounds[0], 7);
		} else if (bounds.length > 1) {
			map.fitBounds(bounds, { padding: [30, 30], maxZoom: 8 });
		}
	});
});