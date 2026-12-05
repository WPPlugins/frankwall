(function () {
	var resEl = document.getElementById('frankwall_screen_res');
	var tzEl = document.getElementById('frankwall_tz_name');
	var fillEl = document.getElementById('frankwall_fill_ms');
	if (resEl && window.screen) {
		resEl.value = window.screen.width + 'x' + window.screen.height;
	}
	if (tzEl && window.Intl && Intl.DateTimeFormat) {
		tzEl.value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
	}
	var firstKey = 0;
	var form = document.getElementById('loginform');
	if (form) {
		form.addEventListener('keydown', function () {
			if (!firstKey) {
				firstKey = Date.now();
			}
		}, { passive: true });
		form.addEventListener('submit', function () {
			if (fillEl) {
				fillEl.value = firstKey ? (Date.now() - firstKey) : 0;
			}
		});
	}
})();