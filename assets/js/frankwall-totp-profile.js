document.addEventListener('DOMContentLoaded', function () {
	if (typeof qrcode === 'undefined') {
		return;
	}
	var targets = document.querySelectorAll('.frankwall-totp-qr-box, #frankwall-totp-qr');
	if (!targets.length) {
		return;
	}
	targets.forEach(function (target) {
		if (target.dataset.rendered === '1') {
			return;
		}
		var uri = target.getAttribute('data-otpauth');
		if (!uri) {
			return;
		}
		var qr = qrcode(0, 'M');
		qr.addData(uri);
		qr.make();
		target.innerHTML = qr.createImgTag(5, 20);
		var img = target.querySelector('img');
		if (img) {
			img.alt = 'TOTP QR Code';
			img.style.display = 'block';
			img.style.maxWidth = '180px';
			img.style.height = 'auto';
		}
		target.dataset.rendered = '1';
	});
});