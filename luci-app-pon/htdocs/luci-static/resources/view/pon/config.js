// SPDX-License-Identifier: Apache-2.0

'use strict';
'require fs';
'require form';
'require request';
'require ui';
'require uci';
'require view';

var SHA256_K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function sha256Hex(bytes) {
	var len = bytes.length;
	var paddedLen = ((len + 9 + 63) >> 6) << 6;
	var buf = new Uint8Array(paddedLen);
	buf.set(bytes);
	buf[len] = 0x80;

	var bitHi = Math.floor(len / 0x20000000);
	var bitLo = (len << 3) >>> 0;
	buf[paddedLen - 8] = (bitHi >>> 24) & 0xff;
	buf[paddedLen - 7] = (bitHi >>> 16) & 0xff;
	buf[paddedLen - 6] = (bitHi >>> 8) & 0xff;
	buf[paddedLen - 5] = bitHi & 0xff;
	buf[paddedLen - 4] = (bitLo >>> 24) & 0xff;
	buf[paddedLen - 3] = (bitLo >>> 16) & 0xff;
	buf[paddedLen - 2] = (bitLo >>> 8) & 0xff;
	buf[paddedLen - 1] = bitLo & 0xff;

	var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	var w = new Int32Array(64);
	var i, j, a, b, c, d, e, f, g, h, s0, s1, ch, maj, t1, t2;

	for (i = 0; i < paddedLen; i += 64) {
		for (j = 0; j < 16; j++) {
			w[j] = (buf[i + j * 4] << 24) | (buf[i + j * 4 + 1] << 16) |
				(buf[i + j * 4 + 2] << 8) | buf[i + j * 4 + 3];
		}
		for (j = 16; j < 64; j++) {
			s0 = ((w[j - 15] >>> 7) | (w[j - 15] << 25)) ^
				((w[j - 15] >>> 18) | (w[j - 15] << 14)) ^ (w[j - 15] >>> 3);
			s1 = ((w[j - 2] >>> 17) | (w[j - 2] << 15)) ^
				((w[j - 2] >>> 19) | (w[j - 2] << 13)) ^ (w[j - 2] >>> 10);
			w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
		}
		a = h0; b = h1; c = h2; d = h3; e = h4; f = h5; g = h6; h = h7;
		for (j = 0; j < 64; j++) {
			s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			ch = (e & f) ^ (~e & g);
			t1 = (h + s1 + ch + SHA256_K[j] + w[j]) | 0;
			s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			maj = (a & b) ^ (a & c) ^ (b & c);
			t2 = (s0 + maj) | 0;
			h = g; g = f; f = e; e = (d + t1) | 0;
			d = c; c = b; b = a; a = (t1 + t2) | 0;
		}
		h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
		h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
	}

	return [ h0, h1, h2, h3, h4, h5, h6, h7 ].map(function(v) {
		return ('00000000' + (v >>> 0).toString(16)).slice(-8);
	}).join('');
}

function blobToUint8Array(blob) {
	if (typeof blob.arrayBuffer === 'function')
		return blob.arrayBuffer().then(function(ab) { return new Uint8Array(ab); });

	return new Promise(function(resolve, reject) {
		var reader = new FileReader();
		reader.onload = function() { resolve(new Uint8Array(reader.result)); };
		reader.onerror = function() { reject(reader.error || new Error(_('Failed to read downloaded stream.'))); };
		reader.readAsArrayBuffer(blob);
	});
}

function sanitizeCgiFilename(name) {
	return String(name || 'download.bin').replace(/[^A-Za-z0-9.-]/g, '-');
}

function execCgiStream(command, params, filename, mimetype) {
	var cmdstr = String(command).replace(/\\/g, '\\\\').replace(/(\s)/g, '\\$1');
	if (Array.isArray(params)) {
		for (var i = 0; i < params.length; i++) {
			cmdstr += ' ' + String(params[i]).replace(/\\/g, '\\\\').replace(/(\s)/g, '\\$1');
		}
	}

	var postdata = 'sessionid=%s&command=%s&filename=%s&mimetype=%s&stderr=0'.format(
		encodeURIComponent(L.env.sessionid),
		encodeURIComponent(cmdstr),
		encodeURIComponent(sanitizeCgiFilename(filename)),
		encodeURIComponent(mimetype || 'application/octet-stream')
	);

	return request.post(L.env.cgi_base + '/cgi-exec', postdata, {
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		responseType: 'blob'
	}).then(function(res) {
		if (!res.ok || res.status != 200) {
			var e = new Error(res.statusText || ('HTTP ' + res.status));
			if (res.status == 400)
				e.name = 'InvalidArgumentError';
			else if (res.status == 403)
				e.name = 'PermissionError';
			else if (res.status == 404)
				e.name = 'NotFoundError';
			throw e;
		}
		return res.blob();
	});
}

function saveBlob(blob, filename) {
	var url = window.URL.createObjectURL(blob);
	var link = document.createElement('a');

	link.style.display = 'none';
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	link.remove();
	window.setTimeout(function() {
		window.URL.revokeObjectURL(url);
	}, 1000);
}

/* Printable ASCII keeps JavaScript character counts equal to wire byte counts. */
function validatePrintableAscii(value, minimum, maximum) {
	if (value == null || value === '')
		return true;

	if (!/^[\x20-\x7e]+$/.test(value))
		return _('Only printable ASCII characters are allowed.');

	if (value.length < minimum || value.length > maximum) {
		if (minimum === maximum)
			return _('The value must contain exactly %d bytes.').format(maximum);

		return _('The value must contain between %d and %d bytes.')
			.format(minimum, maximum);
	}

	return true;
}

function asciiLength(minimum, maximum) {
	return function(sectionId, value) {
		return validatePrintableAscii(value, minimum, maximum);
	};
}

function validateSerialNumber(sectionId, value) {
	if (value == null || value === '')
		return true;

	if (/^[0-9a-fA-F]{16}$/.test(value) ||
	    /^[A-Za-z0-9]{4}[0-9a-fA-F]{8}$/.test(value))
		return true;

	return _('Use 16 hexadecimal digits or VEND followed by 8 hexadecimal digits.');
}

function validateChipsetId(sectionId, value) {
	if (value == null || value === '' || /^[0-9a-fA-F]{16}$/.test(value))
		return true;

	return _('Use 16 hexadecimal digits.');
}

function isEponMode(mode) {
	return (mode || '').indexOf('epon-') === 0;
}

function sectionUsesEpon(sectionId) {
	var line = uci.get('pon', sectionId, 'line');

	return isEponMode(uci.get('pon', line, 'mode'));
}

function formatStorageSize(bytes) {
	var units = [ 'B', 'KiB', 'MiB', 'GiB' ];
	var size = Number(bytes);
	var unit = 0;

	while (size >= 1024 && unit < units.length - 1) {
		size /= 1024;
		unit++;
	}

	return '%s %s'.format(size >= 10 || unit === 0 ? size.toFixed(0) : size.toFixed(1), units[unit]);
}

function parseStorageList(output) {
	var targets = JSON.parse(output);
	return Object.keys(targets).map(function(name) {
		var target = targets[name];
		return {
			id: name,
			label: '%s · %s · %s'.format(
				name, target.type.toUpperCase(), formatStorageSize(target.size))
		};
	});
}

function formatVolumeRole(role) {
	switch (role) {
	case 'calibration': return _('Optical calibration');
	case 'identity': return _('Board identity');
	case 'factory': return _('Factory calibration and identity');
	case 'bootloader': return _('Bootloader (BL31 / U-Boot)');
	case 'ubootenv': return _('U-Boot environment');
	case 'ubootenv_redundant': return _('U-Boot redundant environment');
	default: return _('Board data');
	}
}

function formatVolumeStatus(vol) {
	if (vol.status === 'ok')
		return _('OK');
	if (vol.status === 'corrupted')
		return _('Corrupted');
	if (vol.status === 'missing')
		return _('Missing');
	if (vol.error && vol.error.indexOf('empty') !== -1)
		return _('Empty');
	return _('Read error');
}

function formatVolumeStorage(vol) {
	var details = [];

	if (!vol.present)
		return '%s (%s)'.format((vol.storage || 'ubi').toUpperCase(), _('Missing'));
	if (vol.device)
		details.push(vol.device);
	if (vol.volume_type)
		details.push(vol.volume_type);
	return details.length
		? '%s (%s)'.format((vol.storage || 'ubi').toUpperCase(), details.join(', '))
		: (vol.storage || 'ubi').toUpperCase();
}

function formatVolumeBytes(vol) {
	if (!vol.present)
		return '-';
	if (vol.reserved_bytes > 0)
		return '%s / %s'.format(
			formatStorageSize(vol.data_bytes || 0),
			formatStorageSize(vol.reserved_bytes));
	return formatStorageSize(vol.data_bytes || 0);
}

return view.extend({
	load: function() {
		return Promise.all([
			fs.exec('/usr/libexec/airoha-pon-data', [ 'list' ]).then(function(result) {
				if (result.code != 0)
					throw new Error(result.stderr || result.stdout || _('Unable to list storage.'));

				return parseStorageList(result.stdout);
			}),
			fs.exec('/usr/libexec/airoha-pon-data', [ 'status' ]).then(function(result) {
				if (result.code != 0)
					return null;
				try {
					return JSON.parse(result.stdout);
				} catch (e) {
					return null;
				}
			}).catch(function() {
				return null;
			})
		]);
	},

	handleBoardDataExport: function(storage, ev) {
		var button = ev && ev.currentTarget ? ev.currentTarget : null;
		var filename = storage.id + '.bin';

		if (!L.hasViewPermission())
			return;

		if (button) {
			button.disabled = true;
			button.classList.add('spinning');
		}
		return execCgiStream('/usr/libexec/airoha-pon-data', [ 'read', storage.id ],
			filename, 'application/octet-stream').then(function(blob) {
			return blobToUint8Array(blob).then(function(bytes) {
				if (!bytes.length)
					throw new Error(_('Volume read returned empty data; check volume health and permissions.'));

				var sha256 = sha256Hex(bytes);
				saveBlob(blob, filename);
				ui.addNotification(null, E('p', [
					_('Exported %s (%s).').format(filename, formatStorageSize(bytes.length)),
					E('br'),
					'SHA-256: ' + sha256
				]), 'info');
			});
		}).catch(function(error) {
			ui.addNotification(null, E('p', [
				_('Exporting %s failed: %s').format(storage.id, error.message)
			]), 'danger');
		}).finally(function() {
			if (button) {
				button.disabled = !L.hasViewPermission();
				button.classList.remove('spinning');
			}
		});
	},

	handleCriticalBackup: function(volumeStatus, ev) {
		var button = ev && ev.currentTarget ? ev.currentTarget : null;
		var ts = new Date().toISOString().replace(/[:.]/g, '-');
		var isMtdOnly = volumeStatus && volumeStatus.ubi_required === false;
		var filename = (isMtdOnly ? 'pon-board-backup-' : 'pon-ubi-backup-') + ts + '.tar.gz';

		if (!L.hasViewPermission())
			return;

		if (button) {
			button.disabled = true;
			button.classList.add('spinning');
		}
		return execCgiStream('/usr/libexec/airoha-pon-data', [ 'backup-stream' ],
			filename, 'application/gzip').then(function(blob) {
			return blobToUint8Array(blob).then(function(bytes) {
				if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b)
					throw new Error(_('Backup stream did not return a valid gzip archive; check volume health and permissions.'));

				var sha256 = sha256Hex(bytes);
				var missing = (volumeStatus && Array.isArray(volumeStatus.missing_required))
					? volumeStatus.missing_required : [];
				saveBlob(blob, filename);

				if (missing.length > 0) {
					ui.addNotification(null, E('p', [
						_('Partial board volume backup downloaded (%s). Unhealthy or missing volumes are recorded in MANIFEST.txt: %s')
							.format(formatStorageSize(bytes.length), missing.join(', ')),
						E('br'),
						'SHA-256: ' + sha256
					]), 'warning');
				} else {
					ui.addNotification(null, E('p', [
						_('Board volume backup downloaded (%s).')
							.format(formatStorageSize(bytes.length)),
						E('br'),
						'SHA-256: ' + sha256
					]), 'info');
				}
			});
		}).catch(function(error) {
			ui.addNotification(null, E('p', [
				_('Creating board volume backup failed: %s').format(error.message)
			]), 'danger');
		}).finally(function() {
			if (button) {
				button.disabled = !L.hasViewPermission();
				button.classList.remove('spinning');
			}
		});
	},

	renderVolumeHealthSection: function(volumeStatus) {
		if (!volumeStatus || !Array.isArray(volumeStatus.volumes) || !volumeStatus.volumes.length)
			return null;

		var isUbiBoard = volumeStatus.ubi_required !== false;
		var volNames = volumeStatus.volumes.map(function(v) { return v.name; }).join(', ');
		var summaryClass = volumeStatus.sysupgrade_ready
			? 'alert-message success'
			: 'alert-message warning';
		var summaryText;
		if (isUbiBoard) {
			summaryText = volumeStatus.sysupgrade_ready
				? _('Sysupgrade UBI layout check passed: all required volumes (%s) are healthy and FIP is non-empty.').format(volNames)
				: _('Sysupgrade UBI layout check incomplete: missing or invalid volumes (%s). Repair the UBI layout before flashing.')
					.format((volumeStatus.missing_required || []).join(', ') || _('unknown'));
		} else {
			summaryText = volumeStatus.sysupgrade_ready
				? _('Board data partition check passed: all declared partitions (%s) are readable.').format(volNames)
				: _('Board data partition check incomplete: missing or unreadable partitions (%s).')
					.format((volumeStatus.missing_required || []).join(', ') || _('unknown'));
		}

		var ubiHealthNode = null;
		if (volumeStatus.ubi_present && volumeStatus.ubi_health) {
			var h = volumeStatus.ubi_health;
			var healthParts = [];
			if (typeof h.bad_peb_count === 'number')
				healthParts.push(_('Bad PEBs: %d').format(h.bad_peb_count));
			if (typeof h.max_ec === 'number')
				healthParts.push(_('Max erase count: %d').format(h.max_ec));
			if (typeof h.avail_eraseblocks === 'number' && typeof h.total_eraseblocks === 'number')
				healthParts.push(_('Available PEBs: %d / %d').format(h.avail_eraseblocks, h.total_eraseblocks));
			if (healthParts.length) {
				ubiHealthNode = E('div', { 'class': 'cbi-section-descr' },
					_('UBI flash health (%s): %s').format(volumeStatus.ubi_device || 'ubi0', healthParts.join(' · ')));
			}
		}

		var rows = [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Volume')),
				E('th', { 'class': 'th' }, _('Purpose')),
				E('th', { 'class': 'th' }, _('Access')),
				E('th', { 'class': 'th' }, _('Storage')),
				E('th', { 'class': 'th' }, _('Data / Reserved')),
				E('th', { 'class': 'th' }, _('Status'))
			])
		];

		volumeStatus.volumes.forEach(function(vol) {
			var statusText = formatVolumeStatus(vol);
			if (vol.status !== 'ok' && vol.error)
				statusText += ' (' + vol.error + ')';

			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('strong', {}, vol.name)),
				E('td', { 'class': 'td' }, formatVolumeRole(vol.role)),
				E('td', { 'class': 'td' }, vol.writable ? _('Read / Write') : _('Read-only')),
				E('td', { 'class': 'td' }, formatVolumeStorage(vol)),
				E('td', { 'class': 'td' }, formatVolumeBytes(vol)),
				E('td', { 'class': 'td' }, statusText)
			]));
		});

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, isUbiBoard ? _('Critical UBI volume health') : _('Board data partition health')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Read-only health status of board data and boot volumes (%s).').format(volNames)),
			E('div', {
				'class': summaryClass,
				'style': 'margin: 0 var(--section-inset, 1.25rem); width: auto;'
			}, summaryText),
			ubiHealthNode,
			E('table', { 'class': 'table' }, rows)
		]);
	},

	handleBoardDataUpload: function(storages, selector) {
		var storage = storages[Number(selector.value)];

		return ui.uploadFile('/tmp/pon-board-data.bin').then(function() {
			return fs.exec('/usr/libexec/airoha-pon-data', [ 'write', storage.id ]).then(function(result) {
				if (result.code != 0)
					throw new Error(result.stderr || result.stdout || _('Write failed.'));

				var message = [
					_('Board data written to %s and verified. Reboot the device to apply it.')
						.format(storage.label)
				];
				if (result.stdout.trim())
					message.push(E('br'), result.stdout.trim());
				ui.addNotification(null, E('p', message));
			}).catch(function(error) {
				ui.addNotification(null, E('p', [
					_('Writing board data failed: %s').format(error.message)
				]));
			});
		});
	},

	render: function(loaded) {
		var storages = loaded[0] || [];
		var volumeStatus = loaded[1] || null;
		var m, s, o, selector;

		m = new form.Map('pon', _('PON'),
			_('Project source:') +
			' <a href="https://github.com/grislux55/nnrrwrt-packages/tree/main/luci-app-pon" target="_blank" rel="noreferrer noopener">nnrrwrt-packages/luci-app-pon</a>');
		m.readonly = !L.hasViewPermission();

		s = m.section(form.TypedSection, 'xpon', _('PON line'));
		s.anonymous = false;
		s.addremove = false;
		s.description = _('Line mode and registration identity take effect after the PON interface restarts.');

		o = s.option(form.DummyValue, 'device', _('PON interface'));
		o.default = '-';

		o = s.option(form.ListValue, 'mode', _('Line mode'));
		o.default = '';
		o.value('', _('Driver default'));
		o.value('xgpon', _('XG-PON'));
		o.value('xgspon', _('XGS-PON'));
		o.value('epon-10g-1g', _('10G-EPON 10G/1G'));
		o.value('epon-10g-10g', _('10G-EPON 10G/10G'));

		o = s.option(form.Value, 'serial_number', _('Serial number (SN)'));
		o.placeholder = _('Board serial number');
		o.rmempty = true;
		o.validate = validateSerialNumber;
		o.depends('mode', '');
		o.depends('mode', 'xgpon');
		o.depends('mode', 'xgspon');

		o = s.option(form.Value, 'registration_id', _('Registration-ID'));
		o.password = true;
		o.rmempty = true;
		o.depends('mode', '');
		o.depends('mode', 'xgpon');
		o.depends('mode', 'xgspon');
		o.validate = asciiLength(1, 36);
		o.description = _('Optional; sent as all zeros when empty.');

		s = m.section(form.TypedSection, 'omci', _('OMCI settings'));
		s.anonymous = false;
		s.addremove = false;
		s.filter = function(sectionId) {
			return !sectionUsesEpon(sectionId);
		};
		s.tab('authentication', _('Authentication'));
		s.tab('identity', _('ONU identity'));
		s.tab('compatibility', _('Compatibility'));

		o = s.taboption('authentication', form.DummyValue, 'line', _('XG-PON configuration'));
		o.default = '-';

		o = s.taboption('authentication', form.DummyValue, 'device', _('OMCI interface'));
		o.default = '-';

		o = s.taboption('authentication', form.Value, 'loid', _('LOID'));
		o.rmempty = true;
		o.validate = asciiLength(1, 24);

		o = s.taboption('authentication', form.Value, 'loid_password', _('LOID password'));
		o.password = true;
		o.rmempty = true;
		o.validate = asciiLength(1, 12);

		o = s.taboption('identity', form.Value, 'vendor_id', _('Vendor ID'));
		o.rmempty = true;
		o.validate = asciiLength(4, 4);
		o.description = _('Usually the same as the first four characters of the serial number.');

		o = s.taboption('identity', form.Value, 'equipment_id', _('Equipment ID'));
		o.rmempty = true;
		o.validate = asciiLength(1, 20);

		o = s.taboption('identity', form.Value, 'hardware_version', _('Hardware version'));
		o.rmempty = true;
		o.validate = asciiLength(1, 14);

		o = s.taboption('identity', form.Value, 'software_version', _('Software version'));
		o.rmempty = true;
		o.validate = asciiLength(1, 14);

		o = s.taboption('identity', form.Value, 'operator_id', _('Operator ID'));
		o.rmempty = true;
		o.validate = asciiLength(1, 4);

		o = s.taboption('compatibility', form.ListValue, 'omcc_version', _('OMCC version'));
		o.value('0xb0', '0xb0');
		o.value('0x86', '0x86');
		o.default = '0xb0';
		o.rmempty = false;
		o.description = _('If the ONU cannot register with a Huawei OLT, try OMCC version 0x86.');

		o = s.taboption('compatibility', form.Flag, 'disable_enhanced_security', _('Disable enhanced security (Class 332)'));
		o.default = '0';
		o.rmempty = true;

		o = s.taboption('compatibility', form.Value, 'alloc_id_timeout', _('Alloc-ID wait timeout'));
		o.datatype = 'uinteger';
		o.placeholder = '30';
		o.rmempty = true;
		o.description = _('Seconds a data path may wait for PLOAM to assign its Alloc-ID before it is reported as failed. The ONU keeps waiting afterwards; 0 disables the timeout.');

		s = m.section(form.TypedSection, 'oam', _('EPON OAM settings'));
		s.anonymous = false;
		s.addremove = false;
		s.filter = function(sectionId) {
			return sectionUsesEpon(sectionId);
		};
		s.tab('authentication', _('Authentication'));
		s.tab('identity', _('ONU identity'));

		o = s.taboption('authentication', form.DummyValue, 'line', _('EPON configuration'));
		o.default = '-';

		o = s.taboption('authentication', form.DummyValue, 'device', _('OAM interface'));
		o.default = '-';

		o = s.taboption('authentication', form.ListValue, 'operator', _('OAM profile'));
		o.default = 'ctc';
		o.value('ieee', _('IEEE 802.3ah'));
		o.value('ctc', _('IEEE 802.3ah + CTC'));

		o = s.taboption('authentication', form.Value, 'loid', _('LOID'));
		o.rmempty = true;
		o.depends('operator', 'ctc');
		o.validate = asciiLength(1, 24);

		o = s.taboption('authentication', form.Value, 'loid_password', _('LOID password'));
		o.password = true;
		o.rmempty = true;
		o.depends('operator', 'ctc');
		o.validate = asciiLength(1, 12);

		o = s.taboption('identity', form.Value, 'vendor_id', _('Vendor ID'));
		o.rmempty = true;
		o.validate = asciiLength(4, 4);

		o = s.taboption('identity', form.Value, 'model', _('ONU short model'));
		o.rmempty = true;
		o.validate = asciiLength(4, 4);

		o = s.taboption('identity', form.Value, 'equipment_id', _('Equipment ID'));
		o.rmempty = true;
		o.validate = asciiLength(1, 16);

		o = s.taboption('identity', form.Value, 'hardware_version', _('Hardware version'));
		o.rmempty = true;
		o.validate = asciiLength(1, 8);

		o = s.taboption('identity', form.Value, 'software_version', _('Software version'));
		o.rmempty = true;
		o.validate = asciiLength(1, 16);

		o = s.taboption('identity', form.Value, 'firmware_version', _('Firmware version'));
		o.rmempty = true;
		o.validate = asciiLength(1, 127);

		o = s.taboption('identity', form.Value, 'chipset_id', _('Chipset ID'));
		o.rmempty = true;
		o.validate = validateChipsetId;

		o = s.taboption('identity', form.Value, 'ge_ports', _('Ethernet port count'));
		o.default = '1';
		o.datatype = 'range(1,64)';

		return m.render().then(L.bind(function(map) {
			var sections = [ map ];
			var healthCard = this.renderVolumeHealthSection(volumeStatus);
			var boardRows = [];
			var hasVolumes = volumeStatus && Array.isArray(volumeStatus.volumes) && volumeStatus.volumes.length > 0;
			var volNames = hasVolumes
				? volumeStatus.volumes.map(function(v) { return v.name; }).join(', ')
				: 'bosa, ri, fip, ubootenv, ubootenv2';

			if (healthCard)
				sections.push(healthCard);

			if (storages.length) {
				selector = E('select', { 'class': 'cbi-input-select' },
					storages.map(function(storage, index) {
						return E('option', { 'value': String(index) }, storage.label);
					}));

				boardRows.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Target storage')),
					E('div', { 'class': 'cbi-value-field' }, [
						E('div', {
							'style': 'display: flex; flex-wrap: wrap; align-items: center; gap: var(--control-gap, 0.5rem);'
						}, [
							selector,
							E('button', {
								'class': 'cbi-button cbi-button-action',
								'disabled': m.readonly || null,
								'click': ui.createHandlerFn(this, 'handleBoardDataUpload', storages, selector)
							}, [ _('Upload and write') ])
						])
					])
				]));

				boardRows.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Single volume export (read-only)')),
					E('div', { 'class': 'cbi-value-field' }, [
						E('div', {
							'style': 'display: flex; flex-wrap: wrap; align-items: center; gap: var(--control-gap, 0.5rem);'
						}, storages.map(L.bind(function(storage) {
							return E('button', {
								'class': 'cbi-button cbi-button-action',
								'disabled': m.readonly || null,
								'click': ui.createHandlerFn(this, 'handleBoardDataExport', storage)
							}, [ _('Download %s').format(storage.id + '.bin') ]);
						}, this)))
					])
				]));
			}

			if (hasVolumes || storages.length) {
				boardRows.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Board volume backup')),
					E('div', { 'class': 'cbi-value-field' }, [
						E('div', {
							'style': 'display: flex; flex-wrap: wrap; align-items: center; gap: var(--control-gap, 0.5rem);'
						}, [
							E('button', {
								'class': 'cbi-button cbi-button-apply',
								'disabled': m.readonly || null,
								'click': ui.createHandlerFn(this, 'handleCriticalBackup', volumeStatus)
							}, [ _('Download volume backup (.tar.gz)') ])
						]),
						E('div', {
							'class': 'cbi-value-description',
							'style': 'margin-top: 0.5rem;'
						},
							_('Streams a read-only archive of %s with SHA-256 MANIFEST.txt. If any volume is missing or unreadable, available volumes are still archived with a warning.').format(volNames))
					])
				]));
			}

			if (boardRows.length) {
				sections.push(E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('PON board data')),
					E('div', {
						'class': 'cbi-section-node',
						'style': 'display: flex; flex-direction: column; gap: var(--field-gap, 1rem); padding-block: var(--field-gap, 1rem);'
					}, boardRows)
				]));
			}

			return E([], sections);
		}, this));
	}
});
