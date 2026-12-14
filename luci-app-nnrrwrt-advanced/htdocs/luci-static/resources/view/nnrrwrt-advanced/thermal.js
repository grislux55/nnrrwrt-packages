// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require fs';
'require uci';
'require view';

function parseMilliTemp(raw) {
	var n = parseInt(String(raw || '').trim(), 10);
	return isNaN(n) ? null : n / 1000;
}

function parseThermalZone(typeRaw, tempRaw, trips) {
	var type = String(typeRaw || '').trim();
	var tempC = parseMilliTemp(tempRaw);
	if (!type && tempC === null)
		return null;

	var passiveC = null;
	var criticalC = null;
	(Array.isArray(trips) ? trips : []).forEach(function(t) {
		var kind = String(t && t.type || '').trim();
		var val = parseMilliTemp(t && t.temp);
		if (val === null)
			return;
		if (kind === 'passive' && passiveC === null)
			passiveC = val;
		else if (kind === 'critical' && criticalC === null)
			criticalC = val;
	});

	var labels = {
		'cpu-thermal': 'SoC (cpu-thermal)',
		'cpu-die-thermal': 'CPU Die (cpu-die-thermal)'
	};

	return {
		type: type || 'thermal',
		label: labels[type] || type || 'thermal',
		temp_c: tempC,
		passive_c: passiveC,
		critical_c: criticalC
	};
}

function readZone(index) {
	var base = '/sys/class/thermal/thermal_zone' + index;
	var readOpt = function(file) {
		return fs.trimmed(base + '/' + file).catch(function() { return ''; });
	};
	return Promise.all([
		readOpt('type'),
		readOpt('temp'),
		readOpt('trip_point_0_type'),
		readOpt('trip_point_0_temp'),
		readOpt('trip_point_1_type'),
		readOpt('trip_point_1_temp')
	]).then(function(r) {
		return parseThermalZone(r[0], r[1], [
			{ type: r[2], temp: r[3] },
			{ type: r[4], temp: r[5] }
		]);
	});
}

function insertStatusSection(mapNode, sectionNode) {
	if (!mapNode || !sectionNode || typeof mapNode.querySelector !== 'function')
		return mapNode;
	var descrEl = mapNode.querySelector('.cbi-map-descr');
	if (descrEl && descrEl.nextSibling)
		mapNode.insertBefore(sectionNode, descrEl.nextSibling);
	else
		mapNode.appendChild(sectionNode);
	return mapNode;
}

return view.extend({
	load: function() {
		return Promise.all([
			readZone(0),
			readZone(1),
			uci.load('nnrrwrt_advanced').catch(function() {})
		]);
	},

	render: function(data) {
		var list = Array.isArray(data) ? data : [];
		var zones = [list[0], list[1]].filter(Boolean);
		var statusSection = null;
		var m, s, o;

		m = new form.Map('nnrrwrt_advanced', _('Thermal Control'),
			_('Configure CPU passive thermal throttling thresholds for AN7581 thermal zones. Changes take effect immediately and persist across reboots.'));

		if (zones.length > 0) {
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th left', 'width': '34%' }, _('Thermal zone')),
					E('th', { 'class': 'th left', 'width': '22%' }, _('Current temperature')),
					E('th', { 'class': 'th left', 'width': '22%' }, _('Active throttling')),
					E('th', { 'class': 'th left', 'width': '22%' }, _('Critical shutdown'))
				])
			];
			zones.forEach(function(z) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left' }, z.label),
					E('td', { 'class': 'td left', 'style': 'font-variant-numeric:tabular-nums' },
						z.temp_c !== null ? (z.temp_c.toFixed(1) + ' °C') : _('Unknown')),
					E('td', { 'class': 'td left', 'style': 'font-variant-numeric:tabular-nums' },
						z.passive_c !== null ? (Math.round(z.passive_c) + ' °C') : '—'),
					E('td', { 'class': 'td left', 'style': 'font-variant-numeric:tabular-nums' },
						z.critical_c !== null ? (Math.round(z.critical_c) + ' °C') : '—')
				]));
			});
			statusSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Thermal status')),
				E('table', { 'class': 'table' }, rows)
			]);
		}

		s = m.section(form.NamedSection, 'main', 'nnrrwrt_advanced', _('Thermal throttling'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Value, 'throttle_temp', _('Throttling temperature (°C)'),
			_('The CPU frequency limit tightens one step per second while the temperature at or above this value keeps rising, relaxes while it falls, and is released once the temperature is 1 °C below it. The value applies to both CPU thermal zones at once and at every boot. Allowed range 60 to 110; the 120 °C shutdown temperature is fixed.'));
		o.datatype = 'range(60,110)';
		o.default = '95';
		o.placeholder = '95';
		o.rmempty = false;

		return Promise.resolve(m.render()).then(function(mapNode) {
			return insertStatusSection(mapNode, statusSection);
		});
	}
});
