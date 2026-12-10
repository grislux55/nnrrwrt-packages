// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require fs';
'require uci';
'require view';

return view.extend({
	load: function() {
		return Promise.all([
			fs.trimmed('/proc/sys/net/ipv4/tcp_available_congestion_control').catch(function() { return ''; }),
			fs.trimmed('/proc/sys/net/ipv4/tcp_congestion_control').catch(function() { return ''; }),
			uci.load('nnrrwrt_advanced').catch(function() {})
		]);
	},

	render: function(data) {
		var availRaw = data[0];
		var activeCong = String(data[1] || '').trim();
		var savedCong = String(uci.get('nnrrwrt_advanced', 'main', 'tcp_congestion_control') || '').trim();
		var labels = {
			bbr: 'bbr (BBRv3)',
			bbr1: 'bbr1 (BBRv1)',
			cubic: 'cubic',
			reno: 'reno',
			hybla: 'hybla',
			scalable: 'scalable'
		};
		var algos = String(availRaw || '').trim().split(/\s+/).filter(Boolean);
		var m, s, o;

		if (!algos.length)
			algos = ['bbr', 'cubic', 'reno'];
		if (activeCong && algos.indexOf(activeCong) === -1)
			algos.push(activeCong);
		if (savedCong && algos.indexOf(savedCong) === -1)
			algos.push(savedCong);

		m = new form.Map('nnrrwrt_advanced', _('Advanced'),
			_('Settings of NNRRWrt features that the other configuration pages do not cover. Each tab states when a change takes effect.'));

		s = m.section(form.NamedSection, 'main', 'nnrrwrt_advanced');
		s.anonymous = true;
		s.addremove = false;

		s.tab('thermal', _('Thermal'));
		s.tab('tcp_cong', _('TCP congestion'));

		o = s.taboption('thermal', form.Value, 'throttle_temp', _('Throttling temperature (°C)'),
			_('The CPU frequency limit tightens one step per second while the temperature at or above this value keeps rising, relaxes while it falls, and is released once the temperature is 1 °C below it. The value applies to both CPU thermal zones at once and at every boot. Allowed range 60 to 110; the 120 °C shutdown temperature is fixed.'));
		o.datatype = 'range(60,110)';
		o.default = '95';
		o.placeholder = '95';
		o.rmempty = false;

		o = s.taboption('tcp_cong', form.ListValue, 'tcp_congestion_control', _('TCP congestion control'),
			_('Congestion control algorithm written to /proc/sys/net/ipv4/tcp_congestion_control at start and reload. Applies to new TCP connections at once; existing connections keep their current algorithm.'));
		algos.forEach(function(name) {
			o.value(name, labels[name] || name);
		});
		o.default = 'bbr';
		o.rmempty = false;

		o = s.taboption('tcp_cong', form.DummyValue, '_tcp_cong_running', _('Active in the running system'));
		o.cfgvalue = function() {
			return activeCong || _('Unknown');
		};

		return m.render();
	}
});
