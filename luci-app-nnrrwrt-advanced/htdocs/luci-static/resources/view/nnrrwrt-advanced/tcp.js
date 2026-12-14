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
		var list = Array.isArray(data) ? data : [];
		var availRaw = list[0];
		var activeCong = String(list[1] || '').trim();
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

		m = new form.Map('nnrrwrt_advanced', _('TCP Congestion'),
			_('Select the Linux TCP congestion control algorithm written to /proc/sys/net/ipv4/tcp_congestion_control at start and reload.'));

		s = m.section(form.NamedSection, 'main', 'nnrrwrt_advanced', _('Congestion control settings'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.ListValue, 'tcp_congestion_control', _('TCP congestion control'),
			_('Congestion control algorithm written to /proc/sys/net/ipv4/tcp_congestion_control at start and reload. Applies to new TCP connections at once; existing connections keep their current algorithm.'));
		algos.forEach(function(name) {
			o.value(name, labels[name] || name);
		});
		o.default = 'bbr';
		o.rmempty = false;

		o = s.option(form.DummyValue, '_tcp_cong_running', _('Active in the running system'));
		o.cfgvalue = function() {
			return activeCong ? (labels[activeCong] || activeCong) : _('Unknown');
		};

		return m.render();
	}
});
