// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require uci';
'require view';

function hasActiveSqm() {
	var active = false;
	if (typeof uci.sections !== 'function')
		return false;
	try {
		uci.sections('sqm', 'queue', function(s) {
			if (s && s.enabled === '1')
				active = true;
		});
	} catch (e) {}
	return active;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('airoha_accel').catch(function() {}),
			uci.load('sqm').catch(function() {})
		]);
	},

	render: function() {
		var sqmActive = hasActiveSqm();
		var m, s, o;

		m = new form.Map('airoha_accel', _('Hardware QoS'),
			_('Configure QDMA hardware traffic shaping, queue scheduling, adaptive RX interrupt coalescing, and per-client MAC rate limits without leaving the PPE fast path.'));

		/* 1. Hardware QoS & Adaptive RX Coalescing */
		var hwqosDesc = _('Programs QDMA hardware HTB shaping, 8-band ETS priority scheduling, and net_dim adaptive RX interrupt moderation without leaving the PPE fast path.');
		if (sqmActive)
			hwqosDesc += ' ' + _('Software SQM is currently active. Disable SQM before enabling QDMA hardware QoS.');

		s = m.section(form.NamedSection, 'hwqos', 'qos', _('Hardware QoS & RX coalescing'), hwqosDesc);
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable hardware QoS'),
			_('Mutually exclusive with software SQM. Leaves OLT T-CONT allocation untouched on pon0.'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Value, 'wan_ifname', _('WAN egress interface'),
			_('Leave empty to detect from network.wan or pon0.'));
		o.placeholder = 'pon0';
		o.depends('enabled', '1');

		o = s.option(form.Value, 'wan_uplink_kbps', _('WAN uplink rate (kbps)'),
			_('0 disables uplink HTB shaping. Maximum 2000000 kbps.'));
		o.default = '0';
		o.placeholder = '0';
		o.datatype = 'range(0,2000000)';
		o.depends('enabled', '1');

		o = s.option(form.Value, 'lan_downlink_kbps', _('LAN downlink rate (kbps)'),
			_('0 disables downlink HTB shaping across LAN ports. Maximum 2000000 kbps.'));
		o.default = '0';
		o.placeholder = '0';
		o.datatype = 'range(0,2000000)';
		o.depends('enabled', '1');

		o = s.option(form.ListValue, 'sched_mode', _('Queue scheduler'));
		o.value('ets', _('ETS (2 strict priority + 6 WRR)'));
		o.value('sp', _('Strict priority (8 bands)'));
		o.value('wrr', _('Weighted round-robin (8 bands)'));
		o.default = 'ets';
		o.depends('enabled', '1');

		o = s.option(form.Flag, 'adaptive_rx', _('Adaptive RX coalescing (net_dim)'),
			_('Keeps 0 us / 1 packet latency at low load and raises hardware RX batching under sustained throughput.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'rx_usecs', _('Manual RX coalesce time (us)'),
			_('Hardware 20 us tick granularity (0 to 5100 us).'));
		o.default = '0';
		o.placeholder = '0';
		o.datatype = 'range(0,5100)';
		o.depends('adaptive_rx', '0');

		o = s.option(form.Value, 'rx_frames', _('Manual RX coalesce frames'),
			_('Maximum frames buffered before raising an RX interrupt (0 to 255).'));
		o.default = '1';
		o.placeholder = '1';
		o.datatype = 'range(0,255)';
		o.depends('adaptive_rx', '0');

		/* 2. Per-Client MAC Hardware Rate Limits */
		s = m.section(form.TypedSection, 'hqos_client', _('Per-client MAC hardware rate limits'),
			_('Hardware TRTCM rate limiting on QDMA0 channels 16..31 (downlink) and global shaper meters (uplink). Supports up to 8 active clients.'));
		s.anonymous = true;
		s.addremove = true;
		s.template = 'cbi/tblsection';

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'mac', _('MAC address'));
		o.datatype = 'macaddr';
		o.placeholder = '00:11:22:33:44:55';
		o.rmempty = false;

		o = s.option(form.Value, 'up_kbps', _('Uplink (kbps)'));
		o.datatype = 'range(0,2000000)';
		o.default = '0';
		o.placeholder = '50000';

		o = s.option(form.Value, 'down_kbps', _('Downlink (kbps)'));
		o.datatype = 'range(0,2000000)';
		o.default = '0';
		o.placeholder = '200000';

		o = s.option(form.Value, 'comment', _('Note'));
		o.placeholder = 'NAS';

		return m.render();
	}
});
