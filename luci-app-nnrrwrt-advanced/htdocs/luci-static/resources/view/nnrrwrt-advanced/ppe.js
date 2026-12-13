// SPDX-License-Identifier: Apache-2.0

'use strict';
'require form';
'require fs';
'require uci';
'require view';

function parseKvLine(text) {
	var out = {};
	String(text || '').trim().split(/\s+/).forEach(function(tok) {
		var idx = tok.indexOf('=');
		if (idx > 0)
			out[tok.slice(0, idx)] = tok.slice(idx + 1);
	});
	return out;
}

function parsePpeSummary(text) {
	var kv = parseKvLine(text);
	var num = function(k) {
		var v = parseInt(kv[k], 10);
		return isNaN(v) ? 0 : v;
	};
	return {
		available: Object.keys(kv).length > 0,
		total: num('total'),
		bind: num('bind'),
		unbind: num('unbind'),
		ppe0_bind: num('ppe0_bind'),
		ppe1_bind: num('ppe1_bind'),
		l2b: num('l2b'),
		ipv4: num('ipv4'),
		ipv6: num('ipv6')
	};
}

function parseNpuStatus(text) {
	var kv = parseKvLine(text);
	var wdtTotal = 0;
	if (kv.wdt_count) {
		kv.wdt_count.split(',').forEach(function(n) {
			var v = parseInt(n, 10);
			if (!isNaN(v))
				wdtTotal += v;
		});
	}
	return {
		available: Object.keys(kv).length > 0,
		fw_ver: kv.fw_ver || '',
		mbox_cmds: parseInt(kv.mbox_cmds, 10) || 0,
		mbox_timeouts: parseInt(kv.mbox_timeouts, 10) || 0,
		mbox_errors: parseInt(kv.mbox_errors, 10) || 0,
		wdt_total: wdtTotal
	};
}

function parseHqosClients(text) {
	var res = {
		available: false,
		active: 0,
		max_clients: 8,
		bindings: 0
	};
	var lines = String(text || '').split(/\r?\n/).filter(function(l) {
		return l.trim().length > 0;
	});
	if (!lines.length)
		return res;
	var kv = parseKvLine(lines[0]);
	if (Object.keys(kv).length > 0) {
		res.available = true;
		res.active = parseInt(kv.active, 10) || 0;
		res.max_clients = parseInt(kv.max_clients, 10) || 8;
		res.bindings = parseInt(kv.bindings, 10) || 0;
	}
	return res;
}

function validateHexMark(sectionId, value) {
	var s = String(value || '').trim();
	if (!s)
		return true;
	if (/^0[xX][0-9a-fA-F]{1,8}$/.test(s) || /^[0-9]{1,10}$/.test(s))
		return true;
	return _('Enter a valid decimal or hexadecimal mark (e.g. 0x100).');
}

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
			fs.trimmed('/sys/kernel/debug/ppe/summary').catch(function() { return ''; }),
			fs.trimmed('/sys/kernel/debug/airoha_npu/status').catch(function() { return ''; }),
			fs.trimmed('/sys/kernel/debug/ppe/hqos_clients').catch(function() { return ''; }),
			uci.load('airoha_accel').catch(function() {}),
			uci.load('sqm').catch(function() {})
		]);
	},

	render: function(data) {
		var list = Array.isArray(data) ? data : [];
		var ppeSum = parsePpeSummary(list[0]);
		var npuStat = parseNpuStatus(list[1]);
		var hqosStat = parseHqosClients(list[2]);
		var sqmActive = hasActiveSqm();
		var m, s, o;

		m = new form.Map('airoha_accel', _('PPE Binding'),
			_('PPE sends a flow to hardware after its packet rate reaches the configured threshold. Lower values offload flows sooner; higher values keep short flows on the CPU.'));

		if (ppeSum.available || npuStat.available || hqosStat.available) {
			var rows = [];
			if (npuStat.available) {
				var npuText = (npuStat.fw_ver ? 'FW ' + npuStat.fw_ver : _('Unknown')) +
					' · mbox=' + npuStat.mbox_cmds +
					' (err=' + npuStat.mbox_errors + ', timeout=' + npuStat.mbox_timeouts + ')' +
					' · ' + _('WDT resets') + ': ' + npuStat.wdt_total;
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, _('NPU status')),
					E('td', { 'class': 'td left' }, npuText)
				]));
			}
			if (ppeSum.available) {
				var ppeText = ppeSum.bind + ' / ' + ppeSum.total +
					' (ppe0=' + ppeSum.ppe0_bind + ', ppe1=' + ppeSum.ppe1_bind +
					', L2B=' + ppeSum.l2b + ', IPv4=' + ppeSum.ipv4 +
					', IPv6=' + ppeSum.ipv6 + ')';
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, _('PPE bound flows')),
					E('td', { 'class': 'td left' }, ppeText)
				]));
			}
			if (hqosStat.available) {
				var hqosText = hqosStat.active + ' / ' + hqosStat.max_clients + ' ' +
					_('clients') + ' · ' + hqosStat.bindings + ' ' + _('flows');
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, _('HQoS client bindings')),
					E('td', { 'class': 'td left' }, hqosText)
				]));
			}
			m.description = E('div', {}, [
				E('p', {}, m.description),
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Hardware acceleration telemetry')),
					E('table', { 'class': 'table' }, rows)
				])
			]);
		}

		/* 1. PPE Binding Thresholds */
		s = m.section(form.NamedSection, 'ppe', 'airoha_accel', _('Binding thresholds'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Use custom thresholds'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('When disabled, the kernel uses the upstream 30 packets per second threshold for L2 and L3 flows.');

		o = s.option(form.Value, 'bind_rate_l2b', _('L2 bridge threshold (pps)'),
			_('Packet rate that moves a bridged flow from software processing to PPE.'));
		o.default = '10';
		o.placeholder = '10';
		o.datatype = 'range(1,65535)';
		o.rmempty = false;
		o.depends('enabled', '1');

		o = s.option(form.Value, 'bind_rate_l3', _('L3 routing threshold (pps)'),
			_('Packet rate that moves a routed or NAT flow from software processing to PPE.'));
		o.default = '4';
		o.placeholder = '4';
		o.datatype = 'range(1,65535)';
		o.rmempty = false;
		o.depends('enabled', '1');

		/* 2. Selective Hardware Offload */
		s = m.section(form.NamedSection, 'selective', 'offload', _('Selective hardware offload'),
			_('Skip PPE hardware flowtable for marked flows, tunnel interfaces, or specific UDP ports so local proxies and VPNs stay on the CPU path while other traffic stays offloaded.'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable selective bypass'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Value, 'bypass_mark', _('Bypass fwmark'),
			_('Hexadecimal or decimal netfilter mark bitmask (for example 0x100). Flows matching this mask stay in software.'));
		o.default = '0x100';
		o.placeholder = '0x100';
		o.validate = validateHexMark;
		o.depends('enabled', '1');

		o = s.option(form.DynamicList, 'exclude_ifname', _('Bypass interfaces'),
			_('Interfaces whose ingress or egress traffic bypasses the hardware flowtable (for example wg0, tun0).'));
		o.datatype = 'network';
		o.depends('enabled', '1');

		o = s.option(form.DynamicList, 'exclude_udp_port', _('Bypass UDP ports'),
			_('Source or destination UDP ports excluded from the hardware flowtable.'));
		o.datatype = 'port';
		o.depends('enabled', '1');

		/* 3. Hardware QoS & Adaptive RX Coalescing */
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

		/* 4. Per-Client MAC Hardware Rate Limits */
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
