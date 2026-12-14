// SPDX-License-Identifier: Apache-2.0

'use strict';
'require dom';
'require fs';
'require poll';
'require rpc';
'require view';

var SVG_NS = 'http://www.w3.org/2000/svg';
var NBSP = '\u00a0';
var HISTORY_LIMIT = 60;
var SCOPE_W = 600;
var SCOPE_H = 132;
var SCOPE_PAD_TOP = 10;
var SCOPE_PAD_BOTTOM = 6;

var callSystemBoard = rpc.declare({
	object: 'system',
	method: 'board'
});

var callSystemInfo = rpc.declare({
	object: 'system',
	method: 'info'
});

var callNetDump = rpc.declare({
	object: 'network.interface',
	method: 'dump'
});

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list'
});

var callStatic = rpc.declare({
	object: 'luci.nnrrwrt_dashboard',
	method: 'get_static'
});

var callFast = rpc.declare({
	object: 'luci.nnrrwrt_dashboard',
	method: 'get_fast'
});

function setText(el, value) {
	if (!el)
		return;
	var next = value == null ? '' : String(value);
	if (el.textContent !== next)
		el.textContent = next;
}

function setClass(el, cls) {
	if (el && el.className !== cls)
		el.className = cls;
}

function setAttr(el, name, value) {
	if (!el)
		return;
	if (value === null || value === undefined) {
		if (el.hasAttribute(name))
			el.removeAttribute(name);
		return;
	}
	var next = String(value);
	if (el.getAttribute(name) !== next)
		el.setAttribute(name, next);
}

function setHidden(el, hidden) {
	if (el && el.hidden !== !!hidden)
		el.hidden = !!hidden;
}

function svgEl(tag, attrs, children) {
	var node = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function(k) {
			if (attrs[k] !== null && attrs[k] !== undefined)
				node.setAttribute(k, String(attrs[k]));
		});
	}
	if (Array.isArray(children)) {
		children.forEach(function(child) {
			if (child)
				node.appendChild(child);
		});
	} else if (typeof children === 'string') {
		node.textContent = children;
	}
	return node;
}

function ensureStylesheet() {
	if (document.getElementById('nnrrwrt-dashboard-css'))
		return;
	var link = document.createElement('link');
	link.id = 'nnrrwrt-dashboard-css';
	link.rel = 'stylesheet';
	link.href = L.resource('view/nnrrwrt-dashboard/dashboard.css');
	document.head.appendChild(link);
}

function fmtNum(value, maxFrac, minFrac) {
	var n = Number(value);
	if (!Number.isFinite(n))
		return '0';
	try {
		return new Intl.NumberFormat(undefined, {
			maximumFractionDigits: maxFrac !== undefined ? maxFrac : 1,
			minimumFractionDigits: minFrac !== undefined ? minFrac : 0
		}).format(n);
	} catch (e) {
		return n.toFixed(maxFrac !== undefined ? maxFrac : 1);
	}
}

function formatBitrate(bps) {
	var n = Number(bps);
	if (!Number.isFinite(n) || n <= 0)
		return '0' + NBSP + 'bps';
	if (n >= 1e9)
		return fmtNum(n / 1e9, 2, 2) + NBSP + 'Gbps';
	if (n >= 1e6)
		return fmtNum(n / 1e6, 1, 1) + NBSP + 'Mbps';
	if (n >= 1e3)
		return fmtNum(n / 1e3, 0, 0) + NBSP + 'Kbps';
	return fmtNum(n, 0, 0) + NBSP + 'bps';
}

function formatBytes(bytes) {
	var n = Number(bytes);
	if (!Number.isFinite(n) || n <= 0)
		return '0' + NBSP + 'B';
	var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	var idx = 0;
	while (n >= 1024 && idx < units.length - 1) {
		n /= 1024;
		idx++;
	}
	return fmtNum(n, idx >= 2 ? 1 : 0, idx >= 3 ? 2 : 0) + NBSP + units[idx];
}

function formatDuration(sec) {
	var s = Math.max(0, Math.floor(Number(sec) || 0));
	var days = Math.floor(s / 86400);
	var hours = Math.floor((s % 86400) / 3600);
	var mins = Math.floor((s % 3600) / 60);
	if (days > 0)
		return days + _('d') + ' ' + hours + _('h') + ' ' + mins + _('m');
	if (hours > 0)
		return hours + _('h') + ' ' + mins + _('m');
	return mins + _('m') + ' ' + (s % 60) + _('s');
}

function formatLinkSpeed(mbps) {
	var n = Number(mbps);
	if (!Number.isFinite(n) || n <= 0)
		return _('Link up');
	if (n >= 1000) {
		var g = n / 1000;
		return fmtNum(g, g % 1 === 0 ? 0 : 1, 0) + NBSP + 'Gbps';
	}
	return fmtNum(n, 0, 0) + NBSP + 'Mbps';
}

function ponModeLabel(mode) {
	switch (mode) {
	case 'xgpon': return 'XG-PON';
	case 'xgspon': return 'XGS-PON';
	case 'gpon': return 'GPON';
	case 'epon-10g-1g': return '10G-EPON 10G/1G';
	case 'epon-10g-10g': return '10G-EPON 10G/10G';
	case 'epon-1g': return 'EPON 1G';
	default: return mode || _('Unconfigured');
	}
}

function ponStateSummary(pon) {
	if (!pon || !pon.available)
		return { text: _('Unavailable'), tone: 'warn' };
	if (!pon.optical_signal)
		return { text: _('Loss of signal (LOS)'), tone: 'crit' };
	if (pon.is_epon) {
		if (pon.mpcp_state === 'registered')
			return { text: _('MPCP registered'), tone: 'ok' };
		if (pon.mpcp_state === 'denied')
			return { text: _('Registration denied'), tone: 'crit' };
		return { text: pon.mpcp_state || _('Registering…'), tone: 'warn' };
	}
	var st = (pon.onu_state || '').toUpperCase();
	if (st.indexOf('O5') === 0 || pon.lifecycle === 'operational')
		return { text: st ? (st + ' (' + _('Operational') + ')') : _('Operational'), tone: 'ok' };
	if (st.indexOf('O6') === 0 || st.indexOf('O7') === 0)
		return { text: st, tone: 'crit' };
	return { text: st || _('Synchronizing…'), tone: 'warn' };
}

function rxOpticalJudge(pon) {
	if (!pon || !pon.optical_signal || typeof pon.rx_power_dbm !== 'number')
		return { tone: 'crit', note: _('No optical carrier detected on SC/APC input') };
	var rx = pon.rx_power_dbm;
	if (rx < -30)
		return { tone: 'crit', note: _('Critical attenuation (below -30 dBm)') };
	if (rx < -27)
		return { tone: 'warn', note: _('Marginal low power (-30 to -27 dBm)') };
	if (rx <= -8)
		return { tone: 'ok', note: _('Optimal receive window (-27 to -8 dBm)') };
	if (rx <= -6)
		return { tone: 'warn', note: _('High input power (-8 to -6 dBm); consider attenuator') };
	return { tone: 'crit', note: _('Optical overload risk (above -6 dBm); add attenuator') };
}

function computeScopeCeiling(maxBps) {
	var tiers = [
		1e6, 5e6, 10e6, 25e6, 50e6, 100e6,
		250e6, 500e6, 1e9, 2.5e9, 5e9, 10e9
	];
	var target = Math.max(1e6, (Number(maxBps) || 0) * 1.15);
	for (var i = 0; i < tiers.length; i++) {
		if (tiers[i] >= target)
			return tiers[i];
	}
	return 10e9;
}

function readUrlPort() {
	try {
		var params = new URLSearchParams(window.location.search);
		return params.get('port') || null;
	} catch (e) {
		return null;
	}
}

function syncUrlPort(portId, defaultPortId) {
	try {
		var url = new URL(window.location.href);
		if (portId && portId !== (defaultPortId || null))
			url.searchParams.set('port', portId);
		else
			url.searchParams.delete('port');
		window.history.replaceState(null, '', url.pathname + url.search + url.hash);
	} catch (e) {}
}

function getOpticalPortId(st, ports) {
	var list = Array.isArray(ports) ? ports : [];
	var opt = list.find(function(p) { return p && p.role === 'optical'; });
	if (opt && opt.id)
		return opt.id;
	if (st && st.staticData && st.staticData.pon_config && st.staticData.pon_config.device)
		return st.staticData.pon_config.device;
	if (st && st.pon && st.pon.device)
		return st.pon.device;
	return 'pon0';
}

function resolvePortTraffic(port, rate) {
	var p = port || {};
	var r = rate || { rx_bps: 0, tx_bps: 0 };
	if (p.role === 'optical') {
		return {
			down_bps: r.rx_bps,
			up_bps: r.tx_bps,
			down_bytes: p.rx_bytes,
			up_bytes: p.tx_bytes,
			down_tag: 'RX',
			up_tag: 'TX'
		};
	}
	return {
		down_bps: r.tx_bps,
		up_bps: r.rx_bps,
		down_bytes: p.tx_bytes,
		up_bytes: p.rx_bytes,
		down_tag: 'TX',
		up_tag: 'RX'
	};
}

function evalPonLedState(led, pon) {
	var lit = !!led.lit;
	var blinking = !!led.blinking;
	var ponDev = (pon && pon.available && pon.device) ? pon.device : null;
	var ponRunning = ponDev && pon.lifecycle !== 'stopped';

	if (ponRunning && led.trigger === (ponDev + '-los')) {
		lit = !pon.optical_signal;
		blinking = !pon.optical_signal;
	} else if (ponRunning && led.trigger === (ponDev + '-registration')) {
		if (pon.optical_signal) {
			lit = true;
			blinking = pon.is_epon ? (pon.mpcp_state !== 'registered') : (pon.onu_state !== 'O5');
		} else {
			lit = false;
			blinking = false;
		}
	} else if (ponRunning && led.trigger === (ponDev + '-online')) {
		lit = !!(pon.optical_signal && pon.service_ready);
		blinking = false;
	}

	return { lit: lit, blinking: blinking };
}

function serviceRunning(svcList, name) {
	var svc = svcList && name ? svcList[name] : null;
	if (!svc || typeof svc.instances !== 'object' || !svc.instances)
		return false;
	var keys = Object.keys(svc.instances);
	for (var i = 0; i < keys.length; i++) {
		var inst = svc.instances[keys[i]];
		if (inst && inst.running === true)
			return true;
	}
	return false;
}

function resolveServices(svcConfigs, svcList) {
	var list = Array.isArray(svcConfigs) ? svcConfigs : [];
	return list.map(function(svc) {
		var state = svc.static_state || 'standby';
		if (svc.ubus_name) {
			var run = serviceRunning(svcList, svc.ubus_name);
			if (run)
				state = 'running';
			else if (svc.standby_if_stopped)
				state = 'standby';
			else if (svc.id === 'pond')
				state = 'stopped';
			else
				state = svc.configured ? 'stopped' : 'standby';
		}
		return {
			id: svc.id,
			name: svc.name,
			state: state,
			rules: svc.rules,
			shares: svc.shares,
			path: svc.path
		};
	});
}

function pickSessionInterfaces(netDump) {
	var list = Array.isArray(netDump && netDump.interface) ? netDump.interface : [];
	var byName = {};
	list.forEach(function(ifc) {
		if (ifc && ifc.interface)
			byName[ifc.interface] = ifc;
	});

	var wan4 = byName.wan || null;
	var wan6 = byName.wan6 || null;
	var lan = byName.lan || null;

	if (!wan4 || !wan4.up) {
		for (var i = 0; i < list.length; i++) {
			var cand = list[i];
			if (!cand || !cand.up || cand.interface === 'loopback' || cand.interface === 'lan' || cand.interface === 'tr069')
				continue;
			if (Array.isArray(cand['ipv4-address']) && cand['ipv4-address'].length > 0) {
				wan4 = cand;
				break;
			}
		}
	}

	if (!wan6 || !wan6.up) {
		for (var j = 0; j < list.length; j++) {
			var cand6 = list[j];
			if (!cand6 || !cand6.up || cand6.interface === 'loopback' || cand6.interface === 'lan' || cand6.interface === 'tr069')
				continue;
			if ((Array.isArray(cand6['ipv6-address']) && cand6['ipv6-address'].length > 0) ||
			    (Array.isArray(cand6['ipv6-prefix']) && cand6['ipv6-prefix'].length > 0)) {
				wan6 = cand6;
				break;
			}
		}
	}

	return { wan4: wan4, wan6: wan6, lan: lan, all: list };
}

function renderSocketGraphic(role) {
	if (role === 'optical') {
		return E('div', { 'class': 'nnrrwrt-jack is-sc-apc', 'aria-hidden': 'true' }, [
			E('span', { 'class': 'nnrrwrt-jack-ferrule' })
		]);
	}
	if (role === 'sfp') {
		return E('div', { 'class': 'nnrrwrt-jack is-sfp', 'aria-hidden': 'true' }, [
			E('span', { 'class': 'nnrrwrt-jack-sfp-cage' }, [
				E('span', { 'class': 'nnrrwrt-jack-sfp-slot' }),
				E('span', { 'class': 'nnrrwrt-jack-sfp-slot' }),
				E('span', { 'class': 'nnrrwrt-jack-sfp-bail' })
			])
		]);
	}
	if (role === 'usb') {
		return E('div', { 'class': 'nnrrwrt-jack is-usb', 'aria-hidden': 'true' }, [
			E('span', { 'class': 'nnrrwrt-jack-usb-bar' })
		]);
	}
	return E('div', { 'class': 'nnrrwrt-jack', 'aria-hidden': 'true' }, [
		E('div', { 'class': 'nnrrwrt-jack-pins' }, [
			E('span'), E('span'), E('span'), E('span'),
			E('span'), E('span'), E('span'), E('span')
		])
	]);
}

function parseJsonExec(res) {
	if (!res || res.code !== 0 || !res.stdout)
		return null;
	try {
		return JSON.parse(res.stdout);
	} catch (e) {
		return null;
	}
}

function shapePonTelemetry(ponCfg, snap, proto) {
	if (!snap || snap.schema_version !== 1 || !snap.line) {
		return {
			available: false,
			device: ponCfg && ponCfg.device || null,
			mode_configured: ponCfg && ponCfg.mode_configured || ''
		};
	}

	var line = snap.line || {};
	var fe = snap.frontend || {};
	var reg = snap.registration || {};
	var dp = snap.datapath || {};
	var cnt = snap.counters || {};
	var activeMode = (line.active_mode && line.active_mode !== 'none') ? line.active_mode : '';
	var cfgMode = line.configured_mode || (ponCfg && ponCfg.mode_configured) || '';
	var shownMode = activeMode || cfgMode;
	var isEpon = shownMode.indexOf('epon-') === 0;

	return {
		available: true,
		device: ponCfg.device,
		is_epon: isEpon,
		mode_active: activeMode,
		mode_configured: cfgMode,
		lifecycle: line.lifecycle || 'unknown',
		optical_signal: line.optical_signal === true || line.optical_signal == 1,
		phy_ready: line.phy_ready === true || line.pcs_sync === true,
		sync_state: isEpon ? (line.pcs_sync ? 'in-sync' : 'hunt') : (line.xgtc_sync || 'unknown'),
		rx_power_dbm: (fe && !fe.error && typeof fe.rx_power_dbm === 'number') ? fe.rx_power_dbm : null,
		tx_power_dbm: (fe && !fe.error && typeof fe.tx_power_dbm === 'number') ? fe.tx_power_dbm : null,
		temp_c: (fe && !fe.error && typeof fe.temperature_celsius === 'number') ? fe.temperature_celsius : null,
		voltage_v: (fe && !fe.error && typeof fe.voltage_volts === 'number') ? fe.voltage_volts : null,
		tx_bias_ma: (fe && !fe.error && typeof fe.tx_bias_ma === 'number') ? fe.tx_bias_ma : null,
		calibration: fe && fe.calibration || 'unknown',
		tx_gate_enabled: !!(fe && fe.tx_gate_enabled === true),
		onu_state: reg.onu_state || null,
		onu_id: reg.onu_id_valid === true ? reg.onu_id : null,
		mpcp_state: reg.mpcp_state || null,
		llid: reg.llid_valid === true ? reg.llid : null,
		upstream_tx_armed: reg.upstream_tx_armed === true,
		data_path_configured: dp.data_path_configured === true,
		service_ready: dp.service_ready === true,
		counters: {
			sync_losses: cnt.sync_losses != null ? cnt.sync_losses : 0,
			recoveries: cnt.recoveries != null ? cnt.recoveries : 0,
			xgem_rx: cnt.xgem_rx != null ? cnt.xgem_rx : null,
			xgem_tx: cnt.xgem_tx != null ? cnt.xgem_tx : null
		},
		protocol: proto ? {
			channel_online: proto.channel_available === true,
			loid_configured: proto.loid_configured === true,
			auth: proto.authentication_meaning || proto.authentication_status || null,
			olt_vendor: proto.olt_vendor_id || null,
			olt_equipment: proto.olt_equipment_id || null,
			backend_state: proto.backend_state || null,
			vlan_ids: Array.isArray(proto.vlan_ids) ? proto.vlan_ids : [],
			all_vlans: proto.data_path_all_vlans === true,
			multicast_vlan_ids: Array.isArray(proto.multicast_vlan_ids) ? proto.multicast_vlan_ids : []
		} : null
	};
}

function formatUbiSummary(ubi) {
	if (!ubi || ubi.required === false || (!ubi.present && ubi.required !== true))
		return { note: '', tooltip: '', unhealthy: false };

	var tipParts = [];
	if (ubi.device)
		tipParts.push(ubi.device);
	if (typeof ubi.bad_peb_count === 'number')
		tipParts.push(_('Bad PEBs: %d').format(ubi.bad_peb_count));
	if (typeof ubi.max_ec === 'number')
		tipParts.push(_('Max EC: %d').format(ubi.max_ec));
	if (typeof ubi.avail_eraseblocks === 'number' && typeof ubi.total_eraseblocks === 'number')
		tipParts.push(_('Free PEBs: %d/%d').format(ubi.avail_eraseblocks, ubi.total_eraseblocks));

	if (ubi.healthy) {
		var okNote = _('UBI volumes verified');
		if (typeof ubi.bad_peb_count === 'number' && ubi.bad_peb_count > 0)
			okNote += ', ' + _('Bad PEBs: %d').format(ubi.bad_peb_count);
		return { note: okNote, tooltip: tipParts.join(' · '), unhealthy: false };
	}

	var vols = ubi.volumes || {};
	var details = (ubi.missing || []).map(function(name) {
		var v = vols[name];
		if (!v)
			return name;
		if (v.corrupted)
			return name + ' (' + _('corrupted') + ')';
		if (v.data_bytes <= 0 || v.reserved_bytes <= 0)
			return name + ' (' + _('empty') + ')';
		return name;
	});
	return {
		note: _('Check UBI: ') + (details.join(', ') || _('unknown')),
		tooltip: tipParts.join(' · '),
		unhealthy: true
	};
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		ensureStylesheet();
		var self = this;
		return Promise.all([
			L.resolveDefault(callStatic(), {}),
			L.resolveDefault(callSystemBoard(), {}),
			L.resolveDefault(callSystemInfo(), {}),
			L.resolveDefault(callNetDump(), {}),
			L.resolveDefault(callFast(), {}),
			L.resolveDefault(callServiceList(), {})
		]).then(function(res) {
			var staticData = res[0] || {};
			return self.fetchPonTelemetry(staticData.pon_config).then(function(ponData) {
				return {
					staticData: staticData,
					board: res[1] || {},
					sysinfo: res[2] || {},
					netDump: res[3] || {},
					fast: res[4] || {},
					serviceList: res[5] || {},
					pon: ponData
				};
			});
		});
	},

	fetchFastBundle: function() {
		return Promise.all([
			callSystemInfo(),
			callNetDump(),
			callFast()
		]);
	},

	fetchPonTelemetry: function(ponCfg) {
		if (!ponCfg || !ponCfg.configured || !ponCfg.device || !ponCfg.has_ponctl) {
			return Promise.resolve({
				available: false,
				device: ponCfg && ponCfg.device || null,
				mode_configured: ponCfg && ponCfg.mode_configured || ''
			});
		}

		return L.resolveDefault(
			fs.exec('/usr/sbin/ponctl', [ '--device', ponCfg.device, 'status', '--json' ]),
			null
		).then(function(res) {
			var snap = parseJsonExec(res);
			if (!snap || snap.schema_version !== 1 || !snap.line)
				return shapePonTelemetry(ponCfg, null, null);

			var line = snap.line || {};
			var activeMode = (line.active_mode && line.active_mode !== 'none') ? line.active_mode : '';
			var shownMode = activeMode || line.configured_mode || ponCfg.mode_configured || '';
			var isEpon = shownMode.indexOf('epon-') === 0;
			var wantProto = ponCfg.line && ponCfg.has_pondctl &&
				((isEpon && ponCfg.has_oam) || (!isEpon && ponCfg.has_omci));

			if (!wantProto)
				return shapePonTelemetry(ponCfg, snap, null);

			return L.resolveDefault(
				fs.exec('/usr/bin/pondctl', [ 'status', '--line', ponCfg.line ]),
				null
			).then(function(protoRes) {
				return shapePonTelemetry(ponCfg, snap, parseJsonExec(protoRes));
			});
		});
	},

	fetchSlowBundle: function() {
		var st = this.initState();
		var seq = ++st.slowSeq;
		var ponCfg = st.staticData && st.staticData.pon_config;

		return Promise.all([
			L.resolveDefault(callServiceList(), null),
			this.fetchPonTelemetry(ponCfg)
		]).then(function(res) {
			if (seq !== st.slowSeq)
				return false;
			if (res[0] !== null)
				st.serviceList = res[0];
			if (res[1])
				st.pon = res[1];
			return true;
		});
	},

	initState: function() {
		if (this._state)
			return this._state;
		this._state = {
			selectedPort: readUrlPort(),
			paused: false,
			lastError: null,
			prevTsMs: null,
			prevPorts: {},
			prevCpu: null,
			portRates: {},
			cpuUsage: { total: null, cores: [] },
			scopeDev: null,
			scopeMode: _('WAN optical uplink'),
			history: [],
			slowSeq: 0,
			staticData: {},
			board: {},
			sysinfo: {},
			sessions: { wan4: null, wan6: null, lan: null, all: [] },
			fast: {},
			pon: { available: false },
			serviceList: {}
		};
		return this._state;
	},

	ingestInitial: function(bundle) {
		var st = this.initState();
		st.staticData = bundle.staticData || {};
		st.board = bundle.board || {};
		st.serviceList = bundle.serviceList || {};
		st.pon = bundle.pon || { available: false };
		this.ingestFast(bundle.sysinfo || {}, bundle.netDump || {}, bundle.fast || {});
	},

	ingestFast: function(sysinfo, netDump, fast) {
		var st = this.initState();
		var f = fast || {};
		var tsMs = Number(f.ts_ms);

		if (st.prevTsMs !== null && Number.isFinite(tsMs) && tsMs < st.prevTsMs)
			return false;

		var dtMs = (st.prevTsMs !== null && Number.isFinite(tsMs)) ? (tsMs - st.prevTsMs) : 0;
		var ports = Array.isArray(f.ports) ? f.ports : [];

		if (dtMs > 150) {
			var nextRates = {};
			ports.forEach(function(p) {
				var prev = st.prevPorts[p.id];
				if (prev && p.present) {
					var dRx = Math.max(0, (Number(p.rx_bytes) || 0) - prev.rx_bytes);
					var dTx = Math.max(0, (Number(p.tx_bytes) || 0) - prev.tx_bytes);
					nextRates[p.id] = {
						rx_bps: (dRx * 8 * 1000) / dtMs,
						tx_bps: (dTx * 8 * 1000) / dtMs
					};
				} else {
					nextRates[p.id] = { rx_bps: 0, tx_bps: 0 };
				}
			});
			st.portRates = nextRates;

			var curCpu = f.cpu_stat;
			if (curCpu && st.prevCpu && curCpu.total && st.prevCpu.total) {
				var dTotal = curCpu.total.total - st.prevCpu.total.total;
				var dBusy = curCpu.total.busy - st.prevCpu.total.busy;
				var totalPct = dTotal > 0 ? Math.min(100, Math.max(0, (dBusy * 100) / dTotal)) : 0;
				var corePcts = [];
				var prevCoreMap = {};
				(st.prevCpu.cores || []).forEach(function(c) { prevCoreMap[c.id] = c; });
				(curCpu.cores || []).forEach(function(c, idx) {
					var pc = prevCoreMap[c.id];
					var pct = 0;
					if (pc && (c.total - pc.total) > 0)
						pct = Math.min(100, Math.max(0, ((c.busy - pc.busy) * 100) / (c.total - pc.total)));
					corePcts.push({ label: 'C' + idx, pct: pct });
				});
				st.cpuUsage = { total: totalPct, cores: corePcts };
			}
		}

		if (Number.isFinite(tsMs)) {
			st.prevTsMs = tsMs;
			var map = {};
			ports.forEach(function(p) {
				map[p.id] = {
					rx_bytes: Number(p.rx_bytes) || 0,
					tx_bytes: Number(p.tx_bytes) || 0
				};
			});
			st.prevPorts = map;
			if (f.cpu_stat)
				st.prevCpu = f.cpu_stat;
		}

		var sessions = pickSessionInterfaces(netDump || {});
		var ponPort = ports.find(function(p) { return p.role === 'optical'; }) || null;
		var opticalId = getOpticalPortId(st, ports);
		var meterPortId = opticalId;
		var meterMode = _('WAN optical uplink');

		if (ponPort && ponPort.present && ponPort.up) {
			meterPortId = ponPort.id;
			meterMode = (sessions.wan4 && sessions.wan4.up) ? _('WAN routed uplink') : _('Optical bridge / L2 trunk');
		} else {
			var activeLan = ports.find(function(p) { return p.role !== 'optical' && p.up; });
			if (activeLan) {
				meterPortId = activeLan.id;
				meterMode = _('LAN / relay port');
			}
		}

		if (st.scopeDev !== meterPortId) {
			st.scopeDev = meterPortId;
			st.history = [];
		}
		st.scopeMode = meterMode;

		if (dtMs > 150) {
			var meterPort = ports.find(function(p) { return p.id === meterPortId; }) ||
				{ id: meterPortId, role: meterPortId === opticalId ? 'optical' : 'lan' };
			var mr = st.portRates[meterPortId] || { rx_bps: 0, tx_bps: 0 };
			var mtf = resolvePortTraffic(meterPort, mr);
			st.history.push({ down: mtf.down_bps, up: mtf.up_bps });
			if (st.history.length > HISTORY_LIMIT)
				st.history.shift();
		}

		st.sysinfo = sysinfo || {};
		st.sessions = sessions;
		st.fast = f;
		return true;
	},

	createShell: function() {
		var self = this;
		var refs = {};
		this._refs = refs;

		refs.errorBanner = E('div', {
			'class': 'nnrrwrt-live-status',
			'aria-live': 'polite',
			'hidden': true
		});

		/* Chassis top */
		refs.hostnameEl = E('h2', { 'class': 'nnrrwrt-hostname', 'translate': 'no' });
		refs.modelTagEl = E('span', { 'class': 'nnrrwrt-model-tag', 'translate': 'no' });
		refs.firmwareEl = E('strong', { 'translate': 'no' });
		refs.kernelEl = E('strong', { 'translate': 'no' });
		refs.uptimeEl = E('strong');
		refs.thermalValEl = E('strong', { 'translate': 'no' });
		refs.thermalItemEl = E('a', {
			'class': 'nnrrwrt-meta-item nnrrwrt-meta-link',
			'href': L.url('admin/system/thermal'),
			'hidden': true
		}, [
			_('Thermal'), ': ', refs.thermalValEl
		]);

		refs.ledStripEl = E('a', {
			'class': 'nnrrwrt-led-strip',
			'href': L.url('admin/system/leds'),
			'aria-label': _('Configure front-panel LEDs'),
			'hidden': true
		});
		refs.ledKey = '';
		refs.ledNodes = {};

		refs.pauseLabelEl = E('span');
		refs.pauseBtn = E('button', {
			'type': 'button',
			'class': 'nnrrwrt-pause-btn',
			'aria-pressed': 'false',
			'click': function() {
				self._state.paused = !self._state.paused;
				self.updateDom();
			}
		}, [
			E('span', { 'class': 'nnrrwrt-live-dot', 'aria-hidden': 'true' }),
			refs.pauseLabelEl
		]);

		refs.portBayEl = E('div', { 'class': 'nnrrwrt-port-bay' });
		refs.slotKey = '';
		refs.slotNodes = {};

		/* Port inspector */
		refs.inspTitleEl = E('strong', { 'translate': 'no' });
		refs.inspDescEl = E('span');
		refs.inspMacEl = E('span', { 'class': 'nnrrwrt-inspector-code', 'translate': 'no', 'hidden': true });
		refs.inspDownEl = E('span', { 'translate': 'no', 'hidden': true });
		refs.inspUpEl = E('span', { 'translate': 'no', 'hidden': true });
		refs.inspLinkEl = E('a', { 'class': 'nnrrwrt-inspector-link' });
		refs.inspectorEl = E('div', { 'class': 'nnrrwrt-port-inspector', 'hidden': true }, [
			E('div', { 'class': 'nnrrwrt-inspector-stats' }, [
				refs.inspTitleEl,
				refs.inspDescEl,
				refs.inspMacEl,
				refs.inspDownEl,
				refs.inspUpEl
			]),
			refs.inspLinkEl
		]);

		var chassisSection = E('section', { 'class': 'nnrrwrt-chassis' }, [
			E('div', { 'class': 'nnrrwrt-chassis-top' }, [
				E('div', { 'class': 'nnrrwrt-identity' }, [
					E('div', { 'class': 'nnrrwrt-identity-row' }, [
						refs.hostnameEl,
						refs.modelTagEl
					]),
					E('div', { 'class': 'nnrrwrt-meta-list' }, [
						E('span', { 'class': 'nnrrwrt-meta-item' }, [ _('Firmware'), ': ', refs.firmwareEl ]),
						E('span', { 'class': 'nnrrwrt-meta-item' }, [ _('Kernel'), ': ', refs.kernelEl ]),
						E('span', { 'class': 'nnrrwrt-meta-item' }, [ _('Uptime'), ': ', refs.uptimeEl ]),
						refs.thermalItemEl
					])
				]),
				E('div', { 'class': 'nnrrwrt-chassis-actions' }, [
					refs.ledStripEl,
					refs.pauseBtn
				])
			]),
			refs.portBayEl,
			refs.inspectorEl
		]);

		/* Traffic & Session panel */
		refs.downLabelTextEl = E('span');
		refs.downTagWrapEl = E('span', { 'hidden': true }, [ ' (', (refs.downTagEl = E('span', { 'translate': 'no' })), ')' ]);
		refs.downValEl = E('span', { 'class': 'nnrrwrt-rate-val' });
		refs.downSubEl = E('span', { 'class': 'nnrrwrt-rate-sub' });

		refs.upLabelTextEl = E('span');
		refs.upTagWrapEl = E('span', { 'hidden': true }, [ ' (', (refs.upTagEl = E('span', { 'translate': 'no' })), ')' ]);
		refs.upValEl = E('span', { 'class': 'nnrrwrt-rate-val' });
		refs.upSubEl = E('span', { 'class': 'nnrrwrt-rate-sub' });

		refs.scopeDevEl = E('span', { 'translate': 'no' });
		refs.scopeModeEl = E('span');
		refs.scopeCeilEl = E('span', { 'class': 'nnrrwrt-scope-ceil' });

		var plotH = SCOPE_H - SCOPE_PAD_TOP - SCOPE_PAD_BOTTOM;
		refs.scopeDownArea = svgEl('path', { 'fill': 'url(#nd-grad-rx)' });
		refs.scopeUpArea = svgEl('path', { 'fill': 'url(#nd-grad-tx)' });
		refs.scopeDownLine = svgEl('polyline', {
			'fill': 'none',
			'stroke': 'var(--nd-rx)',
			'stroke-width': '2',
			'vector-effect': 'non-scaling-stroke'
		});
		refs.scopeUpLine = svgEl('polyline', {
			'fill': 'none',
			'stroke': 'var(--nd-tx)',
			'stroke-width': '1.75',
			'vector-effect': 'non-scaling-stroke'
		});
		refs.scopeSvg = svgEl('svg', {
			'class': 'nnrrwrt-scope-svg',
			'viewBox': '0 0 ' + SCOPE_W + ' ' + SCOPE_H,
			'preserveAspectRatio': 'none',
			'role': 'img'
		}, [
			svgEl('defs', null, [
				svgEl('linearGradient', { 'id': 'nd-grad-rx', 'x1': '0', 'y1': '0', 'x2': '0', 'y2': '1' }, [
					svgEl('stop', { 'offset': '0%', 'stop-color': 'var(--nd-rx)', 'stop-opacity': '0.24' }),
					svgEl('stop', { 'offset': '100%', 'stop-color': 'var(--nd-rx)', 'stop-opacity': '0.0' })
				]),
				svgEl('linearGradient', { 'id': 'nd-grad-tx', 'x1': '0', 'y1': '0', 'x2': '0', 'y2': '1' }, [
					svgEl('stop', { 'offset': '0%', 'stop-color': 'var(--nd-tx)', 'stop-opacity': '0.22' }),
					svgEl('stop', { 'offset': '100%', 'stop-color': 'var(--nd-tx)', 'stop-opacity': '0.0' })
				])
			]),
			svgEl('line', {
				'x1': '0', 'y1': (SCOPE_PAD_TOP + plotH * 0.25).toFixed(1),
				'x2': String(SCOPE_W), 'y2': (SCOPE_PAD_TOP + plotH * 0.25).toFixed(1),
				'stroke': 'var(--nd-border)', 'stroke-dasharray': '3 3', 'stroke-width': '1'
			}),
			svgEl('line', {
				'x1': '0', 'y1': (SCOPE_PAD_TOP + plotH * 0.5).toFixed(1),
				'x2': String(SCOPE_W), 'y2': (SCOPE_PAD_TOP + plotH * 0.5).toFixed(1),
				'stroke': 'var(--nd-border)', 'stroke-dasharray': '3 3', 'stroke-width': '1'
			}),
			svgEl('line', {
				'x1': '0', 'y1': (SCOPE_PAD_TOP + plotH * 0.75).toFixed(1),
				'x2': String(SCOPE_W), 'y2': (SCOPE_PAD_TOP + plotH * 0.75).toFixed(1),
				'stroke': 'var(--nd-border)', 'stroke-dasharray': '3 3', 'stroke-width': '1'
			}),
			refs.scopeDownArea,
			refs.scopeUpArea,
			refs.scopeDownLine,
			refs.scopeUpLine
		]);

		refs.wan4El = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });
		refs.wan6El = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });
		refs.dnsEl = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });
		refs.lanCtEl = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });

		var trafficPanel = E('section', { 'class': 'nnrrwrt-panel' }, [
			E('div', { 'class': 'nnrrwrt-panel-head' }, [
				E('h3', { 'class': 'nnrrwrt-panel-title' }, _('Upstream Throughput & Session')),
				E('a', {
					'class': 'nnrrwrt-panel-link',
					'href': L.url('admin/network/network')
				}, _('Manage interfaces'))
			]),
			E('div', { 'class': 'nnrrwrt-panel-body' }, [
				E('div', { 'class': 'nnrrwrt-rates-row' }, [
					E('div', { 'class': 'nnrrwrt-rate-group' }, [
						E('div', { 'class': 'nnrrwrt-rate-item' }, [
							E('span', { 'class': 'nnrrwrt-rate-label' }, [
								E('span', { 'class': 'nnrrwrt-swatch is-rx', 'aria-hidden': 'true' }),
								refs.downLabelTextEl,
								refs.downTagWrapEl
							]),
							refs.downValEl,
							refs.downSubEl
						]),
						E('div', { 'class': 'nnrrwrt-rate-item' }, [
							E('span', { 'class': 'nnrrwrt-rate-label' }, [
								E('span', { 'class': 'nnrrwrt-swatch is-tx', 'aria-hidden': 'true' }),
								refs.upLabelTextEl,
								refs.upTagWrapEl
							]),
							refs.upValEl,
							refs.upSubEl
						])
					]),
					E('span', { 'class': 'nnrrwrt-badge' }, [
						E('span', {}, [ refs.scopeDevEl, ': ', refs.scopeModeEl ])
					])
				]),
				E('div', { 'class': 'nnrrwrt-scope-wrap' }, [
					refs.scopeCeilEl,
					refs.scopeSvg
				]),
				E('div', { 'class': 'nnrrwrt-kv-grid' }, [
					E('div', { 'class': 'nnrrwrt-kv' }, [
						E('span', { 'class': 'nnrrwrt-kv-label' }, _('WAN IPv4')),
						refs.wan4El
					]),
					E('div', { 'class': 'nnrrwrt-kv' }, [
						E('span', { 'class': 'nnrrwrt-kv-label' }, _('WAN IPv6 & Prefix')),
						refs.wan6El
					]),
					E('div', { 'class': 'nnrrwrt-kv' }, [
						E('span', { 'class': 'nnrrwrt-kv-label' }, _('DNS & Session Uptime')),
						refs.dnsEl
					]),
					E('div', { 'class': 'nnrrwrt-kv' }, [
						E('span', { 'class': 'nnrrwrt-kv-label' }, _('LAN Gateway & Conntrack')),
						refs.lanCtEl
					])
				])
			])
		]);

		/* 10G PON Optical Transceiver panel */
		refs.opticsLinkEl = E('a', {
			'class': 'nnrrwrt-panel-link',
			'href': L.url('admin/network/pon/status')
		}, _('PON diagnostics'));
		refs.opticsEmptyEl = E('div', { 'class': 'nnrrwrt-empty-state', 'hidden': true }, [
			E('strong', {}, _('PON telemetry is not active')),
			E('span', {}, _('Check fiber insertion on the SC/APC port or verify the line mode in PON configuration.'))
		]);
		refs.rxValEl = E('span', { 'class': 'nnrrwrt-optic-num' });
		refs.txValEl = E('span', { 'class': 'nnrrwrt-optic-num' });
		refs.bosaTempEl = E('span', { 'class': 'nnrrwrt-optic-num' });
		refs.bosaSubEl = E('span', { 'class': 'nnrrwrt-rate-sub', 'hidden': true });
		refs.opticJudgeEl = E('span', { 'class': 'nnrrwrt-rate-sub' });
		refs.opticStateEl = E('span', { 'class': 'nnrrwrt-badge' });
		refs.opticMarkerEl = E('span', { 'class': 'nnrrwrt-window-marker', 'hidden': true });
		refs.opticModeEl = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });
		refs.opticAuthEl = E('span', { 'class': 'nnrrwrt-kv-val' });
		refs.opticOltEl = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });
		refs.opticVlanEl = E('span', { 'class': 'nnrrwrt-kv-val', 'translate': 'no' });

		refs.opticsLiveEl = E('div', { 'style': 'display:flex;flex-direction:column;gap:1rem;flex:1' }, [
			E('div', { 'class': 'nnrrwrt-optics-metrics' }, [
				E('div', { 'class': 'nnrrwrt-optic-stat' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('Rx Optical Power')),
					refs.rxValEl
				]),
				E('div', { 'class': 'nnrrwrt-optic-stat' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('Tx Optical Power')),
					refs.txValEl
				]),
				E('div', { 'class': 'nnrrwrt-optic-stat' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('BOSA Laser')),
					refs.bosaTempEl,
					refs.bosaSubEl
				])
			]),
			E('div', { 'class': 'nnrrwrt-window-meter' }, [
				E('div', {
					'style': 'display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap'
				}, [
					refs.opticJudgeEl,
					refs.opticStateEl
				]),
				E('div', { 'class': 'nnrrwrt-window-track', 'aria-hidden': 'true' }, [
					refs.opticMarkerEl
				]),
				E('div', { 'class': 'nnrrwrt-window-scale', 'aria-hidden': 'true' }, [
					E('span', {}, '-32' + NBSP + 'dBm'),
					E('span', {}, '-27' + NBSP + 'dBm'),
					E('span', {}, '-8' + NBSP + 'dBm'),
					E('span', {}, '-4' + NBSP + 'dBm')
				])
			]),
			E('div', { 'class': 'nnrrwrt-kv-grid' }, [
				E('div', { 'class': 'nnrrwrt-kv' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('Mode & Registration')),
					refs.opticModeEl
				]),
				E('div', { 'class': 'nnrrwrt-kv' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('OMCI / OAM Auth')),
					refs.opticAuthEl
				]),
				E('div', { 'class': 'nnrrwrt-kv' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('OLT Peer & Sync')),
					refs.opticOltEl
				]),
				E('div', { 'class': 'nnrrwrt-kv' }, [
					E('span', { 'class': 'nnrrwrt-kv-label' }, _('Service VLANs')),
					refs.opticVlanEl
				])
			])
		]);

		var opticsPanel = E('section', { 'class': 'nnrrwrt-panel' }, [
			E('div', { 'class': 'nnrrwrt-panel-head' }, [
				E('h3', { 'class': 'nnrrwrt-panel-title' }, _('10G PON Optical Transceiver')),
				refs.opticsLinkEl
			]),
			E('div', { 'class': 'nnrrwrt-panel-body' }, [
				refs.opticsEmptyEl,
				refs.opticsLiveEl
			])
		]);

		/* Silicon & Offload panel */
		refs.ppeHeadlineEl = E('span', { 'class': 'nnrrwrt-ppe-count' });
		refs.ppeBreakdownEl = E('span', { 'class': 'nnrrwrt-rate-sub', 'translate': 'no' });
		refs.chipOffloadEl = E('span', { 'class': 'nnrrwrt-chip' });
		refs.chipFullconeEl = E('span', { 'class': 'nnrrwrt-chip is-active', 'hidden': true }, 'FullCone NAT');
		refs.chipSteeringEl = E('span', { 'class': 'nnrrwrt-chip is-active', 'hidden': true }, _('Packet Steering'));
		refs.chipEip93El = E('span', { 'class': 'nnrrwrt-chip is-active', 'translate': 'no', 'hidden': true }, 'EIP-93 Crypto');
		refs.chipTcpCongEl = E('span', { 'class': 'nnrrwrt-chip is-active', 'translate': 'no', 'hidden': true });
		refs.chipHwqosEl = E('span', { 'class': 'nnrrwrt-chip is-active', 'hidden': true }, _('HW QoS'));
		refs.chipRxDimEl = E('span', { 'class': 'nnrrwrt-chip is-active', 'translate': 'no', 'hidden': true }, 'RX DIM');

		refs.cpuValEl = E('span', { 'class': 'nnrrwrt-meter-val' });
		refs.cpuFillEl = E('div', { 'class': 'nnrrwrt-bar-fill' });
		refs.coresRowEl = E('div', { 'class': 'nnrrwrt-cores-row', 'hidden': true });
		refs.coreCount = 0;
		refs.coreValEls = [];

		refs.memValEl = E('span', { 'class': 'nnrrwrt-meter-val' });
		refs.memCacheFillEl = E('div', { 'class': 'nnrrwrt-bar-fill is-secondary' });
		refs.memUsedFillEl = E('div', { 'class': 'nnrrwrt-bar-fill' });

		refs.storageTitleEl = E('span', { 'class': 'nnrrwrt-meter-title' });
		refs.storageValEl = E('span', { 'class': 'nnrrwrt-meter-val' });
		refs.storageFillEl = E('div', { 'class': 'nnrrwrt-bar-fill is-teal' });

		var siliconPanel = E('section', { 'class': 'nnrrwrt-panel' }, [
			E('div', { 'class': 'nnrrwrt-panel-head' }, [
				E('h3', { 'class': 'nnrrwrt-panel-title' }, _('AN7581 Silicon & Hardware Offload')),
				E('a', {
					'class': 'nnrrwrt-panel-link',
					'href': L.url('admin/network/pon/config')
				}, _('Calibration & UBI backup'))
			]),
			E('div', { 'class': 'nnrrwrt-panel-body' }, [
				E('div', { 'class': 'nnrrwrt-ppe-box' }, [
					E('div', { 'class': 'nnrrwrt-ppe-top' }, [
						refs.ppeHeadlineEl,
						E('div', { 'class': 'nnrrwrt-ppe-meta' }, [
							refs.ppeBreakdownEl,
							E('a', {
								'class': 'nnrrwrt-panel-link',
								'href': L.url('admin/network/accel/offload')
							}, _('Configure acceleration'))
						])
					]),
					E('div', { 'class': 'nnrrwrt-chip-row' }, [
						refs.chipOffloadEl,
						refs.chipFullconeEl,
						refs.chipSteeringEl,
						refs.chipEip93El,
						refs.chipTcpCongEl,
						refs.chipHwqosEl,
						refs.chipRxDimEl
					])
				]),
				E('div', { 'class': 'nnrrwrt-meter-list' }, [
					E('div', { 'class': 'nnrrwrt-meter' }, [
						E('div', { 'class': 'nnrrwrt-meter-head' }, [
							E('span', { 'class': 'nnrrwrt-meter-title' }, _('CPU Utilization')),
							refs.cpuValEl
						]),
						E('div', { 'class': 'nnrrwrt-bar-track', 'aria-hidden': 'true' }, [
							refs.cpuFillEl
						]),
						refs.coresRowEl
					]),
					E('div', { 'class': 'nnrrwrt-meter' }, [
						E('div', { 'class': 'nnrrwrt-meter-head' }, [
							E('span', { 'class': 'nnrrwrt-meter-title' }, _('Memory')),
							refs.memValEl
						]),
						E('div', { 'class': 'nnrrwrt-bar-track', 'aria-hidden': 'true' }, [
							refs.memCacheFillEl,
							refs.memUsedFillEl
						])
					]),
					E('div', { 'class': 'nnrrwrt-meter' }, [
						E('div', { 'class': 'nnrrwrt-meter-head' }, [
							refs.storageTitleEl,
							refs.storageValEl
						]),
						E('div', { 'class': 'nnrrwrt-bar-track', 'aria-hidden': 'true' }, [
							refs.storageFillEl
						])
					])
				])
			])
		]);

		/* Services panel */
		refs.svcSummaryEl = E('div', { 'class': 'nnrrwrt-rate-sub' });
		refs.svcGridEl = E('div', { 'class': 'nnrrwrt-svc-grid' });
		refs.svcKey = '';
		refs.svcNodes = {};

		var servicesPanel = E('section', { 'class': 'nnrrwrt-panel' }, [
			E('div', { 'class': 'nnrrwrt-panel-head' }, [
				E('h3', { 'class': 'nnrrwrt-panel-title' }, _('Service Runtime & Navigation')),
				E('a', {
					'class': 'nnrrwrt-panel-link',
					'href': L.url('admin/system/startup')
				}, _('Manage startup'))
			]),
			E('div', { 'class': 'nnrrwrt-panel-body' }, [
				refs.svcSummaryEl,
				refs.svcGridEl,
				E('div', { 'class': 'nnrrwrt-svc-note' },
					_('Optional services such as Tailscale and DDNS stay stopped until configured and enabled.'))
			])
		]);

		return E('div', { 'class': 'nnrrwrt-dash' }, [
			refs.errorBanner,
			chassisSection,
			E('div', { 'class': 'nnrrwrt-band nnrrwrt-band-top' }, [
				trafficPanel,
				opticsPanel
			]),
			E('div', { 'class': 'nnrrwrt-band nnrrwrt-band-bottom' }, [
				siliconPanel,
				servicesPanel
			])
		]);
	},

	updateChassis: function() {
		var self = this;
		var st = this._state;
		var refs = this._refs;
		var board = st.board || {};
		var sysinfo = st.sysinfo || {};
		var staticData = st.staticData || {};
		var fast = st.fast || {};
		var pon = st.pon || {};
		var ports = Array.isArray(fast.ports) ? fast.ports : [];
		var usbList = Array.isArray(fast.usb) ? fast.usb : [];
		var leds = Array.isArray(fast.leds) ? fast.leds : [];

		var hostname = board.hostname || 'NNRRWrt';
		var model = board.model || 'Nokia XG-040G-MD';
		var variantTag = staticData.variant === 'usb-sfp' ? 'USB-SFP' : 'UBI';
		var modelLabel = model.toUpperCase().indexOf('(' + variantTag.toUpperCase() + ')') >= 0
			? model
			: (model + ' (' + variantTag + ')');
		var releaseDesc = (board.release && (board.release.description || board.release.version)) || 'NNRRWrt';
		var kernel = board.kernel || '—';

		setText(refs.hostnameEl, hostname);
		setText(refs.modelTagEl, modelLabel);
		setText(refs.firmwareEl, releaseDesc);
		setText(refs.kernelEl, kernel);
		setText(refs.uptimeEl, formatDuration(sysinfo.uptime));

		var tempParts = [];
		if (typeof fast.soc_temp_c === 'number')
			tempParts.push('SoC ' + fmtNum(fast.soc_temp_c, 1, 1) + NBSP + '°C');
		if (typeof fast.cpu_die_temp_c === 'number')
			tempParts.push('CPU ' + fmtNum(fast.cpu_die_temp_c, 1, 1) + NBSP + '°C');
		if (typeof pon.temp_c === 'number')
			tempParts.push('BOSA ' + fmtNum(pon.temp_c, 1, 1) + NBSP + '°C');
		setHidden(refs.thermalItemEl, tempParts.length === 0);
		if (tempParts.length > 0) {
			setText(refs.thermalValEl, tempParts.join(' / '));
			var throttleC = staticData.accel && typeof staticData.accel.throttle_temp_c === 'number'
				? staticData.accel.throttle_temp_c : null;
			var thermalTip = throttleC !== null
				? (_('Throttling threshold: %d °C').format(throttleC) + ' · ' + _('Configure thermal control'))
				: _('Configure thermal control');
			setAttr(refs.thermalItemEl, 'title', thermalTip);
		}

		/* Front-panel LED strip (in-place update) */
		setHidden(refs.ledStripEl, leds.length === 0);
		if (leds.length > 0) {
			var ledKey = leds.map(function(l) { return l.sysfs; }).join('|');
			if (ledKey !== refs.ledKey) {
				refs.ledKey = ledKey;
				refs.ledNodes = {};
				var ledFrags = leds.map(function(led) {
					var dot = E('span', { 'class': 'nnrrwrt-led-dot', 'aria-hidden': 'true' });
					var pill = E('span', { 'class': 'nnrrwrt-led-pill', 'translate': 'no' }, [ dot, led.label ]);
					refs.ledNodes[led.sysfs] = { pill: pill, dot: dot };
					return pill;
				});
				dom.content(refs.ledStripEl, ledFrags);
			}
			leds.forEach(function(led) {
				var node = refs.ledNodes[led.sysfs];
				if (!node)
					return;
				var evaluated = evalPonLedState(led, pon);
				var dotClass = 'nnrrwrt-led-dot';
				if (evaluated.lit)
					dotClass += ' is-' + (led.color || 'green');
				if (evaluated.blinking)
					dotClass += ' is-blinking';
				var tip = led.label + ' (' + led.sysfs + '): ' +
					(evaluated.blinking ? _('Blinking') : (evaluated.lit ? _('On') : _('Off'))) +
					' [' + (led.trigger || 'none') + ']';
				setClass(node.pill, 'nnrrwrt-led-pill' + (evaluated.lit ? ' is-lit' : ''));
				setAttr(node.pill, 'title', tip);
				setClass(node.dot, dotClass);
			});
		}

		/* Pause button */
		setClass(refs.pauseBtn, 'nnrrwrt-pause-btn' + (st.paused ? ' is-paused' : ''));
		setAttr(refs.pauseBtn, 'aria-pressed', st.paused ? 'true' : 'false');
		setText(refs.pauseLabelEl, st.paused ? _('Resume updates') : _('Pause updates'));

		/* Port bay */
		var allSlots = [];
		ports.forEach(function(p) {
			allSlots.push({ kind: 'net', item: p, id: p.id, role: p.role });
		});
		usbList.forEach(function(u) {
			allSlots.push({ kind: 'usb', item: u, id: u.id, role: 'usb' });
		});

		var selectedExists = allSlots.some(function(s) { return s.id === st.selectedPort; });
		if (!selectedExists && allSlots.length > 0)
			st.selectedPort = allSlots[0].id;

		var slotKey = allSlots.map(function(s) { return s.kind + ':' + s.id + ':' + s.role; }).join('|');
		if (slotKey !== refs.slotKey) {
			refs.slotKey = slotKey;
			refs.slotNodes = {};
			var buttons = allSlots.map(function(slot) {
				var nameEl = E('span', { 'class': 'nnrrwrt-port-name', 'translate': 'no' }, slot.item.label);
				var lampEl = E('span', { 'class': 'nnrrwrt-port-lamp', 'aria-hidden': 'true' });
				var speedEl = E('div', { 'class': 'nnrrwrt-port-speed' });
				var downTextEl = E('span');
				var upTextEl = E('span');
				var ratesEl = E('div', { 'class': 'nnrrwrt-port-rates', 'translate': 'no', 'hidden': true }, [
					E('div', { 'class': 'nnrrwrt-port-rate-line' }, [
						E('span', { 'class': 'nnrrwrt-port-arrow is-down', 'aria-hidden': 'true' }, '↓'),
						downTextEl
					]),
					E('div', { 'class': 'nnrrwrt-port-rate-line' }, [
						E('span', { 'class': 'nnrrwrt-port-arrow is-up', 'aria-hidden': 'true' }, '↑'),
						upTextEl
					])
				]);
				var idleRateEl = E('div', { 'class': 'nnrrwrt-port-rate', 'translate': 'no' });
				var btn = E('button', {
					'type': 'button',
					'class': 'nnrrwrt-port-btn',
					'aria-pressed': 'false',
					'click': function() {
						st.selectedPort = slot.id;
						syncUrlPort(slot.id, getOpticalPortId(st, Array.isArray((st.fast || {}).ports) ? st.fast.ports : []));
						self.updateDom();
					}
				}, [
					E('div', { 'class': 'nnrrwrt-port-head' }, [ nameEl, lampEl ]),
					renderSocketGraphic(slot.role),
					speedEl,
					slot.kind === 'net' ? ratesEl : null,
					idleRateEl
				]);
				refs.slotNodes[slot.id] = {
					btn: btn,
					lampEl: lampEl,
					speedEl: speedEl,
					ratesEl: ratesEl,
					downTextEl: downTextEl,
					upTextEl: upTextEl,
					idleRateEl: idleRateEl
				};
				return btn;
			});
			dom.content(refs.portBayEl, buttons);
		}

		allSlots.forEach(function(slot) {
			var node = refs.slotNodes[slot.id];
			if (!node)
				return;
			var isSelected = slot.id === st.selectedPort;

			if (slot.kind === 'net') {
				var p = slot.item;
				var isOptical = p.role === 'optical';
				var isUp = isOptical ? (pon.available ? pon.optical_signal : p.up) : p.up;
				var lampCls = 'nnrrwrt-port-lamp';
				if (isOptical) {
					if (pon.available && !pon.optical_signal)
						lampCls += ' is-fault';
					else if (isUp)
						lampCls += ' is-optical';
				} else if (isUp) {
					lampCls += (p.speed_mbps && p.speed_mbps < 1000) ? ' is-slow' : ' is-fast';
				}

				var speedText = _('Unplugged');
				if (isOptical)
					speedText = isUp ? ponModeLabel(pon.mode_active || pon.mode_configured || '10G PON') : _('No signal');
				else if (isUp)
					speedText = formatLinkSpeed(p.speed_mbps);

				var r = st.portRates[p.id] || { rx_bps: 0, tx_bps: 0 };
				var tf = resolvePortTraffic(p, r);

				setClass(node.btn, 'nnrrwrt-port-btn' + (isUp ? ' is-up' : '') + (isSelected ? ' is-selected' : ''));
				setAttr(node.btn, 'aria-pressed', isSelected ? 'true' : 'false');
				setClass(node.lampEl, lampCls);
				setText(node.speedEl, speedText);
				setHidden(node.ratesEl, !isUp);
				setHidden(node.idleRateEl, isUp);
				if (isUp) {
					setText(node.downTextEl, formatBitrate(tf.down_bps));
					setText(node.upTextEl, formatBitrate(tf.up_bps));
				} else {
					setText(node.idleRateEl, p.max_mbps >= 2500 ? (fmtNum(p.max_mbps / 1000, 1, 0) + 'G') : '1G');
				}
			} else {
				var u = slot.item;
				var usbUp = u.connected === true;
				var usbSpeed = usbUp ? formatLinkSpeed(u.max_speed_mbps) : _('Empty slot');
				var usbDevName = (usbUp && u.devices && u.devices[0])
					? u.devices[0].product
					: 'USB 3.0 / 2.0';

				setClass(node.btn, 'nnrrwrt-port-btn' + (usbUp ? ' is-up' : '') + (isSelected ? ' is-selected' : ''));
				setAttr(node.btn, 'aria-pressed', isSelected ? 'true' : 'false');
				setClass(node.lampEl, 'nnrrwrt-port-lamp' + (usbUp ? ' is-fast' : ''));
				setText(node.speedEl, usbSpeed);
				setText(node.idleRateEl, usbDevName);
			}
		});

		/* Port inspector */
		var activeSlot = allSlots.find(function(s) { return s.id === st.selectedPort; }) || allSlots[0] || null;
		setHidden(refs.inspectorEl, !activeSlot);
		if (activeSlot) {
			if (activeSlot.kind === 'usb') {
				var uSlot = activeSlot.item;
				var devs = Array.isArray(uSlot.devices) ? uSlot.devices : [];
				var summary = devs.length > 0
					? devs.map(function(d) {
						return d.product + ' (' + formatLinkSpeed(d.speed_mbps) + ')';
					}).join(', ')
					: _('No USB peripheral attached');
				setText(refs.inspTitleEl, uSlot.label);
				setText(refs.inspDescEl, summary);
				setAttr(refs.inspDescEl, 'translate', devs.length > 0 ? 'no' : null);
				setHidden(refs.inspMacEl, true);
				setHidden(refs.inspDownEl, true);
				setHidden(refs.inspUpEl, true);
				setAttr(refs.inspLinkEl, 'href', L.url('admin/system/mounts'));
				setText(refs.inspLinkEl, _('Mount points'));
			} else {
				var pSlot = activeSlot.item;
				var pRate = st.portRates[pSlot.id] || { rx_bps: 0, tx_bps: 0 };
				var pTf = resolvePortTraffic(pSlot, pRate);
				var pIsOptical = pSlot.role === 'optical';
				var linkDesc = pSlot.up ? formatLinkSpeed(pSlot.speed_mbps) : _('Link down');
				if (pIsOptical) {
					linkDesc = pon.available
						? (ponModeLabel(pon.mode_active || pon.mode_configured) + ', ' + ponStateSummary(pon).text)
						: (pSlot.up ? _('Interface up') : _('Link down'));
				} else if (pSlot.up && pSlot.duplex) {
					linkDesc += ' ' + (pSlot.duplex === 'full' ? _('Full duplex') : _('Half duplex'));
				}

				setText(refs.inspTitleEl, pSlot.label + ' (' + pSlot.id + ')');
				setText(refs.inspDescEl, linkDesc);
				setAttr(refs.inspDescEl, 'translate', null);
				setHidden(refs.inspMacEl, !pSlot.mac);
				if (pSlot.mac)
					setText(refs.inspMacEl, pSlot.mac.toUpperCase());
				setHidden(refs.inspDownEl, false);
				setHidden(refs.inspUpEl, false);
				setText(refs.inspDownEl, '↓ ' + pTf.down_tag + ' ' + formatBitrate(pTf.down_bps) + ' (' + formatBytes(pTf.down_bytes) + ')');
				setText(refs.inspUpEl, '↑ ' + pTf.up_tag + ' ' + formatBitrate(pTf.up_bps) + ' (' + formatBytes(pTf.up_bytes) + ')');
				setAttr(refs.inspLinkEl, 'href', pIsOptical ? L.url('admin/network/pon/status') : L.url('admin/network/network'));
				setText(refs.inspLinkEl, pIsOptical ? _('PON diagnostics') : _('Network interfaces'));
			}
		}
	},

	updateTrafficPanel: function() {
		var st = this._state;
		var refs = this._refs;
		var fast = st.fast || {};
		var sessions = st.sessions || {};
		var ports = Array.isArray(fast.ports) ? fast.ports : [];
		var opticalId = getOpticalPortId(st, ports);
		var dev = st.scopeDev || opticalId;
		var portObj = ports.find(function(p) { return p.id === dev; }) ||
			{ id: dev, role: dev === opticalId ? 'optical' : 'lan' };
		var isOpticalScope = portObj.role === 'optical';
		var curRate = st.portRates[dev] || { rx_bps: 0, tx_bps: 0 };
		var tf = resolvePortTraffic(portObj, curRate);

		setText(refs.downLabelTextEl, _('Downstream'));
		setHidden(refs.downTagWrapEl, isOpticalScope);
		if (!isOpticalScope)
			setText(refs.downTagEl, tf.down_tag);
		setText(refs.downValEl, formatBitrate(tf.down_bps));
		setText(refs.downSubEl, _('Total') + ': ' + formatBytes(tf.down_bytes));

		setText(refs.upLabelTextEl, _('Upstream'));
		setHidden(refs.upTagWrapEl, isOpticalScope);
		if (!isOpticalScope)
			setText(refs.upTagEl, tf.up_tag);
		setText(refs.upValEl, formatBitrate(tf.up_bps));
		setText(refs.upSubEl, _('Total') + ': ' + formatBytes(tf.up_bytes));

		setText(refs.scopeDevEl, dev);
		setText(refs.scopeModeEl, st.scopeMode || _('Optical uplink'));

		/* Update persistent SVG paths in place */
		var peak = 0;
		st.history.forEach(function(h) {
			if (h.down > peak) peak = h.down;
			if (h.up > peak) peak = h.up;
		});
		var ceiling = computeScopeCeiling(peak);
		setText(refs.scopeCeilEl, _('Scale') + ': ' + formatBitrate(ceiling));

		var plotH = SCOPE_H - SCOPE_PAD_TOP - SCOPE_PAD_BOTTOM;
		var n = HISTORY_LIMIT;
		var stepX = SCOPE_W / (n - 1);
		var samples = [];
		var padCount = Math.max(0, n - st.history.length);
		for (var i = 0; i < padCount; i++)
			samples.push({ down: 0, up: 0 });
		for (var j = 0; j < st.history.length; j++)
			samples.push(st.history[j]);

		function buildPoints(key) {
			var pts = [];
			for (var idx = 0; idx < samples.length; idx++) {
				var x = idx * stepX;
				var ratio = Math.min(1, Math.max(0, (samples[idx][key] || 0) / ceiling));
				var y = SCOPE_PAD_TOP + plotH * (1 - ratio);
				pts.push(x.toFixed(1) + ',' + y.toFixed(1));
			}
			return pts;
		}

		var downPts = buildPoints('down');
		var upPts = buildPoints('up');
		var baseLineY = (SCOPE_PAD_TOP + plotH).toFixed(1);
		var downArea = 'M0,' + baseLineY + ' L' + downPts.join(' L') + ' L' + SCOPE_W + ',' + baseLineY + ' Z';
		var upArea = 'M0,' + baseLineY + ' L' + upPts.join(' L') + ' L' + SCOPE_W + ',' + baseLineY + ' Z';
		var cur = samples[samples.length - 1] || { down: 0, up: 0 };

		setAttr(refs.scopeSvg, 'aria-label',
			_('Downstream') + ' ' + formatBitrate(cur.down) + ', ' + _('Upstream') + ' ' + formatBitrate(cur.up));
		setAttr(refs.scopeDownArea, 'd', downArea);
		setAttr(refs.scopeUpArea, 'd', upArea);
		setAttr(refs.scopeDownLine, 'points', downPts.join(' '));
		setAttr(refs.scopeUpLine, 'points', upPts.join(' '));

		/* Session KVs */
		var wan4 = sessions.wan4;
		var wan6 = sessions.wan6;
		var lan = sessions.lan;

		var v4Text = _('Not connected');
		if (wan4 && Array.isArray(wan4['ipv4-address']) && wan4['ipv4-address'][0]) {
			var a4 = wan4['ipv4-address'][0];
			v4Text = a4.address + '/' + a4.mask;
			if (wan4.proto)
				v4Text += ' (' + wan4.proto.toUpperCase() + ')';
		}

		var v6Parts = [];
		var v6Src = wan6 || wan4;
		if (v6Src) {
			if (Array.isArray(v6Src['ipv6-address']) && v6Src['ipv6-address'][0]) {
				var a6 = v6Src['ipv6-address'][0];
				v6Parts.push(a6.address + '/' + a6.mask);
			}
			if (Array.isArray(v6Src['ipv6-prefix']) && v6Src['ipv6-prefix'][0]) {
				var pfx = v6Src['ipv6-prefix'][0];
				v6Parts.push('PD ' + pfx.address + '/' + pfx.mask);
			}
		}
		var v6Text = v6Parts.length > 0 ? v6Parts.join(', ') : _('No global IPv6 lease');

		var dnsServers = [];
		if (wan4 && Array.isArray(wan4['dns-server']))
			dnsServers = dnsServers.concat(wan4['dns-server']);
		if (wan6 && Array.isArray(wan6['dns-server'])) {
			wan6['dns-server'].forEach(function(d) {
				if (dnsServers.indexOf(d) === -1)
					dnsServers.push(d);
			});
		}
		var dnsText = dnsServers.length > 0 ? dnsServers.slice(0, 2).join(', ') : _('Local / relay');
		if (wan4 && typeof wan4.uptime === 'number' && wan4.up)
			dnsText += ' (' + formatDuration(wan4.uptime) + ')';

		var lanIp = '—';
		if (lan && Array.isArray(lan['ipv4-address']) && lan['ipv4-address'][0])
			lanIp = lan['ipv4-address'][0].address + '/' + lan['ipv4-address'][0].mask;

		var ct = fast.conntrack || {};
		var ctText = (typeof ct.count === 'number' && typeof ct.max === 'number')
			? (fmtNum(ct.count, 0, 0) + ' / ' + fmtNum(ct.max, 0, 0))
			: '—';

		setText(refs.wan4El, v4Text);
		setText(refs.wan6El, v6Text);
		setText(refs.dnsEl, dnsText);
		setText(refs.lanCtEl, lanIp + ' (' + ctText + ')');
	},

	updateOpticsPanel: function() {
		var pon = this._state.pon || {};
		var refs = this._refs;

		if (!pon.available) {
			setAttr(refs.opticsLinkEl, 'href', L.url('admin/network/pon/config'));
			setText(refs.opticsLinkEl, _('Configure PON'));
			setHidden(refs.opticsEmptyEl, false);
			setHidden(refs.opticsLiveEl, true);
			return;
		}

		setAttr(refs.opticsLinkEl, 'href', L.url('admin/network/pon/status'));
		setText(refs.opticsLinkEl, _('PON diagnostics'));
		setHidden(refs.opticsEmptyEl, true);
		setHidden(refs.opticsLiveEl, false);

		var judge = rxOpticalJudge(pon);
		var stateBadge = ponStateSummary(pon);
		var rxStr = typeof pon.rx_power_dbm === 'number'
			? (fmtNum(pon.rx_power_dbm, 2, 2) + NBSP + 'dBm')
			: _('No signal');
		var txStr = typeof pon.tx_power_dbm === 'number'
			? (fmtNum(pon.tx_power_dbm, 2, 2) + NBSP + 'dBm')
			: '—';
		var tempStr = typeof pon.temp_c === 'number'
			? (fmtNum(pon.temp_c, 1, 1) + NBSP + '°C')
			: '—';

		var minDbm = -32;
		var maxDbm = -4;
		var hasRx = typeof pon.rx_power_dbm === 'number';
		var markerPct = 0;
		if (hasRx) {
			markerPct = ((pon.rx_power_dbm - minDbm) / (maxDbm - minDbm)) * 100;
			markerPct = Math.min(99, Math.max(1, markerPct));
		}

		var modeText = ponModeLabel(pon.mode_active || pon.mode_configured);
		if (pon.onu_id !== null && pon.onu_id !== undefined)
			modeText += ' / ONU-ID ' + pon.onu_id;
		else if (pon.llid !== null && pon.llid !== undefined)
			modeText += ' / LLID ' + pon.llid;

		var proto = pon.protocol || {};
		var authText = proto.auth || (proto.channel_online ? _('Channel online') : _('Waiting for OLT'));
		var oltParts = [];
		if (proto.olt_vendor)
			oltParts.push(proto.olt_vendor);
		if (proto.olt_equipment)
			oltParts.push(proto.olt_equipment);
		var oltText = oltParts.length > 0 ? oltParts.join(' / ') : (pon.sync_state || '—');

		var vlanText = _('Untagged / transparent');
		if (Array.isArray(proto.vlan_ids) && proto.vlan_ids.length > 0)
			vlanText = 'VLAN ' + proto.vlan_ids.join(', ');
		else if (proto.all_vlans)
			vlanText = _('All VLANs trunked');

		var biasSub = [];
		if (typeof pon.tx_bias_ma === 'number')
			biasSub.push(fmtNum(pon.tx_bias_ma, 1, 1) + NBSP + 'mA');
		if (typeof pon.voltage_v === 'number')
			biasSub.push(fmtNum(pon.voltage_v, 2, 2) + NBSP + 'V');

		setClass(refs.rxValEl, 'nnrrwrt-optic-num is-' + judge.tone);
		setText(refs.rxValEl, rxStr);
		setText(refs.txValEl, txStr);
		setText(refs.bosaTempEl, tempStr);
		setHidden(refs.bosaSubEl, biasSub.length === 0);
		if (biasSub.length > 0)
			setText(refs.bosaSubEl, biasSub.join(' / '));

		setText(refs.opticJudgeEl, judge.note);
		setClass(refs.opticStateEl, 'nnrrwrt-badge is-' + stateBadge.tone);
		setText(refs.opticStateEl, stateBadge.text);
		setHidden(refs.opticMarkerEl, !hasRx);
		if (hasRx)
			refs.opticMarkerEl.style.left = markerPct.toFixed(1) + '%';

		setText(refs.opticModeEl, modeText);
		setText(refs.opticAuthEl, String(authText));
		setText(refs.opticOltEl, oltText);
		setText(refs.opticVlanEl, vlanText);
	},

	updateSiliconPanel: function() {
		var st = this._state;
		var refs = this._refs;
		var sysinfo = st.sysinfo || {};
		var staticData = st.staticData || {};
		var fast = st.fast || {};
		var accel = staticData.accel || {};
		var ppe = fast.ppe || {};
		var mem = sysinfo.memory || {};
		var storage = staticData.storage || {};
		var ubi = staticData.ubi || {};

		var ppeSummaryActive = ppe.summary_available === true || ppe.available === true;
		var ppeHeadline = ppeSummaryActive
			? (fmtNum(ppe.bind || 0, 0, 0) + ' ' + _('bound') + ' / ' + fmtNum(ppe.total || 0, 0, 0) + ' ' + _('entries'))
			: (accel.hw_offload ? _('PPE flow offload enabled') : _('Software forwarding'));

		var ppeBreakdown = ppeSummaryActive
			? ('IPv4 ' + fmtNum(ppe.ipv4 || 0, 0, 0) + ', IPv6 ' + fmtNum(ppe.ipv6 || 0, 0, 0) + ', L2B ' + fmtNum(ppe.l2b || 0, 0, 0))
			: _('Flow table stats inactive');

		setText(refs.ppeHeadlineEl, ppeHeadline);
		setText(refs.ppeBreakdownEl, ppeBreakdown);

		setClass(refs.chipOffloadEl, 'nnrrwrt-chip' + (accel.hw_offload ? ' is-active' : ''));
		setText(refs.chipOffloadEl, accel.hw_offload
			? _('PPE HW Offload')
			: (accel.sw_offload ? _('SW Flow Offload') : _('Offload disabled')));
		setHidden(refs.chipFullconeEl, !accel.fullcone);
		setHidden(refs.chipSteeringEl, !accel.packet_steering);
		setHidden(refs.chipEip93El, !accel.eip93);

		var tcpCong = String(accel.tcp_cong || '').trim();
		var tcpLabel = tcpCong === 'bbr' ? 'TCP BBRv3'
			: (tcpCong === 'bbr1' ? 'TCP BBRv1'
			: (tcpCong ? ('TCP ' + tcpCong.toUpperCase()) : ''));
		setHidden(refs.chipTcpCongEl, !tcpLabel);
		if (tcpLabel)
			setText(refs.chipTcpCongEl, tcpLabel);
		setHidden(refs.chipHwqosEl, !accel.hwqos);
		setHidden(refs.chipRxDimEl, !accel.adaptive_rx);

		var cpuPct = st.cpuUsage.total;
		var cpuFreq = fast.cpu_freq || null;
		var loadArr = Array.isArray(sysinfo.load) ? sysinfo.load : [];
		var loadStr = loadArr.length >= 3
			? loadArr.slice(0, 3).map(function(v) { return (Number(v) / 65536).toFixed(2); }).join(', ')
			: '—';
		var freqPrefix = '';
		if (cpuFreq) {
			var fParts = [];
			if (typeof cpuFreq.cur_mhz === 'number')
				fParts.push(fmtNum(cpuFreq.cur_mhz, 0, 0) + NBSP + 'MHz');
			if (cpuFreq.governor)
				fParts.push(cpuFreq.governor);
			if (fParts.length > 0)
				freqPrefix = fParts.join(' · ') + ' / ';
		}
		var cpuValText = freqPrefix + (cpuPct !== null ? (fmtNum(cpuPct, 0, 0) + '% / ') : '') + _('Load') + ' ' + loadStr;
		var cpuScale = cpuPct !== null ? (cpuPct / 100) : 0;

		setText(refs.cpuValEl, cpuValText);
		setClass(refs.cpuFillEl, 'nnrrwrt-bar-fill' + (cpuScale > 0.85 ? ' is-crit' : (cpuScale > 0.65 ? ' is-warn' : '')));
		refs.cpuFillEl.style.setProperty('--nd-scale', cpuScale.toFixed(3));

		var cores = st.cpuUsage.cores || [];
		setHidden(refs.coresRowEl, cores.length === 0);
		if (cores.length > 0) {
			if (cores.length !== refs.coreCount) {
				refs.coreCount = cores.length;
				refs.coreValEls = [];
				var cells = cores.map(function(c) {
					var valEl = E('strong');
					refs.coreValEls.push(valEl);
					return E('span', { 'class': 'nnrrwrt-core-cell', 'translate': 'no' }, [
						E('span', {}, c.label),
						valEl
					]);
				});
				dom.content(refs.coresRowEl, cells);
			}
			cores.forEach(function(c, idx) {
				setText(refs.coreValEls[idx], fmtNum(c.pct, 0, 0) + '%');
			});
		}

		var memTotal = Number(mem.total) || 0;
		var memAvail = Number(mem.available) || ((Number(mem.free) || 0) + (Number(mem.buffered) || 0) + (Number(mem.cached) || 0));
		var memUsed = Math.max(0, memTotal - memAvail);
		var memCache = Math.max(0, (Number(mem.buffered) || 0) + (Number(mem.cached) || 0));
		var memUsedScale = memTotal > 0 ? Math.min(1, memUsed / memTotal) : 0;
		var memPlusCacheScale = memTotal > 0 ? Math.min(1, (memUsed + memCache) / memTotal) : 0;

		setText(refs.memValEl,
			formatBytes(memUsed) + ' / ' + formatBytes(memTotal) +
			' (' + fmtNum(memUsedScale * 100, 0, 0) + '%)');
		refs.memCacheFillEl.style.setProperty('--nd-scale', memPlusCacheScale.toFixed(3));
		refs.memUsedFillEl.style.setProperty('--nd-scale', memUsedScale.toFixed(3));

		var stTotal = Number(storage.total_bytes) || 0;
		var stUsed = Number(storage.used_bytes) || 0;
		var stScale = stTotal > 0 ? Math.min(1, stUsed / stTotal) : 0;
		var ubiSummary = formatUbiSummary(ubi);

		setText(refs.storageTitleEl, _('Storage') + (storage.mount ? ' (' + storage.mount + ')' : ''));
		setText(refs.storageValEl,
			(stTotal > 0 ? (formatBytes(stUsed) + ' / ' + formatBytes(stTotal)) : '—') +
			(ubiSummary.note ? (' (' + ubiSummary.note + ')') : ''));
		setAttr(refs.storageValEl, 'title', ubiSummary.tooltip || null);
		setClass(refs.storageFillEl, 'nnrrwrt-bar-fill ' + (ubiSummary.unhealthy ? 'is-crit' : 'is-teal'));
		refs.storageFillEl.style.setProperty('--nd-scale', stScale.toFixed(3));
	},

	updateServicesPanel: function() {
		var st = this._state;
		var refs = this._refs;
		var services = resolveServices(st.fast && st.fast.services, st.serviceList);

		var activeCount = 0;
		var standbyCount = 0;
		services.forEach(function(svc) {
			if (svc.state === 'running' || svc.state === 'active')
				activeCount++;
			else if (svc.state === 'standby')
				standbyCount++;
		});

		setText(refs.svcSummaryEl,
			fmtNum(activeCount, 0, 0) + ' ' + _('active') + ', ' +
			fmtNum(standbyCount, 0, 0) + ' ' + _('on standby'));

		var svcKey = services.map(function(s) { return s.id + ':' + (s.path || ''); }).join('|');
		if (svcKey !== refs.svcKey) {
			refs.svcKey = svcKey;
			refs.svcNodes = {};
			var cards = services.map(function(svc) {
				var localizedNames = {
					leds: _('LED Configuration'),
					cpufreq: _('CPU Scaling'),
					accel: _('Network Acceleration'),
					qos: _('QoS & Rate Limit'),
					sqm: _('QoS & Rate Limit'),
					thermal: _('Thermal Control')
				};
				var isLocalized = Object.prototype.hasOwnProperty.call(localizedNames, svc.id);
				var displayName = isLocalized ? localizedNames[svc.id] : svc.name;

				var dotEl = E('span', { 'class': 'nnrrwrt-svc-dot', 'aria-hidden': 'true' });
				var stateEl = E('span', { 'class': 'nnrrwrt-svc-state' });
				var card = E('a', {
					'class': 'nnrrwrt-svc-item',
					'href': L.url(svc.path || 'admin/system/startup')
				}, [
					E('span', { 'class': 'nnrrwrt-svc-left' }, [
						dotEl,
						E('span', {
							'class': 'nnrrwrt-svc-name',
							'translate': isLocalized ? null : 'no'
						}, displayName)
					]),
					stateEl
				]);
				refs.svcNodes[svc.id] = { dotEl: dotEl, stateEl: stateEl };
				return card;
			});
			dom.content(refs.svcGridEl, cards);
		}

		services.forEach(function(svc) {
			var node = refs.svcNodes[svc.id];
			if (!node)
				return;
			var stateLabel = _('Standby');
			if (svc.state === 'running')
				stateLabel = _('Running');
			else if (svc.state === 'active')
				stateLabel = _('Active');
			else if (svc.state === 'stopped')
				stateLabel = _('Stopped');

			setClass(node.dotEl, 'nnrrwrt-svc-dot is-' + (svc.state || 'standby'));
			setClass(node.stateEl, 'nnrrwrt-svc-state is-' + (svc.state || 'standby'));
			setText(node.stateEl, stateLabel);
		});
	},

	updateDom: function() {
		if (!this._refs)
			return;
		var st = this._state;
		setHidden(this._refs.errorBanner, !st.lastError);
		if (st.lastError)
			setText(this._refs.errorBanner, st.lastError);

		this.updateChassis();
		this.updateTrafficPanel();
		this.updateOpticsPanel();
		this.updateSiliconPanel();
		this.updateServicesPanel();
	},

	render: function(initialBundle) {
		var self = this;
		this.ingestInitial(initialBundle);

		var root = this.createShell();
		this._root = root;
		this.updateDom();

		window.setTimeout(function() {
			if (!document.body.contains(root) || self._state.paused)
				return;
			self.fetchFastBundle().then(function(res) {
				if (!document.body.contains(root) || self._state.paused)
					return;
				self._state.lastError = null;
				if (self.ingestFast(res[0], res[1], res[2]))
					self.updateDom();
			}).catch(function() {});
		}, 450);

		poll.add(function() {
			if (self._state.paused)
				return Promise.resolve();
			return self.fetchFastBundle().then(function(res) {
				if (self._state.paused)
					return;
				self._state.lastError = null;
				if (self.ingestFast(res[0], res[1], res[2]))
					self.updateDom();
			}).catch(function() {
				self._state.lastError = _('Telemetry refresh failed; retrying automatically…');
				self.updateDom();
			});
		}, 2);

		poll.add(function() {
			if (self._state.paused)
				return Promise.resolve();
			return self.fetchSlowBundle().then(function(applied) {
				if (applied && !self._state.paused)
					self.updateDom();
			}).catch(function() {});
		}, 8);

		return root;
	}
});
