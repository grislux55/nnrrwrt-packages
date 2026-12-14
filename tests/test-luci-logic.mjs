#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
//
// Host unit tests for pure JavaScript logic in NNRRWrt LuCI views.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

let checks = 0;
async function check(name, fn) {
	await fn();
	checks++;
	console.log(`PASS: ${name}`);
}

function plain(value) {
	return JSON.parse(JSON.stringify(value));
}

function makeFakeElement(tag, attrs, children) {
	return {
		tag,
		attrs: attrs || {},
		children: Array.isArray(children) ? children : (children != null ? [children] : [])
	};
}

function loadLuciView(relPath, extraExports = [], extraSandbox = {}) {
	const absPath = path.join(REPO_ROOT, relPath);
	const raw = fs.readFileSync(absPath, 'utf8');
	const rewritten = raw.replace(/\breturn\s+view\.extend\(/, 'const __luci_view__ = view.extend(');
	assert.notEqual(rewritten, raw, `${relPath} must export view.extend(...)`);

	const exportList = ['__luci_view__', ...extraExports].join(', ');
	const wrapped = `(function() {\n${rewritten}\nreturn { ${exportList} };\n})()`;

	const sandbox = {
		console,
		Math,
		Number,
		String,
		Array,
		Object,
		Boolean,
		Date,
		JSON,
		Promise,
		Error,
		RegExp,
		Uint8Array,
		Int32Array,
		URL,
		URLSearchParams,
		_: (s) => s,
		E: makeFakeElement,
		L: {
			env: { sessionid: 'test-sid', cgi_base: '/cgi-bin' },
			url: (...parts) => '/' + parts.join('/'),
			resolveDefault: (p, d) => Promise.resolve(p).catch(() => d)
		},
		dom: { content: () => {}, isEmpty: () => false },
		fs: { exec: async () => ({ code: 1, stdout: '', stderr: '' }) },
		poll: { add: () => {}, remove: () => {} },
		request: { post: async () => ({ ok: true, status: 200 }) },
		rpc: { declare: (spec) => () => Promise.resolve(spec) },
		uci: { get: () => null },
		ui: {
			addNotification: () => {},
			hideModal: () => {},
			showModal: () => {},
			createHandlerFn: (_ctx, fn) => fn
		},
		view: { extend: (proto) => proto },
		window: {
			location: { search: '', href: 'http://192.168.1.1/cgi-bin/luci/admin/dashboard' },
			history: { replaceState: () => {} }
		},
		document: {
			createElement: (tag) => makeFakeElement(tag, {}, []),
			createElementNS: (_ns, tag) => makeFakeElement(tag, {}, []),
			body: { appendChild: () => {}, removeChild: () => {} }
		},
		...extraSandbox
	};

	return vm.runInNewContext(wrapped, vm.createContext(sandbox), { filename: absPath });
}

// 1. luci-app-pon config.js: pure-JS SHA-256, filename sanitization & volume status
const ponConfig = loadLuciView(
	'luci-app-pon/htdocs/luci-static/resources/view/pon/config.js',
	['sha256Hex', 'sanitizeCgiFilename', 'parseStorageList', 'formatVolumeStatus']
);
await check('pon/config.js sha256Hex matches Node crypto across padding boundaries', () => {
	const cases = [
		new Uint8Array([]),
		new TextEncoder().encode('abc'),
		new Uint8Array(55).fill(0x61),
		new Uint8Array(56).fill(0x62),
		new Uint8Array(63).fill(0x63),
		new Uint8Array(64).fill(0x64),
		new Uint8Array(65).fill(0x65),
		new Uint8Array(128).map((_, i) => i & 0xff),
		new Uint8Array(1024).map((_, i) => (i * 37 + 13) & 0xff),
		new Uint8Array(65536).map((_, i) => (i * 131 + 7) & 0xff)
	];
	for (const buf of cases) {
		const expected = crypto.createHash('sha256').update(buf).digest('hex');
		const actual = ponConfig.sha256Hex(buf);
		assert.equal(actual, expected, `SHA-256 mismatch for length ${buf.length}`);
	}
});
await check('pon/config.js sanitizeCgiFilename strips traversal and control chars', () => {
	assert.equal(ponConfig.sanitizeCgiFilename(''), 'download.bin');
	assert.equal(ponConfig.sanitizeCgiFilename(null), 'download.bin');
	assert.equal(ponConfig.sanitizeCgiFilename('bosa.bin'), 'bosa.bin');
	assert.equal(ponConfig.sanitizeCgiFilename('../../etc/passwd'), '..-..-etc-passwd');
	assert.equal(ponConfig.sanitizeCgiFilename('ri; rm -rf /"\r\n'), 'ri--rm--rf-----');
});
await check('pon/config.js formatVolumeStatus distinguishes ok, missing, corrupted, empty and error', () => {
	assert.equal(ponConfig.formatVolumeStatus({ status: 'ok' }), 'OK');
	assert.equal(ponConfig.formatVolumeStatus({ status: 'missing' }), 'Missing');
	assert.equal(ponConfig.formatVolumeStatus({ status: 'corrupted' }), 'Corrupted');
	assert.equal(ponConfig.formatVolumeStatus({ status: 'error', error: 'volume is empty' }), 'Empty');
	assert.equal(ponConfig.formatVolumeStatus({ status: 'error', error: 'io error' }), 'Read error');
});

// 2. luci-app-nnrrwrt-dashboard index.js: traffic orientation, monotonic ts_ms, scope isolation & dynamic optical device
const dash = loadLuciView(
	'luci-app-nnrrwrt-dashboard/htdocs/luci-static/resources/view/nnrrwrt-dashboard/index.js',
	['resolvePortTraffic', 'getOpticalPortId', 'renderSocketGraphic', 'evalPonLedState', 'syncUrlPort']
);
await check('dashboard/index.js resolvePortTraffic maps optical vs LAN direction accurately', () => {
	const opt = dash.resolvePortTraffic(
		{ id: 'pon1', role: 'optical', rx_bytes: 1000, tx_bytes: 200 },
		{ rx_bps: 8000, tx_bps: 1600 }
	);
	assert.deepEqual(plain(opt), {
		down_bps: 8000, up_bps: 1600,
		down_bytes: 1000, up_bytes: 200,
		down_tag: 'RX', up_tag: 'TX'
	});

	const lan = dash.resolvePortTraffic(
		{ id: 'lan1', role: '2.5g', rx_bytes: 300, tx_bytes: 900 },
		{ rx_bps: 2400, tx_bps: 7200 }
	);
	assert.deepEqual(plain(lan), {
		down_bps: 7200, up_bps: 2400,
		down_bytes: 900, up_bytes: 300,
		down_tag: 'TX', up_tag: 'RX'
	});
});
await check('dashboard/index.js ingestFast enforces monotonic ts_ms, isolates port curves, and uses dynamic pon device', () => {
	const inst = Object.create(dash.__luci_view__);
	inst.ingestInitial({
		staticData: { pon_config: { configured: true, device: 'pon1' } },
		board: {},
		serviceList: {},
		pon: { available: true, device: 'pon1', optical_signal: true },
		sysinfo: {},
		netDump: { interface: [{ interface: 'wan', up: true, 'ipv4-address': [{ address: '198.51.100.2' }] }] },
		fast: {
			ts_ms: 10000,
			ports: [
				{ id: 'pon1', role: 'optical', present: true, up: true, rx_bytes: 1000, tx_bytes: 500 },
				{ id: 'lan1', role: '2.5g', present: true, up: true, rx_bytes: 200, tx_bytes: 800 }
			]
		}
	});

	const st = inst.initState();
	assert.equal(st.scopeDev, 'pon1');
	assert.equal(st.history.length, 0);

	// Advance 2000 ms on pon1: rx +1000 B -> 4000 bps down, tx +500 B -> 2000 bps up
	assert.equal(inst.ingestFast({}, { interface: [{ interface: 'wan', up: true, 'ipv4-address': [{ address: '198.51.100.2' }] }] }, {
		ts_ms: 12000,
		ports: [
			{ id: 'pon1', role: 'optical', present: true, up: true, rx_bytes: 2000, tx_bytes: 1000 },
			{ id: 'lan1', role: '2.5g', present: true, up: true, rx_bytes: 400, tx_bytes: 1600 }
		]
	}), true);
	assert.equal(st.scopeDev, 'pon1');
	assert.equal(st.history.length, 1);
	assert.deepEqual(plain(st.history[0]), { down: 4000, up: 2000 });

	// Out-of-order stale sample must be dropped without mutating state
	assert.equal(inst.ingestFast({}, {}, {
		ts_ms: 11000,
		ports: [
			{ id: 'pon1', role: 'optical', present: true, up: true, rx_bytes: 1500, tx_bytes: 750 }
		]
	}), false);
	assert.equal(st.prevTsMs, 12000);
	assert.equal(st.history.length, 1);

	// Optical drops, active lan1 takes over: old pon1 curve cleared, lan1 TX=down RX=up recorded
	assert.equal(inst.ingestFast({}, {}, {
		ts_ms: 14000,
		ports: [
			{ id: 'pon1', role: 'optical', present: true, up: false, rx_bytes: 2000, tx_bytes: 1000 },
			{ id: 'lan1', role: '2.5g', present: true, up: true, rx_bytes: 600, tx_bytes: 3600 }
		]
	}), true);
	assert.equal(st.scopeDev, 'lan1');
	assert.equal(st.history.length, 1);
	assert.deepEqual(plain(st.history[0]), { down: 8000, up: 800 });
});
await check('dashboard/index.js renderSocketGraphic renders dedicated SFP, optical, USB and RJ45 jacks', () => {
	const sfp = dash.renderSocketGraphic('sfp');
	assert.equal(sfp.attrs.class, 'nnrrwrt-jack is-sfp');
	assert.equal(sfp.children[0].attrs.class, 'nnrrwrt-jack-sfp-cage');

	const opt = dash.renderSocketGraphic('optical');
	assert.equal(opt.attrs.class, 'nnrrwrt-jack is-sc-apc');

	const usb = dash.renderSocketGraphic('usb');
	assert.equal(usb.attrs.class, 'nnrrwrt-jack is-usb');

	const rj45 = dash.renderSocketGraphic('2.5g');
	assert.equal(rj45.attrs.class, 'nnrrwrt-jack');
});
await check('dashboard/index.js evalPonLedState honors configured PON device name', () => {
	const pon = {
		available: true,
		device: 'pon1',
		lifecycle: 'running',
		optical_signal: false,
		service_ready: false,
		ranging_state: 'O1'
	};
	const los = dash.evalPonLedState({ trigger: 'pon1-los', lit: false, blinking: false }, pon);
	assert.deepEqual(plain(los), { lit: true, blinking: true });

	const ponReady = { ...pon, optical_signal: true, service_ready: true, ranging_state: 'O5' };
	const online = dash.evalPonLedState({ trigger: 'pon1-online', lit: false, blinking: false }, ponReady);
	assert.deepEqual(plain(online), { lit: true, blinking: false });
});

// 3. luci-app-nnrrwrt-advanced (offload/qos/tcp/thermal) & luci-app-tr069-fake form contracts
function makeMockForm() {
	const options = {};
	const sections = [];
	function Section() {}
	Section.prototype.option = function(_cls, name) {
		const opt = {
			name,
			depends: () => {},
			value: () => {},
			validate: null
		};
		options[name] = opt;
		return opt;
	};
	Section.prototype.tab = () => {};
	Section.prototype.taboption = function(_tab, _cls, name) {
		return this.option(_cls, name);
	};
	function Map() {}
	Map.prototype.section = function(cls, name) {
		sections.push({ cls, name });
		return new Section();
	};
	Map.prototype.render = function() { return Promise.resolve(makeFakeElement('div')); };
	return {
		options,
		sections,
		form: {
			Map,
			NamedSection: function NamedSection() {},
			TypedSection: function TypedSection() {},
			TableSection: function TableSection() {},
			Flag: function() {},
			Value: function() {},
			ListValue: function() {},
			DynamicList: function() {},
			DummyValue: function() {},
			Button: function() {}
		}
	};
}
await check('nnrrwrt-advanced/offload.js defaults bind_rate_l3 to 4 and parses telemetry/bypass contracts', () => {
	const mock = makeMockForm();
	const mod = loadLuciView(
		'luci-app-nnrrwrt-advanced/htdocs/luci-static/resources/view/nnrrwrt-advanced/offload.js',
		['parsePpeSummary', 'parseNpuStatus', 'parseHqosClients', 'validateHexMark'],
		{ form: mock.form }
	);
	mod.__luci_view__.render([
		'total=128 bind=96 unbind=32 fin=0 l2b=12 ipv4=72 ipv6=12 hw_init=1 ppe0_bind=60 ppe1_bind=36 dram_bind=96',
		'fw_ver=7.3\nmbox_cmds=42 mbox_timeouts=0 mbox_errors=0\nwdt_count=0,0,0,0,0,0,0,0\n',
		'airoha-hqos-v1 max_clients=8 queues=16 max_rate=2000000 active=2 bindings=14\n'
	]);
	assert.equal(mock.options.bind_rate_l3.default, '4');
	assert.equal(mock.options.bind_rate_l3.placeholder, '4');
	assert.equal(mock.options.bind_rate_l3.datatype, 'range(1,65535)');
	assert.equal(mock.options.adaptive_rx.default, '1');
	assert.equal(mock.options.rx_usecs.datatype, 'range(0,5100)');
	assert.equal(mock.options.rx_frames.datatype, 'range(0,255)');
	assert.equal(mock.options.bypass_mark.default, '0x100');

	assert.deepEqual(plain(mod.parsePpeSummary('total=10 bind=8 unbind=2 ppe0_bind=5 ppe1_bind=3 l2b=1 ipv4=6 ipv6=1')), {
		available: true, total: 10, bind: 8, unbind: 2,
		ppe0_bind: 5, ppe1_bind: 3, l2b: 1, ipv4: 6, ipv6: 1
	});
	assert.deepEqual(plain(mod.parseNpuStatus('fw_ver=1.2\nmbox_cmds=100 mbox_timeouts=1 mbox_errors=2\nwdt_count=0,1,0,0,2,0,0,0\n')), {
		available: true, fw_ver: '1.2', mbox_cmds: 100, mbox_timeouts: 1, mbox_errors: 2, wdt_total: 3
	});
	assert.deepEqual(plain(mod.parseHqosClients('airoha-hqos-v1 max_clients=8 queues=16 max_rate=2000000 active=2 bindings=9\n')), {
		available: true, active: 2, max_clients: 8, bindings: 9
	});
	assert.equal(mod.validateHexMark('selective', '0x100'), true);
	assert.equal(mod.validateHexMark('selective', '256'), true);
	assert.notEqual(mod.validateHexMark('selective', 'bad;mark'), true);
});
await check('nnrrwrt-advanced/qos.js exposes hwqos and TableSection hqos_client contracts', () => {
	const mock = makeMockForm();
	const mod = loadLuciView(
		'luci-app-nnrrwrt-advanced/htdocs/luci-static/resources/view/nnrrwrt-advanced/qos.js',
		[],
		{ form: mock.form }
	);
	mod.__luci_view__.render([]);
	assert.equal(mock.options.wan_uplink_kbps.datatype, 'range(0,2000000)');
	assert.equal(mock.options.lan_downlink_kbps.datatype, 'range(0,2000000)');
	assert.equal(mock.options.mac.datatype, 'macaddr');
	const clientSec = mock.sections.find((s) => s.name === 'hqos_client');
	assert.equal(clientSec.cls, mock.form.TableSection);
});
await check('nnrrwrt-advanced/tcp.js defaults tcp_congestion_control to bbr', () => {
	const mock = makeMockForm();
	const mod = loadLuciView(
		'luci-app-nnrrwrt-advanced/htdocs/luci-static/resources/view/nnrrwrt-advanced/tcp.js',
		[],
		{ form: mock.form }
	);
	mod.__luci_view__.render(['reno bbr1 cubic bbr', 'bbr']);
	assert.equal(mock.options.tcp_congestion_control.default, 'bbr');
	assert.equal(mock.options._tcp_cong_running.cfgvalue(), 'bbr (BBRv3)');
});
await check('nnrrwrt-advanced/thermal.js parses thermal zones and constrains throttle_temp to 60..110', () => {
	const mock = makeMockForm();
	const mod = loadLuciView(
		'luci-app-nnrrwrt-advanced/htdocs/luci-static/resources/view/nnrrwrt-advanced/thermal.js',
		['parseThermalZone'],
		{ form: mock.form }
	);
	const z0 = mod.parseThermalZone('cpu-thermal', '53800', [
		{ type: 'passive', temp: '95000' },
		{ type: 'critical', temp: '120000' }
	]);
	assert.deepEqual(plain(z0), {
		type: 'cpu-thermal',
		label: 'SoC (cpu-thermal)',
		temp_c: 53.8,
		passive_c: 95,
		critical_c: 120
	});
	mod.__luci_view__.render([z0, null]);
	assert.equal(mock.options.throttle_temp.default, '95');
	assert.equal(mock.options.throttle_temp.datatype, 'range(60,110)');
});
await check('luci-app-nnrrwrt-advanced menus place Thermal under System, QoS unified under Network/sqm, and Acceleration under Network/accel', () => {
	const menu = JSON.parse(fs.readFileSync(
		path.join(REPO_ROOT, 'luci-app-nnrrwrt-advanced/root/usr/share/luci/menu.d/luci-app-nnrrwrt-advanced.json'),
		'utf8'
	));
	assert.equal(menu['admin/advanced'], undefined);
	assert.equal(menu['admin/system/thermal'].title, 'Thermal Control');
	assert.equal(menu['admin/system/thermal'].order, 65);
	assert.equal(menu['admin/system/thermal'].action.path, 'nnrrwrt-advanced/thermal');
	assert.equal(menu['admin/network/accel'].order, 61);
	assert.equal(menu['admin/network/accel/offload'].action.path, 'nnrrwrt-advanced/offload');
	assert.equal(menu['admin/network/accel/tcp'].action.path, 'nnrrwrt-advanced/tcp');
	const qosMenu = JSON.parse(fs.readFileSync(
		path.join(REPO_ROOT, 'luci-app-nnrrwrt-advanced/root/usr/share/luci/menu.d/zz-luci-app-nnrrwrt-qos.json'),
		'utf8'
	));
	assert.equal(qosMenu['admin/network/sqm'].order, 59);
	assert.equal(qosMenu['admin/network/sqm'].action.type, 'firstchild');
	assert.equal(qosMenu['admin/network/sqm/hardware'].action.path, 'nnrrwrt-advanced/qos');
	assert.equal(qosMenu['admin/network/sqm/software'].action.path, 'network/sqm');
	const acl = JSON.parse(fs.readFileSync(
		path.join(REPO_ROOT, 'luci-app-nnrrwrt-advanced/root/usr/share/rpcd/acl.d/luci-app-nnrrwrt-advanced.json'),
		'utf8'
	));
	const readFiles = acl['luci-app-nnrrwrt-advanced'].read.file;
	assert.deepEqual(readFiles['/sys/devices/virtual/thermal/thermal_zone*/temp'], ['read']);
	assert.deepEqual(readFiles['/sys/devices/virtual/thermal/thermal_zone*/trip_point_*_temp'], ['read']);
});
await check('tr069-fake/config.js restricts ip4table and ip6table to range(1,252)', () => {
	const mock = makeMockForm();
	const mod = loadLuciView(
		'luci-app-tr069-fake/htdocs/luci-static/resources/view/tr069_fake/config.js',
		[],
		{
			form: mock.form,
			network: { getDevices: async () => [] }
		}
	);
	return mod.__luci_view__.render([{}]).then(() => {
		assert.equal(mock.options.ip4table.datatype, 'range(1,252)');
		assert.equal(mock.options.ip4table.default, '169');
		assert.equal(mock.options.ip6table.datatype, 'range(1,252)');
		assert.equal(mock.options.ip6table.default, '169');
	});
});

await check('nnrrwrt-dashboard.uc avoids NUL escapes in ucode regex literals', () => {
	const src = fs.readFileSync(
		path.join(REPO_ROOT, 'luci-app-nnrrwrt-dashboard/root/usr/share/rpcd/ucode/nnrrwrt-dashboard.uc'),
		'utf8'
	);
	assert.equal(/\/[^\/\n]*(?:\\0|\\x00)[^\/\n]*\//.test(src), false);
	assert.ok(src.includes("join('', split(content, chr(0)))"));
});

console.log(`ALL ${checks} LUCI JS CHECKS PASSED`);
