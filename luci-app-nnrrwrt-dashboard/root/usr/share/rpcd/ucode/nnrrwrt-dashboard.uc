#!/usr/bin/env ucode
// SPDX-License-Identifier: Apache-2.0

'use strict';

import { access, glob, lsdir, open, readfile, stat, statvfs } from 'fs';
import { cursor } from 'uci';

function readTrim(path) {
	let content = readfile(path);
	if (content == null)
		return null;
	return trim(join('', split(content, chr(0))));
}

function readNumber(path) {
	let raw = readTrim(path);
	if (raw == null || raw == '')
		return null;
	let val = +raw;
	return (val == val) ? val : null;
}

function safeToken(val) {
	return (type(val) == 'string' && match(val, /^[A-Za-z0-9_.-]+$/)) ? val : null;
}

function initEnabled(name) {
	let links = glob('/etc/rc.d/S??' + name);
	return type(links) == 'array' && length(links) > 0;
}

function readCpuStat() {
	let fd = open('/proc/stat', 'r');
	if (!fd)
		return null;

	let total = null;
	let cores = [];
	for (let line = fd.read('line'); length(line); line = fd.read('line')) {
		let m = match(trim(line), /^(cpu[0-9]*)\s+(.+)$/);
		if (!m)
			continue;
		let parts = split(trim(m[2]), /\s+/);
		if (length(parts) < 4)
			continue;
		let user = +(parts[0] || 0);
		let nice = +(parts[1] || 0);
		let sys = +(parts[2] || 0);
		let idle = +(parts[3] || 0);
		let iowait = +(parts[4] || 0);
		let irq = +(parts[5] || 0);
		let softirq = +(parts[6] || 0);
		let steal = +(parts[7] || 0);
		let busy = user + nice + sys + irq + softirq + steal;
		let sum = busy + idle + iowait;
		if (m[1] == 'cpu')
			total = { busy, total: sum };
		else
			push(cores, { id: m[1], busy, total: sum });
	}
	fd.close();
	return { total, cores };
}

function readCpuFreq() {
	let base = '/sys/devices/system/cpu/cpufreq/policy0';
	if (!stat(base))
		return null;
	let cur_khz = readNumber(base + '/scaling_cur_freq') ?? readNumber(base + '/cpuinfo_cur_freq');
	let min_khz = readNumber(base + '/scaling_min_freq') ?? readNumber(base + '/cpuinfo_min_freq');
	let max_khz = readNumber(base + '/scaling_max_freq') ?? readNumber(base + '/cpuinfo_max_freq');
	let governor = readTrim(base + '/scaling_governor');
	if (cur_khz == null && !governor)
		return null;
	return {
		cur_mhz: cur_khz != null ? int((cur_khz + 500) / 1000) : null,
		min_mhz: min_khz != null ? int((min_khz + 500) / 1000) : null,
		max_mhz: max_khz != null ? int((max_khz + 500) / 1000) : null,
		governor: governor || null
	};
}

function readStorage() {
	for (let mp in ['/overlay', '/']) {
		let st = statvfs(mp);
		if (st && st.blocks > 0) {
			let bsize = st.frsize || st.bsize || 4096;
			let total_bytes = st.blocks * bsize;
			let avail_bytes = st.bavail * bsize;
			let free_bytes = st.bfree * bsize;
			return {
				mount: mp,
				total_bytes,
				used_bytes: total_bytes - free_bytes,
				avail_bytes
			};
		}
	}
	return null;
}

function readBoardPonLayout() {
	let raw = readfile('/etc/board.json');
	let ubi_targets = [];
	let mtd_targets = [];
	let ubi_parent = null;

	if (raw) {
		try {
			let data = json(raw);
			let pon_data = (type(data) == 'object' && type(data.pon_data) == 'object')
				? data.pon_data : null;
			if (pon_data) {
				for (let name in keys(pon_data)) {
					let entry = pon_data[name];
					if (type(entry) != 'object')
						continue;
					if (entry.type == 'ubi') {
						push(ubi_targets, name);
						if (!ubi_parent && type(entry.parent) == 'string' && length(entry.parent))
							ubi_parent = entry.parent;
					} else if (entry.type == 'mtd') {
						push(mtd_targets, name);
					}
				}
			}
		} catch (e) {}
	}

	return {
		ubi_targets,
		mtd_targets,
		ubi_parent
	};
}

function findUbiDev(parentName) {
	let entries = lsdir('/sys/class/ubi');
	if (!entries)
		return null;

	let fallback = null;
	for (let entry in sort(entries)) {
		if (!match(entry, /^ubi[0-9]+$/))
			continue;
		if (!fallback)
			fallback = entry;
		if (!parentName)
			return entry;
		let mtdNum = readNumber('/sys/class/ubi/' + entry + '/mtd_num');
		if (mtdNum != null) {
			let mtdName = readTrim('/sys/class/mtd/mtd' + mtdNum + '/name');
			if (mtdName == parentName)
				return entry;
		}
	}
	return parentName ? null : fallback;
}

function readUbiHealth() {
	let layout = readBoardPonLayout();
	let has_ubi_targets = length(layout.ubi_targets) > 0;
	let has_mtd_targets = length(layout.mtd_targets) > 0;
	let parent = has_ubi_targets ? (layout.ubi_parent || 'ubi') : (has_mtd_targets ? null : 'ubi');
	let ubidev = parent ? findUbiDev(parent) : null;
	let ubi_required = has_ubi_targets || (!has_mtd_targets && ubidev != null);

	if (!ubi_required) {
		return {
			present: false,
			required: false,
			healthy: true,
			device: null,
			bad_peb_count: null,
			max_ec: null,
			avail_eraseblocks: null,
			total_eraseblocks: null,
			expected: [],
			volumes: {},
			missing: []
		};
	}

	let entries = lsdir('/sys/class/ubi');
	if (!entries || !ubidev) {
		let expected = [...layout.ubi_targets];
		for (let b in ['fip', 'ubootenv', 'ubootenv2']) {
			if (!(b in expected))
				push(expected, b);
		}
		return {
			present: false,
			required: true,
			healthy: false,
			device: null,
			bad_peb_count: null,
			max_ec: null,
			avail_eraseblocks: null,
			total_eraseblocks: null,
			expected,
			volumes: {},
			missing: expected
		};
	}

	let dev_base = '/sys/class/ubi/' + ubidev;
	let bad_peb_count = readNumber(dev_base + '/bad_peb_count');
	let max_ec = readNumber(dev_base + '/max_ec');
	let avail_eraseblocks = readNumber(dev_base + '/avail_eraseblocks');
	let total_eraseblocks = readNumber(dev_base + '/total_eraseblocks');

	let volumes = {};
	let vol_prefix = ubidev + '_';
	for (let entry in entries) {
		if (index(entry, vol_prefix) != 0)
			continue;
		let base = '/sys/class/ubi/' + entry;
		let vname = readTrim(base + '/name');
		if (!vname)
			continue;
		let data_bytes = readNumber(base + '/data_bytes') ?? 0;
		let reserved_ebs = readNumber(base + '/reserved_ebs') ?? 0;
		let eb_size = readNumber(base + '/usable_eb_size') ?? 0;
		let corrupted = readNumber(base + '/corrupted') ?? 0;
		volumes[vname] = {
			dev: entry,
			data_bytes,
			reserved_bytes: reserved_ebs * eb_size,
			corrupted: corrupted != 0
		};
	}

	let expected = [...layout.ubi_targets];
	for (let b in ['fip', 'ubootenv', 'ubootenv2']) {
		if (!(b in expected))
			push(expected, b);
	}

	let missing = [];
	for (let req in expected) {
		let v = volumes[req];
		if (!v || v.corrupted || v.data_bytes <= 0 || v.reserved_bytes <= 0)
			push(missing, req);
	}

	return {
		present: length(keys(volumes)) > 0,
		required: true,
		healthy: length(keys(volumes)) > 0 && length(missing) == 0,
		device: ubidev,
		bad_peb_count,
		max_ec,
		avail_eraseblocks,
		total_eraseblocks,
		expected,
		volumes,
		missing
	};
}

function readPonConfig(uci_ctx) {
	if (!access('/etc/config/pon', 'r'))
		return { configured: false };

	uci_ctx.load('pon');
	let xpon_sec = null;
	let omci_sec = null;
	let oam_sec = null;

	uci_ctx.foreach('pon', 'xpon', function(s) {
		if (!xpon_sec)
			xpon_sec = s;
	});
	if (!xpon_sec)
		return { configured: false };

	let section_name = xpon_sec['.name'];
	let device = safeToken(xpon_sec.device || 'pon0');
	let mode_configured = xpon_sec.mode || '';

	uci_ctx.foreach('pon', 'omci', function(s) {
		if (!omci_sec && (!s.line || s.line == section_name))
			omci_sec = s;
	});
	uci_ctx.foreach('pon', 'oam', function(s) {
		if (!oam_sec && (!s.line || s.line == section_name))
			oam_sec = s;
	});

	return {
		configured: true,
		line: safeToken(section_name),
		device,
		mode_configured,
		has_omci: omci_sec != null,
		has_oam: oam_sec != null,
		has_ponctl: !!access('/usr/sbin/ponctl', 'x'),
		has_pondctl: !!access('/usr/bin/pondctl', 'x')
	};
}

function readAccelStatic(uci_ctx) {
	let sw_offload = false;
	let hw_offload = false;
	let fullcone = 0;
	if (access('/etc/config/firewall', 'r')) {
		uci_ctx.load('firewall');
		uci_ctx.foreach('firewall', 'defaults', function(s) {
			sw_offload = (s.flow_offloading == '1');
			hw_offload = sw_offload && (s.flow_offloading_hw == '1');
			fullcone = +(s.fullcone || 0);
		});
	}

	// LuCI omits network.@globals[0].packet_steering when saved with its
	// default value '1', matching netifd/packet-steering.uc semantics.
	let packet_steering = 1;
	if (access('/etc/config/network', 'r')) {
		uci_ctx.load('network');
		uci_ctx.foreach('network', 'globals', function(s) {
			packet_steering = (s.packet_steering != null && s.packet_steering != '')
				? +s.packet_steering
				: 1;
		});
	}

	let crypto_raw = readfile('/proc/crypto') || '';
	let eip93 = index(crypto_raw, 'eip93') >= 0;
	let devcrypto = stat('/dev/crypto') != null;

	let tcp_cong = readTrim('/proc/sys/net/ipv4/tcp_congestion_control');
	let hwqos = false;
	let adaptive_rx = false;
	let selective_offload = false;
	if (access('/etc/config/airoha_accel', 'r')) {
		uci_ctx.load('airoha_accel');
		hwqos = (uci_ctx.get('airoha_accel', 'hwqos', 'enabled') == '1');
		adaptive_rx = (uci_ctx.get('airoha_accel', 'hwqos', 'adaptive_rx') != '0');
		selective_offload = (uci_ctx.get('airoha_accel', 'selective', 'enabled') == '1');
	}

	let throttle_temp_c = null;
	if (access('/etc/config/nnrrwrt_advanced', 'r')) {
		uci_ctx.load('nnrrwrt_advanced');
		let tt = +(uci_ctx.get('nnrrwrt_advanced', 'main', 'throttle_temp') || 0);
		if (tt >= 60 && tt <= 110)
			throttle_temp_c = tt;
	}
	if (throttle_temp_c == null) {
		let trip_milli = readNumber('/sys/class/thermal/thermal_zone0/trip_point_0_temp');
		if (trip_milli != null && trip_milli > 0)
			throttle_temp_c = int(trip_milli / 1000);
	}

	return {
		sw_offload,
		hw_offload,
		fullcone,
		packet_steering,
		eip93,
		devcrypto,
		tcp_cong,
		hwqos,
		adaptive_rx,
		selective_offload,
		throttle_temp_c
	};
}

function readPpe() {
	let ppe = {
		available: false,
		summary_available: false,
		config_available: stat('/sys/kernel/debug/ppe/config') != null,
		total: 0,
		bind: 0,
		unbind: 0,
		fin: 0,
		ipv4: 0,
		ipv6: 0,
		l2b: 0,
		bind_rate: readTrim('/sys/kernel/debug/ppe/bind_rate')
	};

	let summary_raw = readTrim('/sys/kernel/debug/ppe/summary');
	if (summary_raw != null) {
		ppe.available = true;
		ppe.summary_available = true;
		for (let tok in split(summary_raw, /\s+/)) {
			let kv = split(tok, '=', 2);
			if (length(kv) != 2)
				continue;
			let k = kv[0];
			let v = +kv[1];
			if (v == v && k in ['total', 'bind', 'unbind', 'fin', 'l2b', 'ipv4', 'ipv6'])
				ppe[k] = v;
		}
	}

	return ppe;
}

function readPort(spec) {
	let base = '/sys/class/net/' + spec.id;
	if (!stat(base))
		return { ...spec, present: false, up: false };

	let operstate = readTrim(base + '/operstate') || 'down';
	let carrier = readNumber(base + '/carrier');
	let speed = readNumber(base + '/speed');
	if (speed != null && speed <= 0)
		speed = null;
	let duplex = readTrim(base + '/duplex');
	if (duplex != 'full' && duplex != 'half')
		duplex = null;

	let up = (carrier == 1) || (spec.role == 'optical' && operstate == 'up');

	return {
		...spec,
		present: true,
		up,
		operstate,
		speed_mbps: up ? speed : null,
		duplex: up ? duplex : null,
		mac: readTrim(base + '/address'),
		rx_bytes: readNumber(base + '/statistics/rx_bytes') ?? 0,
		tx_bytes: readNumber(base + '/statistics/tx_bytes') ?? 0,
		rx_packets: readNumber(base + '/statistics/rx_packets') ?? 0,
		tx_packets: readNumber(base + '/statistics/tx_packets') ?? 0
	};
}

function readUsbPorts() {
	let devs = lsdir('/sys/bus/usb/devices') || [];
	let groups = {
		usb1: { id: 'usb1', label: 'USB 1', connected: false, max_speed_mbps: 0, devices: [] },
		usb2: { id: 'usb2', label: 'USB 2', connected: false, max_speed_mbps: 0, devices: [] }
	};

	for (let d in devs) {
		let m = match(d, /^([1-4])-[0-9]+(\.[0-9]+)*$/);
		if (!m)
			continue;
		let base = '/sys/bus/usb/devices/' + d;
		let prod = readTrim(base + '/product') || readTrim(base + '/manufacturer') || d;
		let spd = readNumber(base + '/speed') ?? 0;
		let slot = (m[1] == '1' || m[1] == '2') ? groups.usb1 : groups.usb2;
		slot.connected = true;
		if (spd > slot.max_speed_mbps)
			slot.max_speed_mbps = spd;
		push(slot.devices, { bus: d, product: prod, speed_mbps: spd });
	}

	return [groups.usb1, groups.usb2];
}

function readActiveTrigger(path) {
	let raw = readTrim(path);
	if (!raw)
		return 'none';
	let m = match(raw, /\[([^\]]+)\]/);
	return m ? m[1] : raw;
}

function evalSysfsLedState(base, trigger, brightness) {
	let lit = brightness > 0;
	let blinking = false;

	if (trigger == 'timer') {
		let delay_on = readNumber(base + '/delay_on') ?? 0;
		let delay_off = readNumber(base + '/delay_off') ?? 0;
		if (delay_on > 0 && delay_off > 0) {
			lit = true;
			blinking = true;
		}
	} else if (!lit && trigger == 'netdev' && (readNumber(base + '/offloaded') ?? 0) == 1) {
		let dev = safeToken(readTrim(base + '/device_name'));
		if (dev && (readNumber('/sys/class/net/' + dev + '/carrier') ?? 0) == 1) {
			let link_cfg = (readNumber(base + '/link') ?? 0) ||
				(readNumber(base + '/link_10') ?? 0) ||
				(readNumber(base + '/link_100') ?? 0) ||
				(readNumber(base + '/link_1000') ?? 0) ||
				(readNumber(base + '/link_2500') ?? 0);
			if (link_cfg)
				lit = true;
		}
	}

	return { lit, blinking };
}

function readLeds() {
	let dir = lsdir('/sys/class/leds');
	if (!dir)
		return [];

	let preferred = [
		{ sysfs: 'green:power', label: 'PWR', color: 'green' },
		{ sysfs: 'green:wan', label: 'PON', color: 'green' },
		{ sysfs: 'red:wan', label: 'LOS', color: 'red' },
		{ sysfs: 'green:wan-online', label: 'INET', color: 'green' },
		{ sysfs: 'mt7530-0:0f:green:lan-1', label: 'LAN1', color: 'green' },
		{ sysfs: 'mt7530-0:0a:green:lan-2', label: 'LAN2', color: 'green' },
		{ sysfs: 'mt7530-0:0b:green:lan-3', label: 'LAN3', color: 'green' },
		{ sysfs: 'mt7530-0:0c:green:lan-4', label: 'LAN4', color: 'green' },
		{ sysfs: 'green:usb-1', label: 'USB1', color: 'green' },
		{ sysfs: 'green:usb-2', label: 'USB2', color: 'green' }
	];

	let seen = {};
	let out = [];

	for (let item in preferred) {
		let base = '/sys/class/leds/' + item.sysfs;
		if (!stat(base))
			continue;
		seen[item.sysfs] = true;
		let brightness = readNumber(base + '/brightness') ?? 0;
		let max_b = readNumber(base + '/max_brightness') ?? 255;
		let trigger = readActiveTrigger(base + '/trigger');
		let st = evalSysfsLedState(base, trigger, brightness);
		push(out, {
			sysfs: item.sysfs,
			label: item.label,
			color: item.color,
			brightness,
			max_brightness: max_b,
			lit: st.lit,
			blinking: st.blinking,
			trigger
		});
	}

	for (let name in sort(dir)) {
		if (seen[name])
			continue;
		let base = '/sys/class/leds/' + name;
		let brightness = readNumber(base + '/brightness') ?? 0;
		let max_b = readNumber(base + '/max_brightness') ?? 255;
		let trigger = readActiveTrigger(base + '/trigger');
		let st = evalSysfsLedState(base, trigger, brightness);
		let color = index(name, 'red') >= 0 ? 'red' : (index(name, 'yellow') >= 0 || index(name, 'amber') >= 0 ? 'amber' : 'green');
		push(out, {
			sysfs: name,
			label: name,
			color,
			brightness,
			max_brightness: max_b,
			lit: st.lit,
			blinking: st.blinking,
			trigger
		});
	}

	return out;
}

function readServicesConfig(uci_ctx) {
	let items = [];

	if (access('/etc/init.d/airoha-pond', 'x')) {
		push(items, {
			id: 'pond',
			name: 'airoha-pond',
			ubus_name: 'airoha-pond',
			configured: true,
			path: 'admin/network/pon/status'
		});
	}

	if (access('/etc/init.d/firewall', 'x')) {
		let en = initEnabled('firewall');
		push(items, {
			id: 'firewall',
			name: 'Firewall (fw4)',
			static_state: en ? 'active' : 'standby',
			path: 'admin/network/firewall'
		});
	}

	if (access('/etc/config/airoha_accel', 'r') || access('/etc/init.d/airoha_accel', 'x')) {
		let accel_en = false;
		if (access('/etc/config/firewall', 'r')) {
			uci_ctx.load('firewall');
			uci_ctx.foreach('firewall', 'defaults', function(s) {
				if (s.flow_offloading == '1' && s.flow_offloading_hw == '1')
					accel_en = true;
			});
		}
		if (!accel_en && access('/etc/config/airoha_accel', 'r')) {
			uci_ctx.load('airoha_accel');
			if (uci_ctx.get('airoha_accel', 'ppe', 'enabled') == '1' ||
			    uci_ctx.get('airoha_accel', 'hwqos', 'enabled') == '1' ||
			    uci_ctx.get('airoha_accel', 'selective', 'enabled') == '1')
				accel_en = true;
		}
		push(items, {
			id: 'accel',
			name: 'Network Acceleration',
			static_state: accel_en ? 'active' : 'standby',
			path: 'admin/network/accel/offload'
		});
	}

	if (access('/etc/config/iptv', 'r')) {
		uci_ctx.load('iptv');
		let iptv_en = false;
		uci_ctx.foreach('iptv', 'iptv', function(s) {
			if (s.enabled == '1')
				iptv_en = true;
		});
		push(items, {
			id: 'iptv',
			name: 'IPTV',
			static_state: iptv_en ? 'active' : 'standby',
			path: 'admin/network/iptv'
		});
	}

	if (access('/etc/init.d/tr069-fake', 'x') || access('/etc/config/tr069_fake', 'r')) {
		let cfg_en = false;
		if (access('/etc/config/tr069_fake', 'r')) {
			uci_ctx.load('tr069_fake');
			uci_ctx.foreach('tr069_fake', 'tr069_fake', function(s) {
				if (s.enabled == '1')
					cfg_en = true;
			});
			if (uci_ctx.get('tr069_fake', 'main', 'enabled') == '1' ||
			    uci_ctx.get('tr069_fake', 'config', 'enabled') == '1')
				cfg_en = true;
		}
		push(items, {
			id: 'tr069_fake',
			name: 'TR-069 Fake',
			ubus_name: 'tr069-fake',
			configured: cfg_en,
			path: 'admin/network/tr069_fake'
		});
	}

	if (access('/etc/init.d/tailscale', 'x')) {
		let en = initEnabled('tailscale');
		let ts_cfg = '0';
		if (access('/etc/config/tailscale', 'r')) {
			uci_ctx.load('tailscale');
			ts_cfg = uci_ctx.get('tailscale', 'settings', 'service_enabled') ?? (en ? '1' : '0');
		}
		push(items, {
			id: 'tailscale',
			name: 'Tailscale',
			ubus_name: 'tailscale',
			configured: en || ts_cfg == '1',
			path: 'admin/vpn/tailscale'
		});
	}

	if (access('/etc/init.d/ddns', 'x')) {
		let en = initEnabled('ddns');
		let active_rules = 0;
		if (access('/etc/config/ddns', 'r')) {
			uci_ctx.load('ddns');
			uci_ctx.foreach('ddns', 'service', function(s) {
				if (s.enabled in ['1', 'on', 'true', 'yes', 'enabled'])
					active_rules++;
			});
		}
		push(items, {
			id: 'ddns',
			name: 'DDNS',
			ubus_name: 'ddns',
			configured: en && active_rules > 0,
			rules: active_rules,
			path: 'admin/services/ddns'
		});
	}

	if (access('/etc/config/sqm', 'r') || access('/etc/config/airoha_accel', 'r')) {
		let qos_en = false;
		if (access('/etc/config/sqm', 'r')) {
			uci_ctx.load('sqm');
			uci_ctx.foreach('sqm', 'queue', function(s) {
				if (s.enabled == '1')
					qos_en = true;
			});
		}
		if (!qos_en && access('/etc/config/airoha_accel', 'r')) {
			uci_ctx.load('airoha_accel');
			if (uci_ctx.get('airoha_accel', 'hwqos', 'enabled') == '1')
				qos_en = true;
		}
		push(items, {
			id: 'qos',
			name: 'QoS & Rate Limit',
			static_state: qos_en ? 'active' : 'standby',
			path: 'admin/network/sqm'
		});
	}

	if (access('/etc/init.d/ksmbd', 'x')) {
		let shares = 0;
		if (access('/etc/config/ksmbd', 'r')) {
			uci_ctx.load('ksmbd');
			uci_ctx.foreach('ksmbd', 'share', function(s) {
				shares++;
			});
		}
		if (access('/var/run/config/ksmbd', 'r')) {
			let run_uci = cursor('/var/run/config');
			if (run_uci) {
				run_uci.load('ksmbd');
				run_uci.foreach('ksmbd', 'share', function(s) {
					shares++;
				});
			}
		}
		push(items, {
			id: 'ksmbd',
			name: 'SMB / Ksmbd',
			ubus_name: 'ksmbd',
			standby_if_stopped: true,
			shares,
			path: 'admin/services/ksmbd'
		});
	}

	if (access('/etc/init.d/cpufreq', 'x')) {
		let en = initEnabled('cpufreq');
		push(items, {
			id: 'cpufreq',
			name: 'CPU Freq',
			static_state: en ? 'active' : 'standby',
			path: 'admin/system/cpufreq'
		});
	}

	if (access('/etc/config/nnrrwrt_advanced', 'r') || access('/etc/init.d/nnrrwrt_advanced', 'x')) {
		push(items, {
			id: 'thermal',
			name: 'Thermal Control',
			static_state: 'active',
			path: 'admin/system/thermal'
		});
	}

	push(items, {
		id: 'leds',
		name: 'LED',
		static_state: 'active',
		path: 'admin/system/leds'
	});

	return items;
}

function readThermalZones() {
	let soc_milli = null;
	let die_milli = null;
	let zones = lsdir('/sys/class/thermal') || [];

	for (let z in zones) {
		if (!match(z, /^thermal_zone[0-9]+$/))
			continue;
		let base = '/sys/class/thermal/' + z;
		let ztype = readTrim(base + '/type');
		if (ztype == 'cpu-thermal' && soc_milli == null)
			soc_milli = readNumber(base + '/temp');
		else if (ztype == 'cpu-die-thermal' && die_milli == null)
			die_milli = readNumber(base + '/temp');
	}
	if (soc_milli == null)
		soc_milli = readNumber('/sys/class/thermal/thermal_zone0/temp');

	return {
		soc_temp_c: soc_milli != null ? (soc_milli / 1000.0) : null,
		cpu_die_temp_c: die_milli != null ? (die_milli / 1000.0) : null
	};
}

let _variant_cache = null;
let _pon_cfg_cache = { sig: null, cfg: null };
let _svc_cache = { sig: null, items: null };

const _SVC_SIG_PATHS = [
	'/etc/config/firewall',
	'/etc/config/airoha_accel',
	'/etc/config/iptv',
	'/etc/config/tr069_fake',
	'/etc/config/tailscale',
	'/etc/config/ddns',
	'/etc/config/sqm',
	'/etc/config/ksmbd',
	'/var/run/config/ksmbd',
	'/etc/rc.d'
];

function pathsSignature(paths) {
	let parts = [];
	for (let p in paths) {
		let st = stat(p);
		push(parts, st ? (st.mtime + ':' + st.size + ':' + st.inode) : '-');
	}
	return join('|', parts);
}

function getCachedVariant() {
	if (_variant_cache == null)
		_variant_cache = readTrim('/proc/device-tree/variant') || 'standard';
	return _variant_cache;
}

function getCachedPonConfig() {
	let sig = pathsSignature([ '/etc/config/pon' ]);
	if (_pon_cfg_cache.sig !== sig) {
		let uci_ctx = cursor();
		_pon_cfg_cache = { sig, cfg: readPonConfig(uci_ctx) };
	}
	return _pon_cfg_cache.cfg;
}

function getCachedServicesConfig() {
	let sig = pathsSignature(_SVC_SIG_PATHS);
	if (_svc_cache.sig !== sig) {
		let uci_ctx = cursor();
		_svc_cache = { sig, items: readServicesConfig(uci_ctx) };
	}
	return _svc_cache.items;
}

const methods = {
	get_static: {
		call: function() {
			let uci_ctx = cursor();
			let variant = getCachedVariant();

			return {
				variant,
				storage: readStorage(),
				ubi: readUbiHealth(),
				pon_config: getCachedPonConfig(),
				accel: readAccelStatic(uci_ctx)
			};
		}
	},

	get_fast: {
		call: function() {
			let uptime_raw = readTrim('/proc/uptime') || '0 0';
			let uptime_sec = +(split(uptime_raw, /\s+/)[0] || 0);
			let ts_ms = int(uptime_sec * 1000);
			let variant = getCachedVariant();
			let therm = readThermalZones();

			let pon_cfg = getCachedPonConfig();
			let pon_dev = (pon_cfg && pon_cfg.device) || 'pon0';

			let port_specs = [
				{ id: pon_dev, label: 'PON', role: 'optical', max_mbps: 10000 },
				{ id: 'lan1', label: 'LAN 1', role: '2.5g', max_mbps: 2500 },
				{ id: 'lan2', label: 'LAN 2', role: '1g', max_mbps: 1000 },
				{ id: 'lan3', label: 'LAN 3', role: '1g', max_mbps: 1000 },
				{ id: 'lan4', label: 'LAN 4', role: '1g', max_mbps: 1000 }
			];
			if (variant == 'usb-sfp' || stat('/sys/class/net/lan5'))
				push(port_specs, { id: 'lan5', label: 'LAN 5 SFP', role: 'sfp', max_mbps: 2500 });

			let ports = [];
			for (let spec in port_specs)
				push(ports, readPort(spec));

			return {
				ts_ms,
				soc_temp_c: therm.soc_temp_c,
				cpu_die_temp_c: therm.cpu_die_temp_c,
				cpu_stat: readCpuStat(),
				cpu_freq: readCpuFreq(),
				conntrack: {
					count: readNumber('/proc/sys/net/netfilter/nf_conntrack_count'),
					max: readNumber('/proc/sys/net/netfilter/nf_conntrack_max')
				},
				ports,
				usb: readUsbPorts(),
				leds: readLeds(),
				ppe: readPpe(),
				services: getCachedServicesConfig()
			};
		}
	}
};

return { 'luci.nnrrwrt_dashboard': methods };
