// SPDX-License-Identifier: GPL-2.0-only

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime};

use airoha_tr069_fake::audit::{AuditLogger, DEFAULT_AUDIT_LOG_PATH};
use airoha_tr069_fake::config::{parse_omci_export_file, FakeConfig, OmciExportData};
use airoha_tr069_fake::crypto_tls::random_u64;
use airoha_tr069_fake::http::{ConnReqCreds, ConnectionRequestServer};
use airoha_tr069_fake::model::{StateLock, VirtualModel};
use airoha_tr069_fake::net_iso::{wait_readable, InterfaceRuntime, ACCEPT_POLL};
use airoha_tr069_fake::{
    apply_effects_to_config, apply_overlay_from_config, dump_sanitized_model_json,
    dump_sanitized_status_json, load_effective_cfg_and_model, load_raw_cfg_and_model,
    retry_wait_secs, run_cwmp_session, RuntimeEndpoints,
};
use serde_json::json;

const DEFAULT_CONFIG_PATH: &str = "/tmp/tr069-fake-runtime.json";
const DEFAULT_CONTROL_SOCK: &str = "/var/run/airoha-tr069-fake.sock";
const APPLY_HELPER_PATH: &str = "/usr/libexec/tr069-fake-apply";
/// Delay between a virtual reboot and its boot Inform.
const VIRTUAL_REBOOT_SECS: u64 = 15;
const DAD_HOLD_SECS: u64 = 10;
/// How long a command waits for a running session or another command. procd kills a
/// daemon that is being restarted after 5 s, and LuCI gives a command 20 s.
const STATE_LOCK_WAIT: Duration = Duration::from_secs(15);
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_shutdown_signal as *const () as libc::sighandler_t,
        );
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut cmd = "daemon";
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut sock_path = PathBuf::from(DEFAULT_CONTROL_SOCK);
    let mut pon_line_override: Option<String> = None;
    let mut param_name = String::new();
    let mut param_value = String::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--sock" if i + 1 < args.len() => {
                sock_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--pon-line" if i + 1 < args.len() => {
                pon_line_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--param" if i + 2 < args.len() => {
                param_name = args[i + 1].clone();
                param_value = args[i + 2].clone();
                i += 3;
            }
            other if !other.starts_with('-') => {
                cmd = other;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let exit_code = match cmd {
        "daemon" => run_daemon(&config_path, &sock_path),
        "inform-once" => run_inform_once(&config_path),
        "reset-virtual" => run_reset_virtual(&config_path),
        "apply-overlay" => run_apply_overlay(&config_path),
        "set-param" => run_set_param(&config_path, &param_name, &param_value),
        "trigger-inform" => send_control_cmd(&sock_path, "TRIGGER_INFORM"),
        "status" => send_control_cmd(&sock_path, "STATUS"),
        "dump-status" => run_dump_status(&config_path, &sock_path, pon_line_override.as_deref()),
        "dump-model" => run_dump_model(&config_path),
        "clear-log" => run_clear_log(&config_path),
        _ => {
            eprintln!(
                "usage: airoha-tr069-fake [--config PATH] [--sock PATH] [--pon-line LINE] [daemon|inform-once|reset-virtual|apply-overlay|set-param --param NAME VAL|trigger-inform|status|dump-status|dump-model|clear-log]"
            );
            2
        }
    };
    std::process::exit(exit_code);
}

fn open_audit(cfg: &FakeConfig) -> AuditLogger {
    AuditLogger::new(if cfg.audit_log_path.starts_with("/tmp/") {
        cfg.audit_log_path.as_str()
    } else {
        DEFAULT_AUDIT_LOG_PATH
    })
}

/// Locks the state directory for a command that changes the model. The caller loads the
/// model afterwards and holds the lock until it has saved. Prints why the lock is not free.
fn lock_state(config_path: &Path) -> Option<StateLock> {
    let cfg = if config_path.exists() {
        FakeConfig::load_json_file(config_path)
    } else {
        Ok(FakeConfig::default())
    };
    let lock = cfg.and_then(|cfg| {
        StateLock::acquire(Path::new(&cfg.state_dir), STATE_LOCK_WAIT)
            .map_err(|e| format!("cannot lock {}: {e}", cfg.state_dir))
    });
    match lock {
        Ok(lock) => Some(lock),
        Err(e) => {
            eprintln!("error: {e}");
            None
        }
    }
}

fn run_inform_once(config_path: &Path) -> i32 {
    let Some(_state_lock) = lock_state(config_path) else {
        return 1;
    };
    let (mut cfg, mut model) = match load_effective_cfg_and_model(config_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if !cfg.channel_ready || cfg.tr069_ifname.is_empty() {
        eprintln!("error: isolated TR-069 channel is not ready (waiting for VLAN/OMCI)");
        return 1;
    }
    let audit = open_audit(&cfg);
    let rt = InterfaceRuntime::inspect(&cfg.tr069_ifname).with_dns_servers();
    match run_cwmp_session(&mut cfg, &mut model, &rt, &[], 0, &audit, None) {
        Ok(summary) => {
            println!("Inform completed: rpcs_handled={}", summary.rpcs_handled);
            0
        }
        Err(e) => {
            audit.record("ERROR", "cwmp", &format!("Inform failed: {e}"));
            eprintln!("error: {e}");
            1
        }
    }
}

fn run_reset_virtual(config_path: &Path) -> i32 {
    let Some(_state_lock) = lock_state(config_path) else {
        return 1;
    };
    let (cfg, mut model) = match load_raw_cfg_and_model(config_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if let Err(e) = model.reset_virtual() {
        eprintln!("error: {e}");
        return 1;
    }
    let audit = open_audit(&cfg);
    audit.record("INFO", "model", "Virtual CWMP state reset to local template");
    println!("Virtual CWMP state reset");
    0
}

fn run_apply_overlay(config_path: &Path) -> i32 {
    let Some(_state_lock) = lock_state(config_path) else {
        return 1;
    };
    let (cfg, _model) = match apply_overlay_from_config(config_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let audit = open_audit(&cfg);
    audit.record("INFO", "model", "Applied LuCI configuration overlay to virtual model");
    0
}

fn run_set_param(config_path: &Path, name: &str, value: &str) -> i32 {
    if name.is_empty() {
        eprintln!("--param NAME VALUE is required");
        return 2;
    }
    let Some(_state_lock) = lock_state(config_path) else {
        return 1;
    };
    let (cfg, mut model) = match load_raw_cfg_and_model(config_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if let Err(e) = model.set_single_from_ui(name, value) {
        eprintln!("error: {e}");
        return 1;
    }
    let audit = open_audit(&cfg);
    audit.record("INFO", "model", &format!("UI updated {name}"));
    0
}

fn query_control_cmd(sock_path: &Path, cmd: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("control socket unavailable: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    writeln!(stream, "{cmd}").map_err(|e| format!("control write failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader
        .read_line(&mut resp)
        .map_err(|e| format!("control read failed: {e}"))?;
    if resp.is_empty() {
        return Err("empty control response".to_owned());
    }
    Ok(resp)
}

fn send_control_cmd(sock_path: &Path, cmd: &str) -> i32 {
    match query_control_cmd(sock_path, cmd) {
        Ok(resp) => {
            print!("{resp}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn run_dump_status(config_path: &Path, sock_path: &Path, pon_line: Option<&str>) -> i32 {
    let daemon_raw = if sock_path.exists() {
        query_control_cmd(sock_path, "STATUS").ok()
    } else {
        None
    };
    let json = dump_sanitized_status_json(
        config_path,
        pon_line,
        daemon_raw.as_deref(),
        Path::new("/tmp"),
    );
    println!("{json}");
    0
}

fn run_dump_model(config_path: &Path) -> i32 {
    let cfg = if config_path.exists() {
        match FakeConfig::load_json_file(config_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    } else {
        FakeConfig::default()
    };
    match dump_sanitized_model_json(&cfg) {
        Ok(json) => {
            println!("{json}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn run_clear_log(config_path: &Path) -> i32 {
    let cfg = if config_path.exists() {
        FakeConfig::load_json_file(config_path).unwrap_or_default()
    } else {
        FakeConfig::default()
    };
    let audit = open_audit(&cfg);
    audit.clear();
    println!("{{\"ok\":true}}");
    0
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn effective_cfg(base: &FakeConfig, model: &VirtualModel) -> FakeConfig {
    let mut cfg = base.clone();
    apply_effects_to_config(&mut cfg, &model.current_management_effects(), None);
    cfg
}

/// Session retry state. As in stock, the count the Inform reports is kept apart from the
/// step on the wait ladder.
#[derive(Default)]
struct RetryState {
    /// Failed sessions since the last complete one, reported as RetryCount.
    count: u32,
    /// Retries waited for in a row.
    step: u32,
    /// When the next retry starts.
    at: Option<Instant>,
}

impl RetryState {
    fn fail(&mut self) -> Duration {
        self.count = self.count.saturating_add(1);
        self.step = self.step.saturating_add(1);
        let wait = Duration::from_secs(retry_wait_secs(self.step, random_u64()));
        self.at = Some(Instant::now() + wait);
        wait
    }

    /// The interface or the settings changed, so the cause of the failures may be gone:
    /// retry at once and start over with the shortest wait.
    fn hasten(&mut self) {
        if self.at.is_some() {
            self.step = 0;
            self.at = Some(Instant::now());
        }
    }
}

fn owe_event(owed: &mut Vec<&'static str>, event_code: &'static str) {
    if !owed.contains(&event_code) {
        owed.push(event_code);
    }
}

/// Owes "4 VALUE CHANGE" when the interface offers a ConnectionRequestURL or an address
/// that the last accepted Inform did not carry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OmciSyncDigest {
    management_vlan: Option<u16>,
    mac_address: String,
    acs_url: String,
    acs_username: String,
    acs_password: String,
}

impl OmciSyncDigest {
    fn from_export(omci: &OmciExportData) -> Self {
        Self {
            management_vlan: omci.management_vlan,
            mac_address: omci.mac_address.clone(),
            acs_url: omci.acs_url.clone(),
            acs_username: omci.acs_username.clone(),
            acs_password: omci.acs_password.clone(),
        }
    }

    fn can_establish_channel(&self, cfg: &FakeConfig) -> bool {
        cfg.vlan_id.is_some()
            || !cfg.macaddr.is_empty()
            || cfg.allow_untagged
            || self.management_vlan.is_some()
            || !self.mac_address.is_empty()
    }
}

fn reload_from_omci_snapshot(audit: &AuditLogger) -> bool {
    if !Path::new(APPLY_HELPER_PATH).exists() {
        return false;
    }
    match Command::new(APPLY_HELPER_PATH).arg("reload").status() {
        Ok(status) if status.success() => {
            audit.record("INFO", "omci", "Applied updated OMCI management snapshot");
            true
        }
        Ok(status) => {
            audit.record(
                "WARN",
                "omci",
                &format!("{APPLY_HELPER_PATH} reload exited with {status}"),
            );
            false
        }
        Err(e) => {
            audit.record(
                "WARN",
                "omci",
                &format!("Failed to execute {APPLY_HELPER_PATH} reload: {e}"),
            );
            false
        }
    }
}

fn owe_value_change(
    owed: &mut Vec<&'static str>,
    reported: Option<&RuntimeEndpoints>,
    current: &RuntimeEndpoints,
) {
    if reported.is_some_and(|reported| current.differs_from(reported)) {
        owe_event(owed, "4 VALUE CHANGE");
    }
}

fn run_daemon(config_path: &Path, sock_path: &Path) -> i32 {
    let (mut base_cfg, mut model) = match load_raw_cfg_and_model(config_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("startup error: {e}");
            return 1;
        }
    };
    let mut cfg = effective_cfg(&base_cfg, &model);
    let audit = open_audit(&cfg);
    audit.record(
        "INFO",
        "lifecycle",
        &format!(
            "Started tr069-fake sandbox iface={} omci_sync={} conn_req={}",
            cfg.tr069_ifname, cfg.omci_sync, cfg.conn_req_enable
        ),
    );

    let manual_trigger = Arc::new(AtomicBool::new(false));
    let conn_req_trigger = Arc::new(AtomicBool::new(false));
    let conn_creds = Arc::new(Mutex::new(ConnReqCreds {
        path: cfg.conn_req_path.clone(),
        username: cfg.conn_req_username.clone(),
        password: cfg.conn_req_password.clone(),
    }));
    let stop_flag = Arc::new(AtomicBool::new(false));
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    install_signal_handlers();

    let status_snapshot = Arc::new(Mutex::new(String::new()));
    let mut active_rt = if cfg.channel_ready && !cfg.tr069_ifname.is_empty() {
        InterfaceRuntime::inspect(&cfg.tr069_ifname)
    } else {
        InterfaceRuntime::default()
    };
    update_status_snapshot(&status_snapshot, &cfg, &active_rt, &model);
    let _sock_thread = start_control_socket(
        sock_path,
        Arc::clone(&manual_trigger),
        Arc::clone(&stop_flag),
        Arc::clone(&status_snapshot),
    );

    let mut conn_srv: Option<ConnectionRequestServer> = if cfg.channel_ready && !cfg.tr069_ifname.is_empty() {
        maybe_start_conn_req(&cfg, &active_rt, &conn_creds, &conn_req_trigger, &audit)
    } else {
        None
    };

    // Events the next Inform carries beside the ones queued in the model.
    let mut owed_events: Vec<&'static str> = vec!["1 BOOT"];
    let mut retry = RetryState::default();
    let mut reboot_until: Option<Instant> = None;
    // What the last accepted Inform reported about the interface.
    let mut reported_endpoints: Option<RuntimeEndpoints> = None;
    // Set once the state directory refused a lock; sessions then run without one.
    let mut lock_failure_logged = false;
    let daemon_started = Instant::now();
    let mut last_inform = Instant::now();
    let mut last_poll_check = Instant::now();
    let mut last_cfg_mtime = file_mtime(config_path);
    let mut last_omci_mtime = if base_cfg.omci_sync && base_cfg.channel_ready {
        file_mtime(Path::new(&base_cfg.omci_snapshot_path))
    } else {
        None
    };
    let mut last_applied_omci = if base_cfg.omci_sync && base_cfg.channel_ready {
        parse_omci_export_file(Path::new(&base_cfg.omci_snapshot_path))
            .ok()
            .map(|omci| OmciSyncDigest::from_export(&omci))
    } else {
        None
    };
    let model_json_path = Path::new(&cfg.state_dir).join("model.json");
    let pending_json_path = Path::new(&cfg.state_dir).join("pending_events.json");
    let mut last_model_mtime = file_mtime(&model_json_path);
    let mut last_pending_mtime = file_mtime(&pending_json_path);

    while !stop_flag.load(Ordering::Relaxed) && !SIGNAL_STOP.load(Ordering::Relaxed) {
        if last_poll_check.elapsed() >= Duration::from_secs(5) {
            last_poll_check = Instant::now();
            let mut state_changed = false;

            if base_cfg.omci_sync {
                let omci_path = Path::new(&base_cfg.omci_snapshot_path);
                let cur_omci_mtime = file_mtime(omci_path);
                if cur_omci_mtime.is_none() {
                    // Keep the existing interface up across temporary PON flaps; only watch
                    // for a fresh snapshot to arrive later.
                    last_omci_mtime = None;
                } else if cur_omci_mtime != last_omci_mtime {
                    last_omci_mtime = cur_omci_mtime;
                    if let Ok(omci) = parse_omci_export_file(omci_path) {
                        let digest = OmciSyncDigest::from_export(&omci);
                        let changed = last_applied_omci.as_ref() != Some(&digest);
                        if changed && digest.can_establish_channel(&base_cfg) {
                            if reload_from_omci_snapshot(&audit) {
                                last_applied_omci = Some(digest);
                                if let Ok(_lock) =
                                    StateLock::acquire(Path::new(&base_cfg.state_dir), STATE_LOCK_WAIT)
                                {
                                    let _ = apply_overlay_from_config(config_path);
                                }
                            }
                        }
                    }
                }
            }

            let cur_cfg_mtime = file_mtime(config_path);
            if cur_cfg_mtime != last_cfg_mtime {
                last_cfg_mtime = cur_cfg_mtime;
                if let Ok((fresh_base, fresh_model)) = load_raw_cfg_and_model(config_path) {
                    let fresh_cfg = effective_cfg(&fresh_base, &fresh_model);
                    let conn_changed = fresh_cfg.conn_req_enable != cfg.conn_req_enable
                        || fresh_cfg.conn_req_port != cfg.conn_req_port
                        || fresh_cfg.conn_req_path != cfg.conn_req_path
                        || fresh_cfg.tr069_ifname != cfg.tr069_ifname
                        || fresh_cfg.channel_ready != cfg.channel_ready;
                    base_cfg = fresh_base;
                    cfg = fresh_cfg;
                    model = fresh_model;
                    {
                        let mut g = conn_creds.lock().expect("conn_creds mutex poisoned");
                        g.path = cfg.conn_req_path.clone();
                        g.username = cfg.conn_req_username.clone();
                        g.password = cfg.conn_req_password.clone();
                    }
                    if conn_changed {
                        if let Some(old) = conn_srv.take() {
                            old.stop();
                        }
                        active_rt = if cfg.channel_ready && !cfg.tr069_ifname.is_empty() {
                            InterfaceRuntime::inspect(&cfg.tr069_ifname)
                        } else {
                            InterfaceRuntime::default()
                        };
                        conn_srv = if cfg.channel_ready && !cfg.tr069_ifname.is_empty() {
                            maybe_start_conn_req(&cfg, &active_rt, &conn_creds, &conn_req_trigger, &audit)
                        } else {
                            None
                        };
                    }
                    retry.hasten();
                    state_changed = true;
                }
            } else {
                let cur_model_mtime = file_mtime(&model_json_path);
                let cur_pending_mtime = file_mtime(&pending_json_path);
                if cur_model_mtime != last_model_mtime || cur_pending_mtime != last_pending_mtime {
                    if let Ok(fresh_model) = VirtualModel::load_or_init(&base_cfg) {
                        model = fresh_model;
                        apply_effects_to_config(&mut cfg, &model.current_management_effects(), Some(&conn_creds));
                        state_changed = true;
                    }
                }
                last_model_mtime = cur_model_mtime;
                last_pending_mtime = cur_pending_mtime;
            }

            if cfg.channel_ready && !cfg.tr069_ifname.is_empty() {
                let fresh_rt = InterfaceRuntime::inspect(&cfg.tr069_ifname);
                if fresh_rt != active_rt {
                    let gained_addr = (!fresh_rt.ipv4_addrs.is_empty() && active_rt.ipv4_addrs.is_empty())
                        || (!fresh_rt.ipv6_addrs.is_empty() && active_rt.ipv6_addrs.is_empty());
                    active_rt = fresh_rt;
                    if let Some(old) = conn_srv.take() {
                        old.stop();
                    }
                    conn_srv = maybe_start_conn_req(&cfg, &active_rt, &conn_creds, &conn_req_trigger, &audit);
                    if gained_addr {
                        retry.hasten();
                    }
                    state_changed = true;
                }
                owe_value_change(
                    &mut owed_events,
                    reported_endpoints.as_ref(),
                    &RuntimeEndpoints::of(&cfg, &active_rt),
                );
            }

            if state_changed {
                update_status_snapshot(&status_snapshot, &cfg, &active_rt, &model);
            }
        }

        let manual = manual_trigger.swap(false, Ordering::SeqCst);
        let conn_req = conn_req_trigger.swap(false, Ordering::SeqCst);
        if !cfg.channel_ready || cfg.tr069_ifname.is_empty() {
            if manual {
                audit.record(
                    "WARN",
                    "cwmp",
                    "Isolated TR-069 channel is not ready (waiting for management VLAN/OMCI); Inform skipped",
                );
            }
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        if conn_req {
            owe_event(&mut owed_events, "6 CONNECTION REQUEST");
        }
        if cfg.periodic_inform_enable
            && last_inform.elapsed() >= Duration::from_secs(cfg.periodic_inform_interval)
        {
            owe_event(&mut owed_events, "2 PERIODIC");
        }
        let now = Instant::now();
        let dad_hold = !active_rt.ipv6_tentative.is_empty()
            && daemon_started.elapsed() < Duration::from_secs(DAD_HOLD_SECS);
        let rebooting = reboot_until.is_some_and(|t| now < t);
        let undelivered = !owed_events.is_empty()
            || !model.pending.events.is_empty()
            || !model.pending.transfers.is_empty();
        let scheduled = match retry.at {
            // After a failed session only its retry timer starts the next one.
            Some(t) => now >= t,
            None => undelivered && !dad_hold && !rebooting,
        };

        // A manual trigger sends what is owed, or "2 PERIODIC" when nothing is.
        if manual || conn_req || scheduled {
            // The lock covers the reload, the session and its writes. While a command holds
            // it the session waits for a later tick.
            let _state_lock = match StateLock::try_acquire(Path::new(&base_cfg.state_dir)) {
                Ok(Some(lock)) => Some(lock),
                Ok(None) => {
                    if manual {
                        manual_trigger.store(true, Ordering::SeqCst);
                    }
                    if conn_req {
                        conn_req_trigger.store(true, Ordering::SeqCst);
                    }
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                Err(e) => {
                    if !lock_failure_logged {
                        lock_failure_logged = true;
                        audit.record(
                            "WARN",
                            "model",
                            &format!(
                                "Cannot lock {}: {e}; sessions run unlocked",
                                base_cfg.state_dir
                            ),
                        );
                    }
                    None
                }
            };
            if let Ok(fresh_model) = VirtualModel::load_or_init(&base_cfg) {
                model = fresh_model;
                apply_effects_to_config(&mut cfg, &model.current_management_effects(), Some(&conn_creds));
            }
            let fresh_rt = InterfaceRuntime::inspect(&cfg.tr069_ifname);
            if fresh_rt != active_rt {
                active_rt = fresh_rt;
                if let Some(old) = conn_srv.take() {
                    old.stop();
                }
                conn_srv = maybe_start_conn_req(&cfg, &active_rt, &conn_creds, &conn_req_trigger, &audit);
            }
            // What the Inform of this session reports.
            let endpoints = RuntimeEndpoints::of(&cfg, &active_rt);
            owe_value_change(&mut owed_events, reported_endpoints.as_ref(), &endpoints);
            // The DNS servers are read per session. `active_rt` holds addresses only, so the
            // refresh every 5 s compares addresses and starts no subprocess.
            let session_rt = active_rt.with_dns_servers();
            match run_cwmp_session(
                &mut cfg,
                &mut model,
                &session_rt,
                &owed_events,
                retry.count,
                &audit,
                Some(&conn_creds),
            ) {
                Ok(summary) => {
                    owed_events.clear();
                    retry = RetryState::default();
                    reboot_until = None;
                    last_inform = Instant::now();
                    reported_endpoints = Some(endpoints);
                    audit.record(
                        "INFO",
                        "cwmp",
                        &format!(
                            "Session finished rpcs={} virtual_reboot={}",
                            summary.rpcs_handled, summary.virtual_reboot_requested
                        ),
                    );
                    if summary.virtual_reboot_requested {
                        reboot_until =
                            Some(Instant::now() + Duration::from_secs(VIRTUAL_REBOOT_SECS));
                        audit.record(
                            "INFO",
                            "cwmp",
                            &format!("Virtual reboot: boot Inform in {VIRTUAL_REBOOT_SECS} s"),
                        );
                    }
                }
                Err(e) => {
                    if e.inform_accepted {
                        owed_events.clear();
                        last_inform = Instant::now();
                        reported_endpoints = Some(endpoints);
                    } else {
                        // A connection request event is not delivered again.
                        owed_events.retain(|ev| *ev != "6 CONNECTION REQUEST");
                    }
                    let owes_retry = e.inform_accepted
                        || !owed_events.is_empty()
                        || !model.pending.events.is_empty()
                        || !model.pending.transfers.is_empty();
                    if owes_retry || retry.at.is_some() {
                        let wait = retry.fail();
                        audit.record(
                            "WARN",
                            "cwmp",
                            &format!(
                                "Session error: {e}; retry {} in {} s",
                                retry.count,
                                wait.as_secs()
                            ),
                        );
                    } else {
                        // A trigger with nothing to deliver is not retried.
                        audit.record("WARN", "cwmp", &format!("Session error: {e}"));
                    }
                }
            }
            last_model_mtime = file_mtime(&model_json_path);
            last_pending_mtime = file_mtime(&pending_json_path);
            update_status_snapshot(&status_snapshot, &cfg, &active_rt, &model);
        }

        std::thread::sleep(Duration::from_millis(250));
    }
    stop_flag.store(true, Ordering::SeqCst);

    if let Some(old) = conn_srv.take() {
        old.stop();
    }
    let _ = fs::remove_file(sock_path);
    0
}

fn maybe_start_conn_req(
    cfg: &FakeConfig,
    rt: &InterfaceRuntime,
    creds: &Arc<Mutex<ConnReqCreds>>,
    trigger: &Arc<AtomicBool>,
    audit: &AuditLogger,
) -> Option<ConnectionRequestServer> {
    if !cfg.conn_req_enable {
        return None;
    }
    let addrs = rt.conn_req_bind_addrs(cfg.conn_req_port);
    if addrs.is_empty() {
        return None;
    }
    match ConnectionRequestServer::start(&addrs, Arc::clone(creds), Arc::clone(trigger), audit.clone()) {
        Ok(srv) => {
            audit.record(
                "INFO",
                "conn_req",
                &format!("Listening for ConnectionRequest on {:?}", srv.bound_addrs),
            );
            Some(srv)
        }
        Err(e) => {
            audit.record("WARN", "conn_req", &format!("Failed to bind ConnectionRequest: {e}"));
            None
        }
    }
}

fn update_status_snapshot(
    dst: &Arc<Mutex<String>>,
    cfg: &FakeConfig,
    rt: &InterfaceRuntime,
    model: &VirtualModel,
) {
    let ipv4_addrs: Vec<String> = rt.ipv4_addrs.iter().map(ToString::to_string).collect();
    let ipv6_addrs: Vec<String> = rt.ipv6_addrs.iter().map(ToString::to_string).collect();
    let s = json!({
        "acs_url": cfg.acs_url,
        "channel_ready": cfg.channel_ready,
        "ifname": rt.ifname,
        "ipv4_addrs": ipv4_addrs,
        "ipv6_addrs": ipv6_addrs,
        "periodic_inform_interval": cfg.periodic_inform_interval,
        "running": true,
        "software_version": model
            .get_value("InternetGatewayDevice.DeviceInfo.SoftwareVersion")
            .unwrap_or(""),
        "virtual_boot_epoch": model.pending.virtual_boot_epoch,
    })
    .to_string();
    *dst.lock().expect("status poisoned") = s;
}

fn start_control_socket(
    sock_path: &Path,
    trigger_inform: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    status_snapshot: Arc<Mutex<String>>,
) -> Option<std::thread::JoinHandle<()>> {
    if let Some(parent) = sock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path).ok()?;
    let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
    let _ = listener.set_nonblocking(true);
    Some(std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) && !SIGNAL_STOP.load(Ordering::Relaxed) {
            if !wait_readable(&listener, ACCEPT_POLL) {
                continue;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let mut reader = BufReader::new(&stream);
                    if reader.read_line(&mut line).is_ok() {
                        match line.trim() {
                            "TRIGGER_INFORM" => {
                                trigger_inform.store(true, Ordering::SeqCst);
                                let _ = writeln!(stream, "{{\"ok\":true,\"triggered\":true}}");
                            }
                            "STATUS" => {
                                let snap = status_snapshot.lock().expect("status poisoned").clone();
                                let _ = writeln!(stream, "{snap}");
                            }
                            _ => {
                                let _ = writeln!(stream, "{{\"error\":\"unknown command\"}}");
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                // A shortage of descriptors or memory passes. The socket outlives it.
                Err(_) => std::thread::sleep(ACCEPT_POLL),
            }
        }
    }))
}
