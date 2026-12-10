// SPDX-License-Identifier: GPL-2.0-only

//! IEEE 802.3ah and CTC extension OAM state machines.

mod config;
mod control;
mod ctc;
mod frame;
mod ieee;

use std::fs;
use std::io;
use std::path::Path;

use crate::runtime::{epon_registration_mac, parent_xpon_attribute};
use crate::transport::{line_is_down, PacketSocket, PACKET_OUTGOING};

use self::control::{start_server, StatusHub};
use self::ctc::CtcSession;
use self::frame::{
    build, OamPdu, CODE_EVENT_NOTIFICATION, CODE_INFORMATION, CODE_LOOPBACK_CONTROL,
    CODE_ORGANIZATION_SPECIFIC, CODE_VARIABLE_REQUEST, FLAGS_STABLE,
};
use self::ieee::IeeeSession;

const RECEIVE_BUFFER_LEN: usize = 2048;

pub use self::config::OamConfig;

pub fn run_agent(interface: &str, config: OamConfig, control_socket: &Path) -> io::Result<()> {
    let mut source_mac = epon_registration_mac(interface)?;
    let socket = PacketSocket::open(interface)?;
    let service_ready = parent_xpon_attribute(interface, "service_ready")?;
    publish_service_ready(service_ready.as_deref(), false);
    let mut published_service_ready = false;
    let mut ieee = IeeeSession::new();
    let mut ctc = CtcSession::new();
    let status = StatusHub::new(
        interface,
        &config.operator,
        !config.loid.is_empty(),
        ctc.snapshot(),
    );
    let _control_server = start_server(control_socket, status.clone())?;
    let mut receive_buffer = [0u8; RECEIVE_BUFFER_LEN];

    println!(
        "OAM agent started: interface={} operator={} control_socket={}",
        interface,
        config.operator,
        control_socket.display()
    );

    loop {
        let received = match socket.receive(&mut receive_buffer) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if line_is_down(&error) && socket.interface_present() => {
                source_mac = current_source_mac(interface, source_mac);
                status.record_event("line", "PON control netdev is down".to_owned());
                continue;
            }
            Err(error) => return Err(error),
        };
        if received.packet_type == PACKET_OUTGOING {
            continue;
        }

        let pdu = match OamPdu::parse(received.bytes) {
            Ok(pdu) => pdu,
            Err(error) => {
                status.record_parse_error(error);
                continue;
            }
        };
        status.record_rx(pdu.code);

        // Refresh the active registration MAC dynamically so MAC clones applied
        // after startup (e.g. by netifd at START=20) take effect immediately.
        let active_mac = current_source_mac(interface, source_mac);
        if active_mac != source_mac {
            source_mac = active_mac;
            status.record_event("line", "OAM source MAC updated".to_owned());
        }

        let response = match pdu.code {
            CODE_INFORMATION => {
                match ieee.handle_information(pdu.payload, source_mac, &config, &mut ctc) {
                    Ok(payload) => {
                        status.record_ieee_operational();
                        Some(build(source_mac, FLAGS_STABLE, CODE_INFORMATION, &payload))
                    }
                    Err(error) => {
                        status.record_parse_error(error);
                        None
                    }
                }
            }
            CODE_EVENT_NOTIFICATION => {
                ieee.event_rx += 1;
                status.record_event("link-event", "OAM event notification received".to_owned());
                None
            }
            CODE_ORGANIZATION_SPECIFIC if config.ctc_enabled() => {
                match ctc.handle_organization_pdu(pdu.payload, &config, source_mac) {
                    Ok(outcome) => {
                        for event in outcome.events {
                            status.record_event("ctc", event);
                        }
                        outcome.response.map(|payload| {
                            build(
                                source_mac,
                                FLAGS_STABLE,
                                CODE_ORGANIZATION_SPECIFIC,
                                &payload,
                            )
                        })
                    }
                    Err(error) => {
                        status.record_parse_error(error);
                        None
                    }
                }
            }
            CODE_VARIABLE_REQUEST => {
                status.record_event(
                    "unsupported",
                    "IEEE Variable Request received while capability is disabled".to_owned(),
                );
                None
            }
            CODE_LOOPBACK_CONTROL => {
                status.record_event(
                    "unsupported",
                    "IEEE remote loopback request received while capability is disabled".to_owned(),
                );
                None
            }
            code => {
                status.record_event("unsupported", format!("OAM code 0x{code:02x} ignored"));
                None
            }
        };
        let ctc_snapshot = ctc.snapshot();
        let current_service_ready = ctc_snapshot.authentication == "accepted";
        if current_service_ready != published_service_ready {
            publish_service_ready(service_ready.as_deref(), current_service_ready);
            published_service_ready = current_service_ready;
        }
        status.update_ctc(ctc_snapshot);

        if let Some(response) = response {
            if let Err(error) = socket.send(&response) {
                if line_is_down(&error) {
                    status.record_event("line", "PON control netdev is down".to_owned());
                    continue;
                }
                return Err(error);
            }
            status.record_tx();
        }
    }
}

fn current_source_mac(interface: &str, fallback: [u8; 6]) -> [u8; 6] {
    select_source_mac(epon_registration_mac(interface), fallback)
}

fn select_source_mac(read: io::Result<[u8; 6]>, fallback: [u8; 6]) -> [u8; 6] {
    match read {
        Ok(mac) if mac != [0; 6] => mac,
        _ => fallback,
    }
}

fn publish_service_ready(path: Option<&Path>, ready: bool) {
    let Some(path) = path else {
        return;
    };
    if let Err(error) = fs::write(path, if ready { "1\n" } else { "0\n" }) {
        println!("PON service LED state update failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_source_mac_updates_and_falls_back_safely() {
        let initial = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let cloned = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

        assert_eq!(select_source_mac(Ok(cloned), initial), cloned);
        assert_eq!(select_source_mac(Ok([0; 6]), initial), initial);
        assert_eq!(
            select_source_mac(Err(io::Error::from(io::ErrorKind::NotFound)), initial),
            initial
        );
    }
}
