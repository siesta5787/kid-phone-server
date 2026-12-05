//! Finding phones on the home network: a phone with Wireless debugging on announces itself over
//! mDNS as `_adb-tls-connect._tcp` (its debugging port), and while its "Pair device" screen is
//! open also as `_adb-tls-pairing._tcp` (the one-off pairing port). Blocking - call from
//! `spawn_blocking`.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};

pub const PAIRING_SERVICE: &str = "_adb-tls-pairing._tcp.local.";
pub const CONNECT_SERVICE: &str = "_adb-tls-connect._tcp.local.";

/// A phone's announcement: its mDNS instance name (e.g. `adb-VHG02632002318-S4s5iX`, the same
/// GUID the phone sends back after pairing) and where to reach it.
#[derive(Debug, Clone)]
pub struct Found {
    pub instance: String,
    pub addr: SocketAddr,
}

/// Waits until a `service_type` announcement whose instance name passes `wanted` shows up, or
/// `timeout` passes, or `cancelled` is set. Returns None in the last two cases.
pub fn wait_for(
    service_type: &str,
    wanted: impl Fn(&str) -> bool,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<Option<Found>, String> {
    let daemon = ServiceDaemon::new().map_err(|e| format!("can't start network discovery: {e}"))?;
    let events = daemon
        .browse(service_type)
        .map_err(|e| format!("can't search the network: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut result = None;
    while result.is_none() && !cancelled.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait = (deadline - now).min(Duration::from_millis(500));
        let Ok(event) = events.recv_timeout(wait) else {
            continue;
        };
        if let ServiceEvent::ServiceResolved(info) = event {
            let instance = info
                .get_fullname()
                .strip_suffix(service_type)
                .unwrap_or(info.get_fullname())
                .trim_end_matches('.')
                .to_string();
            if !wanted(&instance) {
                continue;
            }
            // Phones announce both IPv4 and IPv6; the home network reliably routes IPv4.
            if let Some(ip) = info.get_addresses_v4().into_iter().next() {
                result = Some(Found {
                    instance,
                    addr: SocketAddr::new(IpAddr::V4(ip), info.get_port()),
                });
            }
        }
    }
    let _ = daemon.stop_browse(service_type);
    let _ = daemon.shutdown();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a phone with Wireless debugging on, on the same network:
    /// `KPS_TEST_MDNS=1 cargo test adb::discover -- --nocapture`
    #[test]
    fn finds_a_phone_on_the_network() {
        if std::env::var("KPS_TEST_MDNS").is_err() {
            return;
        }
        let found = wait_for(
            CONNECT_SERVICE,
            |_| true,
            Duration::from_secs(10),
            &AtomicBool::new(false),
        )
        .unwrap()
        .expect("no phone announced _adb-tls-connect._tcp");
        println!("found {} at {}", found.instance, found.addr);
    }
}
