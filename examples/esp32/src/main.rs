//! Robots that find and authenticate each other over ESP-NOW, and say hello.

use std::error::Error;
use std::thread;

use embassy_futures::select::select3;
use embassy_time::{Duration, Timer};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::hal::task::block_on;
use esp_idf_svc::log::EspLogger;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys;
use esp_idf_svc::wifi::EspWifi;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::espnow::{self, EspNowTransport};

/// All robots must use the same one.
const WIFI_CHANNEL: u8 = 1;

/// Post-quantum signatures need a lot of stack: a handshake used 65 KB in an ESP32 emulator.
const STACK_SIZE: usize = 88 * 1024;

// Created by issue-certificate.sh. Anyone who can read the flash can copy the key: for
// real robots, enable flash encryption and secure boot.
const CA_CERTIFICATE: &[u8] = include_bytes!("../certs/ca.crt.der");
const CERTIFICATE: &[u8] = include_bytes!("../certs/robot/robot.crt.der");
const PRIVATE_KEY: &[u8] = include_bytes!("../certs/robot/robot.key.der");

fn main() {
    sys::link_patches();
    EspLogger::initialize_default();
    set_clock_if_unset();

    let robot = thread::Builder::new().stack_size(STACK_SIZE).spawn(|| {
        if let Err(e) = run() {
            log::error!("Failed to start: {e}");
        }
    });
    robot.expect("not enough memory").join().expect("panicked");
}

fn run() -> Result<(), Box<dyn Error>> {
    let wifi = EspWifi::new(
        Peripherals::take()?.modem,
        EspSystemEventLoop::take()?,
        Some(EspDefaultNvsPartition::take()?),
    )?;
    let transport = EspNowTransport::new(wifi, WIFI_CHANNEL)?;

    let security = SecurityConfig::new(
        NodeIdentity::from_der(CERTIFICATE, PRIVATE_KEY)?,
        TrustAnchor::from_der(CA_CERTIFICATE)?,
        espnow::fill_random,
        espnow::unix_time,
    );
    let node = MeshNode::new(transport, MeshNodeConfig::with_name("my-robot"), security)?;
    log::info!("I am {:02x?}", node.local_address().as_bytes());

    // `node.run()` does the work in the background, and never returns unless stopped
    block_on(select3(node.run(), say_hello(&node), listen(&node)));
    Ok(())
}

async fn say_hello(node: &MeshNode<EspNowTransport>) {
    for i in 0.. {
        Timer::after(Duration::from_secs(2)).await;
        let peers = node.active_peers().await.len();
        // Reaches all peers that are authenticated by now
        match node.broadcast(format!("hello #{i}").as_bytes()).await {
            Ok(_) => log::info!("Said hello #{i} to {peers} robots"),
            Err(e) => log::warn!("Failed to send: {e}"),
        }
    }
}

async fn listen(node: &MeshNode<EspNowTransport>) {
    while let Ok(message) = node.receive().await {
        let text = String::from_utf8_lossy(&message.payload);
        let rssi = message.rssi.unwrap_or_default();
        log::info!(
            "{:02x?} says: {text} ({rssi} dBm)",
            message.source.as_bytes()
        );
    }
}

/// Certificates can only be checked if the time is known, but an ESP32 forgets it without power.
///
/// This falls back to the time of the build, so that the example works without further
/// hardware. The robot then doesn't notice certificates that expired since the build. Real
/// robots should set the clock from a battery-backed real-time clock, GPS or SNTP.
fn set_clock_if_unset() {
    if espnow::unix_time().is_none() {
        log::warn!("Clock not set, using the build time");
        let build_time = env!("BUILD_TIME").parse().expect("set by build.rs");
        let now = sys::timeval {
            tv_sec: build_time,
            tv_usec: 0,
        };
        // SAFETY: `now` is valid, and the time zone may be null
        unsafe { sys::settimeofday(&now, core::ptr::null()) };
    }
}
