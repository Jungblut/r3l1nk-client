//! ESP-NOW transport for ESP32 chips, based on ESP-IDF.
//!
//! See `examples/esp32` for a complete program.

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, with_timeout};
use esp_idf_svc::espnow::{BROADCAST, EspNow, PeerInfo, SendStatus};
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{ClientConfiguration, Configuration, EspWifi, WifiDeviceId};

use super::{PeerAddress, ReceivedData, Transport, TransportCapabilities};
use crate::error::{Error, Result, TransportError};

/// Largest packet of ESP-NOW version 1, which all chips support.
const MTU: usize = 250;
/// ESP-NOW allows 20 peers, one of which is the broadcast address.
const MAX_PEERS: usize = 19;
/// Received packets waiting to be processed; more are lost.
const RX_CAPACITY: usize = 32;
/// Longest time to wait for the radio to report whether a packet was sent.
const SEND_TIMEOUT: Duration = Duration::from_millis(500);

// Statics, because ESP-NOW calls us from the Wi-Fi task. `EspNow::take` ensures
// that there is only one transport at a time.
static RECEIVED: Channel<CriticalSectionRawMutex, ReceivedData, RX_CAPACITY> = Channel::new();
static SENT: Signal<CriticalSectionRawMutex, bool> = Signal::new();

/// Sends and receives packets with ESP-NOW.
///
/// Delivery of unicast packets is confirmed by the receiving radio, so sending to
/// a peer that is out of range is an error.
pub struct EspNowTransport {
    esp_now: EspNow<'static>,
    address: [u8; 6],
    /// Only one packet can be on its way, to know which one a confirmation is for.
    sending: Mutex<CriticalSectionRawMutex, ()>,
    /// Keeps Wi-Fi running.
    _wifi: BlockingMutex<CriticalSectionRawMutex, EspWifi<'static>>,
}

impl EspNowTransport {
    /// Start Wi-Fi in station mode, without connecting to a network, and ESP-NOW.
    ///
    /// All robots must use the same Wi-Fi `channel`.
    pub fn new(mut wifi: EspWifi<'static>, channel: u8) -> Result<Self> {
        let configuration = Configuration::Client(ClientConfiguration::default());
        wifi.set_configuration(&configuration).map_err(error)?;
        wifi.start().map_err(error)?;
        // SAFETY: Wi-Fi is initialized and started
        sys::esp!(unsafe {
            sys::esp_wifi_set_channel(channel, sys::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE)
        })
        .map_err(error)?;
        let address = wifi.get_mac(WifiDeviceId::Sta).map_err(error)?;

        let esp_now = EspNow::take().map_err(error)?;
        RECEIVED.clear();
        // Not `EspNow::register_recv_cb`, which doesn't tell the signal strength.
        // SAFETY: ESP-NOW is initialized, and the callback only uses statics. Dropping
        // `esp_now` unregisters it.
        sys::esp!(unsafe { sys::esp_now_register_recv_cb(Some(on_receive)) }).map_err(error)?;
        esp_now
            .register_send_cb(|_, status| SENT.signal(matches!(status, SendStatus::SUCCESS)))
            .map_err(error)?;
        esp_now.add_peer(peer_info(BROADCAST)).map_err(error)?;

        Ok(Self {
            esp_now,
            address,
            sending: Mutex::new(()),
            _wifi: BlockingMutex::new(wifi),
        })
    }

    async fn transmit(&self, destination: [u8; 6], data: &[u8]) -> Result<()> {
        let _guard = self.sending.lock().await;
        SENT.reset();
        self.esp_now.send(destination, data).map_err(error)?;
        match with_timeout(SEND_TIMEOUT, SENT.wait()).await {
            Ok(true) => Ok(()),
            _ => Err(TransportError::SendFailed.into()),
        }
    }
}

/// Called by the Wi-Fi task for every received packet.
unsafe extern "C" fn on_receive(
    info: *const sys::esp_now_recv_info_t,
    data: *const u8,
    len: core::ffi::c_int,
) {
    // SAFETY: ESP-IDF passes valid pointers, which we don't keep. Addresses have 6 bytes.
    let (source, rssi, data) = unsafe {
        let Some(info) = info.as_ref() else { return };
        if info.src_addr.is_null() || data.is_null() {
            return;
        }
        (
            core::slice::from_raw_parts(info.src_addr.cast_const(), 6),
            info.rx_ctrl.as_ref().map(|control| control.rssi() as i8),
            core::slice::from_raw_parts(data, usize::try_from(len).unwrap_or(0)),
        )
    };
    // Longer packets can't be ours
    if let Some(source) = PeerAddress::new(source)
        && data.len() <= MTU
    {
        let _ = RECEIVED.try_send(ReceivedData {
            source,
            payload: data.to_vec(),
            rssi,
        });
    }
}

fn error(e: sys::EspError) -> Error {
    TransportError::Other(e.code()).into()
}

fn peer_info(address: [u8; 6]) -> PeerInfo {
    PeerInfo {
        peer_addr: address,
        channel: 0, // The current one
        ifidx: sys::wifi_interface_t_WIFI_IF_STA,
        encrypt: false, // `MeshNode` does this, for any number of peers
        ..Default::default()
    }
}

fn mac(address: PeerAddress) -> Result<[u8; 6]> {
    address
        .as_bytes()
        .try_into()
        .map_err(|_| TransportError::InvalidAddress.into())
}

impl Transport for EspNowTransport {
    type Error = TransportError;

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            mtu: MTU,
            max_peers: MAX_PEERS,
            supports_broadcast: true,
            supports_ack: true,
        }
    }

    fn local_address(&self) -> PeerAddress {
        PeerAddress::new(&self.address).unwrap_or_default()
    }

    async fn send(&self, destination: PeerAddress, data: &[u8]) -> Result<()> {
        self.transmit(mac(destination)?, data).await
    }

    async fn broadcast(&self, data: &[u8]) -> Result<()> {
        self.transmit(BROADCAST, data).await
    }

    async fn receive(&self) -> Result<ReceivedData> {
        Ok(RECEIVED.receive().await)
    }

    fn try_receive(&self) -> Option<ReceivedData> {
        RECEIVED.try_receive().ok()
    }

    async fn register_peer(&self, address: PeerAddress) -> Result<()> {
        if self.is_peer_registered(address) {
            return Ok(());
        }
        self.esp_now
            .add_peer(peer_info(mac(address)?))
            .map_err(error)
    }

    async fn unregister_peer(&self, address: PeerAddress) -> Result<()> {
        if !self.is_peer_registered(address) {
            return Ok(());
        }
        self.esp_now.del_peer(mac(address)?).map_err(error)
    }

    fn is_peer_registered(&self, address: PeerAddress) -> bool {
        mac(address).is_ok_and(|mac| self.esp_now.peer_exists(mac).unwrap_or(false))
    }
}

/// Fill a buffer from the hardware random number generator, for
/// [`SecurityConfig::fill_random`](crate::security::SecurityConfig::fill_random).
///
/// This is secure while Wi-Fi is running, i.e. once [`EspNowTransport`] exists.
pub fn fill_random(buf: &mut [u8]) {
    // SAFETY: the pointer and length describe a writable buffer
    unsafe { sys::esp_fill_random(buf.as_mut_ptr().cast(), buf.len()) }
}

/// Current Unix time from the system clock, for
/// [`SecurityConfig::unix_time`](crate::security::SecurityConfig::unix_time).
///
/// Returns `None` until the clock has been set, e.g. from a real-time clock or SNTP.
pub fn unix_time() -> Option<u64> {
    /// 2026-01-01. The clock starts at 1970 after power-on.
    const PLAUSIBLE: u64 = 1_767_225_600;
    let mut now = sys::timeval::default();
    // SAFETY: `now` is writable, and the time zone may be null
    unsafe { sys::gettimeofday(&mut now, core::ptr::null_mut()) };
    u64::try_from(now.tv_sec)
        .ok()
        .filter(|seconds| *seconds >= PLAUSIBLE)
}
