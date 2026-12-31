//! Messages with types, and channels.
mod common;

use std::time::Duration;

use common::*;
use r3l1nk_client::error::{Error, FragmentationError, SerializationError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::{Fate, MockNetwork};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Drive {
    left: f32,
    right: f32,
}

impl Message for Drive {
    const CHANNEL: Channel = 1;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Telemetry {
    Battery(u8),
    Scan { angles: Vec<u16>, label: String },
}

impl Message for Telemetry {
    const CHANNEL: Channel = 2;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Stop;

impl Message for Stop {
    const CHANNEL: Channel = 255;
    const PRIORITY: Priority = Priority::High;
}

/// What a robot with a newer program could send as [`Drive`].
#[derive(Serialize, Deserialize)]
struct NewDrive(f32, f32, u8);

impl Message for NewDrive {
    const CHANNEL: Channel = 1;
}

const DRIVE: Drive = Drive {
    left: 0.5,
    right: -1.0,
};

fn scan(len: u16) -> Telemetry {
    Telemetry::Scan {
        angles: (0..len).collect(),
        label: "front".into(),
    }
}

const WRONG_CHANNEL: Error = Error::Serialization(SerializationError::WrongChannel);
const INVALID: Error = Error::Serialization(SerializationError::DeserializeFailed);

fn pair() -> (Node, Node) {
    let net = MockNetwork::new();
    (join(&net, 1, quiet()), join(&net, 2, quiet()))
}

/// Receive something that has arrived already.
async fn now<M: Message>(node: &Node) -> Result<Received<M>> {
    let received = timeout(Duration::from_secs(1), node.receive_typed()).await;
    received.expect("nothing there")
}

#[tokio::test]
async fn types_are_received_where_they_are_wanted() {
    let (a, b) = pair();
    let id = a.send_typed(addr(2), &DRIVE).await.unwrap();
    a.broadcast_typed(&scan(1000)).await.unwrap();
    a.send_typed(addr(2), &Telemetry::Battery(80))
        .await
        .unwrap();
    a.send(addr(2), b"untyped").await.unwrap();
    a.broadcast_typed(&Stop).await.unwrap();
    pump(&b, 0).await;

    // In another order than they were sent, but in order within a channel
    assert_eq!(now::<Telemetry>(&b).await.unwrap().value, scan(1000));
    let battery = now::<Telemetry>(&b).await.unwrap();
    assert_eq!(battery.value, Telemetry::Battery(80));
    let drive = now::<Drive>(&b).await.unwrap();
    assert_eq!((drive.source, drive.id, drive.value), (addr(1), id, DRIVE));
    assert!(drive.rssi.is_some());

    let stop = b.try_receive().unwrap();
    assert_eq!((stop.channel, stop.priority), (255, Priority::High));
    let untyped = b.try_receive().unwrap();
    assert_eq!(
        (untyped.channel, &untyped.payload[..]),
        (0, &b"untyped"[..])
    );
    assert!(b.try_receive().is_none());
}

#[tokio::test]
async fn one_receiver_can_handle_all_types() {
    let (a, b) = pair();
    a.send_typed(addr(2), &DRIVE).await.unwrap();
    a.send(addr(2), b"untyped").await.unwrap();
    pump(&b, 0).await;
    let msg = b.receive().await.unwrap();
    assert_eq!(msg.decode::<Telemetry>(), Err(WRONG_CHANNEL));
    assert_eq!(msg.decode::<Drive>(), Ok(DRIVE));
    let msg = b.receive().await.unwrap();
    assert_eq!(msg.decode::<Drive>(), Err(WRONG_CHANNEL));
}

#[tokio::test]
async fn invalid_messages_are_errors_and_do_not_block_others() {
    let (a, b) = pair();
    let channel = SendOptions::new().channel(Drive::CHANNEL);
    a.send_with(addr(2), b"short", channel).await.unwrap();
    a.send_with(addr(2), b"", channel).await.unwrap();
    // All of `Drive` and more
    a.send_typed(addr(2), &NewDrive(1.0, 2.0, 3)).await.unwrap();
    a.send_typed(addr(2), &DRIVE).await.unwrap();
    pump(&b, 0).await;
    for _ in 0..3 {
        assert_eq!(now::<Drive>(&b).await, Err(INVALID));
    }
    assert_eq!(now::<Drive>(&b).await.unwrap().value, DRIVE);
}

#[tokio::test]
async fn channels_work_with_every_size() {
    let (a, b) = pair();
    let max = a.max_message_size();
    let options = SendOptions::new().channel(7).priority(Priority::High);
    for len in [0, 1, 218, 219, 220, 439, 440, max - 1] {
        a.send_with(addr(2), &pattern(len), options).await.unwrap();
        pump(&b, 0).await;
        let msg = b.try_receive().unwrap();
        assert_eq!((msg.channel, msg.priority), (7, Priority::High));
        assert_eq!(msg.payload, pattern(len), "length {len}");
    }
    let too_large = a.send_with(addr(2), &pattern(max), options).await;
    let expected = Error::Fragmentation(FragmentationError::MessageTooLarge);
    assert_eq!(too_large, Err(expected));
}

#[tokio::test]
async fn tasks_can_wait_for_different_types() {
    let (a, b) = pair();
    let send = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        a.send_typed(addr(2), &Stop).await.unwrap();
        a.send_typed(addr(2), &Telemetry::Battery(1)).await.unwrap();
        a.send_typed(addr(2), &DRIVE).await.unwrap();
        pump(&b, 0).await;
    };
    let all = async {
        let (drive, telemetry, stop, ()) = tokio::join!(
            b.receive_typed::<Drive>(),
            b.receive_typed::<Telemetry>(),
            b.receive_typed::<Stop>(),
            send
        );
        assert_eq!(drive.unwrap().value, DRIVE);
        assert_eq!(telemetry.unwrap().value, Telemetry::Battery(1));
        assert_eq!(stop.unwrap().value, Stop);
    };
    timeout(Duration::from_secs(5), all)
        .await
        .expect("not woken");
}

#[tokio::test]
async fn reliable_and_encrypted_types_survive_a_lossy_network() {
    let net = MockNetwork::new();
    let config = || {
        quiet()
            .heartbeat(HeartbeatConfig::fast())
            .reliable(ReliableConfig {
                ack_timeout_ms: 5,
                max_attempts: 20,
            })
    };
    let a = secure_with(&net, 1, config(), security(1));
    let b = secure_with(&net, 2, config(), security(2));
    let test = async {
        while a.next_event().await != PeerEvent::Authenticated(addr(2)) {}
        // Regular losses can hit the same fragment again in every attempt
        let mut n = 0u32;
        net.set_filter(move |_| {
            n += 1;
            if n % 5 == 0 {
                Fate::Drop
            } else {
                Fate::Deliver
            }
        });
        let send = async {
            for i in 0..40 {
                a.send_reliable_typed(addr(2), &scan(i * 20)).await.unwrap();
                a.send_reliable_typed(addr(2), &Stop).await.unwrap();
            }
        };
        let scans = async {
            for i in 0..40 {
                let received = b.receive_typed::<Telemetry>().await.unwrap();
                assert_eq!(received.value, scan(i * 20));
            }
        };
        let stops = async {
            for _ in 0..40 {
                b.receive_typed::<Stop>().await.unwrap();
            }
        };
        tokio::join!(send, scans, stops);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(b.try_receive().is_none(), "duplicate");
    };
    tokio::select! {
        result = timeout(Duration::from_secs(30), test) => result.expect("timed out"),
        _ = a.run() => unreachable!(),
        _ = b.run() => unreachable!(),
    }
}
