//! The packet format, and packets that a well-behaved node would never send.
mod common;

use common::*;
use r3l1nk_client::message::EnvelopeContent;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::MockTransport;

fn node() -> Node {
    MeshNode::new_insecure(MockTransport::new(addr(1)), quiet())
}

fn data(from: u8) -> Envelope {
    Envelope::complete(addr(from), 0, MessageKind::Data, b"x")
}

/// Process one packet from radio peer 2; returns whether it was delivered.
async fn accepts(node: &Node, bytes: &[u8]) -> bool {
    matches!(
        node.process_received(packet(addr(2), bytes), 0).await,
        Ok(Some(_))
    )
}

#[test]
fn packet_format_is_stable() {
    // Robots with different builds must understand each other. If this fails on
    // purpose, increase `Envelope::VERSION`.
    let mut expected = vec![1, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6];
    let header = expected.clone();
    expected.extend([0xAC, 0x02, 0, 0, 2, b'h', b'i']);
    let complete = Envelope::complete(addr(2), 300, MessageKind::Data, b"hi");
    assert_eq!(complete.to_bytes().unwrap().as_slice(), expected);

    let mut expected = header;
    expected.extend([5, 1, 3, 4, 1, b'z']);
    let fragment = Envelope::fragment(addr(2), 5, 3, 4, b"z");
    assert_eq!(fragment.to_bytes().unwrap().as_slice(), expected);

    let mut expected = expected[..18].to_vec();
    expected.extend([5, 7, 1, 0x34, 1, b'z']);
    assert_eq!(
        urgent(5, 0x34, b"z").to_bytes().unwrap().as_slice(),
        expected
    );
}

/// A fragment of a message with high priority.
fn urgent(id: u32, part: u8, data: &[u8]) -> Envelope {
    let mut envelope = Envelope::ack(addr(2), id, 0);
    envelope.content = EnvelopeContent::Data {
        options: EnvelopeContent::OPTION_HIGH_PRIORITY,
        part,
        data: data.to_vec(),
    };
    envelope
}

fn reliable(id: u32, data: &[u8]) -> Envelope {
    let mut envelope = urgent(id, 0, data);
    if let EnvelopeContent::Data { options, .. } = &mut envelope.content {
        *options = EnvelopeContent::OPTION_RELIABLE;
    }
    envelope
}

#[tokio::test]
async fn unknown_options_are_ignored() {
    let node = node();
    let mut envelope = urgent(1, 0, b"x");
    assert!(accepts(&node, &envelope.to_bytes().unwrap()).await);
    if let EnvelopeContent::Data { options, .. } = &mut envelope.content {
        *options |= 0x80;
    }
    assert!(!accepts(&node, &envelope.to_bytes().unwrap()).await);
}

#[tokio::test]
async fn channel_is_the_first_byte_of_the_message() {
    let node = node();
    let mut envelope = urgent(1, 0, &[9, b'h', b'i']);
    let set = |envelope: &mut Envelope, bits, bytes: &[u8]| {
        if let EnvelopeContent::Data { options, data, .. } = &mut envelope.content {
            (*options, *data) = (bits, bytes.to_vec());
        }
    };
    set(
        &mut envelope,
        EnvelopeContent::OPTION_CHANNEL,
        &[9, b'h', b'i'],
    );
    assert!(accepts(&node, &envelope.to_bytes().unwrap()).await);
    let msg = node.try_receive().unwrap();
    assert_eq!((msg.channel, &msg.payload[..]), (9, &b"hi"[..]));

    // Promises a channel, but is empty
    for reliable in [0, EnvelopeContent::OPTION_RELIABLE] {
        set(
            &mut envelope,
            EnvelopeContent::OPTION_CHANNEL | reliable,
            &[],
        );
        assert!(!accepts(&node, &envelope.to_bytes().unwrap()).await);
    }
}

#[test]
fn largest_envelopes_fit_an_esp_now_packet() {
    let fragment = Envelope::fragment(addr(2), u32::MAX, 15, 16, &[0; 220]);
    assert_eq!(fragment.to_bytes().unwrap().len(), 248);
    let complete = Envelope::complete(addr(2), u32::MAX, MessageKind::Data, &[0; 220]);
    assert!(complete.to_bytes().unwrap().len() <= 250);
    let urgent = urgent(u32::MAX, 0xFF, &[0; 220]);
    assert_eq!(urgent.to_bytes().unwrap().len(), 248);
}

#[test]
fn claimed_lengths_are_not_trusted() {
    // A packet that claims to contain gigabytes must not make us allocate them
    let mut bytes = data(2).to_bytes().unwrap();
    let length = bytes.len() - 2;
    bytes.truncate(length);
    bytes.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x0F, b'x']);
    assert!(Envelope::from_bytes(&bytes).is_none());
}

#[test]
fn received_addresses_are_validated() {
    let mut bytes = data(2).to_bytes().unwrap();
    bytes[17] = 17;
    assert!(
        Envelope::from_bytes(&bytes).is_none(),
        "length out of range"
    );

    // Junk after the address must not make it a different peer
    bytes[17] = 6;
    bytes[10] = 99;
    assert_eq!(Envelope::from_bytes(&bytes).unwrap().source, addr(2));

    assert_eq!(PeerAddress::broadcast(), addr(0xFF));
    assert!(!PeerAddress::default().is_broadcast());
}

#[tokio::test]
async fn only_genuine_direct_packets_are_accepted() {
    let node = node();
    assert!(
        !accepts(&node, &data(3).to_bytes().unwrap()).await,
        "claims to be peer 3"
    );
    let mut other_version = data(2);
    other_version.version += 1;
    assert!(
        !accepts(&node, &other_version.to_bytes().unwrap()).await,
        "other version"
    );
    let echo = packet(addr(1), &data(1).to_bytes().unwrap());
    assert!(
        node.process_received(echo, 0).await.unwrap().is_none(),
        "our own packet"
    );
    assert!(
        node.all_peers().await.is_empty(),
        "rejected packets must not add peers"
    );

    assert!(accepts(&node, &data(2).to_bytes().unwrap()).await);
    assert_eq!(node.all_peers().await.len(), 1);
}

#[tokio::test]
async fn invalid_fragments_do_not_disturb_reassembly() {
    let node = node();
    for (id, (index, total)) in [(0, 0), (5, 5), (0, 17), (200, 255)]
        .into_iter()
        .enumerate()
    {
        let bad = Envelope::fragment(addr(2), id as u32, index, total, b"x");
        let result = node
            .process_received(packet(addr(2), &bad.to_bytes().unwrap()), 0)
            .await;
        assert!(result.is_err(), "fragment {index} of {total}");
    }
    for index in 0..2 {
        let good = Envelope::fragment(addr(2), 0, index, 2, &[index]);
        let _ = accepts(&node, &good.to_bytes().unwrap()).await;
    }
    assert_eq!(inbox(&node), [[0, 1]]);
}

#[tokio::test]
async fn random_and_mutated_packets_never_panic() {
    let node = node();
    let mut rng = 1u32;
    let mut next = move || {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        (rng >> 16) as usize
    };
    let samples = [
        data(2).to_bytes().unwrap(),
        Envelope::fragment(addr(2), 1, 0, 2, &[7; 50])
            .to_bytes()
            .unwrap(),
        Envelope::ack(addr(2), 1, 2).to_bytes().unwrap(),
        urgent(2, 1, &[7; 50]).to_bytes().unwrap(),
        reliable(3, b"go").to_bytes().unwrap(),
        Envelope::complete(
            addr(2),
            1,
            MessageKind::System,
            &[2, 3, b'b', b'o', b'b', 0],
        )
        .to_bytes()
        .unwrap(),
    ];
    for i in 0..50_000 {
        let mut bytes = if i % 4 == 0 {
            (0..next() % 251).map(|_| next() as u8).collect()
        } else {
            samples[next() % samples.len()].to_vec()
        };
        if !bytes.is_empty() {
            let at = next() % bytes.len();
            bytes[at] = next() as u8;
            if i % 3 == 0 {
                bytes.truncate(next() % bytes.len() + 1);
            }
        }
        if let Some(envelope) = Envelope::from_bytes(&bytes) {
            let _ = envelope.source.as_bytes();
            if let EnvelopeContent::Fragment { data, .. } = envelope.content {
                assert!(data.len() <= bytes.len());
            }
        }
        let _ = node.process_received(packet(addr(2), &bytes), i).await;
        while node.try_receive().is_some() {}
    }
    // Still works afterwards
    assert!(accepts(&node, &data(2).to_bytes().unwrap()).await);
}
