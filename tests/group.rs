//! Several robots that talk at the same time, in real time.
mod common;

use std::time::Duration;

use common::authority::Authority;
use common::*;
use r3l1nk_client::error::Error;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::{Fate, MockNetwork};
use tokio::task::{JoinSet, LocalSet};
use tokio::time::timeout;

fn config(attempts: u8) -> MeshNodeConfig {
    quiet()
        .heartbeat(HeartbeatConfig::fast())
        .reliable(ReliableConfig {
            ack_timeout_ms: 20,
            max_attempts: attempts,
        })
}

/// Start `size` robots, and wait until everyone can talk to everyone.
async fn start(net: &MockNetwork, size: u8, attempts: u8) -> Vec<&'static Node> {
    let authority = Authority::new("Group");
    let mut nodes = Vec::new();
    for n in 1..=size {
        let security = authority.security(addr(n), n as u32);
        let node: &'static Node =
            Box::leak(Box::new(secure_with(net, n, config(attempts), security)));
        tokio::task::spawn_local(node.run());
        nodes.push(node);
    }
    for node in &nodes {
        for n in (1..=size).filter(|n| addr(*n) != node.local_address()) {
            while !node.is_authenticated(&addr(n)).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
    nodes
}

async fn limit<R>(test: impl Future<Output = R>) -> R {
    let test = timeout(Duration::from_secs(30), test);
    LocalSet::new().run_until(test).await.expect("timed out")
}

#[tokio::test]
async fn everyone_sends_reliably_to_everyone_despite_loss() {
    const COUNT: u8 = 8;
    limit(async {
        let net = MockNetwork::new();
        let nodes = start(&net, 5, 20).await;
        let mut rng = 5u32;
        net.set_filter(move |_| {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            if (rng >> 16) % 100 < 15 {
                Fate::Drop
            } else {
                Fate::Deliver
            }
        });
        let mut tasks = JoinSet::new();
        for &node in &nodes {
            let from = node.local_address().as_bytes()[0];
            for to in (1..=5).filter(|to| *to != from) {
                tasks.spawn_local(async move {
                    for i in 0..COUNT {
                        // From one packet to several
                        let mut data = pattern(3 + i as usize * 90);
                        data[..3].copy_from_slice(&[from, to, i]);
                        node.send_reliable(addr(to), &data).await.unwrap();
                    }
                });
            }
            tasks.spawn_local(async move {
                let mut next = [0; 6];
                for _ in 0..4 * COUNT {
                    let message = node.receive().await.unwrap();
                    let [sender, to, i] = message.payload[..3] else {
                        unreachable!()
                    };
                    assert_eq!((addr(sender), to), (message.source, from));
                    assert_eq!(i, next[sender as usize], "lost, repeated or out of order");
                    next[sender as usize] += 1;
                    let len = 3 + i as usize * 90;
                    assert!(message.payload[3..] == pattern(len)[3..], "corrupted");
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(nodes.iter().all(|n| n.try_receive().is_none()));
    })
    .await;
}

#[tokio::test]
async fn an_unreachable_robot_does_not_hold_up_the_others() {
    limit(async {
        let net = MockNetwork::new();
        let nodes = start(&net, 4, 6).await;
        net.set_filter(|p| match [p.from, p.to].contains(&addr(4)) {
            true => Fate::Drop,
            false => Fate::Deliver,
        });
        let unreachable = async {
            let result = nodes[0].send_reliable(addr(4), &pattern(900)).await;
            assert_eq!(result, Err(Error::Timeout));
        };
        let others = async {
            for i in 0..10 {
                nodes[0].send_reliable(addr(2 + i % 2), &[i]).await.unwrap();
            }
        };
        tokio::select! {
            biased;
            _ = unreachable => panic!("the others had to wait"),
            _ = others => {}
        }
        assert_eq!(inbox(nodes[1]), [[0], [2], [4], [6], [8]]);
        assert_eq!(inbox(nodes[2]), [[1], [3], [5], [7], [9]]);
    })
    .await;
}

#[tokio::test]
async fn requests_are_answered_while_everyone_asks_the_same_robot() {
    limit(async {
        let net = MockNetwork::new();
        let nodes = start(&net, 6, 20).await;
        let server = nodes[0];
        tokio::task::spawn_local(async move {
            loop {
                let request = server.receive().await.unwrap();
                let answer: Vec<u8> = request.payload.iter().rev().copied().collect();
                let options = SendOptions::new().priority(Priority::High);
                server
                    .send_reliable_with(request.source, &answer, options)
                    .await
                    .unwrap();
            }
        });
        let mut clients = JoinSet::new();
        for &client in &nodes[1..] {
            let id = client.local_address().as_bytes()[0];
            clients.spawn_local(async move {
                for i in 0..20 {
                    client.send_reliable(addr(1), &[id, i, 9]).await.unwrap();
                    let answer = client.receive().await.unwrap();
                    assert_eq!(answer.payload, [9, i, id]);
                    assert_eq!(answer.source, addr(1));
                }
            });
        }
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
    })
    .await;
}
