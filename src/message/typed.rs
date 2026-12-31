//! Messages with a type instead of plain bytes.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{MessageId, Priority};
use crate::error::{Result, SerializationError};
use crate::transport::PeerAddress;

/// Tells different kinds of messages apart. 0 is for messages without a type.
pub type Channel = u8;

/// A type that can be sent as a message.
///
/// ```
/// use r3l1nk_client::prelude::*;
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Serialize, Deserialize)]
/// struct Drive {
///     left: f32,
///     right: f32,
/// }
///
/// impl Message for Drive {
///     const CHANNEL: Channel = 1;
/// }
///
/// async fn example<T: Transport>(node: &MeshNode<T>, peer: PeerAddress) -> Result<()> {
///     node.send_typed(peer, &Drive { left: 0.5, right: 0.5 }).await?;
///     let answer = node.receive_typed::<Drive>().await?;
///     println!("{:?} wants to go {}", answer.source, answer.value.left);
///     Ok(())
/// }
/// ```
///
/// # Changing a type
///
/// Messages contain only values, encoded with [postcard](https://docs.rs/postcard), and no
/// field names. Robots with different versions of a type misunderstand each other, usually
/// but not always with an error. So use a new channel for a new version, or an enum from the
/// start: adding variants at its end is safe.
pub trait Message: Serialize + DeserializeOwned {
    /// Identifies this type. Must be different for every type, the same on all robots, and
    /// not 0.
    const CHANNEL: Channel;
    /// How urgent messages of this type are.
    const PRIORITY: Priority = Priority::Normal;
}

/// How to send a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SendOptions {
    /// How urgent the message is.
    pub priority: Priority,
    /// What kind of message it is.
    pub channel: Channel,
}

impl SendOptions {
    /// Normal priority, on channel 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set how urgent the message is.
    pub fn priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Set what kind of message it is.
    pub fn channel(mut self, channel: Channel) -> Self {
        self.channel = channel;
        self
    }

    pub(crate) fn of<M: Message>() -> Self {
        const { assert!(M::CHANNEL != 0, "channel 0 is for messages without a type") };
        Self {
            priority: M::PRIORITY,
            channel: M::CHANNEL,
        }
    }
}

/// A received message of a known type.
#[derive(Debug, Clone, PartialEq)]
pub struct Received<M> {
    /// Source address of the sender.
    pub source: PeerAddress,
    /// The message ID.
    pub id: MessageId,
    /// The message itself.
    pub value: M,
    /// Signal strength in dBm, if the transport can measure it.
    pub rssi: Option<i8>,
}

/// Decode a value that has to fill the whole payload.
pub(crate) fn decode<M: DeserializeOwned>(payload: &[u8]) -> Result<M> {
    match postcard::take_from_bytes(payload) {
        Ok((value, [])) => Ok(value),
        _ => Err(SerializationError::DeserializeFailed.into()),
    }
}
