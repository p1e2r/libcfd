//! QUIC per-stream metadata protocol types and codecs.
//!
//! The wire format is Cap'n Proto (`quic_metadata_protocol.capnp`); encoding
//! and decoding stay in this module so `libcfd` never depends on `capnp`.

use crate::error::{Result, RpcError};
use crate::io::{AsyncStream, read_message};
use crate::quic_metadata_protocol_capnp as metadata_protocol;

/// Magic bytes that identify a data (request) stream, from cloudflared's
/// `tunnelrpc/quic/protocol.go`.
pub const DATA_STREAM_PROTOCOL_SIGNATURE: [u8; 6] = [0x0A, 0x36, 0xCD, 0x12, 0xA1, 0x3E];

/// Magic bytes that identify an edge-initiated RPC stream.
pub const RPC_STREAM_PROTOCOL_SIGNATURE: [u8; 6] = [0x52, 0xBB, 0x82, 0x5C, 0xDB, 0x65];

/// The per-stream protocol version ("01").
pub const PROTOCOL_V1: &[u8] = b"01";

/// Metadata key carrying the HTTP request method on a data stream.
pub const HTTP_METHOD_KEY: &str = "HttpMethod";
/// Metadata key carrying the HTTP request host on a data stream.
pub const HTTP_HOST_KEY: &str = "HttpHost";
/// Prefix for per-header metadata entries (e.g. `HttpHeader:content-type`).
pub const HTTP_HEADER_KEY: &str = "HttpHeader";
/// Metadata key carrying the HTTP response status on a data stream.
pub const HTTP_STATUS_KEY: &str = "HttpStatus";

/// Kind of connection the edge requests on a data stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionType {
    /// Regular HTTP request.
    Http,
    /// WebSocket upgrade.
    Websocket,
    /// Raw TCP stream.
    Tcp,
}

impl ConnectionType {
    fn from_capnp(connection_type: metadata_protocol::ConnectionType) -> Result<Self> {
        Ok(match connection_type {
            metadata_protocol::ConnectionType::Http => Self::Http,
            metadata_protocol::ConnectionType::Websocket => Self::Websocket,
            metadata_protocol::ConnectionType::Tcp => Self::Tcp,
        })
    }

    fn to_capnp(self) -> metadata_protocol::ConnectionType {
        match self {
            Self::Http => metadata_protocol::ConnectionType::Http,
            Self::Websocket => metadata_protocol::ConnectionType::Websocket,
            Self::Tcp => metadata_protocol::ConnectionType::Tcp,
        }
    }
}

/// Connection request sent by the edge on a data stream.
///
/// Metadata values are text unless read with [`read_raw_connect_request`],
/// which keeps them as the bytes the edge sent.
#[derive(Debug, Clone)]
pub struct ConnectRequest<V = String> {
    /// Destination host and path (for example, `http://example.com/path`).
    pub destination: String,
    /// Whether the stream carries HTTP, WebSocket, or raw TCP traffic.
    pub connection_type: ConnectionType,
    /// Method, host, and per-header metadata entries.
    pub metadata: Vec<(String, V)>,
}

/// The connection response sent back to the edge.
///
/// Metadata values are text, or bytes for [`encode_raw_connect_response`].
#[derive(Debug, Clone, Default)]
pub struct ConnectResponse<V = String> {
    /// An error message; empty on success.
    pub error: String,
    /// Status and response-header metadata entries.
    pub metadata: Vec<(String, V)>,
}

/// Reads a `ConnectRequest` message from a stream, keeping metadata values as
/// they were sent.
///
/// HTTP header values may hold bytes that are not UTF-8, such as Latin-1
/// text, and cloudflared passes them on as they are.
/// [`read_connect_request`] fails on them.
pub async fn read_raw_connect_request<S: AsyncStream + Unpin>(
    stream: &mut S,
) -> Result<ConnectRequest<Vec<u8>>> {
    let reader = read_message(stream).await?;
    decode_connect_request_message(&reader, |value| Ok(value.as_bytes().to_vec()))
}

/// Reads a `ConnectRequest` message from a stream.
pub async fn read_connect_request<S: AsyncStream + Unpin>(
    stream: &mut S,
) -> Result<ConnectRequest> {
    let reader = read_message(stream).await?;
    decode_connect_request_message(&reader, text)
}

/// Writes a `ConnectResponse` message to a stream.
pub async fn write_connect_response<S: AsyncStream + Unpin>(
    stream: &mut S,
    response: &ConnectResponse,
) -> Result<()> {
    let bytes = encode_connect_response(response);
    crate::io::write_raw(stream, &bytes).await
}

/// Words of a single-segment message holding `text` bytes of top-level text
/// plus `metadata` (a list of key/value structs), with `fixed_words` for
/// the root pointer and struct. Sizing the first segment this way keeps the
/// message in one segment without the default 8 KiB first allocation.
fn connect_message_words<V: AsRef<[u8]>>(
    fixed_words: usize,
    text: usize,
    metadata: &[(String, V)],
) -> u32 {
    // Text is NUL-terminated and padded to whole words.
    let text_words = |length: usize| (length + 8) / 8;
    let entries: usize = metadata
        .iter()
        .map(|(key, value)| 2 + text_words(key.len()) + text_words(value.as_ref().len()))
        .sum();
    let words = fixed_words + text_words(text) + 1 + entries;
    u32::try_from(words).unwrap_or(u32::MAX)
}

fn connect_message_builder(words: u32) -> capnp::message::Builder<capnp::message::HeapAllocator> {
    capnp::message::Builder::new(capnp::message::HeapAllocator::new().first_segment_words(words))
}

/// Encodes a `ConnectResponse` into framed Cap'n Proto message bytes.
///
/// Matches cloudflared's `ConnectResponse.ToPogs`: the error field stays a
/// null pointer when empty (capnp-go leaves it unset), keeping the wire
/// bytes identical to the reference implementation.
pub fn encode_connect_response(response: &ConnectResponse) -> Vec<u8> {
    encode_response(response)
}

/// Like [`encode_connect_response`], for metadata values that may not be
/// UTF-8, such as Latin-1 header values.
pub fn encode_raw_connect_response(response: &ConnectResponse<Vec<u8>>) -> Vec<u8> {
    encode_response(response)
}

fn encode_response<V: AsRef<[u8]>>(response: &ConnectResponse<V>) -> Vec<u8> {
    // Root pointer, then a struct with two pointers (error, metadata).
    let mut message = connect_message_builder(connect_message_words(
        3,
        response.error.len(),
        &response.metadata,
    ));
    let mut root = message.init_root::<metadata_protocol::connect_response::Builder>();
    if !response.error.is_empty() {
        root.set_error(&response.error);
    }
    let mut metadata = root
        .reborrow()
        .init_metadata(response.metadata.len() as u32);
    for (index, (key, value)) in response.metadata.iter().enumerate() {
        let mut entry = metadata.reborrow().get(index as u32);
        entry.set_key(key);
        entry.set_val(capnp::text::Reader(value.as_ref()));
    }
    crate::io::serialize_message(&message)
}

/// Encodes a `ConnectRequest` into framed Cap'n Proto message bytes.
pub fn encode_connect_request(request: &ConnectRequest) -> Vec<u8> {
    // Root pointer, then a struct with one data word (type) and two pointers
    // (dest, metadata).
    let mut message = connect_message_builder(connect_message_words(
        4,
        request.destination.len(),
        &request.metadata,
    ));
    let mut root = message.init_root::<metadata_protocol::connect_request::Builder>();
    root.set_dest(&request.destination);
    root.set_type(request.connection_type.to_capnp());
    let mut metadata = root.reborrow().init_metadata(request.metadata.len() as u32);
    for (index, (key, value)) in request.metadata.iter().enumerate() {
        let mut entry = metadata.reborrow().get(index as u32);
        entry.set_key(key);
        entry.set_val(value);
    }
    crate::io::serialize_message(&message)
}

/// A metadata value as text.
fn text(value: capnp::text::Reader<'_>) -> Result<String> {
    Ok(value.to_str()?.to_string())
}

/// Decodes the metadata of a connect message of `words` words.
fn decode_metadata<V>(
    list: capnp::struct_list::Reader<'_, metadata_protocol::metadata::Owned>,
    words: usize,
    value: impl Fn(capnp::text::Reader<'_>) -> Result<V>,
) -> Result<Vec<(String, V)>> {
    // An entry takes two words. A list can also claim millions of entries of
    // no size, which would all be allocated here.
    if list.len() as usize > words {
        return Err(RpcError::Protocol(format!(
            "{} metadata entries in a message of {words} words",
            list.len()
        )));
    }
    list.iter()
        .map(|entry| {
            Ok((
                entry.get_key()?.to_str()?.to_string(),
                value(entry.get_val()?)?,
            ))
        })
        .collect()
}

fn decode_connect_request_message<R: capnp::message::ReaderSegments, V>(
    reader: &capnp::message::Reader<R>,
    value: impl Fn(capnp::text::Reader<'_>) -> Result<V>,
) -> Result<ConnectRequest<V>> {
    let root = reader.get_root::<metadata_protocol::connect_request::Reader>()?;
    Ok(ConnectRequest {
        destination: root.get_dest()?.to_str()?.to_string(),
        connection_type: ConnectionType::from_capnp(root.get_type()?)?,
        metadata: decode_metadata(root.get_metadata()?, reader.size_in_words(), value)?,
    })
}

/// Decodes a `ConnectRequest` from serialized message bytes.
pub fn decode_connect_request_bytes(bytes: &[u8]) -> Result<ConnectRequest> {
    // Reading in place would need the caller's bytes to be 8-byte aligned.
    let reader = capnp::serialize::read_message(bytes, capnp::message::ReaderOptions::new())?;
    decode_connect_request_message(&reader, text)
}

/// Decodes a `ConnectResponse` from serialized message bytes.
pub fn decode_connect_response_bytes(bytes: &[u8]) -> Result<ConnectResponse> {
    // Reading in place would need the caller's bytes to be 8-byte aligned.
    let reader = capnp::serialize::read_message(bytes, capnp::message::ReaderOptions::new())?;
    let root = reader.get_root::<metadata_protocol::connect_response::Reader>()?;
    Ok(ConnectResponse {
        error: root.get_error()?.to_str()?.to_string(),
        metadata: decode_metadata(root.get_metadata()?, reader.size_in_words(), text)?,
    })
}
