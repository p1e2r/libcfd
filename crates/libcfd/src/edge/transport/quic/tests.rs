//! Tests of request serving on whichever backend is built, against a quinn
//! server standing in for the edge.

use std::sync::Arc;
use std::time::Duration;

use futures_util::io::AsyncReadExt;
use libcfd_rpc::quic::{
    ConnectRequest, ConnectionType, DATA_STREAM_PROTOCOL_SIGNATURE, PROTOCOL_V1,
    encode_connect_request,
};
use rustls_pki_types::PrivateKeyDer;

use super::QuicConnection;
use super::serve::serve_requests;
use crate::edge::configuration::EdgeConfigurationHandler;
use crate::edge::event::Event;
use crate::origin::{
    Body, HttpResponder, Origin, Request, Response, Stream, StreamOrigin, TcpResponder,
};

const GRACE_PERIOD: Duration = Duration::from_secs(2);

/// A libcfd connection serving `origin`, seen from the edge.
struct Edge {
    connection: quinn::Connection,
    /// Asks libcfd to shut the connection down.
    stop: Arc<Event>,
    _serving: tokio::task::JoinSet<()>,
    _endpoint: quinn::Endpoint,
}

async fn serve(origin: Origin) -> Edge {
    serve_with(quinn::TransportConfig::default(), origin).await
}

/// A QUIC server on loopback, and the PEM certificate it has to be trusted by.
fn edge_server(transport: quinn::TransportConfig) -> (quinn::Endpoint, String) {
    // Made afresh for each connection, so that no private key is in the tree.
    let edge = rcgen::generate_simple_self_signed(["quic.cftunnel.com".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(edge.signing_key.serialize_der().into());
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![edge.cert.der().clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![super::EDGE_ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    (endpoint, edge.cert.pem())
}

async fn serve_with(transport: quinn::TransportConfig, origin: Origin) -> Edge {
    let (endpoint, trusted) = edge_server(transport);
    let peer = endpoint.local_addr().unwrap();
    let accepting = async { endpoint.accept().await.unwrap().await.unwrap() };
    let (connection, connector) = tokio::join!(
        accepting,
        QuicConnection::connect(peer, false, Some(trusted.as_bytes()), None)
    );
    let connector = Arc::new(connector.unwrap());
    let stop = Arc::new(Event::new());
    let mut serving = tokio::task::JoinSet::new();
    serving.spawn({
        let stop = stop.clone();
        async move {
            let _ = serve_requests(
                connector.clone(),
                Arc::new(origin),
                Arc::new(EdgeConfigurationHandler::new(None)),
                stop,
                GRACE_PERIOD,
            )
            .await;
            Arc::into_inner(connector)
                .expect("no request holds the connection")
                .close_and_wait(GRACE_PERIOD)
                .await;
        }
    });
    Edge {
        connection,
        stop,
        _serving: serving,
        _endpoint: endpoint,
    }
}

/// What the edge sends first on a request stream.
fn request_head(connection_type: ConnectionType, metadata: &[(&str, &str)]) -> Vec<u8> {
    let mut head = DATA_STREAM_PROTOCOL_SIGNATURE.to_vec();
    head.extend_from_slice(PROTOCOL_V1);
    head.extend(encode_connect_request(&ConnectRequest {
        destination: "http://localhost/".into(),
        connection_type,
        metadata: metadata
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    }));
    head
}

impl Edge {
    /// Opens a request stream and sends the request head.
    async fn request(&self) -> (quinn::SendStream, quinn::RecvStream) {
        self.request_of(ConnectionType::Http, &[("HttpMethod", "POST")])
            .await
    }

    /// Opens a stream of the given type and sends its head.
    async fn request_of(
        &self,
        connection_type: ConnectionType,
        metadata: &[(&str, &str)],
    ) -> (quinn::SendStream, quinn::RecvStream) {
        let (mut send, receive) = self.connection.open_bi().await.unwrap();
        let head = request_head(connection_type, metadata);
        send.write_all(&head).await.unwrap();
        (send, receive)
    }
}

struct OneStream(std::sync::Mutex<Option<Stream>>);

impl StreamOrigin<TcpResponder> for OneStream {
    fn connect(&self, _request: Request, respond: TcpResponder) {
        respond.stream(self.0.lock().unwrap().take().unwrap());
    }
}

/// An origin whose first TCP request gets `stream`.
fn tcp_origin(stream: Stream) -> Origin {
    Origin::http(|_: Request, _: HttpResponder| {})
        .with_tcp(OneStream(std::sync::Mutex::new(Some(stream))))
}

fn ok(body: Body) -> Response {
    Response::new(http::StatusCode::OK, http::HeaderMap::new(), body)
}

async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(10), future).await {
        Ok(output) => output,
        Err(_) => panic!("{what} took too long"),
    }
}

/// A handler may answer before it has read the whole request body, as one that
/// saves an upload in the background does. The rest of the body is still its
/// own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_reads_the_whole_body_after_answering() {
    const UPLOAD: usize = 1_000_000;
    let (read_tx, mut read_rx) = tokio::sync::mpsc::unbounded_channel();
    let edge = serve(Origin::http(
        move |mut request: Request, respond: HttpResponder| {
            respond.send(ok(Body::from_bytes(b"accepted".to_vec())));
            let read_tx = read_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut body = Vec::new();
                let result = request.body.read_to_end(&mut body).await;
                read_tx.send(result.map(|_| body.len())).unwrap();
            });
        },
    ))
    .await;

    let (mut send, mut receive) = edge.request().await;
    let upload = async {
        for part in vec![7u8; UPLOAD].chunks(50_000) {
            send.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        send.finish().unwrap();
    };
    let (response, ()) = tokio::join!(receive.read_to_end(4096), upload);
    assert!(response.unwrap().ends_with(b"accepted"));
    let read = soon("reading the body", read_rx.recv()).await.unwrap();
    assert_eq!(read.unwrap(), UPLOAD);
}

/// cloudflared answers a request it cannot build with an error, which the edge
/// turns into a page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_request_is_answered_with_an_error() {
    let edge = serve(Origin::http(|_: Request, _: HttpResponder| {})).await;
    let mut url = request_head(ConnectionType::Http, &[]);
    let host = b"localhost";
    let position = url.windows(host.len()).position(|bytes| bytes == host);
    url[position.unwrap()] = b'<';
    let method = request_head(ConnectionType::Http, &[("HttpMethod", "G T")]);
    for head in [url, method] {
        let (mut send, mut receive) = edge.connection.open_bi().await.unwrap();
        send.write_all(&head).await.unwrap();
        send.finish().unwrap();
        let response = receive.read_to_end(4096).await.expect("no answer");
        assert!(response.windows(3).any(|status| status == b"502"));
    }
}

/// As [`Request::headers`] says, and as over HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_upgrade_header_does_not_reach_the_handler() {
    const NAME: &str = "cf-cloudflared-proxy-connection-upgrade";
    let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
    let edge = serve(Origin::http(move |request: Request, _: HttpResponder| {
        seen_tx.send(request.headers.contains_key(NAME)).unwrap();
    }))
    .await;
    let header = format!("HttpHeader:{NAME}");
    let _stream = edge
        .request_of(ConnectionType::Http, &[(&header, "websocket")])
        .await;
    assert_eq!(soon("the request", seen_rx.recv()).await, Some(false));
}

/// Header values may hold any byte from 0x80 up, such as Latin-1 text in a
/// cookie or a file name. cloudflared and HTTP/2 pass them on unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latin1_header_values_pass_unchanged() {
    const VALUE: &[u8] = b"name=caf\xe9";
    let edge = serve(Origin::http(|request: Request, respond: HttpResponder| {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-echo", request.headers["cookie"].clone());
        respond.send(Response::new(http::StatusCode::OK, headers, Body::empty()));
    }))
    .await;
    let mut head = request_head(ConnectionType::Http, &[("HttpHeader:cookie", "name=caf#")]);
    let position = head.iter().position(|&byte| byte == b'#').unwrap();
    head[position] = 0xe9;
    let (mut send, mut receive) = edge.connection.open_bi().await.unwrap();
    send.write_all(&head).await.unwrap();
    send.finish().unwrap();
    let response = receive.read_to_end(4096).await.expect("the request failed");
    assert!(response.windows(VALUE.len()).any(|window| window == VALUE));
}

/// An origin may end its side first and then read the visitor's upload slowly.
/// All of it must arrive, or the origin takes a part of it for the whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_reaches_an_origin_that_finished_first() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    const UPLOAD: usize = 60_000;
    let (origin_side, mut application) = tokio::io::duplex(1024);
    let edge = serve(tcp_origin(Stream::from_io(origin_side.compat()))).await;
    let (mut send, mut receive) = edge.request_of(ConnectionType::Tcp, &[]).await;
    application.shutdown().await.unwrap();
    // The edge has the whole, empty reply.
    receive.read_to_end(4096).await.unwrap();
    send.write_all(&[7u8; UPLOAD]).await.unwrap();
    send.finish().unwrap();

    let mut received = 0;
    let mut piece = [0u8; 1024];
    loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        match soon("the upload", application.read(&mut piece))
            .await
            .unwrap()
        {
            0 => break,
            length => received += length,
        }
    }
    assert_eq!(received, UPLOAD);
}

/// Shutting down right after a response ends must not cut off its last bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_finished_during_shutdown_arrives_whole() {
    const RESPONSE: usize = 1_000_000;
    let edge = serve(Origin::http(|_: Request, respond: HttpResponder| {
        respond.send(ok(Body::from_bytes(vec![7u8; RESPONSE])));
    }))
    .await;

    let (mut send, mut receive) = edge.request().await;
    send.finish().unwrap();
    let mut start = [0u8; 1];
    receive.read_exact(&mut start).await.unwrap();
    edge.stop.fire();
    let response = soon("the response", receive.read_to_end(2 * RESPONSE))
        .await
        .expect("the response was cut off");
    assert!(response.len() > RESPONSE);
}

/// A response larger than the edge's flow-control window goes on as soon as
/// the edge makes room, not when some timer next retries the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_continues_as_soon_as_the_edge_makes_room() {
    const RESPONSE: usize = 4 * 1024 * 1024;
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(64 * 1024));
    let edge = serve_with(
        transport,
        Origin::http(|_: Request, respond: HttpResponder| {
            respond.send(ok(Body::from_bytes(vec![7u8; RESPONSE])));
        }),
    )
    .await;

    let (mut send, mut receive) = edge.request().await;
    send.finish().unwrap();
    let started = std::time::Instant::now();
    let response = receive.read_to_end(2 * RESPONSE).await.unwrap();
    assert!(response.len() > RESPONSE);
    // The 64 windows take milliseconds here, against 50 ms each on a timer.
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
}
