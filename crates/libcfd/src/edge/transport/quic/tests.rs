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

/// A response body that stays open and idle, as an event stream does.
struct OpenBody;

impl futures_util::io::AsyncRead for OpenBody {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        _buffer: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }
}

/// Uploads that no handler wants, on requests that stay open, must not take
/// the receive window every other request needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_bodies_do_not_stall_other_requests() {
    // Enough to fill the connection window of either backend.
    const STREAMS: usize = 8;
    const UNREAD: usize = 6 * 1024 * 1024;
    let waiting = Arc::new(std::sync::Mutex::new(Vec::new()));
    let edge = serve(Origin::http(
        move |mut request: Request, respond: HttpResponder| match request.method.as_str() {
            "GET" => respond.send(ok(Body::from_reader(OpenBody))),
            // Answers later, without the body.
            "PUT" => waiting.lock().unwrap().push(respond),
            _ => {
                tokio::spawn(async move {
                    let body = request.body.collect().await.unwrap();
                    respond.send(ok(Body::from_bytes(body)));
                });
            }
        },
    ))
    .await;
    let mut open = Vec::new();
    for index in 0..STREAMS {
        let method = if index % 2 == 0 { "GET" } else { "PUT" };
        let (mut send, receive) = soon(
            "a request behind unread uploads",
            edge.request_of(ConnectionType::Http, &[("HttpMethod", method)]),
        )
        .await;
        // Blocks once a window is full.
        let upload = vec![0u8; UNREAD];
        let _ = tokio::time::timeout(Duration::from_millis(500), send.write_all(&upload)).await;
        open.push((send, receive));
    }
    let response = soon("a request behind unread uploads", async {
        let (mut send, mut receive) = edge.request().await;
        send.write_all(b"small").await.unwrap();
        send.finish().unwrap();
        receive.read_to_end(4096).await.unwrap()
    })
    .await;
    assert!(response.ends_with(b"small"));
}

/// A visitor that leaves during an upload gives its stream back even if the
/// handler goes on holding the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_request_is_released_while_the_handler_holds_it() {
    let (held_tx, mut held_rx) = tokio::sync::mpsc::unbounded_channel();
    let edge = serve(Origin::http(
        move |request: Request, respond: HttpResponder| {
            let respond = if request.method == http::Method::GET {
                respond.send(ok(Body::from_reader(OpenBody)));
                None
            } else {
                Some(respond)
            };
            held_tx.send((request, respond)).unwrap();
        },
    ))
    .await;
    for method in ["POST", "GET"] {
        let (send, mut receive) = edge
            .request_of(ConnectionType::Http, &[("HttpMethod", method)])
            .await;
        let _held = held_rx.recv().await.unwrap();
        receive.stop(quinn::VarInt::from_u32(0)).unwrap();
        let stopped = soon("the end of the upload", send.stopped()).await;
        assert!(stopped.unwrap().is_some(), "{method}");
        soon("the end of the response", receive.received_reset())
            .await
            .unwrap();
    }
}

/// How long a request waits that arrives behind `burst` requests whose
/// visitors left at once.
async fn wait_behind_burst(burst: usize) -> Duration {
    let edge = serve(Origin::http(|_: Request, respond: HttpResponder| {
        respond.send(ok(Body::empty()));
    }))
    .await;
    let mut streams = Vec::new();
    for _ in 0..burst {
        streams.push(edge.request().await);
    }
    for (send, receive) in &mut streams {
        let _ = send.reset(quinn::VarInt::from_u32(0));
        let _ = receive.stop(quinn::VarInt::from_u32(0));
    }
    let started = std::time::Instant::now();
    let (mut send, mut receive) = edge.request().await;
    send.finish().unwrap();
    receive.read_to_end(4096).await.unwrap();
    started.elapsed()
}

/// The work for each abandoned request must not grow with their number, or a
/// burst of them stops the connection for everyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_requests_do_not_hold_up_the_next_one() {
    // It takes about a second and a half in a debug build, most of it in a
    // check that quiche leaves out of release builds, and took 15 seconds when
    // the driver went through all open streams on each wake.
    let delay = wait_behind_burst(8_000).await;
    assert!(delay < Duration::from_secs(7), "took {delay:?}");
}

/// A visitor that breaks off its side of a stream gets a reset for the other
/// side, and the stream's slot is free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_ends_when_the_edge_resets_only_its_own_side() {
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let (origin_side, _application) = tokio::io::duplex(1024);
    let edge = serve(tcp_origin(Stream::from_io(origin_side.compat()))).await;
    let (mut send, mut receive) = edge.request_of(ConnectionType::Tcp, &[]).await;
    // The origin is connected once the response starts.
    receive.read_exact(&mut [0u8; 1]).await.unwrap();
    send.reset(quinn::VarInt::from_u32(0)).unwrap();
    let rest = soon("the end of the stream", receive.read_to_end(4096)).await;
    assert!(rest.is_err(), "{rest:?}");
}
