//! Tests of a whole HTTP/2 connection with libcfd's own settings, seen from
//! the edge.

use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::origin::{Body, HttpResponder, Request, Response, Stream, StreamOrigin, TcpResponder};

/// How long something that should happen at once may take.
const LIMIT: Duration = Duration::from_secs(3);

/// Where the edge's second answer says whether the tunnel is remotely managed.
const REMOTELY_MANAGED: usize = 96;

/// Serves with libcfd's own server settings, as an edge connection does. The
/// edge's side has large windows, so only libcfd's limits apply.
async fn served(origin: Origin) -> h2::client::SendRequest<Bytes> {
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let server = tokio::spawn(server_builder().handshake(server_io));
    let (client, connection) = h2::client::handshake(client_io).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let server = server.await.unwrap().unwrap();
    let shared = test_support::shared(origin);
    tokio::spawn(serve_connection(server, shared.clone()));
    let mut client = client.ready().await.unwrap();
    // An unregistered connection is given up after five seconds.
    let request = http::Request::get("http://localhost/")
        .header(INTERNAL_UPGRADE_HEADER, CONTROL_STREAM_UPGRADE)
        .body(())
        .unwrap();
    let (response, mut control) = client.send_request(request, false).unwrap();
    tokio::spawn(async move {
        let [bootstrap, registration] = crate::edge::control::REGISTERING_EDGE else {
            unreachable!()
        };
        // Remotely managed, so that libcfd has no configuration to send.
        let mut registration = registration.to_vec();
        registration[REMOTELY_MANAGED] = 1;
        for answer in [Bytes::from_static(bootstrap), registration.into()] {
            control.send_data(answer, false).unwrap();
        }
        let _response = response.await;
        std::future::pending::<()>().await;
    });
    tokio::time::timeout(LIMIT, shared.registered.notified())
        .await
        .expect("the connection was not registered");
    client.ready().await.unwrap()
}

/// An origin's read half that never has data and reports being dropped.
struct IdleOrigin(#[allow(dead_code)] oneshot::Sender<()>);

impl futures_io::AsyncRead for IdleOrigin {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }
}

/// An origin's write half that takes nothing, like a stalled server.
struct StalledWriter;

impl futures_io::AsyncWrite for StalledWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Once(Mutex<Option<Stream>>);

impl StreamOrigin<TcpResponder> for Once {
    fn connect(&self, _request: Request, respond: TcpResponder) {
        respond.stream(self.0.lock().unwrap().take().unwrap());
    }
}

/// Opens a TCP stream to `stream`'s origin.
async fn tcp_stream(stream: Stream) -> (h2::RecvStream, h2::SendStream<Bytes>) {
    let origin =
        Origin::http(|_: Request, _: HttpResponder| {}).with_tcp(Once(Mutex::new(Some(stream))));
    let mut client = served(origin).await;
    let request = http::Request::get("http://db.internal:5432")
        .header(INTERNAL_TCP_SOURCE_HEADER, "tcp")
        .body(())
        .unwrap();
    let (response, send) = client.send_request(request, false).unwrap();
    let body = response.await.unwrap().into_body();
    // Keep the connection open after this returns.
    std::mem::forget(client);
    (body, send)
}

/// The visitor ends its side and then leaves while the origin is idle.
#[tokio::test]
async fn reset_after_a_half_close_releases_the_origin_stream() {
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let origin = Stream::new(IdleOrigin(dropped_tx), futures_util::io::sink());
    let (_body, mut send) = tcp_stream(origin).await;
    send.send_data(Bytes::new(), true).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.send_reset(h2::Reason::CANCEL);
    tokio::time::timeout(LIMIT, dropped_rx)
        .await
        .expect("the origin stream outlived its visitor")
        .unwrap_err();
}

/// The visitor leaves while the origin takes none of its data.
#[tokio::test]
async fn reset_while_the_origin_is_stalled_releases_the_origin_stream() {
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let origin = Stream::new(IdleOrigin(dropped_tx), StalledWriter);
    let (_body, mut send) = tcp_stream(origin).await;
    send.send_data(Bytes::from_static(b"query"), false).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.send_reset(h2::Reason::CANCEL);
    tokio::time::timeout(LIMIT, dropped_rx)
        .await
        .expect("the origin stream outlived its visitor")
        .unwrap_err();
}

/// What a visitor sent before it left still reaches an origin that takes it.
#[tokio::test]
async fn data_sent_before_a_reset_reaches_the_origin() {
    use tokio::io::AsyncReadExt as _;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let (origin_side, mut application) = tokio::io::duplex(8);
    let (_body, mut send) = tcp_stream(Stream::from_io(origin_side.compat())).await;
    send.send_data(Bytes::from(vec![7; 1000]), true).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    send.send_reset(h2::Reason::CANCEL);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut received = Vec::new();
    tokio::time::timeout(LIMIT, application.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.len(), 1000);
}

/// Sends `length` bytes as flow control allows.
async fn upload(send: &mut h2::SendStream<Bytes>, length: usize) {
    let mut data = Bytes::from(vec![7; length]);
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = std::future::poll_fn(|context| send.poll_capacity(context))
            .await
            .unwrap()
            .unwrap();
        send.send_data(data.split_to(capacity.min(data.len())), false)
            .unwrap();
    }
}

/// One visitor uploads to a handler that has not read the body yet; another
/// visitor's upload must not wait for that handler.
#[tokio::test]
async fn one_unread_upload_does_not_stall_the_others() {
    let (kept_tx, mut kept_rx) = mpsc::unbounded_channel();
    let mut client = served(Origin::http(
        move |mut request: Request, respond: HttpResponder| {
            if request.uri.path() == "/slow" {
                // Busy: it means to read the body later.
                kept_tx.send((request, respond)).unwrap();
                return;
            }
            tokio::spawn(async move {
                let length = request.body.collect().await.unwrap().len();
                respond.send(Response::new(
                    http::StatusCode::OK,
                    http::HeaderMap::new(),
                    Body::from_bytes(length.to_string().into_bytes()),
                ));
            });
        },
    ))
    .await;
    let slow = http::Request::post("http://a/slow").body(()).unwrap();
    let (_slow_response, mut slow_send) = client.send_request(slow, false).unwrap();
    let _kept = kept_rx.recv().await.unwrap();
    // As much as libcfd accepts for one stream that is not being read.
    let filled = tokio::time::timeout(
        Duration::from_secs(1),
        upload(&mut slow_send, STREAM_RECEIVE_WINDOW as usize),
    )
    .await;
    assert!(filled.is_ok(), "the first upload never filled its window");

    let fast = http::Request::post("http://a/fast").body(()).unwrap();
    let (response, mut send) = client.send_request(fast, false).unwrap();
    let response = tokio::time::timeout(LIMIT, async {
        upload(&mut send, 1000).await;
        send.send_data(Bytes::new(), true).unwrap();
        test_support::read_body(response.await.unwrap().into_body()).await
    })
    .await
    .expect("another visitor's unread upload stalled this one");
    assert_eq!(response.unwrap(), b"1000");
}

/// A visitor that uploads a byte at a time to a handler that dropped the body
/// and has not answered yet must not use up h2's budget for small frames.
#[tokio::test]
async fn small_pieces_of_a_dropped_body_keep_the_connection() {
    // Together well over the budget, each costing 255 bytes of it.
    const PIECES: usize = DATA_FRAME_BUDGET / 255 + 512 * 1024 + 10_000;
    let (kept_tx, mut kept_rx) = mpsc::unbounded_channel();
    let mut client = served(Origin::http(move |_: Request, respond: HttpResponder| {
        kept_tx.send(respond).unwrap()
    }))
    .await;
    let request = http::Request::post("http://a/").body(()).unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    let respond = kept_rx.recv().await.unwrap();
    for piece in 0..PIECES {
        send.send_data(Bytes::from_static(b"x"), false)
            .unwrap_or_else(|error| panic!("the connection ended at piece {piece}: {error}"));
        if piece % 1000 == 0 {
            tokio::task::yield_now().await;
        }
    }
    send.send_data(Bytes::new(), true).unwrap();
    respond.send(Response::new(
        http::StatusCode::OK,
        http::HeaderMap::new(),
        Body::empty(),
    ));
    let response = tokio::time::timeout(LIMIT, response).await.unwrap();
    assert_eq!(response.unwrap().status(), 200);
}
