//! Public-API gate on the server upgrade seam.
//!
//! `UpgradeFut::poll` picks one of two socket constructors, and which one it
//! picked is observable only through the resulting socket. Autobahn exercises
//! the negotiated path end to end but cannot fail this distinction on its own:
//! a socket built plain by mistake still echoes, just uncompressed.

use fastwebsockets::upgrade;
use fastwebsockets::OpCode;
use fastwebsockets::WebSocketError;
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::header::CONNECTION;
use hyper::header::SEC_WEBSOCKET_EXTENSIONS;
use hyper::header::UPGRADE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::HeaderMap;
use hyper::Request;
use hyper_util::rt::TokioIo;
use std::future::Future;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use ws_pmd::ClientConfig;
use ws_pmd::ClientOffer;
use ws_pmd::EncoderConfig;
use ws_pmd::PmdComposition;
use ws_pmd::ServerConfig;
use ws_pmd::ServerHandshake;

use assert2::assert;
use assert2::let_assert;

struct TestExecutor;

impl<Fut> hyper::rt::Executor<Fut> for TestExecutor
where
  Fut: Future + Send + 'static,
  Fut::Output: Send + 'static,
{
  fn execute(&self, fut: Fut) {
    tokio::spawn(fut);
  }
}

/// Which constructor `poll` reached, read back through the public surface.
#[derive(Debug, PartialEq, Eq)]
enum Built {
  Compressed,
  Plain,
  /// A begin error other than `PermessageDeflateNotNegotiated`, kept with its
  /// cause. Collapsing every error to `Plain` would let a broken attached
  /// encoder satisfy the negative row it is supposed to fail.
  Refused(String),
}

/// Reads one `begin_compressed_message` outcome back as a constructor choice.
fn classify<T>(result: Result<T, WebSocketError>) -> Built {
  match result {
    Ok(_) => Built::Compressed,
    Err(WebSocketError::PermessageDeflateNotNegotiated) => Built::Plain,
    Err(other) => Built::Refused(format!("{other}")),
  }
}

/// The socket task reports through a retained sender the server also holds, so
/// a panic before send would otherwise park the receiver until CI's own bound.
const REPORT_BOUND: Duration = Duration::from_secs(10);

/// The axum row's shared state: one sender, handed to the first request.
type SocketReport = Arc<Mutex<Option<mpsc::Sender<Result<Built, String>>>>>;

/// Why a server task that ended before the socket reported is a failure.
///
/// The service closure holds a sender for as long as the server lives, so a
/// server that dies leaves the receiver nothing to close it with. Awaiting the
/// handle alongside the receive is what turns that into a named cause.
fn server_ended(
  outcome: Result<Result<(), String>, tokio::task::JoinError>,
) -> String {
  match outcome {
    Ok(Ok(())) => unreachable!("a clean finish is not a failure"),
    Ok(Err(err)) => err,
    Err(join) => format!("the server task panicked: {join}"),
  }
}

/// Awaits the socket task's report, short-circuiting if the server fails first.
///
/// A server that finishes cleanly is the normal path -- `with_upgrades` hands
/// the stream to the upgrade future and the connection future completes -- so
/// only an error or a panic ends the wait early. Without that arm the sender
/// the server holds keeps the receive parked on nothing.
async fn await_report(
  rx: &mut mpsc::Receiver<Result<Built, String>>,
  server: tokio::task::JoinHandle<Result<(), String>>,
) -> Built {
  let mut server = Some(server);
  let_assert!(
    Ok(reported) = tokio::time::timeout(REPORT_BOUND, async {
      loop {
        let joined = match server.as_mut() {
          None => return rx.recv().await,
          Some(handle) => tokio::select! {
            report = rx.recv() => return report,
            joined = handle => joined,
          },
        };
        server = None;
        match joined {
          Ok(Ok(())) => continue,
          failed => return Some(Err(server_ended(failed))),
        }
      }
    })
    .await
  );
  let_assert!(Some(report) = reported);
  let_assert!(Ok(built) = report);
  built
}

/// The classifier's own known-positive.
///
/// Both upgrade rows below report `Plain` on the path this crate really takes,
/// so they pass whether or not the error is discriminated. Only a begin error
/// this crate does not currently produce can show that the discrimination is
/// there, which is the failure `Refused` exists to catch.
#[test]
fn only_a_missing_agreement_reads_as_plain() {
  assert!(classify(Ok::<(), WebSocketError>(())) == Built::Compressed);
  assert!(
    classify(Err::<(), _>(WebSocketError::PermessageDeflateNotNegotiated))
      == Built::Plain
  );
  let_assert!(
    Built::Refused(cause) =
      classify(Err::<(), _>(WebSocketError::UnfinishedCompressedMessage))
  );
  assert!(!cause.is_empty());
}

/// Runs one real hyper upgrade and reports what the server-side socket became.
///
/// `attach` selects whether the host installs its finalized agreement, so the
/// two cases differ in exactly that one call.
async fn upgrade_once(attach: bool) -> Built {
  let_assert!(
    Ok(listener) =
      tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0u16)).await
  );
  let_assert!(Ok(bind_addr) = listener.local_addr());
  // Capacity one: exactly one report is expected, and a bounded channel shows
  // a second sender as backpressure rather than queueing it out of sight.
  let (tx, mut rx) = mpsc::channel::<Result<Built, String>>(1);

  let server = tokio::spawn(async move {
    let (stream, _) = listener
      .accept()
      .await
      .map_err(|err| format!("accept failed: {err}"))?;
    let io = TokioIo::new(stream);
    let service = service_fn(move |mut req: Request<Incoming>| {
      let tx = tx.clone();
      async move {
        let (mut response, fut) = upgrade::upgrade(&mut req)?;

        let fut = if attach {
          let handshake =
            ServerHandshake::accept(ServerConfig::new(), req.headers())
              .expect("the client's offer is legal")
              .expect("the server selects permessage-deflate");
          response
            .headers_mut()
            .insert(SEC_WEBSOCKET_EXTENSIONS, handshake.value().clone());
          let negotiated = handshake
            .finish(response.headers(), PmdComposition::Compatible)
            .expect("the response carries the server's own element")
            .expect("the server selected it");
          fut.with_permessage_deflate(negotiated, EncoderConfig::new())
        } else {
          fut
        };

        tokio::spawn(async move {
          // The only public tell: a socket with no encoder refuses here, and
          // refuses before touching the stream.
          let report = match fut.await {
            Ok(mut ws) => {
              Ok(classify(ws.begin_compressed_message(OpCode::Binary)))
            }
            Err(err) => Err(format!("the upgrade future failed: {err}")),
          };
          let _ = tx.send(report).await;
        });

        Ok::<_, fastwebsockets::WebSocketError>(response)
      }
    });
    http1::Builder::new()
      .serve_connection(io, service)
      .with_upgrades()
      .await
      .map_err(|err| format!("serve_connection failed: {err}"))
  });

  // The client always offers, so `attach` is the only difference between runs.
  let mut offered = HeaderMap::new();
  let_assert!(Ok(_) = ClientOffer::install(ClientConfig::new(), &mut offered));
  let_assert!(
    Ok(mut req) = Request::builder()
      .method("GET")
      .uri("ws://localhost/pmd")
      .header("Host", "localhost")
      .header(UPGRADE, "websocket")
      .header(CONNECTION, "upgrade")
      .header("Sec-WebSocket-Key", fastwebsockets::handshake::generate_key())
      .header("Sec-WebSocket-Version", "13")
      .body(Empty::<Bytes>::new())
  );
  for value in offered.get_all(SEC_WEBSOCKET_EXTENSIONS) {
    req
      .headers_mut()
      .append(SEC_WEBSOCKET_EXTENSIONS, value.clone());
  }

  let_assert!(Ok(stream) = TcpStream::connect(bind_addr).await);
  let_assert!(
    Ok((_ws, _response)) =
      fastwebsockets::handshake::client(&TestExecutor, req, stream).await
  );

  await_report(&mut rx, server).await
}

#[tokio::test]
async fn attaching_an_agreement_builds_a_compressed_socket() {
  assert!(upgrade_once(true).await == Built::Compressed);
}

/// The feature is on and the client offered; the host simply did not attach.
/// Without this row, a seam that ignored its field would still pass the case
/// above by always compressing.
#[tokio::test]
async fn without_an_agreement_the_socket_stays_plain() {
  assert!(upgrade_once(false).await == Built::Plain);
}

/// The other constructor. `IncomingUpgrade` builds its own `UpgradeFut`, and it
/// is reachable only through the axum extractor, so this row needs `with_axum`.
/// Same observable, so a regression in either construction site shows up here.
#[cfg(feature = "with_axum")]
#[tokio::test]
async fn the_axum_constructor_also_carries_the_agreement() {
  use axum::response::IntoResponse;
  use axum::routing::get;
  use axum::Router;

  async fn handler(
    headers: HeaderMap,
    incoming: upgrade::IncomingUpgrade,
    tx: axum::extract::State<SocketReport>,
  ) -> impl IntoResponse {
    let_assert!(Ok((mut response, fut)) = incoming.upgrade());
    let handshake = ServerHandshake::accept(ServerConfig::new(), &headers)
      .expect("the client's offer is legal")
      .expect("the server selects permessage-deflate");
    response
      .headers_mut()
      .insert(SEC_WEBSOCKET_EXTENSIONS, handshake.value().clone());
    let negotiated = handshake
      .finish(response.headers(), PmdComposition::Compatible)
      .expect("the response carries the server's own element")
      .expect("the server selected it");
    let fut = fut.with_permessage_deflate(negotiated, EncoderConfig::new());

    // Taken, not cloned: the router state outlives every request, so a clone
    // left behind there keeps the receiver waiting on a sender nothing holds.
    let_assert!(
      Some(tx) = tx.0.lock().expect("the state lock is poisoned").take()
    );
    tokio::spawn(async move {
      let report = match fut.await {
        Ok(mut ws) => Ok(classify(ws.begin_compressed_message(OpCode::Binary))),
        Err(err) => Err(format!("the upgrade future failed: {err}")),
      };
      let _ = tx.send(report).await;
    });
    response
  }

  let (tx, mut rx) = mpsc::channel::<Result<Built, String>>(1);
  let app = Router::new()
    .route("/", get(handler))
    .with_state(Arc::new(Mutex::new(Some(tx))));
  let_assert!(
    Ok(listener) =
      tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0u16)).await
  );
  let_assert!(Ok(bind_addr) = listener.local_addr());
  let server = tokio::spawn(async move {
    axum::serve(listener, app)
      .await
      .map_err(|err| format!("axum::serve failed: {err}"))
  });

  let mut offered = HeaderMap::new();
  let_assert!(Ok(_) = ClientOffer::install(ClientConfig::new(), &mut offered));
  let_assert!(
    Ok(mut req) = Request::builder()
      .method("GET")
      .uri("ws://localhost/")
      .header("Host", "localhost")
      .header(UPGRADE, "websocket")
      .header(CONNECTION, "upgrade")
      .header("Sec-WebSocket-Key", fastwebsockets::handshake::generate_key())
      .header("Sec-WebSocket-Version", "13")
      .body(Empty::<Bytes>::new())
  );
  for value in offered.get_all(SEC_WEBSOCKET_EXTENSIONS) {
    req
      .headers_mut()
      .append(SEC_WEBSOCKET_EXTENSIONS, value.clone());
  }

  let_assert!(Ok(stream) = TcpStream::connect(bind_addr).await);
  let_assert!(
    Ok((_ws, _response)) =
      fastwebsockets::handshake::client(&TestExecutor, req, stream).await
  );

  assert!(await_report(&mut rx, server).await == Built::Compressed);
}
