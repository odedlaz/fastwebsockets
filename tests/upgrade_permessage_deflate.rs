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
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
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

/// The whole wait: handoff out of the service, then the join.
const REPORT_BOUND: Duration = Duration::from_secs(10);

/// The spawned socket task, carrying what it built or why it could not say.
type SocketTask = tokio::task::JoinHandle<Result<Built, String>>;

/// Carries that task out of the service exactly once.
///
/// Taken, not cloned: both service closures outlive every request, so a sender
/// left behind in one parks the receiver on a handoff that can never arrive.
type SocketHandoff = Arc<Mutex<Option<oneshot::Sender<SocketTask>>>>;

/// Hands the spawned socket task to the waiting test.
///
/// Discarding the send would drop the handle, detaching the task, and the test
/// would then see an expired deadline rather than this failure.
fn hand_over(handoff: &SocketHandoff, socket: SocketTask) {
  let_assert!(
    Some(sender) = handoff.lock().expect("the handoff lock is poisoned").take()
  );
  let_assert!(Ok(()) = sender.send(socket));
}

/// Why a server task that ended before the handoff is a failure.
fn server_ended(
  outcome: Result<Result<(), String>, tokio::task::JoinError>,
) -> String {
  match outcome {
    Ok(Ok(())) => unreachable!("a clean finish is not a failure"),
    Ok(Err(err)) => err,
    Err(join) => format!("the server task panicked: {join}"),
  }
}

/// What the socket task reported, or the named reason there is none.
///
/// The server arm covers a server that dies before its handler runs; the join
/// covers a panic between the handoff and the report.
async fn socket_outcome(
  mut rx: oneshot::Receiver<SocketTask>,
  server: tokio::task::JoinHandle<Result<(), String>>,
) -> Result<Built, String> {
  let waited = tokio::time::timeout(REPORT_BOUND, async move {
    let raced = tokio::select! {
      handed = &mut rx => Some(handed),
      joined = server => match joined {
        // The normal path: `with_upgrades` gives the stream to the upgrade
        // future, so the connection future completes while the socket lives.
        Ok(Ok(())) => None,
        failed => return Err(server_ended(failed)),
      },
    };
    // Outside the select: its first branch still borrows `rx` inside it.
    let handed = match raced {
      Some(handed) => handed,
      None => rx.await,
    };
    let socket = handed.map_err(|_| {
      "the service never handed over the socket task".to_owned()
    })?;
    match socket.await {
      Ok(reported) => reported,
      Err(join) => Err(format!("the socket task panicked: {join}")),
    }
  })
  .await;
  waited.unwrap_or_else(|_| Err(format!("no report within {REPORT_BOUND:?}")))
}

async fn await_socket(
  rx: oneshot::Receiver<SocketTask>,
  server: tokio::task::JoinHandle<Result<(), String>>,
) -> Built {
  let_assert!(Ok(built) = socket_outcome(rx, server).await);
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

/// The join arm's known-positive.
///
/// Both upgrade rows below report through a socket task that finishes, so they
/// pass whether or not it is joined -- and they are the specificity control for
/// this row, since a harness that named every outcome a panic would fail them.
/// Only a task that panics before reporting shows the join is there: detached,
/// this row would spend the whole `REPORT_BOUND` and name the bound instead.
#[tokio::test]
async fn a_panicking_socket_task_is_named_rather_than_timed_out() {
  let (sender, rx) = oneshot::channel();
  let socket: SocketTask =
    tokio::spawn(async { panic!("the socket task blew up") });
  let_assert!(Ok(()) = sender.send(socket));

  let started = Instant::now();
  let_assert!(
    Err(cause) = socket_outcome(rx, tokio::spawn(async { Ok(()) })).await
  );
  assert!(cause.contains("the socket task panicked"));
  assert!(started.elapsed() < REPORT_BOUND);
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
  let (sender, rx) = oneshot::channel::<SocketTask>();
  let handoff: SocketHandoff = Arc::new(Mutex::new(Some(sender)));

  let server = tokio::spawn(async move {
    let (stream, _) = listener
      .accept()
      .await
      .map_err(|err| format!("accept failed: {err}"))?;
    let io = TokioIo::new(stream);
    let service = service_fn(move |mut req: Request<Incoming>| {
      let handoff = Arc::clone(&handoff);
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

        hand_over(
          &handoff,
          tokio::spawn(async move {
            // The only public tell: a socket with no encoder refuses here, and
            // refuses before touching the stream.
            match fut.await {
              Ok(mut ws) => {
                Ok(classify(ws.begin_compressed_message(OpCode::Binary)))
              }
              Err(err) => Err(format!("the upgrade future failed: {err}")),
            }
          }),
        );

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

  await_socket(rx, server).await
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
    handoff: axum::extract::State<SocketHandoff>,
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

    hand_over(
      &handoff,
      tokio::spawn(async move {
        match fut.await {
          Ok(mut ws) => {
            Ok(classify(ws.begin_compressed_message(OpCode::Binary)))
          }
          Err(err) => Err(format!("the upgrade future failed: {err}")),
        }
      }),
    );
    response
  }

  let (sender, rx) = oneshot::channel::<SocketTask>();
  let app = Router::new()
    .route("/", get(handler))
    .with_state(Arc::new(Mutex::new(Some(sender))));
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

  assert!(await_socket(rx, server).await == Built::Compressed);
}
