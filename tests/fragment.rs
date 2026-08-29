use std::time::Duration;

use fastwebsockets::FragmentCollector;
#[cfg(feature = "unstable-split")]
use fastwebsockets::FragmentCollectorRead;
use fastwebsockets::Frame;
use fastwebsockets::OpCode;
use fastwebsockets::Role;
use fastwebsockets::WebSocket;
use fastwebsockets::WebSocketError;
use tokio::io::AsyncWriteExt;

fn encoded_frames(mut frames: Vec<Frame<'static>>) -> Vec<u8> {
  let mut out = Vec::new();
  let mut scratch = Vec::new();

  for frame in &mut frames {
    out.extend_from_slice(frame.write(&mut scratch));
  }

  out
}

fn assert_frame_too_large<T>(result: Result<T, WebSocketError>) {
  assert!(matches!(result, Err(WebSocketError::FrameTooLarge)));
}

#[tokio::test]
async fn fragment_collector_rejects_aggregate_binary_over_limit() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let mut ws = WebSocket::after_handshake(socket, Role::Client);
  ws.set_max_message_size(9);
  let mut ws = FragmentCollector::new(ws);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Binary, None, b"12345".to_vec().into()),
    Frame::new(true, OpCode::Continuation, None, b"67890".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();

  assert_frame_too_large(ws.read_frame().await);
}

#[tokio::test]
async fn fragment_collector_rejects_aggregate_text_over_limit() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let mut ws = WebSocket::after_handshake(socket, Role::Client);
  ws.set_max_message_size(9);
  let mut ws = FragmentCollector::new(ws);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Text, None, b"hello".to_vec().into()),
    Frame::new(true, OpCode::Continuation, None, b"world".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();

  assert_frame_too_large(ws.read_frame().await);
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn split_fragment_collector_rejects_aggregate_binary_over_limit() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let (read, _write) = tokio::io::split(socket);
  let (mut ws_read, _ws_write) = fastwebsockets::after_handshake_split(
    read,
    tokio::io::sink(),
    Role::Client,
  );
  ws_read.set_max_message_size(9);
  let mut ws = FragmentCollectorRead::new(ws_read);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Binary, None, b"12345".to_vec().into()),
    Frame::new(true, OpCode::Continuation, None, b"67890".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();

  assert_frame_too_large(
    ws.read_frame(&mut |_| async { Ok::<(), std::io::Error>(()) })
      .await,
  );
}

fn assert_error<T>(
  result: Result<T, WebSocketError>,
  expected: WebSocketError,
) {
  let error = result.err().expect("this row is an error");
  assert_eq!(
    std::mem::discriminant(&error),
    std::mem::discriminant(&expected),
    "expected {expected}, got {error}"
  );
}

/// Prints the payload on a wrong accept, so a run without the terminal bit
/// shows what was delivered after the failure, not just that a read succeeded.
fn assert_connection_closed(result: Result<Frame<'_>, WebSocketError>) {
  match result {
    Ok(frame) => panic!(
      "a queued frame was delivered after a failed message: {:?}",
      String::from_utf8_lossy(&frame.payload)
    ),
    Err(error) => assert_eq!(
      std::mem::discriminant(&error),
      std::mem::discriminant(&WebSocketError::ConnectionClosed),
      "expected a closed connection, got {error}"
    ),
  }
}

/// RFC 6455 section 7.1.7 forbids processing further peer data once the
/// connection has failed. Each row queues valid data behind the refusal, so
/// recovery would either complete a rejected active message or accept fresh
/// peer data after failure.
async fn assert_refusal_is_terminal(
  refused: Vec<Frame<'static>>,
  queued: Frame<'static>,
  first: WebSocketError,
) {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let ws = WebSocket::after_handshake(socket, Role::Client);
  let mut ws = FragmentCollector::new(ws);

  let mut bytes = encoded_frames(refused);
  bytes.extend_from_slice(&encoded_frames(vec![queued]));
  peer.write_all(&bytes).await.unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, first);
  for _ in 0..3 {
    assert_connection_closed(ws.read_frame().await);
  }
}

#[tokio::test]
async fn a_non_final_data_start_mid_message_fails_every_later_read() {
  assert_refusal_is_terminal(
    vec![
      Frame::new(false, OpCode::Binary, None, b"one".to_vec().into()),
      // Text, so this pair covers both data opcodes as well as both FIN shapes;
      // the Binary sibling below covers the other data-start path.
      Frame::new(false, OpCode::Text, None, b"two".to_vec().into()),
    ],
    Frame::new(true, OpCode::Continuation, None, b"three".to_vec().into()),
    WebSocketError::InvalidFragment,
  )
  .await;
}

#[tokio::test]
async fn a_final_data_start_mid_message_fails_every_later_read() {
  assert_refusal_is_terminal(
    vec![
      Frame::new(false, OpCode::Binary, None, b"one".to_vec().into()),
      Frame::new(true, OpCode::Binary, None, b"two".to_vec().into()),
    ],
    Frame::new(true, OpCode::Continuation, None, b"three".to_vec().into()),
    WebSocketError::InvalidFragment,
  )
  .await;
}

/// The terminal error has to come from the accumulator rather than from the
/// socket. Nothing is queued and the peer stays open, so a read that waited on
/// the stream would never return.
#[tokio::test]
async fn a_terminal_read_does_not_wait_on_the_socket() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let ws = WebSocket::after_handshake(socket, Role::Client);
  let mut ws = FragmentCollector::new(ws);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Binary, None, b"one".to_vec().into()),
    Frame::new(false, OpCode::Binary, None, b"two".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();

  let refusal = tokio::time::timeout(Duration::from_secs(5), ws.read_frame())
    .await
    .expect("the accumulator refuses the second start without waiting for it");
  assert_error(refusal, WebSocketError::InvalidFragment);
  let later = tokio::time::timeout(Duration::from_secs(5), ws.read_frame())
    .await
    .expect("a terminal read returns without reading a frame");
  assert_connection_closed(later);
}

/// The split collector keeps its own `Fragments`, so its guard needs its own
/// row: sharing the type does not share the check.
#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_split_terminal_read_does_not_wait_on_the_socket() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let (read, _write) = tokio::io::split(socket);
  let (ws_read, _ws_write) = fastwebsockets::after_handshake_split(
    read,
    tokio::io::sink(),
    Role::Client,
  );
  let mut ws = FragmentCollectorRead::new(ws_read);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Binary, None, b"one".to_vec().into()),
    Frame::new(false, OpCode::Binary, None, b"two".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();

  let refusal = tokio::time::timeout(
    Duration::from_secs(5),
    ws.read_frame(&mut |_| async { Ok::<(), std::io::Error>(()) }),
  )
  .await
  .expect("the accumulator refuses the second start without waiting for it");
  assert_error(refusal, WebSocketError::InvalidFragment);
  let later = tokio::time::timeout(
    Duration::from_secs(5),
    ws.read_frame(&mut |_| async { Ok::<(), std::io::Error>(()) }),
  )
  .await
  .expect("a terminal read returns without reading a frame");
  assert_connection_closed(later);
}

#[tokio::test]
async fn a_continuation_with_no_active_message_fails_every_later_read() {
  assert_refusal_is_terminal(
    vec![Frame::new(
      true,
      OpCode::Continuation,
      None,
      b"three".to_vec().into(),
    )],
    Frame::new(true, OpCode::Binary, None, b"after".to_vec().into()),
    WebSocketError::InvalidContinuationFrame,
  )
  .await;
}

/// Section 8.1 requires failing the connection on invalid UTF-8. The queued
/// continuation fits, so without the bit this hands back `"Hello after"`.
#[tokio::test]
async fn invalid_utf8_mid_message_fails_every_later_read() {
  assert_refusal_is_terminal(
    vec![
      Frame::new(false, OpCode::Text, None, b"Hello ".to_vec().into()),
      Frame::new(true, OpCode::Continuation, None, vec![0xF0, 0x28].into()),
    ],
    Frame::new(true, OpCode::Continuation, None, b"after".to_vec().into()),
    WebSocketError::InvalidUTF8,
  )
  .await;
}

/// The over-limit continuation is non-final, so the peer is still mid-message
/// when it is refused; the queued final continuation fits under the limit, so
/// without the bit this completes the message it had just refused.
#[tokio::test]
async fn an_over_limit_continuation_fails_every_later_read() {
  let (mut peer, socket) = tokio::io::duplex(1024);
  let mut ws = WebSocket::after_handshake(socket, Role::Client);
  ws.set_max_message_size(9);
  let mut ws = FragmentCollector::new(ws);

  let frames = encoded_frames(vec![
    Frame::new(false, OpCode::Binary, None, b"12345".to_vec().into()),
    Frame::new(false, OpCode::Continuation, None, b"67890".to_vec().into()),
    Frame::new(true, OpCode::Continuation, None, b"xyz".to_vec().into()),
  ]);
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  assert_frame_too_large(ws.read_frame().await);
  for _ in 0..3 {
    assert_connection_closed(ws.read_frame().await);
  }
}
