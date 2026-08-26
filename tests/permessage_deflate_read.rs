//! The receive half of permessage-deflate, driven through the public API.
//!
//! Every row writes real frame bytes into a socket and reads back what the
//! library hands an application, so nothing here depends on crate internals.
//! The compressed bytes come from core's own encoder, which is the only thing
//! that can produce a stream this crate's decoder is supposed to accept.

use fastwebsockets::FragmentCollector;
use fastwebsockets::Frame;
use fastwebsockets::OpCode;
use fastwebsockets::Role;
use fastwebsockets::WebSocket;
use fastwebsockets::WebSocketError;
use http::header::SEC_WEBSOCKET_EXTENSIONS;
use http::HeaderMap;
use permessage_deflate::ClientConfig;
use permessage_deflate::ClientOffer;
use permessage_deflate::Encoder;
use permessage_deflate::EncoderConfig;
use permessage_deflate::Negotiated;
use permessage_deflate::PmdComposition;
use permessage_deflate::ServerConfig;
use permessage_deflate::ServerHandshake;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::io::DuplexStream;
use tokio::time::timeout;

const TEXT: u8 = OpCode::Text as u8;
const BINARY: u8 = OpCode::Binary as u8;
const CONTINUATION: u8 = OpCode::Continuation as u8;
const PING: u8 = OpCode::Ping as u8;

/// One real handshake, both sides of it. The client's encoder and the server's
/// decoder are the matched pair for the client-to-server direction, which is
/// the direction every row below sends in.
fn agree() -> (Negotiated, Negotiated) {
  let config = ClientConfig::new();

  let mut request = HeaderMap::new();
  let offer = ClientOffer::install(config, &mut request)
    .expect("the request carries no other offer");
  let client = offer
    .seal(&request)
    .expect("the request is the one the offer was installed in");

  let server = ServerHandshake::accept(ServerConfig::new(), &request)
    .expect("the offer is legal")
    .expect("the server selects permessage-deflate");
  let mut response = HeaderMap::new();
  response.append(SEC_WEBSOCKET_EXTENSIONS, server.value().clone());

  let server = server
    .finish(&response, PmdComposition::Compatible)
    .expect("the response is the server's own element")
    .expect("the server selected it");
  let client = client
    .finish(&response, PmdComposition::Compatible)
    .expect("the response refines the offer")
    .expect("the server selected it");

  (client, server)
}

/// A server socket holding the server side of one handshake, plus the client's
/// encoder for producing what the peer would have sent.
fn client_to_server() -> (DuplexStream, WebSocket<DuplexStream>, Encoder) {
  let (client, server) = agree();
  let (encoder, _decoder) = client.into_codecs(EncoderConfig::new());
  let (peer, socket) = tokio::io::duplex(1 << 16);
  let ws = WebSocket::after_handshake_with_permessage_deflate(
    socket,
    Role::Server,
    server,
    EncoderConfig::new(),
  );
  (peer, ws, encoder)
}

fn compress(encoder: &mut Encoder, payload: &[u8]) -> Vec<u8> {
  encoder
    .prepare_message(payload)
    .expect("the encoder is not poisoned")
    .commit()
}

/// A frame written byte by byte, because RSV1 is not reachable through
/// `Frame`'s public constructors and these rows are about that bit.
fn raw_frame(
  fin: bool,
  rsv1: bool,
  opcode: u8,
  mask: Option<[u8; 4]>,
  payload: &[u8],
) -> Vec<u8> {
  let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode];
  let masked = u8::from(mask.is_some()) << 7;
  if payload.len() < 126 {
    out.push(masked | payload.len() as u8);
  } else {
    out.push(masked | 126);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
  }
  match mask {
    Some(key) => {
      out.extend_from_slice(&key);
      out.extend(
        payload
          .iter()
          .enumerate()
          .map(|(i, b)| b ^ key[i % key.len()]),
      );
    }
    None => out.extend_from_slice(payload),
  }
  out
}

/// Every row below that expects an error drops the writing half first, so a
/// change that wrongly accepts the frame ends the read at EOF. Without that a
/// wrong accept can leave the read pending forever, and a row that hangs is
/// indistinguishable from one that passes.
fn assert_error<T>(result: Result<T, WebSocketError>, expected: &str) {
  let error = result.err().expect("this row is an error");
  assert_eq!(format!("{error}"), expected);
}

/// The oracle for rows about behaviour. `assert_error` stays where the row
/// exists to freeze the public text, which a variant cannot observe.
macro_rules! assert_error_variant {
  ($result:expr, $variant:pat) => {{
    let error = $result.err().expect("this row is an error");
    assert!(matches!(error, $variant), "unexpected error: {error}");
  }};
}

#[tokio::test]
async fn a_compressed_message_arrives_decompressed() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, b"the quick brown fox");

  peer
    .write_all(&raw_frame(true, true, TEXT, None, &compressed))
    .await
    .unwrap();

  let frame = ws.read_frame().await.expect("the message decodes");
  assert_eq!(frame.payload, b"the quick brown fox");
  assert_eq!(frame.opcode, OpCode::Text);
}

#[tokio::test]
async fn a_compressed_message_split_across_fragments_arrives_whole() {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  let compressed = compress(&mut encoder, b"fragmented and compressed");
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  // RSV1 on the first fragment only, which is what RFC 7692 section 6 allows
  // and what core's encoder documents its bytes may be framed as.
  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(true, false, CONTINUATION, None, tail));
  peer.write_all(&frames).await.unwrap();

  let frame = ws.read_frame().await.expect("the message decodes");
  assert_eq!(frame.payload, b"fragmented and compressed");
}

/// A control frame may interleave a fragmented message without being part of
/// it, so it must leave the compressed-mode bookkeeping alone: the
/// continuation is only decompressed if the Ping left the mode set.
/// `auto_pong` answers the Ping inside the library, so one read still yields
/// one whole message.
#[tokio::test]
async fn a_control_frame_between_compressed_fragments_keeps_the_mode() {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  let compressed = compress(&mut encoder, b"a ping in the middle");
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(true, false, PING, None, b"ping"));
  frames.extend(raw_frame(true, false, CONTINUATION, None, tail));
  peer.write_all(&frames).await.unwrap();

  let frame = ws.read_frame().await.expect("the message decodes");
  assert_eq!(frame.payload, b"a ping in the middle");
}

/// RFC 6455 section 5.4 forbids interleaving two messages' fragments, and that
/// rule does not care whether the open message is compressed. The restart is
/// plain on purpose: a compressed one would also run the decoder, and then a
/// codec error could carry the row instead of the fragmentation rule.
///
/// A valid frame is queued behind the refusal, so a collector that recovered
/// would deliver `after` rather than failing.
///
/// The read half refuses a restart during a compressed message before the
/// accumulator sees it, so this row binds that guard and not the accumulator's
/// own data-start refusal: removing `Fragments`' refusal leaves this row green.
/// The later reads therefore repeat the read half's cause rather than the
/// accumulator's shared `Connection is closed`.
async fn assert_compressed_restart_is_terminal(second_fin: bool) {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  let compressed = compress(&mut encoder, b"interrupted");
  let (head, _tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(second_fin, false, BINARY, None, b"restart"));
  frames.extend(raw_frame(true, false, BINARY, None, b"after"));
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  assert_error_variant!(ws.read_frame().await, WebSocketError::InvalidFragment);
  for _ in 0..3 {
    match ws.read_frame().await {
      Ok(frame) => panic!(
        "a queued frame was delivered after a refused message: {:?}",
        String::from_utf8_lossy(&frame.payload)
      ),
      Err(error) => assert!(
        matches!(error, WebSocketError::InvalidFragment),
        "unexpected error: {error}"
      ),
    }
  }
}

#[tokio::test]
async fn a_non_final_restart_during_a_compressed_message_is_terminal() {
  assert_compressed_restart_is_terminal(false).await;
}

#[tokio::test]
async fn a_final_restart_during_a_compressed_message_is_terminal() {
  assert_compressed_restart_is_terminal(true).await;
}

/// The same restart against the raw `read_frame` path, which the collector rows
/// cannot speak for: `ReadHalf` owns the decoder and the compressed-message
/// mode, and the collector refuses the restart whichever way `ReadHalf` routed
/// it.
///
/// Unlike every other error row here, `peer` stays open on purpose. A valid
/// continuation is queued behind the refusal, so a read that answered from the
/// stream would deliver `after`; once that is consumed, a read that touched the
/// stream would block on a socket that will never carry another byte. The
/// timeout makes that second case a failure rather than a hang.
async fn assert_raw_compressed_restart_is_terminal(second_fin: bool) {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, b"interrupted");
  let (head, _tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(second_fin, false, BINARY, None, b"restart"));
  frames.extend(raw_frame(true, false, CONTINUATION, None, b"after"));
  peer.write_all(&frames).await.unwrap();

  ws.read_frame()
    .await
    .expect("the first fragment decompresses");
  assert_error_variant!(ws.read_frame().await, WebSocketError::InvalidFragment);
  for _ in 0..3 {
    let read = timeout(Duration::from_secs(10), ws.read_frame())
      .await
      .expect("a failed read half answers without reading the stream");
    match read {
      Ok(frame) => panic!(
        "a queued frame was delivered after a refused restart: {:?}",
        String::from_utf8_lossy(&frame.payload)
      ),
      Err(error) => assert!(
        matches!(error, WebSocketError::InvalidFragment),
        "unexpected error: {error}"
      ),
    }
  }
}

#[tokio::test]
async fn a_raw_non_final_restart_during_a_compressed_message_is_terminal() {
  assert_raw_compressed_restart_is_terminal(false).await;
}

#[tokio::test]
async fn a_raw_final_restart_during_a_compressed_message_is_terminal() {
  assert_raw_compressed_restart_is_terminal(true).await;
}

/// How much of the restart's header is actually written.
enum RestartShape {
  BelowMaximum,
  AtMaximum,
  ExtendedLengthWithheld,
  MaskKeyWithheld,
}

/// The maximum these rows run under. Below 126 so a whole advertised length
/// fits the base header, which keeps `AtMaximum` a statement about the size
/// policy rather than about bytes that never arrived.
const HEADER_ROW_MAXIMUM: usize = 100;

fn restart_header(fin: bool, rsv1: bool, shape: RestartShape) -> Vec<u8> {
  let first = (u8::from(fin) << 7) | (u8::from(rsv1) << 6) | BINARY;
  let second = match shape {
    RestartShape::BelowMaximum => (HEADER_ROW_MAXIMUM - 1) as u8,
    RestartShape::AtMaximum => HEADER_ROW_MAXIMUM as u8,
    // 126 promises two more length bytes, and the mask bit promises four key
    // bytes. Neither is written, so a guard placed after either read strands.
    RestartShape::ExtendedLengthWithheld => 126,
    RestartShape::MaskKeyWithheld => 0b1000_0000 | 1,
  };
  vec![first, second]
}

/// The restart refused from its base header alone, which is the earliest point
/// RFC 6455 section 5.4 can be applied to it.
///
/// The peer is held open and the restart's payload is never written, so a guard
/// that runs after the length or payload stage cannot answer at all — it waits
/// for bytes nobody will send. The timeout makes that a failure, not a hang.
///
/// The valid frame is queued only after the first read has returned: queued
/// earlier, the refusal itself could consume it. It gives "without touching
/// the stream" an observable consequence -- this restart's payload is never
/// written, so a read that advanced past the retained header finds bytes that
/// are not a frame, and answers the wrong error or blocks. The loop refuses
/// both. Its delivery arm is unreachable for that reason and stays defensive;
/// `assert_raw_compressed_restart_is_terminal` writes whole frames and is
/// where it can fire.
///
/// Neither arm says which mechanism repeated the refusal. A re-parse of the
/// retained header and a stored cause are identical from out here, and only
/// the first exists.
async fn assert_restart_header_is_terminal(
  second_fin: bool,
  second_rsv1: bool,
  shape: RestartShape,
) {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  ws.set_max_message_size(HEADER_ROW_MAXIMUM);
  let compressed = compress(&mut encoder, b"interrupted");
  let (head, _tail) = compressed.split_at(compressed.len() / 2);

  peer
    .write_all(&raw_frame(false, true, BINARY, None, head))
    .await
    .unwrap();
  ws.read_frame()
    .await
    .expect("the first fragment decompresses");

  peer
    .write_all(&restart_header(second_fin, second_rsv1, shape))
    .await
    .unwrap();

  let refusal = timeout(Duration::from_secs(10), ws.read_frame())
    .await
    .expect("the base header decides it, so the read waits for nothing more");
  assert_error_variant!(refusal, WebSocketError::InvalidFragment);

  peer
    .write_all(&raw_frame(true, false, BINARY, None, b"after"))
    .await
    .unwrap();
  for _ in 0..3 {
    let read = timeout(Duration::from_secs(10), ws.read_frame())
      .await
      .expect("a terminal direction answers without reading the stream");
    match read {
      Ok(frame) => panic!(
        "a queued frame was delivered after a refused restart: {:?}",
        String::from_utf8_lossy(&frame.payload)
      ),
      Err(error) => assert!(
        matches!(error, WebSocketError::InvalidFragment),
        "unexpected error: {error}"
      ),
    }
  }
}

// Pairwise over FIN shape, RSV1 legality and header shape: every pair of levels
// appears in some row, which the full 16-row cross product would only repeat.
#[tokio::test]
async fn a_non_final_plain_restart_header_below_the_maximum_is_terminal() {
  assert_restart_header_is_terminal(false, false, RestartShape::BelowMaximum)
    .await;
}

#[tokio::test]
async fn a_non_final_compressed_restart_header_at_the_maximum_is_terminal() {
  assert_restart_header_is_terminal(false, true, RestartShape::AtMaximum).await;
}

#[tokio::test]
async fn a_final_plain_restart_header_at_the_maximum_is_terminal() {
  assert_restart_header_is_terminal(true, false, RestartShape::AtMaximum).await;
}

#[tokio::test]
async fn a_final_compressed_restart_header_below_the_maximum_is_terminal() {
  assert_restart_header_is_terminal(true, true, RestartShape::BelowMaximum)
    .await;
}

#[tokio::test]
async fn a_non_final_plain_restart_header_without_its_length_is_terminal() {
  assert_restart_header_is_terminal(
    false,
    false,
    RestartShape::ExtendedLengthWithheld,
  )
  .await;
}

#[tokio::test]
async fn a_non_final_compressed_restart_header_without_its_mask_is_terminal() {
  assert_restart_header_is_terminal(false, true, RestartShape::MaskKeyWithheld)
    .await;
}

#[tokio::test]
async fn a_final_plain_restart_header_without_its_mask_is_terminal() {
  assert_restart_header_is_terminal(true, false, RestartShape::MaskKeyWithheld)
    .await;
}

#[tokio::test]
async fn a_final_compressed_restart_header_without_its_length_is_terminal() {
  assert_restart_header_is_terminal(
    true,
    true,
    RestartShape::ExtendedLengthWithheld,
  )
  .await;
}

/// Opcode and reserved-bit validation sits above the interleave guard, so an
/// open compressed message must not convert either into `InvalidFragment`.
///
/// Neither error is sticky, and neither needs to be: both are raised before the
/// base header is consumed, so a later read re-parses the same two buffered
/// bytes and fails identically. Nothing further is written and the peer stays
/// open, so a read that went back to the stream would block instead.
async fn assert_header_error_precedes_the_guard(
  first_byte: u8,
  is_expected: fn(&WebSocketError) -> bool,
) {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, b"interrupted");
  let (head, _tail) = compressed.split_at(compressed.len() / 2);

  peer
    .write_all(&raw_frame(false, true, BINARY, None, head))
    .await
    .unwrap();
  ws.read_frame()
    .await
    .expect("the first fragment decompresses");

  peer.write_all(&[first_byte, 1]).await.unwrap();

  for _ in 0..3 {
    let read = timeout(Duration::from_secs(10), ws.read_frame())
      .await
      .expect(
        "the base header stays buffered, so a repeat parse reads nothing",
      );
    let error = read.err().expect("this row is an error");
    assert!(is_expected(&error), "unexpected error: {error}");
  }
}

#[tokio::test]
async fn an_invalid_opcode_outranks_the_restart_guard() {
  assert_header_error_precedes_the_guard(0b1000_1011, |error| {
    matches!(error, WebSocketError::InvalidValue)
  })
  .await;
}

#[tokio::test]
async fn rsv2_on_a_restart_outranks_the_restart_guard() {
  assert_header_error_precedes_the_guard(0b1010_0010, |error| {
    matches!(error, WebSocketError::ReservedBitsNotZero)
  })
  .await;
}

#[tokio::test]
async fn rsv3_on_a_restart_outranks_the_restart_guard() {
  assert_header_error_precedes_the_guard(0b1001_0001, |error| {
    matches!(error, WebSocketError::ReservedBitsNotZero)
  })
  .await;
}

#[tokio::test]
async fn a_plain_message_on_a_compressed_socket_is_untouched() {
  let (mut peer, mut ws, _encoder) = client_to_server();

  peer
    .write_all(&raw_frame(true, false, TEXT, None, b"not compressed"))
    .await
    .unwrap();

  let frame = ws.read_frame().await.expect("a plain frame still reads");
  assert_eq!(frame.payload, b"not compressed");
}

#[tokio::test]
async fn rsv2_and_rsv3_are_rejected_whatever_is_negotiated() {
  for bit in [0b0010_0000, 0b0001_0000] {
    let (mut peer, mut ws, _encoder) = client_to_server();
    let mut frame = raw_frame(true, false, TEXT, None, b"x");
    frame[0] |= bit;
    peer.write_all(&frame).await.unwrap();
    drop(peer);

    assert_error(ws.read_frame().await, "Reserved bits are not zero");
  }
}

#[tokio::test]
async fn rsv1_without_a_decoder_is_rejected() {
  let (mut peer, socket) = tokio::io::duplex(1 << 16);
  let mut ws = WebSocket::after_handshake(socket, Role::Server);

  peer
    .write_all(&raw_frame(true, true, TEXT, None, b"x"))
    .await
    .unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Reserved bits are not zero");
}

#[tokio::test]
async fn rsv1_on_a_control_frame_is_rejected() {
  let (mut peer, mut ws, _encoder) = client_to_server();

  peer
    .write_all(&raw_frame(true, true, PING, None, b"x"))
    .await
    .unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Reserved bits are not zero");
}

#[tokio::test]
async fn rsv1_on_a_continuation_is_rejected() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, b"two fragments");
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(true, true, CONTINUATION, None, tail));
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  ws.read_frame().await.expect("the first fragment is legal");
  assert_error(ws.read_frame().await, "Reserved bits are not zero");
}

#[tokio::test]
async fn a_masked_compressed_frame_is_unmasked_before_decode() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  // The opt-out is what makes this row load-bearing: without the compressed
  // exception the decoder would be handed masked octets.
  ws.set_auto_apply_mask(false);
  let compressed = compress(&mut encoder, b"masked and compressed");

  peer
    .write_all(&raw_frame(
      true,
      true,
      TEXT,
      Some([1, 2, 3, 4]),
      &compressed,
    ))
    .await
    .unwrap();

  let frame = ws.read_frame().await.expect("the message decodes");
  assert_eq!(frame.payload, b"masked and compressed");
}

#[tokio::test]
async fn a_masked_plain_frame_still_honours_the_opt_out() {
  let (mut peer, mut ws, _encoder) = client_to_server();
  ws.set_auto_apply_mask(false);
  let key = [1, 2, 3, 4];

  peer
    .write_all(&raw_frame(true, false, BINARY, Some(key), b"plain"))
    .await
    .unwrap();

  let frame = ws.read_frame().await.expect("a plain frame still reads");
  let masked: Vec<u8> = b"plain"
    .iter()
    .enumerate()
    .map(|(i, b)| b ^ key[i % 4])
    .collect();
  assert_eq!(frame.payload, masked.as_slice());
}

/// The opt-out contract has to hold uniformly, which is the point of the
/// forced-unmask exception: a caller that turned auto-unmask off calls
/// `unmask()` on whatever arrives, without inspecting RSV1 first. Same payload
/// out of both, or that caller has to know which kind of frame it is holding.
#[tokio::test]
async fn the_public_unmask_yields_one_plaintext_under_the_opt_out() {
  const PAYLOAD: &[u8] = b"same bytes either way";
  const KEY: [u8; 4] = [7, 8, 9, 10];

  // Each frame outlives its socket, so the payloads asserted below are owned
  // rather than borrowed out of a buffer that could still be rewritten.
  let mut from_compressed = {
    let (mut peer, mut ws, mut encoder) = client_to_server();
    ws.set_auto_apply_mask(false);
    let compressed = compress(&mut encoder, PAYLOAD);
    peer
      .write_all(&raw_frame(true, true, BINARY, Some(KEY), &compressed))
      .await
      .unwrap();
    ws.read_frame().await.expect("the message decodes")
  };
  let mut from_plain = {
    let (mut peer, mut ws, _encoder) = client_to_server();
    ws.set_auto_apply_mask(false);
    peer
      .write_all(&raw_frame(true, false, BINARY, Some(KEY), PAYLOAD))
      .await
      .unwrap();
    ws.read_frame().await.expect("a plain frame still reads")
  };

  from_compressed.unmask();
  from_plain.unmask();

  assert_eq!(from_compressed.payload, PAYLOAD);
  assert_eq!(from_plain.payload, PAYLOAD);
}

#[tokio::test]
async fn a_decoded_frame_does_not_reserialize_as_masked() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, b"decoded");

  peer
    .write_all(&raw_frame(
      true,
      true,
      TEXT,
      Some([9, 9, 9, 9]),
      &compressed,
    ))
    .await
    .unwrap();

  let mut frame = ws.read_frame().await.expect("the message decodes");
  let mut buf = Vec::new();
  let bytes = frame.write(&mut buf);
  assert_eq!(bytes[1] & 0b1000_0000, 0, "MASK must be clear: {bytes:?}");
  // The RSV1 half of the same clear is not observable here: `fmt_head` does not
  // emit the private bit until the write path lands. `frame::tests::
  // install_decompressed_clears_rsv1` reads it directly instead.
}

/// The maximum bounds the decompressed output, which is the operand a
/// decompression bomb moves. See the conversion comment in `ReadHalf::
/// decompress`.
#[tokio::test]
async fn decompressed_output_one_below_the_maximum_is_accepted() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  ws.set_max_message_size(64);
  let compressed = compress(&mut encoder, &[b'a'; 63]);

  peer
    .write_all(&raw_frame(true, true, BINARY, None, &compressed))
    .await
    .unwrap();

  let frame = ws
    .read_frame()
    .await
    .expect("63 is under the maximum of 64");
  assert_eq!(frame.payload.len(), 63);
}

/// The maximum bounds the decompressed output; the host is strict, so a message
/// of exactly the maximum is refused.
#[tokio::test]
async fn decompressed_output_of_exactly_the_maximum_is_rejected() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  ws.set_max_message_size(64);
  let compressed = compress(&mut encoder, &[b'a'; 64]);

  peer
    .write_all(&raw_frame(true, true, BINARY, None, &compressed))
    .await
    .unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Frame too large");
}

/// The compressed wire length spends the same maximum, at the check this change
/// leaves alone.
#[tokio::test]
async fn compressed_wire_length_of_exactly_the_maximum_is_rejected() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  let compressed = compress(&mut encoder, &[b'a'; 4096]);
  ws.set_max_message_size(compressed.len());

  peer
    .write_all(&raw_frame(true, true, BINARY, None, &compressed))
    .await
    .unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Frame too large");
}

/// The decompressed operand accumulates across the message's fragments, so this
/// pair is bound to the configured maximum and not to either fragment's own
/// size. The raw socket is deliberate: `FragmentCollector` applies its own
/// cumulative check to the decompressed bytes and reports the same error, so
/// behind it neither row could say whether the codec's limit ever fired.
#[tokio::test]
async fn a_fragmented_message_one_below_the_maximum_is_accepted() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  ws.set_max_message_size(64);
  let compressed = compress(&mut encoder, &[b'a'; 63]);
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(true, false, CONTINUATION, None, tail));
  peer.write_all(&frames).await.unwrap();

  let first = ws.read_frame().await.expect("the first fragment decodes");
  let second = ws
    .read_frame()
    .await
    .expect("63 is under the maximum of 64");
  // The sum alone would still hold if the codec returned everything on the
  // final fragment, which is the cumulative premise this pair rests on.
  assert!(
    !first.payload.is_empty(),
    "the first fragment decoded nothing"
  );
  assert!(
    !second.payload.is_empty(),
    "the second fragment decoded nothing"
  );
  assert_eq!(first.payload.len() + second.payload.len(), 63);
}

/// The compressed wire length is asserted to stay below the maximum, so this
/// row cannot pass on the other operand instead -- that is its whole
/// difference from `compressed_wire_length_of_exactly_the_maximum_is_rejected`.
/// The queued frame proves the stored codec error keeps mapping to the same
/// host error without another frame being read.
#[tokio::test]
async fn a_fragmented_message_of_exactly_the_maximum_is_rejected() {
  let (mut peer, mut ws, mut encoder) = client_to_server();
  ws.set_max_message_size(64);
  let compressed = compress(&mut encoder, &[b'a'; 64]);
  assert!(
    compressed.len() < 64,
    "the wire operand must stay under the maximum: {}",
    compressed.len()
  );
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, BINARY, None, head);
  frames.extend(raw_frame(true, false, CONTINUATION, None, tail));
  frames.extend(raw_frame(true, false, BINARY, None, b"after"));
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  let first = ws
    .read_frame()
    .await
    .expect("the first fragment is under it");
  // Same premise as the accepting row: a first fragment that decoded nothing
  // would leave this proving the final fragment's size on its own.
  assert!(
    !first.payload.is_empty(),
    "the first fragment decoded nothing"
  );
  for _ in 0..3 {
    assert_error_variant!(ws.read_frame().await, WebSocketError::FrameTooLarge);
  }
}

#[tokio::test]
async fn a_codec_error_fails_every_later_read_without_reading_another_frame() {
  let (mut peer, mut ws, _encoder) = client_to_server();

  // Not a DEFLATE stream, so the decoder rejects it and this direction is done.
  let mut frames = raw_frame(true, true, BINARY, None, b"\xff\xff\xff\xff");
  // A frame the socket must never reach: if the second read consumed it, this
  // row would come back Ok.
  frames.extend(raw_frame(true, false, BINARY, None, b"after"));
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "permessage-deflate codec failed");
  assert_error(ws.read_frame().await, "permessage-deflate codec failed");
}

#[tokio::test]
async fn a_compressed_text_message_ending_mid_codepoint_is_rejected() {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  // Two of the three octets of U+20AC. Validating the compressed bytes instead
  // would decide this row on unrelated input.
  let compressed = compress(&mut encoder, b"\xe2\x82");

  peer
    .write_all(&raw_frame(true, true, TEXT, None, &compressed))
    .await
    .unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Invalid UTF-8");
}

/// Invalid after inflation rather than merely incomplete, so this row takes
/// `utf8::decode`'s `Invalid` branch where the mid-codepoint rows take
/// `Incomplete`.
#[tokio::test]
async fn a_compressed_text_message_with_an_invalid_octet_is_rejected() {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  // `0xff` is not a legal UTF-8 lead byte, so no continuation could complete it.
  let compressed = compress(&mut encoder, b"\xff");

  peer
    .write_all(&raw_frame(true, true, TEXT, None, &compressed))
    .await
    .unwrap();
  drop(peer);

  assert_error_variant!(ws.read_frame().await, WebSocketError::InvalidUTF8);
}

/// The incomplete tail exists only after inflation, and only the final
/// continuation can see it, so this is the Stage 0 `utf8-tail-fix` guard reached
/// through the decoder rather than directly.
#[tokio::test]
async fn a_fragmented_compressed_text_ending_mid_codepoint_is_rejected() {
  let (mut peer, ws, mut encoder) = client_to_server();
  let mut ws = FragmentCollector::new(ws);
  // "Hello " and two of the three octets of U+20AC.
  let compressed = compress(&mut encoder, b"Hello \xe2\x82");
  let (head, tail) = compressed.split_at(compressed.len() / 2);

  let mut frames = raw_frame(false, true, TEXT, None, head);
  frames.extend(raw_frame(true, false, CONTINUATION, None, tail));
  peer.write_all(&frames).await.unwrap();
  drop(peer);

  assert_error(ws.read_frame().await, "Invalid UTF-8");
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_compressed_message_reaches_a_split_read_half() {
  let (client, server) = agree();
  let (mut encoder, _decoder) = client.into_codecs(EncoderConfig::new());
  let (mut peer, socket) = tokio::io::duplex(1 << 16);
  let (read, write) = tokio::io::split(socket);
  let (mut ws_read, _ws_write) =
    fastwebsockets::after_handshake_split_with_permessage_deflate(
      read,
      write,
      Role::Server,
      server,
      EncoderConfig::new(),
    );
  let compressed = compress(&mut encoder, b"split and compressed");

  peer
    .write_all(&raw_frame(true, true, BINARY, None, &compressed))
    .await
    .unwrap();

  let frame = ws_read
    .read_frame(&mut |_: Frame<'_>| async { Ok::<(), std::io::Error>(()) })
    .await
    .expect("the message decodes");
  assert_eq!(frame.payload, b"split and compressed");
}

/// RFC 6455 section 5.2 says an endpoint receiving an undefined reserved bit
/// must fail the connection, so the rejection has to stick. It does, and by
/// construction rather than by a flag: the RSV check runs before the header
/// bytes are consumed, so every later read re-reads the same two bytes and
/// fails on them again instead of resynchronising onto a later frame.
///
/// The illegal frames carry no payload on purpose. With a payload, the byte left
/// in the buffer is the one a resynchronising read would parse as a header, and
/// a byte that happens to have RSV bits set -- `b'x'` is `0x78`, which has all
/// three -- makes a resynchronised read fail with this same error for an
/// unrelated reason. Empty payloads put the next frame's real header there
/// instead, so resynchronising delivers `after` and the row fails.
#[tokio::test]
async fn an_illegal_rsv1_frame_fails_every_later_read() {
  // A decoder-less socket belongs here too: it takes a different route to the
  // same rejection, and only one of the two routes leaves the header unread.
  for (opcode, decoder) in [(PING, true), (CONTINUATION, true), (TEXT, false)] {
    let (mut peer, mut ws) = if decoder {
      let (peer, ws, _encoder) = client_to_server();
      (peer, ws)
    } else {
      let (peer, socket) = tokio::io::duplex(1 << 16);
      (peer, WebSocket::after_handshake(socket, Role::Server))
    };

    let mut frames = raw_frame(true, true, opcode, None, b"");
    // A frame that must never be delivered: reaching it would mean the socket
    // resynchronised past a connection-failing error.
    frames.extend(raw_frame(true, false, BINARY, None, b"after"));
    peer.write_all(&frames).await.unwrap();
    drop(peer);

    for _ in 0..3 {
      assert_error(ws.read_frame().await, "Reserved bits are not zero");
    }
  }
}
