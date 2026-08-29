//! The send half of permessage-deflate, driven through the public API.
//!
//! Every row reads the bytes the connection actually put on a socket and parses
//! them as WebSocket frames, so opcode, FIN and RSV1 are observed rather than
//! inferred from a return value. Payloads are checked against an inflater built
//! directly on `flate2`: this crate's own `Decoder` would be the other half of
//! the same reading of RFC 7692, and two matching mistakes read exactly like a
//! correct round trip.
//!
//! What that oracle does not buy is independence from `flate2` itself, which is
//! the same limit `ws-pmd`'s own encoder rows state.

use bytes::BytesMut;
use fastwebsockets::FragmentCollector;
use fastwebsockets::Frame;
use fastwebsockets::OpCode;
use fastwebsockets::Role;
use fastwebsockets::WebSocket;
use fastwebsockets::WebSocketError;
#[cfg(feature = "unstable-split")]
use fastwebsockets::WebSocketWrite;
use flate2::Decompress;
use flate2::FlushDecompress;
use flate2::Status;
use http::header::SEC_WEBSOCKET_EXTENSIONS;
use http::HeaderMap;
use std::io;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::DuplexStream;
use tokio::io::ReadBuf;
use tokio::time::timeout;
use ws_pmd::ClientConfig;
use ws_pmd::ClientOffer;
use ws_pmd::EncoderConfig;
use ws_pmd::Negotiated;
use ws_pmd::PmdComposition;
use ws_pmd::ServerConfig;
use ws_pmd::ServerHandshake;

const TEXT: u8 = OpCode::Text as u8;
const BINARY: u8 = OpCode::Binary as u8;
const CONTINUATION: u8 = OpCode::Continuation as u8;
const PING: u8 = OpCode::Ping as u8;
const PONG: u8 = OpCode::Pong as u8;
const CLOSE: u8 = OpCode::Close as u8;

/// RFC 7692 section 7.2.1 step 3 takes this off the last fragment, so a reader
/// has to put it back before the message can end.
const TRAILER: &[u8] = &[0x00, 0x00, 0xff, 0xff];

/// RFC 7692 section 7.2.3.6: what a message that compresses to nothing carries.
const EMPTY_MESSAGE: &[u8] = &[0x00];

// ------------------------------------------------------------- the handshake

/// One real handshake, under the given configs. `Negotiated` has no public
/// constructor, so this is the only route to a codec pair.
fn agree_with(
  client_config: ClientConfig,
  server_config: ServerConfig,
) -> (Negotiated, Negotiated) {
  let mut request = HeaderMap::new();
  let offer = ClientOffer::install(client_config, &mut request)
    .expect("the request carries no other offer");
  let client = offer
    .seal(&request)
    .expect("the request is the one the offer was installed in");

  let server = ServerHandshake::accept(server_config, &request)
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

fn agree() -> (Negotiated, Negotiated) {
  agree_with(ClientConfig::new(), ServerConfig::new())
}

/// A `WebSocket` in `role`, over a socket whose written bytes can be read back.
fn socket(role: Role) -> (DuplexStream, WebSocket<DuplexStream>) {
  let (client, server) = agree();
  let negotiated = match role {
    Role::Client => client,
    Role::Server => server,
  };
  let (peer, stream) = tokio::io::duplex(1 << 16);
  let ws = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    role,
    negotiated,
    EncoderConfig::new(),
  );
  (peer, ws)
}

/// The same, without the extension negotiated.
fn plain_socket(role: Role) -> (DuplexStream, WebSocket<DuplexStream>) {
  let (peer, stream) = tokio::io::duplex(1 << 16);
  (peer, WebSocket::after_handshake(stream, role))
}

// ---------------------------------------------------------------- the capture

/// Everything written so far.
///
/// The transport is in-memory and every write in these rows has already
/// completed, so a read that finds nothing means nothing more is coming.
async fn captured(peer: &mut DuplexStream) -> Vec<u8> {
  let mut buf = BytesMut::with_capacity(1 << 16);
  loop {
    match timeout(Duration::from_millis(50), peer.read_buf(&mut buf)).await {
      Err(_elapsed) => break,
      Ok(Ok(0)) => break,
      Ok(Ok(_)) => {}
      Ok(Err(error)) => panic!("the peer end failed: {error}"),
    }
  }
  buf.to_vec()
}

/// One frame as the peer sees it.
#[derive(Debug, PartialEq, Eq)]
struct Wire {
  fin: bool,
  rsv1: bool,
  opcode: u8,
  masked: bool,
  /// Unmasked, so a row can compare payloads across both roles.
  payload: Vec<u8>,
}

/// Splits a capture into frames. Panics rather than returning an error: a
/// capture this cannot parse is a defect in what was written.
fn frames(bytes: &[u8]) -> Vec<Wire> {
  let mut out = Vec::new();
  let mut rest = bytes;
  while !rest.is_empty() {
    assert!(rest.len() >= 2, "a frame header needs two octets");
    let fin = rest[0] & 0b1000_0000 != 0;
    let rsv1 = rest[0] & 0b0100_0000 != 0;
    assert_eq!(rest[0] & 0b0011_0000, 0, "RSV2/RSV3 must stay clear");
    let opcode = rest[0] & 0x0f;
    let masked = rest[1] & 0b1000_0000 != 0;
    let (len, mut at) = match rest[1] & 0x7f {
      126 => (u16::from_be_bytes([rest[2], rest[3]]) as usize, 4),
      127 => {
        let mut eight = [0u8; 8];
        eight.copy_from_slice(&rest[2..10]);
        (u64::from_be_bytes(eight) as usize, 10)
      }
      short => (short as usize, 2),
    };
    let key = if masked {
      let key = [rest[at], rest[at + 1], rest[at + 2], rest[at + 3]];
      at += 4;
      Some(key)
    } else {
      None
    };
    let raw = &rest[at..at + len];
    let payload = match key {
      Some(key) => raw
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % 4])
        .collect(),
      None => raw.to_vec(),
    };
    out.push(Wire {
      fin,
      rsv1,
      opcode,
      masked,
      payload,
    });
    rest = &rest[at + len..];
  }
  out
}

/// The frames of one message: its data frames, with controls dropped.
fn data(frames: &[Wire]) -> Vec<&Wire> {
  frames
    .iter()
    .filter(|frame| matches!(frame.opcode, TEXT | BINARY | CONTINUATION))
    .collect()
}

/// Every data frame's payload, in order, which is the one input a
/// permessage-deflate message presents to the peer's inflater.
fn message_payload(frames: &[Wire]) -> Vec<u8> {
  data(frames)
    .iter()
    .flat_map(|frame| frame.payload.clone())
    .collect()
}

// ----------------------------------------------------------------- the oracle

/// A peer inflater built straight on `flate2`, holding history across messages.
///
/// Ported from `ws-pmd`'s own encoder rows, and independent of this crate's
/// `Decoder` for the same reason: a round trip through one implementation's two
/// halves cannot tell a correct codec from two matching mistakes.
struct Peer(Decompress);

impl Peer {
  fn new() -> Self {
    // Always 15: a wider inflater accepts every stream a narrower compressor
    // can emit, so one peer serves every negotiated width.
    Self(Decompress::new_with_window_bits(false, 15))
  }

  /// One complete message, with the stripped trailer fed back.
  ///
  /// Every fed octet must be consumed and the stream must not end. RFC 7692's
  /// tail is an empty non-final stored block, so a conforming message leaves
  /// the inflater open and waiting; `StreamEnd` means a block claimed to be the
  /// last one and the trailer was never read. Stopping at the plaintext instead
  /// -- which is all a peer needs to look correct -- lets a stream that ends
  /// early return the right bytes, so the oracle would agree with a producer
  /// that is wrong. See `the_peer_oracle_rejects_a_message_whose_first_block_is_final`.
  fn accept(&mut self, wire: &[u8]) -> Result<Vec<u8>, String> {
    let mut fed = wire.to_vec();
    fed.extend_from_slice(TRAILER);
    let mut out = Vec::new();
    let mut input = fed.as_slice();
    while !input.is_empty() {
      out.reserve(1 << 16);
      let before = (self.0.total_in(), self.0.total_out());
      let status = self
        .0
        .decompress_vec(input, &mut out, FlushDecompress::None)
        .map_err(|error| error.to_string())?;
      let consumed =
        usize::try_from(self.0.total_in() - before.0).expect("fits");
      let produced = self.0.total_out() - before.1;
      input = &input[consumed..];
      if status == Status::StreamEnd {
        return Err(format!(
          "the stream ended with {} octets unread",
          input.len()
        ));
      }
      if consumed == 0 && produced == 0 {
        return Err(format!(
          "no progress with {} octets left to read",
          input.len()
        ));
      }
    }
    Ok(out)
  }
}

/// The oracle without those two checks: it stops at the first round that makes
/// no progress and asks nothing about what is left over.
///
/// One row uses it, to show what the checks buy.
fn permissively(wire: &[u8]) -> Result<Vec<u8>, String> {
  let mut inflater = Decompress::new_with_window_bits(false, 15);
  let mut fed = wire.to_vec();
  fed.extend_from_slice(TRAILER);
  let mut out = Vec::new();
  let mut input = fed.as_slice();
  while !input.is_empty() {
    out.reserve(1 << 16);
    let before = (inflater.total_in(), inflater.total_out());
    inflater
      .decompress_vec(input, &mut out, FlushDecompress::None)
      .map_err(|error| error.to_string())?;
    let consumed =
      usize::try_from(inflater.total_in() - before.0).expect("fits");
    let produced = inflater.total_out() - before.1;
    input = &input[consumed..];
    if consumed == 0 && produced == 0 {
      break;
    }
  }
  Ok(out)
}

/// One message read by a peer that holds no history, for the rows about what a
/// single message carries on its own.
fn once(wire: &[u8]) -> Vec<u8> {
  Peer::new().accept(wire).expect("a valid deflate stream")
}

// ------------------------------------------------------- the controlled sink

/// What the sink does once its budget is spent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
  /// Never completes, so the caller's future can be cancelled mid-frame.
  Stall,
  /// Fails, which is the other way a frame ends up partly written.
  Fail,
}

#[derive(Default)]
struct Sink {
  budget: usize,
  written: Vec<u8>,
  /// Every transport call, so a row can assert a later write never reached it.
  touches: usize,
  /// Only the vectored ones. `poll_write_vectored` has a default impl that
  /// forwards to `poll_write`, so counting transport calls alone cannot tell
  /// which branch of the serializer ran.
  writev_touches: usize,
}

/// What the transport does once its budget is spent. Shared, because writing,
/// writing vectored and flushing can each be the call that finds it empty.
fn spent<T>(after: After) -> Poll<Result<T, io::Error>> {
  match after {
    After::Stall => Poll::Pending,
    After::Fail => {
      Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "sink")))
    }
  }
}

/// A transport that accepts `budget` octets and then stalls or fails.
///
/// Cloneable because the rows need to read the log while the connection still
/// owns the transport, and the split half has no `into_inner`.
#[derive(Clone)]
struct Controlled {
  after: After,
  sink: std::sync::Arc<std::sync::Mutex<Sink>>,
}

impl Controlled {
  fn new(budget: usize, after: After) -> Self {
    Self {
      after,
      sink: std::sync::Arc::new(std::sync::Mutex::new(Sink {
        budget,
        ..Sink::default()
      })),
    }
  }

  fn touches(&self) -> usize {
    self
      .sink
      .lock()
      .expect("no row panics while holding it")
      .touches
  }

  /// Spend whatever is left, so the *next* transport call is the one that finds
  /// the budget empty. A row that wants to fail one specific call cannot get
  /// there by choosing a budget: that would mean predicting a compressed frame's
  /// length.
  fn exhaust(&self) {
    self
      .sink
      .lock()
      .expect("no row panics while holding it")
      .budget = 0;
  }

  fn writev_touches(&self) -> usize {
    self
      .sink
      .lock()
      .expect("no row panics while holding it")
      .writev_touches
  }

  fn written(&self) -> Vec<u8> {
    self
      .sink
      .lock()
      .expect("no row panics while holding it")
      .written
      .clone()
  }
}

impl AsyncWrite for Controlled {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<Result<usize, io::Error>> {
    let after = self.after;
    let mut sink = self.sink.lock().expect("no row panics while holding it");
    sink.touches += 1;
    if sink.budget == 0 {
      return spent(after);
    }
    let take = buf.len().min(sink.budget);
    sink.written.extend_from_slice(&buf[..take]);
    sink.budget -= take;
    Poll::Ready(Ok(take))
  }

  fn poll_write_vectored(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    bufs: &[io::IoSlice<'_>],
  ) -> Poll<Result<usize, io::Error>> {
    let after = self.after;
    let mut sink = self.sink.lock().expect("no row panics while holding it");
    sink.touches += 1;
    sink.writev_touches += 1;
    if sink.budget == 0 {
      return spent(after);
    }
    let mut wrote = 0;
    for buf in bufs {
      let take = buf.len().min(sink.budget);
      sink.written.extend_from_slice(&buf[..take]);
      sink.budget -= take;
      wrote += take;
      if sink.budget == 0 {
        break;
      }
    }
    Poll::Ready(Ok(wrote))
  }

  /// The method above reads past the first slice when the budget allows, which
  /// is what a real vectored transport may do. It is not what any row here
  /// measures -- `write_vectored` calls `poll_write_vectored` without consulting
  /// this -- so nothing pins the hint either way.
  fn is_write_vectored(&self) -> bool {
    true
  }

  fn poll_flush(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), io::Error>> {
    let after = self.after;
    let mut sink = self.sink.lock().expect("no row panics while holding it");
    sink.touches += 1;
    if sink.budget == 0 {
      return spent(after);
    }
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
  ) -> Poll<Result<(), io::Error>> {
    Poll::Ready(Ok(()))
  }
}

/// Immediate EOF. The connection type wants a reader; no row here reads.
impl AsyncRead for Controlled {
  fn poll_read(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    _buf: &mut ReadBuf<'_>,
  ) -> Poll<Result<(), io::Error>> {
    Poll::Ready(Ok(()))
  }
}

/// The transport and the connection over it: the rows need both, and the split
/// half has no `into_inner` to recover one from the other.
fn controlled(
  after: After,
  budget: usize,
) -> (Controlled, WebSocket<Controlled>) {
  let (_client, server) = agree();
  let sink = Controlled::new(budget, after);
  let ws = WebSocket::after_handshake_with_permessage_deflate(
    sink.clone(),
    Role::Server,
    server,
    EncoderConfig::new(),
  );
  (sink, ws)
}

// ------------------------------------------------------------- gate-wire-shape

#[tokio::test]
async fn a_final_only_message_is_one_frame_with_fin_and_rsv1() {
  let (mut peer, mut ws) = socket(Role::Server);
  let payload = b"a final-only compressed message".repeat(4);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(&payload)
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 1, "one fragment is one frame");
  assert!(wire[0].fin, "a final-only message ends on its first frame");
  assert!(
    wire[0].rsv1,
    "RFC 7692 section 6 marks the first data frame"
  );
  assert_eq!(wire[0].opcode, BINARY);
  assert_eq!(once(&wire[0].payload), payload);
}

#[tokio::test]
async fn a_two_fragment_message_sets_rsv1_only_on_the_first() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"the first half ")
    .await
    .expect("the socket accepts it")
    .write_final_fragment(b"and the second")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 2);
  assert_eq!(
    (wire[0].fin, wire[0].rsv1, wire[0].opcode),
    (false, true, TEXT)
  );
  assert_eq!(
    (wire[1].fin, wire[1].rsv1, wire[1].opcode),
    (true, false, CONTINUATION),
    "a continuation carries neither the message's opcode nor its bit"
  );
  assert_eq!(
    once(&message_payload(&wire)),
    b"the first half and the second"
  );
}

#[tokio::test]
async fn a_three_fragment_message_continues_and_then_ends() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"one ")
    .await
    .expect("the socket accepts it")
    .write_non_final_fragment(b"two ")
    .await
    .expect("the socket accepts it")
    .write_final_fragment(b"three")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire
      .iter()
      .map(|frame| (frame.fin, frame.rsv1, frame.opcode))
      .collect::<Vec<_>>(),
    vec![
      (false, true, BINARY),
      (false, false, CONTINUATION),
      (true, false, CONTINUATION),
    ]
  );
  assert_eq!(once(&message_payload(&wire)), b"one two three");
}

#[tokio::test]
async fn an_empty_non_final_fragment_is_still_a_frame() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"before")
    .await
    .expect("the socket accepts it")
    .write_non_final_fragment(b"")
    .await
    .expect("the socket accepts it")
    .write_final_fragment(b"after")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire.len(),
    3,
    "an empty payload is a boundary the host declared, not permission to drop it"
  );
  assert_eq!(wire[1].opcode, CONTINUATION);
  assert!(!wire[1].fin);
  assert_eq!(once(&message_payload(&wire)), b"beforeafter");
}

/// `gate-wire-shape`: the empty final fragment of a *fragmented* message. The
/// other empty-final row is a fresh message that is empty, which never reaches
/// the Continuation path, so nothing proved a final empty Continuation frame
/// survives -- or that it still restores the writer.
#[tokio::test]
async fn an_empty_final_fragment_ends_a_fragmented_message() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"the whole payload")
    .await
    .expect("the socket accepts it")
    .write_final_fragment(b"")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire
      .iter()
      .map(|frame| (frame.fin, frame.rsv1, frame.opcode))
      .collect::<Vec<_>>(),
    vec![(false, true, BINARY), (true, false, CONTINUATION)],
    "the empty fragment is the frame that carries FIN"
  );
  assert_eq!(once(&message_payload(&wire)), b"the whole payload");

  ws.write_frame(Frame::binary(b"plain".to_vec().into()))
    .await
    .expect("an empty final fragment restores the ordinary routes");
}

#[tokio::test]
async fn an_empty_message_is_the_rfc_single_octet() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_final_fragment(b"")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 1);
  assert_eq!(
    wire[0].payload, EMPTY_MESSAGE,
    "RFC 7692 section 7.2.3.6 spells the empty message"
  );
  assert!(once(&wire[0].payload).is_empty());
}

// --------------------------------------------------------- gate-public-consumer

/// One message, written through each public surface. `fragmented` picks the
/// shape, because a final-only message never enters the Continuation path and
/// comparing the surfaces on one shape says nothing about the other.
async fn every_public_write_surface_streams(fragmented: bool) {
  let unsplit = {
    let (mut peer, mut ws) = socket(Role::Server);
    let writer = ws
      .begin_compressed_message(OpCode::Text)
      .expect("the extension is negotiated");
    let writer = if fragmented {
      writer
        .write_non_final_fragment(b"shared ")
        .await
        .expect("the socket accepts it")
    } else {
      writer
    };
    writer
      .write_final_fragment(tail(fragmented))
      .await
      .expect("the socket accepts it");
    captured(&mut peer).await
  };

  let collector = {
    let (mut peer, ws) = socket(Role::Server);
    let mut ws = FragmentCollector::new(ws);
    let writer = ws
      .begin_compressed_message(OpCode::Text)
      .expect("the extension is negotiated");
    let writer = if fragmented {
      writer
        .write_non_final_fragment(b"shared ")
        .await
        .expect("the socket accepts it")
    } else {
      writer
    };
    writer
      .write_final_fragment(tail(fragmented))
      .await
      .expect("the socket accepts it");
    captured(&mut peer).await
  };

  assert_eq!(
    unsplit, collector,
    "the collector delegates to the same writer"
  );

  #[cfg(feature = "unstable-split")]
  {
    let split = {
      let (_client, server) = agree();
      let (mut peer, stream) = tokio::io::duplex(1 << 16);
      let (_read, mut write): (_, WebSocketWrite<DuplexStream>) =
        fastwebsockets::after_handshake_split_with_permessage_deflate(
          tokio::io::empty(),
          stream,
          Role::Server,
          server,
          EncoderConfig::new(),
        );
      let writer = write
        .begin_compressed_message(OpCode::Text)
        .expect("the extension is negotiated");
      let writer = if fragmented {
        writer
          .write_non_final_fragment(b"shared ")
          .await
          .expect("the socket accepts it")
      } else {
        writer
      };
      writer
        .write_final_fragment(tail(fragmented))
        .await
        .expect("the socket accepts it");
      captured(&mut peer).await
    };
    assert_eq!(unsplit, split, "so does the split half");
  }

  assert_eq!(once(&message_payload(&frames(&unsplit))), b"shared payload");
}

/// The bytes the last fragment carries, so both shapes spell one message.
fn tail(fragmented: bool) -> &'static [u8] {
  if fragmented {
    b"payload"
  } else {
    b"shared payload"
  }
}

#[tokio::test]
async fn every_public_write_surface_streams_a_fragmented_message() {
  every_public_write_surface_streams(true).await;
}

#[tokio::test]
async fn every_public_write_surface_streams_a_final_only_message() {
  every_public_write_surface_streams(false).await;
}

// ---------------------------------------------------------------- gate-context

/// `gate-context`: the writer's own history contract across takeover, role and
/// message shape -- all three axes the gate names, because none of them is
/// implied by the others.
///
/// Which config knob governs depends on which side writes, so the row reads the
/// negotiated result back and fails if the handshake did not give this side the
/// setting the cell is about. Choosing the wrong knob would otherwise measure a
/// neighbouring cell twice and report the matrix full.
async fn context_cell(role: Role, takeover: bool, fragmented: bool) {
  let (client_config, server_config) = match (takeover, role) {
    (true, _) => (ClientConfig::new(), ServerConfig::new()),
    (false, Role::Client) => (
      ClientConfig::new().client_no_context_takeover(true),
      ServerConfig::new(),
    ),
    (false, Role::Server) => (
      ClientConfig::new(),
      ServerConfig::new().server_no_context_takeover(true),
    ),
  };
  let (client, server) = agree_with(client_config, server_config);
  let negotiated = match role {
    Role::Client => client,
    Role::Server => server,
  };
  assert_eq!(
    !negotiated.local_no_context_takeover(),
    takeover,
    "the handshake gave the writing side the history setting this cell is about"
  );

  let (mut peer, stream) = tokio::io::duplex(1 << 16);
  let mut ws = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    role,
    negotiated,
    EncoderConfig::new(),
  );
  let payload =
    b"a sentence that repeats itself, a sentence that repeats itself";

  for _ in 0..2 {
    let writer = ws
      .begin_compressed_message(OpCode::Binary)
      .expect("the extension is negotiated");
    let writer = if fragmented {
      writer
        .write_non_final_fragment(&payload[..20])
        .await
        .expect("the socket accepts it")
    } else {
      writer
    };
    let tail: &[u8] = if fragmented { &payload[20..] } else { payload };
    writer
      .write_final_fragment(tail)
      .await
      .expect("the socket accepts it");
  }

  let wire = frames(&captured(&mut peer).await);
  let per_message = if fragmented { 2 } else { 1 };
  assert_eq!(
    wire.len(),
    per_message * 2,
    "two messages, whatever the shape"
  );
  let (first, second) = wire.split_at(per_message);
  let first = message_payload(first);
  let second = message_payload(second);

  let mut holding = Peer::new();
  assert_eq!(holding.accept(&first).expect("valid"), payload);
  assert_eq!(
    holding.accept(&second).expect("valid"),
    payload,
    "a peer that saw the first message decodes the second either way"
  );

  let standalone = Peer::new().accept(&second).as_deref() == Ok(&payload[..]);
  assert_eq!(
    standalone, !takeover,
    "whether the second message stands alone is exactly what takeover decides"
  );
  assert_eq!(
    once(&first),
    payload,
    "and the first message always stands alone, so fragments inside one \
     message share a stream regardless"
  );
}

#[tokio::test]
async fn context_server_takeover_fragmented() {
  context_cell(Role::Server, true, true).await;
}

#[tokio::test]
async fn context_server_takeover_final_only() {
  context_cell(Role::Server, true, false).await;
}

#[tokio::test]
async fn context_server_no_takeover_fragmented() {
  context_cell(Role::Server, false, true).await;
}

#[tokio::test]
async fn context_server_no_takeover_final_only() {
  context_cell(Role::Server, false, false).await;
}

#[tokio::test]
async fn context_client_takeover_fragmented() {
  context_cell(Role::Client, true, true).await;
}

#[tokio::test]
async fn context_client_takeover_final_only() {
  context_cell(Role::Client, true, false).await;
}

#[tokio::test]
async fn context_client_no_takeover_fragmented() {
  context_cell(Role::Client, false, true).await;
}

#[tokio::test]
async fn context_client_no_takeover_final_only() {
  context_cell(Role::Client, false, false).await;
}

// ------------------------------------------------------------------- gate-mask

#[tokio::test]
async fn a_client_masks_the_compressed_payload() {
  let (mut peer, mut ws) = socket(Role::Client);
  let payload = b"masked after compression, per RFC 6455 section 5.3";

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(&payload[..10])
    .await
    .expect("the socket accepts it")
    .write_final_fragment(&payload[10..])
    .await
    .expect("the socket accepts it");

  let raw = captured(&mut peer).await;
  let wire = frames(&raw);
  assert!(wire.iter().all(|frame| frame.masked), "a client masks");
  // `frames` unmasks, so recovering the payload is unmask-then-inflate.
  assert_eq!(once(&message_payload(&wire)), payload);
  assert!(
    !raw
      .windows(wire[0].payload.len())
      .any(|window| window == wire[0].payload),
    "the compressed octets do not appear unmasked anywhere on the wire"
  );
}

#[tokio::test]
async fn a_server_does_not_mask() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(b"unmasked from a server")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert!(
    !wire[0].masked,
    "RFC 6455 section 5.1 forbids a masked server frame"
  );
  assert_eq!(once(&wire[0].payload), b"unmasked from a server");
}

#[tokio::test]
async fn masking_follows_the_connection_setting() {
  let (mut peer, mut ws) = socket(Role::Client);
  ws.set_auto_apply_mask(false);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(b"the caller turned masking off")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert!(
    !wire[0].masked,
    "the compressed route reads the same setting the plain one does"
  );
  assert_eq!(once(&wire[0].payload), b"the caller turned masking off");
}

// ------------------------------------------------------- the terminal contract

/// One route that must refuse before it reaches the transport.
///
/// Bounded, because several of these rows drive a sink that never completes: an
/// ungated route blocks there instead of returning, and a suite that hangs
/// reports nothing at all. The bound turns that into a named failing row.
async fn refuses(
  route: &str,
  call: impl std::future::Future<Output = Result<(), WebSocketError>>,
) {
  match timeout(Duration::from_millis(200), call).await {
    Err(_elapsed) => panic!("{route} reached the transport and blocked"),
    Ok(Ok(())) => panic!("{route} succeeded"),
    Ok(Err(WebSocketError::UnfinishedCompressedMessage)) => {}
    Ok(Err(other)) => panic!("{route} was refused, but as {other:?}"),
  }
}

/// Every ordinary output route, on a connection whose compressed message never
/// finished. None of them may reach the transport.
async fn every_route_is_terminal<S>(ws: &mut WebSocket<S>)
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  refuses(
    "a plain frame",
    ws.write_frame(Frame::binary(b"plain".to_vec().into())),
  )
  .await;
  refuses("a pong", ws.write_frame(Frame::pong(b"".to_vec().into()))).await;
  // Refused loudly, and not as the silent `Ok` that a connection which already
  // sent a Close returns for a second one.
  refuses("a close", ws.write_frame(Frame::close(1000, b""))).await;
  refuses("flush", ws.flush()).await;
  assert!(matches!(
    ws.begin_compressed_message(OpCode::Text).err(),
    Some(WebSocketError::UnfinishedCompressedMessage)
  ));
}

#[cfg(feature = "unstable-split")]
/// The same for the split half, whose `flush` reaches the stream directly.
async fn every_split_route_is_terminal<S>(ws: &mut WebSocketWrite<S>)
where
  S: AsyncWrite + Unpin,
{
  refuses(
    "a plain frame",
    ws.write_frame(Frame::binary(b"plain".to_vec().into())),
  )
  .await;
  refuses("a close", ws.write_frame(Frame::close(1000, b""))).await;
  refuses("flush", ws.flush()).await;
  assert!(matches!(
    ws.begin_compressed_message(OpCode::Text).err(),
    Some(WebSocketError::UnfinishedCompressedMessage)
  ));
}

// ---------------------------------------------------------------- gate-control

#[tokio::test]
async fn a_control_frame_interleaves_without_moving_the_message() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"before the ping ")
    .await
    .expect("the socket accepts it")
    .write_control_frame(Frame::ping(b"ping".to_vec().into()))
    .await
    .expect("a control frame may interleave")
    .write_control_frame(Frame::pong(b"pong".to_vec().into()))
    .await
    .expect("so may a second")
    .write_final_fragment(b"after it")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire
      .iter()
      .map(|frame| (frame.fin, frame.rsv1, frame.opcode))
      .collect::<Vec<_>>(),
    vec![
      (false, true, TEXT),
      (true, false, PING),
      (true, false, PONG),
      (true, false, CONTINUATION),
    ]
  );
  assert_eq!(
    once(&message_payload(&wire)),
    b"before the ping after it",
    "the controls are not part of the message and did not move the compressor"
  );
}

#[tokio::test]
async fn a_data_opcode_is_not_a_control_frame() {
  let (mut peer, mut ws) = socket(Role::Server);
  let writer = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated");

  let refused = writer
    .write_control_frame(Frame::binary(b"not a control frame".to_vec().into()))
    .await;
  assert!(matches!(refused.err(), Some(WebSocketError::InvalidValue)));

  every_route_is_terminal(&mut ws).await;
  assert!(
    captured(&mut peer).await.is_empty(),
    "the refused frame never reached the transport"
  );
}

#[tokio::test]
async fn a_control_frame_may_not_be_fragmented() {
  let (mut peer, mut ws) = socket(Role::Server);
  let writer = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated");

  let refused = writer
    .write_control_frame(Frame::new(
      false,
      OpCode::Ping,
      None,
      b"unfinished".to_vec().into(),
    ))
    .await;
  assert!(matches!(
    refused.err(),
    Some(WebSocketError::ControlFrameFragmented)
  ));
  // The error alone would also be returned by a writer that put the illegal
  // frame on the wire first, so the refusal is only worth as much as this.
  assert!(
    captured(&mut peer).await.is_empty(),
    "the frame was refused before the transport, not after"
  );
  every_route_is_terminal(&mut ws).await;
}

/// `gate-begin-errors`: an ordinary Close, with no compressed message open, is
/// the `ConnectionClosed` case. The existing Close row is the other one -- a
/// Close accepted through the guard, where the unresolved bit is armed too and
/// is reported first.
#[tokio::test]
async fn begin_after_an_ordinary_close_is_connection_closed() {
  let (mut peer, mut ws) = socket(Role::Server);
  ws.write_frame(Frame::close(1000, b""))
    .await
    .expect("the socket accepts a close on a clean writer");

  let refused = ws.begin_compressed_message(OpCode::Text);
  assert!(matches!(
    refused.err(),
    Some(WebSocketError::ConnectionClosed)
  ));

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire.iter().map(|frame| frame.opcode).collect::<Vec<_>>(),
    vec![CLOSE],
    "the refused begin added nothing after the close"
  );
}

#[tokio::test]
async fn a_close_inside_a_message_stops_every_later_fragment() {
  let (mut peer, mut ws) = socket(Role::Server);

  let refused = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"opened")
    .await
    .expect("the socket accepts it")
    .write_control_frame(Frame::close(1000, b""))
    .await
    .expect("a Close is a control frame")
    .write_final_fragment(b"never sent")
    .await;

  assert!(matches!(refused, Err(WebSocketError::ConnectionClosed)));
  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire.iter().map(|frame| frame.opcode).collect::<Vec<_>>(),
    vec![TEXT, CLOSE],
    "the final fragment is absent from the wire"
  );
  every_route_is_terminal(&mut ws).await;
}

// ----------------------------------------------------------- gate-begin-errors

#[tokio::test]
async fn beginning_needs_a_text_or_binary_opcode() {
  let (mut peer, mut ws) = socket(Role::Server);

  for opcode in [
    OpCode::Continuation,
    OpCode::Ping,
    OpCode::Pong,
    OpCode::Close,
  ] {
    assert!(
      matches!(
        ws.begin_compressed_message(opcode).err(),
        Some(WebSocketError::InvalidValue)
      ),
      "{opcode:?} does not start a message"
    );
  }

  assert!(
    captured(&mut peer).await.is_empty(),
    "a refused begin writes nothing"
  );
  ws.begin_compressed_message(OpCode::Binary)
    .expect("nothing was reserved, so the connection is untouched")
    .write_final_fragment(b"still usable")
    .await
    .expect("the socket accepts it");
  assert_eq!(
    once(&message_payload(&frames(&captured(&mut peer).await))),
    b"still usable"
  );
}

#[tokio::test]
async fn beginning_needs_a_negotiated_encoder() {
  let (mut peer, mut ws) = plain_socket(Role::Server);

  assert!(matches!(
    ws.begin_compressed_message(OpCode::Text).err(),
    Some(WebSocketError::PermessageDeflateNotNegotiated)
  ));

  ws.write_frame(Frame::binary(b"plain still works".to_vec().into()))
    .await
    .expect("nothing was reserved");
  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 1);
  assert!(
    !wire[0].rsv1,
    "an uncompressed connection never sets the bit"
  );
}

// -------------------------------------------------------- gate-success-restores

#[tokio::test]
async fn only_a_finished_message_restores_the_writer() {
  let (mut peer, mut ws) = socket(Role::Server);

  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(b"first")
    .await
    .expect("the socket accepts it");

  ws.write_frame(Frame::binary(b"plain".to_vec().into()))
    .await
    .expect("the writer is back");
  ws.flush().await.expect("and so is flush");
  ws.begin_compressed_message(OpCode::Binary)
    .expect("and another message may start")
    .write_final_fragment(b"second")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire
      .iter()
      .map(|frame| (frame.rsv1, frame.opcode))
      .collect::<Vec<_>>(),
    vec![(true, BINARY), (false, BINARY), (true, BINARY)],
    "the plain frame between them carries no bit"
  );
  let mut holding = Peer::new();
  assert_eq!(holding.accept(&wire[0].payload).expect("valid"), b"first");
  assert_eq!(wire[1].payload, b"plain", "and was not compressed");
  assert_eq!(holding.accept(&wire[2].payload).expect("valid"), b"second");
}

// ------------------------------------------------------------ gate-drop-forget

#[tokio::test]
async fn dropping_before_the_first_fragment_is_terminal() {
  let (mut peer, mut ws) = socket(Role::Server);
  drop(
    ws.begin_compressed_message(OpCode::Text)
      .expect("the extension is negotiated"),
  );

  every_route_is_terminal(&mut ws).await;
  assert!(
    captured(&mut peer).await.is_empty(),
    "nothing was ever written"
  );
}

#[tokio::test]
async fn dropping_after_a_committed_fragment_is_terminal() {
  let (mut peer, mut ws) = socket(Role::Server);
  let writer = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"an opening the peer is now waiting on")
    .await
    .expect("the socket accepts it");
  drop(writer);

  every_route_is_terminal(&mut ws).await;
  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 1, "only the fragment that was committed");
  assert!(!wire[0].fin);
}

#[tokio::test]
async fn forgetting_the_writer_is_terminal() {
  let (_peer, mut ws) = socket(Role::Server);
  let writer = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated");
  std::mem::forget(writer);

  every_route_is_terminal(&mut ws).await;
}

#[tokio::test]
async fn dropping_a_pending_write_is_terminal() {
  let (sink, mut ws) = controlled(After::Stall, 2);
  let writer = ws
    .begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated");

  let cancelled = timeout(
    Duration::from_millis(60),
    writer.write_non_final_fragment(b"a fragment the sink never finishes"),
  )
  .await;
  assert!(cancelled.is_err(), "the sink never completes the frame");
  let written = sink.written();
  assert_eq!(
    written.len(),
    2,
    "the header the sink budgeted for, and no more"
  );
  assert_eq!(
    written[0], 0b0100_0010,
    "FIN clear, RSV1 set, Binary -- a fragment the peer is now waiting on"
  );

  let before = sink.touches();
  every_route_is_terminal(&mut ws).await;
  assert_eq!(
    sink.touches(),
    before,
    "no later route reached the transport"
  );
}

// --------------------------------------------------------------- gate-cancel-io

async fn an_interrupted_write_is_terminal(after: After, vectored: bool) {
  let (sink, mut ws) = controlled(after, 2);
  ws.set_writev(vectored);
  ws.set_writev_threshold(0);

  let writer = ws
    .begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated");
  let attempt = timeout(
    Duration::from_millis(60),
    writer.write_non_final_fragment(b"a fragment the sink interrupts"),
  )
  .await;
  match after {
    After::Stall => assert!(attempt.is_err(), "a stalled write never returns"),
    After::Fail => assert!(matches!(
      attempt.expect("a failing sink returns"),
      Err(WebSocketError::IoError(_))
    )),
  }
  assert!(
    !sink.written().is_empty(),
    "a prefix reached the peer, which is why this is unrecoverable"
  );
  assert_eq!(
    sink.writev_touches() > 0,
    vectored,
    "the interrupted frame went through the branch this row is named for"
  );

  let before = sink.touches();
  every_route_is_terminal(&mut ws).await;
  assert_eq!(sink.touches(), before, "and nothing reached it afterwards");
}

#[tokio::test]
async fn a_cancelled_buffered_write_is_terminal() {
  an_interrupted_write_is_terminal(After::Stall, false).await;
}

#[tokio::test]
async fn a_cancelled_vectored_write_is_terminal() {
  an_interrupted_write_is_terminal(After::Stall, true).await;
}

#[tokio::test]
async fn a_failed_buffered_write_is_terminal() {
  an_interrupted_write_is_terminal(After::Fail, false).await;
}

#[tokio::test]
async fn a_failed_vectored_write_is_terminal() {
  an_interrupted_write_is_terminal(After::Fail, true).await;
}

#[cfg(feature = "unstable-split")]
async fn an_interrupted_split_write_is_terminal(after: After, vectored: bool) {
  let (_client, server) = agree();
  let sink = Controlled::new(2, after);
  let (_read, mut write) =
    fastwebsockets::after_handshake_split_with_permessage_deflate(
      tokio::io::empty(),
      sink.clone(),
      Role::Server,
      server,
      EncoderConfig::new(),
    );
  write.set_writev(vectored);
  write.set_writev_threshold(0);

  let writer = write
    .begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated");
  let attempt = timeout(
    Duration::from_millis(60),
    writer.write_non_final_fragment(b"a fragment the sink interrupts"),
  )
  .await;
  match after {
    After::Stall => assert!(attempt.is_err()),
    After::Fail => assert!(matches!(
      attempt.expect("a failing sink returns"),
      Err(WebSocketError::IoError(_))
    )),
  }

  assert_eq!(
    sink.writev_touches() > 0,
    vectored,
    "the interrupted frame went through the branch this row is named for"
  );

  let before = sink.touches();
  every_split_route_is_terminal(&mut write).await;
  assert_eq!(
    sink.touches(),
    before,
    "the split half's own flush is gated too"
  );
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_cancelled_buffered_split_write_is_terminal() {
  an_interrupted_split_write_is_terminal(After::Stall, false).await;
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_cancelled_vectored_split_write_is_terminal() {
  an_interrupted_split_write_is_terminal(After::Stall, true).await;
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_failed_buffered_split_write_is_terminal() {
  an_interrupted_split_write_is_terminal(After::Fail, false).await;
}

#[cfg(feature = "unstable-split")]
#[tokio::test]
async fn a_failed_vectored_split_write_is_terminal() {
  an_interrupted_split_write_is_terminal(After::Fail, true).await;
}

// ------------------------------------------------------------- guard-flush

#[tokio::test]
async fn the_guards_flush_reaches_the_transport_and_the_message_continues() {
  let (sink, mut ws) = controlled(After::Fail, 1 << 16);
  let writer = ws
    .begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"before the flush ")
    .await
    .expect("the socket accepts it");

  let before = sink.touches();
  let writer = writer
    .flush()
    .await
    .expect("the guard's flush is the route to a buffered transport");
  assert!(
    sink.touches() > before,
    "the connection's own flush is refused while a message is open, so this is \
     the only route that could have reached the transport"
  );

  writer
    .write_final_fragment(b"after it")
    .await
    .expect("and the message continues through its own flush");

  let wire = frames(&sink.written());
  assert_eq!(
    wire
      .iter()
      .map(|frame| (frame.fin, frame.rsv1, frame.opcode))
      .collect::<Vec<_>>(),
    vec![(false, true, BINARY), (true, false, CONTINUATION)],
    "the flush put no frame of its own on the wire"
  );
  assert_eq!(once(&message_payload(&wire)), b"before the flush after it");
}

async fn an_interrupted_guard_flush_is_terminal(after: After) {
  let (sink, mut ws) = controlled(after, 1 << 16);
  let writer = ws
    .begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"a fragment that arrives")
    .await
    .expect("the socket accepts it");

  sink.exhaust();
  let attempt = timeout(Duration::from_millis(60), writer.flush()).await;
  match after {
    After::Stall => assert!(attempt.is_err(), "a stalled flush never returns"),
    After::Fail => assert!(matches!(
      attempt.expect("a failing sink returns").err(),
      Some(WebSocketError::IoError(_))
    )),
  }

  // `flush` takes the writer by value, so either outcome has dropped it without
  // a final fragment -- which is the same terminal state as a failed write.
  let before = sink.touches();
  every_route_is_terminal(&mut ws).await;
  assert_eq!(sink.touches(), before, "and nothing reached it afterwards");
}

#[tokio::test]
async fn a_cancelled_guard_flush_is_terminal() {
  an_interrupted_guard_flush_is_terminal(After::Stall).await;
}

#[tokio::test]
async fn a_failed_guard_flush_is_terminal() {
  an_interrupted_guard_flush_is_terminal(After::Fail).await;
}

// ------------------------------------------------------------ the oracle's own control

#[tokio::test]
async fn the_peer_oracle_rejects_a_message_whose_first_block_is_final() {
  let (mut peer, mut ws) = socket(Role::Server);
  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(b"Hello")
    .await
    .expect("the socket accepts it");
  let wire = frames(&captured(&mut peer).await);

  let mut early = wire[0].payload.clone();
  early[0] |= 0b0000_0001; // BFINAL on the first block

  // This row pins the pair of checks in `accept`, not either one: `StreamEnd`
  // fires on the first block, and with that check gone the next iteration makes
  // no progress, so the other one refuses the same input. Removing both does not
  // fail this row -- `while !input.is_empty()` then has no termination condition
  // and it hangs instead. Measured all three ways at 7bd253be.

  assert_eq!(
    permissively(&early).as_deref(),
    Ok(&b"Hello"[..]),
    "an oracle that stops at the plaintext calls this message correct"
  );
  assert!(
    Peer::new().accept(&early).is_err(),
    "and this one does not, because the appended trailer went unread"
  );
  assert_eq!(
    once(&wire[0].payload),
    b"Hello",
    "while the message the writer actually produced still decodes"
  );
}

// ---------------------------------------------------------- gate-decoded-clear

/// A frame written octet by octet, because RSV1 is not reachable through
/// `Frame`'s public constructors and this row is about that bit.
fn raw_frame(rsv1: bool, opcode: u8, key: [u8; 4], payload: &[u8]) -> Vec<u8> {
  let mut out = vec![0b1000_0000 | (u8::from(rsv1) << 6) | opcode];
  assert!(payload.len() < 126, "the row keeps its payloads short");
  out.push(0b1000_0000 | payload.len() as u8);
  out.extend_from_slice(&key);
  out.extend(
    payload
      .iter()
      .enumerate()
      .map(|(i, byte)| byte ^ key[i % 4]),
  );
  out
}

#[tokio::test]
async fn a_decoded_frame_reserializes_without_rsv1() {
  let (client, server) = agree();
  let (mut peer, stream) = tokio::io::duplex(1 << 16);
  let mut ws = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    Role::Server,
    server,
    EncoderConfig::new(),
  );

  let (mut encoder, _decoder) = client.into_codecs(EncoderConfig::new());
  let compressed = encoder
    .prepare_message(b"an echo")
    .expect("a fresh encoder")
    .commit();
  tokio::io::AsyncWriteExt::write_all(
    &mut peer,
    &raw_frame(true, TEXT, [1, 2, 3, 4], &compressed),
  )
  .await
  .expect("the socket accepts it");

  let frame = ws.read_frame().await.expect("a compressed message");
  assert_eq!(
    &*frame.payload, b"an echo",
    "decoded before the caller sees it"
  );
  ws.write_frame(frame).await.expect("the echo goes back");

  // The known positive on the same emitter, in the same row: a bit that is
  // never set cannot show that clearing it did anything.
  ws.begin_compressed_message(OpCode::Binary)
    .expect("the extension is negotiated")
    .write_final_fragment(b"compressed on purpose")
    .await
    .expect("the socket accepts it");

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(wire.len(), 2);
  assert!(
    !wire[0].rsv1,
    "a decoded frame reserializes plain -- its payload is no longer compressed"
  );
  assert_eq!(wire[0].payload, b"an echo");
  assert!(
    wire[1].rsv1,
    "and the emitter does set the bit when it should"
  );
  assert_eq!(once(&wire[1].payload), b"compressed on purpose");
}

#[tokio::test]
async fn an_automatic_pong_does_not_escape_the_terminal_state() {
  let (_client, server) = agree();
  let (mut peer, stream) = tokio::io::duplex(1 << 16);
  let mut ws = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    Role::Server,
    server,
    EncoderConfig::new(),
  );

  drop(
    ws.begin_compressed_message(OpCode::Text)
      .expect("the extension is negotiated"),
  );
  tokio::io::AsyncWriteExt::write_all(
    &mut peer,
    &raw_frame(false, PING, [9, 8, 7, 6], b"are you there"),
  )
  .await
  .expect("the socket accepts it");

  // The read path answers a Ping itself, which is a write the application never
  // asked for and the one route that could put a frame on a wire the peer can
  // no longer follow. Bounded like the other terminal rows: an ungated
  // obligation is answered and then the loop waits for a frame that never
  // comes, so the escape would be a hang rather than a failure.
  let refused = timeout(Duration::from_millis(200), ws.read_frame())
    .await
    .expect("the read path must refuse rather than answer the ping");
  assert!(matches!(
    refused,
    Err(WebSocketError::UnfinishedCompressedMessage)
  ));
  assert!(
    captured(&mut peer).await.is_empty(),
    "no pong, and nothing else either"
  );
}

/// The Pong row's sibling. `read_frame` takes the obligated send before it
/// looks at the frame it read, so an automatic Close reply is refused the same
/// way -- and this is the arm where no Close has been sent yet, which is the
/// condition the obligation is behind.
#[tokio::test]
async fn an_automatic_close_does_not_escape_the_terminal_state() {
  let (_client, server) = agree();
  let (mut peer, stream) = tokio::io::duplex(1 << 16);
  let mut ws = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    Role::Server,
    server,
    EncoderConfig::new(),
  );

  drop(
    ws.begin_compressed_message(OpCode::Text)
      .expect("the extension is negotiated"),
  );

  // First arm: an ordinary data frame owes the peer nothing, so the terminal
  // state has no obligation to refuse and the read returns it. Without this the
  // row could not tell "reads that owe a reply are refused" from "reads are
  // refused".
  tokio::io::AsyncWriteExt::write_all(
    &mut peer,
    &raw_frame(false, TEXT, [5, 6, 7, 8], b"ordinary"),
  )
  .await
  .expect("the socket accepts it");
  let frame = timeout(Duration::from_millis(200), ws.read_frame())
    .await
    .expect("the read returns rather than hanging")
    .expect("a read owing nothing is not the guard's business");
  assert_eq!(frame.opcode, OpCode::Text);
  assert_eq!(&frame.payload[..], b"ordinary");

  // Second arm: same still-unresolved connection, and now the frame read owes a
  // Close reply.
  tokio::io::AsyncWriteExt::write_all(
    &mut peer,
    &raw_frame(false, CLOSE, [1, 2, 3, 4], &[0x03, 0xe8]),
  )
  .await
  .expect("the socket accepts it");

  let refused = timeout(Duration::from_millis(200), ws.read_frame())
    .await
    .expect("the read path must refuse rather than answer the close");
  assert!(matches!(
    refused,
    Err(WebSocketError::UnfinishedCompressedMessage)
  ));
  assert!(
    captured(&mut peer).await.is_empty(),
    "no close reply, and nothing else either"
  );
}

/// The other arm, and the one the public doc's positive rests on: once this side
/// has sent a Close, the obligated reply is skipped rather than attempted, so a
/// connection with no write route left still reads the peer's Close. A caller
/// who dropped the socket on the terminal error would never see it.
#[tokio::test]
async fn a_terminal_connection_still_reads_the_peers_close() {
  let (mut peer, mut ws) = socket(Role::Server);

  // Close through the open writer: sets `closed` and leaves the message
  // unresolved, which is the only way to reach both at once.
  let refused = ws
    .begin_compressed_message(OpCode::Text)
    .expect("the extension is negotiated")
    .write_non_final_fragment(b"opened")
    .await
    .expect("the socket accepts it")
    .write_control_frame(Frame::close(1000, b""))
    .await
    .expect("a Close is a control frame")
    .write_final_fragment(b"never sent")
    .await;
  assert!(matches!(refused, Err(WebSocketError::ConnectionClosed)));

  tokio::io::AsyncWriteExt::write_all(
    &mut peer,
    &raw_frame(false, CLOSE, [4, 3, 2, 1], &[0x03, 0xe8]),
  )
  .await
  .expect("the socket accepts it");

  let frame = timeout(Duration::from_millis(200), ws.read_frame())
    .await
    .expect("the read returns rather than hanging")
    .expect("and it succeeds, because the reply was skipped not attempted");
  assert_eq!(frame.opcode, OpCode::Close);

  let wire = frames(&captured(&mut peer).await);
  assert_eq!(
    wire.iter().map(|frame| frame.opcode).collect::<Vec<_>>(),
    vec![TEXT, CLOSE],
    "only the fragment and our own earlier close -- no reply was sent"
  );
}
