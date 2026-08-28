// Copyright 2023-2026 Divy Srivastava <dj.srivastava23@gmail.com>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! _fastwebsockets_ is a minimal, fast WebSocket server implementation.
//!
//! [https://github.com/denoland/fastwebsockets](https://github.com/denoland/fastwebsockets)
//!
//! Passes the _Autobahn|TestSuite_ and fuzzed with LLVM's _libfuzzer_.
//!
//! You can use it as a raw websocket frame parser and deal with spec compliance yourself, or you can use it as a full-fledged websocket server.
//!
//! # Example
//!
//! ```
//! use tokio::net::TcpStream;
//! use fastwebsockets::{WebSocket, OpCode, Role};
//! use anyhow::Result;
//!
//! async fn handle(
//!   socket: TcpStream,
//! ) -> Result<()> {
//!   let mut ws = WebSocket::after_handshake(socket, Role::Server);
//!   ws.set_writev(false);
//!   ws.set_auto_close(true);
//!   ws.set_auto_pong(true);
//!
//!   loop {
//!     let frame = ws.read_frame().await?;
//!     match frame.opcode {
//!       OpCode::Close => break,
//!       OpCode::Text | OpCode::Binary => {
//!         ws.write_frame(frame).await?;
//!       }
//!       _ => {}
//!     }
//!   }
//!   Ok(())
//! }
//! ```
//!
//! ## Fragmentation
//!
//! By default, fastwebsockets will give the application raw frames with FIN set. Other
//! crates like tungstenite which will give you a single message with all the frames
//! concatenated.
//!
//! For concanated frames, use `FragmentCollector`:
//! ```
//! use fastwebsockets::{FragmentCollector, WebSocket, Role};
//! use tokio::net::TcpStream;
//! use anyhow::Result;
//!
//! async fn handle(
//!   socket: TcpStream,
//! ) -> Result<()> {
//!   let mut ws = WebSocket::after_handshake(socket, Role::Server);
//!   let mut ws = FragmentCollector::new(ws);
//!   let incoming = ws.read_frame().await?;
//!   // Always returns full messages
//!   assert!(incoming.fin);
//!   Ok(())
//! }
//! ```
//!
//! ## permessage-deflate
//!
//! Enable the `permessage-deflate` feature and build the connection with
//! [`WebSocket::after_handshake_with_permessage_deflate`]. Incoming compressed
//! messages are decompressed before the application sees them.
//!
//! Outgoing messages are compressed one at a time, and only when asked:
//! [`WebSocket::write_frame`] stays a plain-frame API. The application chooses
//! where the fragments fall and hands over the bytes; fastwebsockets chooses
//! opcodes, FIN, RSV1 and masking.
//!
//! ```
//! use fastwebsockets::{OpCode, WebSocket, WebSocketError};
//! use tokio::net::TcpStream;
//!
//! # #[cfg(feature = "permessage-deflate")]
//! async fn send(ws: &mut WebSocket<TcpStream>) -> Result<(), WebSocketError> {
//!   ws.begin_compressed_message(OpCode::Text)?
//!     .write_non_final_fragment(b"the first half ")
//!     .await?
//!     .write_final_fragment(b"and the second")
//!     .await
//! }
//! ```
//!
//! Each fragment boundary costs a sync flush, so many small fragments compress
//! worse than one message would. The reason to fragment is a payload you do not
//! hold in full, not a payload that is large.
//!
//! An empty non-final fragment is a boundary the application declared, and it
//! still puts a frame on the wire.
//!
//! A message that is begun and never finished is terminal for the writer: see
//! [`CompressedMessageWriter`].
//!
//! ## HTTP Upgrades
//!
//! Enable the `upgrade` feature to do server-side upgrades and client-side
//! handshakes.
//!
//! This feature is powered by [hyper](https://docs.rs/hyper).
//!
//! ```
//! use fastwebsockets::upgrade::upgrade;
//! use http_body_util::Empty;
//! use hyper::{Request, body::{Incoming, Bytes}, Response};
//! use anyhow::Result;
//!
//! async fn server_upgrade(
//!   mut req: Request<Incoming>,
//! ) -> Result<Response<Empty<Bytes>>> {
//!   let (response, fut) = upgrade(&mut req)?;
//!
//!   tokio::spawn(async move {
//!     let ws = fut.await;
//!     // Do something with the websocket
//!   });
//!
//!   Ok(response)
//! }
//! ```
//!
//! Use the `handshake` module for client-side handshakes.
//!
//! ```
//! use fastwebsockets::handshake;
//! use fastwebsockets::FragmentCollector;
//! use hyper::{Request, body::Bytes, upgrade::Upgraded, header::{UPGRADE, CONNECTION}};
//! use http_body_util::Empty;
//! use hyper_util::rt::TokioIo;
//! use tokio::net::TcpStream;
//! use std::future::Future;
//! use anyhow::Result;
//!
//! async fn connect() -> Result<FragmentCollector<TokioIo<Upgraded>>> {
//!   let stream = TcpStream::connect("localhost:9001").await?;
//!
//!   let req = Request::builder()
//!     .method("GET")
//!     .uri("http://localhost:9001/")
//!     .header("Host", "localhost:9001")
//!     .header(UPGRADE, "websocket")
//!     .header(CONNECTION, "upgrade")
//!     .header(
//!       "Sec-WebSocket-Key",
//!       fastwebsockets::handshake::generate_key(),
//!     )
//!     .header("Sec-WebSocket-Version", "13")
//!     .body(Empty::<Bytes>::new())?;
//!
//!   let (ws, _) = handshake::client(&SpawnExecutor, req, stream).await?;
//!   Ok(FragmentCollector::new(ws))
//! }
//!
//! // Tie hyper's executor to tokio runtime
//! struct SpawnExecutor;
//!
//! impl<Fut> hyper::rt::Executor<Fut> for SpawnExecutor
//! where
//!   Fut: Future + Send + 'static,
//!   Fut::Output: Send + 'static,
//! {
//!   fn execute(&self, fut: Fut) {
//!     tokio::task::spawn(fut);
//!   }
//! }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]

mod close;
/// Writing a compressed message one fragment at a time.
#[cfg(feature = "permessage-deflate")]
#[cfg_attr(docsrs, doc(cfg(feature = "permessage-deflate")))]
pub mod compress;
mod error;
mod fragment;
mod frame;
/// Client handshake.
#[cfg(feature = "upgrade")]
#[cfg_attr(docsrs, doc(cfg(feature = "upgrade")))]
pub mod handshake;
mod mask;
/// HTTP upgrades.
#[cfg(feature = "upgrade")]
#[cfg_attr(docsrs, doc(cfg(feature = "upgrade")))]
pub mod upgrade;

use bytes::Buf;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::CodecError;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::Decoder;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::DecompressedLimit;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::Encoder;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::EncoderConfig;
#[cfg(feature = "permessage-deflate")]
use ws_pmd::Negotiated;

use bytes::BytesMut;
#[cfg(feature = "unstable-split")]
use std::future::Future;

use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;

pub use crate::close::CloseCode;
#[cfg(feature = "permessage-deflate")]
pub use crate::compress::CompressedMessageWriter;
pub use crate::error::WebSocketError;
pub use crate::fragment::FragmentCollector;
#[cfg(feature = "unstable-split")]
pub use crate::fragment::FragmentCollectorRead;
pub use crate::frame::Frame;
pub use crate::frame::OpCode;
pub use crate::frame::Payload;
pub use crate::mask::unmask;

#[derive(Copy, Clone, PartialEq)]
pub enum Role {
  Server,
  Client,
}

pub(crate) struct WriteHalf {
  role: Role,
  closed: bool,
  vectored: bool,
  auto_apply_mask: bool,
  writev_threshold: usize,
  write_buffer: Vec<u8>,
  #[cfg(feature = "permessage-deflate")]
  encoder: Option<Encoder>,
  /// A compressed message was begun and has not finished.
  ///
  /// The codec poisons itself on an unresolved candidate, but only a caller
  /// that enters the encoder ever sees that: plain frames, control frames and
  /// `flush` never touch it. This is the bit those routes read, and it is
  /// deliberately not `closed` -- see `WebSocketError::UnfinishedCompressedMessage`.
  #[cfg(feature = "permessage-deflate")]
  unresolved_compressed: bool,
}

pub(crate) struct ReadHalf {
  role: Role,
  auto_apply_mask: bool,
  auto_close: bool,
  auto_pong: bool,
  writev_threshold: usize,
  max_message_size: usize,
  buffer: BytesMut,
  #[cfg(feature = "permessage-deflate")]
  decoder: Option<Decoder>,
  // RFC 7692 section 6 puts RSV1 on the first fragment only, so continuations
  // carry no bit of their own and route from here.
  #[cfg(feature = "permessage-deflate")]
  compressed_message: bool,
  // A codec error is raised after the base header is consumed, so nothing is
  // left to re-parse and it has to be replayed from here. It is the only
  // failure stored: the interleave guard refuses from the retained base header,
  // and upstream's control and size checks run after consumption too but stay
  // non-terminal, as they are without this feature. Stored as the codec's own
  // error because a replayed cause must be `Copy` and `WebSocketError` is not.
  #[cfg(feature = "permessage-deflate")]
  failed: Option<CodecError>,
}

#[cfg(feature = "unstable-split")]
pub struct WebSocketRead<S> {
  stream: S,
  read_half: ReadHalf,
}

#[cfg(feature = "unstable-split")]
pub struct WebSocketWrite<S> {
  stream: S,
  write_half: WriteHalf,
}

#[cfg(feature = "unstable-split")]
/// Create a split `WebSocketRead`/`WebSocketWrite` pair from a stream that has already completed the WebSocket handshake.
pub fn after_handshake_split<R, W>(
  read: R,
  write: W,
  role: Role,
) -> (WebSocketRead<R>, WebSocketWrite<W>)
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  (
    WebSocketRead {
      stream: read,
      read_half: ReadHalf::after_handshake(role),
    },
    WebSocketWrite {
      stream: write,
      write_half: WriteHalf::after_handshake(role),
    },
  )
}

/// Create a split `WebSocketRead`/`WebSocketWrite` pair holding the codec
/// state agreed for a permessage-deflate extension.
///
/// Behaves as [`WebSocket::after_handshake_with_permessage_deflate`],
/// including the requirement on `role`. `negotiated` is consumed once: the
/// decoder moves into the read half and the encoder into the write half, so
/// neither half can reach the other's codec.
#[cfg(all(feature = "unstable-split", feature = "permessage-deflate"))]
pub fn after_handshake_split_with_permessage_deflate<R, W>(
  read: R,
  write: W,
  role: Role,
  negotiated: Negotiated,
  encoder_config: EncoderConfig,
) -> (WebSocketRead<R>, WebSocketWrite<W>)
where
  R: AsyncRead + Unpin,
  W: AsyncWrite + Unpin,
{
  let (encoder, decoder) = negotiated.into_codecs(encoder_config);
  (
    WebSocketRead {
      stream: read,
      read_half: ReadHalf::after_handshake_with_decoder(role, decoder),
    },
    WebSocketWrite {
      stream: write,
      write_half: WriteHalf::after_handshake_with_encoder(role, encoder),
    },
  )
}

#[cfg(feature = "unstable-split")]
impl<'f, S> WebSocketRead<S> {
  /// Consumes the `WebSocketRead` and returns the underlying stream.
  #[inline]
  pub(crate) fn into_parts_internal(self) -> (S, ReadHalf) {
    (self.stream, self.read_half)
  }

  pub fn set_writev_threshold(&mut self, threshold: usize) {
    self.read_half.writev_threshold = threshold;
  }

  /// Sets whether to automatically close the connection when a close frame is received. When set to `false`, the application will have to manually send close frames.
  ///
  /// Default: `true`
  pub fn set_auto_close(&mut self, auto_close: bool) {
    self.read_half.auto_close = auto_close;
  }

  /// Sets whether to automatically send a pong frame when a ping frame is received.
  ///
  /// Default: `true`
  pub fn set_auto_pong(&mut self, auto_pong: bool) {
    self.read_half.auto_pong = auto_pong;
  }

  /// Sets the maximum message size in bytes. If a message is received that is larger than this, the connection will be closed.
  ///
  /// Default: 64 MiB
  pub fn set_max_message_size(&mut self, max_message_size: usize) {
    self.read_half.max_message_size = max_message_size;
  }

  /// Sets whether to automatically apply the mask to the frame payload.
  ///
  /// Default: `true`
  pub fn set_auto_apply_mask(&mut self, auto_apply_mask: bool) {
    self.read_half.auto_apply_mask = auto_apply_mask;
  }

  /// Reads a frame from the stream.
  pub async fn read_frame<R, E>(
    &mut self,
    send_fn: &mut impl FnMut(Frame<'f>) -> R,
  ) -> Result<Frame, WebSocketError>
  where
    S: AsyncRead + Unpin,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    R: Future<Output = Result<(), E>>,
  {
    loop {
      let (res, obligated_send) =
        self.read_half.read_frame_inner(&mut self.stream).await;
      if let Some(frame) = obligated_send {
        let res = send_fn(frame).await;
        res.map_err(|e| WebSocketError::SendError(e.into()))?;
      }
      if let Some(frame) = res? {
        break Ok(frame);
      }
    }
  }
}

#[cfg(feature = "unstable-split")]
impl<'f, S> WebSocketWrite<S> {
  /// Sets whether to use vectored writes. This option does not guarantee that vectored writes will be always used.
  ///
  /// Default: `true`
  pub fn set_writev(&mut self, vectored: bool) {
    self.write_half.vectored = vectored;
  }

  pub fn set_writev_threshold(&mut self, threshold: usize) {
    self.write_half.writev_threshold = threshold;
  }

  /// Sets whether to automatically apply the mask to the frame payload.
  ///
  /// Default: `true`
  pub fn set_auto_apply_mask(&mut self, auto_apply_mask: bool) {
    self.write_half.auto_apply_mask = auto_apply_mask;
  }

  pub fn is_closed(&self) -> bool {
    self.write_half.closed
  }

  pub async fn write_frame(
    &mut self,
    frame: Frame<'f>,
  ) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    self.write_half.write_frame(&mut self.stream, frame).await
  }

  pub async fn flush(&mut self) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    self.write_half.writable()?;
    flush(&mut self.stream).await
  }

  /// See [`WebSocket::begin_compressed_message`].
  #[cfg(feature = "permessage-deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "permessage-deflate")))]
  pub fn begin_compressed_message(
    &mut self,
    opcode: OpCode,
  ) -> Result<CompressedMessageWriter<'_, S>, WebSocketError> {
    self
      .write_half
      .begin_compressed_message(&mut self.stream, opcode)
  }
}

#[inline]
async fn flush<S>(stream: &mut S) -> Result<(), WebSocketError>
where
  S: AsyncWrite + Unpin,
{
  stream.flush().await.map_err(WebSocketError::IoError)
}

/// WebSocket protocol implementation over an async stream.
pub struct WebSocket<S> {
  stream: S,
  write_half: WriteHalf,
  read_half: ReadHalf,
}

impl<'f, S> WebSocket<S> {
  /// Creates a new `WebSocket` from a stream that has already completed the WebSocket handshake.
  ///
  /// Use the `upgrade` feature to handle server upgrades and client handshakes.
  ///
  /// # Example
  ///
  /// ```
  /// use tokio::net::TcpStream;
  /// use fastwebsockets::{WebSocket, OpCode, Role};
  /// use anyhow::Result;
  ///
  /// async fn handle_client(
  ///   socket: TcpStream,
  /// ) -> Result<()> {
  ///   let mut ws = WebSocket::after_handshake(socket, Role::Server);
  ///   // ...
  ///   Ok(())
  /// }
  /// ```
  pub fn after_handshake(stream: S, role: Role) -> Self
  where
    S: AsyncRead + AsyncWrite + Unpin,
  {
    Self {
      stream,
      write_half: WriteHalf::after_handshake(role),
      read_half: ReadHalf::after_handshake(role),
    }
  }

  /// Creates a `WebSocket` holding the codec state agreed for a
  /// permessage-deflate extension.
  ///
  /// Incoming compressed messages are decompressed before the caller sees them.
  /// Outgoing ones are compressed only through
  /// [`begin_compressed_message`](Self::begin_compressed_message);
  /// [`write_frame`](Self::write_frame) stays plain.
  ///
  /// `negotiated` is consumed: it mints one encoder and one decoder, which move
  /// into the write and read halves.
  ///
  /// `role` must be the role of the handshake that produced `negotiated`.
  /// [`Negotiated`] exposes no role accessor, so this is asserted, not derived.
  /// The wrong role misdirects masking -- unmasked client frames, or masked
  /// server frames, which RFC 6455 section 5.1 forbids and the peer closes on.
  /// Compression is unaffected: the agreement resolves both directions itself.
  ///
  /// [`WebSocket::set_max_message_size`] now bounds two quantities: the
  /// compressed octets read from the socket, and what they inflate to. DEFLATE
  /// expands incompressible input, so enabling this extension can refuse a
  /// message the same socket would have accepted plain.
  ///
  /// A raw [`WebSocket::read_frame`] caller keeps the RFC 6455 section 5.4 duty
  /// not to interleave two messages' fragments, with one exception: a data start
  /// arriving while a compressed message is open is refused with
  /// [`WebSocketError::InvalidFragment`], and every later read repeats that
  /// refusal without touching the stream.
  #[cfg(feature = "permessage-deflate")]
  pub fn after_handshake_with_permessage_deflate(
    stream: S,
    role: Role,
    negotiated: Negotiated,
    encoder_config: EncoderConfig,
  ) -> Self
  where
    S: AsyncRead + AsyncWrite + Unpin,
  {
    let (encoder, decoder) = negotiated.into_codecs(encoder_config);
    Self {
      stream,
      write_half: WriteHalf::after_handshake_with_encoder(role, encoder),
      read_half: ReadHalf::after_handshake_with_decoder(role, decoder),
    }
  }

  /// Split a [`WebSocket`] into a [`WebSocketRead`] and [`WebSocketWrite`] half. Note that the split version does not
  /// handle fragmented packets and you may wish to create a [`FragmentCollectorRead`] over top of the read half that
  /// is returned.
  #[cfg(feature = "unstable-split")]
  pub fn split<R, W>(
    self,
    split_fn: impl Fn(S) -> (R, W),
  ) -> (WebSocketRead<R>, WebSocketWrite<W>)
  where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
  {
    let (stream, read, write) = self.into_parts_internal();
    let (r, w) = split_fn(stream);
    (
      WebSocketRead {
        stream: r,
        read_half: read,
      },
      WebSocketWrite {
        stream: w,
        write_half: write,
      },
    )
  }

  /// Consumes the `WebSocket` and returns the underlying stream.
  #[inline]
  pub fn into_inner(self) -> S {
    // self.write_half.into_inner().stream
    self.stream
  }

  /// Consumes the `WebSocket` and returns the underlying stream.
  #[inline]
  pub(crate) fn into_parts_internal(self) -> (S, ReadHalf, WriteHalf) {
    (self.stream, self.read_half, self.write_half)
  }

  /// Sets whether to use vectored writes. This option does not guarantee that vectored writes will be always used.
  ///
  /// Default: `true`
  pub fn set_writev(&mut self, vectored: bool) {
    self.write_half.vectored = vectored;
  }

  pub fn set_writev_threshold(&mut self, threshold: usize) {
    self.read_half.writev_threshold = threshold;
    self.write_half.writev_threshold = threshold;
  }

  /// Sets whether to automatically close the connection when a close frame is received. When set to `false`, the application will have to manually send close frames.
  ///
  /// Default: `true`
  pub fn set_auto_close(&mut self, auto_close: bool) {
    self.read_half.auto_close = auto_close;
  }

  /// Sets whether to automatically send a pong frame when a ping frame is received.
  ///
  /// Default: `true`
  pub fn set_auto_pong(&mut self, auto_pong: bool) {
    self.read_half.auto_pong = auto_pong;
  }

  /// Sets the maximum message size in bytes. If a message is received that is larger than this, the connection will be closed.
  ///
  /// Default: 64 MiB
  pub fn set_max_message_size(&mut self, max_message_size: usize) {
    self.read_half.max_message_size = max_message_size;
  }

  /// Sets whether to automatically apply the mask to the frame payload.
  ///
  /// Default: `true`
  pub fn set_auto_apply_mask(&mut self, auto_apply_mask: bool) {
    self.read_half.auto_apply_mask = auto_apply_mask;
    self.write_half.auto_apply_mask = auto_apply_mask;
  }

  pub fn is_closed(&self) -> bool {
    self.write_half.closed
  }

  /// Writes a frame to the stream.
  ///
  /// The payload goes out as given. With permessage-deflate negotiated this is
  /// still true -- the extension is per message, and
  /// [`begin_compressed_message`](Self::begin_compressed_message) is the route
  /// that compresses one.
  ///
  /// # Example
  ///
  /// ```
  /// use fastwebsockets::{WebSocket, Frame, OpCode};
  /// use tokio::net::TcpStream;
  /// use anyhow::Result;
  ///
  /// async fn send(
  ///   ws: &mut WebSocket<TcpStream>
  /// ) -> Result<()> {
  ///   let mut frame = Frame::binary(vec![0x01, 0x02, 0x03].into());
  ///   ws.write_frame(frame).await?;
  ///   Ok(())
  /// }
  /// ```
  pub async fn write_frame(
    &mut self,
    frame: Frame<'f>,
  ) -> Result<(), WebSocketError>
  where
    S: AsyncRead + AsyncWrite + Unpin,
  {
    self.write_half.write_frame(&mut self.stream, frame).await?;
    Ok(())
  }

  /// Begins a compressed message, written one fragment at a time.
  ///
  /// The returned writer owns this connection's compressor until the message
  /// ends, so it is the only write route while it lives -- and if it is dropped
  /// without a final fragment, every route that writes through this
  /// connection's write half stays unavailable for good.
  ///
  /// That reaches further than the write API. A [`read_frame`](Self::read_frame)
  /// owing the peer an automatic reply sends it through the same half, so the
  /// read reports this too -- but only while this side has sent no Close, since
  /// one that has skips the reply rather than attempting it. The state does not
  /// by itself reject a read that creates no automatic send obligation: a
  /// connection whose every write route is gone still reads ordinary data, and
  /// still reads the peer's Close, which is the whole point of not dropping the
  /// socket. Unrelated I/O, parse and closed-state errors are unaffected either
  /// way. See [`CompressedMessageWriter`].
  ///
  /// Compression is per message, not per connection: negotiating
  /// permessage-deflate does not make [`write_frame`](Self::write_frame)
  /// compress anything, and this is the only route that compresses.
  ///
  /// `opcode` names the message and must be [`OpCode::Text`] or
  /// [`OpCode::Binary`]. Continuation opcodes, FIN and RSV1 belong to the
  /// writer.
  ///
  /// # Errors
  ///
  /// Grouped by what the connection is afterwards, not by which check runs
  /// first: this is not a precedence list. One overlap is guaranteed, because it
  /// is the one that decides whether a caller may still shut down cleanly --
  /// with a valid [`OpCode::Text`] or [`OpCode::Binary`] opcode, a connection
  /// that is both unresolved and closed reports
  /// [`WebSocketError::UnfinishedCompressedMessage`]. The rest of the order is
  /// deliberately not promised.
  ///
  /// [`WebSocketError::PermessageDeflateNotNegotiated`] without an encoder,
  /// [`WebSocketError::InvalidValue`] for any other opcode, and
  /// [`WebSocketError::ConnectionClosed`] once a Close frame has been sent.
  /// None of those three touches the stream or the compressor, so the
  /// connection is exactly as usable afterwards as it was before.
  ///
  /// [`WebSocketError::UnfinishedCompressedMessage`] is the one that is not,
  /// and it reports rather than causes: an earlier message ended without a
  /// final fragment, leaving the connection in the state described above.
  ///
  /// The codec's own [`WebSocketError::Compression`] is terminal in the same
  /// way, and it causes rather than reports: the codec refused to start the
  /// message. The bit is set before that call, so the connection declines
  /// further compressed writes instead of looking untouched.
  #[cfg(feature = "permessage-deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "permessage-deflate")))]
  pub fn begin_compressed_message(
    &mut self,
    opcode: OpCode,
  ) -> Result<CompressedMessageWriter<'_, S>, WebSocketError> {
    self
      .write_half
      .begin_compressed_message(&mut self.stream, opcode)
  }

  /// Flushes the data from the underlying stream.
  ///
  /// if the underlying stream is buffered (i.e: `TlsStream<TcpStream>`), it is
  /// needed to call flush to be sure that the written frame are correctly
  /// pushed down to the bottom stream/channel.
  pub async fn flush(&mut self) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    self.write_half.writable()?;
    flush(&mut self.stream).await
  }

  /// Reads a frame from the stream.
  ///
  /// This method will unmask the frame payload. For fragmented frames, use `FragmentCollector::read_frame`.
  ///
  /// Text frames payload is guaranteed to be valid UTF-8.
  ///
  /// # Example
  ///
  /// ```
  /// use fastwebsockets::{OpCode, WebSocket, Frame};
  /// use tokio::net::TcpStream;
  /// use anyhow::Result;
  ///
  /// async fn echo(
  ///   ws: &mut WebSocket<TcpStream>
  /// ) -> Result<()> {
  ///   let frame = ws.read_frame().await?;
  ///   match frame.opcode {
  ///     OpCode::Text | OpCode::Binary => {
  ///       ws.write_frame(frame).await?;
  ///     }
  ///     _ => {}
  ///   }
  ///   Ok(())
  /// }
  /// ```
  pub async fn read_frame(&mut self) -> Result<Frame<'f>, WebSocketError>
  where
    S: AsyncRead + AsyncWrite + Unpin,
  {
    loop {
      let (res, obligated_send) =
        self.read_half.read_frame_inner(&mut self.stream).await;
      let is_closed = self.write_half.closed;
      if let Some(frame) = obligated_send {
        if !is_closed {
          self.write_half.write_frame(&mut self.stream, frame).await?;
        }
      }
      if let Some(frame) = res? {
        if is_closed && frame.opcode != OpCode::Close {
          return Err(WebSocketError::ConnectionClosed);
        }
        break Ok(frame);
      }
    }
  }
}

const MAX_HEADER_SIZE: usize = 14;

impl ReadHalf {
  pub fn after_handshake(role: Role) -> Self {
    let buffer = BytesMut::with_capacity(8192);

    Self {
      role,
      auto_apply_mask: true,
      auto_close: true,
      auto_pong: true,
      writev_threshold: 1024,
      max_message_size: 64 << 20,
      buffer,
      #[cfg(feature = "permessage-deflate")]
      decoder: None,
      #[cfg(feature = "permessage-deflate")]
      compressed_message: false,
      #[cfg(feature = "permessage-deflate")]
      failed: None,
    }
  }

  #[cfg(feature = "permessage-deflate")]
  pub(crate) fn after_handshake_with_decoder(
    role: Role,
    decoder: Decoder,
  ) -> Self {
    Self {
      decoder: Some(decoder),
      ..Self::after_handshake(role)
    }
  }

  /// Attempt to read a single frame from the incoming stream, returning any send obligations if
  /// `auto_close` or `auto_pong` are enabled. Callers to this function are obligated to send the
  /// frame in the latter half of the tuple if one is specified, unless the write half of this socket
  /// has been closed.
  ///
  /// XXX: Do not expose this method to the public API.
  pub(crate) async fn read_frame_inner<'f, S>(
    &mut self,
    stream: &mut S,
  ) -> (Result<Option<Frame<'f>>, WebSocketError>, Option<Frame<'f>>)
  where
    S: AsyncRead + Unpin,
  {
    #[cfg(feature = "permessage-deflate")]
    if let Some(error) = self.failed {
      return (Err(codec_error(error)), None);
    }

    let mut frame = match self.parse_frame_header(stream).await {
      Ok(frame) => frame,
      Err(e) => return (Err(e), None),
    };

    #[cfg(feature = "permessage-deflate")]
    let compressed = self.compressed_fragment(&frame);
    #[cfg(not(feature = "permessage-deflate"))]
    let compressed = false;

    // A compressed payload is unmasked even when `auto_apply_mask` is false:
    // masked bytes are not a DEFLATE stream.
    if self.role == Role::Server && (self.auto_apply_mask || compressed) {
      frame.unmask()
    };

    #[cfg(feature = "permessage-deflate")]
    if compressed {
      if let Err(error) = self.decompress(&mut frame) {
        return (Err(error), None);
      }
    }

    match frame.opcode {
      OpCode::Close if self.auto_close => {
        match frame.payload.len() {
          0 => {}
          1 => return (Err(WebSocketError::InvalidCloseFrame), None),
          _ => {
            let code = close::CloseCode::from(u16::from_be_bytes(
              frame.payload[0..2].try_into().unwrap(),
            ));

            #[cfg(feature = "simd")]
            if simdutf8::basic::from_utf8(&frame.payload[2..]).is_err() {
              return (Err(WebSocketError::InvalidUTF8), None);
            };

            #[cfg(not(feature = "simd"))]
            if std::str::from_utf8(&frame.payload[2..]).is_err() {
              return (Err(WebSocketError::InvalidUTF8), None);
            };

            if !code.is_allowed() {
              return (
                Err(WebSocketError::InvalidCloseCode),
                Some(Frame::close(1002, &frame.payload[2..])),
              );
            }
          }
        };

        let obligated_send = Frame::close_raw(frame.payload.to_owned().into());
        (Ok(Some(frame)), Some(obligated_send))
      }
      OpCode::Ping if self.auto_pong => {
        (Ok(None), Some(Frame::pong(frame.payload)))
      }
      OpCode::Text => (Ok(Some(frame)), None),
      _ => (Ok(Some(frame)), None),
    }
  }

  async fn parse_frame_header<'a, S>(
    &mut self,
    stream: &mut S,
  ) -> Result<Frame<'a>, WebSocketError>
  where
    S: AsyncRead + Unpin,
  {
    macro_rules! eof {
      ($n:expr) => {{
        if $n == 0 {
          return Err(WebSocketError::UnexpectedEOF);
        }
      }};
    }

    // Read the first two bytes
    while self.buffer.remaining() < 2 {
      eof!(stream.read_buf(&mut self.buffer).await?);
    }

    let fin = self.buffer[0] & 0b10000000 != 0;
    let rsv1 = self.buffer[0] & 0b01000000 != 0;
    let rsv2 = self.buffer[0] & 0b00100000 != 0;
    let rsv3 = self.buffer[0] & 0b00010000 != 0;

    // Opcode first: RSV1 is legal only on data frames.
    let opcode = frame::OpCode::try_from(self.buffer[0] & 0b00001111)?;

    // RFC 6455 section 5.2 leaves RSV2 and RSV3 undefined, and nothing here
    // defines them.
    if rsv2 || rsv3 {
      return Err(WebSocketError::ReservedBitsNotZero);
    }

    if rsv1 && !self.rsv1_is_legal(opcode) {
      return Err(WebSocketError::ReservedBitsNotZero);
    }

    // RFC 6455 section 5.4 forbids interleaving two messages' fragments, and the
    // base header alone decides it. Refusing here keeps the parser from reserving
    // toward `max_message_size` for a frame already known bad, and stops the size
    // check below answering `FrameTooLarge` in its place.
    //
    // The two header bytes stay buffered, which is what makes the refusal stick
    // with nothing stored: every later read re-parses them and refuses the same
    // way, reading no input. Consuming before refusing would break that.
    #[cfg(feature = "permessage-deflate")]
    if self.compressed_message
      && matches!(opcode, OpCode::Text | OpCode::Binary)
    {
      return Err(WebSocketError::InvalidFragment);
    }

    let masked = self.buffer[1] & 0b10000000 != 0;

    let length_code = self.buffer[1] & 0x7F;
    let extra = match length_code {
      126 => 2,
      127 => 8,
      _ => 0,
    };

    self.buffer.advance(2);
    while self.buffer.remaining() < extra + masked as usize * 4 {
      eof!(stream.read_buf(&mut self.buffer).await?);
    }

    let payload_len: usize = match extra {
      0 => usize::from(length_code),
      2 => self.buffer.get_u16() as usize,
      #[cfg(target_pointer_width = "64")]
      8 => self.buffer.get_u64() as usize,
      // On 32bit systems, usize is only 4bytes wide so we must check for usize overflowing
      #[cfg(any(target_pointer_width = "16", target_pointer_width = "32"))]
      8 => match usize::try_from(self.buffer.get_u64()) {
        Ok(length) => length,
        Err(_) => return Err(WebSocketError::FrameTooLarge),
      },
      _ => unreachable!(),
    };

    let mask = if masked {
      Some(self.buffer.get_u32().to_be_bytes())
    } else {
      None
    };

    if frame::is_control(opcode) && !fin {
      return Err(WebSocketError::ControlFrameFragmented);
    }

    if opcode == OpCode::Ping && payload_len > 125 {
      return Err(WebSocketError::PingFrameTooLarge);
    }

    if payload_len >= self.max_message_size {
      return Err(WebSocketError::FrameTooLarge);
    }

    // Reserve a bit more to try to get next frame header and avoid a syscall to read it next time
    self.buffer.reserve(payload_len + MAX_HEADER_SIZE);
    while payload_len > self.buffer.remaining() {
      eof!(stream.read_buf(&mut self.buffer).await?);
    }

    // if we read too much it will stay in the buffer, for the next call to this method
    let payload = self.buffer.split_to(payload_len);
    let frame = Frame::new(fin, opcode, mask, Payload::Bytes(payload));
    #[cfg(feature = "permessage-deflate")]
    let frame = frame.with_rsv1(rsv1);
    Ok(frame)
  }

  /// Whether RSV1 on `opcode` means "this message is compressed".
  ///
  /// RFC 6455 section 5.2 makes a reserved bit an error unless a negotiated
  /// extension defines it, and RFC 7692 section 6 defines it for the first frame
  /// of a data message only. Without a decoder, nothing defined it at all.
  #[cfg(feature = "permessage-deflate")]
  fn rsv1_is_legal(&self, opcode: OpCode) -> bool {
    self.decoder.is_some() && matches!(opcode, OpCode::Text | OpCode::Binary)
  }

  #[cfg(not(feature = "permessage-deflate"))]
  fn rsv1_is_legal(&self, _opcode: OpCode) -> bool {
    false
  }

  /// Whether this fragment's payload is compressed, tracking message mode for
  /// continuations.
  #[cfg(feature = "permessage-deflate")]
  fn compressed_fragment(&mut self, frame: &Frame<'_>) -> bool {
    match frame.opcode {
      OpCode::Text | OpCode::Binary => {
        self.compressed_message = frame.rsv1 && !frame.fin;
        frame.rsv1
      }
      OpCode::Continuation => {
        let compressed = self.compressed_message;
        if frame.fin {
          self.compressed_message = false;
        }
        compressed
      }
      // A control frame may interleave a message but is never part of it.
      _ => false,
    }
  }

  /// Inflate a compressed fragment in place, failing this direction for good if
  /// the codec rejects it.
  #[cfg(feature = "permessage-deflate")]
  fn decompress(
    &mut self,
    frame: &mut Frame<'_>,
  ) -> Result<(), WebSocketError> {
    // The compressed bound is per frame; the decompressed one accumulates across
    // the message inside the codec, so every fragment gets the same limit rather
    // than a remaining balance. `max_message_size` is a strict maximum and the
    // codec's ceiling is inclusive, hence `- 1`, which cannot underflow: the wire
    // check rejects every frame before this runs.
    let limit =
      DecompressedLimit::bytes(self.max_message_size.saturating_sub(1));
    // `rsv1_is_legal` already refused the bit without a decoder. Same rejection,
    // one step later.
    let Some(decoder) = self.decoder.as_mut() else {
      return Err(WebSocketError::ReservedBitsNotZero);
    };

    match decoder.decompress(&frame.payload, frame.fin, limit) {
      Ok(payload) => {
        frame.install_decompressed(payload);
        Ok(())
      }
      Err(error) => {
        self.failed = Some(error);
        Err(codec_error(error))
      }
    }
  }
}

/// Over-capacity keeps reporting as `FrameTooLarge`, whichever limit caught it.
#[cfg(feature = "permessage-deflate")]
fn codec_error(error: CodecError) -> WebSocketError {
  match error {
    CodecError::MessageTooLong { .. } => WebSocketError::FrameTooLarge,
    other => WebSocketError::Compression(other),
  }
}

impl WriteHalf {
  pub fn after_handshake(role: Role) -> Self {
    Self {
      role,
      closed: false,
      auto_apply_mask: true,
      vectored: true,
      writev_threshold: 1024,
      write_buffer: Vec::with_capacity(2),
      #[cfg(feature = "permessage-deflate")]
      encoder: None,
      #[cfg(feature = "permessage-deflate")]
      unresolved_compressed: false,
    }
  }

  #[cfg(feature = "permessage-deflate")]
  pub(crate) fn after_handshake_with_encoder(
    role: Role,
    encoder: Encoder,
  ) -> Self {
    Self {
      encoder: Some(encoder),
      ..Self::after_handshake(role)
    }
  }

  /// Writes a frame to the provided stream.
  pub async fn write_frame<S>(
    &mut self,
    stream: &mut S,
    frame: Frame<'_>,
  ) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    self.writable()?;
    self.serializer().write_frame(stream, frame).await
  }

  /// Everything serialization touches, borrowed field by field.
  ///
  /// The compressed writer holds `encoder` for as long as its message is open,
  /// so the funnel cannot take `&mut self`. Splitting the borrow is what lets
  /// both callers share one serializer instead of growing a second one.
  fn serializer(&mut self) -> Serializer<'_> {
    Serializer {
      role: self.role,
      vectored: self.vectored,
      auto_apply_mask: self.auto_apply_mask,
      writev_threshold: self.writev_threshold,
      closed: &mut self.closed,
      write_buffer: &mut self.write_buffer,
    }
  }

  /// Whether any output route may run.
  #[cfg(feature = "permessage-deflate")]
  fn writable(&self) -> Result<(), WebSocketError> {
    if self.unresolved_compressed {
      return Err(WebSocketError::UnfinishedCompressedMessage);
    }
    Ok(())
  }

  #[cfg(not(feature = "permessage-deflate"))]
  #[allow(clippy::unnecessary_wraps)]
  fn writable(&self) -> Result<(), WebSocketError> {
    Ok(())
  }
}

/// The one write funnel: masking, close bookkeeping, and the vectored/buffered
/// choice, for ordinary frames and compressed fragments alike.
struct Serializer<'a> {
  role: Role,
  vectored: bool,
  auto_apply_mask: bool,
  writev_threshold: usize,
  closed: &'a mut bool,
  write_buffer: &'a mut Vec<u8>,
}

impl Serializer<'_> {
  /// `frame`'s payload lifetime is its own, so a caller can hand over a frame
  /// borrowing bytes it still owns -- a prepared fragment, masked in place here
  /// and committed by the caller once this returns success.
  async fn write_frame<S>(
    &mut self,
    stream: &mut S,
    mut frame: Frame<'_>,
  ) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    if self.role == Role::Client && self.auto_apply_mask {
      frame.mask();
    }

    if *self.closed {
      if frame.opcode == OpCode::Close {
        return Ok(()); // Already sent close, this is a no-op
      }
      return Err(WebSocketError::ConnectionClosed);
    }
    let is_close = frame.opcode == OpCode::Close;
    if is_close {
      *self.closed = true;
    }

    if self.vectored && frame.payload.len() > self.writev_threshold {
      frame.writev(stream).await?;
    } else {
      let text = frame.write(self.write_buffer);
      stream.write_all(text).await?;
    }

    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const _: () = {
    const fn assert_unsync<S>() {
      // Generic trait with a blanket impl over `()` for all types.
      trait AmbiguousIfImpl<A> {
        // Required for actually being able to reference the trait.
        fn some_item() {}
      }

      impl<T: ?Sized> AmbiguousIfImpl<()> for T {}

      // Used for the specialized impl when *all* traits in
      // `$($t)+` are implemented.
      #[allow(dead_code)]
      struct Invalid;

      impl<T: ?Sized + Sync> AmbiguousIfImpl<Invalid> for T {}

      // If there is only one specialized trait impl, type inference with
      // `_` can be resolved and this can compile. Fails to compile if
      // `$x` implements `AmbiguousIfImpl<Invalid>`.
      let _ = <S as AmbiguousIfImpl<_>>::some_item;
    }
    assert_unsync::<WebSocket<tokio::net::TcpStream>>();
  };

  /// A real handshake is the only route to a `Negotiated`: it has no public
  /// constructor. Client first, so each test can pair an agreement with the role
  /// that produced it.
  #[cfg(feature = "permessage-deflate")]
  fn agree() -> (Negotiated, Negotiated) {
    use http::header::SEC_WEBSOCKET_EXTENSIONS;
    use http::HeaderMap;
    use ws_pmd::ClientConfig;
    use ws_pmd::ClientOffer;
    use ws_pmd::PmdComposition;
    use ws_pmd::ServerConfig;
    use ws_pmd::ServerHandshake;

    let config = ClientConfig::new();

    let mut request = HeaderMap::new();
    let offer = ClientOffer::install(config, &mut request)
      .expect("the request carries no other offer");
    let client = offer
      .seal(&request)
      .expect("the request is the one the offer was installed in");

    let server = ServerHandshake::accept(ServerConfig::new(), &request)
      .expect("the request is legal")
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

  #[cfg(feature = "permessage-deflate")]
  fn assert_unsplit_arms_both_halves_and_keeps_the_role(
    role: Role,
    negotiated: Negotiated,
  ) {
    let (stream, _peer) = tokio::io::duplex(1);
    let ws = WebSocket::after_handshake_with_permessage_deflate(
      stream,
      role,
      negotiated,
      EncoderConfig::new(),
    );

    assert!(ws.read_half.decoder.is_some(), "decoder installed");
    assert!(ws.write_half.encoder.is_some(), "encoder installed");
    assert!(ws.read_half.role == role, "read half keeps the role");
    assert!(ws.write_half.role == role, "write half keeps the role");
  }

  #[cfg(all(feature = "permessage-deflate", feature = "unstable-split"))]
  fn assert_split_gives_each_half_its_own_codec_and_keeps_the_role(
    role: Role,
    negotiated: Negotiated,
  ) {
    let (stream, _peer) = tokio::io::duplex(1);
    let (read, write) = tokio::io::split(stream);
    let (ws_read, ws_write) = after_handshake_split_with_permessage_deflate(
      read,
      write,
      role,
      negotiated,
      EncoderConfig::new(),
    );

    assert!(ws_read.read_half.decoder.is_some(), "decoder installed");
    assert!(ws_write.write_half.encoder.is_some(), "encoder installed");
    assert!(ws_read.read_half.role == role, "read half keeps the role");
    assert!(
      ws_write.write_half.role == role,
      "write half keeps the role"
    );
  }

  #[cfg(feature = "permessage-deflate")]
  #[test]
  fn pmd_unsplit_constructor_arms_both_halves_and_keeps_either_role() {
    let (client, server) = agree();
    assert_unsplit_arms_both_halves_and_keeps_the_role(Role::Client, client);
    assert_unsplit_arms_both_halves_and_keeps_the_role(Role::Server, server);
  }

  #[cfg(all(feature = "permessage-deflate", feature = "unstable-split"))]
  #[test]
  fn pmd_split_constructor_gives_each_half_its_own_codec_and_keeps_either_role()
  {
    let (client, server) = agree();
    assert_split_gives_each_half_its_own_codec_and_keeps_the_role(
      Role::Client,
      client,
    );
    assert_split_gives_each_half_its_own_codec_and_keeps_the_role(
      Role::Server,
      server,
    );
  }

  #[cfg(feature = "permessage-deflate")]
  #[test]
  fn role_only_constructors_stay_plain_with_the_feature_on() {
    let (stream, _peer) = tokio::io::duplex(1);
    let ws = WebSocket::after_handshake(stream, Role::Server);

    assert!(ws.read_half.decoder.is_none(), "read half stays plain");
    assert!(ws.write_half.encoder.is_none(), "write half stays plain");
  }
}
