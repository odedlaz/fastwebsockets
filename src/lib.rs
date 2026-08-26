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
//! _permessage-deflate is not supported yet. Supported means both directions:
//! incoming compressed messages are already decompressed, and this flips when
//! the write path compresses outgoing ones._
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
use permessage_deflate::CodecError;
#[cfg(feature = "permessage-deflate")]
use permessage_deflate::Decoder;
#[cfg(feature = "permessage-deflate")]
use permessage_deflate::DecompressedLimit;
#[cfg(feature = "permessage-deflate")]
use permessage_deflate::Encoder;
#[cfg(feature = "permessage-deflate")]
use permessage_deflate::EncoderConfig;
#[cfg(feature = "permessage-deflate")]
use permessage_deflate::Negotiated;

use bytes::BytesMut;
#[cfg(feature = "unstable-split")]
use std::future::Future;

use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;

pub use crate::close::CloseCode;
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
  // Read by the compressed write path, which lands separately; this change
  // only installs the field.
  #[allow(dead_code)]
  #[cfg(feature = "permessage-deflate")]
  encoder: Option<Encoder>,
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
  // RFC 7692 section 6 puts RSV1 on the first fragment only, so a continuation
  // carries no bit of its own and this is what routes it.
  #[cfg(feature = "permessage-deflate")]
  compressed_message: bool,
  // A codec error is the one failure worth storing: it is raised after the base
  // header is consumed, so nothing is left to re-parse and a later read would
  // go to the stream for the next message. A failure raised before that
  // consumption needs no storage -- the interleave guard leaves its two header
  // bytes buffered, so every later read re-parses them and refuses identically.
  // Parser errors raised for every socket stay non-terminal, as without this
  // feature.
  //
  // Kept as the codec's own error rather than the `WebSocketError` it maps to:
  // a replayed cause must be `Copy`, and `WebSocketError` is not.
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

/// Create a split `WebSocketRead`/`WebSocketWrite` pair holding the codec state
/// agreed for a permessage-deflate extension.
///
/// Incoming compressed messages are decompressed before they reach the
/// caller, exactly as in
/// [`WebSocket::after_handshake_with_permessage_deflate`]. Outgoing messages
/// are not compressed yet: the encoder is installed and the write path does not
/// consult it.
///
/// `negotiated` is consumed once. The decoder moves into the `WebSocketRead`
/// and the encoder into the `WebSocketWrite`, so neither half can reach the
/// other's codec.
///
/// `role` must be the role of the handshake that produced `negotiated`; see
/// [`WebSocket::after_handshake_with_permessage_deflate`].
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
    flush(&mut self.stream).await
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

  /// Creates a new `WebSocket` holding the codec state agreed for a
  /// permessage-deflate extension.
  ///
  /// Incoming compressed messages are decompressed before they reach the
  /// caller. Outgoing messages are not compressed yet: the encoder is
  /// installed and the write path does not consult it.
  ///
  /// `negotiated` is consumed: it mints exactly one encoder and one decoder,
  /// which move into the write and read halves respectively.
  ///
  /// `role` must be the role of the handshake that produced `negotiated`.
  /// [`Negotiated`] exposes no role accessor, so this is asserted rather than
  /// derived. Passing the other role misdirects masking -- unmasked client
  /// frames, or masked server frames, which RFC 6455 section 5.1 forbids and
  /// the peer closes on. It does not affect compression: `into_codecs` takes
  /// no role, and the agreement resolves both directions itself.
  ///
  /// [`WebSocket::set_max_message_size`] now bounds two quantities: the
  /// compressed octets read from the socket, and what they inflate to. DEFLATE
  /// expands incompressible input, so a peer's frame can exceed the maximum
  /// compressed while its contents sit well under it -- enabling this extension
  /// can refuse a message the same socket would have accepted plain.
  ///
  /// A raw [`WebSocket::read_frame`] caller keeps the RFC 6455 section 5.4 duty
  /// not to interleave two messages' fragments, with one exception this socket
  /// takes over: a data start arriving while a compressed message is open is
  /// refused with [`WebSocketError::InvalidFragment`], and every later read of
  /// this direction repeats it without touching the stream.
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

  /// Flushes the data from the underlying stream.
  ///
  /// if the underlying stream is buffered (i.e: TlsStream<TcpStream>), it is needed to call flush
  /// to be sure that the written frame are correctly pushed down to the bottom stream/channel.
  ///
  pub async fn flush(&mut self) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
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

    // A compressed payload is unmasked whatever the caller opted out of: the
    // decoder is handed bytes, and masked bytes are not a DEFLATE stream.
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

    // The opcode is read before RSV1 is judged, because whether RSV1 is legal
    // depends on it: this extension defines the bit for data frames only.
    let opcode = frame::OpCode::try_from(self.buffer[0] & 0b00001111)?;

    // RFC 6455 section 5.2 gives RSV2 and RSV3 no meaning, and no extension
    // here ever defines them.
    if rsv2 || rsv3 {
      return Err(WebSocketError::ReservedBitsNotZero);
    }

    if rsv1 && !self.rsv1_is_legal(opcode) {
      return Err(WebSocketError::ReservedBitsNotZero);
    }

    // RFC 6455 section 5.4 forbids interleaving two messages' fragments, and
    // the base header alone decides it. Refusing before the length and payload
    // stages keeps the parser from reserving toward `max_message_size` and
    // awaiting bytes for a frame already known to be invalid, and stops the
    // size check below answering `FrameTooLarge` in place of this rule.
    //
    // Returning here leaves the two header bytes buffered, which is what makes
    // the refusal stick without storing anything: every later read re-parses
    // them and refuses identically, reading no input. Consuming before
    // refusing, here or below `advance(2)`, would break that.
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

  /// Whether RSV1 on `opcode` means "this message is compressed" here.
  ///
  /// RFC 6455 section 5.2 makes a reserved bit an error unless a negotiated
  /// extension defines it, and RFC 7692 section 6 defines it for the first
  /// frame of a data message only -- never a control frame, never a
  /// continuation. Without a decoder nothing defined the bit at all.
  #[cfg(feature = "permessage-deflate")]
  fn rsv1_is_legal(&self, opcode: OpCode) -> bool {
    self.decoder.is_some() && matches!(opcode, OpCode::Text | OpCode::Binary)
  }

  #[cfg(not(feature = "permessage-deflate"))]
  fn rsv1_is_legal(&self, _opcode: OpCode) -> bool {
    false
  }

  /// Whether this frame's payload is compressed, and the message-mode
  /// bookkeeping that answers it for continuations.
  ///
  /// Infallible: it reads and updates the message mode and nothing else. The
  /// refusals this path owns are raised elsewhere -- the interleave guard in
  /// the header parser, before the frame exists, and the codec in `decompress`.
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
      // A control frame may interleave a fragmented message and is never part
      // of it, so it neither reads nor disturbs the mode.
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
    // `max_message_size` measures two different quantities once compression is
    // on. `parse_frame_header` spends it on the compressed octets read from the
    // socket; this spends it on what those octets inflate to, which is the only
    // one of the two a decompression bomb moves. The compressed quantity is per
    // frame, while the decompressed one accumulates across the message's
    // fragments inside the codec, so every fragment is passed the same limit
    // rather than a remaining balance. The host rejects a message of
    // exactly the maximum while the codec rejects only past its ceiling, so the
    // strict maximum `M` converts to the inclusive ceiling `M - 1`. `M = 0`
    // cannot arrive: the wire check rejects every frame before this runs.
    let limit =
      DecompressedLimit::bytes(self.max_message_size.saturating_sub(1));
    // `rsv1_is_legal` refuses the bit without a decoder, so this is the same
    // rejection arriving one step later rather than a second policy.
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

/// A message over the ceiling keeps reporting as the host's existing
/// over-capacity condition, whichever of the two operands measured it.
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
  pub async fn write_frame<'a, S>(
    &'a mut self,
    stream: &mut S,
    mut frame: Frame<'a>,
  ) -> Result<(), WebSocketError>
  where
    S: AsyncWrite + Unpin,
  {
    if self.role == Role::Client && self.auto_apply_mask {
      frame.mask();
    }

    if self.closed {
      if frame.opcode == OpCode::Close {
        return Ok(()); // Already sent close, this is a no-op
      }
      return Err(WebSocketError::ConnectionClosed);
    }
    let is_close = frame.opcode == OpCode::Close;
    if is_close {
      self.closed = true;
    }

    if self.vectored && frame.payload.len() > self.writev_threshold {
      frame.writev(stream).await?;
    } else {
      let text = frame.write(&mut self.write_buffer);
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

  /// Both sides of one real handshake, which is the only route to a
  /// `Negotiated`: it has no public constructor. Client first, so each test
  /// can pair an agreement with the role that produced it. Nothing here reads
  /// a local or peer setting; the complement check is in the integration test.
  #[cfg(feature = "permessage-deflate")]
  fn agree() -> (Negotiated, Negotiated) {
    use http::header::SEC_WEBSOCKET_EXTENSIONS;
    use http::HeaderMap;
    use permessage_deflate::ClientConfig;
    use permessage_deflate::ClientOffer;
    use permessage_deflate::PmdComposition;
    use permessage_deflate::ServerConfig;
    use permessage_deflate::ServerHandshake;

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

  /// Both halves armed, and both carrying the role the caller passed. The role
  /// reaches only masking, which nothing here drives, so without the two role
  /// assertions a constructor that substituted a fixed role would stay green.
  #[cfg(feature = "permessage-deflate")]
  fn check_unsplit(role: Role, negotiated: Negotiated) {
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

  /// As `check_unsplit`, through the distinct split constructor. The halves
  /// cannot hold each other's codec -- `ReadHalf` has no encoder field and
  /// `WriteHalf` has no decoder field -- so what is left to check is that one
  /// agreement armed both.
  #[cfg(all(feature = "permessage-deflate", feature = "unstable-split"))]
  fn check_split(role: Role, negotiated: Negotiated) {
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

  // Each constructor takes both roles: a fixed role written inside one
  // constructor survives a suite that only ever calls it with that role.
  #[cfg(feature = "permessage-deflate")]
  #[test]
  fn pmd_unsplit_constructor_arms_both_halves() {
    let (client, server) = agree();
    check_unsplit(Role::Client, client);
    check_unsplit(Role::Server, server);
  }

  #[cfg(all(feature = "permessage-deflate", feature = "unstable-split"))]
  #[test]
  fn pmd_split_constructor_gives_each_half_its_own_codec() {
    let (client, server) = agree();
    check_split(Role::Client, client);
    check_split(Role::Server, server);
  }

  #[cfg(feature = "permessage-deflate")]
  #[test]
  fn role_only_constructors_stay_plain_with_the_feature_on() {
    let (stream, _peer) = tokio::io::duplex(1);
    let ws = WebSocket::after_handshake(stream, Role::Server);

    assert!(ws.read_half.decoder.is_none(), "read half stays plain");
    assert!(ws.write_half.encoder.is_none(), "write half stays plain");
  }

  #[cfg(all(feature = "permessage-deflate", feature = "unstable-split"))]
  #[test]
  fn role_only_split_constructor_stays_plain_with_the_feature_on() {
    let (stream, _peer) = tokio::io::duplex(1);
    let (read, write) = tokio::io::split(stream);
    let (ws_read, ws_write) = after_handshake_split(read, write, Role::Server);

    assert!(ws_read.read_half.decoder.is_none(), "read half stays plain");
    assert!(
      ws_write.write_half.encoder.is_none(),
      "write half stays plain"
    );
  }
}
