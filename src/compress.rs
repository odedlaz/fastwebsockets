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

use tokio::io::AsyncWrite;
use ws_pmd::StreamingMessage;

use crate::error::WebSocketError;
use crate::frame::Frame;
use crate::frame::OpCode;
use crate::frame::Payload;
use crate::Serializer;
use crate::WriteHalf;

/// A compressed message in progress, holding the connection's writer.
///
/// One fragment at a time: the application decides where the boundaries fall
/// and hands over the bytes, and this decides opcode, FIN, RSV1, masking and
/// when the codec may advance. Each write consumes the writer and hands back
/// the only one that can continue, which is what keeps a fragment from being
/// written twice or out of order.
///
/// # It is terminal when it does not finish
///
/// The compressor lives inside the codec's own guard, so an unfinished message
/// leaves this direction poisoned however it ended -- an error, a cancelled
/// future, a plain drop, even `mem::forget`. There is no resynchronisation to
/// attempt: after a partial write nobody can know how much of the fragment the
/// peer received, and resuming from history it may not hold decodes every later
/// message to nonsense.
///
/// So the connection records the unfinished message separately from the codec,
/// and every write route on it -- `write_frame`, `flush`, another
/// `begin_compressed_message` carrying a valid Text or Binary opcode -- then
/// fails with [`WebSocketError::UnfinishedCompressedMessage`] before touching
/// the stream. The opcode is checked first, so an invalid one is still
/// `InvalidValue` here as anywhere.
/// Only a final fragment that is fully written and committed clears it.
///
/// # Example
///
/// ```no_run
/// # use fastwebsockets::{OpCode, WebSocket, WebSocketError};
/// # use tokio::net::TcpStream;
/// async fn send_in_two(
///   ws: &mut WebSocket<TcpStream>,
/// ) -> Result<(), WebSocketError> {
///   let message = ws.begin_compressed_message(OpCode::Text)?;
///   let message = message.write_non_final_fragment(b"the first half ").await?;
///   message.write_final_fragment(b"and the second").await
/// }
/// ```
#[must_use = "an unfinished compressed message makes the writer unusable"]
pub struct CompressedMessageWriter<'writer, S> {
  stream: &'writer mut S,
  serializer: Serializer<'writer>,
  unresolved: &'writer mut bool,
  message: StreamingMessage<'writer>,
  /// The opcode the next data frame carries: the message's own until the first
  /// frame is written, `Continuation` after it. RFC 7692 section 6 puts RSV1 on
  /// exactly the frame that is not a continuation, so this one field decides
  /// both.
  next: OpCode,
}

impl<'writer, S> CompressedMessageWriter<'writer, S>
where
  S: AsyncWrite + Unpin,
{
  /// Compresses `payload` and writes it as a fragment that is not the last.
  ///
  /// An empty payload is a real boundary and still puts a frame on the wire.
  /// Each boundary costs a flush, so fragments that are small relative to the
  /// window compress worse than one message would.
  ///
  /// # Errors
  ///
  /// Any error here is terminal for the connection's writer, including a
  /// [`WebSocketError::ConnectionClosed`] from a Close sent earlier: the
  /// message cannot be finished, so the returned writer does not exist.
  pub async fn write_non_final_fragment(
    self,
    payload: &[u8],
  ) -> Result<Self, WebSocketError> {
    let Self {
      stream,
      mut serializer,
      unresolved,
      message,
      next,
    } = self;

    let mut prepared = message
      .prepare_non_final_fragment(payload)
      .map_err(WebSocketError::Compression)?;
    let frame = data_frame(false, next, prepared.as_bytes_mut());
    serializer.write_frame(stream, frame).await?;
    // The header the peer sees is the boundary, so the fragment counts as sent
    // once the whole frame is out. Client masking rewrote these bytes in place;
    // the copy the codec hands back is the masked one and is not wanted.
    let (_masked, message) = prepared.commit();

    Ok(Self {
      stream,
      serializer,
      unresolved,
      message,
      next: OpCode::Continuation,
    })
  }

  /// Compresses `payload`, writes it with FIN set, and ends the message.
  ///
  /// Only this restores the connection's writer: it is the call that returns
  /// the compressor, and on a `no_context_takeover` agreement the call that
  /// resets it.
  ///
  /// # Errors
  ///
  /// Terminal, exactly as for
  /// [`write_non_final_fragment`](Self::write_non_final_fragment). The writer
  /// is restored only when the frame is fully written.
  pub async fn write_final_fragment(
    self,
    payload: &[u8],
  ) -> Result<(), WebSocketError> {
    let Self {
      stream,
      mut serializer,
      unresolved,
      message,
      next,
    } = self;

    let mut prepared = message
      .prepare_final_fragment(payload)
      .map_err(WebSocketError::Compression)?;
    let frame = data_frame(true, next, prepared.as_bytes_mut());
    serializer.write_frame(stream, frame).await?;
    let _masked = prepared.commit();
    // After the commit: the codec is what has to be whole again first, and only
    // then may the ordinary routes run.
    *unresolved = false;

    Ok(())
  }

  /// Writes a control frame between two fragments of this message.
  ///
  /// RFC 6455 section 5.4 allows control frames to interleave a fragmented
  /// message, and they are not part of it: this touches neither the compressor
  /// nor the fragment position, and the next data fragment continues where the
  /// last one left off.
  ///
  /// # Errors
  ///
  /// `frame` must be Ping, Pong or Close, and must be final --
  /// [`WebSocketError::InvalidValue`] and
  /// [`WebSocketError::ControlFrameFragmented`] otherwise. Both consume the
  /// writer and are terminal, like every other failure here: a rejected frame
  /// still leaves a message nobody can finish.
  ///
  /// A Close sets the connection's close state, so no later fragment of this
  /// message can succeed.
  pub async fn write_control_frame(
    mut self,
    frame: Frame<'_>,
  ) -> Result<Self, WebSocketError> {
    if !matches!(frame.opcode, OpCode::Close | OpCode::Ping | OpCode::Pong) {
      return Err(WebSocketError::InvalidValue);
    }
    if !frame.fin {
      return Err(WebSocketError::ControlFrameFragmented);
    }
    self
      .serializer
      .write_frame(&mut *self.stream, frame)
      .await?;
    Ok(self)
  }

  /// Flushes the underlying stream.
  ///
  /// The connection's own `flush` is unavailable while a message is open, so
  /// this is the route to a buffered transport in the middle of one.
  ///
  /// # Errors
  ///
  /// Terminal, as everywhere else here.
  pub async fn flush(self) -> Result<Self, WebSocketError> {
    crate::flush(&mut *self.stream).await?;
    Ok(self)
  }
}

/// One data frame of a compressed message, over the prepared bytes themselves.
///
/// The payload is borrowed mutably so client masking rewrites the candidate in
/// place rather than copying it, which is what lets the commit follow the write
/// instead of preceding it.
fn data_frame<'a>(
  fin: bool,
  opcode: OpCode,
  payload: &'a mut [u8],
) -> Frame<'a> {
  let rsv1 = opcode != OpCode::Continuation;
  Frame::new(fin, opcode, None, Payload::BorrowedMut(payload)).with_rsv1(rsv1)
}

impl WriteHalf {
  /// The one constructor behind all three public `begin_compressed_message`
  /// entrypoints.
  pub(crate) fn begin_compressed_message<'writer, S>(
    &'writer mut self,
    stream: &'writer mut S,
    opcode: OpCode,
  ) -> Result<CompressedMessageWriter<'writer, S>, WebSocketError> {
    let Self {
      role,
      closed,
      vectored,
      auto_apply_mask,
      writev_threshold,
      write_buffer,
      encoder,
      unresolved_compressed,
    } = self;

    if !matches!(opcode, OpCode::Text | OpCode::Binary) {
      return Err(WebSocketError::InvalidValue);
    }
    if *unresolved_compressed {
      return Err(WebSocketError::UnfinishedCompressedMessage);
    }
    if *closed {
      return Err(WebSocketError::ConnectionClosed);
    }
    let Some(encoder) = encoder.as_mut() else {
      return Err(WebSocketError::PermessageDeflateNotNegotiated);
    };

    // Armed before the call, not after. Every `CodecError` is terminal for this
    // host, so a refused begin has to leave the connection declining further
    // compressed writes rather than looking untouched.
    *unresolved_compressed = true;
    let message = encoder
      .begin_streaming_message()
      .map_err(WebSocketError::Compression)?;

    Ok(CompressedMessageWriter {
      stream,
      serializer: Serializer {
        role: *role,
        vectored: *vectored,
        auto_apply_mask: *auto_apply_mask,
        writev_threshold: *writev_threshold,
        closed,
        write_buffer,
      },
      unresolved: unresolved_compressed,
      message,
      next: opcode,
    })
  }
}
