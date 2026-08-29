use thiserror::Error;

#[derive(Error, Debug)]
pub enum WebSocketError {
  #[error("Invalid fragment")]
  InvalidFragment,
  #[error("Invalid UTF-8")]
  InvalidUTF8,
  #[error("Invalid continuation frame")]
  InvalidContinuationFrame,
  #[error("Invalid status code: {0}")]
  InvalidStatusCode(u16),
  #[error("Invalid upgrade header")]
  InvalidUpgradeHeader,
  #[error("Invalid connection header")]
  InvalidConnectionHeader,
  #[error("Connection is closed")]
  ConnectionClosed,
  #[error("Invalid close frame")]
  InvalidCloseFrame,
  #[error("Invalid close code")]
  InvalidCloseCode,
  #[error("Unexpected EOF")]
  UnexpectedEOF,
  #[error("Reserved bits are not zero")]
  ReservedBitsNotZero,
  #[error("Control frame must not be fragmented")]
  ControlFrameFragmented,
  #[error("Ping frame too large")]
  PingFrameTooLarge,
  #[error("Frame too large")]
  FrameTooLarge,
  #[error("Sec-Websocket-Version must be 13")]
  InvalidSecWebsocketVersion,
  #[error("Invalid value")]
  InvalidValue,
  #[error("Sec-WebSocket-Key header is missing")]
  MissingSecWebSocketKey,
  #[error(transparent)]
  IoError(#[from] std::io::Error),
  #[cfg(feature = "upgrade")]
  #[error(transparent)]
  HTTPError(#[from] hyper::Error),
  #[cfg(feature = "unstable-split")]
  #[error("Failed to send frame")]
  SendError(#[from] Box<dyn std::error::Error + Send + Sync + 'static>),
  /// A negotiated permessage-deflate codec failed.
  ///
  /// Not a `#[from]`: an over-size message is the existing `FrameTooLarge`
  /// condition, and `?` would route it here instead.
  #[cfg(feature = "permessage-deflate")]
  #[error("permessage-deflate codec failed")]
  Compression(#[source] ws_pmd::CodecError),
  /// A compressed message was asked for on a connection that never negotiated
  /// the extension.
  ///
  /// Distinct from `InvalidValue`, which reports a caller's bad argument: here
  /// the argument is fine and the connection is the wrong one to ask.
  #[cfg(feature = "permessage-deflate")]
  #[error("permessage-deflate is not negotiated")]
  PermessageDeflateNotNegotiated,
  /// A compressed message was begun and never finished, so this direction's
  /// compression history no longer matches what the peer can have received.
  ///
  /// Terminal for every write route, and deliberately not `ConnectionClosed`:
  /// that flag means a Close frame was sent and makes a second Close a silent
  /// success, which would swallow the shutdown frame this state still owes.
  #[cfg(feature = "permessage-deflate")]
  #[error("Unfinished compressed message")]
  UnfinishedCompressedMessage,
}
