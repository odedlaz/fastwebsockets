//! Compiles the role-only constructors against the published API with the
//! permessage-deflate feature both off and on. The socket-building half of the
//! proof lives in the parent's integration test, which needs dev-dependencies;
//! this crate has none, so `cargo tree` here is the graph a real dependent
//! resolves.

use fastwebsockets::Role;
use fastwebsockets::WebSocket;

fn main() {
  let (stream, _peer) = tokio::io::duplex(1);
  let _unsplit = WebSocket::after_handshake(stream, Role::Client);

  #[cfg(feature = "unstable-split")]
  {
    let (stream, _peer) = tokio::io::duplex(1);
    let (read, write) = tokio::io::split(stream);
    let _split =
      fastwebsockets::after_handshake_split(read, write, Role::Server);
  }
}
