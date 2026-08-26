//! An external consumer of the permessage-deflate embedding constructors.
//!
//! An integration test links the library as a separate crate, so every path
//! this file takes is public API -- which the in-crate tests, reading
//! `read_half.decoder` directly, cannot show.

use fastwebsockets::after_handshake_split;
use fastwebsockets::after_handshake_split_with_permessage_deflate;
use fastwebsockets::Role;
use fastwebsockets::WebSocket;
use http::header::SEC_WEBSOCKET_EXTENSIONS;
use http::HeaderMap;
use permessage_deflate::ClientConfig;
use permessage_deflate::ClientOffer;
use permessage_deflate::EncoderConfig;
use permessage_deflate::Negotiated;
use permessage_deflate::PmdComposition;
use permessage_deflate::ServerConfig;
use permessage_deflate::ServerHandshake;

/// One real handshake, both sides of it: the client seals its own offer, the
/// server answers with its own element, and both finish against that one
/// response. `Negotiated` has no public constructor, so this is the only
/// route an external caller has to it.
///
/// The two sides are deliberately asymmetric, and two tests below depend on
/// it. Under default configs every comparison in
/// `each_sides_local_settings_are_the_others_peer_settings` would be
/// `15 == 15` or `false == false`, which no local/peer mix-up can fail, and the
/// six anchors in `both_constructors_are_reachable_from_outside_the_crate`
/// would have nothing but `15` and `false` to assert.
///
/// Those anchors spell the settings out, so the numbers are the property rather
/// than an expectation to bring up to date. Restoring defaults makes them fail;
/// editing them to match takes one of the two booleans from `assert!` to
/// `assert!(!...)`, and inverting a claim to get green is the signal to stop.
fn agree() -> (Negotiated, Negotiated) {
  let config = ClientConfig::new()
    .client_max_window_bits(12)
    .expect("12 bounds this client's own compressor")
    .server_max_window_bits(10)
    .expect("10 bounds the peer's compressor")
    .client_no_context_takeover(true);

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

#[test]
fn each_sides_local_settings_are_the_others_peer_settings() {
  let (client, server) = agree();

  // Four pairs, and the asymmetric agreement gives each side a distinct value,
  // so reading a local setting where a peer setting belongs fails here. What
  // this cannot show is that the two agreements came from one exchange: two
  // exchanges with the same configs produce the same values. The request being
  // built by a real client rather than fabricated is a property of `agree`
  // above, and nothing below asserts it.
  assert_eq!(
    client.local_max_window_bits(),
    server.peer_max_window_bits(),
    "the client compresses into the window the server reads from"
  );
  assert_eq!(
    server.local_max_window_bits(),
    client.peer_max_window_bits(),
    "the server compresses into the window the client reads from"
  );
  assert_eq!(
    client.local_no_context_takeover(),
    server.peer_no_context_takeover(),
    "the client's takeover setting, seen from the server"
  );
  assert_eq!(
    server.local_no_context_takeover(),
    client.peer_no_context_takeover(),
    "the server's takeover setting, seen from the client"
  );
}

/// Each agreement is consumed by the role that produced it. Passing the other
/// role is caller error and nothing rejects it: `role` decides masking alone,
/// so the socket would send unmasked client frames or masked server frames,
/// which RFC 6455 section 5.1 forbids. Compression is unaffected -- the
/// agreement resolves both directions itself.
///
/// Beyond the anchors, compiling is the assertion: neither socket exposes
/// its role or codecs, so the in-crate tests are what bind that placement.
#[test]
fn both_constructors_are_reachable_from_outside_the_crate() {
  let (client, server) = agree();

  // Every pair in `each_sides_local_settings_are_the_others_peer_settings`
  // survives a coherent local/peer inversion, so only an absolute value
  // identifies which agreement is which before each is paired with a role.
  assert_eq!(client.local_max_window_bits(), 12);
  assert_eq!(client.peer_max_window_bits(), 10);
  assert_eq!(server.local_max_window_bits(), 10);
  assert_eq!(server.peer_max_window_bits(), 12);
  assert!(client.local_no_context_takeover());
  assert!(!server.local_no_context_takeover());

  let (stream, _peer) = tokio::io::duplex(1);
  let _unsplit = WebSocket::after_handshake_with_permessage_deflate(
    stream,
    Role::Client,
    client,
    EncoderConfig::new(),
  );

  let (stream, _peer) = tokio::io::duplex(1);
  let (read, write) = tokio::io::split(stream);
  let _split = after_handshake_split_with_permessage_deflate(
    read,
    write,
    Role::Server,
    server,
    EncoderConfig::new(),
  );
}

/// The role-only constructors must stay agreement-free with the feature on.
/// Proving they also compile with it off needs a consumer that builds without
/// the feature, which this target cannot be.
#[test]
fn role_only_constructors_still_take_no_agreement() {
  let (stream, _peer) = tokio::io::duplex(1);
  let _unsplit = WebSocket::after_handshake(stream, Role::Client);

  let (stream, _peer) = tokio::io::duplex(1);
  let (read, write) = tokio::io::split(stream);
  let _split = after_handshake_split(read, write, Role::Server);
}
