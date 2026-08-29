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

//! Echo server that negotiates permessage-deflate, for the Autobahn deflate
//! suites (groups 12 and 13).
//!
//! Deliberately a sibling of `echo_server` rather than a flag on it: the plain
//! example backs the existing unmodified Autobahn gate, and the two runs grade
//! different populations against different configs.

use fastwebsockets::upgrade;
use fastwebsockets::FragmentCollector;
use fastwebsockets::OpCode;
use fastwebsockets::WebSocketError;
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::header::SEC_WEBSOCKET_EXTENSIONS;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::Request;
use hyper::Response;
use hyper::StatusCode;
use tokio::net::TcpListener;
use ws_pmd::EncoderConfig;
use ws_pmd::PmdComposition;
use ws_pmd::ServerConfig;
use ws_pmd::ServerHandshake;

// Autobahn case 13.7.18 sends a message of roughly 131 MB once inflated, above
// the 64 MiB default. Raised rather than removed, so the cases that test the
// over-size refusal still have a ceiling to hit.
const MAX_MESSAGE_SIZE: usize = 256 << 20;

const ADDR: &str = "127.0.0.1:8080";

async fn handle_client(
  fut: upgrade::UpgradeFut,
  compressed: bool,
) -> Result<(), WebSocketError> {
  let mut ws = fut.await?;
  ws.set_max_message_size(MAX_MESSAGE_SIZE);
  let mut ws = FragmentCollector::new(ws);

  loop {
    let frame = ws.read_frame().await?;
    match frame.opcode {
      OpCode::Close => break,
      OpCode::Text | OpCode::Binary => {
        // Echoing compressed is what puts the encoder under test; without a
        // negotiated agreement the same echo has to stay plain.
        if compressed {
          ws.begin_compressed_message(frame.opcode)?
            .write_final_fragment(&frame.payload)
            .await?;
        } else {
          ws.write_frame(frame).await?;
        }
      }
      _ => {}
    }
  }

  Ok(())
}
async fn server_upgrade(
  mut req: Request<Incoming>,
) -> Result<Response<Empty<Bytes>>, WebSocketError> {
  // Read the offer before `upgrade` borrows the request. A malformed
  // `Sec-WebSocket-Extensions` field is not a decline: RFC 6455 section 9.1
  // puts a MUST on the recipient, so the opening handshake fails.
  let Ok(offered) = ServerHandshake::accept(ServerConfig::new(), req.headers())
  else {
    return Ok(
      Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(Empty::new())
        .expect("bug: failed to build response"),
    );
  };

  let (mut response, fut) = upgrade::upgrade(&mut req)?;

  let negotiated = match offered {
    Some(handshake) => {
      response
        .headers_mut()
        .insert(SEC_WEBSOCKET_EXTENSIONS, handshake.value().clone());
      // Committed against the headers actually being sent, not the ones
      // proposed. Nothing else writes this field, so a mismatch is a bug here.
      handshake
        .finish(response.headers(), PmdComposition::Compatible)
        .expect("bug: response altered the selection this handshake proposed")
    }
    None => None,
  };

  let compressed = negotiated.is_some();
  let fut = match negotiated {
    Some(negotiated) => {
      fut.with_permessage_deflate(negotiated, EncoderConfig::new())
    }
    None => fut,
  };

  tokio::task::spawn(async move {
    if let Err(e) =
      tokio::task::unconstrained(handle_client(fut, compressed)).await
    {
      eprintln!("Error in websocket connection: {}", e);
    }
  });

  Ok(response)
}

fn main() -> Result<(), WebSocketError> {
  let rt = tokio::runtime::Builder::new_current_thread()
    .enable_io()
    .build()
    .unwrap();

  rt.block_on(async move {
    let listener = TcpListener::bind(ADDR).await?;
    println!("Server started, listening on {ADDR}");
    loop {
      let (stream, _) = listener.accept().await?;
      println!("Client connected");
      tokio::spawn(async move {
        let io = hyper_util::rt::TokioIo::new(stream);
        let conn_fut = http1::Builder::new()
          .serve_connection(io, service_fn(server_upgrade))
          .with_upgrades();
        if let Err(e) = conn_fut.await {
          println!("An error occurred: {:?}", e);
        }
      });
    }
  })
}
