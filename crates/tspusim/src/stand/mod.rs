//! The public stand's web view: a page and a live event stream in which
//! each visitor sees only the flows of their own address.

mod hub;
mod stream;

pub use hub::Hub;

use crate::report::{Reporter, RunInfo, Totals};
use anyhow::{Context, Result};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use tiny_http::{Header, Request, Response, Server};
use tspu_core::engine::FlowSummary;
use tspu_core::{Event, Policy};

const PAGE: &str = include_str!("page.html");

/// Starts the web view on `addr` in a background thread.
pub fn serve(addr: SocketAddr, policy: &Policy) -> Result<Arc<Hub>> {
    let server = Server::http(addr)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| format!("cannot serve on {addr}"))?;
    let hub = Arc::new(Hub::new(addr));
    let info = json!({
        "profile": policy.info.name,
        "description": policy.info.description,
        "rules": policy.rules.iter().map(|r| json!({"id": r.id, "title": r.title})).collect::<Vec<_>>(),
    });
    let shared = Arc::clone(&hub);
    std::thread::spawn(move || {
        for request in server.incoming_requests() {
            route(request, &shared, &info);
        }
    });
    Ok(hub)
}

fn route(request: Request, hub: &Arc<Hub>, info: &serde_json::Value) {
    let Some(peer) = request.remote_addr().map(SocketAddr::ip) else {
        return;
    };
    let path = request.url().split('?').next().unwrap_or("/").to_owned();
    let reply = match path.as_str() {
        "/" => Response::from_string(PAGE).with_header(header("text/html; charset=utf-8")),
        "/info" => {
            let mut body = info.clone();
            body["you"] = json!(peer.to_string());
            Response::from_string(body.to_string()).with_header(header("application/json"))
        }
        "/events" => {
            if let Some(rx) = hub.subscribe(peer) {
                std::thread::spawn(move || stream::run(request, &rx));
                return;
            }
            Response::from_string("too many streams").with_status_code(429)
        }
        _ => Response::from_string("not found").with_status_code(404),
    };
    let _ = request.respond(reply);
}

fn header(content_type: &str) -> Header {
    Header::from_bytes("Content-Type", content_type).expect("static header is valid")
}

/// Passes events to the terminal reporter and to the web view.
pub struct Fanout {
    /// The terminal reporter.
    pub inner: Box<dyn Reporter>,
    /// Web subscribers.
    pub hub: Arc<Hub>,
}

impl Reporter for Fanout {
    fn start(&mut self, info: &RunInfo<'_>) {
        self.inner.start(info);
    }

    fn event(&mut self, event: &Event) {
        self.inner.event(event);
        self.hub.publish(event);
    }

    fn finish(&mut self, flows: &[FlowSummary], totals: &Totals) {
        self.inner.finish(flows, totals);
    }
}
