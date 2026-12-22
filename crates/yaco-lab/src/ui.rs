//! The web UI of the lab: one page, one event stream and one endpoint for actions.
//!
//! The page is `ui.html`. It gets a new `Status` about every second,
//! and sends an `Action` for every click. The server keeps no state of its own,
//! so the UI and the command line can work on the same lab.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::Context;
use axum::extract::{Request, State as AppState};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{Stream, stream};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::lab::{Lab, Outage};
use crate::state::{Fault, NodeId};
use crate::status::Status;

/// Pause between two rounds of questions to the nodes.
const REFRESH_PAUSE: Duration = Duration::from_millis(500);

/// A click in the UI.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    /// Sets the loss of some directions. 0 repairs a direction.
    SetLinks {
        links: Vec<Fault>,
    },
    HealAll,
    Stop {
        node: NodeId,
    },
    Kill {
        node: NodeId,
    },
    Pause {
        node: NodeId,
    },
    Start {
        node: NodeId,
        new_cluster: bool,
    },
    Add,
}

/// A message of the event stream.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Message {
    Status(Status),
    /// The lab cannot be read, for example after `down`.
    Error {
        message: String,
    },
}

struct App {
    lab: Lab,
    latest: watch::Sender<Option<Message>>,
}

/// Serves the UI on localhost until the process stops.
pub fn serve(lab: Lab, port: u16) -> anyhow::Result<()> {
    lab.status().context("the UI needs a lab")?;
    let app = Arc::new(App {
        lab,
        latest: watch::Sender::new(None),
    });
    let refresher = app.clone();
    thread::spawn(move || refresh(&refresher));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        // Localhost only: the UI has no login, and it controls Docker containers.
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("cannot listen on {address}. Choose another --port"))?;
        println!("http://{}", listener.local_addr()?);
        axum::serve(listener, router(app)).await?;
        Ok(())
    })
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .route("/api/events", get(events))
        // `Json` refuses other content types, so a form on another website cannot send actions.
        .route("/api/actions", post(act))
        .layer(middleware::from_fn(check_host))
        .with_state(app)
}

/// Refuses requests for other host names,
/// so that a website cannot point its own name to this server and use it (DNS rebinding).
async fn check_host(request: Request, next: Next) -> Response {
    let host = request.headers().get(header::HOST);
    if host
        .and_then(|host| host.to_str().ok())
        .is_some_and(is_local)
    {
        next.run(request).await
    } else {
        (StatusCode::FORBIDDEN, "open the UI as localhost").into_response()
    }
}

fn is_local(host: &str) -> bool {
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    name == "localhost" || name == "127.0.0.1"
}

/// Asks the nodes again and again, while a page is open.
fn refresh(app: &App) {
    loop {
        if app.latest.receiver_count() > 0 {
            let message = match app.lab.status() {
                Ok(status) => Message::Status(status),
                Err(err) => Message::Error {
                    message: format!("{err:#}"),
                },
            };
            app.latest.send_replace(Some(message));
        }
        thread::sleep(REFRESH_PAUSE);
    }
}

async fn events(
    AppState(app): AppState<Arc<App>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut receiver = app.latest.subscribe();
    // The first event is the latest status, if there is one.
    receiver.mark_changed();
    let stream = stream::unfold(receiver, |mut receiver| async {
        loop {
            receiver.changed().await.ok()?;
            let message = receiver.borrow_and_update().clone();
            if let Some(message) = message {
                let event = Event::default().json_data(&message);
                return Some((Ok(event.expect("a status always serializes")), receiver));
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// Answers when the action is done. For a start or a new node that is after the join.
async fn act(
    AppState(app): AppState<Arc<App>>,
    Json(action): Json<Action>,
) -> Result<StatusCode, (StatusCode, String)> {
    let result = tokio::task::spawn_blocking(move || run(&app.lab, action)).await;
    match result {
        Ok(Ok(())) => Ok(StatusCode::NO_CONTENT),
        Ok(Err(err)) => Err((StatusCode::CONFLICT, format!("{err:#}"))),
        Err(err) => Err((StatusCode::INTERNAL_SERVER_ERROR, err.to_string())),
    }
}

fn run(lab: &Lab, action: Action) -> anyhow::Result<()> {
    match action {
        Action::SetLinks { links } => lab.change_links(|state| {
            links
                .iter()
                .try_for_each(|link| state.set_loss(link.from, link.to, link.loss))
        }),
        Action::HealAll => lab.change_links(|state| {
            state.faults.clear();
            Ok(())
        }),
        Action::Stop { node } => lab.take_down(&[node], Outage::Stop),
        Action::Kill { node } => lab.take_down(&[node], Outage::Kill),
        Action::Pause { node } => lab.take_down(&[node], Outage::Pause),
        Action::Start { node, new_cluster } => lab.start(&[node], new_cluster),
        Action::Add => lab.add(&|_| {}).map(drop),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_host_names_are_accepted() {
        for good in ["localhost:7290", "127.0.0.1:7290", "localhost"] {
            assert!(is_local(good), "refused: {good}");
        }
        for bad in ["example.com:7290", "localhost.example.com", ""] {
            assert!(!is_local(bad), "accepted: {bad}");
        }
    }

    #[test]
    fn actions_of_the_page_are_understood() {
        let node: NodeId = "n2".parse().unwrap();
        let parse = |json| serde_json::from_str::<Action>(json);
        assert_eq!(
            parse(r#"{"action":"start","node":"n2","new_cluster":true}"#).unwrap(),
            Action::Start {
                node,
                new_cluster: true
            }
        );
        assert_eq!(
            parse(r#"{"action":"set_links","links":[{"from":"n2","to":"n1","loss":100}]}"#)
                .unwrap(),
            Action::SetLinks {
                links: vec![Fault {
                    from: node,
                    to: "n1".parse().unwrap(),
                    loss: 100
                }]
            }
        );
        assert!(parse(r#"{"action":"stop","node":"web"}"#).is_err());
    }
}
