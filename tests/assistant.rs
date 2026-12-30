// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One message at a time through the whole assistant, with a gateway of each
//! kind, a model and an Iya-STS that are stand-ins. The real ones are in
//! `live/`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::State as Shared;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use http::{HeaderMap, StatusCode};
use oidc_caep_risc::{Access, AgentTransaction};
use payments_assistant::assistant::Assistant;
use payments_assistant::authority::{Answer, Authority, Trouble};
use payments_assistant::config::{Config, Door};
use payments_assistant::session::{Entry, Help, Session, State};
use serde_json::{Value, json};

/// How a gateway says that a person has to approve a call.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// 403 with the demand as its body, in a session of 2025-11-25.
    Status,
    /// A JSON-RPC error, on an event stream, in a session of 2025-06-18.
    Error,
    /// The tool's own error, without sessions, in 2026-07-28.
    Tool,
    /// "Send it again", after which the gateway knows the answer itself.
    Again,
}

struct Gateway {
    kind: Kind,
    demands: &'static str,
    /// What answers the next paying calls in place of the tool.
    fails: Mutex<VecDeque<Fail>>,
    /// The token and the arguments of each call that was let through.
    paid: Mutex<Vec<(String, Value)>>,
    calls: Mutex<Vec<Value>>,
}

#[derive(Clone, Copy)]
enum Fail {
    Broken,
    Nonce,
    Demand,
}

async fn gateway(Shared(gateway): Shared<Arc<Gateway>>, headers: HeaderMap, body: Bytes) -> Response {
    let message: Value = serde_json::from_slice(&body).unwrap();
    let modern = matches!(gateway.kind, Kind::Tool | Kind::Again);
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or_default().to_string();
    let token = text("authorization").trim_start_matches("DPoP ").to_string();
    assert_eq!(text("dpop"), format!("proof of {token}"), "every request has a proof of its own token");
    let id = message["id"].clone();
    if id.is_null() {
        return StatusCode::ACCEPTED.into_response();
    }
    let answer = |result: Value| Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response();
    let complete = |mut result: Value| {
        if modern {
            result["resultType"] = json!("complete");
        }
        result
    };
    let version = if gateway.kind == Kind::Status { "2025-11-25" } else { "2025-06-18" };
    match message["method"].as_str().unwrap() {
        "server/discover" if modern => answer(complete(
            json!({ "supportedVersions": ["2026-07-28"], "capabilities": { "tools": {} }, "serverInfo": { "name": "stub", "version": "1" }, "ttlMs": 0, "cacheScope": "private" }),
        )),
        "server/discover" => {
            Json(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "no" } })).into_response()
        }
        "initialize" => {
            let made = json!({ "protocolVersion": version, "capabilities": { "tools": {} }, "serverInfo": { "name": "stub", "version": "1" } });
            ([("mcp-session-id", "one")], answer(made)).into_response()
        }
        "tools/list" => {
            let tool = |name: &str| json!({ "name": name, "description": name, "inputSchema": { "type": "object" } });
            let mut listed = json!({ "tools": [tool("payroll-pay"), tool("payroll-fire")] });
            if modern {
                listed["ttlMs"] = json!(0);
                listed["cacheScope"] = json!("private");
            }
            answer(complete(listed))
        }
        "tools/call" => {
            let params = message["params"].clone();
            gateway.calls.lock().unwrap().push(params.clone());
            let demand = json!({ "error": "approval_required", "approval": { "identifier": "https://payroll.example.com/pay", "actions": [gateway.demands] } });
            let fail = gateway.fails.lock().unwrap().pop_front();
            match fail {
                Some(Fail::Broken) => return StatusCode::BAD_GATEWAY.into_response(),
                Some(Fail::Nonce) => {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [("dpop-nonce", "n"), ("www-authenticate", "DPoP error=\"use_dpop_nonce\"")],
                    )
                        .into_response();
                }
                _ => {}
            }
            let approved = token.starts_with("approved") || params["requestState"] == json!("again");
            if approved && !matches!(fail, Some(Fail::Demand)) {
                gateway.paid.lock().unwrap().push((token, params["arguments"].clone()));
                let content = json!([{ "type": "text", "text": "paid" }]);
                return answer(complete(json!({ "content": content, "isError": false })));
            }
            match gateway.kind {
                Kind::Status => (StatusCode::FORBIDDEN, Json(demand)).into_response(),
                Kind::Error => {
                    let error = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32001, "message": "no", "data": demand } });
                    ([("content-type", "text/event-stream")], format!("event: message\ndata: {error}\n\n"))
                        .into_response()
                }
                Kind::Tool => {
                    let content = json!([{ "type": "text", "text": demand.to_string() }]);
                    answer(complete(json!({ "content": content, "isError": true })))
                }
                Kind::Again => answer(json!({ "resultType": "input_required", "requestState": "again" })),
            }
        }
        other => panic!("nobody sends {other}"),
    }
}

/// Iya-STS and the person, who answers `says` in turn.
struct Portal {
    says: Mutex<VecDeque<Result<bool, Trouble>>>,
    questions: Mutex<Vec<Value>>,
    given: Mutex<Vec<String>>,
}

#[async_trait]
impl Authority for Portal {
    async fn access(&self, session: &str, _door: &Door, scope: &str) -> Result<Access, Trouble> {
        assert_eq!(session, "visit");
        self.given.lock().unwrap().push(scope.to_string());
        Ok(token("ordinary"))
    }

    fn forget(&self, _session: &str, _door: &Door, _scope: &str) {}

    async fn approval(&self, _: &str, _: &Door, scope: &str, asked: &AgentTransaction) -> Result<Answer, Trouble> {
        assert_eq!(scope, "payroll.pay");
        self.questions.lock().unwrap().push(asked.authorization_details());
        match self.says.lock().unwrap().pop_front() {
            Some(Ok(true)) => Ok(Answer::Approved(token("approved"))),
            Some(Ok(false)) | None => Ok(Answer::Waiting(Duration::from_millis(5))),
            Some(Err(trouble)) => Err(trouble),
        }
    }

    fn headers(&self, _: &str, _: &str, access: &Access) -> Result<Vec<(String, String)>, Trouble> {
        let token = &access.access_token;
        Ok(vec![("Authorization".into(), format!("DPoP {token}")), ("DPoP".into(), format!("proof of {token}"))])
    }

    fn wants_nonce(&self, _: &str, status: u16, challenge: &str, nonce: &str) -> bool {
        status == 401 && challenge.contains("use_dpop_nonce") && nonce == "n"
    }
}

fn token(text: &str) -> Access {
    Access { access_token: text.into(), token_type: "DPoP".into(), expires_at: None, scope: String::new() }
}

fn bill() -> Value {
    json!({ "payee": "Acme Ltd", "amount": "100.00", "currency": "USD", "invoice": "1042" })
}

/// A model that calls `tool` when the person writes, and says what came back.
async fn model(
    Shared((tool, asked)): Shared<(&'static str, Arc<Mutex<Vec<Value>>>)>,
    Json(said): Json<Value>,
) -> Json<Value> {
    asked.lock().unwrap().push(said.clone());
    let last = said["messages"].as_array().unwrap().last().unwrap().clone();
    let message = if last["role"] == "tool" {
        json!({ "role": "assistant", "content": last["content"] })
    } else {
        json!({ "role": "assistant", "content": null, "tool_calls": [{ "id": "1", "type": "function", "function": { "name": tool, "arguments": bill().to_string() } }] })
    };
    Json(json!({ "choices": [{ "message": message, "finish_reason": "stop" }] }))
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    at
}

struct Stage {
    assistant: Arc<Assistant>,
    session: Arc<Session>,
    gateway: Arc<Gateway>,
    portal: Arc<Portal>,
    asked: Arc<Mutex<Vec<Value>>>,
}

struct Play {
    kind: Kind,
    demands: &'static str,
    calls: &'static str,
    fails: Vec<Fail>,
    says: Vec<Result<bool, Trouble>>,
}

impl Play {
    fn new(kind: Kind) -> Self {
        Play { kind, demands: "payroll.pay", calls: "payroll-pay", fails: vec![], says: vec![Ok(false), Ok(true)] }
    }

    async fn stage(self) -> Stage {
        let made = Arc::new(Gateway {
            kind: self.kind,
            demands: self.demands,
            fails: Mutex::new(self.fails.into()),
            paid: Mutex::default(),
            calls: Mutex::default(),
        });
        // A server without sessions and streams answers 405 to all but POST.
        let mcp = serve(Router::new().route("/mcp", post(gateway)).with_state(made.clone())).await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let chat =
            serve(Router::new().route("/v1/chat/completions", post(model)).with_state((self.calls, asked.clone())))
                .await;
        let config: Config = serde_json::from_value(json!({
            "publicUrl": "http://localhost:9800", "oidc": "oidc.json",
            "approvalsUrl": "https://sts.example.com/a", "delegationsUrl": "https://sts.example.com/d",
            "model": { "api": "chat-completions", "url": format!("{chat}/v1"), "name": "stub" },
            "services": [{ "name": "payroll", "url": format!("{mcp}/mcp"), "door": { "resource": "https://gateway.example.com/" },
                "listScope": "payroll.read", "tools": { "payroll-pay": { "scope": "payroll.pay", "approval": "payroll.pay" } } }]
        }))
        .unwrap();
        config.check().unwrap();
        let portal = Arc::new(Portal {
            says: Mutex::new(self.says.into()),
            questions: Mutex::default(),
            given: Mutex::default(),
        });
        let assistant = Arc::new(Assistant::new(config, portal.clone()).unwrap());
        Stage { assistant, session: Arc::new(Session::new("visit", "Alice")), gateway: made, portal, asked }
    }
}

impl Stage {
    fn begin(&self) {
        assert!(self.assistant.ask(self.session.clone(), "Pay Acme.".into()));
    }

    /// What it did with one message.
    async fn end(&self) -> Vec<Entry> {
        let done = async {
            while self.session.busy() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), done).await.expect("it ends");
        self.session.entries().1
    }

    async fn play(&self) -> Vec<Entry> {
        self.begin();
        self.end().await
    }

    async fn waits(&self) {
        for _ in 0..1000 {
            if matches!(step(&self.session.entries().1), Some((State::Waiting, _))) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("it does not wait: {:?}", self.session.entries().1);
    }

    fn paid(&self) -> Vec<(String, Value)> {
        self.gateway.paid.lock().unwrap().clone()
    }

    fn ids(&self) -> Vec<String> {
        let asked = self.portal.questions.lock().unwrap();
        asked.iter().map(|one| one[0]["transaction_id"].as_str().unwrap().to_string()).collect()
    }
}

/// The last call on the page.
fn step(entries: &[Entry]) -> Option<(State, String)> {
    entries.iter().rev().find_map(|one| match one {
        Entry::Step { state, note, .. } => Some((*state, note.clone())),
        _ => None,
    })
}

#[tokio::test]
async fn a_call_waits_for_the_person_and_is_then_made_once_in_every_gateways_words() {
    for kind in [Kind::Status, Kind::Error, Kind::Tool] {
        let stage = Play::new(kind).stage().await;
        let entries = stage.play().await;
        assert_eq!(step(&entries), Some((State::Done, String::new())), "{kind:?} {entries:?}");
        assert_eq!(stage.paid(), [("approved".to_string(), bill())], "{kind:?}");
        // Asked twice, about one question that has every argument in it.
        let ids = stage.ids();
        assert_eq!((ids.len(), &ids[0]), (2, &ids[1]), "{kind:?}");
        let question = stage.portal.questions.lock().unwrap()[0].to_string();
        assert!(["Acme Ltd", "100.00", "USD", "1042"].iter().all(|one| question.contains(one)), "{question}");
        assert_eq!(entries.last(), Some(&Entry::Assistant { text: "paid".into() }));
    }
}

#[tokio::test]
async fn a_call_the_gateway_holds_is_sent_again_and_asks_nobody_else() {
    let stage = Play::new(Kind::Again).stage().await;
    assert_eq!(step(&stage.play().await), Some((State::Done, String::new())));
    assert_eq!(stage.paid(), [("ordinary".to_string(), bill())]);
    assert!(stage.ids().is_empty());
    let calls = stage.gateway.calls.lock().unwrap();
    assert_eq!((calls.len(), calls[0].get("requestState")), (2, None));
}

#[tokio::test]
async fn a_no_is_an_answer_and_the_next_request_is_a_new_question() {
    let mut play = Play::new(Kind::Status);
    play.says = vec![Err(Trouble::Denied("private words".into())), Ok(true)];
    let stage = play.stage().await;
    let entries = stage.play().await;
    assert_eq!(step(&entries), Some((State::Refused, "It was not approved.".into())));
    assert!(stage.paid().is_empty());
    assert!(!format!("{entries:?}{:?}", stage.asked.lock().unwrap()).contains("private words"));
    stage.play().await;
    let ids = stage.ids();
    assert_ne!(ids[0], ids[1]);
    assert_eq!(stage.paid().len(), 1);
}

#[tokio::test]
async fn stopped_while_it_waits_it_goes_on_with_the_same_question_when_asked_again() {
    let mut play = Play::new(Kind::Status);
    play.says = vec![];
    let stage = play.stage().await;
    stage.begin();
    stage.waits().await;
    assert!(!stage.assistant.ask(stage.session.clone(), "And another.".into()), "one message at a time");
    stage.session.stop();
    assert_eq!(step(&stage.end().await).unwrap().0, State::Refused);
    assert!(stage.paid().is_empty());
    stage.portal.says.lock().unwrap().push_back(Ok(true));
    assert_eq!(step(&stage.play().await).unwrap().0, State::Done);
    let ids = stage.ids();
    assert!(ids.iter().all(|one| *one == ids[0]));
    assert_eq!(stage.paid().len(), 1);
}

#[tokio::test]
async fn a_lost_answer_is_unknown_and_the_call_is_not_repeated() {
    let mut play = Play::new(Kind::Status);
    play.fails = vec![Fail::Demand, Fail::Broken];
    let stage = play.stage().await;
    assert_eq!(step(&stage.play().await).unwrap().0, State::Unknown);
    assert_eq!(stage.gateway.calls.lock().unwrap().len(), 2, "the demand, and the approved call once");
}

#[tokio::test]
async fn a_nonce_is_answered_with_the_same_token() {
    let mut play = Play::new(Kind::Status);
    play.fails = vec![Fail::Demand, Fail::Nonce];
    let stage = play.stage().await;
    assert_eq!(step(&stage.play().await).unwrap().0, State::Done);
    assert_eq!(stage.paid().len(), 1);
    assert_eq!(stage.ids().len(), 2, "and nobody is asked again");
}

#[tokio::test]
async fn a_person_is_asked_only_about_what_the_call_is_and_once() {
    let mut other = Play::new(Kind::Status);
    other.demands = "payroll.fire";
    let stage = other.stage().await;
    assert_eq!(step(&stage.play().await).unwrap().0, State::Refused);
    assert!(stage.ids().is_empty());

    let mut again = Play::new(Kind::Status);
    again.fails = vec![Fail::Demand, Fail::Demand];
    let stage = again.stage().await;
    assert_eq!(step(&stage.play().await).unwrap().0, State::Refused);
    assert_eq!((stage.ids().len(), stage.paid().len()), (2, 0));
}

#[tokio::test]
async fn a_tool_nobody_configured_is_neither_offered_nor_called() {
    let mut play = Play::new(Kind::Status);
    play.calls = "payroll-fire";
    let stage = play.stage().await;
    let entries = stage.play().await;
    assert_eq!(step(&entries), None);
    assert!(stage.gateway.calls.lock().unwrap().is_empty());
    let offered = stage.asked.lock().unwrap()[0]["tools"].clone();
    assert_eq!((offered.as_array().unwrap().len(), &offered[0]["function"]["name"]), (1, &json!("payroll-pay")));
}

#[tokio::test]
async fn where_the_person_allows_nothing_the_page_says_where_to_allow_it() {
    let mut play = Play::new(Kind::Status);
    play.says = vec![Err(Trouble::SignIn)];
    let stage = play.stage().await;
    let entries = stage.play().await;
    assert!(entries.iter().any(|one| matches!(one, Entry::Problem { help: Help::SignIn, .. })), "{entries:?}");
    assert!(stage.portal.given.lock().unwrap().iter().any(|scope| scope == "payroll.read payroll.pay"));
}
