// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What is sent to the Claude API and what is made of its answers. The API is
//! a stand-in: no test asks a model anything.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use http::HeaderMap;
use oidc_caep_risc::{Access, AgentTransaction};
use payments_assistant::authority::{Answer, Authority, Trouble};
use payments_assistant::config::{Door, ModelConfig};
use payments_assistant::mcp::Tool;
use payments_assistant::model::{Model, Told};
use payments_assistant::outbound::Sender;
use serde_json::{Value, json};

/// A key of Claude's is no business of Iya-STS's.
struct Nobody;

#[async_trait]
impl Authority for Nobody {
    async fn access(&self, _: &str, _: &Door, _: &str) -> Result<Access, Trouble> {
        unreachable!()
    }
    fn forget(&self, _: &str, _: &Door, _: &str) {}
    async fn approval(&self, _: &str, _: &Door, _: &str, _: &AgentTransaction) -> Result<Answer, Trouble> {
        unreachable!()
    }
    fn headers(&self, _: &str, _: &str, _: &Access) -> Result<Vec<(String, String)>, Trouble> {
        unreachable!()
    }
    fn wants_nonce(&self, _: &str, _: u16, _: &str, _: &str) -> bool {
        false
    }
}

type Api = Arc<(Mutex<VecDeque<Value>>, Mutex<Vec<Value>>)>;

async fn messages(State(api): State<Api>, headers: HeaderMap, Json(asked): Json<Value>) -> Json<Value> {
    assert_eq!(headers["authorization"], "Bearer a-key");
    api.1.lock().unwrap().push(asked);
    Json(api.0.lock().unwrap().pop_front().expect("another answer"))
}

fn answer(stop: &str, content: Value) -> Value {
    json!({ "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": content,
        "stop_reason": stop, "stop_sequence": null, "usage": { "input_tokens": 1, "output_tokens": 1 } })
}

async fn claude(answers: Vec<Value>) -> (Model, Sender, Api) {
    let api: Api = Arc::new((Mutex::new(answers.into()), Mutex::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new().route("/v1/messages", post(messages)).with_state(api.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let key_file =
        std::env::temp_dir().join(format!("claude-key-{}-{}", std::process::id(), url.rsplit(':').next().unwrap()));
    std::fs::write(&key_file, "a-key\n").unwrap();
    let config = ModelConfig::Claude { name: "claude-opus-5-6".into(), key_file: key_file.clone(), url: Some(url) };
    let model = Model::new(&config, "You help.".into()).unwrap();
    std::fs::remove_file(key_file).unwrap();
    let sender = Sender { http: reqwest::Client::new(), authority: Arc::new(Nobody), session: "visit".into() };
    (model, sender, api)
}

fn tools() -> Vec<Tool> {
    let schema =
        json!({ "type": "object", "properties": { "invoice": { "type": "string" } }, "required": ["invoice"] });
    vec![Tool { name: "payroll-pay".into(), description: "Pays a bill.".into(), schema }]
}

#[tokio::test]
async fn a_tool_is_called_and_the_conversation_goes_back_as_it_came() {
    let thought = json!({ "type": "thinking", "thinking": "", "signature": "sealed" });
    let call = json!({ "type": "tool_use", "id": "toolu_1", "name": "payroll-pay", "input": { "invoice": "1042" } });
    let (model, sender, api) = claude(vec![
        answer("tool_use", json!([thought, call])),
        answer("end_turn", json!([{ "type": "text", "text": "Paid." }])),
    ])
    .await;
    let mut talk = model.conversation();
    talk.person("Pay Acme.");
    let turn = model.think(&sender, &mut talk, &tools()).await.unwrap();
    assert_eq!((turn.calls.len(), turn.calls[0].tool.as_str()), (1, "payroll-pay"));
    assert_eq!(turn.calls[0].arguments.as_ref().unwrap()["invoice"], "1042");
    talk.results(&[Told { id: "toolu_1".into(), text: "It was not approved.".into(), failed: true }]);
    assert_eq!(model.think(&sender, &mut talk, &tools()).await.unwrap().text, "Paid.");

    let asked = api.1.lock().unwrap();
    assert_eq!(
        (&asked[0]["model"], &asked[0]["output_config"]["effort"]),
        (&json!("claude-opus-5-6"), &json!("medium"))
    );
    assert_eq!(asked[0]["tools"][0]["input_schema"]["required"], json!(["invoice"]));
    // Its reasoning is good only where it was, unchanged.
    assert_eq!(asked[1]["messages"][1]["content"], json!([thought, call]));
    let result = &asked[1]["messages"][2]["content"][0];
    assert_eq!((&result["tool_use_id"], &result["is_error"]), (&json!("toolu_1"), &json!(true)));
}

#[tokio::test]
async fn a_call_in_an_answer_that_was_cut_off_is_not_made() {
    let call = json!([{ "type": "tool_use", "id": "toolu_1", "name": "payroll-pay", "input": { "invoice": "10" } }]);
    for (stop, why) in [("max_tokens", "stopped early"), ("refusal", "declined")] {
        let (model, sender, _) = claude(vec![answer(stop, call.clone())]).await;
        let mut talk = model.conversation();
        talk.person("Pay Acme.");
        let said = model.think(&sender, &mut talk, &tools()).await.unwrap_err().to_string();
        assert!(said.contains(why), "{stop}: {said}");
        assert_eq!(talk.len(), 1);
    }
}
