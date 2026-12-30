// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The page a person talks to the assistant on, and their sign-in to it.
//!
//! No token is ever in a page or an answer. What changes something is a POST
//! with the session's own value in a header, which no other site can send.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, Request, State as Shared};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use oidc_caep_risc::{AuthorizeOptions, EndSessionOptions, RelyingParty, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::assistant::Assistant;
use crate::session::{Session, Sessions, random_id};

/// `__Host-`: this host's alone, over https alone (a browser counts
/// http://localhost as that), for every path.
const SESSION: &str = "__Host-assistant";
const SIGNING_IN: &str = "__Host-assistant-signing-in";
const SIGNING_IN_MAX: usize = 1000;
const SIGNING_IN_TIME: Duration = Duration::from_secs(10 * 60);
const MESSAGE_MAX: usize = 4000;
const CSRF: &str = "x-assistant";
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

pub struct Web {
    pub assistant: Arc<Assistant>,
    pub rp: Arc<RelyingParty>,
    sessions: Sessions,
    /// Sign-ins that have not come back.
    signing_in: Mutex<HashMap<String, (Instant, Transaction)>>,
    host: String,
}

type Site = Arc<Web>;

pub fn router(assistant: Arc<Assistant>, rp: Arc<RelyingParty>) -> Router {
    let public = Url::parse(&assistant.config.public_url).expect("the configuration was checked");
    let host = match (public.host_str(), public.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (host, _) => host.unwrap_or_default().to_string(),
    };
    let web = Arc::new(Web { assistant, rp, sessions: Sessions::default(), signing_in: Mutex::default(), host });
    Router::new()
        .route("/", get(|| async { file("text/html; charset=utf-8", include_str!("../static/index.html")) }))
        .route("/app.js", get(|| async { file("text/javascript; charset=utf-8", include_str!("../static/app.js")) }))
        .route("/style.css", get(|| async { file("text/css; charset=utf-8", include_str!("../static/style.css")) }))
        .route("/sign-in", get(sign_in))
        .route("/callback", get(callback))
        .route("/api/state", get(state))
        .route("/api/ask", post(ask))
        .route("/api/stop", post(stop))
        .route("/api/new", post(new))
        .route("/api/sign-out", post(sign_out))
        .layer(from_fn_with_state(web.clone(), guard))
        // Asked by whatever runs it, under whatever name.
        .route("/healthz", get(|| async { "ok" }))
        .with_state(web)
}

fn file(kind: &'static str, text: &'static str) -> Response {
    ([(header::CONTENT_TYPE, kind)], text).into_response()
}

/// For every request and answer. A page of another name that was pointed at
/// this address (DNS rebinding) is no page of this application.
async fn guard(Shared(web): Shared<Site>, request: Request, next: Next) -> Response {
    let host = request.headers().get(header::HOST).and_then(|host| host.to_str().ok()).unwrap_or_default();
    let mut answer = if host.eq_ignore_ascii_case(&web.host) {
        next.run(request).await
    } else {
        StatusCode::MISDIRECTED_REQUEST.into_response()
    };
    let headers = answer.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    answer
}

fn cookie(headers: &HeaderMap, name: &str) -> String {
    let all = headers.get_all(header::COOKIE).iter().filter_map(|value| value.to_str().ok());
    let found =
        all.flat_map(|line| line.split(';')).filter_map(|one| one.trim().split_once('=')).find(|(key, _)| *key == name);
    found.map(|(_, value)| value.to_string()).unwrap_or_default()
}

fn set_cookie(name: &str, value: &str, seconds: Option<u64>) -> HeaderValue {
    let age = seconds.map(|age| format!("; Max-Age={age}")).unwrap_or_default();
    // Lax: the sign-in comes back from another site.
    HeaderValue::from_str(&format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax{age}"))
        .expect("a cookie of plain letters")
}

impl Web {
    fn session(&self, headers: &HeaderMap) -> Option<Arc<Session>> {
        self.sessions.get(&cookie(headers, SESSION))
    }

    /// The session of a request that changes something.
    fn acting(&self, headers: &HeaderMap) -> Result<Arc<Session>, StatusCode> {
        let session = self.session(headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let given = headers.get(CSRF).map(HeaderValue::as_bytes).unwrap_or_default();
        if given == session.csrf.as_bytes() { Ok(session) } else { Err(StatusCode::FORBIDDEN) }
    }

    /// Forgets a visit: its task, its page, and its tokens in the library.
    async fn forget(&self, id: &str) {
        self.sessions.remove(id);
        let (rp, id) = (self.rp.clone(), id.to_string());
        let _ = tokio::task::spawn_blocking(move || rp.remove_session(&id)).await;
    }
}

async fn sign_in(Shared(web): Shared<Site>) -> Response {
    match web.rp.authorize_async(AuthorizeOptions::default()).await {
        Ok(started) => {
            let (id, url) = (random_id(), started.url.clone());
            let mut waiting = web.signing_in.lock().unwrap();
            waiting.retain(|_, (since, _)| since.elapsed() < SIGNING_IN_TIME);
            if waiting.len() >= SIGNING_IN_MAX {
                let oldest = waiting.iter().min_by_key(|(_, (since, _))| *since).map(|(id, _)| id.clone());
                oldest.and_then(|id| waiting.remove(&id));
            }
            waiting.insert(id.clone(), (Instant::now(), started));
            ([(header::SET_COOKIE, set_cookie(SIGNING_IN, &id, Some(SIGNING_IN_TIME.as_secs())))], Redirect::to(&url))
                .into_response()
        }
        Err(err) => {
            tracing::warn!(%err, "a sign-in could not start");
            Redirect::to("/#unavailable").into_response()
        }
    }
}

async fn callback(
    Shared(web): Shared<Site>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let done = set_cookie(SIGNING_IN, "", Some(0));
    let started = web
        .signing_in
        .lock()
        .unwrap()
        .remove(&cookie(&headers, SIGNING_IN))
        .filter(|(since, _)| since.elapsed() < SIGNING_IN_TIME);
    let Some((_, started)) = started else {
        return ([(header::SET_COOKIE, done)], Redirect::to("/#not-started")).into_response();
    };
    // Refused here, usually, where the person has not said yet that the
    // assistant may work for them.
    let refused = query.contains_key("error");
    // A new id each time, so nobody is signed in to one that was known before.
    let id = random_id();
    let login = match web.rp.complete_session_async(query, started, id.clone()).await {
        Ok(login) => login,
        Err(err) => {
            tracing::warn!(%err, "a sign-in failed");
            return ([(header::SET_COOKIE, done)], Redirect::to(if refused { "/#refused" } else { "/#failed" }))
                .into_response();
        }
    };
    let name = [&login.name, &login.preferred_username, &login.email]
        .into_iter()
        .find(|name| !name.is_empty())
        .cloned()
        .unwrap_or_default();
    let mut gone = web.sessions.add(Session::new(&id, &name));
    gone.push(cookie(&headers, SESSION));
    for old in gone.iter().filter(|old| !old.is_empty()) {
        web.forget(old).await;
    }
    let mut answer = Redirect::to("/").into_response();
    answer.headers_mut().append(header::SET_COOKIE, done);
    answer.headers_mut().append(header::SET_COOKIE, set_cookie(SESSION, &id, None));
    answer
}

async fn state(Shared(web): Shared<Site>, headers: HeaderMap) -> Json<Value> {
    let config = &web.assistant.config;
    let mut out = json!({ "assistant": config.name, "approvals": config.approvals_url, "delegations": config.delegations_url, "signedIn": false });
    if let Some(session) = web.session(&headers) {
        // `busy` first: where it ends in between, the page asks once more.
        out["busy"] = json!(session.busy());
        let (changes, entries) = session.entries();
        for (name, value) in [
            ("signedIn", json!(true)),
            ("person", json!(session.name)),
            ("csrf", json!(session.csrf)),
            ("changes", json!(changes)),
            ("entries", json!(entries)),
            ("suggestions", json!(config.suggestions)),
        ] {
            out[name] = value;
        }
    }
    Json(out)
}

#[derive(Deserialize)]
struct Asked {
    message: String,
}

async fn ask(
    Shared(web): Shared<Site>,
    headers: HeaderMap,
    Json(asked): Json<Asked>,
) -> Result<StatusCode, StatusCode> {
    let session = web.acting(&headers)?;
    let message = asked.message.trim();
    if message.is_empty() || message.len() > MESSAGE_MAX {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if web.assistant.ask(session, message.to_string()) { Ok(StatusCode::ACCEPTED) } else { Err(StatusCode::CONFLICT) }
}

async fn stop(Shared(web): Shared<Site>, headers: HeaderMap) -> Result<StatusCode, StatusCode> {
    web.acting(&headers)?.stop();
    Ok(StatusCode::NO_CONTENT)
}

async fn new(Shared(web): Shared<Site>, headers: HeaderMap) -> Result<StatusCode, StatusCode> {
    let session = web.acting(&headers)?;
    let mut talk = session.talk.try_lock().map_err(|_| StatusCode::CONFLICT)?;
    *talk = None;
    session.clear();
    Ok(StatusCode::NO_CONTENT)
}

/// Ends the visit here, and answers where the person signs out of Iya-STS.
async fn sign_out(Shared(web): Shared<Site>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let session = web.acting(&headers)?;
    let id_token = web.rp.session(&session.id).map(|login| login.id_token).unwrap_or_default();
    let go = web.rp.end_session_url(EndSessionOptions { id_token, ..EndSessionOptions::default() });
    web.forget(&session.id).await;
    Ok(([(header::SET_COOKIE, set_cookie(SESSION, "", Some(0)))], Json(json!({ "go": go }))).into_response())
}
