// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One request to a place behind Iya-STS: the token in the headers the place
//! wants, a proof of its key made for this request alone (RFC 9449), and once
//! more where the place asked for its nonce or has stopped taking the token.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use oidc_caep_risc::Access;

use crate::authority::{Authority, Trouble};
use crate::config::{Door, Failure, Scheme};

/// The most of one answer that is read.
pub const LARGEST_ANSWER: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// There is no token to send it with.
    #[error(transparent)]
    Trouble(#[from] Trouble),
    /// Nothing answered. `sent` is that the request may have arrived.
    #[error("{message}")]
    Lost { sent: bool, message: String },
}

/// The HTTP client for the gateway and the model. It follows no redirect,
/// because a token is for the address it was asked for.
pub fn http_client(tls_ca: Option<&Path>, timeout: Duration) -> Result<reqwest::Client, Failure> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10));
    if let Some(file) = tls_ca {
        let pem = std::fs::read(file).map_err(|err| format!("{}: {err}", file.display()))?;
        builder = builder.tls_certs_merge(reqwest::Certificate::from_pem_bundle(&pem)?);
    }
    Ok(builder.build()?)
}

/// Sends as the person of one session.
#[derive(Clone)]
pub struct Sender {
    pub http: reqwest::Client,
    pub authority: Arc<dyn Authority>,
    pub session: Arc<str>,
}

impl Sender {
    /// `approved` is the token of one approved call. It is good once, so where
    /// it is refused no other is asked for in its place.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        method: Method,
        url: &str,
        door: &Door,
        scope: &str,
        approved: Option<&Access>,
        headers: &HeaderMap,
        body: Option<&str>,
    ) -> Result<reqwest::Response, SendError> {
        let (mut nonce_sent, mut renewed) = (false, false);
        loop {
            let access = match approved {
                Some(access) => access.clone(),
                None => self.authority.access(&self.session, door, scope).await?,
            };
            let mut request = self.http.request(method.clone(), url).headers(headers.clone());
            for (name, value) in token_headers(self.authority.headers(method.as_str(), url, &access)?, door)? {
                request = request.header(name, value);
            }
            if let Some(body) = body {
                request = request.header(header::CONTENT_TYPE, "application/json").body(body.to_string());
            }
            let answer =
                request.send().await.map_err(|err| SendError::Lost { sent: !err.is_connect(), message: said(&err) })?;
            let status = answer.status().as_u16();
            let (challenge, nonce) = (text(answer.headers(), "www-authenticate"), text(answer.headers(), "dpop-nonce"));
            if self.authority.wants_nonce(url, status, &challenge, &nonce) && !nonce_sent {
                nonce_sent = true;
                continue;
            }
            if status == 401 && approved.is_none() && !renewed {
                // Revoked since it was issued, perhaps. Whether the assistant
                // still may is what the next request to Iya-STS answers.
                self.authority.forget(&self.session, door, scope);
                renewed = true;
                continue;
            }
            return Ok(answer);
        }
    }
}

/// The library's headers, as this place wants them.
fn token_headers(given: Vec<(String, String)>, door: &Door) -> Result<Vec<(HeaderName, HeaderValue)>, Trouble> {
    let mut out = Vec::new();
    for (name, value) in given {
        let broken = |_| Trouble::Broken(format!("the header {name} cannot be sent"));
        if !name.eq_ignore_ascii_case("authorization") {
            out.push((
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| broken(()))?,
                HeaderValue::from_str(&value).map_err(|_| broken(()))?,
            ));
            continue;
        }
        let value = match (door.scheme, value.split_once(' ')) {
            (Scheme::Bearer, Some((_, token))) => format!("Bearer {token}"),
            _ => value,
        };
        let mut value = HeaderValue::from_str(&value).map_err(|_| broken(()))?;
        value.set_sensitive(true);
        for wanted in &door.token_headers {
            out.push((HeaderName::from_bytes(wanted.as_bytes()).map_err(|_| broken(()))?, value.clone()));
        }
    }
    Ok(out)
}

fn text(headers: &HeaderMap, name: &str) -> String {
    headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("").to_string()
}

/// An error with its causes, and without the address, which may have a query.
fn said(err: &reqwest::Error) -> String {
    let mut out = if err.is_timeout() { "it took too long".to_string() } else { "no answer".to_string() };
    let mut cause = std::error::Error::source(err);
    while let Some(one) = cause {
        out = format!("{out}: {one}");
        cause = one.source();
    }
    out
}

/// The whole body, up to `limit`.
pub async fn body(answer: reqwest::Response, limit: usize) -> Result<Vec<u8>, SendError> {
    let mut out = Vec::new();
    let mut parts = answer.bytes_stream();
    while let Some(part) = parts.next().await {
        let part = part.map_err(|err| SendError::Lost { sent: true, message: said(&err) })?;
        if out.len() + part.len() > limit {
            return Err(SendError::Lost { sent: true, message: "the answer is too large".into() });
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn door(value: serde_json::Value) -> Door {
        serde_json::from_value(value).unwrap()
    }

    fn sent(door: &Door) -> Vec<(String, String)> {
        let given =
            vec![("Authorization".to_string(), "DPoP abc".to_string()), ("DPoP".to_string(), "proof".to_string())];
        token_headers(given, door)
            .unwrap()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_string()))
            .collect()
    }

    #[test]
    fn the_token_goes_where_the_gateway_reads_it() {
        let pairs =
            |rows: &[(&str, &str)]| rows.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        assert_eq!(
            sent(&door(serde_json::json!({ "resource": "r" }))),
            pairs(&[("authorization", "DPoP abc"), ("dpop", "proof")])
        );
        let two = door(
            serde_json::json!({ "resource": "r", "scheme": "Bearer", "tokenHeaders": ["Authorization", "X-Gateway-Authorization"] }),
        );
        assert_eq!(
            sent(&two),
            pairs(&[("authorization", "Bearer abc"), ("x-gateway-authorization", "Bearer abc"), ("dpop", "proof")])
        );
    }
}
