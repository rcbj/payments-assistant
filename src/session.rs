// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What is kept of one person's visit: what was said, and the questions put
//! to them that nobody has answered yet. It is in this process's memory, under
//! the random value of their cookie. The tokens are the library's to keep.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::model::Conversation;

const SESSIONS_MAX: usize = 10_000;
const IDLE: Duration = Duration::from_secs(8 * 60 * 60);
/// The page shows the newest of them.
const ENTRIES_MAX: usize = 400;

/// 256 random bits, for a cookie.
pub fn random_id() -> String {
    let bytes: [u8; 32] = rand::random();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One line of the page.
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Entry {
    Person {
        text: String,
    },
    Assistant {
        text: String,
    },
    Step {
        service: String,
        tool: String,
        arguments: Value,
        state: State,
        note: String,
    },
    /// Why it could not go on. `help` is where the person can change that.
    Problem {
        text: String,
        help: Help,
    },
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum State {
    Calling,
    /// For the person's approval.
    Waiting,
    Done,
    Refused,
    /// Nothing came back that says whether it was done.
    Unknown,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Help {
    None,
    SignIn,
    Delegations,
}

/// The entries, and a number that moves with every change of them.
#[derive(Default)]
struct Page {
    entries: Vec<Entry>,
    dropped: usize,
    changes: u64,
}

pub struct Session {
    pub id: Arc<str>,
    pub name: String,
    pub csrf: String,
    page: Mutex<Page>,
    /// One message at a time. The task holds the conversation meanwhile.
    pub talk: Arc<tokio::sync::Mutex<Option<Conversation>>>,
    /// Stops the task that runs, at its next step.
    stop: Mutex<CancellationToken>,
    /// The id of each question put to the person and not used up, by the call
    /// it is about. The same call asked for again goes on with it, and the
    /// person is not asked twice.
    asked: Mutex<HashMap<String, String>>,
    seen: Mutex<Instant>,
}

impl Session {
    pub fn new(id: &str, name: &str) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            csrf: random_id(),
            page: Mutex::default(),
            talk: Arc::default(),
            stop: Mutex::default(),
            asked: Mutex::default(),
            seen: Mutex::new(Instant::now()),
        }
    }

    /// Adds a line, and answers its number for `change`.
    pub fn say(&self, entry: Entry) -> usize {
        let mut page = self.page.lock().unwrap();
        page.entries.push(entry);
        if page.entries.len() > ENTRIES_MAX {
            page.entries.remove(0);
            page.dropped += 1;
        }
        page.changes += 1;
        page.dropped + page.entries.len() - 1
    }

    pub fn step(&self, number: usize, now: State, said: impl Into<String>) {
        let mut page = self.page.lock().unwrap();
        let at = number.checked_sub(page.dropped);
        if let Some(Entry::Step { state, note, .. }) = at.and_then(|at| page.entries.get_mut(at)) {
            (*state, *note) = (now, said.into());
            page.changes += 1;
        }
    }

    pub fn entries(&self) -> (u64, Vec<Entry>) {
        let page = self.page.lock().unwrap();
        (page.changes, page.entries.clone())
    }

    /// Empties the page and the questions. The conversation is the caller's,
    /// who has it only while nothing runs.
    pub fn clear(&self) {
        let mut page = self.page.lock().unwrap();
        *page = Page { changes: page.changes + 1, ..Page::default() };
        self.asked.lock().unwrap().clear();
    }

    pub fn busy(&self) -> bool {
        self.talk.try_lock().is_err()
    }

    /// The stop of a task that begins now.
    pub fn begin(&self) -> CancellationToken {
        let fresh = CancellationToken::new();
        *self.stop.lock().unwrap() = fresh.clone();
        fresh
    }

    pub fn stop(&self) {
        self.stop.lock().unwrap().cancel();
    }

    /// The id of the question about one call: the one there is, or a new one.
    pub fn question(&self, call: &str, fresh: impl FnOnce() -> String) -> String {
        self.asked.lock().unwrap().entry(call.to_string()).or_insert_with(fresh).clone()
    }

    /// The question is used up, by a yes, a no or its time.
    pub fn answered(&self, call: &str) {
        self.asked.lock().unwrap().remove(call);
    }
}

#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, Arc<Session>>>);

impl Sessions {
    /// Adds it. Where there is no room, the one longest unused goes, and its
    /// id is answered with those that were idle too long.
    pub fn add(&self, session: Session) -> Vec<String> {
        let mut all = self.0.lock().unwrap();
        let mut gone: Vec<String> = all.iter().filter(|(_, one)| idle(one)).map(|(id, _)| id.clone()).collect();
        if all.len() - gone.len() >= SESSIONS_MAX {
            gone.extend(all.iter().min_by_key(|(_, one)| *one.seen.lock().unwrap()).map(|(id, _)| id.clone()));
        }
        for id in &gone {
            if let Some(one) = all.remove(id) {
                one.stop();
            }
        }
        all.insert(session.id.to_string(), Arc::new(session));
        gone
    }

    pub fn get(&self, id: &str) -> Option<Arc<Session>> {
        let found = self.0.lock().unwrap().get(id).filter(|one| !idle(one)).cloned()?;
        *found.seen.lock().unwrap() = Instant::now();
        Some(found)
    }

    pub fn remove(&self, id: &str) -> Option<Arc<Session>> {
        let found = self.0.lock().unwrap().remove(id)?;
        found.stop();
        Some(found)
    }
}

fn idle(session: &Session) -> bool {
    // A task that runs, or waits for an answer, keeps the visit alive.
    session.seen.lock().unwrap().elapsed() > IDLE && !session.busy()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_keeps_the_newest_lines_and_a_step_finds_its_own() {
        let session = Session::new("s", "Alice");
        for i in 0..ENTRIES_MAX {
            session.say(Entry::Person { text: i.to_string() });
        }
        let step = session.say(Entry::Step {
            service: "payroll".into(),
            tool: "pay".into(),
            arguments: Value::Null,
            state: State::Calling,
            note: String::new(),
        });
        session.say(Entry::Person { text: "last".into() });
        session.step(step, State::Done, "ok");
        let (_, entries) = session.entries();
        assert_eq!(entries.len(), ENTRIES_MAX);
        assert!(matches!(&entries[ENTRIES_MAX - 2], Entry::Step { state: State::Done, .. }));
        // One that is no longer shown changes nothing.
        session.step(0, State::Refused, "");
    }

    #[test]
    fn the_same_call_goes_on_with_its_question_until_it_is_answered() {
        let session = Session::new("s", "Alice");
        assert_eq!(session.question("pay 100", || "tx-1".into()), "tx-1");
        assert_eq!(session.question("pay 100", || "tx-2".into()), "tx-1");
        assert_eq!(session.question("pay 101", || "tx-3".into()), "tx-3");
        session.answered("pay 100");
        assert_eq!(session.question("pay 100", || "tx-4".into()), "tx-4");
    }
}
