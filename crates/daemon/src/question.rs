//! What the server asked and has no answer to yet.

use std::time::Duration;
use vpnsuite_protocol::{Challenge, Credentials, Secret, printable};

/// How much longer a sign-in may take while the user is asked something.
pub const ANSWER_TIME: Duration = Duration::from_secs(120);
const MAX_TEXT: usize = 500;

pub struct Question {
    profile_id: String,
    pub challenge: Challenge,
    /// Set if the session that asked ends over it. Then this goes into the next
    /// connect, together with the answer.
    cookie: Option<Secret>,
}

impl Question {
    pub fn new(profile_id: &str, challenge: Challenge, cookie: Option<Secret>) -> Self {
        let text = printable(&challenge.text).chars().take(MAX_TEXT).collect();
        Self { profile_id: profile_id.to_owned(), challenge: Challenge { text, ..challenge }, cookie }
    }

    /// The profile whose session asked.
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Whether the session that asked is waiting for the answer.
    pub fn is_live(&self) -> bool {
        self.cookie.is_none()
    }

    /// Give a new connection what it needs, if it answers this question.
    pub fn answer_with(self, profile_id: &str, credentials: &mut Credentials) {
        if let Some(cookie) = self.cookie
            && self.profile_id == profile_id
            && credentials.response.is_some()
        {
            credentials.challenge_cookie = cookie;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(cookie: Option<&str>) -> Question {
        let challenge = Challenge { text: format!("Code\x1b[2J{}", "x".repeat(1000)), echo: false };
        Question::new("a", challenge, cookie.map(|c| Secret(c.into())))
    }

    #[test]
    fn the_cookie_goes_only_with_an_answer_to_the_same_profile() {
        let answer = |profile: &str, response: Option<&str>| {
            let mut credentials = Credentials { response: response.map(|r| Secret(r.into())), ..Default::default() };
            question(Some("CRV1:c")).answer_with(profile, &mut credentials);
            credentials.challenge_cookie.0.clone()
        };
        assert_eq!(answer("a", Some("1")), "CRV1:c");
        assert_eq!(answer("a", Some("")), "CRV1:c");
        assert_eq!(answer("a", None), "");
        assert_eq!(answer("b", Some("1")), "");
    }

    #[test]
    fn the_words_of_the_server_are_defused() {
        let q = question(None);
        assert!(q.is_live() && !question(Some("c")).is_live());
        assert_eq!(q.challenge.text.chars().count(), MAX_TEXT);
        assert!(q.challenge.text.starts_with("Code[2J"));
    }
}
