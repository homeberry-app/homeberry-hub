//! Short-lived discovery approvals. No invitation or device credential is advertised.
use homeberry_hub::{Result, digest, now_seconds};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Enrollments(BTreeMap<String, Pending>);
struct Pending {
    name: String,
    verification: String,
    expires: i64,
    invitation: Option<String>,
}
impl Enrollments {
    fn prune(&mut self) {
        self.0.retain(|_, p| p.expires > now_seconds());
    }
    pub fn request(&mut self, ticket: &str, name: &str, fingerprint: &str) -> Result<Value> {
        self.prune();
        if !valid_ticket(ticket)
            || name.trim().is_empty()
            || name.chars().count() > 60
            || name.chars().any(char::is_control)
        {
            return Err("invalid request".into());
        }
        let id = digest(ticket.as_bytes());
        if !self.0.contains_key(&id) {
            if self.0.len() >= 8 {
                return Err("too many pending requests; retry in five minutes".into());
            }
            self.0.insert(
                id,
                Pending {
                    name: name.trim().into(),
                    verification: digest(
                        format!("homeberry-hub-approval-v1|{fingerprint}|{ticket}").as_bytes(),
                    )[..16]
                        .to_uppercase(),
                    expires: now_seconds() + 300,
                    invitation: None,
                },
            );
        }
        self.poll(ticket)
    }
    pub fn poll(&mut self, ticket: &str) -> Result<Value> {
        self.prune();
        if !valid_ticket(ticket) {
            return Err("invalid request".into());
        }
        Ok(match self.0.get(&digest(ticket.as_bytes())) {
            Some(p) => match &p.invitation {
                Some(code) => json!({"state":"approved","code":code}),
                None => json!({"state":"pending"}),
            },
            None => json!({"state":"expired"}),
        })
    }
    pub fn list(&mut self) -> Value {
        self.prune();
        Value::Array(
            self.0
                .iter()
                .filter(|(_, p)| p.invitation.is_none())
                .map(|(id, p)| {
                    json!({
                        "id":id,"name":p.name,"verification":p.verification,"expires":p.expires
                    })
                })
                .collect(),
        )
    }
    pub fn waiting(&mut self, id: &str) -> bool {
        self.prune();
        self.0.get(id).is_some_and(|p| p.invitation.is_none())
    }
    pub fn approve(&mut self, id: &str, code: String, expires: i64) -> Result<()> {
        self.prune();
        let p = self.0.get_mut(id).ok_or("request expired")?;
        if p.invitation.is_none() {
            p.invitation = Some(code);
            p.expires = expires;
        }
        Ok(())
    }
    pub fn reject(&mut self, id: &str) {
        self.0.remove(id);
    }
}
fn valid_ticket(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approvals_are_private_bounded_and_bound_to_the_certificate() {
        let mut pending = Enrollments::default();
        let ticket = "a".repeat(64);
        assert_eq!(
            pending.request(&ticket, "Phone", "cert-a").unwrap()["state"],
            "pending"
        );
        let first = pending.list()[0]["verification"].clone();
        let mut other = Enrollments::default();
        other.request(&ticket, "Phone", "cert-b").unwrap();
        assert_ne!(first, other.list()[0]["verification"]);
        assert_eq!(pending.poll(&"b".repeat(64)).unwrap()["state"], "expired");
        let id = digest(ticket.as_bytes());
        pending
            .approve(&id, "private invitation".into(), now_seconds() + 300)
            .unwrap();
        assert_eq!(pending.poll(&ticket).unwrap()["code"], "private invitation");
        assert_eq!(pending.list(), json!([]));
        for n in 1..8 {
            pending
                .request(&format!("{n:064x}"), "Phone", "cert")
                .unwrap();
        }
        assert!(
            pending
                .request(&format!("{:064x}", 9), "Phone", "cert")
                .is_err()
        );
        pending.reject(&id);
        assert_eq!(pending.poll(&ticket).unwrap()["state"], "expired");
    }
    #[test]
    fn expired_requests_cannot_be_approved_and_retries_do_not_extend_lifetime() {
        let mut pending = Enrollments::default();
        let ticket = "c".repeat(64);
        pending.request(&ticket, "Phone", "cert").unwrap();
        let id = digest(ticket.as_bytes());
        let expiry = pending.0[&id].expires;
        pending.request(&ticket, "Phone", "cert").unwrap();
        assert_eq!(pending.0[&id].expires, expiry);
        pending.0.get_mut(&id).unwrap().expires = 0;
        assert!(!pending.waiting(&id));
        assert!(pending.approve(&id, "secret".into(), expiry).is_err());
        assert!(pending.request("bad", "Phone", "cert").is_err());
    }
}
