//! Signed compute control messages. The receiver supplies the expected
//! scope, route and key from authenticated policy. The server must consume
//! each caller nonce atomically before performing an operation.
use crate::{
    app_profile::{MAX_EXACT_INTEGER, jcs},
    signed_json,
    uri::parse_realm_name,
    verifier::{check_proof, decode_digest, hash_bytes, tagged_json},
};
use ed25519_dalek::VerifyingKey;
use serde::Serialize;
use serde_json::{Value, json};

pub const MAX_WIRE_BYTES: usize = 256 * 1024;
const MAX_TTL_MS: u64 = 120_000;
const REQUEST: &str = "actrium/compute-control-request/1";
const RESPONSE: &str = "actrium/compute-control-response/1";

#[derive(Clone, Serialize)]
pub struct Scope {
    pub realm: String,
    pub audience: String,
    pub identity: String,
    pub role: String,
}

impl Scope {
    fn validate(&self, op: &str) -> Result<(), &'static str> {
        if !matches!(
            op,
            "acquire"
                | "renew"
                | "status"
                | "revoke"
                | "release"
                | "quarantine"
                | "registration"
                | "challenge"
                | "evidence"
                | "ready"
                | "current"
                | "revoke-session"
                | "invalidate"
        ) {
            return Err("invalid control operation");
        }
        if self.realm.len() > 512
            || parse_realm_name(&self.realm).is_err()
            || [&self.audience, &self.identity]
                .iter()
                .any(|s| !(1..=512).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_graphic()))
            || !(1..=64).contains(&self.role.len())
            || !self.role.as_bytes()[0].is_ascii_lowercase()
            || !self
                .role
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err("invalid control scope");
        }
        Ok(())
    }
}

fn valid_json(value: &Value, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    match value {
        Value::Number(n) => n
            .as_i64()
            .is_some_and(|v| v.unsigned_abs() <= MAX_EXACT_INTEGER),
        Value::Array(a) => a.iter().all(|v| valid_json(v, depth + 1)),
        Value::Object(o) => o.values().all(|v| valid_json(v, depth + 1)),
        _ => true,
    }
}

// Keep the signing input bounded independently of the evidence size.
// Neither the packet nor its arbitrary payload implements Debug here.
struct Packet {
    body: Value,
    signer: VerifyingKey,
    input: Vec<u8>,
    issued_ms: u64,
    expires_ms: u64,
}

impl Packet {
    fn new(
        domain: &str,
        signer: &VerifyingKey,
        mut body: Value,
        issued: u64,
        expires: u64,
        payload: Value,
    ) -> Result<Self, &'static str> {
        if issued == 0
            || expires > MAX_EXACT_INTEGER
            || expires <= issued
            || expires - issued > MAX_TTL_MS
        {
            return Err("invalid control lifetime");
        }
        if signer.is_weak() || !payload.is_object() || !valid_json(&payload, 0) {
            return Err("invalid control key or payload");
        }
        body["domain"] = domain.into();
        body["signer"] = hex::encode(signer.as_bytes()).into();
        body["issued_ms"] = issued.into();
        body["expires_ms"] = expires.into();
        body["payload"] = payload;
        let input = tagged_json(
            domain,
            json!(hex::encode(hash_bytes(jcs(&body).as_bytes()))),
        );
        let packet = Self {
            body,
            signer: *signer,
            input,
            issued_ms: issued,
            expires_ms: expires,
        };
        if packet.wire(&[0; 64]).len() >= MAX_WIRE_BYTES {
            return Err("oversized control message");
        }
        Ok(packet)
    }

    fn wire(&self, signature: &[u8; 64]) -> Vec<u8> {
        jcs(&json!({"body":self.body,"signature":hex::encode(signature)})).into_bytes()
    }

    fn encode(&self, signature: &[u8]) -> Result<Vec<u8>, &'static str> {
        let sig: &[u8; 64] = signature
            .try_into()
            .map_err(|_| "invalid signature length")?;
        check_proof(&self.signer, &self.input, sig).map_err(|_| "invalid control signature")?;
        Ok(self.wire(sig))
    }

    fn validate(&self, raw: &[u8], signature: &[u8; 64], now_ms: u64) -> Result<(), &'static str> {
        if !(self.issued_ms..self.expires_ms).contains(&now_ms) {
            return Err("control message outside validity window");
        }
        // Reconstruct every transport field from the selected route, trusted
        // peer, local request and bounded parsed values. Exact byte equality
        // also excludes extra fields, duplicate meanings and non-JCS input.
        if self.encode(signature)? != raw {
            return Err("unexpected control envelope");
        }
        Ok(())
    }
}

struct Received {
    signature: [u8; 64],
    issued_ms: u64,
    expires_ms: u64,
    body: Value,
}

impl Received {
    fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() >= MAX_WIRE_BYTES {
            return Err("oversized control message");
        }
        let mut value = signed_json::parse(raw).map_err(|_| "invalid control JSON")?;
        let sig = value["signature"]
            .as_str()
            .ok_or("missing control signature")?;
        let mut signature = [0; 64];
        hex::decode_to_slice(sig, &mut signature)
            .map_err(|_| "invalid control signature encoding")?;
        let body = value.get_mut("body").ok_or("missing body")?.take();
        let issued_ms = body["issued_ms"].as_u64().ok_or("missing issue time")?;
        let expires_ms = body["expires_ms"].as_u64().ok_or("missing expiry time")?;
        Ok(Self {
            signature,
            issued_ms,
            expires_ms,
            body,
        })
    }
}

pub struct Request {
    packet: Packet,
    nonce: [u8; 32],
}

impl Request {
    /// Use 32 fresh random bytes from the caller's CSPRNG for every request.
    pub fn new(
        scope: &Scope,
        op: &str,
        caller: &VerifyingKey,
        nonce: [u8; 32],
        issued_ms: u64,
        expires_ms: u64,
        payload: Value,
    ) -> Result<Self, &'static str> {
        scope.validate(op)?;
        if nonce == [0; 32] {
            return Err("missing control nonce");
        }
        let body = json!({"scope":scope,"op":op,"nonce":hex::encode(nonce)});
        let packet = Packet::new(REQUEST, caller, body, issued_ms, expires_ms, payload)?;
        Ok(Self { packet, nonce })
    }

    /// Verify the original HTTP body before decoding the operation-specific
    /// payload. Every payload handler must enforce its own strict schema.
    pub fn verify(
        raw: &[u8],
        scope: &Scope,
        op: &str,
        caller: &VerifyingKey,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        let mut received = Received::parse(raw)?;
        let nonce = received.body["nonce"]
            .as_str()
            .and_then(decode_digest)
            .ok_or("invalid control nonce")?;
        let req = Self::new(
            scope,
            op,
            caller,
            nonce,
            received.issued_ms,
            received.expires_ms,
            received
                .body
                .get_mut("payload")
                .ok_or("missing payload")?
                .take(),
        )?;
        req.packet.validate(raw, &received.signature, now_ms)?;
        Ok(req)
    }

    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }
    pub fn digest(&self) -> [u8; 32] {
        hash_bytes(&self.packet.input)
    }
    pub fn sign_input(&self) -> Vec<u8> {
        self.packet.input.clone()
    }
    pub fn encode(&self, signature: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.packet.encode(signature)
    }
    pub fn payload(&self) -> &Value {
        &self.packet.body["payload"]
    }
    pub fn issued_ms(&self) -> u64 {
        self.packet.issued_ms
    }
    pub fn expires_ms(&self) -> u64 {
        self.packet.expires_ms
    }
}

pub struct Response(Packet);

impl Response {
    /// The digest commits to the request scope, caller, operation, times,
    /// nonce and payload. A response is valid only during that request.
    pub fn new(
        req: &Request,
        signer: &VerifyingKey,
        issued_ms: u64,
        expires_ms: u64,
        payload: Value,
    ) -> Result<Self, &'static str> {
        if issued_ms < req.issued_ms() || expires_ms > req.expires_ms() {
            return Err("response exceeds request lifetime");
        }
        let body = json!({"role":"verifier","request":hex::encode(req.digest()),"nonce":hex::encode(req.nonce())});
        Packet::new(RESPONSE, signer, body, issued_ms, expires_ms, payload).map(Self)
    }

    pub fn verify(
        raw: &[u8],
        req: &Request,
        signer: &VerifyingKey,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        let mut received = Received::parse(raw)?;
        let reply = Self::new(
            req,
            signer,
            received.issued_ms,
            received.expires_ms,
            received
                .body
                .get_mut("payload")
                .ok_or("missing payload")?
                .take(),
        )?;
        reply.0.validate(raw, &received.signature, now_ms)?;
        Ok(reply)
    }

    pub fn sign_input(&self) -> Vec<u8> {
        self.0.input.clone()
    }
    pub fn encode(&self, signature: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.0.encode(signature)
    }
    pub fn payload(&self) -> &Value {
        &self.0.body["payload"]
    }
    pub fn issued_ms(&self) -> u64 {
        self.0.issued_ms
    }
    pub fn expires_ms(&self) -> u64 {
        self.0.expires_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn scope() -> Scope {
        Scope {
            realm: "fixture@example.test".into(),
            audience: "example.test".into(),
            identity: uuid::Uuid::from_u128(1).to_string(),
            role: "launcher".into(),
        }
    }

    fn request(key: &SigningKey, op: &str) -> Request {
        Request::new(
            &scope(),
            op,
            &key.verifying_key(),
            [3; 32],
            1000,
            121000,
            json!({"slot":0}),
        )
        .unwrap()
    }

    #[test]
    fn round_trip_with_distinct_callers_and_asynchronous_signing_inputs() {
        let client = SigningKey::from_bytes(&[8; 32]);
        let server = SigningKey::from_bytes(&[9; 32]);
        for op in [
            "acquire",
            "renew",
            "status",
            "revoke",
            "release",
            "quarantine",
            "registration",
            "challenge",
            "evidence",
            "ready",
            "current",
            "revoke-session",
            "invalidate",
        ] {
            let req = request(&client, op);
            let sig = client.sign(&req.sign_input()).to_bytes();
            let wire = req.encode(&sig).unwrap();
            let accepted =
                Request::verify(&wire, &scope(), op, &client.verifying_key(), 1000).unwrap();
            assert_eq!(accepted.nonce(), [3; 32]);
            assert_eq!(accepted.digest(), req.digest());
            assert_eq!(accepted.payload(), &json!({"slot":0}));
            let reply = Response::new(
                &accepted,
                &server.verifying_key(),
                1010,
                120000,
                json!({"active":true}),
            )
            .unwrap();
            let sig = server.sign(&reply.sign_input()).to_bytes();
            let bytes = reply.encode(&sig).unwrap();
            let back = Response::verify(&bytes, &req, &server.verifying_key(), 119999).unwrap();
            assert_eq!(back.payload(), &json!({"active":true}));
            assert_eq!(back.issued_ms(), 1010);
            assert_eq!(back.expires_ms(), 120000);
            assert!(Response::verify(&bytes, &req, &server.verifying_key(), 120000).is_err());
            assert!(Response::verify(&bytes, &req, &server.verifying_key(), 1009).is_err());
        }
    }

    #[test]
    fn rejects_swapped_scope_identity_route_direction_and_key() {
        let client = SigningKey::from_bytes(&[8; 32]);
        let signer = client.verifying_key();
        let other = SigningKey::from_bytes(&[9; 32]).verifying_key();
        let r = request(&client, "registration");
        let wire = r.encode(&client.sign(&r.sign_input()).to_bytes()).unwrap();
        for expected in [
            Scope {
                realm: "fixture@example.org".into(),
                ..scope()
            },
            Scope {
                audience: "another.example".into(),
                ..scope()
            },
            Scope {
                identity: "different".into(),
                ..scope()
            },
            Scope {
                role: "client".into(),
                ..scope()
            },
        ] {
            assert!(Request::verify(&wire, &expected, "registration", &signer, 1000).is_err());
        }
        assert!(Request::verify(&wire, &scope(), "ready", &signer, 1000).is_err());
        assert!(Request::verify(&wire, &scope(), "registration", &other, 1000).is_err());
        assert!(Request::verify(&wire, &scope(), "registration", &signer, 999).is_err());
        assert!(Request::verify(&wire, &scope(), "registration", &signer, 121000).is_err());
        assert!(Response::verify(&wire, &r, &signer, 1000).is_err());
        let reply = Response::new(&r, &signer, 1000, 1300, json!({"a":true})).unwrap();
        let wire = reply
            .encode(&client.sign(&reply.sign_input()).to_bytes())
            .unwrap();
        assert!(Response::verify(&wire, &r, &other, 1000).is_err());
        assert!(Request::verify(&wire, &scope(), "registration", &signer, 1000).is_err());
        for different in [
            request(&client, "invalidate"),
            Request::new(
                &scope(),
                "registration",
                &signer,
                [4; 32],
                1000,
                121000,
                json!({"slot":0}),
            )
            .unwrap(),
            Request::new(
                &scope(),
                "registration",
                &signer,
                [3; 32],
                1000,
                121000,
                json!({"slot":1}),
            )
            .unwrap(),
        ] {
            assert!(Response::verify(&wire, &different, &signer, 1000).is_err());
        }
        assert!(Response::new(&r, &signer, 999, 1300, json!({})).is_err());
        assert!(Response::new(&r, &signer, 1100, 121001, json!({})).is_err());
    }

    #[test]
    fn rejects_extra_fields_ambiguous_encodings_and_forged_bytes() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let req = request(&key, "status");
        let signature = key.sign(&req.sign_input()).to_bytes();
        let wire = String::from_utf8(req.encode(&signature).unwrap()).unwrap();
        let sig = hex::encode(signature);
        let rejected = |bytes: &[u8]| {
            Request::verify(bytes, &scope(), "status", &key.verifying_key(), 1000).is_err()
        };
        assert!(req.encode(&[0; 64]).is_err());
        assert!(req.encode(&signature[..63]).is_err());
        for bad in [
            format!("{wire}\n"),
            wire.replacen('{', "{\"a\":0,", 1),
            wire.replace("\"slot\":0", "\"slot\":0,\"slot\":0"),
            wire.replace("\"slot\":0", "\"slot\":-0"),
            wire.replace("\"slot\":0", "\"slot\":0.0"),
            wire.replace("\"slot\":0", "\"slot\":1"),
            wire.replace("\"op\":", "\"extra\":1,\"op\":"),
            wire.replace("\"role\":", "\"role\":\"launcher\",\"role\":"),
            wire.replace(&sig, &sig.to_ascii_uppercase()),
            wire.replace(&sig, &"a".repeat(128)),
            wire.replace(&sig, &sig[..126]),
        ] {
            assert_ne!(bad, wire);
            assert!(rejected(bad.as_bytes()));
        }
        assert!(rejected(&[b'{'; MAX_WIRE_BYTES]));
        assert!(rejected(br#"{"body":[],"signature":null}"#));
    }

    #[test]
    fn enforces_number_depth_lifetime_nonce_and_weak_key_checks() {
        let signer = SigningKey::from_bytes(&[3; 32]).verifying_key();
        let weak = VerifyingKey::from_bytes(&[0; 32]).unwrap();
        let packet =
            |payload: Value| Request::new(&scope(), "renew", &signer, [5; 32], 1, 100, payload);
        assert!(packet(json!({"safe": MAX_EXACT_INTEGER})).is_ok());
        for invalid in [
            json!({"n":[MAX_EXACT_INTEGER+1]}),
            json!({"n":-9_007_199_254_740_992_i64}),
            json!({"n":0.5}),
            json!(null),
            json!([]),
            json!({"n":u64::MAX}),
        ] {
            assert!(packet(invalid).is_err());
        }
        let mut v = Value::Null;
        for _ in 0..65 {
            v = Value::Array(vec![v]);
        }
        assert!(packet(json!({"nested":v})).is_err());
        for (start, end) in [(0, 10), (100, 100), (99, 98), (1, 120002), (1, u64::MAX)] {
            assert!(
                Request::new(&scope(), "renew", &signer, [1; 32], start, end, json!({})).is_err()
            );
        }
        assert!(Request::new(&scope(), "renew", &weak, [3; 32], 1, 100, json!({})).is_err());
        assert!(Request::new(&scope(), "renew", &signer, [0; 32], 1, 100, json!({})).is_err());
        assert!(Request::new(&scope(), "unknown", &signer, [1; 32], 1, 100, json!({})).is_err());
        assert!(
            Request::new(
                &Scope {
                    realm: "not a realm".into(),
                    ..scope()
                },
                "renew",
                &signer,
                [1; 32],
                1,
                100,
                json!({})
            )
            .is_err()
        );
    }

    #[test]
    fn accounts_for_the_complete_signed_wire_size() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let build = |n| {
            Request::new(
                &scope(),
                "evidence",
                &key.verifying_key(),
                [1; 32],
                1,
                100,
                json!({"frame":"A".repeat(n)}),
            )
        };
        let header = build(0).unwrap().packet.wire(&[0; 64]).len();
        let capacity = MAX_WIRE_BYTES - header;
        let req = build(capacity - 1).unwrap();
        let wire = req.encode(&key.sign(&req.sign_input()).to_bytes()).unwrap();
        assert_eq!(wire.len(), MAX_WIRE_BYTES - 1);
        Request::verify(&wire, &scope(), "evidence", &key.verifying_key(), 1).unwrap();
        assert!(build(capacity).is_err());
        assert!(build(capacity + 1).is_err());
    }
}
