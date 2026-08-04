//! `trust-tasks-gen` — Generate representative DIDComm v2.1 envelopes for
//! every Trust Task message type, exported as JSON.
//!
//! # Architecture
//!
//! Each Trust Task document (per SPEC.md §4) is wrapped in a DIDComm v2.1
//! message envelope following the `bindings/didcomm/0.1` binding:
//!
//! ```json
//! {
//!   "id":   "<didcomm-message-id>",
//!   "type": "https://trusttasks.org/binding/didcomm/0.1/envelope",
//!   "from": "<sender-did>",
//!   "to":   ["<recipient-did>"],
//!   "body": { <TrustTask document> }
//! }
//! ```
//!
//! This tool generates unencrypted/unpacked example envelopes suitable for
//! documentation, integration testing, and schema exploration.  Real
//! deployments would authcrypt these with `affinidi-messaging-didcomm` before
//! transmission; see `trust-tasks-didcomm` for the production packing layer.

use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// DIDComm v2.1 envelope type URI (binding/didcomm/0.1).
const DIDCOMM_ENVELOPE_TYPE: &str =
    "https://trusttasks.org/binding/didcomm/0.1/envelope";

/// Base URI for Trust Task spec types.
const SPEC_BASE: &str = "https://trusttasks.org/spec";

// ── Placeholder DIDs used in generated examples ──────────────────────────────

const ISSUER_DID: &str = "did:web:producer.example";
const RECIPIENT_DID: &str = "did:web:consumer.example";
const SUBJECT_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

// ─────────────────────────────────────────────────────────────────────────────
// CLI definition
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Parser)]
#[command(
    name = "trust-tasks-gen",
    about = "Generate DIDComm v2.1 envelopes for Trust Task message types",
    long_about = "Generates representative, unencrypted DIDComm v2.1 message envelopes \
                  for every Trust Task spec type registered in this repository.\n\n\
                  Output is JSON — either a single envelope (--type) or a complete \
                  catalog of all known types (generate-all).",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a single DIDComm envelope for the given Trust Task type.
    Generate {
        /// Trust Task slug and version, e.g. "acl/grant/0.1" or "chat/message/0.1".
        #[arg(short, long)]
        r#type: String,

        /// DID of the issuer / producer party.
        #[arg(long, default_value = ISSUER_DID)]
        issuer: String,

        /// DID of the recipient / consumer party.
        #[arg(long, default_value = RECIPIENT_DID)]
        recipient: String,

        /// Which document variant to generate.
        #[arg(long, value_enum, default_value = "request")]
        variant: Variant,

        /// Pretty-print the JSON output.
        #[arg(long, default_value_t = true)]
        pretty: bool,
    },

    /// Generate DIDComm envelopes for ALL registered Trust Task types and
    /// write them to `<output-dir>/<slug>/<version>/{request,response}.json`.
    GenerateAll {
        /// Output directory (created if absent).
        #[arg(short, long, default_value = "output")]
        output_dir: String,

        /// Also print a summary table to stdout.
        #[arg(long)]
        summary: bool,
    },

    /// List all registered Trust Task types.
    List {
        /// Output format.
        #[arg(long, value_enum, default_value = "table")]
        format: ListFormat,
    },
}

#[derive(Debug, Clone, ValueEnum)]
enum Variant {
    Request,
    Response,
}

#[derive(Debug, Clone, ValueEnum)]
enum ListFormat {
    Table,
    Json,
}

// ─────────────────────────────────────────────────────────────────────────────
// Core types
// ─────────────────────────────────────────────────────────────────────────────

/// Metadata about one registered Trust Task spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpecMeta {
    /// Slug, e.g. `acl/grant`
    slug: String,
    /// Version string, e.g. `0.1`
    version: String,
    /// Human-readable category
    category: &'static str,
    /// Whether the spec defines a `#response` variant
    has_response: bool,
    /// Brief description
    description: &'static str,
}

impl SpecMeta {
    fn type_uri(&self) -> String {
        format!("{}/{}/{}", SPEC_BASE, self.slug, self.version)
    }
}

/// A DIDComm v2.1 message envelope (unpacked/plaintext form for generation).
#[derive(Debug, Serialize, Deserialize)]
struct DidcommEnvelope {
    id: String,
    #[serde(rename = "type")]
    typ: String,
    from: String,
    to: Vec<String>,
    /// The Trust Task document sits in `body`.
    body: Value,
    /// Optional DIDComm thread-id header (mirrors TrustTask.threadId for routing).
    #[serde(rename = "thid", skip_serializing_if = "Option::is_none")]
    thid: Option<String>,
}

impl DidcommEnvelope {
    fn new(from: &str, to: &str, body: Value, thid: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            typ: DIDCOMM_ENVELOPE_TYPE.to_string(),
            from: from.to_string(),
            to: vec![to.to_string()],
            body,
            thid,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Trust Task document builder helpers
// ─────────────────────────────────────────────────────────────────────────────

fn now_str() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn future_str() -> String {
    (chrono::Utc::now() + chrono::Duration::days(365))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Build the outer Trust Task document envelope.
fn trust_task_doc(
    type_uri: &str,
    issuer: &str,
    recipient: &str,
    payload: Value,
    proof: Option<Value>,
) -> Value {
    let id = Uuid::new_v4().to_string();
    let mut doc = json!({
        "id": id,
        "type": type_uri,
        "issuer": issuer,
        "recipient": recipient,
        "issuedAt": now_str(),
        "payload": payload
    });
    if let Some(p) = proof {
        doc.as_object_mut().unwrap().insert("proof".to_string(), p);
    }
    doc
}

/// Build a stub Data Integrity proof (placeholder — not cryptographically valid).
fn stub_proof(issuer_did: &str) -> Value {
    json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-rdfc-2022",
        "verificationMethod": format!("{}#key-1", issuer_did),
        "created": now_str(),
        "proofPurpose": "assertionMethod",
        "proofValue": "z3kgEXAMPLE_NOT_CRYPTOGRAPHICALLY_VALID"
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Per-spec payload generators
// ─────────────────────────────────────────────────────────────────────────────

/// A generated request+response pair for one spec.
struct Generated {
    request: Value,
    response: Option<Value>,
}

/// Returns a DIDComm envelope wrapping a Trust Task request document.
fn envelope(request_doc: Value, issuer: &str, recipient: &str) -> Value {
    let thid = request_doc["id"].as_str().map(|s| s.to_string());
    let env = DidcommEnvelope::new(issuer, recipient, request_doc, thid);
    serde_json::to_value(env).expect("envelope serialization")
}

/// Returns a DIDComm envelope wrapping a Trust Task response document.
fn response_envelope(response_doc: Value, responder: &str, original_issuer: &str) -> Value {
    let thid = response_doc["threadId"].as_str().map(|s| s.to_string());
    let env = DidcommEnvelope::new(responder, original_issuer, response_doc, thid);
    serde_json::to_value(env).expect("response envelope serialization")
}

fn build_response_doc(
    request_id: &str,
    type_uri: &str,
    issuer: &str,
    recipient: &str,
    payload: Value,
) -> Value {
    json!({
        "id": Uuid::new_v4().to_string(),
        "type": type_uri,
        "threadId": request_id,
        "issuer": issuer,
        "recipient": recipient,
        "issuedAt": now_str(),
        "payload": payload
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Individual spec generators
// ─────────────────────────────────────────────────────────────────────────────

fn gen_acl_grant(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "entry": {
            "subject": SUBJECT_DID,
            "role": "admin",
            "label": "Alice — primary admin"
        },
        "reason": "Granting admin access for Q3 project."
    });
    let proof = stub_proof(issuer);
    let req = trust_task_doc(
        &format!("{}/acl/grant/0.1", SPEC_BASE),
        issuer, recipient, payload, Some(proof),
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": {
            "subject": SUBJECT_DID,
            "role": "admin",
            "label": "Alice — primary admin",
            "createdAt": now_str(),
            "createdBy": issuer
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/grant/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_acl_revoke(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "scopes": ["context:project-alpha"],
        "reason": "Contractor engagement ended."
    });
    let req = trust_task_doc(
        &format!("{}/acl/revoke/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "entry": null });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/revoke/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_acl_list(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "role": "admin",
        "pageSize": 20
    });
    let req = trust_task_doc(
        &format!("{}/acl/list/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entries": [
            { "subject": SUBJECT_DID, "role": "admin" }
        ],
        "truncated": false
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/list/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_acl_show(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({ "subject": SUBJECT_DID });
    let req = trust_task_doc(
        &format!("{}/acl/show/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": { "subject": SUBJECT_DID, "role": "admin" }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/show/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_acl_change_role(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "fromRole": "member",
        "toRole": "admin",
        "reason": "Promoted after performance review."
    });
    let req = trust_task_doc(
        &format!("{}/acl/change-role/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": { "subject": SUBJECT_DID, "role": "admin" }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/change-role/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_acl_swap_key(issuer: &str, recipient: &str) -> Generated {
    let new_did = "did:key:z6MkrHKzgsn7gcPKJbKe2bXnC8CtdNEXqMPBVZhqnReTkEK";
    let payload = json!({
        "currentSubject": SUBJECT_DID,
        "newSubject": new_did,
        "reason": "Key rotation — old key compromised."
    });
    let req = trust_task_doc(
        &format!("{}/acl/swap-key/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": { "subject": new_did, "role": "admin" },
        "previousSubject": SUBJECT_DID
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/acl/swap-key/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_challenge(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "purpose": "login"
    });
    let req = trust_task_doc(
        &format!("{}/auth/challenge/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "challenge": "dGhpcyBpcyBhIGNoYWxsZW5nZSBub25jZQ==",
        "sessionId": Uuid::new_v4().to_string(),
        "expiresAt": future_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/challenge/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_authenticate(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "challenge": "dGhpcyBpcyBhIGNoYWxsZW5nZSBub25jZQ==",
        "sessionId": Uuid::new_v4().to_string(),
        "scope": ["openid", "profile"]
    });
    let req = trust_task_doc(
        &format!("{}/auth/authenticate/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "session": {
            "sessionId": Uuid::new_v4().to_string(),
            "subject": SUBJECT_DID,
            "createdAt": now_str(),
            "expiresAt": future_str()
        },
        "tokens": {
            "accessToken": "eyJhbGciOiJFZERTQSJ9.EXAMPLE.sig",
            "tokenType": "Bearer",
            "expiresIn": 3600
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/authenticate/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_refresh(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "refreshToken": "rt_EXAMPLE_TOKEN_VALUE",
        "scope": ["openid"]
    });
    let req = trust_task_doc(
        &format!("{}/auth/refresh/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "tokens": {
            "accessToken": "eyJhbGciOiJFZERTQSJ9.REFRESHED.sig",
            "tokenType": "Bearer",
            "expiresIn": 3600
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/refresh/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_revoke_session(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "sessionId": Uuid::new_v4().to_string(),
        "reason": "User-initiated sign out."
    });
    let req = trust_task_doc(
        &format!("{}/auth/revoke-session/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "revokedCount": 1 });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/revoke-session/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_whoami(issuer: &str, recipient: &str) -> Generated {
    let req = trust_task_doc(
        &format!("{}/auth/whoami/0.1", SPEC_BASE),
        issuer, recipient, json!({}), None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "session": {
            "sessionId": Uuid::new_v4().to_string(),
            "subject": SUBJECT_DID,
            "createdAt": now_str(),
            "expiresAt": future_str()
        },
        "roles": ["admin"],
        "scopes": ["openid", "profile"]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/whoami/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_sessions_list(issuer: &str, recipient: &str) -> Generated {
    let req = trust_task_doc(
        &format!("{}/auth/sessions/list/0.1", SPEC_BASE),
        issuer, recipient, json!({}), None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "sessions": [
            {
                "sessionId": Uuid::new_v4().to_string(),
                "subject": SUBJECT_DID,
                "createdAt": now_str(),
                "expiresAt": future_str()
            }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/sessions/list/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_passkey_enroll_invite(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "displayName": "Alice's Security Key"
    });
    let req = trust_task_doc(
        &format!("{}/auth/passkey/enroll/invite/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "enrollmentToken": "enroll_token_EXAMPLE",
        "expiresAt": future_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/passkey/enroll/invite/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_passkey_enroll_start(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "enrollmentToken": "enroll_token_EXAMPLE"
    });
    let req = trust_task_doc(
        &format!("{}/auth/passkey/enroll/start/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "creationOptions": {
            "rp": { "id": "example.com", "name": "Example RP" },
            "user": { "id": "dXNlcklk", "name": "alice", "displayName": "Alice" },
            "challenge": "Y2hhbGxlbmdl",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "timeout": 60000,
            "attestation": "none"
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/passkey/enroll/start/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_passkey_enroll_finish(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "credential": {
            "id": "credId_EXAMPLE",
            "type": "public-key",
            "response": {
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0=",
                "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YQ=="
            }
        }
    });
    let req = trust_task_doc(
        &format!("{}/auth/passkey/enroll/finish/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "credentialId": "credId_EXAMPLE",
        "enrolledAt": now_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/passkey/enroll/finish/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_passkey_login_start(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID
    });
    let req = trust_task_doc(
        &format!("{}/auth/passkey/login/start/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "requestOptions": {
            "rpId": "example.com",
            "challenge": "Y2hhbGxlbmdl",
            "timeout": 60000,
            "userVerification": "preferred"
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/passkey/login/start/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_passkey_login_finish(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "credential": {
            "id": "credId_EXAMPLE",
            "type": "public-key",
            "response": {
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0=",
                "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4/krrmihjLHmVzzuoMdl2MFAAAAAQ==",
                "signature": "MEQCIHoEXAMPLE"
            }
        }
    });
    let req = trust_task_doc(
        &format!("{}/auth/passkey/login/finish/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "session": {
            "sessionId": Uuid::new_v4().to_string(),
            "subject": SUBJECT_DID,
            "createdAt": now_str(),
            "expiresAt": future_str()
        },
        "tokens": {
            "accessToken": "eyJhbGciOiJFZERTQSJ9.PASSKEY.sig",
            "tokenType": "Bearer",
            "expiresIn": 3600
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/passkey/login/finish/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_step_up_approve_request(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "operationId": Uuid::new_v4().to_string(),
        "operationDescription": "Delete all vault entries",
        "ttl": 120
    });
    let req = trust_task_doc(
        &format!("{}/auth/step-up/approve-request/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "status": "approved",
        "approvedAt": now_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/step-up/approve-request/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_step_up_approve_response(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "operationId": Uuid::new_v4().to_string(),
        "decision": "approved"
    });
    let req = trust_task_doc(
        &format!("{}/auth/step-up/approve-response/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "recorded": true });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/step-up/approve-response/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_auth_step_up_policy(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "defaultRequirement": "self",
        "operations": [
            { "pattern": "vault/delete/*", "require": "delegated" }
        ]
    });
    let req = trust_task_doc(
        &format!("{}/auth/step-up/policy/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "policy": {
            "defaultRequirement": "self",
            "operations": [
                { "pattern": "vault/delete/*", "require": "delegated" }
            ],
            "updatedAt": now_str()
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/auth/step-up/policy/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_chat_message(issuer: &str, recipient: &str) -> Generated {
    // chat/message is fire-and-forget — no #response variant.
    let payload = json!({
        "conversationId": Uuid::new_v4().to_string(),
        "direction": "outbound",
        "platform": "matrix",
        "text": "Hello from the Trust Tasks DIDComm binding!",
        "sentAt": now_str()
    });
    let req = trust_task_doc(
        &format!("{}/chat/message/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    Generated { request: envelope(req, issuer, recipient), response: None }
}

fn gen_confirm_request(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "challenge": Uuid::new_v4().to_string(),
        "reason": "Confirm deletion of all vault entries.",
        "actionType": "destructive"
    });
    let req = trust_task_doc(
        &format!("{}/confirm/request/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "status": "accepted"
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/confirm/request/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_confirm_response(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": SUBJECT_DID,
        "challenge": Uuid::new_v4().to_string(),
        "decision": "approved"
    });
    let req = trust_task_doc(
        &format!("{}/confirm/response/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "status": "recorded" });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/confirm/response/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_consent_request(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": {
            "did": SUBJECT_DID,
            "displayName": "Alice"
        },
        "scope": {
            "resource": "vault:all",
            "actions": ["read", "write"],
            "purpose": "Credential management"
        },
        "challenge": Uuid::new_v4().to_string()
    });
    let req = trust_task_doc(
        &format!("{}/consent/request/1.0", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "status": "accepted",
        "requestId": Uuid::new_v4().to_string()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/consent/request/1.0#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_consent_decision(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "subject": { "did": SUBJECT_DID },
        "effect": "allow",
        "scope": {
            "resource": "vault:all",
            "actions": ["read", "write"]
        },
        "expiresAt": future_str()
    });
    let req = trust_task_doc(
        &format!("{}/consent/decision/1.0", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "status": "recorded",
        "grantId": Uuid::new_v4().to_string()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/consent/decision/1.0#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_consent_list(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "agent": issuer,
        "subject": { "did": SUBJECT_DID }
    });
    let req = trust_task_doc(
        &format!("{}/consent/list/1.0", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "grants": [
            {
                "grantId": Uuid::new_v4().to_string(),
                "subject": { "did": SUBJECT_DID },
                "effect": "allow",
                "scope": { "resource": "vault:all", "actions": ["read"] },
                "grantedAt": now_str()
            }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/consent/list/1.0#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_consent_revoke(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "grantId": Uuid::new_v4().to_string(),
        "reason": "User revoked consent."
    });
    let req = trust_task_doc(
        &format!("{}/consent/revoke/1.0", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "status": "revoked" });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/consent/revoke/1.0#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_device_register(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "consumerKind": "mobile",
        "displayName": "Alice's iPhone 16",
        "platform": "ios",
        "hpkePublicKey": "hpke_pub_EXAMPLE_BASE64URL"
    });
    let req = trust_task_doc(
        &format!("{}/device/register/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "binding": {
            "deviceId": Uuid::new_v4().to_string(),
            "consumerKind": "mobile",
            "displayName": "Alice's iPhone 16",
            "registeredAt": now_str(),
            "subject": SUBJECT_DID
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/device/register/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_device_heartbeat(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "platform": "ios",
        "vaultSeq": 42
    });
    let req = trust_task_doc(
        &format!("{}/device/heartbeat/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "serverTime": now_str(),
        "syncHint": "upToDate"
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/device/heartbeat/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_device_list(issuer: &str, recipient: &str) -> Generated {
    let req = trust_task_doc(
        &format!("{}/device/list/0.2", SPEC_BASE),
        issuer, recipient, json!({}), None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "bindings": [
            {
                "deviceId": Uuid::new_v4().to_string(),
                "consumerKind": "mobile",
                "displayName": "Alice's iPhone 16",
                "registeredAt": now_str()
            }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/device/list/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_ping(issuer: &str, recipient: &str) -> Generated {
    let nonce = Uuid::new_v4().to_string();
    let payload = json!({ "nonce": nonce });
    let req = trust_task_doc(
        &format!("{}/messaging/ping/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "serverTime": now_str(),
        "status": "ok",
        "protocols": ["didcomm/v2"],
        "nonce": nonce
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/ping/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_policy_upsert(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "name": "restrict-vault-delete",
        "description": "Deny vault deletions unless step-up approved.",
        "module": "package trust_tasks\n\ndefault allow = false\n\nallow {\n  input.action != \"vault/delete\"\n}\n",
        "enabled": true,
        "priority": 100
    });
    let req = trust_task_doc(
        &format!("{}/policy/upsert/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "policy": {
            "id": Uuid::new_v4().to_string(),
            "name": "restrict-vault-delete",
            "enabled": true,
            "version": 1,
            "createdAt": now_str()
        },
        "created": true
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/policy/upsert/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_policy_evaluate(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "action": "vault/delete",
        "subject": SUBJECT_DID,
        "context": { "stepUpApproved": false }
    });
    let req = trust_task_doc(
        &format!("{}/policy/evaluate/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "allowed": false,
        "matchedPolicies": ["restrict-vault-delete"],
        "evaluatedAt": now_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/policy/evaluate/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_policy_list(issuer: &str, recipient: &str) -> Generated {
    let req = trust_task_doc(
        &format!("{}/policy/list/0.2", SPEC_BASE),
        issuer, recipient, json!({}), None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "policies": [
            {
                "id": Uuid::new_v4().to_string(),
                "name": "restrict-vault-delete",
                "enabled": true,
                "version": 1,
                "createdAt": now_str()
            }
        ],
        "truncated": false
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/policy/list/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_push_register(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "registration": {
            "platform": "apns",
            "token": "apns_device_token_EXAMPLE",
            "environment": "production"
        },
        "controllerVtaDid": issuer
    });
    let req = trust_task_doc(
        &format!("{}/push/register/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "wakeHandle": {
            "type": "apns",
            "endpoint": "apns://gateway.push.apple.com/3/device/apns_device_token_EXAMPLE"
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/push/register/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_sync_event(issuer: &str, recipient: &str) -> Generated {
    // sync/event is fire-and-forget.
    let payload = json!({
        "event": {
            "type": "vault.upserted",
            "entryId": Uuid::new_v4().to_string(),
            "seq": 43,
            "occurredAt": now_str()
        }
    });
    let req = trust_task_doc(
        &format!("{}/sync/event/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    Generated { request: envelope(req, issuer, recipient), response: None }
}

fn gen_trust_task_error(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "code": "malformedRequest",
        "message": "The 'entry' field is required but was absent.",
        "retryable": false
    });
    let req = trust_task_doc(
        &format!("{}/trust-task-error/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    Generated { request: envelope(req, issuer, recipient), response: None }
}

fn gen_trust_task_discovery(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "patterns": ["acl/*", "auth/*"]
    });
    let req = trust_task_doc(
        &format!("{}/trust-task-discovery/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "supportedTypes": [
            "https://trusttasks.org/spec/acl/grant/0.1",
            "https://trusttasks.org/spec/acl/revoke/0.1",
            "https://trusttasks.org/spec/auth/challenge/0.1",
            "https://trusttasks.org/spec/auth/authenticate/0.1"
        ],
        "frameworkVersion": "0.2"
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/trust-task-discovery/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_upsert(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "contextId": Uuid::new_v4().to_string(),
        "targets": [
            { "origin": "https://example.com" }
        ],
        "label": "Example login",
        "secretKind": "password",
        "tags": ["work", "example"]
    });
    let req = trust_task_doc(
        &format!("{}/vault/upsert/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": {
            "id": Uuid::new_v4().to_string(),
            "contextId": Uuid::new_v4().to_string(),
            "label": "Example login",
            "secretKind": "password",
            "createdAt": now_str(),
            "updatedAt": now_str(),
            "version": 1
        },
        "created": true
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/upsert/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_get(issuer: &str, recipient: &str) -> Generated {
    let entry_id = Uuid::new_v4().to_string();
    let payload = json!({ "id": entry_id });
    let req = trust_task_doc(
        &format!("{}/vault/get/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entry": {
            "id": entry_id,
            "contextId": Uuid::new_v4().to_string(),
            "label": "Example login",
            "secretKind": "password",
            "createdAt": now_str(),
            "updatedAt": now_str(),
            "version": 1
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/get/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_list(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "secretKind": "password",
        "pageSize": 20
    });
    let req = trust_task_doc(
        &format!("{}/vault/list/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entries": [
            {
                "id": Uuid::new_v4().to_string(),
                "label": "Example login",
                "secretKind": "password",
                "createdAt": now_str()
            }
        ],
        "truncated": false
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/list/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_delete(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({ "id": Uuid::new_v4().to_string() });
    let req = trust_task_doc(
        &format!("{}/vault/delete/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "deleted": true });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/delete/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_release(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "entryId": Uuid::new_v4().to_string(),
        "targetOrigin": "https://example.com"
    });
    let req = trust_task_doc(
        &format!("{}/vault/release/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "released": true,
        "releasedAt": now_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/release/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vault_sign_trust_task(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "entryId": Uuid::new_v4().to_string(),
        "unsignedEnvelope": {
            "id": Uuid::new_v4().to_string(),
            "type": "https://trusttasks.org/spec/acl/grant/0.1",
            "issuer": issuer,
            "recipient": recipient,
            "issuedAt": now_str(),
            "payload": {
                "entry": { "subject": SUBJECT_DID, "role": "admin" }
            }
        }
    });
    let req = trust_task_doc(
        &format!("{}/vault/sign-trust-task/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "signedEnvelope": {
            "id": Uuid::new_v4().to_string(),
            "type": "https://trusttasks.org/spec/acl/grant/0.1",
            "issuer": issuer,
            "recipient": recipient,
            "issuedAt": now_str(),
            "payload": {
                "entry": { "subject": SUBJECT_DID, "role": "admin" }
            },
            "proof": stub_proof(issuer)
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vault/sign-trust-task/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_webvh_sync_update(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "mnemonic": "example-mnemonic-identifier",
        "didId": "did:webvh:example.com:alice",
        "logContent": "BASE64_ENCODED_LOG_CONTENT_EXAMPLE",
        "versionCount": 3
    });
    let req = trust_task_doc(
        &format!("{}/webvh/sync/update/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "mnemonic": "example-mnemonic-identifier",
        "status": "applied"
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/webvh/sync/update/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_provision_integration(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "request": {
            "verifiablePresentation": "VP_JWT_EXAMPLE_TOKEN",
            "ask": {
                "type": "templateBootstrap",
                "templateId": "basic-identity-v1",
                "parameters": {}
            }
        },
        "context": { "tenantId": "tenant_EXAMPLE" }
    });
    let req = trust_task_doc(
        &format!("{}/provision/integration/0.2", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "bundle": "HPKE_SEALED_BUNDLE_BASE64_EXAMPLE",
        "digest": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "summary": {
            "provisionedAt": now_str(),
            "templateId": "basic-identity-v1",
            "identitiesCreated": 1
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/provision/integration/0.2#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_admin_add(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "dids": [
            "did:web:new-admin.example",
            "did:web:another-admin.example"
        ]
    });
    let req = trust_task_doc(
        &format!("{}/messaging/admin/add/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "admins": [
            { "did": "did:web:existing-admin.example", "accountType": "admin" },
            { "did": "did:web:new-admin.example", "accountType": "admin" },
            { "did": "did:web:another-admin.example", "accountType": "admin" }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/admin/add/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_admin_strip(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({
        "dids": ["did:web:demoted-admin.example"]
    });
    let req = trust_task_doc(
        &format!("{}/messaging/admin/strip/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "admins": [
            { "did": "did:web:remaining-admin.example", "accountType": "rootAdmin" }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/admin/strip/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_admin_list(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({ "limit": 20 });
    let req = trust_task_doc(
        &format!("{}/messaging/admin/list/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "admins": [
            { "did": "did:web:root-admin.example", "accountType": "rootAdmin" },
            { "did": "did:web:admin.example", "accountType": "admin" }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/admin/list/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_admin_config(issuer: &str, recipient: &str) -> Generated {
    let req = trust_task_doc(
        &format!("{}/messaging/admin/config/0.1", SPEC_BASE),
        issuer, recipient, json!({}), None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "version": "1.4.2",
        "config": {
            "maxAccountsPerNode": 10000,
            "defaultQueueLimit": 1000,
            "retentionDays": 30,
            "didcommEnabled": true,
            "tspEnabled": true
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/admin/config/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_messaging_admin_audit_log(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({ "limit": 10 });
    let req = trust_task_doc(
        &format!("{}/messaging/admin/audit-log/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "entries": [
            {
                "timestamp": 1750000200,
                "actor": "did:web:root-admin.example",
                "target": "did:web:new-admin.example",
                "action": "adminAdd",
                "detail": "Granted admin rights"
            },
            {
                "timestamp": 1750000100,
                "actor": "did:web:root-admin.example",
                "target": "did:web:blocked-account.example",
                "action": "setAcl",
                "detail": "Set blocked=true"
            }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/messaging/admin/audit-log/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vta_credentials_issue(issuer: &str, recipient: &str) -> Generated {
    let proof = stub_proof(issuer);
    let payload = json!({
        "holder": SUBJECT_DID,
        "credentialType": "ScopedShareCredential",
        "claims": {
            "share": {
                "from": "finance",
                "fields": ["invoiceTotal", "dueDate"]
            }
        },
        "validitySeconds": 3600,
        "purpose": "Let the work domain reference this month's invoice total."
    });
    let req = trust_task_doc(
        &format!("{}/vta/credentials/issue/0.1", SPEC_BASE),
        issuer, recipient, payload, Some(proof),
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let credential_id = format!("urn:uuid:{}", Uuid::new_v4());
    let resp_payload = json!({
        "credentialId": credential_id,
        "expiresAt": future_str(),
        "credential": {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": credential_id,
            "type": ["VerifiableCredential", "ScopedShareCredential"],
            "issuer": recipient,
            "validFrom": now_str(),
            "validUntil": future_str(),
            "credentialSubject": {
                "id": SUBJECT_DID,
                "share": { "from": "finance", "fields": ["invoiceTotal", "dueDate"] }
            },
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "verificationMethod": format!("{}#key-1", recipient),
                "created": now_str(),
                "proofPurpose": "assertionMethod",
                "proofValue": "zEXAMPLE_NOT_CRYPTOGRAPHICALLY_VALID"
            }
        }
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vta/credentials/issue/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vta_credentials_revoke(issuer: &str, recipient: &str) -> Generated {
    let proof = stub_proof(issuer);
    let credential_id = format!("urn:uuid:{}", Uuid::new_v4());
    let payload = json!({
        "credentialId": credential_id,
        "reason": "The operator withdrew the share."
    });
    let req = trust_task_doc(
        &format!("{}/vta/credentials/revoke/0.1", SPEC_BASE),
        issuer, recipient, payload, Some(proof),
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "credentialId": credential_id,
        "revokedAt": now_str()
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vta/credentials/revoke/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vta_memory_put(issuer: &str, recipient: &str) -> Generated {
    let proof = stub_proof(issuer);
    let payload = json!({
        "contextId": "finance",
        "key": "invoice-contact",
        "value": "billing@acme.example — prefers PDF"
    });
    let req = trust_task_doc(
        &format!("{}/vta/memory/put/0.1", SPEC_BASE),
        issuer, recipient, payload, Some(proof),
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "key": "invoice-contact" });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vta/memory/put/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vta_memory_list(issuer: &str, recipient: &str) -> Generated {
    let payload = json!({ "contextId": "finance" });
    let req = trust_task_doc(
        &format!("{}/vta/memory/list/0.1", SPEC_BASE),
        issuer, recipient, payload, None,
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({
        "items": [
            { "key": "invoice-contact", "value": "billing@acme.example — prefers PDF" },
            { "key": "preferred-currency", "value": "EUR" }
        ]
    });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vta/memory/list/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

fn gen_vta_memory_delete(issuer: &str, recipient: &str) -> Generated {
    let proof = stub_proof(issuer);
    let payload = json!({
        "contextId": "finance",
        "key": "invoice-contact"
    });
    let req = trust_task_doc(
        &format!("{}/vta/memory/delete/0.1", SPEC_BASE),
        issuer, recipient, payload, Some(proof),
    );
    let req_id = req["id"].as_str().unwrap().to_string();
    let resp_payload = json!({ "key": "invoice-contact" });
    let resp = build_response_doc(
        &req_id,
        &format!("{}/vta/memory/delete/0.1#response", SPEC_BASE),
        recipient, issuer, resp_payload,
    );
    Generated { request: envelope(req, issuer, recipient), response: Some(response_envelope(resp, recipient, issuer)) }
}

// ─────────────────────────────────────────────────────────────────────────────
// Registry
// ─────────────────────────────────────────────────────────────────────────────

type GenFn = fn(&str, &str) -> Generated;

struct SpecEntry {
    meta: SpecMeta,
    gen: GenFn,
}

fn registry() -> Vec<SpecEntry> {
    vec![
        SpecEntry { meta: SpecMeta { slug: "acl/grant".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "Grant a role/entry in an ACL. Proof + recipient REQUIRED." }, gen: gen_acl_grant },
        SpecEntry { meta: SpecMeta { slug: "acl/revoke".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "Revoke a subject from an ACL by scope." }, gen: gen_acl_revoke },
        SpecEntry { meta: SpecMeta { slug: "acl/list".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "List ACL entries with optional filters." }, gen: gen_acl_list },
        SpecEntry { meta: SpecMeta { slug: "acl/show".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "Show the ACL entry for a specific subject." }, gen: gen_acl_show },
        SpecEntry { meta: SpecMeta { slug: "acl/change-role".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "Change a subject's role in the ACL." }, gen: gen_acl_change_role },
        SpecEntry { meta: SpecMeta { slug: "acl/swap-key".into(), version: "0.1".into(), category: "access-control", has_response: true, description: "Replace the VID (key rotation) for an ACL subject." }, gen: gen_acl_swap_key },
        SpecEntry { meta: SpecMeta { slug: "auth/challenge".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Request a challenge nonce for authentication." }, gen: gen_auth_challenge },
        SpecEntry { meta: SpecMeta { slug: "auth/authenticate".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Submit challenge response + obtain session/tokens." }, gen: gen_auth_authenticate },
        SpecEntry { meta: SpecMeta { slug: "auth/refresh".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Refresh an access token using a refresh token." }, gen: gen_auth_refresh },
        SpecEntry { meta: SpecMeta { slug: "auth/revoke-session".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Revoke one or all active sessions." }, gen: gen_auth_revoke_session },
        SpecEntry { meta: SpecMeta { slug: "auth/whoami".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Return info about the current session." }, gen: gen_auth_whoami },
        SpecEntry { meta: SpecMeta { slug: "auth/sessions/list".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "List all active sessions for the subject." }, gen: gen_auth_sessions_list },
        SpecEntry { meta: SpecMeta { slug: "auth/passkey/enroll/invite".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Initiate passkey enrollment — issue an invitation token." }, gen: gen_auth_passkey_enroll_invite },
        SpecEntry { meta: SpecMeta { slug: "auth/passkey/enroll/start".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Start WebAuthn credential creation (get CredentialCreationOptions)." }, gen: gen_auth_passkey_enroll_start },
        SpecEntry { meta: SpecMeta { slug: "auth/passkey/enroll/finish".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Finish WebAuthn credential creation (submit PublicKeyCredential)." }, gen: gen_auth_passkey_enroll_finish },
        SpecEntry { meta: SpecMeta { slug: "auth/passkey/login/start".into(), version: "0.2".into(), category: "authentication", has_response: true, description: "Start WebAuthn assertion (get CredentialRequestOptions)." }, gen: gen_auth_passkey_login_start },
        SpecEntry { meta: SpecMeta { slug: "auth/passkey/login/finish".into(), version: "0.2".into(), category: "authentication", has_response: true, description: "Finish WebAuthn assertion (submit PublicKeyCredential)." }, gen: gen_auth_passkey_login_finish },
        SpecEntry { meta: SpecMeta { slug: "auth/step-up/approve-request".into(), version: "0.2".into(), category: "authentication", has_response: true, description: "Request step-up approval for a sensitive operation." }, gen: gen_auth_step_up_approve_request },
        SpecEntry { meta: SpecMeta { slug: "auth/step-up/approve-response".into(), version: "0.2".into(), category: "authentication", has_response: true, description: "Deliver step-up approval decision (approved/denied)." }, gen: gen_auth_step_up_approve_response },
        SpecEntry { meta: SpecMeta { slug: "auth/step-up/policy".into(), version: "0.2".into(), category: "authentication", has_response: true, description: "Set/update the step-up policy for a maintainer." }, gen: gen_auth_step_up_policy },
        SpecEntry { meta: SpecMeta { slug: "chat/message".into(), version: "0.1".into(), category: "chat", has_response: false, description: "Send a chat message (fire-and-forget, no #response)." }, gen: gen_chat_message },
        SpecEntry { meta: SpecMeta { slug: "confirm/request".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Request user confirmation for a sensitive action." }, gen: gen_confirm_request },
        SpecEntry { meta: SpecMeta { slug: "confirm/response".into(), version: "0.1".into(), category: "authentication", has_response: true, description: "Deliver a user's confirm/deny decision." }, gen: gen_confirm_response },
        SpecEntry { meta: SpecMeta { slug: "consent/request".into(), version: "1.0".into(), category: "consent", has_response: true, description: "Request user consent for a scope/resource." }, gen: gen_consent_request },
        SpecEntry { meta: SpecMeta { slug: "consent/decision".into(), version: "1.0".into(), category: "consent", has_response: true, description: "Record a consent decision (allow/deny) for a scope." }, gen: gen_consent_decision },
        SpecEntry { meta: SpecMeta { slug: "consent/list".into(), version: "1.0".into(), category: "consent", has_response: true, description: "List active consent grants for an agent/subject." }, gen: gen_consent_list },
        SpecEntry { meta: SpecMeta { slug: "consent/revoke".into(), version: "1.0".into(), category: "consent", has_response: true, description: "Revoke a previously granted consent." }, gen: gen_consent_revoke },
        SpecEntry { meta: SpecMeta { slug: "device/register".into(), version: "0.2".into(), category: "identity", has_response: true, description: "Register a new device binding for a subject." }, gen: gen_device_register },
        SpecEntry { meta: SpecMeta { slug: "device/heartbeat".into(), version: "0.2".into(), category: "identity", has_response: true, description: "Device liveness check + queued-operation pickup." }, gen: gen_device_heartbeat },
        SpecEntry { meta: SpecMeta { slug: "device/list".into(), version: "0.2".into(), category: "identity", has_response: true, description: "List all registered device bindings for a subject." }, gen: gen_device_list },
        SpecEntry { meta: SpecMeta { slug: "messaging/ping".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "Messaging endpoint liveness + capability probe (mediator or agent)." }, gen: gen_messaging_ping },
        SpecEntry { meta: SpecMeta { slug: "messaging/admin/add".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "Grant admin rights to one or more mediator accounts." }, gen: gen_messaging_admin_add },
        SpecEntry { meta: SpecMeta { slug: "messaging/admin/strip".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "Remove admin rights from one or more mediator accounts." }, gen: gen_messaging_admin_strip },
        SpecEntry { meta: SpecMeta { slug: "messaging/admin/list".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "List all administrator accounts at the mediator." }, gen: gen_messaging_admin_list },
        SpecEntry { meta: SpecMeta { slug: "messaging/admin/config".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "Read the mediator's software version and configuration." }, gen: gen_messaging_admin_config },
        SpecEntry { meta: SpecMeta { slug: "messaging/admin/audit-log".into(), version: "0.1".into(), category: "messaging", has_response: true, description: "Page through the mediator's privileged-change audit log." }, gen: gen_messaging_admin_audit_log },
        SpecEntry { meta: SpecMeta { slug: "policy/upsert".into(), version: "0.2".into(), category: "governance", has_response: true, description: "Create or update a policy module (Rego)." }, gen: gen_policy_upsert },
        SpecEntry { meta: SpecMeta { slug: "policy/evaluate".into(), version: "0.2".into(), category: "governance", has_response: true, description: "Evaluate a policy against an action/context." }, gen: gen_policy_evaluate },
        SpecEntry { meta: SpecMeta { slug: "policy/list".into(), version: "0.2".into(), category: "governance", has_response: true, description: "List all registered policy modules." }, gen: gen_policy_list },
        SpecEntry { meta: SpecMeta { slug: "push/register".into(), version: "0.2".into(), category: "notifications", has_response: true, description: "Register a push notification endpoint (APNS/FCM)." }, gen: gen_push_register },
        SpecEntry { meta: SpecMeta { slug: "sync/event".into(), version: "0.2".into(), category: "data-exchange", has_response: false, description: "Publish a sync event (fire-and-forget)." }, gen: gen_sync_event },
        SpecEntry { meta: SpecMeta { slug: "trust-task-error".into(), version: "0.2".into(), category: "framework", has_response: false, description: "Framework error response document." }, gen: gen_trust_task_error },
        SpecEntry { meta: SpecMeta { slug: "trust-task-discovery".into(), version: "0.1".into(), category: "framework", has_response: true, description: "Discover supported Trust Task types from a peer." }, gen: gen_trust_task_discovery },
        SpecEntry { meta: SpecMeta { slug: "vault/upsert".into(), version: "0.2".into(), category: "credentials", has_response: true, description: "Create or update a vault entry." }, gen: gen_vault_upsert },
        SpecEntry { meta: SpecMeta { slug: "vault/get".into(), version: "0.2".into(), category: "credentials", has_response: true, description: "Retrieve a vault entry by ID." }, gen: gen_vault_get },
        SpecEntry { meta: SpecMeta { slug: "vault/list".into(), version: "0.2".into(), category: "credentials", has_response: true, description: "List vault entries with filters." }, gen: gen_vault_list },
        SpecEntry { meta: SpecMeta { slug: "vault/delete".into(), version: "0.1".into(), category: "credentials", has_response: true, description: "Delete a vault entry." }, gen: gen_vault_delete },
        SpecEntry { meta: SpecMeta { slug: "vault/release".into(), version: "0.2".into(), category: "credentials", has_response: true, description: "Release (autofill) a vault secret to a target origin." }, gen: gen_vault_release },
        SpecEntry { meta: SpecMeta { slug: "vault/sign-trust-task".into(), version: "0.2".into(), category: "credentials", has_response: true, description: "Sign a Trust Task document using a vault-held key." }, gen: gen_vault_sign_trust_task },
        SpecEntry { meta: SpecMeta { slug: "vta/credentials/issue".into(), version: "0.1".into(), category: "credentials", has_response: true, description: "Mint a scoped, time-boxed Verifiable Credential for a holder. Proof REQUIRED." }, gen: gen_vta_credentials_issue },
        SpecEntry { meta: SpecMeta { slug: "vta/credentials/revoke".into(), version: "0.1".into(), category: "credentials", has_response: true, description: "Revoke a VTA-issued credential by credentialId. Proof REQUIRED." }, gen: gen_vta_credentials_revoke },
        SpecEntry { meta: SpecMeta { slug: "vta/memory/put".into(), version: "0.1".into(), category: "ai-agents", has_response: true, description: "Upsert a key/value memory item in a VTA context. Proof REQUIRED." }, gen: gen_vta_memory_put },
        SpecEntry { meta: SpecMeta { slug: "vta/memory/list".into(), version: "0.1".into(), category: "ai-agents", has_response: true, description: "List all memory items stored in a VTA context." }, gen: gen_vta_memory_list },
        SpecEntry { meta: SpecMeta { slug: "vta/memory/delete".into(), version: "0.1".into(), category: "ai-agents", has_response: true, description: "Delete a memory item from a VTA context by key. Proof REQUIRED." }, gen: gen_vta_memory_delete },
        SpecEntry { meta: SpecMeta { slug: "webvh/sync/update".into(), version: "0.1".into(), category: "did-management", has_response: true, description: "Push a DID log update to a WebVH witness/sync node." }, gen: gen_webvh_sync_update },
        SpecEntry { meta: SpecMeta { slug: "provision/integration".into(), version: "0.2".into(), category: "provisioning", has_response: true, description: "Bootstrap a new integration via VP-signed provisioning request." }, gen: gen_provision_integration },
    ]
}

// ─────────────────────────────────────────────────────────────────────────────
// main
// ─────────────────────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::List { format } => cmd_list(format),
        Commands::Generate { r#type, issuer, recipient, variant, pretty } => {
            cmd_generate(&r#type, &issuer, &recipient, variant, pretty)
        }
        Commands::GenerateAll { output_dir, summary } => {
            cmd_generate_all(&output_dir, summary)
        }
    }
}

fn cmd_list(format: ListFormat) {
    let reg = registry();
    match format {
        ListFormat::Table => {
            println!("{:<45} {:<12} {:<18} {}", "Slug", "Version", "Category", "Description");
            println!("{}", "-".repeat(120));
            for e in &reg {
                println!(
                    "{:<45} {:<12} {:<18} {}",
                    e.meta.slug, e.meta.version, e.meta.category, e.meta.description
                );
            }
            println!("\nTotal: {} spec entries", reg.len());
        }
        ListFormat::Json => {
            let metas: Vec<&SpecMeta> = reg.iter().map(|e| &e.meta).collect();
            println!("{}", serde_json::to_string_pretty(&metas).unwrap());
        }
    }
}

fn cmd_generate(slug_version: &str, issuer: &str, recipient: &str, variant: Variant, pretty: bool) {
    // Accept "slug/version" or "slug" (uses first matching entry).
    let reg = registry();
    let entry = reg.iter().find(|e| {
        let full = format!("{}/{}", e.meta.slug, e.meta.version);
        full == slug_version || e.meta.slug == slug_version
    });

    let Some(entry) = entry else {
        eprintln!("error: unknown type '{}'. Run `trust-tasks-gen list` for available types.", slug_version);
        std::process::exit(1);
    };

    let generated = (entry.gen)(issuer, recipient);

    let output = match variant {
        Variant::Request => &generated.request,
        Variant::Response => {
            if let Some(ref r) = generated.response {
                r
            } else {
                eprintln!(
                    "warning: '{}' is fire-and-forget — no #response variant. Showing request instead.",
                    entry.meta.slug
                );
                &generated.request
            }
        }
    };

    let json = if pretty {
        serde_json::to_string_pretty(output).unwrap()
    } else {
        serde_json::to_string(output).unwrap()
    };
    println!("{}", json);
}

fn cmd_generate_all(output_dir: &str, summary: bool) {
    use std::fs;
    use std::path::PathBuf;

    let reg = registry();
    let mut generated_count = 0usize;
    let mut summary_rows: Vec<(String, String, bool)> = Vec::new();

    // Build the catalog: a top-level JSON index of all generated files.
    let mut catalog: Vec<Value> = Vec::new();

    for entry in &reg {
        let gen = (entry.gen)(ISSUER_DID, RECIPIENT_DID);

        // Directory: <output_dir>/<slug>/<version>/
        // slug may contain '/' (e.g. "acl/grant") — map each component.
        let slug_path = entry.meta.slug.replace('/', "/");
        let dir = PathBuf::from(output_dir)
            .join(&slug_path)
            .join(&entry.meta.version);

        fs::create_dir_all(&dir).unwrap_or_else(|e| {
            eprintln!("error: cannot create {}: {}", dir.display(), e);
            std::process::exit(1);
        });

        // Write request.json
        let req_path = dir.join("request.json");
        fs::write(&req_path, serde_json::to_string_pretty(&gen.request).unwrap())
            .expect("write request.json");
        generated_count += 1;

        let has_resp = gen.response.is_some();

        if let Some(resp) = gen.response {
            let resp_path = dir.join("response.json");
            fs::write(&resp_path, serde_json::to_string_pretty(&resp).unwrap())
                .expect("write response.json");
            generated_count += 1;
        }

        catalog.push(json!({
            "slug": entry.meta.slug,
            "version": entry.meta.version,
            "category": entry.meta.category,
            "hasResponse": has_resp,
            "description": entry.meta.description,
            "typeUri": entry.meta.type_uri(),
            "requestFile": format!("{}/{}/request.json", slug_path, entry.meta.version),
            "responseFile": if has_resp { Some(format!("{}/{}/response.json", slug_path, entry.meta.version)) } else { None }
        }));

        summary_rows.push((entry.meta.slug.clone(), entry.meta.version.clone(), has_resp));
    }

    // Write catalog.json
    let catalog_path = PathBuf::from(output_dir).join("catalog.json");
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&json!({
            "generatedAt": now_str(),
            "issuer": ISSUER_DID,
            "recipient": RECIPIENT_DID,
            "bindingUri": DIDCOMM_ENVELOPE_TYPE,
            "entries": catalog
        }))
        .unwrap(),
    )
    .expect("write catalog.json");

    eprintln!(
        "Generated {} files ({} spec entries) in '{}'",
        generated_count,
        reg.len(),
        output_dir
    );
    eprintln!("Catalog: {}", catalog_path.display());

    if summary {
        println!("\n{:<45} {:<12} {}", "Slug", "Version", "Response?");
        println!("{}", "-".repeat(70));
        for (slug, ver, has_resp) in &summary_rows {
            println!("{:<45} {:<12} {}", slug, ver, if *has_resp { "yes" } else { "fire-and-forget" });
        }
    }
}
