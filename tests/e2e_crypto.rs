//! End-to-end encryption integration tests.
//!
//! These tests simulate the full E2E protocol: key exchange, encryption,
//! relay through the server, decryption, and various attack scenarios.
//! Uses the same crypto primitives specified in docs/e2e-encryption.md
//! (X25519 + XChaCha20-Poly1305 + HKDF-SHA256).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};

use sha2::Digest;

const RECV_TIMEOUT: Duration = Duration::from_secs(2);

/// Hash a channel key with SHA-256, as v3 clients must do per the protocol spec.
fn hash_channel(key: &str) -> String {
    let mut hasher = <Sha256 as Digest>::new();
    Digest::update(&mut hasher, key.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn setup_server() -> Arc<nvdaremote_server_rs::server::ServerState> {
    nvdaremote_server_rs::server::ServerState::new(nvdaremote_server_rs::config::MotdConfig {
        message: String::new(),
        always_send: false,
    })
}

fn connect_client(state: &Arc<nvdaremote_server_rs::server::ServerState>) -> DuplexStream {
    let (server_stream, client_stream) = tokio::io::duplex(8192);
    let state = state.clone();
    tokio::spawn(async move {
        nvdaremote_server_rs::client::handle_client(server_stream, state).await;
    });
    client_stream
}

fn split_client(
    stream: DuplexStream,
) -> (
    tokio::io::WriteHalf<DuplexStream>,
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
) {
    let (read, write) = tokio::io::split(stream);
    let reader = BufReader::new(read).lines();
    (write, reader)
}

async fn send_write(writer: &mut tokio::io::WriteHalf<DuplexStream>, msg: &str) {
    writer.write_all(msg.as_bytes()).await.unwrap();
    if !msg.ends_with('\n') {
        writer.write_all(b"\n").await.unwrap();
    }
    writer.flush().await.unwrap();
}

async fn recv(
    reader: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
) -> serde_json::Value {
    let line = timeout(RECV_TIMEOUT, reader.next_line())
        .await
        .expect("Timed out waiting for response")
        .expect("IO error reading response")
        .expect("Stream closed unexpectedly");
    serde_json::from_str(&line).expect("Invalid JSON from server")
}

/// Simulates one E2E client: generates keypair, nonce prefix, can encrypt/decrypt.
/// Uses StaticSecret instead of EphemeralSecret so we can derive keys with multiple peers.
struct E2EClient {
    secret: StaticSecret,
    public_key: PublicKey,
    nonce_prefix: [u8; 4],
    user_id: u64,
    /// The real channel key (plaintext, not hashed) — used as HKDF salt
    channel_key: String,
    /// Pairwise shared keys indexed by peer user_id
    peer_keys: std::collections::HashMap<u64, Vec<u8>>,
    /// Nonce counter per peer
    nonce_counters: std::collections::HashMap<u64, u64>,
    /// Nonce prefix each peer announced in its e2e_pubkey (identifies its sending direction)
    peer_prefixes: std::collections::HashMap<u64, [u8; 4]>,
    /// Highest counter accepted from each peer (None until the first message)
    recv_counters: std::collections::HashMap<u64, u64>,
}

/// What an E2E client does with an incoming message.
#[derive(Debug, PartialEq)]
enum Incoming {
    /// Control-plane message handled as-is (channel_joined, client_joined, e2e_pubkey, ...)
    Control,
    /// e2e_data addressed to us that authenticated and passed replay checks
    Data(String),
    /// e2e_data addressed to another peer
    NotForUs,
    /// Rejected: failed authentication, replayed/old counter, or wrong direction
    Rejected,
    /// Plaintext data-plane message in an E2E session: never acted on
    PlaintextDiscarded,
}

const CONTROL_TYPES: &[&str] = &[
    "channel_joined",
    "client_joined",
    "client_left",
    "motd",
    "ping",
    "error",
    "e2e_pubkey",
];

impl E2EClient {
    fn new(channel_key: &str) -> Self {
        use rand::RngExt;
        let mut rng = rand::rng();
        let mut secret_bytes = [0u8; 32];
        rng.fill(&mut secret_bytes);
        let secret = StaticSecret::from(secret_bytes);
        let public_key = PublicKey::from(&secret);
        let mut nonce_prefix = [0u8; 4];
        rng.fill(&mut nonce_prefix);
        Self {
            secret,
            public_key,
            nonce_prefix,
            user_id: 0,
            channel_key: channel_key.to_string(),
            peer_keys: std::collections::HashMap::new(),
            nonce_counters: std::collections::HashMap::new(),
            peer_prefixes: std::collections::HashMap::new(),
            recv_counters: std::collections::HashMap::new(),
        }
    }

    /// Add a peer from its relayed e2e_pubkey message, recording its nonce prefix.
    fn add_peer_from_msg(&mut self, peer_id: u64, pubkey_msg: &serde_json::Value) {
        self.add_peer(peer_id, pubkey_msg["pubkey"].as_str().unwrap());
        let prefix: [u8; 4] = BASE64
            .decode(pubkey_msg["nonce_prefix"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        self.peer_prefixes.insert(peer_id, prefix);
    }

    /// Receive-side rules for e2e_data from a peer:
    /// - the nonce must carry the peer's own prefix (rejects our own messages reflected back),
    /// - its counter must be strictly greater than the last accepted one (rejects replays),
    /// - the counter only advances after the message authenticates.
    fn receive(&mut self, peer_id: u64, ciphertext_b64: &str, nonce_b64: &str) -> Option<String> {
        let nonce_bytes = BASE64.decode(nonce_b64).ok()?;
        if nonce_bytes.len() != 24 {
            return None;
        }
        if self.peer_prefixes.get(&peer_id)? != &nonce_bytes[..4] {
            return None;
        }
        let counter = u64::from_be_bytes(nonce_bytes[16..24].try_into().ok()?);
        if let Some(&last) = self.recv_counters.get(&peer_id)
            && counter <= last
        {
            return None;
        }
        let plaintext = self.decrypt(peer_id, ciphertext_b64, nonce_b64)?;
        self.recv_counters.insert(peer_id, counter);
        Some(plaintext)
    }

    /// Dispatch any message from the relay the way an E2E-enabled client must.
    fn handle_incoming(&mut self, msg: &serde_json::Value) -> Incoming {
        let msg_type = msg["type"].as_str().unwrap_or_default();
        if CONTROL_TYPES.contains(&msg_type) {
            return Incoming::Control;
        }
        if msg_type != "e2e_data" {
            return Incoming::PlaintextDiscarded;
        }
        if msg["to"].as_u64() != Some(self.user_id) {
            return Incoming::NotForUs;
        }
        let (Some(origin), Some(ct), Some(nonce)) = (
            msg["origin"].as_u64(),
            msg["ciphertext"].as_str(),
            msg["nonce"].as_str(),
        ) else {
            return Incoming::Rejected;
        };
        match self.receive(origin, ct, nonce) {
            Some(plaintext) => Incoming::Data(plaintext),
            None => Incoming::Rejected,
        }
    }

    fn pubkey_b64(&self) -> String {
        BASE64.encode(self.public_key.as_bytes())
    }

    fn nonce_prefix_b64(&self) -> String {
        BASE64.encode(self.nonce_prefix)
    }

    fn pubkey_message(&self) -> String {
        format!(
            r#"{{"type":"e2e_pubkey","pubkey":"{}","nonce_prefix":"{}"}}"#,
            self.pubkey_b64(),
            self.nonce_prefix_b64()
        )
    }

    /// Derive shared key from peer's public key using HKDF-SHA256
    fn add_peer(&mut self, peer_id: u64, peer_pubkey_b64: &str) {
        let peer_pubkey_bytes: [u8; 32] =
            BASE64.decode(peer_pubkey_b64).unwrap().try_into().unwrap();
        let peer_pubkey = PublicKey::from(peer_pubkey_bytes);

        // X25519 DH
        let shared_secret = self.secret.diffie_hellman(&peer_pubkey);

        // HKDF-SHA256: ikm=DH_shared_secret, salt=channel_key, info="nvda-remote-e2e"
        let hkdf = Hkdf::<Sha256>::new(Some(self.channel_key.as_bytes()), shared_secret.as_bytes());
        let mut key = vec![0u8; 32];
        hkdf.expand(b"nvda-remote-e2e", &mut key).unwrap();

        self.peer_keys.insert(peer_id, key);
        self.nonce_counters.insert(peer_id, 0);
    }

    /// Build a 24-byte nonce for XChaCha20-Poly1305
    fn make_nonce(&mut self, peer_id: u64) -> [u8; 24] {
        let counter = self.nonce_counters.get_mut(&peer_id).unwrap();
        let mut nonce = [0u8; 24];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        // bytes 4..16 are zero padding
        nonce[16..24].copy_from_slice(&counter.to_be_bytes());
        *counter += 1;
        nonce
    }

    /// Encrypt a JSON message for a specific peer
    fn encrypt(&mut self, peer_id: u64, plaintext_json: &str) -> (String, String) {
        let key = self.peer_keys.get(&peer_id).expect("No key for peer");
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let nonce_bytes = self.make_nonce(peer_id);
        let nonce = XNonce::try_from(&nonce_bytes[..]).expect("Invalid nonce length");
        let ciphertext = cipher
            .encrypt(&nonce, plaintext_json.as_bytes())
            .expect("Encryption failed");
        (BASE64.encode(&ciphertext), BASE64.encode(nonce_bytes))
    }

    /// Decrypt a ciphertext from a peer
    fn decrypt(&self, peer_id: u64, ciphertext_b64: &str, nonce_b64: &str) -> Option<String> {
        let key = self.peer_keys.get(&peer_id)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let ciphertext = BASE64.decode(ciphertext_b64).ok()?;
        let nonce_bytes = BASE64.decode(nonce_b64).ok()?;
        let nonce = XNonce::try_from(&nonce_bytes[..]).ok()?;
        let plaintext = cipher.decrypt(&nonce, ciphertext.as_ref()).ok()?;
        Some(String::from_utf8(plaintext).ok()?)
    }
}

/// Helper: join two v3 clients to a channel, consume the setup messages,
/// return (writer1, reader1, user_id1, writer2, reader2, user_id2)
async fn join_two_v3_clients(
    state: &Arc<nvdaremote_server_rs::server::ServerState>,
    channel: &str,
) -> (
    tokio::io::WriteHalf<DuplexStream>,
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
    u64,
    tokio::io::WriteHalf<DuplexStream>,
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
    u64,
) {
    let channel_hash = hash_channel(channel);

    let stream1 = connect_client(state);
    let (mut w1, mut r1) = split_client(stream1);
    send_write(&mut w1, r#"{"type":"protocol_version","version":3}"#).await;
    send_write(
        &mut w1,
        &format!(r#"{{"type":"join","channel":"{channel_hash}","connection_type":"master"}}"#),
    )
    .await;
    let msg = recv(&mut r1).await; // channel_joined
    let uid1 = msg["origin"].as_u64().unwrap();

    let stream2 = connect_client(state);
    let (mut w2, mut r2) = split_client(stream2);
    send_write(&mut w2, r#"{"type":"protocol_version","version":3}"#).await;
    send_write(
        &mut w2,
        &format!(r#"{{"type":"join","channel":"{channel_hash}","connection_type":"slave"}}"#),
    )
    .await;
    let msg = recv(&mut r2).await; // channel_joined
    let uid2 = msg["origin"].as_u64().unwrap();

    let _ = recv(&mut r1).await; // client_joined for client 2

    (w1, r1, uid1, w2, r2, uid2)
}

// ============================================================================
// TEST: Full E2E flow — key exchange, encrypt, relay, decrypt
// ============================================================================

#[tokio::test]
async fn e2e_full_flow_encrypt_relay_decrypt() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_full").await;

    // Create E2E clients with channel key for HKDF derivation
    let mut client_a = E2EClient::new("e2e_full");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_full");
    client_b.user_id = uid2;

    // Exchange public keys through the relay
    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    assert_eq!(msg["type"], "e2e_pubkey");
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    assert_eq!(msg["type"], "e2e_pubkey");
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    // Derive shared keys
    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // Client A encrypts a keystroke message for client B
    let plaintext = r#"{"type":"key","vk_code":65,"pressed":true}"#;
    let (ciphertext, nonce) = client_a.encrypt(uid2, plaintext);

    // Send through relay
    let e2e_msg = format!(
        r#"{{"type":"e2e_data","to":{uid2},"ciphertext":"{ciphertext}","nonce":"{nonce}"}}"#
    );
    send_write(&mut w1, &e2e_msg).await;

    // Client B receives and decrypts
    let msg = recv(&mut r2).await;
    assert_eq!(msg["type"], "e2e_data");
    let decrypted = client_b
        .decrypt(
            uid1,
            msg["ciphertext"].as_str().unwrap(),
            msg["nonce"].as_str().unwrap(),
        )
        .expect("Decryption should succeed");

    let decrypted_json: serde_json::Value = serde_json::from_str(&decrypted).unwrap();
    assert_eq!(decrypted_json["type"], "key");
    assert_eq!(decrypted_json["vk_code"], 65);
    assert_eq!(decrypted_json["pressed"], true);
}

// ============================================================================
// TEST: Server cannot decrypt E2E data (it only sees opaque ciphertext)
// ============================================================================

#[tokio::test]
async fn e2e_server_cannot_read_encrypted_content() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_opaque").await;

    let mut client_a = E2EClient::new("e2e_opaque");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_opaque");
    client_b.user_id = uid2;

    // Key exchange
    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // Encrypt sensitive data
    let secret_text = r#"{"type":"set_clipboard_text","text":"my-secret-password-123"}"#;
    let (ciphertext, nonce) = client_a.encrypt(uid2, secret_text);

    // Send through relay
    let e2e_msg = format!(
        r#"{{"type":"e2e_data","to":{uid2},"ciphertext":"{ciphertext}","nonce":"{nonce}"}}"#
    );
    send_write(&mut w1, &e2e_msg).await;

    // What the server sees (the relayed message)
    let msg = recv(&mut r2).await;

    // The server relayed it with origin added — but the ciphertext is opaque
    let ct_b64 = msg["ciphertext"].as_str().unwrap();
    let ct_bytes = BASE64.decode(ct_b64).unwrap();

    // The ciphertext should NOT contain the plaintext
    let ct_str = String::from_utf8_lossy(&ct_bytes);
    assert!(
        !ct_str.contains("my-secret-password-123"),
        "Ciphertext must not contain plaintext password"
    );
    assert!(
        !ct_str.contains("set_clipboard_text"),
        "Ciphertext must not contain message type"
    );

    // But the intended recipient CAN decrypt it
    let decrypted = client_b
        .decrypt(uid1, ct_b64, msg["nonce"].as_str().unwrap())
        .unwrap();
    assert!(decrypted.contains("my-secret-password-123"));
}

// ============================================================================
// TEST: Wrong key cannot decrypt (attacker with different keypair)
// ============================================================================

#[tokio::test]
async fn e2e_wrong_key_cannot_decrypt() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_wrongkey").await;

    let mut client_a = E2EClient::new("e2e_wrongkey");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_wrongkey");
    client_b.user_id = uid2;

    // Normal key exchange
    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // Encrypt a message
    let (ciphertext, nonce) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":65}"#);

    // An attacker with a DIFFERENT keypair tries to decrypt
    let mut attacker = E2EClient::new("e2e_wrongkey");
    // The attacker derives a key with client A's public key but their own secret
    // This produces a DIFFERENT shared secret
    attacker.add_peer(uid1, &client_a.pubkey_b64());

    let result = attacker.decrypt(uid1, &ciphertext, &nonce);
    assert!(
        result.is_none(),
        "Attacker with wrong key must not be able to decrypt"
    );
}

// ============================================================================
// TEST: Tampered ciphertext is rejected (authentication tag fails)
// ============================================================================

#[tokio::test]
async fn e2e_tampered_ciphertext_rejected() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_tamper").await;

    let mut client_a = E2EClient::new("e2e_tamper");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_tamper");
    client_b.user_id = uid2;

    // Key exchange
    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // Encrypt
    let (ciphertext_b64, nonce) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":65}"#);

    // Tamper with the ciphertext (flip a byte)
    let mut ct_bytes = BASE64.decode(&ciphertext_b64).unwrap();
    if let Some(byte) = ct_bytes.first_mut() {
        *byte ^= 0xFF;
    }
    let tampered_b64 = BASE64.encode(&ct_bytes);

    // Decryption must fail
    let result = client_b.decrypt(uid1, &tampered_b64, &nonce);
    assert!(
        result.is_none(),
        "Tampered ciphertext must be rejected by AEAD authentication"
    );
}

// ============================================================================
// TEST: Tampered nonce is rejected
// ============================================================================

#[tokio::test]
async fn e2e_tampered_nonce_rejected() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_nonce_tamper").await;

    let mut client_a = E2EClient::new("e2e_nonce_tamper");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_nonce_tamper");
    client_b.user_id = uid2;

    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    let (ciphertext, nonce_b64) =
        client_a.encrypt(uid2, r#"{"type":"speak","sequence":["hello"]}"#);

    // Tamper with the nonce
    let mut nonce_bytes = BASE64.decode(&nonce_b64).unwrap();
    if let Some(byte) = nonce_bytes.last_mut() {
        *byte ^= 0x01;
    }
    let tampered_nonce = BASE64.encode(&nonce_bytes);

    let result = client_b.decrypt(uid1, &ciphertext, &tampered_nonce);
    assert!(
        result.is_none(),
        "Wrong nonce must cause decryption failure"
    );
}

// ============================================================================
// TEST: Bidirectional encryption — both sides can encrypt and decrypt
// ============================================================================

#[tokio::test]
async fn e2e_bidirectional_encryption() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_bidir").await;

    let mut client_a = E2EClient::new("e2e_bidir");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_bidir");
    client_b.user_id = uid2;

    // Key exchange
    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // A → B: keystroke
    let (ct, nonce) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":65}"#);
    send_write(
        &mut w1,
        &format!(r#"{{"type":"e2e_data","to":{uid2},"ciphertext":"{ct}","nonce":"{nonce}"}}"#),
    )
    .await;
    let msg = recv(&mut r2).await;
    let decrypted = client_b
        .decrypt(
            uid1,
            msg["ciphertext"].as_str().unwrap(),
            msg["nonce"].as_str().unwrap(),
        )
        .unwrap();
    assert!(decrypted.contains("vk_code"));

    // B → A: speech
    let (ct, nonce) = client_b.encrypt(uid1, r#"{"type":"speak","sequence":["hello"]}"#);
    send_write(
        &mut w2,
        &format!(r#"{{"type":"e2e_data","to":{uid1},"ciphertext":"{ct}","nonce":"{nonce}"}}"#),
    )
    .await;
    let msg = recv(&mut r1).await;
    let decrypted = client_a
        .decrypt(
            uid2,
            msg["ciphertext"].as_str().unwrap(),
            msg["nonce"].as_str().unwrap(),
        )
        .unwrap();
    assert!(decrypted.contains("speak"));
    assert!(decrypted.contains("hello"));
}

// ============================================================================
// TEST: Multiple messages use different nonces (counter increments)
// ============================================================================

#[tokio::test]
async fn e2e_nonces_are_unique_per_message() {
    let state = setup_server();
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) =
        join_two_v3_clients(&state, "e2e_nonces").await;

    let mut client_a = E2EClient::new("e2e_nonces");
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new("e2e_nonces");
    client_b.user_id = uid2;

    send_write(&mut w1, &client_a.pubkey_message()).await;
    let msg = recv(&mut r2).await;
    let pubkey_a_b64 = msg["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &client_b.pubkey_message()).await;
    let msg = recv(&mut r1).await;
    let pubkey_b_b64 = msg["pubkey"].as_str().unwrap().to_string();

    client_a.add_peer(uid2, &pubkey_b_b64);
    client_b.add_peer(uid1, &pubkey_a_b64);

    // Send 5 messages, collect nonces
    let mut nonces = Vec::new();
    let mut ciphertexts = Vec::new();
    for i in 0..5 {
        let plaintext = format!(r#"{{"type":"key","vk_code":{}}}"#, 65 + i);
        let (ct, nonce) = client_a.encrypt(uid2, &plaintext);

        send_write(
            &mut w1,
            &format!(r#"{{"type":"e2e_data","to":{uid2},"ciphertext":"{ct}","nonce":"{nonce}"}}"#),
        )
        .await;

        let msg = recv(&mut r2).await;
        nonces.push(msg["nonce"].as_str().unwrap().to_string());
        ciphertexts.push(msg["ciphertext"].as_str().unwrap().to_string());

        // Each should decrypt correctly
        let decrypted = client_b.decrypt(uid1, &ciphertexts[i], &nonces[i]).unwrap();
        let json: serde_json::Value = serde_json::from_str(&decrypted).unwrap();
        assert_eq!(json["vk_code"], 65 + i as u64);
    }

    // All nonces must be unique
    let unique_nonces: std::collections::HashSet<_> = nonces.iter().collect();
    assert_eq!(
        unique_nonces.len(),
        5,
        "Each message must use a unique nonce"
    );

    // All ciphertexts must be different (even for similar plaintext lengths)
    let unique_cts: std::collections::HashSet<_> = ciphertexts.iter().collect();
    assert_eq!(
        unique_cts.len(),
        5,
        "Each ciphertext must be unique due to different nonce"
    );
}

// ============================================================================
// TEST: MITM attack fails due to channel key binding in HKDF
// ============================================================================

#[tokio::test]
async fn e2e_mitm_fails_without_channel_key() {
    // A MITM attacker (e.g. malicious relay server) intercepts key exchange and
    // substitutes its own ephemeral keys. The attacker completes separate DH exchanges
    // with A and B, but does NOT know the real channel key. Since the channel key is
    // mixed into HKDF as salt, the attacker derives different encryption keys and
    // cannot decrypt or forge messages.

    let channel_key = "secret_room_key";

    // Legitimate clients share the real channel key
    let mut client_a = E2EClient::new(channel_key);
    let mut client_b = E2EClient::new(channel_key);

    // Attacker does NOT know the real channel key — uses the SHA-256 hash
    // (which is what the server sees in the join message)
    let mut attacker_for_a = E2EClient::new(&hash_channel(channel_key));
    let mut attacker_for_b = E2EClient::new(&hash_channel(channel_key));

    // MITM: attacker intercepts A's pubkey and gives A the attacker's key instead of B's
    attacker_for_a.add_peer(1, &client_a.pubkey_b64());
    client_a.add_peer(2, &attacker_for_a.pubkey_b64()); // A thinks this is B

    // MITM: attacker intercepts B's pubkey and gives B the attacker's key instead of A's
    attacker_for_b.add_peer(2, &client_b.pubkey_b64());
    client_b.add_peer(1, &attacker_for_b.pubkey_b64()); // B thinks this is A

    // A encrypts a message "for B" (actually using attacker's key)
    let (ct, nonce) = client_a.encrypt(2, r#"{"type":"key","vk_code":65}"#);

    // Attacker tries to decrypt A's message — fails because channel key doesn't match
    let result = attacker_for_a.decrypt(1, &ct, &nonce);
    assert!(
        result.is_none(),
        "Attacker without real channel key must not decrypt (HKDF salt mismatch)"
    );

    // B also can't decrypt — different DH shared secret (B did DH with attacker, not A)
    let result = client_b.decrypt(1, &ct, &nonce);
    assert!(
        result.is_none(),
        "B cannot decrypt A's message when MITM substituted keys"
    );
}

// ============================================================================
// TESTS: Receive-side rules — the relay can replay, reorder, reflect and
// inject messages, so the receiving client must reject them.
// ============================================================================

/// Join two clients, exchange pubkeys through the relay and derive keys.
async fn two_keyed_clients(
    state: &Arc<nvdaremote_server_rs::server::ServerState>,
    channel: &str,
) -> (
    tokio::io::WriteHalf<DuplexStream>,
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
    tokio::io::WriteHalf<DuplexStream>,
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<DuplexStream>>>,
    E2EClient,
    E2EClient,
) {
    let (mut w1, mut r1, uid1, mut w2, mut r2, uid2) = join_two_v3_clients(state, channel).await;

    let mut client_a = E2EClient::new(channel);
    client_a.user_id = uid1;
    let mut client_b = E2EClient::new(channel);
    client_b.user_id = uid2;

    send_write(&mut w1, &client_a.pubkey_message()).await;
    let pubkey_a = recv(&mut r2).await;
    send_write(&mut w2, &client_b.pubkey_message()).await;
    let pubkey_b = recv(&mut r1).await;

    assert_eq!(client_b.handle_incoming(&pubkey_a), Incoming::Control);
    assert_eq!(client_a.handle_incoming(&pubkey_b), Incoming::Control);
    client_a.add_peer_from_msg(uid2, &pubkey_b);
    client_b.add_peer_from_msg(uid1, &pubkey_a);

    (w1, r1, w2, r2, client_a, client_b)
}

fn e2e_data_line(to: u64, ct: &str, nonce: &str) -> String {
    format!(r#"{{"type":"e2e_data","to":{to},"ciphertext":"{ct}","nonce":"{nonce}"}}"#)
}

#[tokio::test]
async fn e2e_replayed_message_rejected() {
    // The AEAD alone decrypts the same (ciphertext, nonce) pair any number of times,
    // so a relay could replay an encrypted keystroke. The strict counter check stops it.
    let state = setup_server();
    let (mut w1, _r1, _w2, mut r2, mut client_a, mut client_b) =
        two_keyed_clients(&state, "e2e_replay").await;
    let uid2 = client_b.user_id;

    let (ct, nonce) = client_a.encrypt(uid2, r#"{"type":"send_SAS"}"#);
    let line = e2e_data_line(uid2, &ct, &nonce);
    send_write(&mut w1, &line).await;
    send_write(&mut w1, &line).await; // replay

    let first = recv(&mut r2).await;
    let replay = recv(&mut r2).await;
    assert_eq!(first, replay, "The relay forwards the replay unchanged");

    match client_b.handle_incoming(&first) {
        Incoming::Data(d) => assert!(d.contains("send_SAS")),
        other => panic!("First delivery must be accepted, got {other:?}"),
    }
    assert_eq!(
        client_b.handle_incoming(&replay),
        Incoming::Rejected,
        "Replayed message must be rejected"
    );
}

#[tokio::test]
async fn e2e_older_message_rejected_after_newer() {
    let state = setup_server();
    let (mut w1, _r1, _w2, mut r2, mut client_a, mut client_b) =
        two_keyed_clients(&state, "e2e_reorder").await;
    let uid2 = client_b.user_id;

    let (ct1, n1) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":1}"#);
    let (ct2, n2) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":2}"#);
    // A malicious relay holds back message 1 and delivers it after message 2
    send_write(&mut w1, &e2e_data_line(uid2, &ct2, &n2)).await;
    send_write(&mut w1, &e2e_data_line(uid2, &ct1, &n1)).await;

    let newer = recv(&mut r2).await;
    let older = recv(&mut r2).await;
    assert!(matches!(
        client_b.handle_incoming(&newer),
        Incoming::Data(_)
    ));
    assert_eq!(client_b.handle_incoming(&older), Incoming::Rejected);
}

#[tokio::test]
async fn e2e_failed_authentication_does_not_advance_counter() {
    let state = setup_server();
    let (mut w1, _r1, _w2, mut r2, mut client_a, mut client_b) =
        two_keyed_clients(&state, "e2e_noadvance").await;
    let (uid1, uid2) = (client_a.user_id, client_b.user_id);

    let (ct, nonce) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":65}"#);

    // Forge a message with a huge counter: it fails authentication, and must not
    // push the receive counter forward (or every genuine message would be rejected).
    let mut forged_nonce = BASE64.decode(&nonce).unwrap();
    forged_nonce[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        client_b.receive(uid1, &ct, &BASE64.encode(&forged_nonce)),
        None
    );

    send_write(&mut w1, &e2e_data_line(uid2, &ct, &nonce)).await;
    let genuine = recv(&mut r2).await;
    assert!(
        matches!(client_b.handle_incoming(&genuine), Incoming::Data(_)),
        "Genuine message must still be accepted after a forged one"
    );
}

#[tokio::test]
async fn e2e_reflected_message_rejected() {
    // A and B share one pairwise key for both directions. A malicious relay could
    // send A's own message back to A, labelled as coming from B. It decrypts fine,
    // so the receiver must check the nonce carries B's prefix (or keys must be directional).
    let state = setup_server();
    let (_w1, _r1, _w2, _r2, mut client_a, client_b) =
        two_keyed_clients(&state, "e2e_reflect").await;
    let uid2 = client_b.user_id;

    let (ct, nonce) = client_a.encrypt(uid2, r#"{"type":"key","vk_code":65}"#);
    assert!(
        client_a.decrypt(uid2, &ct, &nonce).is_some(),
        "Without a direction check, a reflected message decrypts"
    );
    assert_eq!(
        client_a.receive(uid2, &ct, &nonce),
        None,
        "Reflected message must be rejected"
    );
}

#[tokio::test]
async fn e2e_plaintext_data_plane_message_discarded() {
    // The relay forwards whatever a channel member sends, and a malicious relay can
    // forge anything. An E2E client must never act on a plaintext data-plane message.
    let state = setup_server();
    let (mut w1, _r1, _w2, mut r2, _client_a, mut client_b) =
        two_keyed_clients(&state, "e2e_plaintext").await;

    send_write(&mut w1, r#"{"type":"key","vk_code":65,"pressed":true}"#).await;
    let injected = recv(&mut r2).await;
    assert_eq!(
        injected["type"], "key",
        "The relay forwards plaintext as-is"
    );
    assert_eq!(
        client_b.handle_incoming(&injected),
        Incoming::PlaintextDiscarded
    );
}

// ============================================================================
// TEST: Three clients — pairwise encryption works correctly
// ============================================================================

#[tokio::test]
async fn e2e_three_clients_pairwise() {
    let state = setup_server();

    // Join 3 clients (channel key hashed with SHA-256 per protocol spec)
    let channel_hash = hash_channel("e2e_3way");

    let stream1 = connect_client(&state);
    let (mut w1, mut r1) = split_client(stream1);
    send_write(&mut w1, r#"{"type":"protocol_version","version":3}"#).await;
    send_write(
        &mut w1,
        &format!(r#"{{"type":"join","channel":"{channel_hash}","connection_type":"master"}}"#),
    )
    .await;
    let msg = recv(&mut r1).await;
    let uid1 = msg["origin"].as_u64().unwrap();

    let stream2 = connect_client(&state);
    let (mut w2, mut r2) = split_client(stream2);
    send_write(&mut w2, r#"{"type":"protocol_version","version":3}"#).await;
    send_write(
        &mut w2,
        &format!(r#"{{"type":"join","channel":"{channel_hash}","connection_type":"slave"}}"#),
    )
    .await;
    let msg = recv(&mut r2).await;
    let uid2 = msg["origin"].as_u64().unwrap();
    let _ = recv(&mut r1).await; // client_joined

    let stream3 = connect_client(&state);
    let (mut w3, mut r3) = split_client(stream3);
    send_write(&mut w3, r#"{"type":"protocol_version","version":3}"#).await;
    send_write(
        &mut w3,
        &format!(r#"{{"type":"join","channel":"{channel_hash}","connection_type":"slave"}}"#),
    )
    .await;
    let msg = recv(&mut r3).await;
    let uid3 = msg["origin"].as_u64().unwrap();
    let _ = recv(&mut r1).await; // client_joined for 3
    let _ = recv(&mut r2).await; // client_joined for 3

    // Each client generates a keypair. In real protocol, each broadcasts pubkey.
    // For this test, we create separate E2EClient pairs since EphemeralSecret is consumed.
    // Client A needs separate secrets for B and C.
    // This mirrors the real implementation where you'd use StaticSecret or
    // generate separate sessions per peer.

    // For simplicity, we test: A encrypts for B, A encrypts for C with separate keypairs.
    // (In real impl, A would use one keypair and derive separate shared secrets.)

    // A↔B key exchange
    let mut a_for_b = E2EClient::new("e2e_3way");
    let mut b_for_a = E2EClient::new("e2e_3way");
    // Exchange through relay
    send_write(&mut w1, &a_for_b.pubkey_message()).await;
    let msg_b = recv(&mut r2).await;
    let _ = recv(&mut r3).await; // client 3 also gets A's pubkey
    let pk_a_b64 = msg_b["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w2, &b_for_a.pubkey_message()).await;
    let msg_a = recv(&mut r1).await;
    let _ = recv(&mut r3).await; // client 3 also gets B's pubkey
    let pk_b_b64 = msg_a["pubkey"].as_str().unwrap().to_string();

    a_for_b.add_peer(uid2, &pk_b_b64);
    b_for_a.add_peer(uid1, &pk_a_b64);

    // A↔C key exchange
    let mut a_for_c = E2EClient::new("e2e_3way");
    let mut c_for_a = E2EClient::new("e2e_3way");
    send_write(&mut w1, &a_for_c.pubkey_message()).await;
    let msg_c = recv(&mut r3).await;
    let _ = recv(&mut r2).await;
    let pk_a2_b64 = msg_c["pubkey"].as_str().unwrap().to_string();

    send_write(&mut w3, &c_for_a.pubkey_message()).await;
    let msg_a = recv(&mut r1).await;
    let _ = recv(&mut r2).await;
    let pk_c_b64 = msg_a["pubkey"].as_str().unwrap().to_string();

    a_for_c.add_peer(uid3, &pk_c_b64);
    c_for_a.add_peer(uid1, &pk_a2_b64);

    // A sends encrypted message to B
    let (ct_b, nonce_b) = a_for_b.encrypt(uid2, r#"{"type":"key","vk_code":66}"#);
    send_write(
        &mut w1,
        &format!(r#"{{"type":"e2e_data","to":{uid2},"ciphertext":"{ct_b}","nonce":"{nonce_b}"}}"#),
    )
    .await;

    // A sends encrypted message to C
    let (ct_c, nonce_c) = a_for_c.encrypt(uid3, r#"{"type":"key","vk_code":67}"#);
    send_write(
        &mut w1,
        &format!(r#"{{"type":"e2e_data","to":{uid3},"ciphertext":"{ct_c}","nonce":"{nonce_c}"}}"#),
    )
    .await;

    // B receives only its targeted message (to-based forwarding)
    let msg = recv(&mut r2).await;
    assert_eq!(msg["to"], uid2);
    let d = b_for_a
        .decrypt(
            uid1,
            msg["ciphertext"].as_str().unwrap(),
            msg["nonce"].as_str().unwrap(),
        )
        .unwrap();
    assert!(d.contains("66"), "B should decrypt vk_code 66");
    // B should NOT receive C's message — targeted forwarding skips non-addressed peers

    // C receives only its targeted message
    let msg = recv(&mut r3).await;
    assert_eq!(msg["to"], uid3);
    let d = c_for_a
        .decrypt(
            uid1,
            msg["ciphertext"].as_str().unwrap(),
            msg["nonce"].as_str().unwrap(),
        )
        .unwrap();
    assert!(d.contains("67"), "C should decrypt vk_code 67");
    // C should NOT receive B's message — targeted forwarding skips non-addressed peers
}
