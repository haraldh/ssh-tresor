#![cfg(unix)]

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use ssh_tresor::{agent::derive_key_from_signature, crypto, Slot, TresorBlob};
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    process::{Command, Output, Stdio},
};

const SK: &[u8] = b"sk-ssh-ed25519@openssh.com";
const ED: &[u8] = b"ssh-ed25519";

fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

fn read_string(mut input: impl Read) -> std::io::Result<Vec<u8>> {
    let mut len = [0; 4];
    input.read_exact(&mut len)?;
    let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn identity(algorithm: &[u8]) -> Vec<u8> {
    identity_with_seed(algorithm, 1)
}

fn identity_with_seed(algorithm: &[u8], seed: u8) -> Vec<u8> {
    let mut blob = string(algorithm);
    blob.extend(string(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    ));
    if algorithm == SK {
        blob.extend(string(b"ssh:"));
    }
    blob
}

fn fingerprint(algorithm: &[u8]) -> String {
    STANDARD_NO_PAD.encode(Sha256::digest(identity(algorithm)))
}

// OpenSSH security keys sign the flags and counter as well as the challenge hash.
fn sk_signature(data: &[u8], counter: u32) -> Vec<u8> {
    let mut trailer = vec![1];
    trailer.extend(counter.to_be_bytes());
    let mut message = Sha256::digest(b"ssh:").to_vec();
    message.extend(&trailer);
    message.extend(Sha256::digest(data));
    let mut signature = SigningKey::from_bytes(&[1; 32])
        .sign(&message)
        .to_bytes()
        .to_vec();
    signature.extend(trailer);
    signature
}

// Serve one CLI invocation, with SK first. None forbids any SK signing request.
fn run(args: &[&str], input: &[u8], mixed: bool, counter: Option<u32>) -> Output {
    let mut keys = vec![identity(SK)];
    if mixed {
        keys.push(identity(ED));
    }
    run_with_keys(args, input, &keys, counter)
}

fn run_with_keys(args: &[&str], input: &[u8], keys: &[Vec<u8>], counter: Option<u32>) -> Output {
    serve(args, input, keys, counter, None)
}

#[derive(Clone, Copy)]
enum SigningBehavior {
    Stable,
    Different,
    Denied,
    DenyFirst,
}

fn serve(
    args: &[&str],
    input: &[u8],
    keys: &[Vec<u8>],
    counter: Option<u32>,
    behavior: Option<SigningBehavior>,
) -> Output {
    let mut challenges = Vec::new();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ssh-tresor"))
        .args(args)
        .env("SSH_AUTH_SOCK", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let mut signed = false;
    while let Ok(request) = read_string(&stream) {
        let response = match request[0] {
            11 => {
                let mut reply = vec![12];
                reply.extend((keys.len() as u32).to_be_bytes());
                for key in keys {
                    reply.extend(string(key));
                    reply.extend(string(b"test"));
                }
                reply
            }
            13 => {
                assert_ne!(args[0], "list-keys", "listing requested a signature");
                let mut fields = &request[1..];
                let key = read_string(&mut fields).unwrap();
                let data = read_string(&mut fields).unwrap();
                let signature = if key == identity(SK) {
                    signed = true;
                    let raw = sk_signature(&data, counter.expect("unexpected SK signing request"));
                    [string(SK), string(&raw[..64]), raw[64..].to_vec()].concat()
                } else if key == identity_with_seed(ED, 3) {
                    assert_ne!(
                        args[0], "remove-key",
                        "requested signature from removed key"
                    );
                    let raw = SigningKey::from_bytes(&[3; 32]).sign(&data);
                    [string(ED), string(&raw.to_bytes())].concat()
                } else {
                    assert_eq!(key, identity(ED));
                    challenges.push(data.clone());
                    let seed = match (challenges.len(), behavior) {
                        (1, Some(SigningBehavior::DenyFirst))
                        | (2, Some(SigningBehavior::Denied)) => {
                            stream.write_all(&string(&[5])).unwrap();
                            continue;
                        }
                        (2, Some(SigningBehavior::Different)) => 2,
                        _ => 1,
                    };
                    let raw = SigningKey::from_bytes(&[seed; 32]).sign(&data);
                    [string(ED), string(&raw.to_bytes())].concat()
                };
                let mut reply = vec![14];
                reply.extend(string(&signature));
                reply
            }
            other => panic!("unexpected agent request {other}"),
        };
        stream.write_all(&string(&response)).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    if matches!(behavior, Some(SigningBehavior::DenyFirst)) {
        assert_eq!(challenges.len(), 1);
    } else if behavior.is_some() {
        assert_eq!(challenges.len(), 2, "{output:?}");
        assert_eq!(challenges[0], challenges[1]);
    }
    assert_eq!(signed, counter.is_some(), "{output:?}");
    output
}

#[test]
fn list_keys_marks_only_ecdsa_and_preserves_fingerprints() {
    let ecdsa = base64::engine::general_purpose::STANDARD
        .decode("AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHYRidUFVYPSTvLPuS41cOpsNh0v9WZS1UClg32905/ZFzXEtdJFX4A7/MbsBzTQxu4Z8DzVcsnIv8SxrCHEKaE=")
        .unwrap();
    let keys = [ecdsa, identity(ED)];
    for args in [&["list-keys"][..], &["list-keys", "--md5"]] {
        let output = run_with_keys(args, &[], &keys, None);
        assert!(output.status.success(), "{output:?}");
        let [ecdsa, ed] = keys.each_ref().map(|key| {
            if args.contains(&"--md5") {
                md5::compute(key)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            } else {
                format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key)))
            }
        });
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{ecdsa} ECDSA-256 test [unsupported for encryption]\n{ed} ED25519 test\n")
        );
    }
}

#[test]
fn new_slots_skip_security_keys() {
    let fp = fingerprint(SK);
    let encrypted = run(&["encrypt"], b"test", true, None);
    assert!(encrypted.status.success(), "{encrypted:?}");
    let blob = TresorBlob::from_bytes(&encrypted.stdout).unwrap();
    assert_eq!(
        blob.slot_fingerprints(),
        vec![<[u8; 32]>::from(Sha256::digest(identity(ED)))]
    );
    for result in [
        run(&["encrypt"], b"test", false, None),
        run(&["encrypt", "-k", &fp], b"test", true, None),
        run(&["add-key", "-k", &fp], &encrypted.stdout, true, None),
    ] {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("SK-ED25519"),
            "{result:?}"
        );
    }
    let bulk = run(&["add-key", "--all"], &encrypted.stdout, true, None);
    assert_eq!(bulk.stdout, encrypted.stdout);
    for args in [&["list-keys"][..], &["list-keys", "--md5"]] {
        let listing = String::from_utf8(run(args, &[], true, None).stdout).unwrap();
        let mut lines = listing.lines();
        assert!(lines
            .next()
            .unwrap()
            .ends_with("SK-ED25519 test [unsupported for encryption]"));
        assert!(lines.next().unwrap().ends_with(" ED25519 test"));
    }
}

fn legacy_blob() -> Vec<u8> {
    let challenge = [2; 32];
    let master = [3; 32];
    let key = derive_key_from_signature(&sk_signature(&challenge, 0));
    let slot = Slot {
        fingerprint: Sha256::digest(identity(SK)).into(),
        challenge,
        nonce: [4; 12],
        encrypted_key: crypto::encrypt_master_key(&key, &[4; 12], &master)
            .unwrap()
            .try_into()
            .unwrap(),
    };
    TresorBlob {
        slots: vec![slot],
        data_nonce: [5; 12],
        ciphertext: crypto::encrypt(&master, &[5; 12], b"test").unwrap(),
    }
    .to_bytes()
    .unwrap()
}

#[test]
fn legacy_security_key_recovery_depends_on_counter() {
    let legacy = legacy_blob();
    assert_eq!(run(&["decrypt"], &legacy, false, Some(0)).stdout, b"test");
    let rotated = run(&["add-key", "-k", &fingerprint(ED)], &legacy, true, Some(0));
    assert!(rotated.status.success(), "{rotated:?}");
    assert_eq!(
        run(&["decrypt"], &rotated.stdout, true, None).stdout,
        b"test"
    );
    for args in [&["decrypt"][..], &["add-key", "--all"]] {
        let failed = run(args, &legacy, true, Some(1));
        assert!(!failed.status.success());
        assert!(failed.stdout.is_empty());
    }
}

#[test]
fn verify_new_slots_before_output() {
    let keys = [identity(SK), identity(ED)];
    let encrypt = |second| serve(&["encrypt"], b"test", &keys, None, Some(second));
    let stable = encrypt(SigningBehavior::Stable);
    assert!(stable.status.success(), "{stable:?}");
    assert_eq!(
        run(&["decrypt"], &stable.stdout, true, None).stdout,
        b"test"
    );

    let legacy = legacy_blob();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    std::fs::write(&path, &legacy).unwrap();
    for second in [SigningBehavior::Different, SigningBehavior::Denied] {
        for failed in [
            encrypt(second),
            serve(
                &[
                    "add-key",
                    "-i",
                    "-k",
                    &fingerprint(ED),
                    path.to_str().unwrap(),
                ],
                &[],
                &keys,
                Some(0),
                Some(second),
            ),
            serve(&["add-key", "--all"], &legacy, &keys, Some(0), Some(second)),
        ] {
            assert!(!failed.status.success(), "{failed:?}");
            assert!(failed.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&failed.stderr).contains("Slot verification failed"),
                "{failed:?}"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), legacy);
    }
}

#[test]
fn bulk_counts_only_verified_slots() {
    let keys = [identity(SK), identity(ED), identity_with_seed(ED, 3)];
    let output = serve(
        &["add-key", "--all"],
        &legacy_blob(),
        &keys,
        Some(0),
        Some(SigningBehavior::Different),
    );
    assert!(output.status.success(), "{output:?}");
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("Slot verification failed"));
    assert!(log.contains("Added 1 key(s)"));
    let blob = TresorBlob::from_bytes(&output.stdout).unwrap();
    assert_eq!(
        blob.slot_fingerprints(),
        [0, 2].map(|i| <[u8; 32]>::from(Sha256::digest(&keys[i])))
    );
    assert_eq!(
        run_with_keys(&["decrypt"], &output.stdout, &keys[2..], None).stdout,
        b"test"
    );
}

#[test]
fn remove_key_requires_decryption_with_a_remaining_key() {
    let keys = [identity_with_seed(ED, 3), identity(ED)];
    let removed = STANDARD_NO_PAD.encode(Sha256::digest(&keys[0]));
    let encrypted = run_with_keys(
        &["encrypt", "-k", &removed, "-k", &fingerprint(ED)],
        b"test",
        &keys,
        None,
    );
    assert!(encrypted.status.success(), "{encrypted:?}");
    let blob = TresorBlob::from_bytes(&encrypted.stdout).unwrap();
    assert_eq!(blob.slots.len(), 2);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret");
    let args = ["remove-key", "-i", "-k", &removed, path.to_str().unwrap()];
    let check_failure = |candidate: &TresorBlob, loaded: &[Vec<u8>], behavior| {
        let bytes = candidate.to_bytes().unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let output = serve(&args, b"", loaded, None, behavior);
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("no remaining slot"),
            "{output:?}"
        );
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    };
    check_failure(&blob, &keys[..1], None);
    check_failure(&blob, &keys, Some(SigningBehavior::DenyFirst));
    let mut bad_slot = blob.clone();
    *bad_slot.slots[1].encrypted_key.last_mut().unwrap() ^= 1;
    check_failure(&bad_slot, &keys, None);
    let mut bad_payload = blob.clone();
    bad_payload.ciphertext[0] ^= 1;
    check_failure(&bad_payload, &keys, None);

    std::fs::write(&path, encrypted.stdout).unwrap();
    let output = run_with_keys(&args, b"", &keys, None);
    assert!(output.status.success(), "{output:?}");
    let updated = std::fs::read(&path).unwrap();
    assert_eq!(TresorBlob::from_bytes(&updated).unwrap().slots.len(), 1);
    let decrypted = run_with_keys(&["decrypt"], &updated, &keys[1..], None);
    assert!(decrypted.status.success(), "{decrypted:?}");
    assert_eq!(decrypted.stdout, b"test");
}
