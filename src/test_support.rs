//! Loopback-only HTTP fixtures for CT transport and bootstrap tests.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct HttpFixture {
    pub url: url::Url,
    pub requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl HttpFixture {
    pub fn new(handler: impl Fn(&str) -> (u16, Vec<u8>) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let worker = std::thread::spawn(move || {
            for connection in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let mut connection = connection.unwrap();
                connection
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    if connection.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    request.push(byte[0]);
                    assert!(request.len() < 16384);
                }
                let request = String::from_utf8(request).unwrap();
                let Some(path) = request.split_whitespace().nth(1) else {
                    continue;
                };
                recorded.lock().unwrap().push(path.to_owned());
                let (status, body) = handler(path);
                let header = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = connection.write_all(header.as_bytes());
                let _ = connection.write_all(&body);
            }
        });
        Self {
            url: url::Url::parse(&format!("http://{address}/")).unwrap(),
            requests,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.url.port().unwrap()));
        self.worker.take().unwrap().join().unwrap();
    }
}

pub fn signing_key() -> (ring::signature::EcdsaKeyPair, Vec<u8>, crate::LogId) {
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use sha2::{Digest, Sha256};
    let random = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap();
    let mut spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    spki.extend_from_slice(key.public_key().as_ref());
    let id = crate::LogId::from_bytes(Sha256::digest(&spki).into());
    (key, spki, id)
}

pub fn sign_head(
    key: &ring::signature::EcdsaKeyPair,
    size: u64,
    root: &crate::merkle::Hash32,
) -> (u64, Vec<u8>) {
    let timestamp = 1_700_000_000_000_u64;
    let mut message = vec![0, 1];
    message.extend_from_slice(&timestamp.to_be_bytes());
    message.extend_from_slice(&size.to_be_bytes());
    message.extend_from_slice(root);
    let signature = key
        .sign(&ring::rand::SystemRandom::new(), &message)
        .unwrap();
    let mut signed = vec![4, 3];
    signed.extend_from_slice(&(signature.as_ref().len() as u16).to_be_bytes());
    signed.extend_from_slice(signature.as_ref());
    (timestamp, signed)
}
