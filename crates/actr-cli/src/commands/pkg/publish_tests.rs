use super::*;
use actr_pack::ActorPackageManifest;
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;

struct PipeWriter(SyncSender<Vec<u8>>);
struct PipeReader {
    receiver: Receiver<Vec<u8>>,
    bytes: Vec<u8>,
    offset: usize,
}

fn pipe() -> (PipeWriter, PipeReader) {
    let (writer, receiver) = sync_channel(4);
    (
        PipeWriter(writer),
        PipeReader {
            receiver,
            bytes: Vec::new(),
            offset: 0,
        },
    )
}

impl Write for PipeWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .send(bytes.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.offset == self.bytes.len() {
            self.bytes = match self.receiver.recv() {
                Ok(bytes) => bytes,
                Err(_) => return Ok(0),
            };
            self.offset = 0;
        }
        let n = output.len().min(self.bytes.len() - self.offset);
        output[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

fn fixture(folder: &std::path::Path, key: &SigningKey, version: &str, layer: &[u8]) -> File {
    let bin = folder.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let mut tar = tar::Builder::new(File::create(bin.join("echo.oci.tar")).unwrap());
    let mut blob = |media_type: &str, bytes: &[u8]| {
        let hash = hex::encode(Sha256::digest(bytes));
        append(&mut tar, &format!("blobs/sha256/{hash}"), bytes);
        json!({"mediaType": media_type, "digest": format!("sha256:{hash}"), "size": bytes.len()})
    };
    let layer_descriptor = blob("application/vnd.oci.image.layer.v1.tar", layer);
    let config = blob("application/vnd.oci.image.config.v1+json", &serde_json::to_vec(&json!({
        "architecture": "amd64", "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [format!("sha256:{}", hex::encode(Sha256::digest(layer)))]}
    })).unwrap());
    let image = blob(
        "application/vnd.oci.image.manifest.v1+json",
        &serde_json::to_vec(&json!({
            "schemaVersion": 2, "config": config, "layers": [layer_descriptor]
        }))
        .unwrap(),
    );
    append(
        &mut tar,
        "index.json",
        &serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [&image]})).unwrap(),
    );
    append(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
    tar.finish().unwrap();
    drop(tar);
    let manifest = ActorPackageManifest::from_toml(&format!(
        r#"
format = "actr-package/2"
[actor]
publisher = "example.com"
name = "OciEcho"
version = "{version}"
[workload]
profile = "actr.oci/1"
entry = "bin/echo.oci.tar"
[workload.oci]
digest = "{}"
platform = "linux/amd64"
ipc = "actr.oci-ipc/1"
args = ["/app/echo"]
[host]
profile = "actr.oci-host/1"
api = "1.0.0"
[signature]
algorithm = "ed25519"
key-id = "placeholder"
[[files]]
path = "bin/echo.oci.tar"
role = "workload"
media-type = "application/x-tar"
size = 0
sha256 = "{}"
"#,
        image["digest"].as_str().unwrap(),
        "0".repeat(64)
    ))
    .unwrap();
    let output = File::options()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(folder.join(format!("{version}.actr")))
        .unwrap();
    actr_pack::oci::pack_oci_package(manifest, folder, key, output, OciLimits::default()).unwrap()
}

fn append(tar: &mut tar::Builder<File>, name: &str, bytes: &[u8]) {
    let mut header = tar::Header::new_ustar();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    tar.append_data(&mut header, name, bytes).unwrap();
}

fn request(file: &mut File, store: &std::path::Path, key: &SigningKey) -> Request {
    Request {
        version: 1,
        store: store.to_str().unwrap().to_owned(),
        public_key: key.verifying_key().to_bytes(),
        index: index_package(file).unwrap(),
    }
}

fn transfer(
    file: &mut File,
    request: &Request,
) -> (Result<Receipt>, std::result::Result<(), String>) {
    let (mut client_write, server_read) = pipe();
    let (mut server_write, client_read) = pipe();
    let worker = thread::spawn(move || {
        receive(&mut BufReader::new(server_read), &mut server_write)
            .map_err(|error| format!("{error:#}"))
    });
    let result = send(
        file,
        request,
        &mut BufReader::new(client_read),
        &mut client_write,
    );
    drop(client_write);
    let server = worker.join().unwrap();
    (result, server)
}

#[test]
fn publishing_new_versions_reuses_unchanged_oci_layers() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let key = SigningKey::from_bytes(&[7; 32]);
    let layer = vec![23_u8; 128 * 1024];
    let mut first = fixture(dir.path(), &key, "1.0.0", &layer);
    let first_request = request(&mut first, &store, &key);
    let (result, server) = transfer(&mut first, &first_request);
    server.unwrap();
    let first_receipt = result.unwrap();
    assert!(first_receipt.transferred_bytes >= layer.len() as u64);
    assert_eq!(
        Store::new(&store)
            .index(&first_request.index.archive_sha256)
            .unwrap(),
        first_request.index
    );

    let mut second = fixture(dir.path(), &key, "1.0.1", &layer);
    let second_request = request(&mut second, &store, &key);
    let (result, server) = transfer(&mut second, &second_request);
    server.unwrap();
    let receipt = result.unwrap();
    assert_ne!(first_receipt.sha256, receipt.sha256);
    assert!(receipt.transferred_bytes <= second_request.index.archive_size - layer.len() as u64);
    let mut assembled = Vec::new();
    Store::new(&store)
        .assemble(&second_request.index, &mut assembled)
        .unwrap();
    second.rewind().unwrap();
    let mut original = Vec::new();
    second.read_to_end(&mut original).unwrap();
    assert_eq!(assembled, original);
}

#[test]
fn incorrect_signing_key_does_not_publish_an_index() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let correct = SigningKey::from_bytes(&[7; 32]);
    let wrong = SigningKey::from_bytes(&[9; 32]);
    let mut file = fixture(dir.path(), &correct, "1.0.0", &vec![23; 128 * 1024]);
    let request = request(&mut file, &store, &wrong);
    let (client, server) = transfer(&mut file, &request);
    assert!(client.is_err());
    assert!(server.is_err());
    assert!(
        Store::new(store)
            .index(&request.index.archive_sha256)
            .is_err()
    );
}

#[test]
fn interrupted_upload_keeps_only_verified_segments_and_can_resume() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut file = fixture(dir.path(), &key, "1.0.0", &vec![23; 128 * 1024]);
    let request = request(&mut file, &store, &key);
    let (mut client_write, server_read) = pipe();
    let (mut server_write, client_read) = pipe();
    let worker = thread::spawn(move || {
        receive(&mut BufReader::new(server_read), &mut server_write).is_err()
    });
    let mut client_read = BufReader::new(client_read);
    write_message(&mut client_write, &request, MAX_REQUEST_BYTES).unwrap();
    let needed: Needed = read_message(&mut client_read, MAX_REPLY_BYTES).unwrap();
    assert!(needed.segments.len() >= 2);
    let first = &request.index.segments[needed.segments[0]];
    file.seek(SeekFrom::Start(first.offset)).unwrap();
    io::copy(&mut (&mut file).take(first.length), &mut client_write).unwrap();
    let second = &request.index.segments[needed.segments[1]];
    file.seek(SeekFrom::Start(second.offset)).unwrap();
    io::copy(&mut (&mut file).take(second.length / 2), &mut client_write).unwrap();
    drop(client_write);
    drop(client_read);
    assert!(worker.join().unwrap());
    assert!(
        Store::new(&store)
            .index(&request.index.archive_sha256)
            .is_err()
    );
    assert!(Store::new(&store).open_blob(first).is_ok());
    let (client, server) = transfer(&mut file, &request);
    server.unwrap();
    assert!(client.unwrap().transferred_bytes < request.index.archive_size);
}

#[test]
fn destination_requires_ssh_and_keeps_paths_out_of_the_remote_command() {
    let target = Target::parse("ssh://operator@example.com:2222/srv/actr%20packages").unwrap();
    assert_eq!(target.user.as_deref(), Some("operator"));
    assert_eq!(target.host, "example.com");
    assert_eq!(target.port, Some(2222));
    assert_eq!(target.store, "/srv/actr packages");
    assert!(Target::parse("https://example.com/store").is_err());
    assert!(Target::parse("ssh://operator:password@example.com/store").is_err());
    assert!(Target::parse("ssh://example.com/store?x=1").is_err());
    assert!(Target::parse("ssh://example.com/").is_err());
}
