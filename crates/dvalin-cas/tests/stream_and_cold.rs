//! Integration tests for chunked streaming CAS transfer (`stream.rs`) and cold tiering
//! (`cold.rs`: `MemoryColdStore`, `FsColdStore`, `S3ColdStore`, `TieredCas`) (`SIXDEV-307` / `M1-B2`).

use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use dvalin_cas::{
    CasError, ColdWritePolicy, DEFAULT_CHUNK_SIZE, FsColdStore, LocalCasConfig, LocalNvmeCas,
    MemoryColdStore, ObjectChunk, S3ColdStore, S3ColdStoreConfig, StreamReadMode,
    StreamingBlobReader, StreamingBlobWriter, TieredCas, TieredCasConfig, negotiate_missing,
};
use dvalin_core::{
    BlobId, CasStore, ColdStore, DvalinError, EntryKind, FileMode, ObjectId, Tree, TreeEntry,
};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type TestResult = Result<(), Box<dyn Error>>;
type HmacSha256 = Hmac<Sha256>;

fn sample_tree(seed: &[u8]) -> dvalin_core::Result<Tree> {
    let mut tree = Tree::new();
    let blob_id = BlobId::hash_bytes(seed);
    let size = u64::try_from(seed.len()).map_err(|err| DvalinError::Internal(err.to_string()))?;
    tree.insert(TreeEntry::new(
        "file.txt",
        EntryKind::Blob { id: blob_id, size },
        FileMode::Regular,
    )?)?;
    Ok(tree)
}

#[tokio::test]
async fn negotiate_missing_filters_existing_and_preserves_order() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    let present_blob = cas.put_blob(b"already-present").await?;
    let present_tree = cas.put_tree(&sample_tree(b"tree-present")?).await?;
    let missing_blob_a = BlobId::hash_bytes(b"missing-a");
    let missing_blob_b = BlobId::hash_bytes(b"missing-b");

    let requested = vec![
        ObjectId::Blob(present_blob),
        ObjectId::Blob(missing_blob_a),
        ObjectId::Tree(present_tree),
        ObjectId::Blob(missing_blob_a), // Duplicate missing must be deduplicated.
        ObjectId::Blob(missing_blob_b),
    ];

    let missing = negotiate_missing(&cas, &requested).await?;
    assert_eq!(
        missing,
        vec![
            ObjectId::Blob(missing_blob_a),
            ObjectId::Blob(missing_blob_b),
        ]
    );
    assert_eq!(negotiate_missing(&cas, &[]).await?, Vec::new());
    Ok(())
}

#[tokio::test]
async fn streaming_writer_and_reader_multi_chunk_round_trip() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    // Test non-multiple (> 3x DEFAULT_CHUNK_SIZE), exact chunk multiple, and empty blob.
    let mut large = Vec::with_capacity(DEFAULT_CHUNK_SIZE * 3 + 123);
    for idx in 0..(DEFAULT_CHUNK_SIZE * 3 + 123) {
        large.push(u8::try_from(idx % 251)?);
    }
    let exact_multiple = vec![0x42u8; DEFAULT_CHUNK_SIZE * 2];

    for payload in [large, exact_multiple, Vec::new()] {
        let expected_id = BlobId::hash_bytes(&payload);
        let mut writer = StreamingBlobWriter::new(cas.clone(), expected_id)?;
        assert_eq!(writer.expected_id(), expected_id);

        if payload.is_empty() {
            writer.write_chunk(&ObjectChunk {
                id: ObjectId::Blob(expected_id),
                chunk_index: 0,
                is_last: true,
                data: Vec::new(),
            })?;
        } else {
            let chunk_size = 16 * 1024;
            let total_chunks = payload.chunks(chunk_size).len();
            for (idx, slice) in payload.chunks(chunk_size).enumerate() {
                let chunk_index = u32::try_from(idx)?;
                writer.write_chunk(&ObjectChunk {
                    id: ObjectId::Blob(expected_id),
                    chunk_index,
                    is_last: idx + 1 == total_chunks,
                    data: slice.to_vec(),
                })?;
            }
        }

        assert_eq!(writer.bytes_written(), u64::try_from(payload.len())?);
        let written_id = writer.finish().await?;
        assert_eq!(written_id, expected_id);
        assert_eq!(cas.get_blob(&expected_id).await?, payload);

        // Stream back decompressed chunks with custom chunk size.
        let mut reader = StreamingBlobReader::open(
            &cas,
            ObjectId::Blob(expected_id),
            StreamReadMode::Decompressed,
            19_000,
        )?;
        assert_eq!(reader.id(), ObjectId::Blob(expected_id));
        assert_eq!(reader.mode(), StreamReadMode::Decompressed);
        assert_eq!(reader.chunk_size(), 19_000);

        let mut reassembled = Vec::new();
        let mut expected_idx = 0u32;
        let mut saw_last = false;
        while let Some(chunk) = reader.next_chunk()? {
            assert_eq!(chunk.id, ObjectId::Blob(expected_id));
            assert_eq!(chunk.chunk_index, expected_idx);
            assert!(!saw_last, "unexpected chunk after is_last");
            saw_last = chunk.is_last;
            reassembled.extend_from_slice(&chunk.data);
            expected_idx += 1;
        }
        assert!(saw_last);
        assert_eq!(reassembled, payload);
        assert!(reader.next_chunk()?.is_none());

        // Stream back raw compressed chunks using DEFAULT_CHUNK_SIZE.
        let mut raw_reader = StreamingBlobReader::open_default(
            &cas,
            ObjectId::Blob(expected_id),
            StreamReadMode::RawCompressed,
        )?;
        let mut raw_compressed = Vec::new();
        let mut saw_raw_last = false;
        while let Some(chunk) = raw_reader.next_chunk()? {
            saw_raw_last = chunk.is_last;
            raw_compressed.extend_from_slice(&chunk.data);
        }
        assert!(saw_raw_last);
        assert_eq!(zstd::decode_all(&raw_compressed[..])?, payload);
    }

    // Also test raw unframed write_bytes API.
    let unframed = b"unframed-streaming-payload".repeat(128);
    let unframed_id = BlobId::hash_bytes(&unframed);
    let mut raw_writer = StreamingBlobWriter::new(cas.clone(), unframed_id)?;
    raw_writer.write_bytes(&unframed[..500])?;
    raw_writer.write_bytes(&unframed[500..])?;
    assert_eq!(raw_writer.finish().await?, unframed_id);
    assert_eq!(cas.get_blob(&unframed_id).await?, unframed);
    Ok(())
}

#[tokio::test]
async fn streaming_rejects_tampered_short_and_malformed_streams() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cas = LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?;

    let authentic = b"authentic-streaming-data-0123456789".repeat(64);
    let expected_id = BlobId::hash_bytes(&authentic);

    // 1. Tampered chunk content -> CasError::HashMismatch, nothing persisted or left in tmp/.
    let mut tampered_writer = StreamingBlobWriter::new(cas.clone(), expected_id)?;
    tampered_writer.write_chunk(&ObjectChunk {
        id: ObjectId::Blob(expected_id),
        chunk_index: 0,
        is_last: true,
        data: b"tampered-bytes".to_vec(),
    })?;
    let tampered_err = tampered_writer
        .finish()
        .await
        .err()
        .ok_or("expected HashMismatch for tampered chunk")?;
    assert!(matches!(tampered_err, CasError::HashMismatch { .. }));
    assert!(!cas.has_blob(&expected_id).await?);

    // 2. Short stream (missing remaining bytes) -> CasError::HashMismatch.
    let mut short_writer = StreamingBlobWriter::new(cas.clone(), expected_id)?;
    short_writer.write_chunk(&ObjectChunk {
        id: ObjectId::Blob(expected_id),
        chunk_index: 0,
        is_last: true,
        data: authentic[..100].to_vec(),
    })?;
    let short_err = short_writer
        .finish()
        .await
        .err()
        .ok_or("expected HashMismatch for short stream")?;
    assert!(matches!(short_err, CasError::HashMismatch { .. }));
    assert!(!cas.has_blob(&expected_id).await?);

    // 3. Out-of-order chunk index & wrong object id -> CasError::InvalidStream.
    let mut bad_writer = StreamingBlobWriter::new(cas.clone(), expected_id)?;
    let order_err = bad_writer
        .write_chunk(&ObjectChunk {
            id: ObjectId::Blob(expected_id),
            chunk_index: 1,
            is_last: false,
            data: vec![1, 2, 3],
        })
        .err()
        .ok_or("expected InvalidStream for out-of-order chunk")?;
    assert!(matches!(order_err, CasError::InvalidStream(_)));
    drop(bad_writer);

    // 4. Framed stream ending without is_last = true -> InvalidStream when empty-blob edge case.
    let empty_id = BlobId::hash_bytes(b"");
    let mut unclosed_writer = StreamingBlobWriter::new(cas.clone(), empty_id)?;
    unclosed_writer.write_chunk(&ObjectChunk {
        id: ObjectId::Blob(empty_id),
        chunk_index: 0,
        is_last: false,
        data: Vec::new(),
    })?;
    let unclosed_err = unclosed_writer
        .finish()
        .await
        .err()
        .ok_or("expected InvalidStream when missing is_last = true")?;
    assert!(matches!(unclosed_err, CasError::InvalidStream(_)));

    // 5. StreamingBlobReader detects bit-flip corruption on disk.
    let valid_id = cas.put_blob(&authentic).await?;
    let disk_path = cas.shard_path(&ObjectId::Blob(valid_id));
    let mut file = OpenOptions::new().read(true).write(true).open(&disk_path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len / 2))?;
    let mut b = [0u8; 1];
    file.read_exact(&mut b)?;
    b[0] ^= 0xFF;
    file.seek(SeekFrom::Start(len / 2))?;
    file.write_all(&b)?;
    file.sync_all()?;
    drop(file);

    let mut reader = StreamingBlobReader::open(
        &cas,
        ObjectId::Blob(valid_id),
        StreamReadMode::Decompressed,
        256,
    )?;
    let mut got_err = None;
    loop {
        match reader.next_chunk() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                got_err = Some(err);
                break;
            }
        }
    }
    let read_err = got_err.ok_or("expected HashMismatch from corrupted streaming read")?;
    assert!(matches!(read_err, CasError::HashMismatch { .. }));

    // Staging tmp/ directory must be completely clean.
    assert_eq!(fs::read_dir(cas.tmp_dir())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn tiered_cas_write_through_and_read_through_memory_and_fs() -> TestResult {
    let fs_cold_dir = tempfile::tempdir()?;
    let backends: Vec<Arc<dyn ColdStore>> = vec![
        Arc::new(MemoryColdStore::new()),
        Arc::new(FsColdStore::new(fs_cold_dir.path())?),
    ];

    for cold in backends {
        let nvme_a = tempfile::tempdir()?;
        let nvme_b = tempfile::tempdir()?;

        let local_a = LocalNvmeCas::new(LocalCasConfig::new(nvme_a.path()))?;
        let tiered_a = TieredCas::new(
            local_a,
            Arc::clone(&cold),
            TieredCasConfig::new(ColdWritePolicy::WriteThrough),
        );

        let blob_data = b"tiered-cas-blob-payload".repeat(64);
        let blob_id = tiered_a.put_blob(&blob_data).await?;
        let tree = sample_tree(&blob_data)?;
        let tree_id = tiered_a.put_tree(&tree).await?;

        assert!(cold.head_object(&ObjectId::Blob(blob_id)).await?);
        assert!(cold.head_object(&ObjectId::Tree(tree_id)).await?);

        // Fresh NVMe node B starts cold (miss on local NVMe, read-through from ColdStore).
        let local_b = LocalNvmeCas::new(LocalCasConfig::new(nvme_b.path()))?;
        let tiered_b = TieredCas::new(
            local_b.clone(),
            Arc::clone(&cold),
            TieredCasConfig::new(ColdWritePolicy::WriteThrough),
        );
        assert!(!local_b.has_blob(&blob_id).await?);
        assert!(tiered_b.has_blob(&blob_id).await?);

        let missing_id = BlobId::hash_bytes(b"absent-everywhere");
        let presence = tiered_b
            .has_many(&[
                ObjectId::Blob(blob_id),
                ObjectId::Blob(missing_id),
                ObjectId::Tree(tree_id),
            ])
            .await?;
        assert_eq!(presence, vec![true, false, true]);

        // Read-through fetches from cold, verifies, populates local NVMe B, and returns payload.
        assert_eq!(tiered_b.get_blob(&blob_id).await?, blob_data);
        assert_eq!(tiered_b.get_tree(&tree_id).await?, tree);
        assert!(local_b.has_blob(&blob_id).await?);
        assert!(local_b.has_object(&ObjectId::Tree(tree_id)).await?);
    }

    Ok(())
}

#[tokio::test]
async fn tiered_cas_async_write_back_and_corrupt_cold_rejection() -> TestResult {
    let nvme_dir = tempfile::tempdir()?;
    let cold_dir = tempfile::tempdir()?;
    let local = LocalNvmeCas::new(LocalCasConfig::new(nvme_dir.path()))?;
    let cold: Arc<dyn ColdStore> = Arc::new(FsColdStore::new(cold_dir.path())?);
    let tiered = TieredCas::new(
        local.clone(),
        Arc::clone(&cold),
        TieredCasConfig::new(ColdWritePolicy::AsyncWriteBack),
    );

    let data_a = b"async-write-back-alpha".repeat(32);
    let data_b = b"async-write-back-beta".repeat(32);
    let id_a = tiered.put_blob(&data_a).await?;
    let id_b = tiered.put_blob(&data_b).await?;
    let tree = sample_tree(&data_a)?;
    let tree_id = tiered.put_tree(&tree).await?;

    // Local NVMe already has them immediately.
    assert!(local.has_blob(&id_a).await?);
    assert!(local.has_blob(&id_b).await?);

    // Flushing offloads guarantees cold tier has received all async uploads.
    tiered.flush_offloads().await?;
    assert!(cold.head_object(&ObjectId::Blob(id_a)).await?);
    assert!(cold.head_object(&ObjectId::Blob(id_b)).await?);
    assert!(cold.head_object(&ObjectId::Tree(tree_id)).await?);

    // Corrupted cold-tier rejection test against MemoryColdStore.
    let corrupt_nvme_dir = tempfile::tempdir()?;
    let corrupt_local = LocalNvmeCas::new(LocalCasConfig::new(corrupt_nvme_dir.path()))?;
    let mem_cold = Arc::new(MemoryColdStore::new());
    let corrupt_tiered = TieredCas::new(
        corrupt_local.clone(),
        mem_cold.clone(),
        TieredCasConfig::default(),
    );

    let expected_blob = BlobId::hash_bytes(b"real-cold-blob");
    let wrong_zst = zstd::encode_all(&b"evil-cold-replacement"[..], 3)?;
    mem_cold
        .put_object(&ObjectId::Blob(expected_blob), &wrong_zst)
        .await?;

    let err = corrupt_tiered
        .get_blob(&expected_blob)
        .await
        .err()
        .ok_or("expected HashMismatch for tampered cold blob")?;
    assert!(matches!(err, DvalinError::HashMismatch { .. }));
    assert!(!corrupt_local.has_blob(&expected_blob).await?);
    assert!(
        !corrupt_local
            .shard_path(&ObjectId::Blob(expected_blob))
            .exists()
    );

    // Also test garbage (non-zstd) cold tree payload.
    let expected_tree = sample_tree(b"real-cold-tree")?.compute_id()?;
    mem_cold
        .put_object(&ObjectId::Tree(expected_tree), b"not-valid-zstd")
        .await?;
    let tree_err = corrupt_tiered
        .get_tree(&expected_tree)
        .await
        .err()
        .ok_or("expected HashMismatch for corrupt cold tree")?;
    assert!(matches!(tree_err, DvalinError::HashMismatch { .. }));
    assert!(
        !corrupt_local
            .shard_path(&ObjectId::Tree(expected_tree))
            .exists()
    );

    Ok(())
}

#[test]
fn s3_sigv4_authorization_header_format_and_determinism() -> TestResult {
    let path_store = S3ColdStore::new(S3ColdStoreConfig {
        endpoint: "http://127.0.0.1:9000".to_owned(),
        region: "us-east-1".to_owned(),
        bucket: "dvalin-cas".to_owned(),
        prefix: "/repo-a/".to_owned(),
        access_key: "TESTACCESSKEY".to_owned(),
        secret_key: "TESTSECRETKEY".to_owned(),
        force_path_style: true,
    })?;

    let id = ObjectId::Blob(BlobId::hash_bytes(b"sigv4-object"));
    let ts = UNIX_EPOCH + Duration::from_mins(24_015_636); // 2015-08-30T12:36:00Z
    let (url_a, hdrs_a) = path_store.sign_request_at(&Method::GET, &id, b"", ts)?;
    let (url_b, hdrs_b) = path_store.sign_request_at(&Method::GET, &id, b"", ts)?;

    assert_eq!(url_a, url_b);
    assert_eq!(hdrs_a, hdrs_b);
    assert_eq!(hdrs_a.host, "127.0.0.1:9000");
    assert_eq!(hdrs_a.amz_date, "20150830T123600Z");
    assert_eq!(
        hdrs_a.payload_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(url_a.path().starts_with("/dvalin-cas/repo-a/blobs/"));

    let expected_prefix = "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20150830/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=";
    assert!(
        hdrs_a.authorization.starts_with(expected_prefix),
        "unexpected auth header: {}",
        hdrs_a.authorization
    );
    let sig_hex = &hdrs_a.authorization[expected_prefix.len()..];
    assert_eq!(sig_hex.len(), 64);
    assert!(sig_hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

    // Virtual-hosted style should prepend `<bucket>.` to hostname.
    let vhost_store = S3ColdStore::new(S3ColdStoreConfig {
        endpoint: "https://s3.us-east-1.amazonaws.com".to_owned(),
        region: "us-east-1".to_owned(),
        bucket: "dvalin-cas".to_owned(),
        prefix: String::new(),
        access_key: "TESTACCESSKEY".to_owned(),
        secret_key: "TESTSECRETKEY".to_owned(),
        force_path_style: false,
    })?;
    let (vhost_url, vhost_hdrs) = vhost_store.sign_request_at(&Method::HEAD, &id, b"", ts)?;
    assert_eq!(vhost_hdrs.host, "dvalin-cas.s3.us-east-1.amazonaws.com");
    assert_eq!(
        vhost_url.host_str(),
        Some("dvalin-cas.s3.us-east-1.amazonaws.com")
    );
    assert!(vhost_url.path().starts_with("/blobs/"));
    Ok(())
}

fn verify_sigv4_signature(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    secret_key: &str,
    region: &str,
) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(amz_date) = headers.get("x-amz-date") else {
        return false;
    };
    let Some(content_sha) = headers.get("x-amz-content-sha256") else {
        return false;
    };
    let Some(host) = headers.get("host") else {
        return false;
    };

    let expected_body_sha = hex::encode(Sha256::digest(body));
    if content_sha != &expected_body_sha {
        return false;
    }

    let Some(sig_part) = auth.split("Signature=").nth(1) else {
        return false;
    };
    let date_stamp = &amz_date[..8];

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{content_sha}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{content_sha}");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let Ok(mut m1) = HmacSha256::new_from_slice(k_secret.as_bytes()) else {
        return false;
    };
    m1.update(date_stamp.as_bytes());
    let k_date = m1.finalize().into_bytes();

    let Ok(mut m2) = HmacSha256::new_from_slice(&k_date) else {
        return false;
    };
    m2.update(region.as_bytes());
    let k_region = m2.finalize().into_bytes();

    let Ok(mut m3) = HmacSha256::new_from_slice(&k_region) else {
        return false;
    };
    m3.update(b"s3");
    let k_service = m3.finalize().into_bytes();

    let Ok(mut m4) = HmacSha256::new_from_slice(&k_service) else {
        return false;
    };
    m4.update(b"aws4_request");
    let k_signing = m4.finalize().into_bytes();

    let Ok(mut m5) = HmacSha256::new_from_slice(&k_signing) else {
        return false;
    };
    m5.update(string_to_sign.as_bytes());
    let expected_sig = hex::encode(m5.finalize().into_bytes());

    sig_part == expected_sig
}

struct MockHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_mock_http_request(
    stream: &mut tokio::net::TcpStream,
    buffer: &mut Vec<u8>,
) -> Option<MockHttpRequest> {
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut chunk = [0u8; 2048];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };

    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?;
    let mut req_parts = request_line.split_whitespace();
    let (method, path, _version) = (
        req_parts.next()?.to_owned(),
        req_parts.next()?.to_owned(),
        req_parts.next()?,
    );

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    while buffer.len() < header_end + content_len {
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }

    let body = buffer[header_end..header_end + content_len].to_vec();
    buffer.drain(..header_end + content_len);
    Some(MockHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_mock_http_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    content_len: usize,
    body: &[u8],
) -> bool {
    let head = format!("{status_line}\r\nContent-Length: {content_len}\r\n\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return false;
    }
    if !body.is_empty() && stream.write_all(body).await.is_err() {
        return false;
    }
    stream.flush().await.is_ok()
}

async fn handle_mock_s3_connection(
    mut stream: tokio::net::TcpStream,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    secret_key: String,
    region: String,
) {
    let mut buffer = Vec::with_capacity(4096);
    while let Some(req) = read_mock_http_request(&mut stream, &mut buffer).await {
        if !verify_sigv4_signature(
            &req.method,
            &req.path,
            &req.headers,
            &req.body,
            &secret_key,
            &region,
        ) {
            if !write_mock_http_response(&mut stream, "HTTP/1.1 403 Forbidden", 9, b"Forbidden")
                .await
            {
                return;
            }
            continue;
        }

        let mut map = objects.lock().await;
        let (status_line, content_len, resp_body): (&str, usize, Vec<u8>) =
            match req.method.as_str() {
                "PUT" => {
                    map.insert(req.path, req.body);
                    ("HTTP/1.1 200 OK", 0, Vec::new())
                }
                "HEAD" => match map.get(&req.path) {
                    Some(existing) => ("HTTP/1.1 200 OK", existing.len(), Vec::new()),
                    None => ("HTTP/1.1 404 Not Found", 0, Vec::new()),
                },
                "GET" => match map.get(&req.path) {
                    Some(existing) => ("HTTP/1.1 200 OK", existing.len(), existing.clone()),
                    None => ("HTTP/1.1 404 Not Found", 0, Vec::new()),
                },
                "DELETE" => {
                    map.remove(&req.path);
                    ("HTTP/1.1 204 No Content", 0, Vec::new())
                }
                _ => ("HTTP/1.1 405 Method Not Allowed", 0, Vec::new()),
            };
        drop(map);

        if !write_mock_http_response(&mut stream, status_line, content_len, &resp_body).await {
            return;
        }
    }
}

#[tokio::test]
async fn s3_cold_store_local_mock_server_round_trip() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let secret_key = "mock-s3-secret-key".to_owned();
    let region = "us-east-1".to_owned();

    let server_objects = Arc::clone(&objects);
    let server_secret = secret_key.clone();
    let server_region = region.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let objs = Arc::clone(&server_objects);
            let sec = server_secret.clone();
            let reg = server_region.clone();
            tokio::spawn(async move {
                handle_mock_s3_connection(stream, objs, sec, reg).await;
            });
        }
    });

    let s3 = Arc::new(S3ColdStore::new(S3ColdStoreConfig {
        endpoint: format!("http://{addr}"),
        region,
        bucket: "dvalin-test-bucket".to_owned(),
        prefix: "cas/v1".to_owned(),
        access_key: "mock-s3-access-key".to_owned(),
        secret_key,
        force_path_style: true,
    })?);

    let payload = b"compressed-s3-round-trip-payload".repeat(32);
    let compressed = zstd::encode_all(&payload[..], 3)?;
    let obj_id = ObjectId::Blob(BlobId::hash_bytes(&payload));

    assert!(!s3.head_object(&obj_id).await?);
    let missing_err = s3
        .get_object(&obj_id)
        .await
        .err()
        .ok_or("expected NotFound before PUT")?;
    assert!(matches!(missing_err, DvalinError::NotFound { .. }));

    s3.put_object(&obj_id, &compressed).await?;
    assert!(s3.head_object(&obj_id).await?);
    assert_eq!(s3.get_object(&obj_id).await?, compressed);

    s3.delete_object(&obj_id).await?;
    assert!(!s3.head_object(&obj_id).await?);
    // Deleting absent key is idempotent.
    s3.delete_object(&obj_id).await?;

    // End-to-end TieredCas write-through + read-through via S3ColdStore mock server!
    let nvme_write = tempfile::tempdir()?;
    let nvme_read = tempfile::tempdir()?;
    let writer_cas = TieredCas::new(
        LocalNvmeCas::new(LocalCasConfig::new(nvme_write.path()))?,
        Arc::clone(&s3) as Arc<dyn ColdStore>,
        TieredCasConfig::new(ColdWritePolicy::WriteThrough),
    );
    let reader_cas = TieredCas::new(
        LocalNvmeCas::new(LocalCasConfig::new(nvme_read.path()))?,
        Arc::clone(&s3) as Arc<dyn ColdStore>,
        TieredCasConfig::new(ColdWritePolicy::WriteThrough),
    );

    let blob_id = writer_cas.put_blob(&payload).await?;
    assert_eq!(reader_cas.get_blob(&blob_id).await?, payload);
    assert!(reader_cas.local().has_blob(&blob_id).await?);

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn tiered_cas_batch_puts_propagate_to_cold_store() -> TestResult {
    for policy in [
        ColdWritePolicy::WriteThrough,
        ColdWritePolicy::AsyncWriteBack,
    ] {
        let dir = tempfile::tempdir()?;
        let cold = Arc::new(MemoryColdStore::new());
        let cas = TieredCas::new(
            LocalNvmeCas::new(LocalCasConfig::new(dir.path()))?,
            Arc::clone(&cold) as Arc<dyn ColdStore>,
            TieredCasConfig::new(policy),
        );

        let b1 = b"tiered-batch-blob-1".to_vec();
        let b2 = b"tiered-batch-blob-2".to_vec();
        let blob_ids = cas.put_blobs_batch(&[b1.clone(), b2.clone(), b1]).await?;
        assert_eq!(blob_ids.len(), 3);
        assert_eq!(blob_ids[0], blob_ids[2]);

        let t1 = sample_tree(b"tiered-batch-tree-1")?;
        let t2 = sample_tree(b"tiered-batch-tree-2")?;
        let tree_ids = cas.put_trees_batch(&[t1.clone(), t2.clone(), t1]).await?;
        assert_eq!(tree_ids.len(), 3);
        assert_eq!(tree_ids[0], tree_ids[2]);

        if policy == ColdWritePolicy::AsyncWriteBack {
            cas.flush_offloads().await?;
        }

        assert!(cold.head_object(&ObjectId::Blob(blob_ids[0])).await?);
        assert!(cold.head_object(&ObjectId::Blob(blob_ids[1])).await?);
        assert!(cold.head_object(&ObjectId::Tree(tree_ids[0])).await?);
        assert!(cold.head_object(&ObjectId::Tree(tree_ids[1])).await?);
    }
    Ok(())
}
