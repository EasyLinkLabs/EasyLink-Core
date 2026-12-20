use easylink_core::{preview_files, preview_peer, PreviewError};
use localsend::model::transfer::FileContent;
use localsend::serde_json::json;
use tokio_stream::StreamExt;

fn announcement() -> localsend::serde_json::Value {
    json!({
        "version":"2.2", "alias":"我的手机", "deviceType":"mobile",
        "protocol":"https", "fingerprint":"test-peer", "port":53318, "announce":true
    })
}

#[test]
fn advertised_port_keeps_udp_source_and_ipv6_scope() {
    let peer = preview_peer(
        announcement().to_string().as_bytes(),
        "[fe80::1%3]:53317".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(peer.alias, "我的手机");
    assert!(peer.mobile);
    assert_eq!(peer.endpoint, "[fe80::1%3]:53318".parse().unwrap());
}

#[test]
fn rejects_plaintext_other_versions_and_malformed_devices() {
    for (field, value) in [
        ("version", json!("3.0")),
        ("version", json!("2.x")),
        ("protocol", json!("http")),
        ("port", json!(0)),
        ("alias", json!("\u{1b}[32m")),
        ("fingerprint", json!("")),
    ] {
        let mut data = announcement();
        data[field] = value;
        assert!(preview_peer(
            data.to_string().as_bytes(),
            "127.0.0.1:5555".parse().unwrap()
        )
        .is_err());
    }
}

fn file(id: &str, name: &str, size: u64) -> localsend::serde_json::Value {
    json!({"id":id, "fileName":name, "size":size, "fileType":"application/octet-stream"})
}

#[test]
fn supports_empty_files_and_distinguishes_equal_names() {
    let data = json!({
        "a":file("a", "我的📷e\u{301}.jpg", 0),
        "b":file("b", "我的📷é.jpg", 1234)
    })
    .to_string();
    let preview = preview_files(data.as_bytes(), 1234).unwrap();
    assert_eq!(preview.total_bytes, 1234);
    assert_eq!(preview.files.len(), 2);
    assert_eq!(preview.files[0].name, "我的📷é.jpg");
    assert_eq!(preview.files[0].name, preview.files[1].name);
    assert_ne!(preview.files[0].id, preview.files[1].id);
}

#[test]
fn rejects_paths_reserved_names_and_mismatched_ids() {
    for name in ["..", ".", "a/b", r"a\b", "CON.txt", "A:abc", "a\0b", ""] {
        let data = json!({"a":file("a",name,0)}).to_string();
        assert_eq!(
            preview_files(data.as_bytes(), 0),
            Err(PreviewError::InvalidName)
        );
    }
    let mismatch = json!({"a":file("b","a.txt",1)}).to_string();
    assert_eq!(
        preview_files(mismatch.as_bytes(), 1),
        Err(PreviewError::InvalidData)
    );
    assert_eq!(preview_files(b"{}", 1), Err(PreviewError::InvalidData));
}

#[test]
fn checks_total_size_and_available_space() {
    let offer = |size| json!({"a":file("a","a", size), "b":file("b","b",1)}).to_string();
    assert_eq!(
        preview_files(offer(5).as_bytes(), 5),
        Err(PreviewError::InsufficientSpace {
            required: 6,
            available: 5
        })
    );
    assert_eq!(
        preview_files(offer(u64::MAX).as_bytes(), u64::MAX),
        Err(PreviewError::SizeOverflow)
    );
}

#[tokio::test]
async fn upstream_reads_real_file_and_reports_missing_source() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut stream = FileContent::Path(root.join("Cargo.toml")).into_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(bytes, include_bytes!("../Cargo.toml"));
    let mut missing = FileContent::Path(root.join("Cargo.toml/missing")).into_stream();
    assert!(missing.next().await.unwrap().is_err());
}
