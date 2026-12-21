//! Exercise the same JSON, C handles, TLS stack and approval paths used by the
//! client. Never include an identity event or a request body in diagnostics.
use crate::bridge::{el_close, el_command, el_free, el_poll, el_start_v1, Job};
use serde_json::{json, Value};
use std::{
    ffi::{CStr, CString},
    time::{Duration, Instant},
};

struct Handle(*mut Job);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { el_close(self.0) };
    }
}

impl Handle {
    fn new(request: Value) -> Self {
        let input = CString::new(request.to_string()).unwrap();
        let job = unsafe { el_start_v1(input.as_ptr()) };
        assert!(!job.is_null(), "request rejected during parsing");
        Self(job)
    }

    fn command(&self, command: Value) {
        let input = CString::new(command.to_string()).unwrap();
        assert!(unsafe { el_command(self.0, input.as_ptr()) });
    }

    fn next(&self) -> Value {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(30), "event timed out");
            let raw = unsafe { el_poll(self.0) };
            if raw.is_null() {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let value = serde_json::from_slice::<Value>(unsafe { CStr::from_ptr(raw) }.to_bytes());
            unsafe { el_free(raw) };
            let event = value.unwrap();
            if !matches!(event["type"].as_str(), Some("identity" | "fileIdentity")) {
                assert!(event.get("key").is_none());
                assert!(event.get("certificate").is_none());
                assert!(!event.to_string().contains("-----BEGIN"));
                assert!(!event.to_string().contains("SECRET_MARKER"));
            }
            return event;
        }
    }
}

fn new_identity() -> Value {
    let job = Handle::new(json!({"action":"fileIdentity"}));
    let event = job.next();
    assert_eq!(event["type"], "fileIdentity");
    assert_eq!(job.next()["type"], "finished");
    event
}

#[test]
fn preflight_validates_pair_pin_and_purpose_without_exposing_credentials() {
    let mut original = new_identity();
    let expected = original["fingerprint"].as_str().unwrap().to_owned();
    let mut other = new_identity();
    assert_ne!(expected, other["fingerprint"]);
    original.as_object_mut().unwrap().remove("type");
    original["fingerprint"] = json!(expected.to_ascii_lowercase());
    let valid = Handle::new(json!({"action":"checkFileIdentity","identity":original}));
    let response = valid.next();
    assert_eq!(response["type"], "fileIdentityChecked");
    assert_eq!(response["fingerprint"], expected);
    assert_eq!(valid.next()["type"], "finished");

    other["key"] = original["key"].clone();
    let mut wrong_pin = original.clone();
    wrong_pin["fingerprint"] = json!("00".repeat(32));
    let mut extra_block = original.clone();
    extra_block["certificate"] = json!(format!(
        "{}{}",
        original["certificate"].as_str().unwrap(),
        original["key"].as_str().unwrap()
    ));
    let mut wrong_use = original.clone();
    wrong_use["type"] = json!("identity");
    let mut broken = original;
    broken["key"] = json!("-----BEGIN PRIVATE KEY-----\nSECRET_MARKER\n-----END PRIVATE KEY-----");
    for identity in [other, wrong_pin, wrong_use, extra_block, broken, json!({})] {
        for action in ["checkFileIdentity", "listen", "send"] {
            let job = Handle::new(
                json!({"action":action,"alias":"example","identity":identity,
                "files":["a"],"endpoint":"127.0.0.1:55555","fingerprint":"AA".repeat(32)}),
            );
            let event = job.next();
            assert_eq!(event["type"], "failed");
            assert!(event["message"].as_str().unwrap().contains("身份无效"));
        }
    }
}

#[test]
fn same_identities_survive_renaming_and_restarts_but_still_need_approval() {
    let receiver = new_identity();
    let sender = new_identity();
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("sample.txt");
    std::fs::write(&file, b"hello").unwrap();
    for (alias, icon, accept) in [("原名称", "laptop", false), ("已改名", "desktop", true)] {
        let destination = tempfile::tempdir().unwrap();
        let server =
            Handle::new(json!({"action":"listen","alias":alias,"identity":receiver,"icon":icon}));
        let ready = server.next();
        assert_eq!(ready["type"], "listening");
        assert_eq!(ready["icon"], icon);
        assert_eq!(ready["mobile"], false);
        assert_eq!(ready["fingerprint"], receiver["fingerprint"]);
        let client = Handle::new(json!({
            "action":"send","alias":alias,"icon":"tablet","identity":sender,
            "endpoint":format!("127.0.0.1:{}",ready["port"]),
            "fingerprint":receiver["fingerprint"],"files":[file]
        }));
        let offer = server.next();
        assert_eq!(offer["type"], "offer");
        assert_eq!(offer["alias"], alias);
        assert_eq!(offer["icon"], "tablet");
        assert_eq!(offer["mobile"], true);
        assert_eq!(offer["fingerprint"], sender["fingerprint"]);
        assert_eq!(std::fs::read_dir(destination.path()).unwrap().count(), 0);
        if accept {
            server.command(
                json!({"action":"accept","id":offer["id"],"directory":destination.path()}),
            );
            loop {
                let event = server.next();
                match event["type"].as_str() {
                    Some("progress" | "received") => (),
                    Some("done") => break,
                    _ => panic!("unexpected receiver state"),
                }
            }
            assert_eq!(
                std::fs::read(destination.path().join("sample.txt")).unwrap(),
                b"hello"
            );
        } else {
            server.command(json!({"action":"reject","id":offer["id"]}));
        }
        loop {
            let event = client.next();
            match event["type"].as_str() {
                Some("progress" | "waiting" | "sending" | "sent") => (),
                Some("finished") if accept => break,
                Some("failed") if !accept => break,
                _ => panic!("unexpected sender state"),
            }
        }
    }
}

#[test]
fn omitting_file_identity_keeps_listeners_ephemeral() {
    let listen = || {
        let job = Handle::new(json!({"action":"listen","alias":"设备"}));
        let ready = job.next();
        assert_eq!(ready["type"], "listening");
        ready["fingerprint"].as_str().unwrap().to_owned()
    };
    assert_ne!(listen(), listen());
}
