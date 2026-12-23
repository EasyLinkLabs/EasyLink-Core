//! ABI v1: Flutter owns one handle per operation. No Dart pointers cross threads.
//! JSON carries only commands and status, never file contents.
use crate::{
    device::{DeviceOptions, FileIdentity},
    receiver, scan, sender, Peer,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    net::SocketAddr,
    path::PathBuf,
    ptr,
};
use tokio::sync::mpsc::{self, error::TryRecvError, UnboundedReceiver, UnboundedSender};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum Request {
    Listen {
        alias: String,
        #[serde(flatten)]
        device: DeviceOptions,
    },
    Scan,
    Identity,
    #[serde(rename = "fileIdentity")]
    FileIdentity,
    #[serde(rename = "checkFileIdentity")]
    CheckFileIdentity {
        identity: FileIdentity,
    },
    Verify {
        endpoint: SocketAddr,
        fingerprint: String,
    },
    Send {
        alias: String,
        endpoint: SocketAddr,
        fingerprint: String,
        files: Vec<PathBuf>,
        #[serde(default)]
        streaming: bool,
        #[serde(flatten)]
        device: DeviceOptions,
    },
}

pub struct Job {
    commands: UnboundedSender<Value>,
    events: UnboundedReceiver<Value>,
}

fn erase_private_key(event: &mut Value) {
    if let Some(Value::String(key)) = event.get_mut("key") {
        key.zeroize();
    }
}

async fn run(
    request: Request,
    events: &UnboundedSender<Value>,
    mut commands: UnboundedReceiver<Value>,
) -> anyhow::Result<()> {
    match request {
        Request::Verify {
            endpoint,
            fingerprint,
        } => tokio::select! {
            _ = commands.recv() => return Ok(()),
            result = crate::verify::verify(endpoint,fingerprint) => {let _ = events.send(result?);},
        },
        Request::CheckFileIdentity { identity } => {
            let identity = FileIdentity::resolve(Some(identity)).await?;
            let _ = events.send(json!({
                "type":"fileIdentityChecked","fingerprint":identity.fingerprint
            }));
        }
        Request::Identity | Request::FileIdentity => {
            let kind = match request {
                Request::Identity => "identity",
                _ => "fileIdentity",
            };
            // Always generate a fresh, independent key. Only this local handle
            // may receive it. Never include a failed SendError in diagnostics.
            let mut identity = FileIdentity::generate().await?;
            let mut event = json!({"type":kind, "fingerprint":identity.fingerprint,
                "certificate":identity.certificate});
            event["key"] = Value::String(std::mem::take(&mut *identity.key));
            if let Err(mut error) = events.send(event) {
                erase_private_key(&mut error.0);
            }
        }
        Request::Listen { alias, device } => {
            receiver::listen_with_options(alias, device, events.clone(), commands).await?
        }
        Request::Scan => tokio::select! {
            _ = commands.recv() => return Ok(()),
            result = scan::scan(events) => result?,
        },
        Request::Send {
            alias,
            endpoint,
            fingerprint,
            files,
            streaming,
            device,
        } => {
            anyhow::ensure!(
                fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
                "设备校验码无效"
            );
            let peer = Peer {
                alias: String::new(),
                endpoint,
                fingerprint,
                mobile: false,
            };
            let cancel = tokio_util::sync::CancellationToken::new();
            let operation = sender::send_cancellable(
                alias,
                device,
                peer,
                files,
                events.clone(),
                cancel.clone(),
                streaming,
            );
            tokio::pin!(operation);
            tokio::select! {
                result = &mut operation => result?,
                paused = async {
                    while let Some(command) = commands.recv().await {
                        if command["action"] == "pause" { return true; }
                        if command["action"] == "cancel" { break; }
                    } false
                } => {
                    cancel.cancel();
                    // Let the HTTP client release a session it has already opened.
                    let result=operation.await;if paused && result.is_err(){anyhow::bail!("传输已暂停")} result?;
                },
            }
        }
    }
    Ok(())
}

/// # Safety
/// Input must be a valid NUL-terminated UTF-8 string for this call.
/// The returned pointer, unless null, is owned by the caller until el_close.
#[no_mangle]
pub unsafe extern "C" fn el_start_v1(input: *const c_char) -> *mut Job {
    if input.is_null() {
        return ptr::null_mut();
    }
    let Ok(request) =
        serde_json::from_slice::<Request>(unsafe { CStr::from_ptr(input) }.to_bytes())
    else {
        return ptr::null_mut();
    };
    let (commands, rx) = mpsc::unbounded_channel();
    let (tx, events) = mpsc::unbounded_channel();
    let worker = std::thread::Builder::new()
        .name("easylink".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|runtime| runtime.block_on(run(request, &tx, rx)));
            let terminal = match result {
                Ok(()) => json!({"type":"finished"}),
                Err(err) => json!({"type":"failed", "message":err.to_string()}),
            };
            let _ = tx.send(terminal);
        });
    if worker.is_err() {
        return ptr::null_mut();
    }
    Box::into_raw(Box::new(Job { commands, events }))
}

/// # Safety
/// All calls for a handle must be serialized. Commands are NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn el_command(job: *mut Job, input: *const c_char) -> bool {
    if input.is_null() || job.is_null() {
        return false;
    }
    let Ok(value) = serde_json::from_slice(unsafe { CStr::from_ptr(input) }.to_bytes()) else {
        return false;
    };
    unsafe { &*job }.commands.send(value).is_ok()
}

/// # Safety
/// Call with an exclusively held, live job. Free each non-null event with el_free.
#[no_mangle]
pub unsafe extern "C" fn el_poll(job: *mut Job) -> *mut c_char {
    let Some(job) = (unsafe { job.as_mut() }) else {
        return ptr::null_mut();
    };
    let mut value = match job.events.try_recv() {
        Ok(value) => value,
        Err(TryRecvError::Empty) => return ptr::null_mut(),
        Err(TryRecvError::Disconnected) => json!({"type":"failed","message":"传输服务已中断"}),
    };
    let encoded = value.to_string();
    erase_private_key(&mut value);
    CString::new(encoded).map_or(ptr::null_mut(), CString::into_raw)
}

/// # Safety
/// Pass a non-null, not yet freed pointer from el_poll exactly once.
#[no_mangle]
pub unsafe extern "C" fn el_free(event: *mut c_char) {
    if !event.is_null() {
        let mut data = unsafe { CString::from_raw(event) }.into_bytes_with_nul();
        data.zeroize();
    }
}

/// # Safety
/// The handle must be live, exclusively owned, and never used again.
#[no_mangle]
pub unsafe extern "C" fn el_close(job: *mut Job) {
    if !job.is_null() {
        let mut job = unsafe { Box::from_raw(job) };
        job.events.close();
        while let Ok(mut event) = job.events.try_recv() {
            erase_private_key(&mut event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use localsend::crypto::cert::fingerprint_from_cert_der;
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    #[tokio::test]
    async fn media_identity_is_ephemeral_and_matches_its_certificate() {
        let mut previous = String::new();
        for _ in 0..2 {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (_commands, input) = mpsc::unbounded_channel();
            let request = serde_json::from_str(r#"{"action":"identity"}"#).unwrap();
            run(request, &tx, input).await.unwrap();
            let event = rx.recv().await.unwrap();
            assert_eq!(event["type"], "identity");
            let certificate =
                CertificateDer::from_pem_slice(event["certificate"].as_str().unwrap().as_bytes())
                    .unwrap();
            let key =
                PrivateKeyDer::from_pem_slice(event["key"].as_str().unwrap().as_bytes()).unwrap();
            assert!(!key.secret_der().is_empty());
            let fingerprint = fingerprint_from_cert_der(&certificate);
            assert_ne!(previous, fingerprint);
            assert_eq!(event["fingerprint"], fingerprint);
            previous = fingerprint;
        }
    }
}
