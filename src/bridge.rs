//! ABI v1: Flutter owns one handle per operation. No Dart pointers cross threads.
//! JSON carries only commands and status, never file contents.
use crate::{receiver, scan, sender, Peer};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    net::SocketAddr,
    path::PathBuf,
    ptr,
};
use tokio::sync::mpsc::{self, error::TryRecvError, UnboundedReceiver, UnboundedSender};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum Request {
    Listen {
        alias: String,
    },
    Scan,
    Send {
        alias: String,
        endpoint: SocketAddr,
        fingerprint: String,
        files: Vec<PathBuf>,
    },
}

pub struct Job {
    commands: UnboundedSender<Value>,
    events: UnboundedReceiver<Value>,
}

async fn run(
    request: Request,
    events: &UnboundedSender<Value>,
    mut commands: UnboundedReceiver<Value>,
) -> anyhow::Result<()> {
    match request {
        Request::Listen { alias } => receiver::listen(alias, events.clone(), commands).await?,
        Request::Scan => tokio::select! {
            _ = commands.recv() => return Ok(()),
            result = scan::scan(events) => result?,
        },
        Request::Send {
            alias,
            endpoint,
            fingerprint,
            files,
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
            tokio::select! {
                _ = commands.recv() => return Ok(()),
                result = sender::send(alias, peer, files, events.clone()) => result?,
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
    let value = match job.events.try_recv() {
        Ok(value) => value,
        Err(TryRecvError::Empty) => return ptr::null_mut(),
        Err(TryRecvError::Disconnected) => json!({"type":"failed","message":"传输服务已中断"}),
    };
    CString::new(value.to_string()).map_or(ptr::null_mut(), CString::into_raw)
}

/// # Safety
/// Pass a non-null, not yet freed pointer from el_poll exactly once.
#[no_mangle]
pub unsafe extern "C" fn el_free(event: *mut c_char) {
    if !event.is_null() {
        drop(unsafe { CString::from_raw(event) });
    }
}

/// # Safety
/// The handle must be live, exclusively owned, and never used again.
#[no_mangle]
pub unsafe extern "C" fn el_close(job: *mut Job) {
    if !job.is_null() {
        drop(unsafe { Box::from_raw(job) });
    }
}
