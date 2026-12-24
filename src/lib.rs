//! EasyLink 局域网发现与 LocalSend v2 HTTPS 文件收发。接收须逐次确认。
mod bridge;
mod device;
mod motion;
mod progress;
pub mod receiver;
mod scan;
pub mod sender;
mod streaming;
mod verify;
use localsend::model::discovery::{DeviceType, MulticastMessageV2, ProtocolType};
use localsend::model::transfer::FileDto;
use localsend::serde_json;
use localsend::util::filename::{self, Rules};

use std::collections::BTreeMap;
use std::net::SocketAddr;

#[derive(Debug, PartialEq, Eq)]
pub struct Peer {
    pub alias: String,
    pub endpoint: SocketAddr,
    pub mobile: bool,
    /// 对端声明的指纹。连接时仍须校验证书并确认对端身份。
    pub fingerprint: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FilePreview {
    pub id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OfferPreview {
    pub files: Vec<FilePreview>,
    pub total_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PreviewError {
    InvalidData,
    UnsupportedProtocol,
    InvalidName,
    SizeOverflow,
    InsufficientSpace { required: u64, available: u64 },
}

/// 只接受 LocalSend v2 HTTPS 通告。IP 和 IPv6 作用域取自收到数据报的源地址。
pub fn preview_peer(data: &[u8], source: SocketAddr) -> Result<Peer, PreviewError> {
    let message: MulticastMessageV2 =
        serde_json::from_slice(data).map_err(|_| PreviewError::InvalidData)?;
    peer_from_message(message, source)
}

/// 处理来自 LocalSend 组播监听器、已解码的通告。
pub fn peer_from_message(
    message: MulticastMessageV2,
    mut source: SocketAddr,
) -> Result<Peer, PreviewError> {
    let is_v2 = message
        .version
        .strip_prefix("2.")
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|x| x.is_ascii_digit()));
    if message.protocol != ProtocolType::Https || !is_v2 {
        return Err(PreviewError::UnsupportedProtocol);
    }
    let alias = message.alias.trim();
    if alias.is_empty()
        || alias.chars().any(char::is_control)
        || message.port == 0
        || message.fingerprint.trim().is_empty()
    {
        return Err(PreviewError::InvalidData);
    }
    source.set_port(message.port);
    Ok(Peer {
        alias: alias.to_owned(),
        endpoint: source,
        mobile: message.device_type == Some(DeviceType::Mobile),
        fingerprint: message.fingerprint,
    })
}

/// 从 prepare-upload 的 files 字段生成接收确认清单。这里只支持单层文件名。
/// 同名文件按 ID 区分，真正落盘时还须以独占创建的方式分配可用文件名。
pub fn preview_files(data: &[u8], available: u64) -> Result<OfferPreview, PreviewError> {
    let incoming: BTreeMap<String, FileDto> =
        serde_json::from_slice(data).map_err(|_| PreviewError::InvalidData)?;
    if incoming.is_empty() {
        return Err(PreviewError::InvalidData);
    }
    let mut files = Vec::with_capacity(incoming.len());
    let mut total_bytes = 0u64;
    for (id, file) in incoming {
        if id.trim().is_empty() || id != file.id {
            return Err(PreviewError::InvalidData);
        }
        if !filename::is_valid(&file.file_name, Rules::Universal) {
            return Err(PreviewError::InvalidName);
        }
        total_bytes = total_bytes
            .checked_add(file.size)
            .ok_or(PreviewError::SizeOverflow)?;
        files.push(FilePreview {
            id,
            name: filename::normalize(&file.file_name),
            size: file.size,
        });
    }
    if total_bytes > available {
        return Err(PreviewError::InsufficientSpace {
            required: total_bytes,
            available,
        });
    }
    Ok(OfferPreview { files, total_bytes })
}

#[cfg(test)]
mod transfer_tests;

#[cfg(test)]
mod identity_tests;
