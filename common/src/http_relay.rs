//! HTTP 报文读写原语：头部解析、分帧校验与转发辅助。
//!
//! 主职责：
//! 1. HTTP 报文 IO（io）
//! 2. 头部解析与查询（head）
//! 3. 固定长度/直到 EOF 转发（relay）
//! 4. 分帧校验与 hop-by-hop 处理（framing）
//! 5. 单元测试（tests）

mod framing;
mod head;
mod io;
mod relay;

#[cfg(test)]
mod tests;

pub(crate) use anyhow::{anyhow, bail, Result};
pub(crate) use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[allow(unused_imports)]
pub(crate) use framing::*;
#[allow(unused_imports)]
pub(crate) use head::*;
#[allow(unused_imports)]
pub(crate) use io::*;
#[allow(unused_imports)]
pub(crate) use relay::*;

#[allow(unused_imports)]
pub use framing::{
    connection_tokens, strip_hop_by_hop, validate_request_framing, validate_response_framing,
    wants_upgrade, HOP_BY_HOP,
};
#[allow(unused_imports)]
pub use head::{
    body_length, find_subslice, has_no_body, is_chunked, transfer_encoding_is_unsupported,
    transfer_encoding_tokens, wants_keep_alive, HeadParts,
};
#[allow(unused_imports)]
pub use io::{HttpIo, MAX_BODY, MAX_HEAD};
#[allow(unused_imports)]
pub use relay::{relay_body, relay_fixed, relay_request_body, relay_until_eof};
