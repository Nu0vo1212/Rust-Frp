//! Windows 的 TUN 设备：基于 **Wintun**（WireGuard 项目的开源 TUN 驱动）。
//!
//! # 为什么是 Wintun 而不是 TAP-Windows
//!
//! * Wintun 是**内核态**驱动，用户态只走共享环形缓冲，吞吐远高于 TAP；
//! * 它只做 L3（IP 包），正好是 VirtualNet 需要的；
//! * WireGuard for Windows 生产在用，久经考验；
//! * 许可证宽松（Apache-2.0 + GPLv2 双许可，运行时不需静态链接）。
//!
//! TAP-Windows（OpenVPN 那套）要额外装驱动、走 L2 以太网帧，我们还得自己
//! 拼 MAC 头 —— 对本项目没有收益。
//!
//! # 运行时依赖
//!
//! 需要 `wintun.dll`（**架构必须匹配**：amd64 进程用 `bin/amd64/wintun.dll`）。
//! 下载：<https://www.wintun.net/>。本模块按以下顺序找它（审计 47 起不再搜索
//! 当前工作目录，也不走默认的裸文件名搜索顺序）：
//!
//! 1. 显式环境变量 `NFRP_WINTUN_DLL` 指向的文件；
//! 2. 可执行文件所在目录；
//! 3. 系统目录（`System32`，`LOAD_LIBRARY_SEARCH_SYSTEM32`）。
//!
//! 全都找不到时给出**可操作**的错误（含下载地址与放置位置），而不是一句
//! "加载失败"。
//!
//! # 权限
//!
//! 创建适配器需要**管理员**（准确说是"网络配置"权限）。普通用户运行会
//! 拿到 `ERROR_ACCESS_DENIED`，本模块把它翻译成"请以管理员身份运行"。
//!
//! # 实现要点：为什么用后台线程 + 通道
//!
//! Wintun 的读接口是"事件 + 非阻塞取包"：
//!
//! ```c
//! WaitForSingleObject(WintunGetReadWaitEvent(session), INFINITE);
//! while ((pkt = WintunReceivePacket(session, &size))) { ... }
//! ```
//!
//! 那个 `HANDLE` 事件**没法直接接进 tokio 的 reactor** ——
//! `tokio::io::unix::AsyncFd` 只在 unix 上有。硬要接就得自己写
//! `Registration` + IOCP 集成，代码量和出错面都大得多。
//!
//! 所以这里用最稳的做法：**一个专用阻塞线程**跑
//! `WaitForSingleObject` + 取包，把包推进 `tokio::sync::mpsc`，
//! async 侧只收通道。写方向不需要等待（Wintun 的发送环形缓冲满了会返回
//! `ERROR_BUFFER_OVERFLOW`，按"暂时不收"处理即可），所以直接同步写。
//!
//! 代价是每条 TUN 多一个线程 —— VirtualNet 每个进程只有**一个** TUN，
//! 这个代价可以接受，换来的是整条读路径没有 unsafe 并发。
#![cfg(target_os = "windows")]
mod entry;
mod ffi;
mod traits;
mod tun;

#[cfg(test)]
mod tests;

pub(crate) use std::ffi::c_void;
pub(crate) use std::io;
pub(crate) use std::pin::Pin;
pub(crate) use std::sync::Arc;
pub(crate) use std::task::{Context, Poll};

pub(crate) use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
pub(crate) use tokio::sync::mpsc;

pub(crate) use super::MAX_IP_PACKET;

#[allow(unused_imports)]
pub(crate) use entry::*;
#[allow(unused_imports)]
pub(crate) use ffi::*;
#[allow(unused_imports)]
pub(crate) use traits::*;
#[allow(unused_imports)]
pub(crate) use tun::*;

#[allow(unused_imports)]
pub use entry::open_tun;
#[allow(unused_imports)]
pub use tun::Tun;
