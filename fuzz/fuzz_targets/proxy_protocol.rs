#![no_main]

//! PROXY protocol（v1 文本 / v2 二进制）fuzz。
//!
//! 这块代码直接读**对端发来的字节**再决定"客户端真实 IP 是谁"，ACL / 审计
//! 都依赖它。任何一处越界读取或长度字段失控，都会变成远程可触发的越界。
//!
//! 断言的性质：
//! 1. `sniff` / `decode_v1` / `decode_v2` 对任意字节都不 panic；
//! 2. 返回的"已消费字节数"必须落在输入长度之内
//!    （`sniff` 的 0 表示"头还没收全，继续读"，是合法返回值；
//!     `decode_*` 一旦返回完整头就必须真的消费了字节）；
//! 3. 自编自解必须一致：用输入里的字节造一对 IPv4 地址，编码后再解析，
//!    得到的 src/dst 与输入完全相同。

use libfuzzer_sys::fuzz_target;
use nfrp_common::proxy_protocol::{decode_v1, decode_v2, encode_v1, encode_v2, sniff, Header, Transport};
use std::net::{Ipv4Addr, SocketAddr};

fn check_consumed(n: usize, len: usize) {
    assert!(n > 0, "解析结果消费了 0 字节");
    assert!(n <= len, "解析结果消费 {n} 字节，超过了输入长度 {len}");
}

fuzz_target!(|data: &[u8]| {
    // 1) 任意字节不 panic + 长度自洽
    if let Some((_hdr, n)) = sniff(data) {
        // 0 = 还没收全（含空输入），允许；但绝不能超过输入长度
        assert!(n <= data.len(), "sniff 消费 {n} 字节，超过输入长度 {}", data.len());
    }
    if let Ok(Some((_hdr, n))) = decode_v1(data) {
        check_consumed(n, data.len());
    }
    if let Ok((_hdr, n)) = decode_v2(data) {
        check_consumed(n, data.len());
    }

    // 2) 往返一致（需要 10 字节：两个 IPv4 地址 + 两个端口）
    if data.len() < 10 {
        return;
    }
    let src = SocketAddr::from((
        Ipv4Addr::new(data[0], data[1], data[2], data[3]),
        u16::from_be_bytes([data[4], data[5]]),
    ));
    let dst = SocketAddr::from((
        Ipv4Addr::new(data[6], data[7], data[8], data[9]),
        u16::from_be_bytes([data[4], data[5]]),
    ));

    let v1 = encode_v1(&src, &dst).expect("IPv4 地址对必须能编出 v1 头");
    let (h1, n1) = decode_v1(&v1)
        .expect("自编的 v1 头必须能解析")
        .expect("自编的 v1 头必须完整");
    assert_eq!(n1, v1.len());
    assert_eq!(
        h1,
        Header::Proxy {
            src,
            dst,
            transport: Transport::Stream
        }
    );

    let v2 = encode_v2(&src, &dst, Transport::Stream).expect("IPv4 地址对必须能编出 v2 头");
    let (h2, n2) = decode_v2(&v2).expect("自编的 v2 头必须能解析");
    assert_eq!(n2, v2.len());
    assert_eq!(
        h2,
        Header::Proxy {
            src,
            dst,
            transport: Transport::Stream
        }
    );
});
