#![no_main]

//! CIDR 解析 / 匹配 fuzz：`Cidr::parse` + `Cidr::contains`。
//!
//! 访问控制是"静默失效后果最重"的一块：解析写错不 panic、匹配写错却放行，
//! 单测只能覆盖想得到的那几种写法。这里断言几条**恒成立**的性质：
//!
//! 1. 任意输入都不 panic（含超长前缀、空串、非 UTF-8 已由入口过滤）；
//! 2. 解析成功时，规则字面量里的那个 IP 必须命中自己（`10.0.0.0/8` 命中 `10.0.0.0`）；
//! 3. 同一条规则不可能同时命中 IPv4 与 IPv6 样本 —— 跨地址族匹配一旦出现，
//!    `::/0` 会把整个 IPv4 空间吃掉（见 security.rs 里那段注释）；
//! 4. 前缀长度为 0 时必须命中同族所有地址。

use libfuzzer_sys::fuzz_target;
use nfrp_common::security::Cidr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const V4_SAMPLE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
const V6_SAMPLE: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(rule) = Cidr::parse(text) else {
        return;
    };

    // 2) 规则里的字面量地址必须命中自己
    let bare = text
        .split_once('/')
        .map(|(a, _)| a)
        .unwrap_or(text)
        .trim();
    if let Ok(ip) = bare.parse::<IpAddr>() {
        assert!(rule.contains(ip), "CIDR {text:?} 不包含它自己的地址 {ip}");
    }

    // 3) 跨地址族不得匹配
    let v4 = rule.contains(V4_SAMPLE);
    let v6 = rule.contains(V6_SAMPLE);
    assert!(!(v4 && v6), "CIDR {text:?} 同时命中了 IPv4 与 IPv6");

    // 4) /0 命中同族全部地址
    if text.trim().ends_with("/0") {
        if bare.contains(':') {
            assert!(rule.contains(V6_SAMPLE), "{text:?} 是 /0 却没命中 IPv6");
        } else {
            assert!(rule.contains(V4_SAMPLE), "{text:?} 是 /0 却没命中 IPv4");
        }
    }
});
