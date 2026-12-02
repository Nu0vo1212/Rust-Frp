//! 属性测试（proptest）：找那些"想不到的输入"。
//!
//! 与表驱动单测互补：单测钉住已知的边界，这里让 proptest 去撞未知组合。
//! 三条不变量：
//!
//! 1. 控制消息编码 → 解码必须回到原值（含空串、超长串、全 0 端口）；
//! 2. 解码器面对任意字节都不许 panic（远程可触发的入口，不能靠"格式对"）；
//! 3. CIDR 规则一旦解析成功，必须命中它自己的网络地址，且不得跨地址族匹配。

use bytes::BytesMut;
use nfrp_common::protocol::{ControlCodec, ControlMessage};
use nfrp_common::proxy_protocol;
use nfrp_common::security::Cidr;
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio_util::codec::{Decoder, Encoder};

fn codec() -> ControlCodec {
    ControlCodec::new()
}

proptest! {
    #[test]
    fn control_message_roundtrip(
        name in ".{0,200}",
        port in 0u16..=u16::MAX,
    ) {
        let msg = ControlMessage::NewProxy {
            name: name.clone(),
            remote_port: port,
            local_addr: "127.0.0.1:22".to_string(),
        };
        let mut buf = BytesMut::new();
        codec().encode(msg.clone(), &mut buf).unwrap();
        let decoded = codec().decode(&mut buf).unwrap().expect("整帧已就绪");
        prop_assert_eq!(decoded, msg);
        prop_assert!(buf.is_empty());
    }

    #[test]
    fn heartbeat_roundtrip(ts in any::<u64>()) {
        let msg = ControlMessage::Heartbeat { timestamp: ts };
        let mut buf = BytesMut::new();
        codec().encode(msg.clone(), &mut buf).unwrap();
        prop_assert_eq!(codec().decode(&mut buf).unwrap().unwrap(), msg);
    }

    #[test]
    fn decoder_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        let mut buf = BytesMut::from(&bytes[..]);
        // 可能 Ok(None)（不够一帧）、Ok(Some) 或 Err —— 唯一不允许的是 panic。
        let _ = codec().decode(&mut buf);
    }

    #[test]
    fn decoder_never_panics_with_huge_declared_length(
        body in prop::collection::vec(any::<u8>(), 0..64)
    ) {
        // 前 4 字节声明一个超大长度：必须报 FrameTooLarge 而不是先分配内存。
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&u32::MAX.to_be_bytes());
        buf.extend_from_slice(&body);
        prop_assert!(codec().decode(&mut buf).is_err());
    }

    #[test]
    fn cidr_contains_its_own_literal(text in "[0-9a-fA-F:./ ]{0,44}") {
        if let Ok(rule) = Cidr::parse(&text) {
            let bare = text.split('/').next().unwrap_or("").trim();
            if let Ok(ip) = bare.parse::<IpAddr>() {
                prop_assert!(rule.contains(ip), "规则 {:?} 不包含它自己的地址 {}", text, ip);
            }
            // 跨地址族不得匹配：同一条规则不能既命中 IPv4 又命中 IPv6。
            let v4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
            let v6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9));
            prop_assert!(!(rule.contains(v4) && rule.contains(v6)), "规则 {:?} 跨地址族匹配了", text);
        }
    }

    #[test]
    fn proxy_protocol_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        // 约定：`Some((_, 0))` 表示"头还没收全，继续读"，**不是错误**。
        // 所以这里只断言"消费的字节数不越界"；0 是合法的（空输入/半截签名）。
        if let Some((_, n)) = proxy_protocol::sniff(&bytes) {
            prop_assert!(n <= bytes.len(), "sniff 返回的消费长度越界：{} / {}", n, bytes.len());
        }
        if let Ok(Some((_, n))) = proxy_protocol::decode_v1(&bytes) {
            prop_assert!(n > 0 && n <= bytes.len());
        }
        if let Ok((_, n)) = proxy_protocol::decode_v2(&bytes) {
            prop_assert!(n > 0 && n <= bytes.len());
        }
    }
}
