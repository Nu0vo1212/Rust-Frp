//! 线协议 golden：把**我们发出去的字节**钉死。
//!
//! 这类测试的价值不在"验证逻辑正确"，而在**防止顺手改坏**：给 `Login`
//! 加一个字段、改一个 serde 名字、把 v1 的长度前缀从 i64 改成 u32 ——
//! 单测全绿、本地互通也未必能发现（两端都是我们自己），而官方 frp
//! 会直接解码失败或把字段当成不存在。
//!
//! 因此这里的断言全是**字面量**，改坏时 diff 会直接指出差在哪几个字节。

use nfrp_common::frp::msg::{FrpMessage, Login, LoginResp};
use nfrp_common::frp::{v1, wire};

fn login_msg() -> FrpMessage {
    FrpMessage::Login(Login {
        version: "0.71.0".into(),
        hostname: "h".into(),
        os: "windows".into(),
        arch: "amd64".into(),
        user: "u".into(),
        privilege_key: "k".into(),
        timestamp: 1_700_000_000,
        run_id: "r".into(),
        client_id: "c".into(),
        metas: Default::default(),
        pool_count: 0,
        nfrp: None,
    })
}

#[test]
fn v1_login_payload_json_is_frozen() {
    let payload = login_msg().encode_body().expect("Login 必须能编码");
    assert_eq!(
        std::str::from_utf8(&payload).unwrap(),
        // 字段名是 Go 结构体的 json tag；顺序是我们这边 struct 的声明顺序。
        // Go 解码不看顺序，但**字段名/是否输出**一个都不能错：
        // `privilege_key` 写成 `privilegeKey` 官方就不认鉴权信息了。
        r#"{"version":"0.71.0","hostname":"h","os":"windows","arch":"amd64","user":"u","privilege_key":"k","timestamp":1700000000,"run_id":"r","client_id":"c","pool_count":0}"#
    );
}

#[test]
fn v1_frame_is_type_byte_plus_i64_length() {
    let payload = login_msg().encode_body().unwrap();
    let framed = v1::encode_msg(v1::TYPE_LOGIN, &payload);
    assert_eq!(
        framed[0], b'o',
        "Login 的类型字节必须是 'o'（官方 pkg/msg）"
    );
    assert_eq!(
        i64::from_be_bytes(framed[1..9].try_into().unwrap()),
        payload.len() as i64,
        "v1 的长度前缀是 **8 字节有符号大端**（官方 ReadMsg 用 int64）"
    );
    assert_eq!(&framed[9..], payload.as_slice());

    // 再解析回来必须完全一致（take_msg 是官方的读帧路径）
    let mut buf = framed.clone();
    let (ty, body) = v1::take_msg(&mut buf).unwrap().expect("帧是完整的");
    assert_eq!(ty, v1::TYPE_LOGIN);
    assert_eq!(body, payload);
    assert!(buf.is_empty(), "整帧应当被消费干净");

    // 未知类型字节必须报错，而不是被当成某个已知消息。
    // 注意别用 'Z'：那是 NFRp 自己的 ServerCmd 类型字节，**是已知的**。
    let mut bad = v1::encode_msg(b'X', b"{}");
    assert!(v1::take_msg(&mut bad).is_err(), "未知类型字节必须被拒绝");
}

#[test]
fn v1_login_resp_omits_empty_optional_fields() {
    let msg = FrpMessage::LoginResp(LoginResp {
        version: "0.71.0".into(),
        run_id: "r".into(),
        error: String::new(),
        nfrp: None,
        #[cfg(feature = "nlink")]
        nlink: None,
    });
    assert_eq!(
        std::str::from_utf8(&msg.encode_body().unwrap()).unwrap(),
        // 空 error / 未协商的私有能力都不出现 —— 官方 frps 收到多余字段虽然
        // 不报错，但"我们发的东西与官方 frpc 一致"是互通的前提。
        r#"{"version":"0.71.0","run_id":"r"}"#
    );
}

#[test]
fn v2_frame_header_is_frozen() {
    let framed = wire::encode_frame(wire::FRAME_MESSAGE, b"abc");
    assert_eq!(
        framed,
        vec![
            0x00, 0x10, // frame type = 16 (Message)
            0x00, 0x00, // flags 必须为 0
            0x00, 0x00, 0x00, 0x03, // payload 长度（u32 大端）
            b'a', b'b', b'c',
        ]
    );
    assert_eq!(wire::MAGIC_V2, b"FRP\x00\x02\r\n", "v2 魔术字不可改");
    assert_eq!(wire::FRAME_CLIENT_HELLO, 1);
    assert_eq!(wire::FRAME_SERVER_HELLO, 2);
    assert_eq!(wire::FRAME_MESSAGE, 16);
}

#[test]
fn v2_empty_payload_frame() {
    let framed = wire::encode_frame(wire::FRAME_SERVER_HELLO, b"");
    assert_eq!(framed, vec![0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}
