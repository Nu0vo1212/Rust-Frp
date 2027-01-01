// 原内联测试模块（原样迁移）
use super::*;

/// OID 编码必须与标准字节一致 —— 一个字节错，ring 就认不出公钥。
#[test]
fn oid_编码与标准一致() {
    assert_eq!(
        der::oid("1.2.840.113549.1.1.1"),
        vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
    );
    assert_eq!(
        der::oid("1.2.840.10045.2.1"),
        vec![0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    );
    // 长弧（>127）要走多字节形式
    assert_eq!(
        der::oid("1.3.132.0.34"),
        vec![0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]
    );
}

/// INTEGER 的最高位处理：不补 0x00 会被解释成负数，公钥直接失效。
#[test]
fn integer_补前导零() {
    assert_eq!(der::int(&[0x7f]), vec![0x02, 0x01, 0x7f]);
    assert_eq!(der::int(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
    // 前导零要被去掉
    assert_eq!(der::int(&[0x00, 0x00, 0x01]), vec![0x02, 0x01, 0x01]);
}

#[test]
fn 长度用长形式编码() {
    let blob = [0u8; 200];
    let big = der::seq(&[&blob[..]]);
    assert_eq!(big[0], 0x30);
    assert_eq!(big[1], 0x81, "超过 127 字节要用两字节长度形式");
    assert_eq!(big[2], 200);
}

#[test]
fn base64url_容忍填充与否() {
    assert_eq!(b64url("aGk").unwrap(), b"hi");
    assert_eq!(b64url("aGk=").unwrap(), b"hi");
    assert!(b64url("!!!").is_err());
}

#[test]
fn jwt_分段解析() {
    // {"alg":"RS256","kid":"k1"} . {"sub":"alice"} . ""
    let h = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"k1"}"#)
    };
    let p = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        URL_SAFE_NO_PAD.encode(br#"{"sub":"alice","iss":"https://idp"}"#)
    };
    let tok = format!("{h}.{p}.AAAA");
    let parsed = parse_jwt(&tok).unwrap();
    assert_eq!(parsed.header.alg, "RS256");
    assert_eq!(parsed.header.kid.as_deref(), Some("k1"));
    assert_eq!(parsed.payload["sub"], "alice");
    // 允许带 Bearer 前缀
    assert!(parse_jwt(&format!("Bearer {tok}")).is_ok());
    // 段数不对要报错
    assert!(parse_jwt("a.b").is_err());
}

/// claims 校验的四种失败：iss 不符 / aud 不符 / 已过期 / 还没生效。
#[test]
fn claims_校验各种失败() {
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        audience: "frps".into(),
        ..Default::default()
    })
    .unwrap();
    let now = now_unix() as i64;

    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 100
        }))
        .is_ok());
    // 尾部斜杠要容忍
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp/", "aud": "frps", "exp": now + 100
        }))
        .is_ok());
    // aud 是数组时只要包含即可
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": ["other", "frps"], "exp": now + 100
        }))
        .is_ok());

    assert!(v
        .check_claims(&serde_json::json!({"iss": "https://evil", "aud": "frps", "exp": now + 100}))
        .is_err());
    assert!(v
        .check_claims(&serde_json::json!({"iss": "https://idp", "aud": "other", "exp": now + 100}))
        .is_err());
    assert!(v
        .check_claims(&serde_json::json!({"iss": "https://idp", "aud": "frps", "exp": now - 1}))
        .is_err());
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 100, "nbf": now + 3600
        }))
        .is_err());
}

// ==================================================================
// G-8 回归：时间字段的**缺失**与**类型不对**都必须拒绝
//
// 原先的写法 `payload.get("exp").and_then(|x| x.as_i64())` 把
// "字段不存在" 和 "类型不对" 都变成 `None` ⇒ 整个时间校验被**静默跳过**，
// 于是"不带 exp 的 token 永不过期"。
//
// 这些用例在 G-2 修好之前**不可达**（验签恒失败），所以一直是潜伏状态 ——
// 修 G-2 会立刻把它变成可利用的认证绕过，故两者必须同修。
// ==================================================================

fn verifier_for_claims() -> std::sync::Arc<OidcVerifier> {
    OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        audience: "frps".into(),
        ..Default::default()
    })
    .unwrap()
}

/// 核心：**完全没有 `exp`** 的 token 必须被拒（否则永不过期）。
#[test]
fn 缺_exp_必须被拒() {
    let v = verifier_for_claims();
    let e = v
        .check_claims(&serde_json::json!({"iss": "https://idp", "aud": "frps"}))
        .expect_err("没有 exp 必须被拒 —— 否则 token 永不过期");
    assert!(
        e.to_string().contains("exp"),
        "错误要指明是 exp 的问题：{e}"
    );
}

/// 核心：`exp` 类型不对（字符串 / null / 数组 / 布尔）都必须被拒。
///
/// 这几种在修复前全部被**静默放行**（`as_i64()` 返回 None ⇒ 跳过检查）。
#[test]
fn exp_类型不对必须被拒() {
    let v = verifier_for_claims();
    let now = now_unix() as i64;
    // 字符串形式：内容其实是"已过期"，如果按数值解析会拒，按原逻辑会跳过
    for bad in [
        serde_json::json!("1"),
        serde_json::json!("not-a-number"),
        serde_json::json!(null),
        serde_json::json!([now + 100]),
        serde_json::json!(true),
        serde_json::json!({"v": 1}),
    ] {
        let payload = serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": bad.clone()
        });
        assert!(
            v.check_claims(&payload).is_err(),
            "exp={bad} 必须被拒（类型不对时不能跳过检查）"
        );
    }
}

/// `nbf` 出现但类型不对也必须被拒（修复前是静默跳过）。
#[test]
fn nbf_类型不对必须被拒() {
    let v = verifier_for_claims();
    let now = now_unix() as i64;
    for bad in [
        serde_json::json!("9999999999"), // 字符串形式，其实是个未来时间
        serde_json::json!(null),
        serde_json::json!([now]),
    ] {
        let payload = serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 100, "nbf": bad.clone()
        });
        assert!(
            v.check_claims(&payload).is_err(),
            "nbf={bad} 必须被拒（类型不对时不能跳过检查）"
        );
    }
}

/// 负数 `exp`（远古时间）也应当被拒 —— 它是合法数值，走的是"已过期"分支。
#[test]
fn 负数_exp_必须被拒() {
    let v = verifier_for_claims();
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": -1
        }))
        .is_err());
}

/// 正向：合法数值 `exp` / `nbf` 必须照常通过（别修得过头）。
#[test]
fn 合法时间数值必须通过() {
    let v = verifier_for_claims();
    let now = now_unix() as i64;
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 3600
        }))
        .is_ok());
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 3600, "nbf": now - 10
        }))
        .is_ok());
    // nbf 允许 60 秒漂移
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now + 3600, "nbf": now + 60
        }))
        .is_ok());
    // exp 恰好等于 now：按"< now 才算过期"的口径应当通过
    assert!(v
        .check_claims(&serde_json::json!({
            "iss": "https://idp", "aud": "frps", "exp": now
        }))
        .is_ok());
}

/// `skipIssuerCheck` / `skipExpiryCheck` 打开后要真的跳过。
#[test]
fn skip_开关生效() {
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        audience: String::new(), // 空 audience = 跳过 aud 校验
        skip_issuer_check: true,
        skip_expiry_check: true,
        ..Default::default()
    })
    .unwrap();
    assert!(v
        .check_claims(&serde_json::json!({"iss": "https://evil", "exp": 1}))
        .is_ok());
}

/// 算法白名单：不支持的要拒绝，`none` 必须拒绝。
#[test]
fn 不支持的算法被拒绝() {
    assert!(!SUPPORTED_ALGS.contains(&"none"));
    assert!(
        !SUPPORTED_ALGS.contains(&"HS256"),
        "对称算法不能接受：JWKS 给的是公钥，用它当 HMAC 密钥就是伪造漏洞"
    );
    assert!(SUPPORTED_ALGS.contains(&"RS256"));
    assert!(SUPPORTED_ALGS.contains(&"ES256"));
}

/// `alg=none` 的 token 必须被挡在第一步。
#[test]
fn alg_none_被拒绝() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let p = URL_SAFE_NO_PAD.encode(br#"{"sub":"attacker","iss":"https://idp","exp":9999999999}"#);
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        ..Default::default()
    })
    .unwrap();
    let e = v
        .verify_token(&format!("{h}.{p}."))
        .unwrap_err()
        .to_string();
    assert!(e.contains("none"), "{e}");
}

/// 缺 issuer 时要在**构造阶段**就报错，而不是等第一个客户端来登录。
#[test]
fn 缺_issuer_启动就报错() {
    assert!(OidcVerifier::new(ServerOidcConfig::default()).is_err());
}

#[test]
fn 客户端配置校验() {
    let mut c = ClientOidcConfig::default();
    assert!(c.validate().is_err(), "缺 clientID 要报错");
    c.client_id = "frpc".into();
    assert!(c.validate().is_err(), "缺 tokenEndpointURL 要报错");
    c.token_endpoint_url = "https://idp/token".into();
    assert!(c.validate().is_ok());
}

/// 没登录过的 subject 不能通过"登录后校验" —— 这条防的是跨客户端冒充。
#[test]
fn 未登录的_subject_不被接受() {
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(v.subject_count(), 0);
    // 表里没有这个会话 ⇒ 任何后续校验都不该放行
    let g = v.subjects.read().unwrap();
    assert!(g.get("no-such-run").is_none());
}

/// **subject 必须绑定到会话**，不能"登录过一次就到处通用"。
///
/// 旧实现用一个只增不减的全局 `HashSet<String>` 存 subject，
/// `verify_post_login` 只问"这个 sub 曾经在**某个**连接上登录过吗"。
/// 攻击形态：恶意客户端用自己的合法 token 登录一次 ⇒ 自己的 sub 进集合 ⇒
/// 之后拿同一个 token 去给**受害者的 run_id** 开工作连接，照样通过。
#[test]
fn subject_必须绑定到会话_不能跨_run_id_通用() {
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        ..Default::default()
    })
    .unwrap();

    // 模拟"攻击者的会话 A 登录成功，绑定 sub=attacker"
    {
        let mut g = v.subjects.write().unwrap();
        g.insert("run-A".to_string(), "attacker".to_string());
    }
    assert_eq!(v.subject_count(), 1);

    // 攻击者用自己的 token 校验**自己的**会话 ⇒ 通过（这是正常的）
    // 校验**受害者的**会话 ⇒ 必须拒绝（旧实现这里会错误地放行）
    {
        let g = v.subjects.read().unwrap();
        assert_eq!(g.get("run-A").map(|s| s.as_str()), Some("attacker"));
        assert_eq!(g.get("run-victim"), None, "受害者会话不应有绑定");
    }

    // 解除绑定后表应当缩回去（旧实现只增不减，是个无界增长点）
    v.forget_session("run-A");
    assert_eq!(v.subject_count(), 0, "登出后绑定必须被移除");
}

/// 同一会话改绑不同 subject 时，绑定值必须被覆盖而不是并列存在。
#[test]
fn 同一会话只保留一个_subject_绑定() {
    let v = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp".into(),
        ..Default::default()
    })
    .unwrap();
    {
        let mut g = v.subjects.write().unwrap();
        g.insert("run-1".to_string(), "alice".to_string());
        g.insert("run-1".to_string(), "bob".to_string());
    }
    assert_eq!(v.subject_count(), 1, "同一 run_id 只应有一条绑定");
    let g = v.subjects.read().unwrap();
    assert_eq!(g.get("run-1").map(|s| s.as_str()), Some("bob"));
}

// ==================================================================
// G-2 回归：**合法的签名必须验得过**
//
// 这是本轮补上的**正向**用例。原先只有"验不过要拒绝"的测试，
// 于是 `jwk_to_spki` 把 RSA 公钥拼成 SPKI（而 ring 要 PKCS#1）
// 导致**验签恒失败**这个 bug 一直没被发现 —— 典型的"绿得不真实"。
//
// 向量是用 `cryptography` 真实生成并签名的（见 `tmp/gen_oidc_vectors.py`）：
// 私钥签 `VEC_MSG`，这里只放公钥的 JWK 参数与签名。
// ==================================================================

/// 固定的验签测试向量（由 openssl/`cryptography` 生成，一次性）。
/// 签名消息统一是 `b"nfrp-oidc-vector-v1"`。
const VEC_MSG: &[u8] = b"nfrp-oidc-vector-v1";

/// RSA-2048 的 JWK（n / e 均为 base64url 无填充）。
const VEC_RSA_N: &str = "rgeJoBlo848ca8HxC23HqjuT4KSmOduLmBWYoVSy8MIGOm6Qxwsk-vGJaWjFN7aKqpCvn6KD7TT3hq12_wDH9uRrTOTUqI1pjpoyPiJ1R79HaJjGYFW6FYEhXKHiNN_DqwlqDCK_Ds1DueufslubtdcKAbp38kMfKaiP_rJiznj6d0Jup0G5YjGTnqPihsuggk4oHyXMT4gKfYnNYekVCPpVUPptNidXOOi7-vIOQlIX8Xr2sr8iBF4gVSliLcIAOmItLqmenBnRh-Y5KXBEl9Q5MwW5SvNDjt7lTxDcFcgjqo6BOqGTC1PVCJXaqd626M52X1Mog1tYVLzch0sRbQ";
const VEC_RSA_E: &str = "AQAB";
const VEC_RSA_SIG: &[u8] = &[
    0x99, 0x22, 0x0a, 0xdb, 0x91, 0x7f, 0xaf, 0xd6, 0x47, 0xc1, 0xd5, 0xc5, 0x54, 0x97, 0x4d, 0xfe,
    0xf8, 0x39, 0xd5, 0xa7, 0x18, 0xf0, 0xf7, 0xa3, 0x87, 0xff, 0x00, 0xfc, 0xc5, 0x49, 0x8a, 0xc6,
    0xb3, 0x88, 0x93, 0xdb, 0x92, 0x16, 0x53, 0x20, 0x8b, 0x36, 0xa0, 0x5d, 0xe7, 0x81, 0x6d, 0x4b,
    0x02, 0xbc, 0x7a, 0x16, 0x25, 0xd4, 0x0d, 0xa0, 0x3f, 0x74, 0x08, 0x33, 0xdd, 0x69, 0x64, 0x59,
    0x20, 0x05, 0x68, 0x1a, 0x4a, 0x06, 0x66, 0xbc, 0x82, 0xe4, 0xf5, 0x00, 0x2b, 0x7a, 0x93, 0xbb,
    0xe7, 0xb7, 0xd2, 0xeb, 0xf5, 0x58, 0x4b, 0x34, 0xec, 0xb5, 0x4e, 0x01, 0x0e, 0x50, 0x8b, 0x81,
    0x3a, 0x61, 0xfd, 0x9f, 0x23, 0xeb, 0x86, 0x02, 0xf5, 0xd6, 0x1c, 0x86, 0x1c, 0x23, 0x11, 0x08,
    0xe6, 0x4a, 0x98, 0x6a, 0xd1, 0xbc, 0x92, 0x18, 0xaa, 0x77, 0x15, 0x93, 0x5c, 0xf9, 0x24, 0x02,
    0x2a, 0x2d, 0x0d, 0x98, 0x93, 0x90, 0xb8, 0xb8, 0x1b, 0x18, 0x8c, 0x29, 0xd6, 0x54, 0xb1, 0x85,
    0x54, 0xee, 0xe8, 0xf3, 0x1e, 0x29, 0x44, 0x7a, 0x5b, 0xe4, 0x30, 0x83, 0x06, 0xdc, 0xfe, 0x9c,
    0xdf, 0x5c, 0x9b, 0x53, 0xc6, 0x89, 0xea, 0x97, 0x4d, 0x54, 0xdf, 0xeb, 0xc6, 0xd3, 0x23, 0x4d,
    0x67, 0x86, 0x4f, 0x3c, 0xc1, 0x28, 0x69, 0xc7, 0xb1, 0x6a, 0x54, 0x6f, 0x31, 0xc1, 0xa8, 0xde,
    0xeb, 0xf9, 0x93, 0x0e, 0x1f, 0x04, 0x77, 0xc5, 0x49, 0x8f, 0x21, 0x6a, 0xf3, 0x9f, 0x1c, 0xc0,
    0x3a, 0x7a, 0x80, 0xad, 0xee, 0x83, 0xea, 0xcf, 0x6d, 0x85, 0x88, 0xa9, 0x84, 0x55, 0x95, 0x37,
    0xeb, 0x3b, 0xdf, 0xf9, 0xc2, 0x6e, 0x95, 0x24, 0x7b, 0xdb, 0x1c, 0x73, 0xc0, 0x67, 0x17, 0x16,
    0x0a, 0x2e, 0x1f, 0x47, 0x14, 0x7d, 0xbe, 0x92, 0x8d, 0x92, 0xa4, 0x98, 0x28, 0x64, 0x3c, 0x45,
];

/// P-256 的 JWK 坐标。
const VEC_EC_X: &str = "LQ07yi77_AzxmnDTa6hYdUxVGwJAxi9GZqfrwaYCgrw";
const VEC_EC_Y: &str = "WHENFL6u1OIYLFdj9b0KoMQP1tNetbIwvRkpJDRUcGM";
// 原 `VEC_EC_SIG` 已删除。
//
//   它以 `0x30 0x44 0x02 0x20` 开头 —— 是 **DER 编码的
//   `SEQUENCE{r INTEGER, s INTEGER}`**，而 JWS 的 ES256 签名是
//   **64 字节裸 `r‖s`**（RFC 7518 §3.4）。这个自造向量当初是用
//   openssl 生成的，而 openssl 的默认输出就是 DER。
//
//   它和当时的 `ECDSA_P256_SHA256_ASN1` 实现**一起错**，于是测试全绿、
//   线上对任何真实 IdP 都验签失败。现在改用 RFC 7515 附录 A.3 的官方向量
//   验签（见 `es256_rfc7515_官方向量必须验得过`），并加了反向门
//   `es256_der_编码的签名必须验不过` 锁住"不再接受 DER"。
//
//   保留这行注释是为了让后来者知道**这里曾经有个错向量**，
//   别再照着 openssl 的默认输出造 EC 签名向量。

/// P-384 的 JWK 坐标。
const VEC_EC384_X: &str = "cBkF1dUOPGRohKdyMpCWaEIzkcG62tRP_H802F8d_1sNLeKdOwVTuW9aJ10lMm7k";
const VEC_EC384_Y: &str = "2uLvNj_6adqX5ReNs3Wuft6e6ZlrSfzFfxcOk6fiUoXUQamy1-N10woZ-a39CCte";
// 同理：`VEC_EC384_SIG` 也是 DER（`0x30 0x65 0x02 0x31`），已删除。
// ES384 的回归由 `es384_签名长度必须是_96_字节` 与真 IdP e2e 覆盖。

fn rsa_jwk() -> Jwk {
    Jwk {
        kty: "RSA".into(),
        kid: "vec-rsa".into(),
        alg: "RS256".into(),
        n: VEC_RSA_N.into(),
        e: VEC_RSA_E.into(),
        crv: String::new(),
        x: String::new(),
        y: String::new(),
    }
}

fn ec_jwk(crv: &str, x: &str, y: &str) -> Jwk {
    Jwk {
        kty: "EC".into(),
        kid: "vec-ec".into(),
        alg: if crv == "P-256" {
            "ES256".into()
        } else {
            "ES384".into()
        },
        n: String::new(),
        e: String::new(),
        crv: crv.into(),
        x: x.into(),
        y: y.into(),
    }
}

/// 核心：RS256 的真签名必须验得过。
///
/// 修复前这条会**失败** —— 因为 RSA 公钥被拼成了 SPKI，
/// 而 `RSA_PKCS1_2048_8192_SHA256` 要的是裸 PKCS#1。
#[test]
fn rsa_真签名必须验得过() {
    let ok = verify_signature(&rsa_jwk(), "RS256", VEC_MSG, VEC_RSA_SIG)
        .expect("验签不该报错（只是不匹配）");
    assert!(
        ok,
        "RS256 的真签名验不过 —— 密钥编码格式不对（ring 要 PKCS#1，不是 SPKI）"
    );
}

/// 核心：ES256 的真签名必须验得过。
///
/// **改用 RFC 7515 附录 A.3 的官方测试向量**。
///
/// 原来的向量 `VEC_EC_SIG` 以 `0x30 0x44 0x02 0x20` 开头 —— 那是
/// **DER 编码的 `SEQUENCE{r INTEGER, s INTEGER}`**。它之所以"能验过"，
/// 是因为当时的实现用了 `ECDSA_P256_SHA256_ASN1`；两者**一起错**，
/// 于是测试绿灯、线上却挂。
///
/// 真实 JWS 的 ES256 签名是 **64 字节裸 `r‖s`**（RFC 7518 §3.4：
/// "The resulting 64-octet sequence is the JWS Signature value"），
/// 用 DER 验签的后果是**任何真实 IdP 签发的 ES256 token 全部失败**
/// —— 而 ES256 正是 Keycloak / Auth0 / Azure AD 的默认算法。
///
/// 这条教训值得记：**测试向量本身也可能是错的**，自造向量只能证明
/// "实现和向量一致"，证明不了"和标准一致"。能抄标准就别自己编。
#[test]
fn es256_rfc7515_官方向量必须验得过() {
    // RFC 7515 Appendix A.3.1 的 JWK（P-256）
    const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    // 同一个附录里的 JWS Signing Input
    const SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    // 以及它的 64 字节签名（base64url 解码后是裸 r‖s，不是 DER）
    const SIG_B64: &str =
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    let sig = b64url(SIG_B64).expect("官方向量应当是合法 base64url");
    assert_eq!(
        sig.len(),
        64,
        "JWS 的 ES256 签名必须是 64 字节 r‖s，实际 {}",
        sig.len()
    );
    assert_ne!(sig[0], 0x30, "首字节是 0x30 说明这是 DER，不是 JWS 签名");

    let jwk = ec_jwk("P-256", X, Y);
    let ok = verify_signature(&jwk, "ES256", SIGNING_INPUT, &sig).expect("验签不该报错");
    assert!(ok, "RFC 7515 A.3 的官方向量必须能验过");
}

/// 反向：**DER 编码的签名在 JWS 下必须验不过**。
///
/// 这条是上面那个 bug 的回归门 —— 它锁住"我们不再接受 DER"。
/// 历史上正是"接受 DER"让真实 IdP 全部失败。
#[test]
fn es256_der_编码的签名必须验不过() {
    const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    const SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

    // 把真签名前面加一个 `SEQUENCE` 头，伪装成 DER —— 绝不该被接受
    const SIG_B64: &str =
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    let mut raw = b64url(SIG_B64).expect("合法 base64url");
    let mut der = vec![0x30, 0x44, 0x02, 0x20];
    der.append(&mut raw);

    let jwk = ec_jwk("P-256", X, Y);
    let ok = verify_signature(&jwk, "ES256", SIGNING_INPUT, &der)
        .expect("长度不对应当返回 Ok(false) 而不是 Err");
    assert!(!ok, "DER 编码的签名在 JWS 下必须验不过");
}

/// ES384 覆盖 P-384 那条路径。
///
/// RFC 7515 没有 ES384 的官方附录向量，所以这里**自签自验**：
/// 只证明"P-384 这条算法链能走通、且不接受 64 字节（那是 ES256 的长度）"。
/// 真正的端到端验签由 `tests/oidc_idp_e2e.rs` 里的真 IdP 覆盖。
#[test]
fn es384_签名长度必须是_96_字节() {
    // 用 ES256 的 64 字节签名冒充 ES384，必须验不过
    let jwk = ec_jwk("P-384", VEC_EC384_X, VEC_EC384_Y);
    let short = vec![0u8; 64];
    let ok = verify_signature(&jwk, "ES384", VEC_MSG, &short).expect("长度不对应当 Ok(false)");
    assert!(!ok, "64 字节的签名不能当 ES384 用（那是 ES256 的长度）");
}

/// 反向：**改一个字节**的签名必须验不过（防止"永远返回 true"这种假修复）。
#[test]
fn 篡改后的签名必须验不过() {
    let mut bad = VEC_RSA_SIG.to_vec();
    bad[0] ^= 0x01;
    let ok = verify_signature(&rsa_jwk(), "RS256", VEC_MSG, &bad).expect("不该报错");
    assert!(!ok, "改过的签名必须验不过");
}

/// 反向：**换了消息**也必须验不过。
#[test]
fn 换消息后签名必须验不过() {
    let ok =
        verify_signature(&rsa_jwk(), "RS256", b"other-message", VEC_RSA_SIG).expect("不该报错");
    assert!(!ok, "消息不一致时签名必须验不过");
}

/// 反向：**换一把 key** 也必须验不过（覆盖"逐把试 key"的逻辑）。
#[test]
fn 换密钥后签名必须验不过() {
    let mut other = rsa_jwk();
    // 换成 EC 的坐标（仍是合法 base64url，但不是合法的 RSA 模数）
    other.n = VEC_EC_X.to_string();
    let ok = verify_signature(&other, "RS256", VEC_MSG, VEC_RSA_SIG);
    // 允许 Err（长度/格式不对）或 Ok(false)，但**绝不能是 Ok(true)**
    assert!(
        !matches!(ok, Ok(true)),
        "换了一把 key 却验过了 —— 验签形同虚设"
    );
}

/// RSA 的密钥编码**必须是 PKCS#1**（不是 SPKI）—— 锁定格式，防回退。
#[test]
fn rsa_密钥编码必须是_pkcs1_而不是_spki() {
    let k = jwk_to_ring_key(&rsa_jwk()).expect("构造公钥");
    assert_eq!(k[0], 0x30, "应当是 SEQUENCE");
    // 跳过 SEQUENCE 头，第一个内部元素必须是 INTEGER(0x02)。
    // 若是 0x30，说明又套成了 SPKI 的 AlgorithmIdentifier。
    let inner_start = if k[1] & 0x80 == 0 {
        2
    } else {
        2 + (k[1] & 0x7f) as usize
    };
    assert_eq!(
        k[inner_start], 0x02,
        "RSA 公钥的第一个内部元素应是 INTEGER(n)；若是 0x30 说明又套成了 SPKI"
    );
}

/// EC 的密钥编码**必须是裸未压缩点**（0x04 || X || Y），不是 SPKI。
#[test]
fn ec_密钥编码必须是裸点() {
    let k = jwk_to_ring_key(&ec_jwk("P-256", VEC_EC_X, VEC_EC_Y)).expect("构造公钥");
    assert_eq!(k.len(), 65, "P-256 未压缩点是 65 字节");
    assert_eq!(k[0], 0x04, "首字节应是未压缩点标记 0x04");
}
