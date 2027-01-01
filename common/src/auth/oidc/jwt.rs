use super::*;

// ---------------------------------------------------------------------------
// JWT 解析
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
pub(crate) struct JwtHeader {
    #[serde(default)]
    pub(crate) alg: String,
    #[serde(default)]
    pub(crate) kid: Option<String>,
}

pub(crate) struct ParsedJwt {
    pub(crate) header: JwtHeader,
    pub(crate) header_b64: String,
    pub(crate) payload_b64: String,
    pub(crate) payload: serde_json::Value,
    pub(crate) signature: Vec<u8>,
}

pub(crate) fn parse_jwt(token: &str) -> Result<ParsedJwt> {
    // 允许 `Bearer ` 前缀 —— 有些 IdP / 网关会把 Authorization 头的整串给过来
    let token = token.trim().strip_prefix("Bearer ").unwrap_or(token.trim());
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        bail!("不是合法的 JWT（应当有 3 段，实际 {} 段）", parts.len());
    }
    let header_bytes = b64url(parts[0]).context("JWT header 不是合法 base64url")?;
    let payload_bytes = b64url(parts[1]).context("JWT payload 不是合法 base64url")?;
    let signature = b64url(parts[2]).context("JWT 签名不是合法 base64url")?;

    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).context("JWT header 不是合法 JSON")?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).context("JWT payload 不是合法 JSON")?;
    Ok(ParsedJwt {
        header,
        header_b64: parts[0].to_string(),
        payload_b64: parts[1].to_string(),
        payload,
        signature,
    })
}

/// base64url 解码，容忍带/不带 `=` 填充两种写法。
pub(crate) fn b64url(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .or_else(|_| URL_SAFE.decode(s.as_bytes()))
        .map_err(|e| anyhow!("{e}"))
}

/// 用一把 JWK 验签；返回 `Ok(true)` 表示签名有效。
pub(crate) fn verify_signature(jwk: &Jwk, alg: &str, message: &[u8], sig: &[u8]) -> Result<bool> {
    use ring::signature::UnparsedPublicKey;

    let key_bytes = jwk_to_ring_key(jwk)?;
    let key = UnparsedPublicKey::new(pick_algorithm(jwk, alg)?, key_bytes);
    // 签名不匹配是**预期内**的结果：JWKS 里可能有多把 key，要逐把试，
    // 试错不能当错误往上抛（否则第一把没试中就把整次校验判死了）。
    Ok(key.verify(message, sig).is_ok())
}

/// 按 JWK 类型与 alg 选 ring 的验签算法。
///
/// **这些算法要的密钥编码各有不同**，
/// 必须与 [`jwk_to_ring_key`] 产出的格式严格配对，否则验签**恒失败**：
///
/// | 算法 | ring 期望的密钥编码 |
/// |---|---|
/// | `RSA_PKCS1_*` / `RSA_PSS_*` | **PKCS#1** `RSAPublicKey`（`SEQUENCE{n,e}`），**不是** SPKI |
/// | `ECDSA_P256_*` / `ECDSA_P384_*` | **裸的未压缩点** `0x04‖X‖Y`，**不是** SPKI |
pub(crate) fn pick_algorithm(
    jwk: &Jwk,
    alg: &str,
) -> Result<&'static dyn ring::signature::VerificationAlgorithm> {
    use ring::signature as s;
    let kty = jwk.kty.to_ascii_uppercase();
    let a = match (kty.as_str(), alg.to_ascii_uppercase().as_str()) {
        ("RSA", "RS256") => &s::RSA_PKCS1_2048_8192_SHA256 as &dyn s::VerificationAlgorithm,
        ("RSA", "RS384") => &s::RSA_PKCS1_2048_8192_SHA384,
        ("RSA", "RS512") => &s::RSA_PKCS1_2048_8192_SHA512,
        ("RSA", "PS256") => &s::RSA_PSS_2048_8192_SHA256,
        ("RSA", "PS384") => &s::RSA_PSS_2048_8192_SHA384,
        ("RSA", "PS512") => &s::RSA_PSS_2048_8192_SHA512,
        //   ES256 / ES384 原先用 `*_ASN1`，而 JWS 的签名格式**不是 DER**。
        //
        //   RFC 7518 §3.4 写得很明确：
        //   > Turn R and S into octet sequences in big-endian order…
        //   > Concatenate the two octet sequences in the order R and then S.
        //   > The resulting 64-octet sequence is the JWS Signature value.
        //
        //   验证侧也要求：
        //   > The JWS Signature value MUST be a 64-octet sequence.
        //   > If it is not a 64-octet sequence, the validation has failed.
        //
        //   即 ES256 的签名是 **64 字节裸 `r‖s`**（ES384 是 96 字节），
        //   而不是 `SEQUENCE{r INTEGER, s INTEGER}` 的 DER 编码。
        //   用 `ASN1` 验证的后果：**任何真实 IdP 签发的 ES256 token 全部验签失败**
        //   —— 而 ES256 恰恰是 Keycloak / Auth0 / Azure AD 的默认算法。
        //
        //   为什么之前 27 条 OIDC 单测没抓到：它们全是纯函数级
        //   （DER 编码、base64url、JWT 分段），**从来没有用真签名跑过一遍**。
        //   这条是 `common/tests/oidc_idp_e2e.rs` 起真 IdP 之后才暴露的。
        ("EC", "ES256") => &s::ECDSA_P256_SHA256_FIXED,
        ("EC", "ES384") => &s::ECDSA_P384_SHA384_FIXED,
        (k, a) => bail!("JWKS 的 kty={k} 不支持算法 {a}"),
    };
    Ok(a)
}

/// 把 JWK 转成 **ring 期望的**公钥编码（DER / 点）。
///
/// 本函数原名叫 `jwk_to_spki`，
/// **注释还写着"ring 需要这个格式"，但对 RSA 恰恰相反** ——
/// ring 的 `RSA_PKCS1_2048_8192_SHA256`（以及 `RSA_PSS_*`）要的是
/// **裸的 PKCS#1 `RSAPublicKey`**，而不是外面又包了一层 `AlgorithmIdentifier`
/// 的 `SubjectPublicKeyInfo`。EC 同理：`ECDSA_P256_SHA256_ASN1` 要的是
/// **裸的未压缩点**，不是 SPKI。
///
/// 后果是 **OIDC 验签对任何合法 IdP 都恒失败** —— 整个 OIDC 认证功能不可用。
///
/// 实测（真 RSA-2048 密钥 + 真签名，`tmp/audit4-verify-G2.py`）：
///
/// ```text
/// --- RSA_PKCS1_2048_8192_SHA256 ---
/// SPKI   (仓库原先给的格式): ring 拒绝 -> Unspecified
/// PKCS#1 (ring 期望的格式)  : 被 ring 接受（且签名有效）
/// ```
///
/// 之所以一直没被发现，是因为测试只覆盖了"验不过要拒绝"这个方向，
///   **没有一条测试断言"合法的签名要验得过"** —— 典型的"绿得不真实"。
///   本函数修完后，下面 `oidc_verify_roundtrip` 补上了正向用例。
pub(crate) fn jwk_to_ring_key(jwk: &Jwk) -> Result<Vec<u8>> {
    match jwk.kty.to_ascii_uppercase().as_str() {
        "RSA" => {
            let n = b64url(&jwk.n).context("JWK 的 n 不是合法 base64url")?;
            let e = b64url(&jwk.e).context("JWK 的 e 不是合法 base64url")?;
            // 只返回 PKCS#1 的 `SEQUENCE { n INTEGER, e INTEGER }`，
            //   **不再**套 `AlgorithmIdentifier` + `BIT STRING` 那层 SPKI。
            Ok(der::seq(&[&der::int(&n), &der::int(&e)]))
        }
        "EC" => {
            let x = b64url(&jwk.x).context("JWK 的 x 不是合法 base64url")?;
            let y = b64url(&jwk.y).context("JWK 的 y 不是合法 base64url")?;
            // 曲线白名单：只实现了 P-256 / P-384（对应 ring 的
            // `ECDSA_P256_SHA256_ASN1` / `ECDSA_P384_SHA384_ASN1`）。
            match jwk.crv.as_str() {
                "P-256" | "P-384" => {}
                other => bail!("不支持的 EC 曲线 {other}（实现了 P-256 / P-384）"),
            }
            if x.len() != y.len() {
                bail!(
                    "JWK 的 x/y 长度不一致（x={} y={}）—— 不是合法的 EC 点",
                    x.len(),
                    y.len()
                );
            }
            // 只返回**未压缩点** `0x04 ‖ X ‖ Y`，不套 SPKI。
            let mut point = Vec::with_capacity(1 + x.len() + y.len());
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Ok(point)
        }
        other => bail!("不支持的 JWK kty={other}（实现了 RSA / EC）"),
    }
}

/// 一点点 DER 编码 —— 只够构造 PKCS#1 `RSAPublicKey`。
pub(crate) mod der {
    /// TLV：tag + 长度 + 内容。
    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 6);
        out.push(tag);
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut len_bytes = Vec::new();
            let mut v = n;
            while v > 0 {
                len_bytes.insert(0, (v & 0xff) as u8);
                v >>= 8;
            }
            out.push(0x80 | len_bytes.len() as u8);
            out.extend_from_slice(&len_bytes);
        }
        out.extend_from_slice(content);
        out
    }

    pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    /// DER INTEGER：大端、去前导零，最高位为 1 时补一个 0x00（否则会被当成负数）。
    pub fn int(be: &[u8]) -> Vec<u8> {
        let mut i = 0;
        while i + 1 < be.len() && be[i] == 0 {
            i += 1;
        }
        let body = &be[i..];
        if body.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
            let mut v = Vec::with_capacity(body.len() + 1);
            v.push(0);
            v.extend_from_slice(body);
            return tlv(0x02, &v);
        }
        tlv(0x02, body)
    }

    /// OBJECT IDENTIFIER：点分十进制 → DER。
    ///
    /// 修完 SPKI/PKCS#1 的格式错配后，生产路径**不再构造
    /// SPKI**，于是本函数只被它自己的编码测试用到。留着是为了那个"DER 编码
    /// 是否正确"的回归价值（将来若有人真要拼 SPKI，别再踩一遍）；
    /// 用 `#[cfg(test)]` 明确标注它不在生产路径上，避免又变成"看起来在用"的死代码。
    #[cfg(test)]
    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').filter_map(|s| s.parse().ok()).collect();
        assert!(arcs.len() >= 2, "OID 至少要有两段：{dotted}");
        let mut body = Vec::new();
        push_base128(&mut body, arcs[0] * 40 + arcs[1]);
        for a in &arcs[2..] {
            push_base128(&mut body, *a);
        }
        tlv(0x06, &body)
    }

    /// 128 进制变长编码（DER 的 OID 用这个）。
    #[cfg(test)]
    pub(crate) fn push_base128(out: &mut Vec<u8>, mut v: u64) {
        let mut buf = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            buf.insert(0, ((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.extend_from_slice(&buf);
    }
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// JSON 值的类型名（只为把错误信息写清楚 —— "exp 不是数值（实际是 string）"
/// 比"exp 不合法"有用得多）。
pub(crate) fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}
