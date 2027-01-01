use super::*;

// NLink 扩展层（编译期可关：关掉时下面所有 `#[cfg]` 分支都不存在）

/// 缓冲区上限，避免对端恶意灌数据。
pub(super) const MAX_BUFFER: usize = 8 * 1024 * 1024;

/// 解密后明文的缓冲上限。
///
/// 与 [`MAX_BUFFER`] 同量级：`plain` 是"已解密、还没被上层取走"的字节，
/// 正常运行时它几乎是空的（上层每条消息都会取走）。真堆到这个量级
/// 只可能是对端在灌数据 ⇒ 断开。
pub(crate) const MAX_PLAIN: usize = 8 * 1024 * 1024;

/// 服务端在**登录阶段**明确拒绝本次连接（令牌错、用户被禁用、协议不兼容…）。
///
/// 为什么必须是**类型化**错误：客户端要据此区分两件完全不同的事 ——
///
/// * **连不上**（`dial` 失败、DNS 没就绪、代理/KCP 通道未起、服务端还没监听）：
///   开机自启时极常见，重试就会好，必须退避重试；
/// * **被拒绝**（服务端已经回包，且明确说"不行"）：重试不会变，继续重试只会
///   把配置错误藏起来，应按 `loginFailExit` 退出。
///
/// 两者原先都只是 `anyhow!("登录失败: …")` 字符串，客户端无法区分，只能按
/// `loginFailExit` 一刀切 —— 于是开机时网络慢一点进程就退出且不再重连。
#[derive(Debug, Clone)]
pub struct LoginRejected {
    /// 服务端给出的原文（或登录阶段的协议错误说明）。
    pub message: String,
}

impl std::fmt::Display for LoginRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "服务端拒绝登录：{}", self.message)
    }
}

impl std::error::Error for LoginRejected {}

/// 构造一个 [`LoginRejected`]（保留原文，客户端会原样打给用户）。
pub(crate) fn login_rejected(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(LoginRejected {
        message: message.into(),
    })
}

/// v2 的控制通道加密状态（AES-256-GCM AEAD 帧流，`golib/crypto/aead_stream.go`）。
///
/// 单独成结构体并装箱，理由见 [`ControlCrypto`]。
struct V2Crypto {
    writer: AeadWriter,
    reader: AeadReader,
}

/// 控制通道的加密状态。
///
/// 三条状态互斥，对应"握手明文期 / v1 登录后 / v2 登录后"。
///
/// 两个加密变体内的密码学状态都有一两 KB（AES 轮密钥展开 + 收发缓冲区），
/// 而一条连接只持有一份、生命周期与连接等长，所以统一装箱：
/// 否则 `FrpConn` 每条连接都要多背 1.6 KB 的枚举体量，
/// **而且明文态（工作连接/visitor 连接，数量远多于控制连接）也得跟着背**。
enum ControlCrypto {
    /// 明文：v1 登录前的握手阶段，以及所有工作连接/visitor 连接。
    None,
    /// v1：AES-128-CFB 流密码（`golib/crypto`）。
    V1(Box<v1::CryptoStream>),
    /// v2：AES-256-GCM AEAD 帧流。
    V2(Box<V2Crypto>),
}

/// 一条 frp 连接（v1 或 v2）。
///
/// 握手阶段为明文，握手成功后按协议切换加密：
/// v1 用 [`FrpConn::enable_v1_crypto`]，v2 用 [`FrpConn::upgrade`]。
pub struct FrpConn {
    stream: BoxStream,
    /// 本连接使用的线协议。
    version: WireVersion,
    /// 从套接字读到的原始字节（加密阶段为密文）。
    pub(super) raw: Vec<u8>,
    /// 解密后的明文（仅加密阶段使用）。
    plain: Vec<u8>,
    crypto: ControlCrypto,
    /// UDP 报文用二进制编码（**v2** 握手协商结果），默认 JSON。
    udp_binary: bool,
    /// v1 下也用二进制 UDP 编码（私有能力协商结果），默认 JSON。
    v1_udp_binary: bool,
    /// NLink 扩展状态：**只有协商成功（服务端在 LoginResp 里回显）才存在**。
    nlink: Option<NLinkState>,
    /// `detect_version` 吃到的 preamble，等握手阶段取走。
    nlink_pending: Option<nlink::Preamble>,
}

/// 一条连接上的 NLink 状态。
///
/// 生命周期与连接等长；协商结果**中途不改**（这是约束 1 的要求：
/// 一次协商决定本次连接的全部行为）。
#[derive(Debug, Clone)]
pub struct NLinkState {
    /// 双方确认启用的能力（交集）。
    pub caps: nlink::Caps,
    /// 客户端进程级的 connection id（断线续传 / QUIC 迁移共用）。
    pub session: nlink::ConnectionId,
    /// 端到端 trace id。
    pub trace: nlink::TraceId,
    /// 客户端在 preamble 里是否要求续传。
    pub resume: bool,
    /// 客户端在 preamble 里出示的一次性续传令牌。
    ///
    /// 服务端专用：握手时从 preamble TLV 取出，交给续传校验。
    /// 客户端侧恒为 `None`（它持有的是**服务端下发**的令牌，不是自己带的）。
    pub resume_token: Option<String>,
    /// 抢占式取走的扩展帧（`recv_msg` 顺手收进来的）。
    pub inbox: Vec<nlink::Frame>,
}

impl NLinkState {
    pub fn new(caps: nlink::Caps, session: nlink::ConnectionId, trace: nlink::TraceId) -> Self {
        Self {
            caps,
            session,
            trace,
            resume: false,
            resume_token: None,
            inbox: Vec::new(),
        }
    }
}

/// `recv_event` 的返回：普通消息 / 扩展帧 / 对端关闭。
///
/// 为什么不让扩展帧伪装成 `FrpMessage`：那会污染消息枚举，所有 match 都得
/// 多一条永真分支。分开返回，控制循环只在需要时处理扩展帧。
///
/// `Msg` 里的 `FrpMessage` 有 584 字节，而扩展帧只有 32 字节 —— 枚举按最大
/// 变体开内存，若直接内联，**每一条**扩展帧事件都要按 584 字节搬运。装箱后
/// 两个变体都只剩一个指针，热路径（每条消息都会走这里）拷贝成本立降。
pub enum ConnEvent {
    Msg(Box<FrpMessage>),
    NLink(nlink::Frame),
    Closed,
}

impl FrpConn {
    pub fn new(stream: BoxStream, version: WireVersion) -> Self {
        Self {
            stream,
            version,
            raw: Vec::new(),
            plain: Vec::new(),
            crypto: ControlCrypto::None,
            udp_binary: false,
            v1_udp_binary: false,
            nlink: None,
            nlink_pending: None,
        }
    }

    /// 本连接的线协议。
    pub fn version(&self) -> WireVersion {
        self.version
    }

    /// 协商成功后的 NLink 状态；未协商时为 `None`。
    pub fn nlink(&self) -> Option<&NLinkState> {
        self.nlink.as_ref()
    }

    pub fn nlink_mut(&mut self) -> Option<&mut NLinkState> {
        self.nlink.as_mut()
    }

    /// 启用 NLink（**只能在服务端回显 / 客户端收到回显之后调用**）。
    pub fn enable_nlink(&mut self, state: NLinkState) {
        self.nlink = Some(state);
    }

    /// 服务端在 `detect_version` 里吃到的 preamble（未探测到则为 `None`）。
    pub fn take_preamble(&mut self) -> Option<nlink::Preamble> {
        self.nlink_pending.take()
    }

    /// 在读满 `n` 字节之前持续从套接字补数据。
    async fn fill_exact(&mut self, n: usize) -> Result<()> {
        while self.raw.len() < n {
            if !self.fill().await? {
                bail!("对端在读满 {n} 字节前就断开了（已读 {}）", self.raw.len());
            }
        }
        Ok(())
    }

    /// 解析 preamble 的固定部分 + TLV（魔术字已由调用方消费）。
    async fn read_nlink_preamble(&mut self) -> Result<nlink::Preamble> {
        // 固定部分去掉魔术字后是 28 字节：version(1)+caps(8)+flags(1)+sid(16)+tlv_len(2)
        let fixed = nlink::frame::PREAMBLE_FIXED - nlink::MAGIC.len();
        self.fill_exact(fixed).await?;
        let tlv_len = u16::from_be_bytes([self.raw[26], self.raw[27]]) as usize;
        if tlv_len > nlink::frame::MAX_FRAME {
            bail!("preamble 的 TLV 部分过长（{tlv_len}）");
        }
        self.fill_exact(fixed + tlv_len).await?;
        let pre = nlink::Preamble::decode_after_magic(&self.raw[..fixed + tlv_len])?;
        self.raw.drain(..fixed + tlv_len);
        Ok(pre)
    }

    /// 在**任何协议字节之前**写入一段原始字节（目前只有 NLink preamble 用）。
    ///
    /// 故意不复用 `write_bytes`：preamble 必须走明文，且必须在 v2 魔术字之前。
    pub async fn write_preamble(&mut self, pre: &nlink::Preamble) -> Result<()> {
        let raw = pre.encode();
        self.stream.write_all(&raw).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// 发送一条扩展帧。
    ///
    /// 未协商成功时**拒绝发送**：宁可报错，也不能让一条没有协商的连接
    /// 凭空出现扩展字节（对端会当成坏帧）。
    pub async fn send_nlink(&mut self, frame: &nlink::Frame) -> Result<()> {
        if self.nlink.is_none() {
            bail!("NLink 未协商成功，不能发送扩展帧");
        }
        let payload = frame.encode();
        if payload.len() > nlink::frame::MAX_FRAME {
            bail!("扩展帧过大（{} 字节）", payload.len());
        }
        match self.version {
            WireVersion::V2 => self.write_frame(nlink::V2_FRAME_TYPE, &payload).await,
            WireVersion::V1 => {
                // 与普通消息走同一条加密路径：登录后扩展帧也是密文。
                let raw = v1::encode_msg(nlink::V1_TYPE_BYTE, &payload);
                self.write_bytes(&raw).await
            }
        }
    }

    /// 探测并锁定线协议（仅服务端用）。
    ///
    /// 严格对照官方 `pkg/proto/wire/wire.go` 的 `CheckMagic`：
    /// 读满 8 字节，与 v2 魔术字逐字节比较；相同则**消费掉**这 8 字节走 v2，
    /// 不同则**原样留在缓冲区里**走 v1（那 8 字节本来就是 v1 的
    /// 类型字节 + 长度前缀）。
    ///
    /// 官方用 `libnet.NewSharedConnSize` 把已读的字节"塞回去"，这里等价地
    /// 让字节留在 `raw` 缓冲区，后续解析照常从 `raw` 开头继续。
    pub async fn detect_version(&mut self) -> Result<WireVersion> {
        // 一次性读满两者里更长的那个：`MAGIC_V2` 是 7 字节（`FRP\0\x02\r\n`），
        // NLink 魔术字是 8 字节（`NFRPLNK1`）。只按 `MAGIC_V2.len()` 去填，
        // 紧接着切 8 字节会**越界 panic** —— 一个只发 7 字节就闭嘴的客户端
        // 足以打挂服务端，所以这里按较长者取。
        let probe = MAGIC_V2.len().max(nlink::MAGIC.len());
        self.fill_exact(probe).await?;

        // ---- NLink preamble（可选，搭车在第一条协议消息之前）----
        //
        // 首字节 `N` 是标准 frp 永远不会产生的：v1 首字节是 `{`（JSON），
        // v2 是 `F`（FRP 魔术字），TLS 是 0x16。所以这里不会误判。
        if self.raw[..nlink::MAGIC.len()] == nlink::MAGIC {
            self.raw.drain(..nlink::MAGIC.len());
            let pre = self.read_nlink_preamble().await?;
            self.nlink_pending = Some(pre);
            // preamble 之后才是真正的协议字节，重新读满再判断
            self.fill_exact(probe).await?;
        }

        if self.raw[..MAGIC_V2.len()] == *MAGIC_V2 {
            self.raw.drain(..MAGIC_V2.len());
            self.version = WireVersion::V2;
        } else {
            // v1：这 8 字节属于第一条消息，留在 raw 里等 take_msg 消费
            self.version = WireVersion::V1;
        }
        Ok(self.version)
    }

    /// 设置 UDP 报文编码（由 **v2** 握手协商结果决定）。
    pub fn set_udp_codec(&mut self, binary: bool) {
        self.udp_binary = binary;
    }

    pub fn udp_codec_is_binary(&self) -> bool {
        self.udp_binary
    }

    /// v1 下改用二进制 UDP 报文编码。
    ///
    /// 只能在**双方都声明了该能力**之后调用（见 `msg::NfrpCaps`）：
    /// v1 没有握手协商这一步，官方 frps 只会发 JSON，
    /// 单方面开启会让两端的编码对不上。
    pub fn set_v1_udp_binary(&mut self, binary: bool) {
        self.v1_udp_binary = binary;
    }

    /// 本连接上 UDP 报文是不是走二进制编码（v1 / v2 各有一个开关）。
    pub fn udp_is_binary(&self) -> bool {
        if self.version == WireVersion::V1 {
            self.v1_udp_binary
        } else {
            self.udp_binary
        }
    }

    /// 写入 v2 魔术字（客户端在 v2 下必须先发）。v1 下什么都不做。
    pub async fn write_magic(&mut self) -> Result<()> {
        if self.version.is_v2() {
            self.stream.write_all(MAGIC_V2).await?;
            self.stream.flush().await?;
        }
        Ok(())
    }

    /// v1：登录成功后给控制连接套上 AES-128-CFB 流密码。
    ///
    /// 时序必须与官方一致 —— **`Login` 与 `LoginResp` 都是明文**，
    /// 加密从下一条消息开始（Go 的 `crypto.Writer` 是惰性的：第一次写才发 IV）。
    pub fn enable_v1_crypto(&mut self, token: &str) -> Result<()> {
        if self.version != WireVersion::V1 {
            bail!("v1 控制通道加密只能用在 v1 连接上");
        }
        self.crypto = ControlCrypto::V1(Box::new(v1::CryptoStream::new(token)));
        Ok(())
    }

    /// v2：切换为 AEAD 加密帧流。
    pub fn upgrade(&mut self, read_key: Vec<u8>, write_key: Vec<u8>) -> Result<()> {
        if self.version != WireVersion::V2 {
            bail!("AEAD 升级只能用在 v2 连接上");
        }
        self.crypto = ControlCrypto::V2(Box::new(V2Crypto {
            writer: AeadWriter::new(&write_key)?,
            reader: AeadReader::new(&read_key)?,
        }));
        // 已经把**密文**读进 `raw` 的那部分，必须当场解出来。
        //
        // 典型场景：服务端回完 LoginResp（明文）后立刻推数据（NLink 的身份令牌、
        // 续传回执、批量申请）。两次 `write` 经常被合进同一个 TCP 段，于是
        // `take_frame` 消费掉 LoginResp 之后，`raw` 里剩下的正是加密记录。
        // 如果等到下一次 `fill()` 才处理，`read_buf()` 已经切到 `plain`，
        // 这批字节就再也没人解密 —— 症状是"对端日志明明说发了，本端一直阻塞"。
        self.decrypt_raw_into_plain()
    }

    /// 把 `raw` 里**已经收到**的密文解进 `plain`（可重复调用，幂等）。
    ///
    /// 解密不完整时剩余字节留在 `raw` 里等下一次 `fill()` 补齐。
    fn decrypt_raw_into_plain(&mut self) -> Result<()> {
        match &mut self.crypto {
            ControlCrypto::None => {}
            ControlCrypto::V1(c) => {
                // v1 是流密码：把缓冲区里所有能解的字节都解出来
                let pt = c.decrypt(&mut self.raw);
                // `plain` 也必须有自己的硬顶。
                //
                // 原先只卡了 `raw`（`fill` 里的 MAX_BUFFER），`plain` 完全没有上限。
                // 后果：**未认证**的连接就能让对端不断喂数据，把已解密明文堆到
                // 远大于 8 MiB —— 攻击者只需建约 1000 条连接（受系统 fd 限制）
                // 就能吃掉接近 8 GB 内存，无需任何凭据。
                //
                // 为什么 8 MiB 够：`plain` 里的数据会被上层按消息/帧消费掉，
                // 正常情况下几乎总是空的。真堆到 8 MiB 说明对端在灌数据而我们
                // 没消费 —— 那本身就是异常，断开是对的。
                if self.plain.len() + pt.len() > MAX_PLAIN {
                    bail!("解密缓冲超限（{MAX_PLAIN} 字节），断开连接");
                }
                self.plain.extend_from_slice(&pt);
            }
            ControlCrypto::V2(v) => {
                while let Some(pt) = v.reader.open(&mut self.raw)? {
                    if self.plain.len() + pt.len() > MAX_PLAIN {
                        bail!("解密缓冲超限（{MAX_PLAIN} 字节），断开连接");
                    }
                    self.plain.extend_from_slice(&pt);
                }
            }
        }
        Ok(())
    }

    pub fn is_encrypted(&self) -> bool {
        !matches!(self.crypto, ControlCrypto::None)
    }

    /// 写一个 v2 帧。v1 没有帧概念，调用会报错 —— 走 [`FrpConn::send_msg`]。
    pub async fn write_frame(&mut self, frame_type: u16, payload: &[u8]) -> Result<()> {
        if self.version != WireVersion::V2 {
            bail!("v1 协议没有帧结构，请用 send_msg");
        }
        let raw = wire::encode_frame(frame_type, payload);
        self.write_bytes(&raw).await
    }

    /// 读一个 v2 帧；对端干净关闭时返回 `Ok(None)`。
    pub async fn read_frame(&mut self) -> Result<Option<(u16, Vec<u8>)>> {
        if self.version != WireVersion::V2 {
            bail!("v1 协议没有帧结构");
        }
        loop {
            {
                let buf = self.read_buf();
                if let Some(frame) = take_frame(buf)? {
                    return Ok(Some(frame));
                }
            }
            if !self.fill().await? {
                return Ok(None);
            }
        }
    }

    /// 发送一条消息（两套协议共用入口）。
    ///
    /// UDP 报文（`UdpPacket`）在 **v2** 协商为 binary codec 时会改用二进制编码，
    /// 与官方 frp 的 `V2BinaryUDPPacketReadWriter` 保持一致；v1 没有这套协商，
    /// 永远走 JSON。
    pub async fn send_msg(&mut self, m: &FrpMessage) -> Result<()> {
        match self.version {
            WireVersion::V2 => {
                if self.udp_binary {
                    if let FrpMessage::UdpPacket(pkt) = m {
                        let body = msg::encode_udp_binary(pkt)?;
                        let mut payload = Vec::with_capacity(2 + body.len());
                        payload.extend_from_slice(&msg::TYPE_UDP_PACKET_BINARY.to_be_bytes());
                        payload.extend_from_slice(&body);
                        return self.write_frame(FRAME_MESSAGE, &payload).await;
                    }
                }
                let payload = m.encode()?;
                self.write_frame(FRAME_MESSAGE, &payload).await
            }
            WireVersion::V1 => {
                if self.v1_udp_binary {
                    if let FrpMessage::UdpPacket(pkt) = m {
                        // 类型字节仍然是官方的 'u'，只是**消息体**换成二进制。
                        // 两端都只在协商成功后才这么做，官方 frps 永远走下面的 JSON 分支。
                        let body = msg::encode_udp_binary(pkt)?;
                        let frame = v1::encode_msg(v1::TYPE_UDP_PACKET, &body);
                        return self.write_bytes(&frame).await;
                    }
                }
                let byte = v1::type_byte(m.type_id()).ok_or_else(|| {
                    anyhow!(
                        "消息 {} 在 frp v1 里没有对应的类型字节（它是 v2 独有的）",
                        m.name()
                    )
                })?;
                let frame = v1::encode_msg(byte, &m.encode_body()?);
                self.write_bytes(&frame).await
            }
        }
    }

    /// 优雅关闭：先 flush，再对底层流 shutdown。
    ///
    /// 用于「回一条错误响应就断开」的场景（如 visitor 被拒）：
    /// 直接 drop 会让 yamux 流以 RST 收场，对端只能看到 `connection reset`，
    /// 读不到我们刚写进去的 error 文本。
    pub async fn shutdown(&mut self) -> Result<()> {
        self.stream.flush().await.ok();
        self.stream.shutdown().await.ok();
        Ok(())
    }

    /// 接收一个事件：普通消息 / NLink 扩展帧 / 对端关闭。
    ///
    /// 未来版本 / 未来类型的扩展帧会被**整帧跳过**（记录 debug 日志），
    /// 继续等下一条 —— 这是前向兼容的落点。
    pub async fn recv_event(&mut self) -> Result<ConnEvent> {
        loop {
            match self.version {
                WireVersion::V2 => {
                    let Some((ft, payload)) = self.read_frame().await? else {
                        return Ok(ConnEvent::Closed);
                    };
                    if ft == nlink::V2_FRAME_TYPE {
                        if self.nlink.is_none() {
                            bail!("未协商 NLink 却收到扩展帧");
                        }
                        match nlink::Frame::decode(&payload)? {
                            nlink::frame::Decoded::Known(f) => return Ok(ConnEvent::NLink(f)),
                            nlink::frame::Decoded::Unknown { version, kind } => {
                                tracing::debug!(version, kind, "跳过不认识的 NLink 扩展帧");
                                continue;
                            }
                        }
                    }
                    if ft != FRAME_MESSAGE {
                        // 未知**帧类型**整帧跳过：v2 的帧头带长度，跳过是安全的，
                        // 而且这是"以后加新帧类型不炸老版本"的唯一前提。
                        // 与 TLV / 未知 NLink 帧种类的处理保持一致。
                        //
                        // 注意 v1 没这个待遇：v1 消息类型写在 JSON 的第一字节上，
                        // 官方 frps 遇到不认识的类型会直接断开，我们也一样
                        // （见下面 `FrpMessage::decode` 的错误分支）。
                        tracing::debug!(frame_type = ft, "跳过不认识的 v2 帧类型");
                        continue;
                    }
                    if payload.len() < 2 {
                        bail!("消息帧负载过短");
                    }
                    let type_id = u16::from_be_bytes([payload[0], payload[1]]);
                    if type_id == msg::TYPE_UDP_PACKET_BINARY {
                        let pkt = msg::decode_udp_binary(&payload[2..])?;
                        return Ok(ConnEvent::Msg(Box::new(FrpMessage::UdpPacket(pkt))));
                    }
                    return Ok(ConnEvent::Msg(Box::new(FrpMessage::decode(
                        type_id,
                        &payload[2..],
                    )?)));
                }
                WireVersion::V1 => {
                    let taken = {
                        let buf = self.read_buf();
                        v1::take_msg(buf)?
                    };
                    let Some((byte, body)) = taken else {
                        if !self.fill().await? {
                            return Ok(ConnEvent::Closed);
                        }
                        continue;
                    };
                    if byte == nlink::V1_TYPE_BYTE {
                        if self.nlink.is_none() {
                            bail!("未协商 NLink 却收到扩展帧");
                        }
                        match nlink::Frame::decode(&body)? {
                            nlink::frame::Decoded::Known(f) => return Ok(ConnEvent::NLink(f)),
                            nlink::frame::Decoded::Unknown { version, kind } => {
                                tracing::debug!(version, kind, "跳过不认识的 NLink 扩展帧");
                                continue;
                            }
                        }
                    }
                    let type_id = v1::type_id(byte).expect("take_msg 已校验过类型字节");
                    if self.v1_udp_binary && byte == v1::TYPE_UDP_PACKET {
                        return Ok(ConnEvent::Msg(Box::new(FrpMessage::UdpPacket(
                            msg::decode_udp_binary(&body)?,
                        ))));
                    }
                    return Ok(ConnEvent::Msg(Box::new(FrpMessage::decode(
                        type_id, &body,
                    )?)));
                }
            }
        }
    }

    /// 接收一条消息。
    ///
    /// 收到扩展帧时顺手放进 `inbox`（供 [`FrpConn::nlink`] 取用），
    /// 然后继续等下一条消息 —— 这样**所有老调用点都不用改**。
    pub async fn recv_msg(&mut self) -> Result<Option<FrpMessage>> {
        loop {
            match self.recv_event().await? {
                ConnEvent::Msg(m) => return Ok(Some(*m)),
                ConnEvent::NLink(f) => {
                    if let Some(n) = self.nlink.as_mut() {
                        n.inbox.push(f);
                    }
                }
                ConnEvent::Closed => return Ok(None),
            }
        }
    }

    /// 当前应该从哪个缓冲区取明文帧 / 消息。
    ///
    /// 加密阶段读解密后的 `plain`，明文阶段直接读 `raw`。
    fn read_buf(&mut self) -> &mut Vec<u8> {
        if self.is_encrypted() {
            &mut self.plain
        } else {
            &mut self.raw
        }
    }

    /// 把一段**明文**写出去（内部按当前加密状态处理）。
    async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.crypto {
            ControlCrypto::None => self.stream.write_all(data).await?,
            ControlCrypto::V1(c) => {
                let enc = c.encrypt(data);
                self.stream.write_all(&enc).await?;
            }
            ControlCrypto::V2(v) => {
                let enc = v.writer.seal(data)?;
                self.stream.write_all(&enc).await?;
            }
        }
        self.stream.flush().await?;
        Ok(())
    }

    /// 从套接字补数据；返回 false 表示 EOF。
    pub(super) async fn fill(&mut self) -> Result<bool> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(false);
        }
        if self.raw.len() + n > MAX_BUFFER {
            bail!("接收缓冲区超限");
        }
        self.raw.extend_from_slice(&chunk[..n]);
        self.decrypt_raw_into_plain()?;
        Ok(true)
    }

    /// 交回底层 BoxStream 以及**尚未消费**的残留字节。
    ///
    /// 工作连接握手完成后要转原始字节流转发，残留字节必须交给调用方，
    /// 否则会丢掉用户已经发来的第一笔数据。
    pub fn into_stream(mut self) -> (BoxStream, Vec<u8>) {
        // 加密阶段返回解密后的明文；明文阶段默认 v2 语义（工作连接不加密，
        // 只有 v2 控制连接会走到这里之外的分支）。
        let leftover = if self.is_encrypted() {
            std::mem::take(&mut self.plain)
        } else {
            std::mem::take(&mut self.raw)
        };
        (self.stream, leftover)
    }

    /// 把一段**已读但未消费**的握手残留字节塞回读缓冲（与 [`FrpConn::into_stream`] 配对）。
    ///
    /// 握手函数（`client_visitor_conn` 等）交还的是裸流 + 残留字节：裸字节转发的
    /// 调用方（stcp）把残留直接写给对端就行，但**还要按消息继续收发**的调用方
    /// （SUDP 的 visitor 工作连接）必须把这段塞回 `FrpConn`，否则对端在握手响应
    /// 之后紧接着发来的第一帧会被静默吞掉 —— 症状是"偶发丢第一个包"，极难查。
    ///
    /// `encrypted` 表示这段字节是密文还是明文：加密阶段 `into_stream` 交出的是
    /// 解密后的明文，得塞进 `plain`；明文阶段直接塞进 `raw`。
    pub fn push_leftover(&mut self, leftover: Vec<u8>, encrypted: bool) {
        if encrypted {
            self.plain.extend_from_slice(&leftover);
        } else {
            self.raw.extend_from_slice(&leftover);
        }
    }
}

/// 从缓冲区里切出一个 v2 帧（`8 字节头 + payload`）。
pub(crate) fn take_frame(buf: &mut Vec<u8>) -> Result<Option<(u16, Vec<u8>)>> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let frame_type = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags != 0 {
        bail!("不支持的帧 flags: {flags}");
    }
    let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if len > wire::MAX_FRAME_PAYLOAD {
        bail!("帧负载 {} 超过上限 {}", len, wire::MAX_FRAME_PAYLOAD);
    }
    if buf.len() < 8 + len {
        return Ok(None);
    }
    let payload = buf[8..8 + len].to_vec();
    buf.drain(..8 + len);
    Ok(Some((frame_type, payload)))
}

/// 构造登录消息（两套协议共用）。
///
/// `version` 必须是**官方的裸版本号**（如 `0.71.0`），不能带 `nfrp/` 之类
/// 的前缀：第三方 frps 与面板会解析这个字段，不认识的写法可能直接被判为
/// "不支持的客户端版本"。
pub(crate) fn build_login(
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    ts: i64,
) -> Login {
    Login {
        version: super::FRP_WIRE_VERSION.to_string(),
        hostname: crate::util::hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        // 官方 frps 用 Login.User 匹配 stcp/xtcp 的 allow_users 白名单
        user: user.to_string(),
        // 两种认证方式的 privilege_key 语义完全不同：
        // token = hex(md5(secret+ts))，OIDC = 原样的 access token。
        // 统一走 Credential 生成，别在这里手写。
        privilege_key: cred.wire_value(ts),
        timestamp: ts,
        client_id: client_id.to_string(),
        // frp 的 `[metadatas]` 原样透传：不少 frp 平台靠 `metas["token"]`
        // 识别隧道（拿不到它只会回一句「FRPC 配置文件错误」）
        metas: metas.clone(),
        pool_count,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
