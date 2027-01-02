use super::*;

// ---------------------------------------------------------------------------
// Tun
// ---------------------------------------------------------------------------

/// 一条 Wintun 适配器 + 会话。
pub struct Tun {
    pub(crate) api: Arc<WintunApi>,
    pub(crate) adapter: *mut c_void,
    pub(crate) session: *mut c_void,
    /// 后台读线程可能在等这个事件；Drop 时 `SetEvent` 让它退出。
    pub(crate) stop_event: Handle,
    pub(crate) name: String,
    pub(crate) mtu: u32,
    /// 读方向：后台线程把包推进来。
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    /// 拆包用（一次 `poll_read` 只交一个包，剩下的留着）。
    pub(crate) pending: Option<Vec<u8>>,
    /// 后台读线程句柄：Drop 时 join，确保它不再碰 session / stop_event。
    pub(crate) reader: Option<std::thread::JoinHandle<()>>,
}

// SAFETY：`adapter` / `session` / `stop_event` 都是 Win32 句柄，句柄本身
// 可以在线程间移动（不是线程局部的），且我们保证：
// * `adapter` / `session` 只在 `Drop` 里各自关闭一次；
// * `session` 的读由**唯一**后台线程负责，`poll_read` 只读通道。
unsafe impl Send for Tun {}

// ---------------------------------------------------------------------------
// 读线程状态机（与 Win32 解耦，便于单测）
// ---------------------------------------------------------------------------

/// 等待阶段的结果（`WaitForMultipleObjectsEx` 的三种有效返回）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitResult {
    /// `WAIT_OBJECT_0`：读事件触发，环形缓冲里有包可取。
    Readable,
    /// `WAIT_OBJECT_0 + 1` 或等待失败：退出读线程。
    Stop,
}

/// 一次取包的结果（`WintunReceivePacket`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecvResult {
    Packet(Vec<u8>),
    /// `ERROR_NO_MORE_ITEMS`：这一轮取完了，回去等读事件。
    Drained,
    /// 其它错误（会话已结束等）：退出读线程。
    Fatal,
}

/// 非阻塞检查停止事件是否已置位（`WaitForSingleObject(h, 0)`）。
///
/// `stop_event` 是**手动重置**事件，`WAIT_OBJECT_0` 不会消费信号，读循环可以反复查。
pub(crate) fn stop_signaled(stop_event: Handle) -> bool {
    unsafe { WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0 }
}

/// Wintun 读线程主循环（审计 H3 复核）。
///
/// 状态机：
/// 1. 等 `[读事件, stop_event]` 任一触发；stop / 等待失败 ⇒ 退出。
/// 2. 读事件触发 ⇒ 进入 drain 循环：**每取一个包之前先查一次停止信号**，
///    然后取包。取尽（`Drained`）⇒ 回到第 1 步；致命错误（`Fatal`）⇒ 退出。
///
/// 为什么 drain 里也要查停止信号：持续有入站流量时 `WintunReceivePacket`
/// 可以一直取得到包，内层循环会一直转；如果只在第 1 步看 stop_event，
/// `Tun::drop` 里的 `join()` 就会被拖住（stop_event 早已置位，读线程却还在
/// 内层取包）。这里保证停止信号一置位，最多再取 0 个包就退出。
pub(crate) fn reader_loop<W, R, S, E>(mut wait: W, mut recv: R, mut stopped: S, mut emit: E)
where
    W: FnMut() -> WaitResult,
    R: FnMut() -> RecvResult,
    S: FnMut() -> bool,
    E: FnMut(Vec<u8>),
{
    'read: loop {
        if wait() == WaitResult::Stop {
            break;
        }
        loop {
            if stopped() {
                break 'read;
            }
            match recv() {
                RecvResult::Packet(data) => emit(data),
                RecvResult::Drained => break,
                RecvResult::Fatal => return,
            }
        }
    }
}

impl Tun {
    /// 创建设备（不配地址；地址由调用方随后用 [`Self::set_address`] 配）。
    pub fn create(name: &str, mtu: u32) -> anyhow::Result<Self> {
        let api = WintunApi::load()?;

        // 名字留空就给个默认名。Wintun 的名字是**适配器显示名**，
        // 与 Linux 的 `tun0` 不同，它可以带空格。
        let dev_name = if name.trim().is_empty() {
            "NFRP".to_string()
        } else {
            name.to_string()
        };
        let wname = wide(&dev_name);
        // TunnelType 决定"网络连接"里显示的驱动类型名，用它标出是本工具建的
        let wtype = wide("NFRP");

        let adapter =
            unsafe { (api.create_adapter)(wname.as_ptr(), wtype.as_ptr(), std::ptr::null()) };
        if adapter.is_null() {
            let e = last_error();
            return Err(match e.raw_os_error() {
                Some(5) => anyhow::anyhow!(
                    "创建 Wintun 适配器 [{}] 被拒绝（拒绝访问）。\
                     创建虚拟网卡需要管理员权限 —— 请以管理员身份运行 nfrp。",
                    dev_name
                ),
                _ => anyhow::anyhow!("创建 Wintun 适配器 [{}] 失败：{e}", dev_name),
            });
        }

        // 4 MiB 环形缓冲（WireGuard 官方示例用的量级）
        let session = unsafe { (api.start_session)(adapter, 0x40_0000) };
        if session.is_null() {
            let e = last_error();
            unsafe { (api.close_adapter)(adapter) };
            return Err(anyhow::anyhow!("启动 Wintun 会话失败：{e}"));
        }

        let read_event = unsafe { (api.get_read_wait_event)(session) };
        if read_event.is_null() {
            let e = last_error();
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(anyhow::anyhow!("取 Wintun 读事件失败：{e}"));
        }

        // 手动重置事件，用来通知读线程退出
        let stop_event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if stop_event.is_null() {
            let e = last_error();
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(anyhow::anyhow!("创建停止事件失败：{e}"));
        }

        // 读线程：等事件 → 取包 → 推通道
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let reader = {
            let api = api.clone();
            let session_raw = session as usize;
            let read_raw = read_event as usize;
            let stop_raw = stop_event as usize;
            std::thread::Builder::new()
                .name(format!("wintun-read-{dev_name}"))
                .spawn(move || {
                    let session = session_raw as *mut c_void;
                    let read_event = read_raw as Handle;
                    let stop_event = stop_raw as Handle;
                    // 等 [读事件, stop_event]：WAIT_OBJECT_0 = 可读，其余（stop / 等待失败）= 退出
                    let wait = || {
                        let handles = [read_event, stop_event];
                        let r = unsafe {
                            WaitForMultipleObjectsEx(
                                2,
                                handles.as_ptr(),
                                0, // 任一触发就返回
                                INFINITE,
                                0,
                            )
                        };
                        if r == WAIT_OBJECT_0 {
                            WaitResult::Readable
                        } else {
                            WaitResult::Stop
                        }
                    };
                    // 取一个包：取尽 → Drained，其它错误（会话已结束等）→ Fatal
                    let recv = || {
                        let mut size: Dword = 0;
                        let pkt = unsafe { (api.receive_packet)(session, &mut size) };
                        if pkt.is_null() {
                            let e = unsafe { GetLastError() };
                            return if e == ERROR_NO_MORE_ITEMS {
                                RecvResult::Drained // 取完了，回去等事件
                            } else {
                                RecvResult::Fatal
                            };
                        }
                        // SAFETY：Wintun 保证返回的缓冲至少有 size 字节可读；拷完立刻归还
                        let data =
                            unsafe { std::slice::from_raw_parts(pkt, size as usize).to_vec() };
                        unsafe { (api.release_receive_packet)(session, pkt) };
                        RecvResult::Packet(data)
                    };
                    // 通道满了就丢包 —— UDP/IP 语义下这是正常的，
                    // 阻塞读线程会让整个 TUN 停摆，那更糟。
                    let emit = |data: Vec<u8>| {
                        let _ = tx.try_send(data);
                    };
                    reader_loop(wait, recv, || stop_signaled(stop_event), emit);
                })
                .map_err(|e| anyhow::anyhow!("启动 Wintun 读线程失败：{e}"))?
        };

        Ok(Self {
            api,
            adapter,
            session,
            stop_event,
            name: dev_name,
            mtu,
            rx,
            pending: None,
            reader: Some(reader),
        })
    }

    /// 给适配器配 IPv4 地址并启用。
    ///
    /// `addr_spec` 形如 `100.64.0.2/24`。
    ///
    /// # 为什么不能用 `netsh interface ipv4 set address`
    ///
    /// **实测**（本机真跑）：`netsh` 对 Wintun 适配器**返回成功但地址配不上** ——
    /// `netsh interface ipv4 show addresses` 里只有 `DHCP enabled: No`，
    /// 没有 IP。原因是 Wintun 建的是 **L3 隧道适配器**，`netsh` 那条老路径
    /// 走的是 `SetIfEntry` 系列，对这类适配器不生效。
    ///
    /// 官方（Wintun 文档 / WireGuard for Windows）的做法是用 **IP Helper API**
    /// 的 `CreateUnicastIpAddressEntry`。`New-NetIPAddress` 这个 cmdlet 正是
    /// 它的封装，所以这里用 PowerShell 调它 —— 比手写
    /// `MIB_UNICASTIPADDRESS_ROW`（几十个字段、布局敏感）出错的概率低得多，
    /// 而且失败时它的报错文本对运维更友好。
    ///
    /// **只配这一个地址、不动默认路由** —— 一个默默把全部流量劫走的工具
    /// 是灾难，走不走虚拟网络得让用户自己决定（与 Linux 版同一条原则）。
    pub fn set_address(&self, addr_spec: &str) -> anyhow::Result<()> {
        let (ip, prefix) = match addr_spec.split_once('/') {
            Some((a, b)) => (a, b),
            None => (addr_spec, "24"),
        };
        let prefix_num: u32 = prefix
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("地址 [{addr_spec}] 的前缀长度不是数字"))?;
        if prefix_num > 32 {
            return Err(anyhow::anyhow!(
                "地址 [{addr_spec}] 的前缀长度不合法（应在 0~32，实际 {prefix_num}）"
            ));
        }
        let mask = prefix_to_mask(prefix)
            .ok_or_else(|| anyhow::anyhow!("地址 [{addr_spec}] 的前缀长度不合法（应在 0~32）"))?;

        // ① 用 IP Helper API（经 New-NetIPAddress）配地址
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             New-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -PrefixLength {} \
             -ErrorAction Stop | Out-Null",
            self.name.replace('\'', "''"),
            ip.replace('\'', "''"),
            prefix_num
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map_err(|e| anyhow::anyhow!("调用 PowerShell 配地址失败：{e}"))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = format!("{err}{stdout}");
            let detail = detail.trim();

            // 已经配过同一个地址：不是错误（幂等），往下走
            let already = detail.contains("already exists") || detail.contains("已存在");
            if !already {
                // ② 退回 netsh 试一次（部分 Windows 版本上它对 Wintun 也能工作）
                if let Ok(o) = std::process::Command::new("netsh")
                    .args([
                        "interface",
                        "ipv4",
                        "set",
                        "address",
                        &format!("name={}", self.name),
                        "static",
                        ip,
                        &mask,
                    ])
                    .output()
                {
                    if o.status.success() {
                        tracing::debug!("New-NetIPAddress 失败但 netsh 成功，已配地址 {addr_spec}");
                        return self.apply_mtu();
                    }
                }
                return Err(anyhow::anyhow!(
                    "给 [{}] 配地址 {addr_spec} 失败：{detail}",
                    self.name
                ));
            }
            tracing::debug!("地址 {addr_spec} 已存在于 [{}]，跳过", self.name);
        }

        self.apply_mtu()
    }

    /// 地址变化时**先删旧、再加新**。
    ///
    /// `New-NetIPAddress` 不会自动移除旧地址；不删的话，旧地址的直连路由
    /// 会继续把旧网段送进 Wintun，重连后表现为一部分流量黑洞。
    /// 先删再加会有一个很短的"无地址"窗口，但只发生在地址真的变化时，
    /// 比留下错误路由安全。
    pub fn replace_address(&self, old_spec: &str, new_spec: &str) -> anyhow::Result<()> {
        let old_spec = old_spec.trim();
        if old_spec.is_empty() || old_spec == new_spec.trim() {
            return self.set_address(new_spec);
        }
        let old_ip = old_spec
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .replace('\'', "''");
        if old_ip.is_empty() {
            return self.set_address(new_spec);
        }

        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             Get-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -ErrorAction SilentlyContinue | \
             Remove-NetIPAddress -Confirm:$false -ErrorAction Stop | Out-Null; \
             if (Get-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -ErrorAction SilentlyContinue) {{ \
                 throw '旧地址仍然存在' \
             }}",
            self.name.replace('\'', "''"),
            old_ip,
            self.name.replace('\'', "''"),
            old_ip
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map_err(|e| anyhow::anyhow!("调用 PowerShell 删除旧地址失败：{e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(anyhow::anyhow!(
                "删除 [{}] 的旧地址 {old_spec} 失败（旧路由残留会导致重连后流量黑洞）：{}{}",
                self.name,
                err.trim(),
                stdout.trim()
            ));
        }

        self.set_address(new_spec)
    }

    /// 设 MTU。失败只告警 —— 地址已经有了，连通性不受影响。
    pub(crate) fn apply_mtu(&self) -> anyhow::Result<()> {
        if self.mtu == 0 {
            return Ok(());
        }
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             Set-NetIPInterface -InterfaceAlias '{}' -NlMtuBytes {} -ErrorAction Stop | Out-Null",
            self.name.replace('\'', "''"),
            self.mtu
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(
                "给 [{}] 设 MTU={} 失败（不影响连通性）：{}",
                self.name,
                self.mtu,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => tracing::warn!("设置 MTU 时调用 PowerShell 失败：{e}"),
        }
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> u32 {
        self.mtu
    }
}
