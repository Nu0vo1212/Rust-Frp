// 原内联测试模块（原样迁移）
use super::*;

#[test]
fn 前缀转掩码正确() {
    assert_eq!(prefix_to_mask("24").as_deref(), Some("255.255.255.0"));
    assert_eq!(prefix_to_mask("16").as_deref(), Some("255.255.0.0"));
    assert_eq!(prefix_to_mask("8").as_deref(), Some("255.0.0.0"));
    assert_eq!(prefix_to_mask("32").as_deref(), Some("255.255.255.255"));
    // 前缀 0 必须是 0.0.0.0 —— 用 u32 左移 32 位会 panic，这里专门锁住
    assert_eq!(prefix_to_mask("0").as_deref(), Some("0.0.0.0"));
    // 非法
    assert!(prefix_to_mask("33").is_none());
    assert!(prefix_to_mask("abc").is_none());
}

/// 两个测试都会改进程级的 `NFRP_WINTUN_DLL`，cargo test 默认并行跑，
/// 不串行就会互相把对方的路径覆盖掉。这里只锁测试，不锁生产路径。
fn dll_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// 没装 wintun.dll 时，错误信息必须**可操作**（含下载地址与放置位置），
/// 而不是一句加载失败。
#[test]
fn 缺少_dll_时报错要可操作() {
    let _l = dll_env_lock();
    // 用一个一定不存在的路径逼出失败分支
    std::env::set_var("NFRP_WINTUN_DLL", r"Z:\definitely\no\such\wintun.dll");
    let e = match WintunApi::load() {
        Ok(_) => {
            std::env::remove_var("NFRP_WINTUN_DLL");
            return; // 这台机器真的装了，跳过
        }
        Err(e) => e.to_string(),
    };
    std::env::remove_var("NFRP_WINTUN_DLL");

    assert!(e.contains("wintun.dll"), "要点名缺什么：{e}");
    assert!(e.contains("wintun.net"), "要给下载地址：{e}");
    assert!(e.contains("NFRP_WINTUN_DLL"), "要给出覆盖方式：{e}");
}

/// 非管理员创建虚拟网卡时，必须直接给出“以管理员身份运行”，
/// 不能只抛一个裸的 `os error 5`。
///
/// 仓库里带着测试用 `wintun.dll` 时真实走到 `WintunCreateAdapter`；
/// 没有 DLL 或当前恰好是管理员时也接受（分别跳过 / 建完即删），
/// 这样不会把 CI 环境差异变成失败。
#[test]
fn 非管理员创建网卡要给提权提示() {
    let _l = dll_env_lock();
    let dll = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tmp/wintun/wintun/bin/amd64/wintun.dll");
    if !dll.is_file() {
        eprintln!("跳过：没有测试用 wintun.dll（{}）", dll.display());
        return;
    }
    std::env::set_var("NFRP_WINTUN_DLL", &dll);
    let name = format!("NFRP-TEST-DENIED-{}", std::process::id());
    let res = Tun::create(&name, 1400);
    std::env::remove_var("NFRP_WINTUN_DLL");

    match res {
        // 管理员环境：真的建出来了，回收即可。
        Ok(tun) => drop(tun),
        Err(e) => {
            let s = e.to_string();
            assert!(
                s.contains("管理员") && s.contains("拒绝访问"),
                "非管理员的错误要能指导用户提权，实际：{s}"
            );
        }
    }
}

/// 真机验证：真的创建一块 Wintun 网卡、配地址、再删掉。
///
/// 需要**管理员**权限（创建虚拟网卡），所以标了 `#[ignore]`，
/// 用 `cargo test -- --ignored 真机` 手动跑。
///
/// 这条是"Windows VirtualNet 能用"的**最低证据**：
/// 驱动加载、适配器创建、会话启动、IP 配置、资源回收全走一遍。
/// 它**不**证明数据面转发正确 —— 那需要两个节点对打，另见集成测试。
#[test]
#[ignore = "需要管理员权限与 wintun.dll，手动执行"]
fn 真机_创建网卡_配地址_再回收() {
    let name = "NFRP-TEST-UT";

    // ① 创建
    let tun = match Tun::create(name, 1400) {
        Ok(t) => t,
        Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
    };
    assert_eq!(tun.name(), name);
    assert_eq!(tun.mtu(), 1400);

    // ② 网卡必须真的出现在系统里
    let out = std::process::Command::new("netsh")
        .args(["interface", "show", "interface"])
        .output()
        .expect("跑 netsh");
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(
        listing.contains(name),
        "系统里找不到刚建的网卡 [{name}]，netsh 输出：\n{listing}"
    );

    // ③ 配地址
    tun.set_address("100.127.99.1/24")
        .unwrap_or_else(|e| panic!("配地址失败：{e}"));

    // ④ 地址必须真的生效。
    //
    //    注意**不能**用 `netsh interface ipv4 show addresses` 查 ——
    // Wintun 是 L3 隧道适配器，`netsh` 那条路径看不到它上面的地址
    //    （实测：返回成功但只显示 "DHCP enabled: No"）。
    //    `Get-NetIPAddress` 走的是 IP Helper API，才能读出来。
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "(Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily IPv4 \
                     -ErrorAction Stop).IPAddress"
            ),
        ])
        .output()
        .expect("跑 powershell");
    let addr_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        addr_out.contains("100.127.99.1"),
        "地址没配上（Get-NetIPAddress 输出：{:?}）",
        addr_out.trim()
    );

    // ⑤ 回收：drop 之后适配器应当从系统里消失
    //    先记下 Drop 前的名字，Drop 后再查
    drop(tun);
    std::thread::sleep(std::time::Duration::from_millis(400));

    let out = std::process::Command::new("netsh")
        .args(["interface", "show", "interface"])
        .output()
        .expect("跑 netsh");
    let after = String::from_utf8_lossy(&out.stdout);
    assert!(
        !after.contains(name),
        "drop 之后网卡 [{name}] 仍存在，资源没回收：\n{after}"
    );
}

/// 真机验证：未配地址时也能创建，且 `set_address` 对非法前缀报错而非静默。
#[test]
#[ignore = "需要管理员权限与 wintun.dll，手动执行"]
fn 真机_非法地址前缀要报错() {
    let tun = match Tun::create("NFRP-TEST-BAD", 1400) {
        Ok(t) => t,
        Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
    };
    let err = tun
        .set_address("100.127.99.1/99")
        .expect_err("前缀 99 必须被拒");
    assert!(
        err.to_string().contains("前缀"),
        "错误信息要说清是前缀长度问题：{err}"
    );
    drop(tun);
}

/// 真机验证（数据面）：**ping 自己这条 TUN 的另一端，由我们手工应答**。
///
/// # 这条测试证明什么
///
/// 上面那条只证明"网卡建出来了、地址配上了"（控制面）。这条证明
/// **IP 包真的能双向流动**：
///
/// 1. 配 `100.127.99.1/24`；
/// 2. 后台 `ping 100.127.99.2`；
/// 3. Windows 内核会把这个 ICMP Echo Request **写进 TUN**（读方向）；
/// 4. 我们从 TUN 读出来，改成 Echo Reply 再**写回 TUN**（写方向）；
/// 5. 内核收到后 `ping` 认为通了。
///
/// 只通其一（只能读或只能写）都不会 ping 通，所以这一条同时锁住两个方向。
///
/// # 为什么用 ping 而不是自己造包
///
/// 自己造包只能证明"我们写的东西我们自己读回来了"（可能只是回环到自己的
/// 缓冲）。让**内核**参与进来才是真实路径：内核 → TUN → 我们 → TUN → 内核。
#[test]
#[ignore = "需要管理员权限、wintun.dll 与 ping 命令，手动执行"]
fn 真机_数据面_ping_由我们应答() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OUR_IP: &str = "100.127.99.1";
    const PEER_IP: &str = "100.127.99.2";
    const DEV: &str = "NFRP-TEST-DP";

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("建 tokio runtime");

    rt.block_on(async {
        let mut tun = match Tun::create(DEV, 1400) {
            Ok(t) => t,
            Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
        };
        tun.set_address(&format!("{OUR_IP}/24"))
            .unwrap_or_else(|e| panic!("配地址失败：{e}"));

        // 多轮重试而不是单次固定等待。
        //
        // 实测教训：
        // * 建卡 + 配地址**返回后**，内核的路由表还要过一会儿才生效；
        //   这期间 ping 的请求根本没被写进 TUN（读方向一次都读不到）。
        // * 带诊断打印的那版"恰好"通过，是因为 eprintln 拖了几秒 ——
        //   **"加打印就好了"是假象**，不能当解法。
        // * 去查路由表反而更慢（每次 PowerShell 约 1 秒），
        //   而且"能不能 ping 通"本来就是更直接的判据。
        //
        // 所以：起 ping → 边读边应答 → 没赶上就再来一轮，最多 3 轮。
        let mut ok = false;
        let mut answered_total = 0usize;
        let mut ping_text = String::new();
        let mut buf = vec![0u8; MAX_IP_PACKET];

        for attempt in 1..=3u32 {
            let ping = std::process::Command::new("ping")
                .args(["-n", "1", "-w", "2500", PEER_IP])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("起 ping 失败");

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
            let mut answered = 0usize;
            while std::time::Instant::now() < deadline && answered == 0 {
                let n = match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    tun.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => panic!("从 TUN 读包失败：{e}"),
                    Err(_) => continue, // 这轮没包，接着等
                };
                if n < 20 || buf[0] >> 4 != 4 {
                    continue; // 不是 IPv4，忽略
                }
                let ihl = ((buf[0] & 0x0F) as usize) * 4;
                if n < ihl + 8 || ihl < 20 {
                    continue;
                }
                // 只回应 ICMP Echo Request（协议号 1，type 8）
                if buf[9] != 1 || buf[ihl] != 8 {
                    continue;
                }
                let reply = build_icmp_echo_reply(&buf[..n], ihl);
                if reply.is_empty() {
                    continue;
                }
                tun.write_all(&reply)
                    .await
                    .unwrap_or_else(|e| panic!("往 TUN 写应答失败：{e}"));
                tun.flush().await.expect("flush");
                answered += 1;
                answered_total += 1;
            }

            let out = ping.wait_with_output().expect("等 ping 结束");
            ping_text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if ping_text.contains("TTL=") || ping_text.contains("ttl=") {
                ok = true;
                break;
            }
            // 这一轮没通（多半是网卡还没就绪），隔一会儿再试
            eprintln!("[尝试 {attempt}] 未通，400ms 后重试");
            std::thread::sleep(std::time::Duration::from_millis(400));
        }

        assert!(
            answered_total > 0,
            "3 轮之内一次都没从 TUN 读到 ICMP Echo Request —— \
                 说明**读方向不通**（内核没把包写进 TUN，或我们没有读到）"
        );
        assert!(
            ok,
            "我们应答了 {answered_total} 个请求，但 ping 始终没通 —— \
                 说明**写方向不通**（写回的包内核没认）。最后一次 ping 输出：\n{ping_text}"
        );
        drop(tun);
    });
}

/// 把收到的 IPv4 + ICMP Echo Request 改造成 Echo Reply。
///
/// 做四件事：交换源/目的地址、TTL 复位、ICMP type 8→0、**重算两个校验和**
/// （IP 头与 ICMP）。返回空 Vec 表示"这个包不该应答"。
fn build_icmp_echo_reply(pkt: &[u8], ihl: usize) -> Vec<u8> {
    if pkt.len() < ihl + 8 {
        return Vec::new();
    }
    let mut out = pkt.to_vec();

    // ① 交换 IPv4 源 / 目的。
    //
    // 偏移量必须精确：IPv4 头里 **源地址在 offset 12**、目的地址在 16。
    //   这里曾经写成 `(4, 16)` —— offset 4 是 **IP ID 字段**，
    //   于是"交换"把 ID/flags 和目的地址对调、源地址原地不动，
    //   内核收到后直接丢掉（实测：ping 100% loss，读方向通、写方向不通）。
    //   这类错误不会有任何报错，只会"包发出去但没人认"，最难查。
    let (src, dst) = (12, 16);
    for i in 0..4 {
        out.swap(src + i, dst + i);
    }

    // ② TTL 复位（内核可能给了个很小的值）
    out[8] = 64;

    // ③ IP 头校验和：先清零再算
    out[10] = 0;
    out[11] = 0;
    let ip_ck = checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // ④ ICMP type 8(Echo Request) → 0(Echo Reply)
    out[ihl] = 0;

    // ⑤ ICMP 校验和：覆盖**整个 ICMP 消息**（头 + 数据）
    out[ihl + 2] = 0;
    out[ihl + 3] = 0;
    let icmp_ck = checksum(&out[ihl..]);
    out[ihl + 2..ihl + 4].copy_from_slice(&icmp_ck.to_be_bytes());

    out
}

/// 标准 Internet 校验和（RFC 1071）。
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 校验和算法本身要正确 —— 用 RFC 1071 的经典样例锁住。
#[test]
fn 校验和算法正确() {
    // RFC 1071 §3 的样例数据（末尾两字节留 0 参与计算）
    let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x00, 0x00];
    assert_eq!(checksum(&data), 0x220d);

    // 全零数据：取反后是 0xffff
    assert_eq!(checksum(&[0u8; 4]), 0xffff);
    // 奇数长度也要能算：单字节 0x01 补成 0x0100，取反得 0xfeff
    assert_eq!(checksum(&[0x01]), 0xfeff);
}

/// 审计 H3 复核：持续有包可取时，读循环也必须在看到停止信号后退出。
///
/// 复现的缺陷形态：`wait` 永远报「可读」、`recv` 永远有包（持续入站流量），
/// 旧实现只在 `wait` 返回后看 stop_event，内层 drain 循环里从不检查 →
/// `Tun::drop` 里的 `join()` 会被一直拖住。现在要求：停止信号置位后
/// 最多再取 0 个包就退出（`stopped()` 在 take 之前判断）。
#[test]
fn 读循环_持续有包时停止信号也必须退出() {
    use std::cell::Cell;
    let recv_calls = Cell::new(0usize);
    let mut emitted: Vec<Vec<u8>> = Vec::new();
    reader_loop(
        || WaitResult::Readable,
        || {
            let n = recv_calls.get() + 1;
            recv_calls.set(n);
            RecvResult::Packet(vec![n as u8])
        },
        // 收到第 3 个包之后停止信号置位
        || recv_calls.get() >= 3,
        |d| emitted.push(d),
    );
    assert_eq!(recv_calls.get(), 3, "停止信号置位后不得再取包");
    assert_eq!(emitted.len(), 3);
    assert_eq!(emitted[2], vec![3u8]);
}

/// 等待阶段（`WaitForMultipleObjectsEx` 返回 stop）直接退出，不碰取包。
#[test]
fn 读循环_等待阶段停止直接退出() {
    let mut waits = 0usize;
    let mut recvs = 0usize;
    reader_loop(
        || {
            waits += 1;
            WaitResult::Stop
        },
        || {
            recvs += 1;
            RecvResult::Drained
        },
        || false,
        |_| panic!("停止后不应再有包"),
    );
    assert_eq!(waits, 1);
    assert_eq!(recvs, 0);
}

/// 取尽（`Drained`）后必须回到等待，且能在下一轮停止时退出。
#[test]
fn 读循环_取尽后回到等待_再收到停止() {
    let mut waits = 0usize;
    let mut recvs = 0usize;
    let mut emitted = 0usize;
    // stopped 恒为 false：确保退出靠的是第二轮 wait 的 Stop，而不是停止信号
    reader_loop(
        || {
            waits += 1;
            if waits == 1 {
                WaitResult::Readable
            } else {
                WaitResult::Stop
            }
        },
        || {
            recvs += 1;
            if recvs == 1 {
                RecvResult::Packet(vec![1, 2, 3])
            } else {
                RecvResult::Drained
            }
        },
        || false,
        |_| emitted += 1,
    );
    assert_eq!(waits, 2, "取尽后应回到等待，第二轮收到 Stop");
    assert_eq!(recvs, 2);
    assert_eq!(emitted, 1);
}

/// 取包遇到致命错误（会话已结束）立即返回，不再回到等待。
#[test]
fn 读循环_取包致命错误直接退出() {
    let mut waits = 0usize;
    reader_loop(
        || {
            waits += 1;
            WaitResult::Readable
        },
        || RecvResult::Fatal,
        || false,
        |_| panic!("Fatal 不应产生包"),
    );
    assert_eq!(waits, 1, "Fatal 后不得再回到等待");
}

/// 停止事件是手动重置事件：置位后 `stop_signaled` 反复检查都为真（不被消费）。
#[test]
fn 停止事件_置位后_stop_signaled_为真且可反复检查() {
    unsafe {
        let ev = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
        assert!(!ev.is_null(), "CreateEventW 失败");
        assert!(!stop_signaled(ev), "初始应为未置位");
        assert_eq!(SetEvent(ev), 1, "SetEvent 失败");
        assert!(stop_signaled(ev), "置位后应为真");
        assert!(
            stop_signaled(ev),
            "手动重置事件不应被 WaitForSingleObject(0) 清掉"
        );
        CloseHandle(ev);
    }
}
