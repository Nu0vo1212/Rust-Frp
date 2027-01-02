//! Wintun 读线程的取包状态机（与 Win32 解耦，便于单测）。
//!
//! 只被 Windows 的 `tun_windows` 在生产代码里使用；这里放在平台无关模块并在
//! `cfg(test)` 下全平台编译，是为了这些单测在 Linux CI 上也能跑
//! （两平台的测试总数保持一致，文档数字门禁才有一个参考值）。

/// 等待阶段的结果（`WaitForMultipleObjectsEx` 的有效返回）。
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// 审计 H3 复核：持续有包可取时，读循环也必须在看到停止信号后退出。
    ///
    /// 复现的缺陷形态：`wait` 永远报「可读」、`recv` 永远有包（持续入站流量），
    /// 旧实现只在 `wait` 返回后看 stop_event，内层 drain 循环里从不检查 →
    /// `Tun::drop` 里的 `join()` 会被一直拖住。现在要求：停止信号置位后
    /// 最多再取 0 个包就退出（`stopped()` 在取包之前判断）。
    #[test]
    fn 读循环_持续有包时停止信号也必须退出() {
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

    /// 停止信号在第一包之前就置位：一个包都不取，直接退出。
    #[test]
    fn 读循环_停止信号在第一包之前置位则不取包() {
        let mut waits = 0usize;
        let mut recvs = 0usize;
        reader_loop(
            || {
                waits += 1;
                WaitResult::Readable
            },
            || {
                recvs += 1;
                RecvResult::Packet(vec![0u8])
            },
            || true,
            |_| panic!("已停止，不应产生包"),
        );
        assert_eq!(waits, 1);
        assert_eq!(recvs, 0, "停止判定在取包之前");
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
}
