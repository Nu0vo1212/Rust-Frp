use super::*;

// ---------------------------------------------------------------------------
// Win32 FFI（只声明用到的那几个，不引 windows-sys 依赖）
// ---------------------------------------------------------------------------

pub(crate) type Handle = *mut c_void;
pub(crate) type Hmodule = *mut c_void;
pub(crate) type Bool = i32;
pub(crate) type Dword = u32;
pub(crate) type Lpcwstr = *const u16;

pub(crate) const ERROR_NO_MORE_ITEMS: Dword = 259;
pub(crate) const ERROR_BUFFER_OVERFLOW: Dword = 111;
pub(crate) const INFINITE: Dword = 0xFFFF_FFFF;
/// `WaitForSingleObject` / `WaitForMultipleObjectsEx` 的返回值：对象已触发。
pub(crate) const WAIT_OBJECT_0: Dword = 0;
pub(crate) const LOAD_WITH_ALTERED_SEARCH_PATH: Dword = 0x0000_0008;
/// 只搜 System32（审计 47：不再让裸文件名走默认搜索顺序，那包含 CWD）。
pub(crate) const LOAD_LIBRARY_SEARCH_SYSTEM32: Dword = 0x0000_0800;

/// `GUID`（16 字节）。传全零给 Wintun 表示"自己生成一个"。
#[repr(C)]
pub(crate) struct Guid {
    pub(crate) data: [u8; 16],
}

#[link(name = "kernel32")]
extern "system" {
    pub(crate) fn LoadLibraryExW(file: Lpcwstr, file: Handle, flags: Dword) -> Hmodule;
    pub(crate) fn GetProcAddress(module: Hmodule, name: *const u8) -> *mut c_void;
    pub(crate) fn FreeLibrary(module: Hmodule) -> Bool;
    pub(crate) fn GetLastError() -> Dword;
    pub(crate) fn CreateEventW(
        attr: *mut c_void,
        manual: Bool,
        initial: Bool,
        name: Lpcwstr,
    ) -> Handle;
    pub(crate) fn SetEvent(handle: Handle) -> Bool;
    pub(crate) fn WaitForSingleObject(handle: Handle, ms: Dword) -> Dword;
    pub(crate) fn CloseHandle(handle: Handle) -> Bool;
}

pub(crate) fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// 把 Rust 字符串转成以 0 结尾的 UTF-16。
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// Wintun 函数表
// ---------------------------------------------------------------------------

/// Wintun 导出的函数指针集合。
///
/// 全部通过 `GetProcAddress` 拿 —— **不在链接期依赖 wintun.dll**，
/// 这样没装驱动的机器上程序照样能启动（只是用到 VirtualNet 时报错）。
pub(crate) struct WintunApi {
    pub(crate) module: Hmodule,
    pub(crate) create_adapter:
        unsafe extern "system" fn(Lpcwstr, Lpcwstr, *const Guid) -> *mut c_void,
    pub(crate) close_adapter: unsafe extern "system" fn(*mut c_void),
    pub(crate) start_session: unsafe extern "system" fn(*mut c_void, Dword) -> *mut c_void,
    pub(crate) end_session: unsafe extern "system" fn(*mut c_void),
    pub(crate) get_read_wait_event: unsafe extern "system" fn(*mut c_void) -> Handle,
    pub(crate) receive_packet: unsafe extern "system" fn(*mut c_void, *mut Dword) -> *mut u8,
    pub(crate) release_receive_packet: unsafe extern "system" fn(*mut c_void, *const u8),
    pub(crate) allocate_send_packet: unsafe extern "system" fn(*mut c_void, Dword) -> *mut u8,
    pub(crate) send_packet: unsafe extern "system" fn(*mut c_void, *const u8),
}

// SAFETY：函数指针本身是 `Send + Sync`（它们是纯代码地址）；
// `module` 是进程级 DLL 句柄，只在 Drop 里被 `FreeLibrary` 一次，
// 而 `WintunApi` 由 `Arc` 持有、Drop 时保证最后一个引用。
unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe { FreeLibrary(self.module) };
        }
    }
}

impl WintunApi {
    /// 按优先级找 `wintun.dll` 并取全函数表。
    pub(crate) fn load() -> anyhow::Result<Arc<Self>> {
        // 审计 47：**不再从当前工作目录（CWD）加载，也不再让裸文件名走系统
        // 默认搜索顺序**（那同样包含 CWD）—— 攻击者只要在进程的 CWD 放一个
        // 恶意 `wintun.dll`，程序启动时就会加载它（DLL 预置 → 本地提权）。
        // 现在只认：① 环境变量 NFRP_WINTUN_DLL 的显式路径；
        // ② 可执行文件同目录；③ System32（显式 LOAD_LIBRARY_SEARCH_SYSTEM32）。
        let mut candidates: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("NFRP_WINTUN_DLL") {
            if !p.trim().is_empty() {
                candidates.push(p);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll").to_string_lossy().into_owned());
            }
        }
        let mut tried = Vec::new();
        for path in &candidates {
            let w = wide(path);
            let m = unsafe {
                LoadLibraryExW(
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                )
            };
            if m.is_null() {
                tried.push(path.clone());
                continue;
            }
            match Self::from_module(m) {
                Ok(api) => return Ok(Arc::new(api)),
                Err(e) => {
                    unsafe { FreeLibrary(m) };
                    tried.push(format!("{path}（导出的函数不全：{e}）"));
                }
            }
        }

        // ③ System32：显式只搜系统目录（不走 CWD / PATH）
        let w = wide("wintun.dll");
        let m = unsafe {
            LoadLibraryExW(
                w.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if m.is_null() {
            tried.push("System32\\wintun.dll".to_string());
        } else {
            match Self::from_module(m) {
                Ok(api) => return Ok(Arc::new(api)),
                Err(e) => {
                    unsafe { FreeLibrary(m) };
                    tried.push(format!("System32\\wintun.dll（导出的函数不全：{e}）"));
                }
            }
        }

        anyhow::bail!(
            "找不到可用的 wintun.dll，VirtualNet 在 Windows 上需要它。\n\
             已尝试：{}\n\
             解决办法：从 https://www.wintun.net/ 下载对应架构的 wintun.dll\n\
             （64 位程序用 bin/amd64/wintun.dll），放到 nfrp 可执行文件旁边，\n\
             或用环境变量 NFRP_WINTUN_DLL 指定完整路径。",
            tried.join("、")
        )
    }

    pub(crate) fn from_module(module: Hmodule) -> anyhow::Result<Self> {
        /// 取一个导出函数；不存在就报错（点名是哪个）。
        unsafe fn sym<T>(module: Hmodule, name: &str) -> anyhow::Result<T> {
            let c = std::ffi::CString::new(name).expect("符号名不含 NUL");
            let p = GetProcAddress(module, c.as_ptr() as *const u8);
            if p.is_null() {
                anyhow::bail!("缺少导出 {name}");
            }
            // SAFETY：调用方保证 `name` 与 `T` 的函数签名一致（Wintun 的 ABI 稳定）。
            Ok(std::mem::transmute_copy::<*mut c_void, T>(&p))
        }

        unsafe {
            Ok(Self {
                module,
                create_adapter: sym(module, "WintunCreateAdapter")?,
                close_adapter: sym(module, "WintunCloseAdapter")?,
                start_session: sym(module, "WintunStartSession")?,
                end_session: sym(module, "WintunEndSession")?,
                get_read_wait_event: sym(module, "WintunGetReadWaitEvent")?,
                receive_packet: sym(module, "WintunReceivePacket")?,
                release_receive_packet: sym(module, "WintunReleaseReceivePacket")?,
                allocate_send_packet: sym(module, "WintunAllocateSendPacket")?,
                send_packet: sym(module, "WintunSendPacket")?,
            })
        }
    }
}
