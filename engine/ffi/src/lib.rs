//! C ABI for dashbeam send sessions.
//!
//! Safety rules this module enforces at the boundary:
//! * No panic may unwind into C. Every exported function runs inside
//!   `catch_unwind`, and the workspace builds with `panic = "unwind"` so that
//!   guard is actually compiled in (see `engine/Cargo.toml`).
//! * The event callback is an `extern "C-unwind" fn` and is invoked inside
//!   `catch_unwind`, so a panicking callback is contained instead of aborting
//!   the host process.
//! * Handles are valid from the moment `dashbeam_send_start` returns, including
//!   while the session is still coming up.
//! * `dashbeam_last_error` returns a pointer owned by the calling thread.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::net::{SocketAddrV4, SocketAddrV6};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use native::{start_share_items, SendResult, ShareItem};
use protocol::{
    AddrInfoOptions, AppHandle, DiscoveryModeOption, EventEmitter, FileMetadata, RelayModeOption,
    SendOptions,
};

// ---------------------------------------------------------------------------
// Status codes
// ---------------------------------------------------------------------------

/// Call succeeded.
pub const DASHBEAM_OK: c_int = 0;
/// A pointer argument was NULL, empty, or otherwise malformed.
pub const DASHBEAM_ERR_INVALID_ARG: c_int = -1;
/// The handle was never issued, or has already been stopped.
pub const DASHBEAM_ERR_UNKNOWN_HANDLE: c_int = -2;
/// Internal failure (panic caught at the boundary, shutdown error, ...).
pub const DASHBEAM_ERR_INTERNAL: c_int = -3;

/// ABI version of this header. Bumped whenever a signature or status code changes.
pub const DASHBEAM_ABI_VERSION: c_int = 3;

/// Upper bound on `path_count`. Guards `Vec::with_capacity` against a caller
/// passing a garbage length, which would otherwise abort on allocation.
const MAX_PATHS: usize = 4096;

/// Default receive page a scanned QR code opens. Mirrors
/// `frontend/src/lib/receive-link.ts` (`buildReceiveLink`).
const DEFAULT_RECEIVE_BASE_URL: &str = "https://app.dashbeam.net/receive";

/// Bounds on the pixel size of a rendered QR code.
const QR_MIN_SIZE: u32 = 64;
const QR_MAX_SIZE: u32 = 4096;

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("dashbeam tokio runtime")
    })
}

/// A share session, from the moment its handle is issued until it is stopped.
enum Session {
    /// `start_share_items` is still running. `cancelled` is raised by a stop
    /// that arrives during startup, so the session is torn down as soon as it
    /// becomes live instead of leaking a router and a blobs dir.
    Starting { cancelled: Arc<AtomicBool> },
    /// Fully online; dropping the `SendResult` cleans up the blobs dir.
    Live(Box<SendResult>),
}

fn sessions() -> &'static Mutex<HashMap<i64, Session>> {
    static S: OnceLock<Mutex<HashMap<i64, Session>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Lock the session table, tolerating poisoning.
///
/// A panic while the map was locked would otherwise make every later call fail
/// forever. The map holds plain ownership data with no broken invariants, so
/// taking the guard back is safe.
fn lock_sessions() -> MutexGuard<'static, HashMap<i64, Session>> {
    sessions().lock().unwrap_or_else(|e| e.into_inner())
}

static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

// ---------------------------------------------------------------------------
// Last error (per thread)
// ---------------------------------------------------------------------------

thread_local! {
    /// Owned by the calling thread, so the pointer handed to C stays valid
    /// until this thread's next `set_last_error` — no lock is held across the
    /// return, and no other thread can overwrite the buffer.
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Build a C string from arbitrary text.
///
/// An interior NUL cannot cross the C boundary. Event payloads are replaced
/// rather than dropped: losing a `share-error` would leave the caller waiting
/// for a timeout that never resolves.
fn c_string_lossy(s: &str) -> CString {
    match CString::new(s) {
        Ok(c) => c,
        Err(_) => CString::new(s.replace('\0', "\\0")).unwrap_or_default(),
    }
}

fn set_last_error(msg: &str) {
    LAST_ERROR.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            *slot = Some(c_string_lossy(msg));
        }
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            *slot = None;
        }
    });
}

// ---------------------------------------------------------------------------
// Options (JSON) -> protocol::SendOptions
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct FfiSendOptions {
    /// "default" | "disabled" | "custom"
    relay_mode: String,
    /// relay_mode = "custom" 时的 relay URL 列表
    relay_urls: Vec<String>,
    relay_auth_token: Option<String>,
    /// "default" | "custom"
    discovery_mode: String,
    pkarr_relay_url: Option<String>,
    dns_origin: Option<String>,
    /// "Id" | "RelayAndAddresses" | "Relay" | "Addresses"
    ticket_type: String,
    /// e.g. "0.0.0.0:0"
    ipv4_addr: Option<String>,
    ipv6_addr: Option<String>,
    /// 可选文件元数据（直接透传 protocol::FileMetadata 的 serde 形状）
    metadata: Option<FileMetadata>,

    // ---- 透明显示名（透明加密场景）------------------------------------------
    /// 与 paths 平行的显示名数组：display_names[i] 是 paths[i] 在接收端
    /// 看到的根条目名。数组可短于 paths，缺失/null 项用磁盘文件名。
    /// 例: paths=["/d/x.iso.pdf"], display_names=["x.iso"]
    display_names: Vec<Option<String>>,
    /// 对所有条目的文件名剥离的后缀（大小写不敏感），如 ".pdf"。
    /// 对文件条目剥根名；对目录条目递归剥其中每个文件的名字。
    /// 与 display_names 同时存在时，display_names 优先（直接覆盖根名）。
    strip_suffix: Option<String>,
}

fn map_options(o: &FfiSendOptions) -> anyhow::Result<SendOptions> {
    let relay_mode = match o.relay_mode.as_str() {
        "" | "default" => RelayModeOption::Default,
        "disabled" => RelayModeOption::Disabled,
        "custom" => {
            let urls = o
                .relay_urls
                .iter()
                .map(|s| {
                    iroh::RelayUrl::from_str(s)
                        .map_err(|e| anyhow::anyhow!("bad relay url {s}: {e}"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            RelayModeOption::Custom {
                urls,
                auth_token: o.relay_auth_token.clone(),
            }
        }
        other => anyhow::bail!("unknown relay_mode: {other}"),
    };

    let discovery_mode = match o.discovery_mode.as_str() {
        "" | "default" => DiscoveryModeOption::Default,
        "custom" => {
            let url = o
                .pkarr_relay_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("custom discovery requires pkarr_relay_url"))
                .and_then(|s| {
                    url::Url::parse(s).map_err(|e| anyhow::anyhow!("bad pkarr url: {e}"))
                })?;
            DiscoveryModeOption::Custom {
                pkarr_relay_url: url,
                dns_origin: o.dns_origin.clone(),
            }
        }
        other => anyhow::bail!("unknown discovery_mode: {other}"),
    };

    let ticket_type = if o.ticket_type.is_empty() {
        AddrInfoOptions::Id
    } else {
        AddrInfoOptions::from_str(&o.ticket_type)
            .map_err(|e| anyhow::anyhow!("bad ticket_type: {e}"))?
    };

    let magic_ipv4_addr = o
        .ipv4_addr
        .as_deref()
        .map(SocketAddrV4::from_str)
        .transpose()
        .map_err(|e| anyhow::anyhow!("bad ipv4_addr: {e}"))?;
    let magic_ipv6_addr = o
        .ipv6_addr
        .as_deref()
        .map(SocketAddrV6::from_str)
        .transpose()
        .map_err(|e| anyhow::anyhow!("bad ipv6_addr: {e}"))?;

    Ok(SendOptions {
        relay_mode,
        discovery_mode,
        ticket_type,
        magic_ipv4_addr,
        magic_ipv6_addr,
    })
}

/// 把 FFI 路径数组 + 显示名/剥后缀选项组装成 Vec<ShareItem>。
fn build_items(path_list: Vec<PathBuf>, o: &FfiSendOptions) -> Vec<ShareItem> {
    path_list
        .into_iter()
        .enumerate()
        .map(|(i, path)| ShareItem {
            path,
            display_name: o.display_names.get(i).cloned().flatten(),
            strip_suffix: o.strip_suffix.clone(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// EventEmitter -> C callback
// ---------------------------------------------------------------------------

/// event/payload 字符串仅在回调执行期间有效，C++ 侧需要复制。
///
/// `extern "C-unwind"` (not `extern "C"`) is deliberate: a plain `extern "C"`
/// fn is nounwind, so a panicking callback aborts the whole host process and
/// `catch_unwind` cannot help. Callers must still not throw C++ exceptions
/// through this pointer.
pub type DashbeamEventCb = extern "C-unwind" fn(*const c_char, *const c_char, *mut c_void);

struct CbEmitter {
    cb: DashbeamEventCb,
    user_data: usize, // 原始指针按值传递
}

unsafe impl Send for CbEmitter {}
unsafe impl Sync for CbEmitter {}

impl CbEmitter {
    fn fire(&self, name: &str, payload: Option<&str>) {
        let name = c_string_lossy(name);
        let payload = c_string_lossy(payload.unwrap_or(""));
        // Contain a panicking callback: it runs on a tokio worker, and an
        // escaping panic would take down the host process.
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            (self.cb)(
                name.as_ptr(),
                payload.as_ptr(),
                self.user_data as *mut c_void,
            );
        }));
        if outcome.is_err() {
            tracing::error!("dashbeam: event callback panicked; continuing");
        }
    }
}

impl EventEmitter for CbEmitter {
    fn emit_event(&self, event_name: &str) -> Result<(), String> {
        self.fire(event_name, None);
        Ok(())
    }
    fn emit_event_with_payload(&self, event_name: &str, payload: &str) -> Result<(), String> {
        self.fire(event_name, Some(payload));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Session shutdown
// ---------------------------------------------------------------------------

/// Router shutdown + endpoint close, mirroring `ShareHandle::stop()`.
async fn shutdown_async(session: SendResult) {
    use std::time::Duration;
    match tokio::time::timeout(Duration::from_secs(2), session.router.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("router shutdown error: {e}"),
        Err(_) => tracing::warn!("router shutdown timeout after 2s"),
    }
    session.router.endpoint().close().await;
    // `session` drops here: AutoCleanupDir removes the blobs dir.
}

/// Blocking shutdown for the C ABI, run on a dedicated thread.
///
/// The thread hop matters: `Runtime::block_on` panics with "Cannot start a
/// runtime from within a runtime" when the caller is already a tokio worker,
/// which is exactly what happens if C calls `dashbeam_send_stop` from inside
/// an event callback.
fn shutdown_blocking(session: SendResult) -> Result<(), ()> {
    let worker = std::thread::spawn(move || {
        catch_unwind(AssertUnwindSafe(|| {
            runtime().block_on(shutdown_async(session))
        }))
        .is_ok()
    });
    match worker.join() {
        Ok(true) => Ok(()),
        Ok(false) => Err(()),
        Err(_) => Err(()),
    }
}

/// Write through an optional out-pointer. NULL means "caller does not care".
unsafe fn write_i64(out: *mut i64, value: i64) {
    if !out.is_null() {
        *out = value;
    }
}

/// Shared body of `dashbeam_send_stop` / `dashbeam_send_stop_ex`.
///
/// Removing the session and reading its counter happen under one lock, so the
/// value written to `out_completed_peers` is final: once the session is out of
/// the map no peer can complete another pull. The lock is released before the
/// blocking shutdown, so a concurrent `send_start` / `completed_peers` caller
/// never waits behind a 2-second router teardown.
fn stop_session(handle: i64, out_completed_peers: *mut i64) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        // Take ownership under the lock, then drop the guard before blocking.
        let removed = lock_sessions().remove(&handle);
        match removed {
            None => {
                unsafe { write_i64(out_completed_peers, -1) };
                set_last_error(&format!("unknown handle {handle}"));
                DASHBEAM_ERR_UNKNOWN_HANDLE
            }
            Some(Session::Starting { cancelled }) => {
                // Still coming up: flag it and return immediately. The startup
                // task tears the session down once it becomes live.
                cancelled.store(true, Ordering::SeqCst);
                unsafe { write_i64(out_completed_peers, 0) };
                DASHBEAM_OK
            }
            Some(Session::Live(session)) => {
                // Read the final count while the session is out of the map:
                // no other thread can advance it from here on.
                unsafe { write_i64(out_completed_peers, session.completed_peers() as i64) };
                match shutdown_blocking(*session) {
                    Ok(()) => DASHBEAM_OK,
                    Err(()) => {
                        set_last_error("router shutdown failed");
                        DASHBEAM_ERR_INTERNAL
                    }
                }
            }
        }
    }));

    match outcome {
        Ok(code) => code,
        Err(_) => {
            unsafe { write_i64(out_completed_peers, -1) };
            set_last_error("panic in dashbeam_send_stop");
            DASHBEAM_ERR_INTERNAL
        }
    }
}

// ---------------------------------------------------------------------------
// C ABI
// ---------------------------------------------------------------------------

/// 启动分享。立即返回句柄（>0），句柄自返回起即可用于 stop；
/// 分享就绪后以 "share-ready" 事件回调 {"handle","ticket","hash","size","entry_type"}，
/// 失败回调 "share-error"（payload 为错误文本）。
/// options_json 可为 NULL（全默认）。
/// 返回负值表示参数错误，错误文本见 dashbeam_last_error。
#[no_mangle]
pub extern "C" fn dashbeam_send_start(
    paths: *const *const c_char,
    path_count: usize,
    options_json: *const c_char,
    event_cb: Option<DashbeamEventCb>,
    user_data: *mut c_void,
) -> i64 {
    let result = catch_unwind(AssertUnwindSafe(|| -> anyhow::Result<i64> {
        if paths.is_null() || path_count == 0 {
            anyhow::bail!("paths is null or empty");
        }
        if path_count > MAX_PATHS {
            anyhow::bail!("path_count {path_count} exceeds limit {MAX_PATHS}");
        }

        let mut path_list = Vec::with_capacity(path_count);
        for i in 0..path_count {
            let p = unsafe { *paths.add(i) };
            if p.is_null() {
                anyhow::bail!("paths[{i}] is null");
            }
            let s = unsafe { CStr::from_ptr(p) }
                .to_str()
                .map_err(|e| anyhow::anyhow!("paths[{i}] not utf-8: {e}"))?;
            path_list.push(PathBuf::from(s));
        }

        let ffi_opts: FfiSendOptions = if options_json.is_null() {
            FfiSendOptions::default()
        } else {
            let json = unsafe { CStr::from_ptr(options_json) }
                .to_str()
                .map_err(|e| anyhow::anyhow!("options not utf-8: {e}"))?;
            serde_json::from_str(json).map_err(|e| anyhow::anyhow!("bad options json: {e}"))?
        };
        let options = map_options(&ffi_opts)?;
        let metadata = ffi_opts.metadata.clone();
        let items = build_items(path_list, &ffi_opts);

        let handle_id = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);

        // Register before spawning: the handle must be stoppable from the very
        // moment it is handed to C, not only once the session is online.
        let cancelled = Arc::new(AtomicBool::new(false));
        lock_sessions().insert(
            handle_id,
            Session::Starting {
                cancelled: cancelled.clone(),
            },
        );

        let emitter = event_cb.map(|cb| {
            Arc::new(CbEmitter {
                cb,
                user_data: user_data as usize,
            })
        });
        let app_handle: AppHandle = emitter.clone().map(|e| e as Arc<dyn EventEmitter>);

        // Run the startup on its own task so a panic inside it surfaces as a
        // `JoinError` here instead of killing the runtime. Wrapping the call in
        // `catch_unwind` would not help: it only covers creating the future,
        // not polling it.
        let startup = runtime()
            .spawn(async move { start_share_items(items, options, &app_handle, metadata).await });

        runtime().spawn(async move {
            let emit = |name: &str, payload: &str| {
                if let Some(emitter) = &emitter {
                    emitter.fire(name, Some(payload));
                }
            };

            let outcome = match startup.await {
                Ok(result) => result,
                Err(join_err) => {
                    let msg = if join_err.is_panic() {
                        "panic while starting share"
                    } else {
                        "share startup task was cancelled"
                    };
                    Err(anyhow::anyhow!(msg))
                }
            };

            match outcome {
                Ok(result) => {
                    if cancelled.load(Ordering::SeqCst) {
                        // stop() arrived during startup and already told the
                        // caller it succeeded; tear down without announcing.
                        runtime().spawn(async move { shutdown_async(result).await });
                        return;
                    }
                    let ready = serde_json::json!({
                        "handle": handle_id,
                        "ticket": result.ticket,
                        "hash": result.hash,
                        "size": result.size,
                        "entry_type": result.entry_type,
                    });
                    // Publish before announcing, so a stop() issued from inside
                    // the share-ready callback finds a live session.
                    lock_sessions().insert(handle_id, Session::Live(Box::new(result)));
                    emit("share-ready", &ready.to_string());
                }
                Err(e) => {
                    lock_sessions().remove(&handle_id);
                    set_last_error(&format!("{e:#}"));
                    emit("share-error", &format!("{e:#}"));
                }
            }
        });

        Ok(handle_id)
    }));

    match result {
        Ok(Ok(h)) => {
            clear_last_error();
            h
        }
        Ok(Err(e)) => {
            set_last_error(&format!("{e:#}"));
            DASHBEAM_ERR_INVALID_ARG as i64
        }
        Err(_) => {
            set_last_error("panic in dashbeam_send_start");
            DASHBEAM_ERR_INTERNAL as i64
        }
    }
}

/// 取消分享并释放句柄。成功返回 0，句柄不存在返回 DASHBEAM_ERR_UNKNOWN_HANDLE。
///
/// 会阻塞至多约 2 秒（router shutdown 超时），但可以在事件回调里安全调用。
#[no_mangle]
pub extern "C" fn dashbeam_send_stop(handle: i64) -> c_int {
    stop_session(handle, std::ptr::null_mut())
}

/// 取消分享并释放句柄，并取出停止前最后一次的已完成对端数。
///
/// out_completed_peers 可为 NULL（等价于 dashbeam_send_stop）。
/// 非 NULL 时：句柄有效则写入最终计数（读取与摘除在同一把锁内完成，无竞态）；
/// 句柄无效则写入 -1。
/// 成功返回 0，句柄不存在返回 DASHBEAM_ERR_UNKNOWN_HANDLE。
#[no_mangle]
pub extern "C" fn dashbeam_send_stop_ex(handle: i64, out_completed_peers: *mut i64) -> c_int {
    stop_session(handle, out_completed_peers)
}

/// 已完成完整传输的对端数（share 会话内累计）。
/// 句柄无效返回 -1；会话仍在启动中返回 0。
#[no_mangle]
pub extern "C" fn dashbeam_send_completed_peers(handle: i64) -> i64 {
    catch_unwind(AssertUnwindSafe(|| match lock_sessions().get(&handle) {
        Some(Session::Live(session)) => session.completed_peers() as i64,
        Some(Session::Starting { .. }) => 0,
        None => -1,
    }))
    .unwrap_or(-1)
}

/// 停止并释放所有会话（进程退出前调用）。
///
/// 不销毁全局 tokio runtime：它是 `OnceLock` 持有的进程级单例，
/// 销毁后无法再重建。返回被停止的会话数，失败返回负值。
#[no_mangle]
pub extern "C" fn dashbeam_shutdown() -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        let drained: Vec<Session> = {
            let mut guard = lock_sessions();
            guard.drain().map(|(_, session)| session).collect()
        };

        let mut stopped = 0;
        for session in drained {
            match session {
                Session::Starting { cancelled } => {
                    cancelled.store(true, Ordering::SeqCst);
                    stopped += 1;
                }
                Session::Live(session) => {
                    if shutdown_blocking(*session).is_ok() {
                        stopped += 1;
                    }
                }
            }
        }
        stopped
    }));

    match outcome {
        Ok(n) => n,
        Err(_) => {
            set_last_error("panic in dashbeam_shutdown");
            DASHBEAM_ERR_INTERNAL
        }
    }
}

/// ABI 版本号；与 dashbeam.h 中的 DASHBEAM_ABI_VERSION 一致。
#[no_mangle]
pub extern "C" fn dashbeam_ffi_version() -> c_int {
    DASHBEAM_ABI_VERSION
}

// ---------------------------------------------------------------------------
// QR code
// ---------------------------------------------------------------------------

/// The receive link a scanned QR code opens: `<base>?ticket=<ticket>`.
///
/// `base_url` may be NULL for the default page. Kept separate from the
/// renderer so callers can log or display the encoded URL without generating
/// a bitmap.
fn build_receive_link(ticket: &str, base_url: Option<&str>) -> String {
    let base = base_url.unwrap_or(DEFAULT_RECEIVE_BASE_URL);
    let base = base.trim_end_matches('/');
    // A ticket is base32/hex plus separators: none of it needs escaping, but
    // percent-encode defensively so a malformed ticket cannot inject a query.
    let mut link = String::with_capacity(base.len() + ticket.len() + 8);
    link.push_str(base);
    link.push_str("?ticket=");
    for byte in ticket.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                link.push(byte as char)
            }
            _ => link.push_str(&format!("%{byte:02X}")),
        }
    }
    link
}

/// Renders `text` as a QR code into the top-left corner of `out` as 32-bit
/// BGRA pixels, and returns the side of the square it wrote.
///
/// The image is `(modules + 8) * min_module_px` square, quiet zone included,
/// and is written flush to the top-left corner so the caller can use
/// `rows[..side * side]` as a tightly packed bitmap. Nothing outside that
/// square is touched.
///
/// Returns `None` when the buffer is too small, `min_module_px` is zero, or
/// the text will not fit in a QR code.
fn render_qr_bgra(text: &str, min_module_px: u32, out: &mut [u32], w: u32, h: u32) -> Option<u32> {
    use qrcode::{EcLevel, QrCode};

    if min_module_px == 0 {
        set_last_error("min_module_px must be at least 1");
        return None;
    }
    let code = match QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M) {
        Ok(code) => code,
        Err(e) => {
            set_last_error(&format!("text does not fit in a QR code: {e}"));
            return None;
        }
    };

    // A QR code needs a 4-module quiet zone on every side or scanners fail.
    const QUIET_MODULES: u32 = 4;
    let code_modules = code.width() as u32;
    let total_modules = code_modules + 2 * QUIET_MODULES;
    let side = total_modules.checked_mul(min_module_px)?;
    if side > w || side > h || side == 0 {
        set_last_error(&format!(
            "buffer {w}x{h} too small: need {side}x{side} for {total_modules} modules at {min_module_px}px"
        ));
        return None;
    }

    // Paint only the square we return. Rows are still `w` apart, so the caller
    // reads `out[y * w .. y * w + side]` for each row.
    let row_stride = w as usize;
    let module_px = min_module_px as usize;
    let quiet_px = (QUIET_MODULES * min_module_px) as usize;
    let side_usize = side as usize;

    for y in 0..side_usize {
        let row = &mut out[y * row_stride..y * row_stride + side_usize];
        row.fill(0xFFFF_FFFF); // white: background and quiet zone
    }
    for y in 0..code_modules as usize {
        for dy in 0..module_px {
            let py = quiet_px + y * module_px + dy;
            let row = &mut out[py * row_stride..py * row_stride + side_usize];
            for x in 0..code_modules as usize {
                if code[(x, y)] != qrcode::Color::Dark {
                    continue;
                }
                let px = quiet_px + x * module_px;
                row[px..px + module_px].fill(0xFF00_0000);
            }
        }
    }
    Some(side)
}

/// Renders the receive link for `ticket` as a QR code into a caller-owned
/// buffer of 32-bit BGRA pixels, ready for Win32 `StretchDIBits`.
///
/// `ticket` is the value from the `share-ready` event payload. `base_url` may
/// be NULL to use the default receive page.
///
/// `min_module_px` is the size in pixels of one QR module (>= 1); the rendered
/// image is `(modules + 8) * min_module_px` square, quiet zone included.
///
/// On entry `*out_width` / `*out_height` are the buffer dimensions; on a
/// successful return they hold the side of the square that was actually
/// written, which is `(modules + 8) * min_module_px` and normally smaller than
/// the buffer. The code sits flush in the top-left corner, so row `y` of the
/// image is `out[y * buffer_width .. y * buffer_width + side]`.
///
/// `out` must have room for `*out_width * *out_height` `uint32_t` on entry.
///
/// The library never allocates the buffer, so there is nothing for the caller
/// to free and no ownership to get wrong across the ABI.
///
/// Returns `DASHBEAM_OK`, `DASHBEAM_ERR_INVALID_ARG` (bad arguments, buffer
/// too small, or ticket too long for a QR code), or `DASHBEAM_ERR_INTERNAL`.
#[no_mangle]
pub extern "C" fn dashbeam_ticket_qr_bgra(
    ticket: *const c_char,
    base_url: *const c_char,
    min_module_px: u32,
    out: *mut u32,
    out_width: *mut u32,
    out_height: *mut u32,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| -> c_int {
        if ticket.is_null() || out.is_null() || out_width.is_null() || out_height.is_null() {
            set_last_error("ticket, out, out_width and out_height must not be NULL");
            return DASHBEAM_ERR_INVALID_ARG;
        }
        let (w, h) = unsafe { (*out_width, *out_height) };
        if w < QR_MIN_SIZE || h < QR_MIN_SIZE || w > QR_MAX_SIZE || h > QR_MAX_SIZE {
            set_last_error(&format!(
                "buffer size {w}x{h} outside {QR_MIN_SIZE}..{QR_MAX_SIZE}"
            ));
            return DASHBEAM_ERR_INVALID_ARG;
        }

        let ticket = match unsafe { CStr::from_ptr(ticket) }.to_str() {
            Ok(t) if !t.is_empty() => t,
            Ok(_) => {
                set_last_error("ticket is empty");
                return DASHBEAM_ERR_INVALID_ARG;
            }
            Err(e) => {
                set_last_error(&format!("ticket is not utf-8: {e}"));
                return DASHBEAM_ERR_INVALID_ARG;
            }
        };
        let base = if base_url.is_null() {
            None
        } else {
            match unsafe { CStr::from_ptr(base_url) }.to_str() {
                Ok(b) if !b.is_empty() => Some(b),
                Ok(_) => {
                    set_last_error("base_url is empty; pass NULL for the default");
                    return DASHBEAM_ERR_INVALID_ARG;
                }
                Err(e) => {
                    set_last_error(&format!("base_url is not utf-8: {e}"));
                    return DASHBEAM_ERR_INVALID_ARG;
                }
            }
        };

        let link = build_receive_link(ticket, base);
        // SAFETY: `w`/`h` were range-checked above, so the product cannot
        // overflow on a 64-bit target and stays far below `isize::MAX`.
        let len = (w as usize) * (h as usize);
        let buffer = unsafe { std::slice::from_raw_parts_mut(out, len) };

        match render_qr_bgra(&link, min_module_px, buffer, w, h) {
            Some(side) => {
                // Report the square that actually holds the code, NOT the
                // buffer size: the caller uses these to crop the bitmap.
                unsafe { *out_width = side };
                unsafe { *out_height = side };
                DASHBEAM_OK
            }
            None => DASHBEAM_ERR_INVALID_ARG,
        }
    }));

    match outcome {
        Ok(code) => code,
        Err(_) => {
            set_last_error("panic in dashbeam_ticket_qr_bgra");
            DASHBEAM_ERR_INTERNAL
        }
    }
}

/// 最近一次的 FFI 错误文本；无错误返回 NULL。
///
/// 指针由调用线程持有，在本线程下一次调用任何 FFI 函数前有效；
/// 不要 free，也不要跨线程使用。
#[no_mangle]
pub extern "C" fn dashbeam_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| {
        slot.try_borrow()
            .ok()
            .and_then(|slot| slot.as_ref().map(|c| c.as_ptr()))
            .unwrap_or(std::ptr::null())
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn null_cstr() -> *const c_char {
        std::ptr::null()
    }

    fn null_paths() -> *const *const c_char {
        std::ptr::null()
    }

    #[test]
    fn last_error_pointer_survives_until_next_set() {
        set_last_error("first error, quite long");
        let p = dashbeam_last_error();
        assert!(!p.is_null());
        let first = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        assert_eq!(first, "first error, quite long");

        // Reading again through the same pointer must still be valid: the
        // buffer is thread-owned and no lock is held across the return.
        let again = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        assert_eq!(again, first);

        set_last_error("second");
        let q = dashbeam_last_error();
        assert_eq!(
            unsafe { CStr::from_ptr(q) }.to_string_lossy(),
            "second",
            "a new set must not invalidate the previously returned pointer"
        );
    }

    #[test]
    fn last_error_is_null_when_unset() {
        clear_last_error();
        assert!(dashbeam_last_error().is_null());
    }

    #[test]
    fn last_error_strips_interior_nul() {
        set_last_error("bad\0payload");
        let p = dashbeam_last_error();
        assert!(!p.is_null(), "an interior NUL must not lose the message");
        assert_eq!(
            unsafe { CStr::from_ptr(p) }.to_string_lossy(),
            "bad\\0payload"
        );
    }

    #[test]
    fn c_string_lossy_keeps_text_with_interior_nul() {
        assert_eq!(c_string_lossy("ok").to_bytes(), b"ok");
        assert_eq!(c_string_lossy("a\0b").to_bytes(), b"a\\0b");
    }

    #[test]
    fn stop_rejects_unknown_handle() {
        let mut peers = 42i64;
        let rc = dashbeam_send_stop_ex(i64::MAX, &mut peers);
        assert_eq!(rc, DASHBEAM_ERR_UNKNOWN_HANDLE);
        assert_eq!(peers, -1, "invalid handle must write -1");
        assert!(!dashbeam_last_error().is_null());

        assert_eq!(dashbeam_send_stop(i64::MAX), DASHBEAM_ERR_UNKNOWN_HANDLE);
        assert_eq!(dashbeam_send_completed_peers(i64::MAX), -1);
    }

    #[test]
    fn stop_accepts_null_out_pointer() {
        assert_eq!(
            dashbeam_send_stop_ex(i64::MAX, std::ptr::null_mut()),
            DASHBEAM_ERR_UNKNOWN_HANDLE
        );
    }

    #[test]
    fn start_rejects_bad_arguments() {
        let cb: Option<DashbeamEventCb> = None;
        assert_eq!(
            dashbeam_send_start(null_paths(), 0, null_cstr(), cb, std::ptr::null_mut()),
            DASHBEAM_ERR_INVALID_ARG as i64
        );

        let one = [null_cstr()];
        assert_eq!(
            dashbeam_send_start(one.as_ptr(), 1, null_cstr(), cb, std::ptr::null_mut()),
            DASHBEAM_ERR_INVALID_ARG as i64
        );

        // Oversized count must not reach Vec::with_capacity.
        assert_eq!(
            dashbeam_send_start(
                one.as_ptr(),
                usize::MAX,
                null_cstr(),
                cb,
                std::ptr::null_mut()
            ),
            DASHBEAM_ERR_INVALID_ARG as i64
        );
    }

    #[test]
    fn start_rejects_bad_options_json() {
        let path = CString::new("x").unwrap();
        let paths = [path.as_ptr()];
        let bad = CString::new("{not json").unwrap();
        assert_eq!(
            dashbeam_send_start(paths.as_ptr(), 1, bad.as_ptr(), None, std::ptr::null_mut()),
            DASHBEAM_ERR_INVALID_ARG as i64
        );
    }

    #[test]
    fn map_options_rejects_unknown_modes() {
        let o = FfiSendOptions {
            relay_mode: "nope".into(),
            ..Default::default()
        };
        assert!(map_options(&o).is_err());

        let o = FfiSendOptions {
            discovery_mode: "nope".into(),
            ..Default::default()
        };
        assert!(map_options(&o).is_err());

        let o = FfiSendOptions {
            ticket_type: "nope".into(),
            ..Default::default()
        };
        assert!(map_options(&o).is_err());
    }

    #[test]
    fn build_items_pairs_display_names_with_paths() {
        let o = FfiSendOptions {
            display_names: vec![Some("x.iso".into()), None],
            strip_suffix: Some(".pdf".into()),
            ..Default::default()
        };
        let items = build_items(
            vec![PathBuf::from("/d/a.pdf"), PathBuf::from("/d/b.pdf")],
            &o,
        );
        assert_eq!(items[0].display_name.as_deref(), Some("x.iso"));
        assert_eq!(items[1].display_name, None, "missing entries stay null");
        assert_eq!(items[0].strip_suffix.as_deref(), Some(".pdf"));
        assert_eq!(items[1].strip_suffix.as_deref(), Some(".pdf"));
    }

    #[test]
    fn build_items_tolerates_short_display_name_array() {
        let o = FfiSendOptions {
            display_names: vec![Some("only-first".into())],
            ..Default::default()
        };
        let items = build_items(
            vec![
                PathBuf::from("/d/a"),
                PathBuf::from("/d/b"),
                PathBuf::from("/d/c"),
            ],
            &o,
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].display_name.as_deref(), Some("only-first"));
        assert!(items[1].display_name.is_none());
        assert!(items[2].display_name.is_none());
    }

    #[test]
    fn panicking_callback_is_contained() {
        extern "C-unwind" fn boom(_: *const c_char, _: *const c_char, _: *mut c_void) {
            panic!("callback exploded");
        }
        let emitter = CbEmitter {
            cb: boom,
            user_data: 0,
        };
        // Must return normally instead of aborting the process.
        emitter.fire("share-ready", Some("{}"));
    }

    #[test]
    fn callback_receives_nul_sanitized_payload() {
        static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
        extern "C-unwind" fn record(_: *const c_char, payload: *const c_char, _: *mut c_void) {
            let text = unsafe { CStr::from_ptr(payload) }
                .to_string_lossy()
                .into_owned();
            SEEN.lock().unwrap_or_else(|e| e.into_inner()).push(text);
        }
        let emitter = CbEmitter {
            cb: record,
            user_data: 0,
        };
        emitter.fire("share-error", Some("boom\0bad"));
        let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(seen.last().map(String::as_str), Some("boom\\0bad"));
    }

    #[test]
    fn abi_version_is_stable() {
        assert_eq!(dashbeam_ffi_version(), DASHBEAM_ABI_VERSION);
    }

    // ---- QR -------------------------------------------------------------

    #[test]
    fn receive_link_matches_the_frontend_shape() {
        assert_eq!(
            build_receive_link("blobabc", None),
            "https://app.dashbeam.net/receive?ticket=blobabc"
        );
        // A trailing slash must not double up.
        assert_eq!(
            build_receive_link("t", Some("https://example.com/r/")),
            "https://example.com/r?ticket=t"
        );
        // Anything that could inject a query is percent-encoded.
        assert_eq!(
            build_receive_link("a&b=c d", None),
            "https://app.dashbeam.net/receive?ticket=a%26b%3Dc%20d"
        );
    }

    /// Renders through the exported function and returns the tightly packed
    /// pixels plus the reported side.
    fn render_via_ffi(ticket: &str, module_px: u32) -> (Vec<u32>, u32) {
        const BUF: u32 = 1024;
        let t = CString::new(ticket).unwrap();
        let mut w = BUF;
        let mut h = BUF;
        let mut buf = vec![0u32; (BUF * BUF) as usize];
        let rc = dashbeam_ticket_qr_bgra(
            t.as_ptr(),
            std::ptr::null(),
            module_px,
            buf.as_mut_ptr(),
            &mut w,
            &mut h,
        );
        assert_eq!(rc, DASHBEAM_OK, "render should succeed");
        // The reported side is the image size, not the buffer size, so the
        // caller can crop a tight bitmap.
        assert_eq!(w, h, "the image is square");
        assert!(w <= BUF, "reported side fits in the buffer");
        // Repack the top-left square into a contiguous buffer.
        let stride = BUF as usize;
        let side = w as usize;
        let mut tight = Vec::with_capacity(side * side);
        for y in 0..side {
            tight.extend_from_slice(&buf[y * stride..y * stride + side]);
        }
        (tight, w)
    }

    #[test]
    fn rendered_qr_matches_the_reference_encoding() {
        // The point of the whole feature: a scan must reach the receive page.
        let ticket = "blobacabcde".to_string() + &"a".repeat(200);
        let module_px = 4usize;
        let (buf, size) = render_via_ffi(&ticket, module_px as u32);

        let link = build_receive_link(&ticket, None);
        let reference =
            qrcode::QrCode::with_error_correction_level(link.as_bytes(), qrcode::EcLevel::M)
                .expect("link fits");
        let modules = reference.width();

        // The reported side is exactly (modules + 2 quiet) * module_px.
        let quiet = 4 * module_px;
        assert_eq!(
            size as usize,
            (modules + 8) * module_px,
            "reported side is the code plus quiet zone, not the buffer"
        );

        // Every module must land where the encoder says it should.
        let stride = size as usize;
        for y in 0..modules {
            for x in 0..modules {
                let px = buf[(quiet + y * module_px) * stride + quiet + x * module_px];
                let dark = px == 0xFF00_0000;
                assert_eq!(
                    dark,
                    reference[(x, y)] == qrcode::Color::Dark,
                    "module ({x},{y}) matches the reference encoding"
                );
            }
        }
        // The quiet zone must stay white, or scanners fail.
        assert_eq!(buf[0], 0xFFFF_FFFF, "quiet zone is white");
    }

    #[test]
    fn qr_rejects_bad_arguments() {
        let t = CString::new("t").unwrap();
        let mut w = 256u32;
        let mut h = 256u32;
        let mut buf = vec![0u32; 256 * 256];

        assert_eq!(
            dashbeam_ticket_qr_bgra(
                std::ptr::null(),
                std::ptr::null(),
                4,
                buf.as_mut_ptr(),
                &mut w,
                &mut h
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
        assert_eq!(
            dashbeam_ticket_qr_bgra(
                t.as_ptr(),
                std::ptr::null(),
                4,
                std::ptr::null_mut(),
                &mut w,
                &mut h
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
        // Zero module size would divide by zero in the renderer.
        assert_eq!(
            dashbeam_ticket_qr_bgra(
                t.as_ptr(),
                std::ptr::null(),
                0,
                buf.as_mut_ptr(),
                &mut w,
                &mut h
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
        // Buffer too small for the requested module size.
        let (mut sw, mut sh) = (64u32, 64u32);
        let mut small = vec![0u32; 64 * 64];
        assert_eq!(
            dashbeam_ticket_qr_bgra(
                t.as_ptr(),
                std::ptr::null(),
                8,
                small.as_mut_ptr(),
                &mut sw,
                &mut sh
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
        // Out-of-range buffer size.
        let (mut bw, mut bh) = (8u32, 8u32);
        let mut tiny = vec![0u32; 64];
        assert_eq!(
            dashbeam_ticket_qr_bgra(
                t.as_ptr(),
                std::ptr::null(),
                4,
                tiny.as_mut_ptr(),
                &mut bw,
                &mut bh
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
        // Empty ticket is a caller bug, not a blank QR code.
        let empty = CString::new("").unwrap();
        let (mut ew, mut eh) = (256u32, 256u32);
        assert_eq!(
            dashbeam_ticket_qr_bgra(
                empty.as_ptr(),
                std::ptr::null(),
                4,
                buf.as_mut_ptr(),
                &mut ew,
                &mut eh
            ),
            DASHBEAM_ERR_INVALID_ARG
        );
    }

    #[test]
    fn qr_output_is_square_and_reports_its_size() {
        let (buf, size) = render_via_ffi("blobabc", 3);
        assert_eq!(buf.len(), (size * size) as usize);
        // A QR code is square; the caller gets back the smaller dimension.
        assert!(size >= 21 * 3, "at least a version-1 code plus quiet zone");
    }
}
