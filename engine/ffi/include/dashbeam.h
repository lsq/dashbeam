#ifndef DASHBEAM_H
#define DASHBEAM_H

#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
#  ifdef DASHBEAM_BUILD
#    define DASHBEAM_API __declspec(dllexport)
#  else
#    define DASHBEAM_API __declspec(dllimport)
#  endif
#else
#  define DASHBEAM_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ABI version of this header. Bump on any signature or status-code change.
 * Compare against dashbeam_ffi_version() at startup. */
#define DASHBEAM_ABI_VERSION 3

/* Status codes returned by the int32_t entry points. */
#define DASHBEAM_OK                 0
#define DASHBEAM_ERR_INVALID_ARG   -1   /* NULL/empty/malformed argument */
#define DASHBEAM_ERR_UNKNOWN_HANDLE -2  /* never issued, or already stopped */
#define DASHBEAM_ERR_INTERNAL      -3   /* panic caught at the boundary, shutdown error */

/*
 * 进度/生命周期事件回调。
 *   event:   "share-ready" | "share-error" | "transfer-started" |
 *            "transfer-progress" | "transfer-completed" | "transfer-failed" |
 *            "active-connection-count" | "share-peer-connected" |
 *            "completed-peer"
 *   payload: share-ready -> {"handle","ticket","hash","size","entry_type"}
 *            share-error -> 错误文本
 *            transfer-progress -> "bytes:total:speed*1000"（冒号分隔）
 *            transfer-completed -> {"durationMs","bytes","totalBytes"}
 *            completed-peer -> 累计完成对端数（十进制文本），每次对端
 *                              拉完整包时推送，调用方无需轮询
 *            active-connection-count / share-peer-connected -> 文本/JSON
 *
 * 线程：回调发生在 tokio worker 线程上，需要更新 UI 请自行 marshal。
 * 生命周期：event/payload 仅在回调期间有效，需要保留请自行复制。
 * 异常：本函数指针在 Rust 侧声明为 `extern "C-unwind"`，Rust panic 会被
 *   捕获并记录，不会终止进程；但 C++ 异常不得穿过此回调（仍会导致进程终止）。
 * 阻塞：可以在回调内调用 dashbeam_send_stop / dashbeam_send_stop_ex。
 */
typedef void (*dashbeam_event_cb)(const char *event,
                                  const char *payload,
                                  void *user_data);

/*
 * options_json 可为 NULL（等价于 "{}"）。字段全部可选：
 * {
 *   "relay_mode": "default"|"disabled"|"custom",
 *   "relay_urls": ["https://..."],          // custom 时必填
 *   "relay_auth_token": "...",              // 可选
 *   "discovery_mode": "default"|"custom",
 *   "pkarr_relay_url": "https://...",       // custom discovery 必填
 *   "dns_origin": "example.com",            // 可选
 *   "ticket_type": "Id"|"RelayAndAddresses"|"Relay"|"Addresses",
 *   "ipv4_addr": "0.0.0.0:0",
 *   "ipv6_addr": "[::]:0",
 *   "metadata": {"file_name":"...","item_count":1,"size":123,...}
 *   "display_names": ["x.iso", null, ...],  // 与 paths 平行，可选
 *   "strip_suffix": ".pdf",                 // 递归剥离文件后缀，可选
 * }
 *
 * paths 必须是 UTF-8；path_count 上限 4096。
 * 返回 >0 的句柄。句柄自返回起即可用于 stop，无需等待 share-ready。
 * 返回负值（DASHBEAM_ERR_*）时调用 dashbeam_last_error() 取错误文本。
 *
 * 会话在后台异步上线：
 *   - 成功：回调 "share-ready"
 *   - 失败：回调 "share-error"（此时句柄已失效）
 */
DASHBEAM_API int64_t dashbeam_send_start(const char *const *paths,
                                         size_t path_count,
                                         const char *options_json,
                                         dashbeam_event_cb event_cb,
                                         void *user_data);

/*
 * 停止并释放分享会话。返回 DASHBEAM_OK 成功，DASHBEAM_ERR_UNKNOWN_HANDLE 句柄无效。
 *
 * 阻塞：最多约 2 秒（router shutdown 超时）。调用线程不是 tokio worker，
 * 因此可以在事件回调里安全调用。
 */
DASHBEAM_API int32_t dashbeam_send_stop(int64_t handle);

/*
 * 停止并释放分享会话，并取出停止前最后一次的已完成对端数。
 *
 * out_completed_peers 可传 NULL（等价于 dashbeam_send_stop）。
 * 非 NULL 时：
 *   - 句柄有效：写入最终计数。读取与摘除在同一把锁内完成，
 *     因此该值在返回后不会再增长，无竞态。
 *   - 句柄无效：写入 -1。
 *   - 会话仍在启动中：写入 0，并标记为已取消，就绪后立即清理。
 *
 * 返回 DASHBEAM_OK 成功，DASHBEAM_ERR_UNKNOWN_HANDLE 句柄无效。
 * 阻塞语义同 dashbeam_send_stop。
 */
DASHBEAM_API int32_t dashbeam_send_stop_ex(int64_t handle, int64_t *out_completed_peers);

/* 已完成传输的对端数；句柄无效返回 -1，会话启动中返回 0。 */
DASHBEAM_API int64_t dashbeam_send_completed_peers(int64_t handle);

/*
 * 停止并释放所有会话。进程退出前调用。
 * 返回被停止的会话数；失败返回负值（DASHBEAM_ERR_INTERNAL）。
 *
 * 不会销毁全局 tokio runtime —— 它是进程级单例，销毁后无法重建，
 * 之后仍可继续调用 dashbeam_send_start。
 */
DASHBEAM_API int32_t dashbeam_shutdown(void);

/* 本库的 ABI 版本号，应等于 DASHBEAM_ABI_VERSION。 */
DASHBEAM_API int32_t dashbeam_ffi_version(void);

/*
 * 把 ticket 的接收链接渲染成二维码，写入调用方提供的 32 位 BGRA 像素缓冲，
 * 可直接交给 Win32 StretchDIBits。
 *
 * ticket:   share-ready 事件 payload 里的 ticket。
 * base_url: 接收页地址；传 NULL 使用默认页
 *           (https://app.dashbeam.net/receive)。编码的是完整链接
 *           "<base>?ticket=<ticket>"，与桌面版扫码行为一致。
 * min_module_px: 单个二维码模块的像素边长，必须 >= 1。
 *           图像边长 = (模块数 + 8) * min_module_px，含 4 模块静区。
 * out:      调用方分配的缓冲，至少 *out_width * *out_height 个 uint32_t。
 *           库不分配内存，因此调用方无需 free，也不存在跨 ABI 的所有权问题。
 * out_width/out_height: 入参为缓冲尺寸；成功返回时改写为实际写入的图像边长
 *           = (模块数 + 8) * min_module_px，通常小于缓冲。二维码紧贴左上角，
 *           因此第 y 行像素为 out[y * 缓冲宽度 .. y * 缓冲宽度 + 边长]。
 *           边长之外的区域不会被写入。
 *
 * 像素格式：0xAARRGGBB，背景与静区为不透明白，暗模块为不透明黑。
 *
 * 返回 DASHBEAM_OK；DASHBEAM_ERR_INVALID_ARG（参数非法、缓冲过小、
 * 或 ticket 过长无法编码）；DASHBEAM_ERR_INTERNAL。
 */
DASHBEAM_API int32_t dashbeam_ticket_qr_bgra(const char *ticket,
                                             const char *base_url,
                                             uint32_t min_module_px,
                                             uint32_t *out,
                                             uint32_t *out_width,
                                             uint32_t *out_height);

/*
 * 最近一次的 FFI 错误文本；无错误返回 NULL。
 *
 * 指针由调用线程持有，在本线程下一次调用任何 FFI 函数前有效。
 * 不要 free，也不要跨线程使用。
 */
DASHBEAM_API const char *dashbeam_last_error(void);

#ifdef __cplusplus
}
#endif
#endif /* DASHBEAM_H */
