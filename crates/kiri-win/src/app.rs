//! Kiri's window on Windows: the Mac app's own page
//! (crates/kiri/src/ui/index.html) in WebView2, and Kiri's icon in the
//! notification area. Closing the window hides it and Kiri keeps serving
//! from the tray, as the Mac app stays in the menu bar.
//!
//! The page talks to its host through `webkit.messageHandlers.kiri`; a
//! script added before it loads forwards that to WebView2's
//! `chrome.webview.postMessage`, so the page itself is unchanged.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Mutex, PoisonError};

use webview2_com::Microsoft::Web::WebView2::Win32::{
    CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2, ICoreWebView2Controller, ICoreWebView2Environment, ICoreWebView2NavigationCompletedEventArgs, ICoreWebView2NavigationStartingEventArgs,
    ICoreWebView2NewWindowRequestedEventArgs, ICoreWebView2PermissionRequestedEventArgs, ICoreWebView2ProcessFailedEventArgs, ICoreWebView2WebMessageReceivedEventArgs, ICoreWebView2WebResourceRequestedEventArgs,
    COREWEBVIEW2_PROCESS_FAILED_KIND, COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED, COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED,
    COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
};
use webview2_com::{
    AddScriptToExecuteOnDocumentCreatedCompletedHandler, CoTaskMemPWSTR, CreateCoreWebView2ControllerCompletedHandler,
    CreateCoreWebView2EnvironmentCompletedHandler, ExecuteScriptCompletedHandler, NavigationCompletedEventHandler, NavigationStartingEventHandler, NewWindowRequestedEventHandler,
    PermissionRequestedEventHandler, ProcessFailedEventHandler, WebMessageReceivedEventHandler, WebResourceRequestedEventHandler,
};
use windows::core::{w, Interface, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::Graphics::Gdi::{CreateSolidBrush, EnumFontFamiliesExW, GetDC, ReleaseDC, DEFAULT_CHARSET, LOGFONTW, TEXTMETRICW};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows::Win32::UI::Shell::{ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DispatchMessageW, FindWindowW, GetClientRect,
    GetCursorPos, GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowThreadProcessId, IsWindowVisible, IsZoomed, KillTimer, SM_CXSCREEN, SM_CYSCREEN, SW_MAXIMIZE, SW_SHOWNORMAL, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowPos, ShowWindow, TrackPopupMenu, TranslateMessage, HICON, HWND_NOTOPMOST, HWND_TOPMOST, ICON_BIG, ICON_SMALL, IDC_ARROW, LR_DEFAULTCOLOR, MF_GRAYED,
    MF_POPUP, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_CONTEXTMENU,
    WM_LBUTTONUP, WM_RBUTTONUP, WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

pub const CLASS: PCWSTR = w!("KiriWindow");
/// Runs the jobs other threads queued for this one.
const WM_RUN: u32 = WM_APP + 1;
/// From the tray icon.
const WM_TRAY: u32 = WM_APP + 2;
/// From a second launch of kiri-win: show the window.
pub const WM_SHOW: u32 = WM_APP + 3;

const PAGE: &str = include_str!("../../kiri/src/ui/index.html");
/// The first-run setup (setup.rs), Windows only.
const SETUP_PAGE: &str = include_str!("setup.html");
/// The window opens on setup rather than Kiri.
static SETUP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the window is on the setup page (setup commands are live then).
pub fn in_setup() -> bool {
    SETUP.load(Ordering::SeqCst)
}

fn page_html() -> String {
    let lang = crate::engine::prefs_fast()["lang"].as_str().map(str::to_owned);
    if SETUP.load(Ordering::SeqCst) { crate::assemble::words(SETUP_PAGE, lang.as_deref()) } else { crate::assemble::page(PAGE, lang.as_deref()) }
}
/// Kiri's icon cropped to its artwork for Windows (brand/windows-icons.ps1),
/// by size: the Mac's has Apple's margin and looks small in the taskbar.
const ICONS: [(i32, &[u8]); 8] = [
    (16, include_bytes!("../../../brand/icon/windows/kiri-16.png")),
    (20, include_bytes!("../../../brand/icon/windows/kiri-20.png")),
    (24, include_bytes!("../../../brand/icon/windows/kiri-24.png")),
    (32, include_bytes!("../../../brand/icon/windows/kiri-32.png")),
    (40, include_bytes!("../../../brand/icon/windows/kiri-40.png")),
    (48, include_bytes!("../../../brand/icon/windows/kiri-48.png")),
    (64, include_bytes!("../../../brand/icon/windows/kiri-64.png")),
    (256, include_bytes!("../../../brand/icon/windows/kiri-256.png")),
];

/// Before the page's own scripts: its `webkit.messageHandlers.kiri` on WebView2.
/// It can run before there is a root element (WebView2 122, as Windows 11
/// ships it), so the class waits for one. Script errors go to the log: a
/// page that fails to run shows no other sign of it.
const SHIM: &str = r#"window.KIRI_OS = "windows";
window.webkit = { messageHandlers: { kiri: { postMessage: m =>
  window.chrome.webview.postMessage(typeof m === "string" ? m : JSON.stringify(m)) } } };
if (document.documentElement) document.documentElement.classList.add("windows");
else new MutationObserver((_, o) => {
  if (document.documentElement) { document.documentElement.classList.add("windows"); o.disconnect(); }
}).observe(document, { childList: true });
window.addEventListener("error", e => window.chrome.webview.postMessage(JSON.stringify(
  { cmd: "jserror", name: `${e.message} (line ${e.lineno}:${e.colno})` })));"#;

/// A Compose project in the tray menu: its services, and how many run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuProject {
    pub name: String,
    pub running: usize,
    /// The project's containers: id, name, running (running first).
    pub services: Vec<(String, String, bool)>,
}

/// The tray menu: what the engine last reported, kept for the next right-click.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Menu {
    pub vm: String,
    /// Running containers outside a Compose project: id, name.
    pub running: Vec<(String, String)>,
    /// Compose projects, those with a running service first.
    pub projects: Vec<MenuProject>,
}

impl Menu {
    const fn empty() -> Self {
        Self {
            vm: String::new(),
            running: Vec::new(),
            projects: Vec::new(),
        }
    }
}

type Job = Box<dyn FnOnce(&mut Ui) + Send>;

const MAX_JOBS: usize = 256;
const MAX_BARE: usize = 16;

static JOBS: Mutex<VecDeque<Job>> = Mutex::new(VecDeque::new());
static EVAL_QUEUE: Mutex<crate::ui_queue::EvalQueue> = Mutex::new(crate::ui_queue::EvalQueue::new());
static TRAY_MENU: Mutex<Menu> = Mutex::new(Menu::empty());
static WINDOW: AtomicIsize = AtomicIsize::new(0);
static WINDOW_VISIBLE: AtomicBool = AtomicBool::new(false);
/// True only while a WebView2 instance is requested or live (`started && !released && !error_page`).
/// `--background` launches keep this false so `emit()` drops payloads immediately in O(1).
static WEBVIEW_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether the window is currently shown (not hidden in the tray).
pub fn is_visible() -> bool {
    WINDOW_VISIBLE.load(Ordering::Acquire)
}

/// Whether a WebView2 instance is requested or live to receive `emit` scripts.
pub fn accepts_eval() -> bool {
    WEBVIEW_ACTIVE.load(Ordering::Acquire)
}

fn post_wake_if_needed(need_wake: bool) {
    if !need_wake {
        return;
    }
    let hwnd = WINDOW.load(Ordering::SeqCst);
    if hwnd != 0 {
        // SAFETY: posting to our own window; if the Win32 10,000-message queue
        // is temporarily full, clear `wake_posted` so a subsequent push retries.
        let ok = unsafe { PostMessageW(Some(HWND(hwnd as _)), WM_RUN, WPARAM(0), LPARAM(0)).is_ok() };
        if !ok {
            EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).wake_failed();
        }
    } else {
        EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).wake_failed();
    }
}

fn wake_ui() {
    let need_wake = EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).request_wake();
    post_wake_if_needed(need_wake);
}

/// What the rest of kiri-win uses to reach the window, from any thread.
#[derive(Debug, Clone, Copy)]
pub struct Handle;

impl Handle {
    pub fn run(self, job: impl FnOnce(&mut Ui) + Send + 'static) {
        {
            let mut jobs = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
            if jobs.len() >= MAX_JOBS {
                jobs.pop_front();
            }
            jobs.push_back(Box::new(job));
        }
        wake_ui();
    }

    /// Runs `js` in the page (queued until it has loaded).
    pub fn eval(self, js: String) {
        self.eval_coalesced(None, js);
    }

    /// Runs `js` in the page, overwriting any queued snapshot with the same `key`
    /// so stalled UI threads never accumulate duplicate `lists`/`vm`/`state` frames.
    pub fn eval_coalesced(self, key: Option<&'static str>, js: String) {
        if !WEBVIEW_ACTIVE.load(Ordering::Acquire) {
            return;
        }
        let visible = is_visible();
        if !visible && key.is_none() {
            // Drop unkeyed streaming scripts while hidden in the tray.
            return;
        }
        let need_wake = {
            let mut q = EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner);
            let wake = q.push(key, js);
            if !visible && wake {
                // Keep latest coalesced slot parked until Ui::show() without waking hidden WebView2.
                q.wake_failed();
                false
            } else {
                wake
            }
        };
        post_wake_if_needed(need_wake);
    }

    pub fn set_menu(self, menu: Menu) {
        let mut slot = TRAY_MENU.lock().unwrap_or_else(PoisonError::into_inner);
        if *slot != menu {
            *slot = menu;
        }
    }
}

/// Tray menu commands.
const ID_OPEN: usize = 1;
const ID_START: usize = 2;
const ID_STOP: usize = 3;
const ID_QUIT: usize = 4;
const ID_UPDATE: usize = 5;
const ID_MORE: usize = 6;
/// Then one per running container, from here.
const ID_CONTAINER: usize = 100;
const MAX_CONTAINERS: usize = 12;
/// One submenu per Compose project: three commands each (Start all, Stop
/// all, Restart all), then one per service and one per project's overflow.
const ID_COMPOSE: usize = 300;
const MAX_PROJECTS: usize = 12;
const ID_SERVICE: usize = 1000;
const MAX_SERVICES: usize = 12;
const ID_MORE_SERVICE: usize = 2000;

pub struct Ui {
    hwnd: HWND,
    webview: Option<ICoreWebView2>,
    controller: Option<ICoreWebView2Controller>,
    /// Scripts waiting for the page to load (strictly bounded).
    pending: crate::ui_queue::PendingScripts,
    loaded: bool,
    /// The webview has been asked for.
    started: bool,
    /// Counts the webviews asked for: one that arrives after the window
    /// let go of it (closed while WebView2 was still making it) is dropped.
    generation: u64,
    /// The window has no live webview (`--background` before first show, or
    /// Settings → Closing the window → Close): what the engine sends meanwhile
    /// is dropped, not queued, as the page asks for everything again when it loads.
    released: bool,
    /// The error page is currently displayed (`show_error`): drop incoming scripts.
    error_page: bool,
    /// Every message the page sends; called outside the borrow of UI.
    on_message: Rc<dyn Fn(String)>,
}

impl std::fmt::Debug for Ui {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ui").field("loaded", &self.loaded).finish_non_exhaustive()
    }
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    /// Set when `run_jobs()` fires inside a nested COM STA pump while `UI` is
    /// already mutably borrowed, avoiding a 100% CPU `PostMessageW(WM_RUN)` spin.
    static DEFERRED_RUN: Cell<bool> = const { Cell::new(false) };
    /// Reusable 16px DPI-scaled tray icon across `TaskbarCreated` Explorer restarts.
    static TRAY_ICON: Cell<Option<HICON>> = const { Cell::new(None) };
}

/// None when there is no window yet, or while it is busy: Win32 calls the
/// window procedure from inside calls made on it (ShowWindow sends WM_SIZE).
fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    let r = UI.with(|u| u.try_borrow_mut().ok()?.as_mut().map(f))?;
    if DEFERRED_RUN.replace(false) {
        wake_ui();
    }
    Some(r)
}

/// Open a compose file…: Windows' own Open dialog over the window, on its
/// thread, after the page's message is handled. `filters` are (name,
/// patterns) pairs, the first one shown first. `done` gets the path, or None
/// when cancelled, on a thread of its own.
pub fn pick_file(title: &str, filters: &[(String, String)], done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let title = HSTRING::from(title);
    let filters: Vec<(HSTRING, HSTRING)> = filters.iter().map(|(n, p)| (HSTRING::from(n.as_str()), HSTRING::from(p.as_str()))).collect();
    // The dialog's own message loop runs while it is open: it must not run
    // inside with_ui (the window's state borrowed), or every job posted
    // meanwhile finds the window busy. Like tray_menu, it needs only the handle.
    {
        let mut bare = BARE.lock().unwrap_or_else(PoisonError::into_inner);
        if bare.len() >= MAX_BARE {
            return;
        }
        bare.push_back(Box::new(move |hwnd| {
            // SAFETY: on the window's thread, where COM is initialised (run).
            let path = unsafe { open_dialog(hwnd, &title, &filters) }.ok().flatten();
            crate::win::spawn_logged("kiri-pick-file", move || done(path));
        }));
    }
    wake_ui();
}

/// Settings → Storage → Change…: Windows' own folder picker (`FOS_PICKFOLDERS`)
/// over the window, on its thread, outside `with_ui`. `done` gets the chosen
/// folder, or None when cancelled, on a thread of its own.
pub fn pick_folder(title: &str, done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let title = HSTRING::from(title);
    {
        let mut bare = BARE.lock().unwrap_or_else(PoisonError::into_inner);
        if bare.len() >= MAX_BARE {
            return;
        }
        bare.push_back(Box::new(move |hwnd| {
            // SAFETY: on the window's thread, where COM is initialised (run).
            let path = unsafe { folder_dialog(hwnd, &title) }.ok().flatten();
            crate::win::spawn_logged("kiri-pick-folder", move || done(path));
        }));
    }
    wake_ui();
}

/// IFileOpenDialog with `FOS_PICKFOLDERS`: one local folder on disk, or None when cancelled.
unsafe fn folder_dialog(owner: HWND, title: &HSTRING) -> windows::core::Result<Option<std::path::PathBuf>> {
    use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH};
    // SAFETY: COM calls on this thread's apartment.
    unsafe {
        let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        d.SetTitle(title)?;
        d.SetOptions(d.GetOptions()? | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)?;
        if d.Show(Some(owner)).is_err() {
            return Ok(None);
        }
        let name = d.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = name.to_string().ok();
        CoTaskMemFree(Some(name.0 as *const _));
        Ok(path.map(std::path::PathBuf::from))
    }
}

/// Jobs that need only the window's handle and run outside with_ui (a modal
/// dialog), on the window's thread.
type BareJob = Box<dyn FnOnce(HWND) + Send>;
static BARE: Mutex<VecDeque<BareJob>> = Mutex::new(VecDeque::new());

/// IFileOpenDialog: one existing file on disk, or None when cancelled.
unsafe fn open_dialog(owner: HWND, title: &HSTRING, filters: &[(HSTRING, HSTRING)]) -> windows::core::Result<Option<std::path::PathBuf>> {
    use windows::Win32::System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, SIGDN_FILESYSPATH};
    // SAFETY: COM calls on this thread's apartment; the filter strings outlive the dialog.
    unsafe {
        let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        let specs: Vec<COMDLG_FILTERSPEC> = filters.iter().map(|(n, p)| COMDLG_FILTERSPEC { pszName: PCWSTR(n.as_ptr()), pszSpec: PCWSTR(p.as_ptr()) }).collect();
        d.SetFileTypes(&specs)?;
        d.SetTitle(title)?;
        d.SetOptions(d.GetOptions()? | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM)?;
        // Cancel comes back as an error.
        if d.Show(Some(owner)).is_err() {
            return Ok(None);
        }
        let name = d.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = name.to_string().ok();
        CoTaskMemFree(Some(name.0 as *const _));
        Ok(path.map(std::path::PathBuf::from))
    }
}

/// As with_ui, but if the window is busy the job runs once it is not.
fn with_ui_soon(f: impl FnOnce(&mut Ui) + Send + 'static) {
    let busy = UI.with(|u| u.try_borrow_mut().is_err());
    if busy {
        Handle.run(f);
    } else {
        with_ui(f);
    }
}

/// The timer that gives show() its second try at the foreground.
const TIMER_FOREGROUND: usize = 1;

/// Brings the window to the front. Windows lets a process take the
/// foreground only while the user is working in it; to any other it
/// flashes the taskbar button and leaves the window behind, which is how
/// Kiri came up behind the installer's window and the shell. For a window
/// the user asked for, sharing the input queue of the thread that is
/// foreground makes the call ours to make; failing even that, the window
/// at least goes on top of the others.
///
/// # Safety
/// `hwnd` is this thread's window.
unsafe fn foreground(hwnd: HWND) {
    // SAFETY: the caller's window; the thread ids come from Windows itself.
    unsafe {
        let _ = SetForegroundWindow(hwnd);
        if GetForegroundWindow() == hwnd {
            return;
        }
        let other = GetWindowThreadProcessId(GetForegroundWindow(), None);
        let me = GetCurrentThreadId();
        let attached = other != 0 && other != me && AttachThreadInput(other, me, true).as_bool();
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        if attached {
            let _ = AttachThreadInput(other, me, false);
        }
        if GetForegroundWindow() != hwnd {
            let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            let _ = SetWindowPos(hwnd, Some(HWND_NOTOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }
}

/// Shows the window, making its webview the first time. The webview is
/// made outside the borrow of UI: its callbacks borrow it too.
fn show() {
    if let Some(need_wv) = with_ui(Ui::show)
        && let Some((hwnd, generation)) = need_wv
        && let Err(e) = start_webview(hwnd, generation)
    {
        crate::serve::log(&format!("webview: {e}"));
        with_ui(|ui| ui.webview_failed(generation));
    }
    run_jobs();
}

impl Ui {
    pub fn eval(&mut self, js: String) {
        self.eval_keyed(None, js);
    }

    pub fn eval_keyed(&mut self, key: Option<&'static str>, js: String) {
        if self.released || !self.started || self.error_page {
            return;
        }
        match (&self.webview, self.loaded) {
            (Some(w), true) => {
                if !is_visible() {
                    return;
                }
                let js = CoTaskMemPWSTR::from(js.as_str());
                let done = ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(())));
                // SAFETY: a live webview, on its own thread.
                let _ = unsafe { w.ExecuteScript(*js.as_ref().as_pcwstr(), &done) };
            }
            // Only buffer during the brief window after show() has requested a
            // webview (or while an existing webview navigates to PAGE_URL).
            _ => self.pending.push(key, js),
        }
    }

    /// Shows the window; the window to make a webview for (and which one
    /// it is) when it has none.
    fn show(&mut self) -> Option<(HWND, u64)> {
        let was_visible = WINDOW_VISIBLE.swap(true, Ordering::SeqCst);
        // SAFETY: our window, on its thread.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_RESTORE);
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            if let Some(c) = &self.controller {
                let _ = c.SetIsVisible(true);
            }
            foreground(self.hwnd);
            // Opened from the installer's last page (or a launcher), whose
            // own window closes just after this and hands the focus to
            // whatever was behind it: once more, shortly.
            SetTimer(Some(self.hwnd), TIMER_FOREGROUND, 400, None);
        }
        // On screen for the person: `lastSeen` (away.rs). Not during setup,
        // which can span a Windows restart: a ui.json made in its first run
        // would tell the next run's language step Kiri had opened before.
        let seen = !was_visible && !in_setup();
        if std::mem::replace(&mut self.started, true) {
            if seen {
                crate::engine::window_shown();
                crate::update::window_shown(true);
            }
            return None;
        }
        if seen {
            crate::update::window_shown(false);
        }
        self.released = false;
        self.error_page = false;
        WEBVIEW_ACTIVE.store(true, Ordering::SeqCst);
        self.generation += 1;
        Some((self.hwnd, self.generation))
    }

    pub fn hide(&mut self) {
        let was_visible = WINDOW_VISIBLE.swap(false, Ordering::SeqCst);
        // SAFETY: our window and its controller, on their thread.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_HIDE);
            if let Some(c) = &self.controller {
                let _ = c.SetIsVisible(false);
            }
        }
        self.pending.clear();
        EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).clear();
        if was_visible && !in_setup() {
            crate::engine::window_hidden();
        }
    }

    fn webview_failed(&mut self, generation: u64) {
        if self.generation != generation {
            return;
        }
        self.drop_webview(true);
    }

    fn drop_webview(&mut self, close_controller: bool) {
        WEBVIEW_ACTIVE.store(false, Ordering::SeqCst);
        let controller = self.controller.take();
        self.webview = None;
        self.started = false;
        self.released = true;
        self.loaded = false;
        self.error_page = false;
        self.pending.clear();
        EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).clear();
        STRING_LOAD.set(false);
        if close_controller && let Some(c) = controller {
            // SAFETY: our window's controller, on its thread. Its handlers
            // find the window busy (with_ui gives None) and do nothing.
            unsafe {
                let _ = c.Close();
            }
        }
        // What the page followed (terminals, a log, live figures) goes
        // with it, as when Linux's window closes.
        crate::engine::page_gone();
    }

    /// The window's close button: hidden, as it always was, or (Settings →
    /// Closing the window → Close) hidden and its webview let go, which ends
    /// WebView2's processes. The tray icon and the pipe stay; the window
    /// makes a new webview when it opens again. Setup's page keeps its
    /// progress in the page, so the window only hides during setup.
    fn close(&mut self) {
        self.hide();
        if in_setup() || crate::engine::prefs_fast()["closeButton"] != "close" {
            return;
        }
        self.drop_webview(true);
    }

    pub fn visible(&self) -> bool {
        // SAFETY: our window.
        unsafe { IsWindowVisible(self.hwnd).as_bool() }
    }

    /// Setup is done: the window becomes Kiri's.
    pub fn navigate_main(&mut self) {
        SETUP.store(false, Ordering::SeqCst);
        self.loaded = false;
        self.error_page = false;
        self.pending.clear();
        WEBVIEW_ACTIVE.store(true, Ordering::SeqCst);
        if let Some(w) = &self.webview {
            load(w, page_html());
        }
    }

    /// Maximizes or restores, for a double-click on the page's toolbar.
    pub fn toggle_maximized(&mut self) {
        // SAFETY: our window, on its thread.
        unsafe {
            let _ = ShowWindow(self.hwnd, if IsZoomed(self.hwnd).as_bool() { SW_RESTORE } else { SW_MAXIMIZE });
        }
    }

    /// "dark", "light" or "" (follow Windows): the page's colours and the
    /// title bar's.
    pub fn set_theme(&mut self, theme: &str) {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_13, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_AUTO, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
        };
        let dark = match theme {
            "dark" => true,
            "light" => false,
            _ => windows_dark(),
        };
        // SAFETY: our window and webview, on their thread.
        unsafe {
            let flag = windows::core::BOOL::from(dark);
            let _ = DwmSetWindowAttribute(self.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const flag).cast(), std::mem::size_of_val(&flag) as u32);
            if let Some(c) = &self.controller {
                set_backdrop(c, dark);
            }
            if let Some(w) = self.webview.as_ref().and_then(|w| w.cast::<ICoreWebView2_13>().ok()) {
                let scheme = match theme {
                    "dark" => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
                    "light" => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
                    _ => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_AUTO,
                };
                if let Ok(p) = w.Profile() {
                    let _ = p.SetPreferredColorScheme(scheme);
                }
            }
        }
    }

    fn resize(&self) {
        if let Some(c) = &self.controller {
            let mut r = RECT::default();
            // SAFETY: our window and its controller, on their thread.
            unsafe {
                let _ = GetClientRect(self.hwnd, &mut r);
                let _ = c.SetBounds(r);
            }
        }
    }
}

/// Creates the window (hidden unless `show`) and the tray icon, and runs
/// the message loop until Quit. `on_message` gets each message the page
/// sends; `on_tray` each tray command ("start", "stop", "container:<id>").
pub fn run(show: bool, setup: bool, on_message: impl Fn(String) + 'static, on_tray: impl Fn(&str) + 'static) -> windows::core::Result<()> {
    SETUP.store(setup, Ordering::SeqCst);
    WINDOW_VISIBLE.store(false, Ordering::SeqCst);
    WEBVIEW_ACTIVE.store(false, Ordering::SeqCst);
    // SAFETY: once, on the thread that owns the window and the webview.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
    TRAY.with(|t| *t.borrow_mut() = Some(Box::new(on_tray)));
    // SAFETY: plain Win32 window creation with a static class name.
    let hwnd = unsafe {
        let instance = GetModuleHandleW(None)?;
        // The page's background from the first frame, so the window never shows white before it loads.
        let (r, g, b) = backdrop(windows_dark());
        let brush = CreateSolidBrush(COLORREF(r as u32 | (g as u32) << 8 | (b as u32) << 16));
        let class = WNDCLASSW { lpfnWndProc: Some(window_proc), hInstance: instance.into(), lpszClassName: CLASS, hCursor: LoadCursorW(None, IDC_ARROW)?, hbrBackground: brush, ..Default::default() };
        RegisterClassW(&class);
        // 1280x840 at 100%, scaled to the display, centred, and never
        // larger than the screen.
        let scale = |v: i32| v * GetDpiForSystem() as i32 / 96;
        let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        let (w, h) = (scale(1280).min(sw * 9 / 10), scale(840).min(sh * 9 / 10));
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), CLASS, w!("Kiri"), WS_OVERLAPPEDWINDOW, (sw - w) / 2, (sh - h) / 2, w, h, None, None, Some(instance.into()), None)?;
        let flag = windows::core::BOOL::from(windows_dark());
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, (&raw const flag).cast(), std::mem::size_of_val(&flag) as u32);
        hwnd
    };
    WINDOW.store(hwnd.0 as isize, Ordering::SeqCst);
    // The sizes Windows draws at this display's scale: 16 and 32 at 100%.
    let (small, big) = (icon(16), icon(32));
    TRAY_ICON.set(small);
    // SAFETY: our window; the icons live as long as the process.
    unsafe {
        if let Some(i) = big {
            SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_BIG as usize)), Some(LPARAM(i.0 as isize)));
        }
        if let Some(i) = small {
            SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_SMALL as usize)), Some(LPARAM(i.0 as isize)));
        }
    }
    UI.with(|u| {
        *u.borrow_mut() = Some(Ui {
            hwnd,
            webview: None,
            controller: None,
            pending: crate::ui_queue::PendingScripts::new(),
            loaded: false,
            started: false,
            generation: 0,
            released: !show,
            error_page: false,
            on_message: Rc::new(on_message),
        })
    });
    tray(hwnd, small, NIM_ADD);
    if show {
        self::show();
    }
    // Jobs queued before the window existed.
    run_jobs();
    let mut msg = MSG::default();
    // SAFETY: the thread's ordinary message loop.
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    tray(hwnd, small, NIM_DELETE);
    TRAY_ICON.set(None);
    // SAFETY: icons owned by this function, released once the window loop ends.
    unsafe {
        if let Some(i) = small {
            let _ = DestroyIcon(i);
        }
        if let Some(i) = big {
            let _ = DestroyIcon(i);
        }
    }
    Ok(())
}

/// Whether a kiri-win is running: its window exists, shown or not.
pub fn running() -> bool {
    // SAFETY: looking up a window by our class name.
    unsafe { FindWindowW(CLASS, None).is_ok_and(|h| !h.is_invalid()) }
}

/// Asks the kiri-win already running to show its window. False if there is none.
pub fn show_running() -> bool {
    // SAFETY: looking up a window by our class name and posting to it.
    unsafe {
        match FindWindowW(CLASS, None) {
            Ok(h) if !h.is_invalid() => PostMessageW(Some(h), WM_SHOW, WPARAM(0), LPARAM(0)).is_ok(),
            _ => false,
        }
    }
}

thread_local! {
    static TRAY: RefCell<Option<Box<dyn Fn(&str)>>> = const { RefCell::new(None) };
}

/// Runs queued jobs and script evals; if `UI` is already borrowed (a nested
/// COM STA pump inside a call on it), records `DEFERRED_RUN` so `with_ui`
/// posts a single `WM_RUN` once its `RefMut` drops instead of busy-spinning.
fn run_jobs() {
    EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).ack_wake();
    // Taken out of the queue before each runs: a dialog's own loop that
    // calls this again finds them gone.
    loop {
        let Some(bare) = BARE.lock().unwrap_or_else(PoisonError::into_inner).pop_front() else { break };
        bare(HWND(WINDOW.load(Ordering::SeqCst) as _));
    }
    let mut jobs = std::mem::take(&mut *JOBS.lock().unwrap_or_else(PoisonError::into_inner));
    while let Some(job) = jobs.pop_front() {
        let busy = UI.with(|u| u.try_borrow_mut().is_err());
        if busy {
            let mut q = JOBS.lock().unwrap_or_else(PoisonError::into_inner);
            let later = std::mem::take(&mut *q);
            q.push_back(job);
            q.extend(jobs);
            q.extend(later);
            while q.len() > MAX_JOBS {
                q.pop_front();
            }
            DEFERRED_RUN.set(true);
            return;
        }
        with_ui(job);
    }
    if !WEBVIEW_ACTIVE.load(Ordering::Acquire) {
        EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).clear();
        return;
    }
    if !is_visible() {
        return;
    }
    if UI.with(|u| u.try_borrow_mut().is_err()) {
        DEFERRED_RUN.set(true);
        return;
    }
    let mut scripts = Vec::new();
    EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).drain_into(&mut scripts);
    if !scripts.is_empty() {
        with_ui(|ui| {
            for (key, js) in scripts {
                ui.eval_keyed(key, js);
            }
        });
    }
}

/// The icon at `size` pixels at 100%, scaled to the display: drawn from the
/// smallest PNG at least that big, which Windows takes as an icon image.
fn icon(size: i32) -> Option<HICON> {
    // SAFETY: plain system query.
    let px = size * unsafe { GetDpiForSystem() } as i32 / 96;
    let png = ICONS.iter().find(|(s, _)| *s >= px).unwrap_or(&ICONS[ICONS.len() - 1]).1;
    // SAFETY: the bytes are a complete PNG image.
    unsafe { CreateIconFromResourceEx(png, true, 0x0003_0000, px, px, LR_DEFAULTCOLOR).ok() }
}

fn tray(hwnd: HWND, icon: Option<HICON>, op: windows::Win32::UI::Shell::NOTIFY_ICON_MESSAGE) {
    let mut nid = NOTIFYICONDATAW { cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32, hWnd: hwnd, uID: 1, uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP, uCallbackMessage: WM_TRAY, ..Default::default() };
    if let Some(i) = icon {
        nid.hIcon = i;
    }
    for (d, s) in nid.szTip.iter_mut().zip("Kiri".encode_utf16()) {
        *d = s;
    }
    // SAFETY: a filled-in NOTIFYICONDATAW for our window.
    unsafe {
        let _ = Shell_NotifyIconW(op, &nid);
    }
}

/// The tray's right-click menu, as the Mac's menu bar menu: the VM's state,
/// running containers (click one to open it), Start/Stop, Quit.
fn tray_menu(hwnd: HWND) {
    let menu = TRAY_MENU.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let prefs = crate::engine::prefs_fast();
    // SAFETY: a popup menu made, shown and destroyed here, for our window.
    unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let item = |flags, id: usize, text: &str| {
            let _ = AppendMenuW(m, flags, id, &HSTRING::from(text));
        };
        let l = crate::lang::resolve(prefs["lang"].as_str());
        let tr = |en: &str| crate::lang::tr(l, en);
        item(MF_STRING, ID_OPEN, &tr("Open Kiri"));
        item(MF_SEPARATOR, 0, "");
        item(
            MF_STRING | MF_GRAYED,
            0,
            &tr("Kiri: {state}").replace(
                "{state}",
                &if menu.vm.is_empty() {
                    "…".to_owned()
                } else {
                    tr(&menu.vm)
                },
            ),
        );
        // A Compose project is one workspace: Start all, Stop all and Restart
        // all act on the whole of it, and its services are listed inside.
        for (i, project) in menu.projects.iter().take(MAX_PROJECTS).enumerate() {
            let Ok(sub) = CreatePopupMenu() else { continue };
            let add = |flags, id: usize, text: &str| {
                let _ = AppendMenuW(sub, flags, id, &HSTRING::from(text));
            };
            let start = if project.running < project.services.len() {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            let stop = if project.running > 0 {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            add(start, ID_COMPOSE + i * 3, &tr("Start all"));
            add(stop, ID_COMPOSE + i * 3 + 1, &tr("Stop all"));
            add(stop, ID_COMPOSE + i * 3 + 2, &tr("Restart all"));
            if !project.services.is_empty() {
                add(MF_SEPARATOR, 0, "");
            }
            for (j, (_, name, running)) in project.services.iter().take(MAX_SERVICES).enumerate() {
                if *running {
                    add(
                        MF_STRING,
                        ID_SERVICE + i * MAX_SERVICES + j,
                        &format!("    {name}"),
                    );
                } else {
                    add(MF_STRING | MF_GRAYED, 0, &format!("    {name}"));
                }
            }
            if project.services.len() > MAX_SERVICES {
                add(
                    MF_STRING,
                    ID_MORE_SERVICE + i,
                    &tr("and {n} more…")
                        .replace("{n}", &(project.services.len() - MAX_SERVICES).to_string()),
                );
            }
            let title = if project.running == 0 {
                format!("{} · {}", project.name, tr("Stopped"))
            } else {
                project.name.clone()
            };
            let _ = AppendMenuW(m, MF_POPUP, sub.0 as usize, &HSTRING::from(title));
        }
        let hidden = menu.projects.len().saturating_sub(MAX_PROJECTS)
            + menu.running.len().saturating_sub(MAX_CONTAINERS);
        if hidden > 0 {
            item(
                MF_STRING,
                ID_MORE,
                &tr("and {n} more…").replace("{n}", &hidden.to_string()),
            );
        }
        for (i, (_, name)) in menu.running.iter().take(MAX_CONTAINERS).enumerate() {
            item(MF_STRING, ID_CONTAINER + i, &format!("    {name}"));
        }
        item(MF_SEPARATOR, 0, "");
        item(MF_STRING, ID_START, &tr("Start"));
        item(MF_STRING, ID_STOP, &tr("Stop"));
        item(MF_SEPARATOR, 0, "");
        item(MF_STRING, ID_UPDATE, &tr("Check for Updates…"));
        item(MF_STRING, ID_QUIT, &tr("Quit Kiri"));
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        // The menu closes when clicking elsewhere only if we are foreground.
        let _ = SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, Some(0), hwnd, None).0 as usize;
        let _ = DestroyMenu(m);
        let tray_cmd = |c: &str| TRAY.with(|t| if let Some(f) = t.borrow().as_ref() { f(c) });
        match chosen {
            ID_OPEN => show(),
            ID_START => tray_cmd("start"),
            ID_STOP => tray_cmd("stop"),
            ID_UPDATE => tray_cmd("update"),
            ID_QUIT => {
                if prefs["stopOnQuit"] == true {
                    crate::engine::stop();
                }
                PostQuitMessage(0);
            }
            ID_MORE => show(),
            n if (ID_MORE_SERVICE..ID_MORE_SERVICE + MAX_PROJECTS).contains(&n) => show(),
            n if (ID_COMPOSE..ID_COMPOSE + MAX_PROJECTS * 3).contains(&n) => {
                let i = (n - ID_COMPOSE) / 3;
                let action = ["start", "stop", "restart"][(n - ID_COMPOSE) % 3];
                if let Some(p) = menu.projects.get(i) {
                    tray_cmd(&format!("compose:{action}:{}", p.name));
                }
            }
            n if (ID_SERVICE..ID_SERVICE + MAX_PROJECTS * MAX_SERVICES).contains(&n) => {
                let i = (n - ID_SERVICE) / MAX_SERVICES;
                let j = (n - ID_SERVICE) % MAX_SERVICES;
                if let Some((id, _, true)) = menu.projects.get(i).and_then(|p| p.services.get(j)) {
                    show();
                    tray_cmd(&format!("container:{id}"));
                }
            }
            n if (ID_CONTAINER..ID_CONTAINER + MAX_CONTAINERS).contains(&n) => {
                if let Some((id, _)) = menu.running.get(n - ID_CONTAINER) {
                    show();
                    tray_cmd(&format!("container:{id}"));
                }
            }
            _ => {}
        }
    }
}

extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_RUN => run_jobs(),
        WM_SHOW => show(),
        WM_TIMER if wparam.0 == TIMER_FOREGROUND => {
            // SAFETY: our window, on its thread.
            unsafe {
                let _ = KillTimer(Some(hwnd), TIMER_FOREGROUND);
                if IsWindowVisible(hwnd).as_bool() {
                    foreground(hwnd);
                }
            }
        }
        WM_SIZE => with_ui_soon(|ui| ui.resize()),
        WM_CLOSE => with_ui_soon(Ui::close),
        WM_TRAY => match (lparam.0 & 0xffff) as u32 {
            WM_LBUTTONUP => {
                if with_ui(|ui| ui.visible()) == Some(true) {
                    with_ui(Ui::hide);
                } else {
                    show();
                }
            }
            WM_RBUTTONUP | WM_CONTEXTMENU => tray_menu(hwnd),
            _ => {}
        },
        m if m == taskbar_created() => tray(hwnd, TRAY_ICON.get(), NIM_ADD),
        // SAFETY: the default handling for everything else.
        _ => return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
    LRESULT(0)
}

/// Explorer restarted: the tray icon has to be added again.
fn taskbar_created() -> u32 {
    thread_local!(static ID: u32 = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) });
    ID.with(|id| *id)
}

/// WebView2's data (cache, local storage) lives in %LOCALAPPDATA%\Kiri.
fn data_dir() -> HSTRING {
    let dir = std::env::var_os("LOCALAPPDATA").map(|d| std::path::PathBuf::from(d).join("Kiri").join("WebView2")).unwrap_or_default();
    HSTRING::from(dir.as_os_str())
}

fn start_webview(hwnd: HWND, generation: u64) -> windows::core::Result<()> {
    let env_done = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |result, env: Option<ICoreWebView2Environment>| {
        if let Err(e) = &result {
            crate::serve::log(&format!("webview environment: {e}"));
            with_ui_soon(move |ui| ui.webview_failed(generation));
            return result;
        }
        let Some(env) = env else {
            with_ui_soon(move |ui| ui.webview_failed(generation));
            return Ok(());
        };
        let env_for_page = env.clone();
        let ctl_done = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |result, ctl: Option<ICoreWebView2Controller>| {
            if let Err(e) = &result {
                crate::serve::log(&format!("webview controller: {e}"));
                with_ui_soon(move |ui| ui.webview_failed(generation));
                return result;
            }
            let Some(ctl) = ctl else {
                with_ui_soon(move |ui| ui.webview_failed(generation));
                return Ok(());
            };
            if let Err(e) = webview_ready(hwnd, generation, &env_for_page, ctl) {
                crate::serve::log(&format!("webview: {e}"));
                with_ui_soon(move |ui| ui.webview_failed(generation));
            }
            Ok(())
        }));
        // SAFETY: our window, on its thread.
        let r = unsafe { env.CreateCoreWebView2Controller(hwnd, &ctl_done) };
        if r.is_err() {
            with_ui_soon(move |ui| ui.webview_failed(generation));
        }
        r
    }));
    // SAFETY: creates the environment; the handler runs on this thread's loop.
    unsafe { CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), &data_dir(), None, &env_done) }
}

fn webview_ready(hwnd: HWND, generation: u64, env: &ICoreWebView2Environment, ctl: ICoreWebView2Controller) -> windows::core::Result<()> {
    // Closed while WebView2 was making it: not wanted any more. A busy
    // window (None) is one still showing, so it keeps the webview.
    if with_ui(|ui| ui.started && ui.generation == generation) == Some(false) {
        // SAFETY: the new controller, on the window's thread.
        return unsafe { ctl.Close() };
    }
    // SAFETY: the new controller and its webview, on the window's thread.
    unsafe {
        let mut r = RECT::default();
        let _ = GetClientRect(hwnd, &mut r);
        ctl.SetBounds(r)?;
        set_backdrop(&ctl, windows_dark());
        ctl.SetIsVisible(is_visible())?;
        // Block dropping files or links onto the window: that is the only way
        // foreign content could load into the page and reach the host commands.
        if let Ok(c4) = ctl.cast::<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Controller4>() {
            let _ = c4.SetAllowExternalDrop(false);
        }
        let wv = ctl.CoreWebView2()?;
        let settings = wv.Settings()?;
        settings.SetIsStatusBarEnabled(false)?;
        settings.SetAreDevToolsEnabled(cfg!(debug_assertions) || std::env::var_os("KIRI_DEVTOOLS").is_some())?;
        settings.SetAreDefaultContextMenusEnabled(cfg!(debug_assertions))?;
        settings.SetIsZoomControlEnabled(false)?;
        let shim = CoTaskMemPWSTR::from(SHIM);
        wv.AddScriptToExecuteOnDocumentCreated(*shim.as_ref().as_pcwstr(), &AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(|_, _| Ok(()))))?;
        match serve_page(&wv, env) {
            Ok(()) => load(&wv, page_html()),
            Err(e) => show_error(&wv, &format!("the page's address could not be set up: {e}")),
        }
        let theme = crate::engine::prefs_fast()["theme"].as_str().unwrap_or("").to_owned();
        with_ui(|ui| {
            ui.controller = Some(ctl.clone());
            ui.webview = Some(wv);
            ui.set_theme(&theme);
        });
    }
    Ok(())
}

thread_local! {
    /// The page the webview is answered with at page::PAGE_URL, as UTF-8.
    static SERVED: RefCell<Rc<[u8]>> = RefCell::new(Rc::from(&b""[..]));
    /// The host is showing the error page through NavigateToString: that
    /// one navigation away from the page's address is allowed.
    static STRING_LOAD: Cell<bool> = const { Cell::new(false) };
    /// The error page is up (or going up): a failure now is only logged,
    /// so a failing error page can't bring itself back forever.
    static SHOWING_ERROR: Cell<bool> = const { Cell::new(false) };
    /// The navigation that NavigationStarting last let through: only its
    /// end counts. One replaced by the next ends aborted, and one refused
    /// ends cancelled, with the window still on its page.
    static LATEST: Cell<u64> = const { Cell::new(0) };
}

/// Puts `html` in the window: served from memory at page::PAGE_URL, at any
/// size (page.rs says why not NavigateToString). A failure shows the error
/// page instead of leaving the window blank.
fn load(wv: &ICoreWebView2, html: String) {
    SERVED.with(|s| *s.borrow_mut() = Rc::from(html.into_bytes()));
    SHOWING_ERROR.set(false);
    with_ui(|ui| {
        ui.error_page = false;
        WEBVIEW_ACTIVE.store(true, Ordering::SeqCst);
    });
    // SAFETY: a live webview, on its own thread.
    if let Err(e) = unsafe { wv.Navigate(&HSTRING::from(crate::page::PAGE_URL)) } {
        show_error(wv, &format!("going to the page failed: {e}"));
    }
}

/// The window says why its page did not load, and the log has it too.
fn show_error(wv: &ICoreWebView2, reason: &str) {
    crate::serve::log(&format!("window: the page did not load: {reason}"));
    with_ui(|ui| {
        ui.loaded = false;
        ui.error_page = true;
        ui.pending.clear();
        WEBVIEW_ACTIVE.store(false, Ordering::SeqCst);
    });
    EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).clear();
    if SHOWING_ERROR.replace(true) {
        return;
    }
    let html = CoTaskMemPWSTR::from(crate::page::error_page(reason).as_str());
    STRING_LOAD.set(true);
    // SAFETY: a live webview, on its own thread.
    if let Err(e) = unsafe { wv.NavigateToString(*html.as_ref().as_pcwstr()) } {
        STRING_LOAD.set(false);
        crate::serve::log(&format!("window: the error page did not load either: {e}"));
    }
}

/// The page's address, answered from memory (page.rs), and everything that
/// keeps the window on it: the page is the only document this window
/// shows, and only it reaches the host commands.
///
/// # Safety
/// `wv` and `env` are live, on the window's thread.
unsafe fn serve_page(wv: &ICoreWebView2, env: &ICoreWebView2Environment) -> windows::core::Result<()> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_22, COREWEBVIEW2_PERMISSION_STATE_DENY, COREWEBVIEW2_WEB_ERROR_STATUS, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
    };
    use windows::Win32::System::Com::IStream;
    use windows::Win32::UI::Shell::SHCreateMemStream;
    // SAFETY: the caller's live webview and environment, on their thread.
    unsafe {
        let mut token = 0;
        // Every request to the page's host comes here, from any frame
        // (WebView2 before 124 has only the main frame's filter), and is
        // answered from memory: it never reaches the network.
        let filter = HSTRING::from(crate::page::FILTER);
        match wv.cast::<ICoreWebView2_22>() {
            Ok(wv22) => wv22.AddWebResourceRequestedFilterWithRequestSourceKinds(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)?,
            Err(_) => wv.AddWebResourceRequestedFilter(&filter, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?,
        }
        let env = env.clone();
        wv.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2WebResourceRequestedEventArgs>| {
                let Some(args) = args else { return Ok(()) };
                let req = args.Request()?;
                let (mut uri, mut method) = (PWSTR::null(), PWSTR::null());
                req.Uri(&mut uri)?;
                req.Method(&mut method)?;
                let (uri, method) = (CoTaskMemPWSTR::from(uri).to_string(), CoTaskMemPWSTR::from(method).to_string());
                let response = match crate::page::answer(&method, &uri) {
                    crate::page::Answer::Page => {
                        let body = SERVED.with(|s| s.borrow().clone());
                        // A stream over a copy of the page, in memory.
                        let stream = SHCreateMemStream(Some(&body)).ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_OUTOFMEMORY))?;
                        env.CreateWebResourceResponse(&stream, 200, w!("OK"), &HSTRING::from(crate::page::PAGE_HEADERS))?
                    }
                    crate::page::Answer::NotFound => env.CreateWebResourceResponse(None::<&IStream>, 404, w!("Not Found"), &HSTRING::from(crate::page::NOT_FOUND_HEADERS))?,
                };
                args.SetResponse(&response)
            })),
            &mut token,
        )?;
        wv.add_WebMessageReceived(
            &WebMessageReceivedEventHandler::create(Box::new(|_, args: Option<ICoreWebView2WebMessageReceivedEventArgs>| {
                let Some(args) = args else { return Ok(()) };
                // From the page only, as WebView2's documentation advises.
                let mut source = PWSTR::null();
                if args.Source(&mut source).is_err() || !crate::page::from_page(&CoTaskMemPWSTR::from(source).to_string()) {
                    return Ok(());
                }
                let mut s = PWSTR::null();
                if args.TryGetWebMessageAsString(&mut s).is_ok() {
                    let s = CoTaskMemPWSTR::from(s).to_string();
                    if let Some(f) = UI.with(|u| u.try_borrow().ok()?.as_ref().map(|ui| ui.on_message.clone())) {
                        f(s);
                    }
                }
                Ok(())
            })),
            &mut token,
        )?;
        // Popups are refused; links the page opens go to the browser
        // through the host (open_url).
        wv.add_NewWindowRequested(
            &NewWindowRequestedEventHandler::create(Box::new(|_, args: Option<ICoreWebView2NewWindowRequestedEventArgs>| {
                if let Some(a) = args {
                    let _ = a.SetHandled(true);
                }
                Ok(())
            })),
            &mut token,
        )?;
        // Any navigation away (a dropped link, a slip in the page) is
        // cancelled: only the page's address, and the error page when the
        // host shows it.
        wv.add_NavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(|_, args: Option<ICoreWebView2NavigationStartingEventArgs>| {
                if let Some(a) = args {
                    let mut uri = PWSTR::null();
                    let ours = a.Uri(&mut uri).is_ok() && {
                        let u = CoTaskMemPWSTR::from(uri).to_string();
                        crate::page::may_navigate(&u, u != crate::page::PAGE_URL && STRING_LOAD.replace(false))
                    };
                    let mut id = 0;
                    if !ours {
                        let _ = a.SetCancel(true);
                    } else if a.NavigationId(&mut id).is_ok() {
                        LATEST.set(id);
                    }
                }
                Ok(())
            })),
            &mut token,
        )?;
        // The page has a real origin now, and could ask for the camera,
        // notifications or the like: it needs none, so none is given.
        wv.add_PermissionRequested(
            &PermissionRequestedEventHandler::create(Box::new(|_, args: Option<ICoreWebView2PermissionRequestedEventArgs>| {
                if let Some(a) = args {
                    let _ = a.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY);
                }
                Ok(())
            })),
            &mut token,
        )?;
        wv.add_ProcessFailed(
            &ProcessFailedEventHandler::create(Box::new(|_, args: Option<ICoreWebView2ProcessFailedEventArgs>| {
                let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND::default();
                if let Some(a) = args {
                    let _ = a.ProcessFailedKind(&mut kind);
                }
                let fatal = matches!(
                    kind,
                    COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED
                        | COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED
                        | COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED
                );
                crate::serve::log(&format!("window: WebView2 process failed (kind {}, fatal={fatal})", kind.0));
                if fatal {
                    let close_ctl = kind != COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED;
                    with_ui_soon(move |ui| {
                        ui.drop_webview(close_ctl);
                        if is_visible() {
                            Handle.run(|_| show());
                        }
                    });
                }
                Ok(())
            })),
            &mut token,
        )?;
        wv.add_NavigationCompleted(
            &NavigationCompletedEventHandler::create(Box::new(|sender: Option<ICoreWebView2>, args: Option<ICoreWebView2NavigationCompletedEventArgs>| {
                let (Some(wv), Some(args)) = (sender, args) else { return Ok(()) };
                let mut id = 0;
                args.NavigationId(&mut id)?;
                if id != LATEST.get() {
                    return Ok(());
                }
                let mut ok = windows::core::BOOL::default();
                args.IsSuccess(&mut ok)?;
                let mut source = PWSTR::null();
                wv.Source(&mut source)?;
                let source = CoTaskMemPWSTR::from(source).to_string();
                if ok.as_bool() {
                    // The page itself, not the error page: scripts may run.
                    if crate::page::from_page(&source) {
                        with_ui(|ui| {
                            ui.loaded = true;
                            ui.error_page = false;
                            for js in ui.pending.drain() {
                                ui.eval(js);
                            }
                        });
                    }
                    return Ok(());
                }
                let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
                args.WebErrorStatus(&mut status)?;
                show_error(&wv, &format!("WebView2 could not load the page (web error status {})", status.0));
                Ok(())
            })),
            &mut token,
        )?;
    }
    Ok(())
}

/// Whether Windows is in dark mode for apps.
/// The page's --bg, dark or light: what shows before it paints.
fn backdrop(dark: bool) -> (u8, u8, u8) {
    if dark { (0x0F, 0x14, 0x19) } else { (0xF5, 0xF7, 0xFA) }
}

/// WebView2 paints white until the page does; paint the page's background instead.
fn set_backdrop(ctl: &ICoreWebView2Controller, dark: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2Controller2, COREWEBVIEW2_COLOR};
    let (r, g, b) = backdrop(dark);
    if let Ok(c2) = ctl.cast::<ICoreWebView2Controller2>() {
        // SAFETY: the window's controller, on its thread.
        let _ = unsafe { c2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR { A: 255, R: r, G: g, B: b }) };
    }
}

fn windows_dark() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0".encode_utf16().collect();
    let val: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
    let mut light: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: valid NUL-terminated UTF-16 registry subkey/value and 4-byte DWORD output buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut light).cast(),
            &mut size,
        )
    };
    status == 0 && light == 0
}

/// Opens a link in the default browser.
pub fn open_url(url: &str) {
    // SAFETY: plain strings; no window is needed.
    unsafe {
        ShellExecuteW(None, w!("open"), &HSTRING::from(url), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL);
    }
}

/// Shows a file selected in Explorer, as the Mac reveals it in Finder.
pub fn reveal(path: &std::path::Path) {
    let mut cmd = crate::win::tool("explorer.exe");
    std::os::windows::process::CommandExt::raw_arg(&mut cmd, format!("/select,\"{}\"", path.display()));
    let _ = cmd.spawn();
}

/// The installed font families, sorted; `mono` only the fixed-pitch ones.
pub fn font_families(mono: bool) -> Vec<String> {
    unsafe extern "system" fn each(lf: *const LOGFONTW, _tm: *const TEXTMETRICW, _kind: u32, data: LPARAM) -> i32 {
        // SAFETY: GDI passes a valid LOGFONTW, and our tuple through `data`.
        unsafe {
            let (lf, out) = (&*lf, &mut *(data.0 as *mut (bool, Vec<String>)));
            let end = lf.lfFaceName.iter().position(|&c| c == 0).unwrap_or(lf.lfFaceName.len());
            let name = String::from_utf16_lossy(&lf.lfFaceName[..end]);
            if !name.starts_with('@') && (!out.0 || lf.lfPitchAndFamily & 3 == 1) {
                out.1.push(name);
            }
        }
        1
    }
    let mut out: (bool, Vec<String>) = (mono, Vec::new());
    // SAFETY: the screen DC, released below; the callback runs only during the call.
    unsafe {
        let dc = GetDC(None);
        let lf = LOGFONTW { lfCharSet: DEFAULT_CHARSET, ..Default::default() };
        EnumFontFamiliesExW(dc, &lf, Some(each), LPARAM(&raw mut out as isize), 0);
        ReleaseDC(None, dc);
    }
    let mut v = out.1;
    v.sort_by_key(|n| n.to_lowercase());
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    //! The real webview, on Windows: `cargo test -p kiri-win -- --ignored webview2`.
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::Win32::UI::WindowsAndMessaging::{PeekMessageW, PM_REMOVE};

    /// Runs this thread's messages until `rx` has an answer, or `secs` pass.
    fn pump<T>(rx: &mpsc::Receiver<T>, secs: u64) -> Option<T> {
        let end = Instant::now() + Duration::from_secs(secs);
        let mut msg = MSG::default();
        while Instant::now() < end {
            if let Ok(v) = rx.try_recv() {
                return Some(v);
            }
            // SAFETY: this thread's own message queue.
            unsafe {
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        rx.try_recv().ok()
    }

    /// The test's own folder for what would go in %LOCALAPPDATA%.
    fn local() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("kiri-win-test-webview2-{}", std::process::id()))
    }

    /// A webview in a window of its own, set up as the app's is.
    fn webview() -> (ICoreWebView2, ICoreWebView2Controller) {
        // SAFETY: plain Win32 and WebView2 calls on this thread, which pumps
        // their callbacks; LOCALAPPDATA is set before anything reads it.
        unsafe {
            // The log (serve::log) goes to the test's folder, not Kiri's.
            std::env::set_var("LOCALAPPDATA", local());
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let hwnd = CreateWindowExW(WINDOW_EX_STYLE::default(), w!("STATIC"), w!("kiri-win test"), WS_OVERLAPPEDWINDOW, 0, 0, 900, 700, None, None, None, None).unwrap();
            let data = HSTRING::from(local().join("WebView2").as_os_str());
            let (tx, rx) = mpsc::channel();
            let done = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |r, env: Option<ICoreWebView2Environment>| {
                let _ = tx.send(r.map(|()| env));
                Ok(())
            }));
            CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), &data, None, &done).unwrap();
            let env = pump(&rx, 60).expect("no WebView2 environment").unwrap().unwrap();
            let (tx, rx) = mpsc::channel();
            let done = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |r, ctl: Option<ICoreWebView2Controller>| {
                let _ = tx.send(r.map(|()| ctl));
                Ok(())
            }));
            env.CreateCoreWebView2Controller(hwnd, &done).unwrap();
            let ctl = pump(&rx, 60).expect("no WebView2 controller").unwrap().unwrap();
            let wv = ctl.CoreWebView2().unwrap();
            let shim = CoTaskMemPWSTR::from(SHIM);
            wv.AddScriptToExecuteOnDocumentCreated(*shim.as_ref().as_pcwstr(), &AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(|_, _| Ok(())))).unwrap();
            serve_page(&wv, &env).unwrap();
            (wv, ctl)
        }
    }

    /// The next navigation's end: whether it succeeded, or None if none ended.
    fn completed(wv: &ICoreWebView2, secs: u64) -> Option<bool> {
        let (tx, rx) = mpsc::channel();
        let mut token = 0;
        // SAFETY: a live webview, on this thread.
        unsafe {
            wv.add_NavigationCompleted(
                &NavigationCompletedEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2NavigationCompletedEventArgs>| {
                    let mut ok = windows::core::BOOL::default();
                    if let Some(a) = args {
                        a.IsSuccess(&mut ok)?;
                    }
                    let _ = tx.send(ok.as_bool());
                    Ok(())
                })),
                &mut token,
            )
            .unwrap();
            let r = pump(&rx, secs);
            wv.remove_NavigationCompleted(token).unwrap();
            r
        }
    }

    fn eval(wv: &ICoreWebView2, js: &str) -> String {
        let (tx, rx) = mpsc::channel();
        let js = CoTaskMemPWSTR::from(js);
        // SAFETY: a live webview, on this thread.
        unsafe {
            wv.ExecuteScript(
                *js.as_ref().as_pcwstr(),
                &ExecuteScriptCompletedHandler::create(Box::new(move |_, r: String| {
                    let _ = tx.send(r);
                    Ok(())
                })),
            )
            .unwrap();
        }
        pump(&rx, 30).expect("the script never answered")
    }

    #[test]
    #[ignore = "opens WebView2: run on Windows with --ignored"]
    fn webview2_shows_the_page_at_its_largest_and_only_it() {
        let page = crate::lang::FILES.iter().map(|(tag, _)| crate::assemble::page(PAGE, Some(tag))).max_by_key(String::len).unwrap();
        // Past what NavigateToString takes (a 2,097,152-character base64
        // address, so about 1.57 MB of UTF-8), which left the window blank (#495).
        assert!(page.len() > 2_097_152 / 4 * 3, "the page is only {} bytes", page.len());
        let (wv, _ctl) = webview();
        load(&wv, page);
        assert_eq!(completed(&wv, 60), Some(true), "the page did not load");
        assert_eq!(eval(&wv, "location.href"), format!("\"{}\"", crate::page::PAGE_URL));
        let len: usize = eval(&wv, "document.documentElement.outerHTML.length").parse().unwrap();
        assert!(len > 1_048_576, "the page has only {len} characters");
        // The page's messages reach the host, which takes them by their source.
        let (tx, rx) = mpsc::channel();
        let mut token = 0;
        // SAFETY: a live webview, on this thread.
        unsafe {
            wv.add_WebMessageReceived(
                &WebMessageReceivedEventHandler::create(Box::new(move |_, args: Option<ICoreWebView2WebMessageReceivedEventArgs>| {
                    let mut source = PWSTR::null();
                    if let Some(a) = args {
                        a.Source(&mut source)?;
                    }
                    let _ = tx.send(CoTaskMemPWSTR::from(source).to_string());
                    Ok(())
                })),
                &mut token,
            )
            .unwrap();
        }
        eval(&wv, "window.webkit.messageHandlers.kiri.postMessage({ cmd: 'test' })");
        let source = pump(&rx, 10).expect("no message from the page");
        assert!(crate::page::from_page(&source), "a message from {source}");
        assert_eq!(eval(&wv, "isSecureContext"), "true");
        // Nothing else on the host.
        let status = |path: &str| eval(&wv, &format!("(() => {{ const x = new XMLHttpRequest(); x.open('GET', '{path}', false); x.send(); return x.status; }})()"));
        assert_eq!(status("/favicon.ico"), "404");
        assert_eq!(status("/?again"), "404");
        // Navigating away is refused, and the page stays.
        eval(&wv, "location.href = 'https://example.com/'");
        assert_ne!(completed(&wv, 10), Some(true), "the window left the page");
        assert_eq!(eval(&wv, "location.href"), format!("\"{}\"", crate::page::PAGE_URL));
        // A failure shows its reason, not a blank window.
        show_error(&wv, "a reason for the test");
        assert_eq!(completed(&wv, 30), Some(true), "the error page did not load");
        assert!(eval(&wv, "document.body.innerText").contains("a reason for the test"));
        let log = std::fs::read_to_string(local().join("Kiri").join("kiri-win.log")).unwrap_or_default();
        assert!(log.contains("the page did not load: a reason for the test"), "not in the log: {log}");
        // The error page can't reach the host commands.
        assert_eq!(eval(&wv, "location.href"), "\"about:blank\"");
    }

    fn process_commit_bytes() -> usize {
        use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: queries current process memory counters into a zeroed struct.
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
            let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), (&raw mut pmc).cast(), pmc.cb);
            assert_ne!(ok, 0, "K32GetProcessMemoryInfo failed");
            pmc.PrivateUsage
        }
    }

    /// Regression & stress test for #1009 on real Win32 window message queues:
    /// 1. `--background` mode (`WEBVIEW_ACTIVE == false`, `WINDOW_VISIBLE == false`):
    ///    25,000 `lists`/`vm`/`state` emits (~5 GiB cumulative) drop immediately
    ///    with 0 bytes queued, 0 `WM_RUN` messages posted, and flat commit charge.
    /// 2. Stalled Win32 UI thread (`WINDOW_VISIBLE == true`, `WEBVIEW_ACTIVE == true`,
    ///    `HWND` NOT pumping messages across >25,000 emits — past Windows' 10,000
    ///    `PostMessageW` cap): `EVAL_QUEUE` coalesces replaceable snapshots to 1 copy
    ///    each, posts only 1 `WM_RUN` message, caps streaming `logs` strictly, keeps
    ///    process commit charge flat, and avoids `UI` borrow re-entrancy spin.
    #[test]
    fn win32_background_and_stalled_hwnd_stress_keeps_commit_bounded() {
        use windows::Win32::UI::WindowsAndMessaging::DestroyWindow;

        // SAFETY: creates a real Win32 window on this test thread without pumping messages.
        let hwnd = unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let instance = GetModuleHandleW(None).unwrap();
            let class_name = w!("KiriWin1009Stress");
            let class = WNDCLASSW {
                lpfnWndProc: Some(window_proc),
                hInstance: instance.into(),
                lpszClassName: class_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&class);
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("Kiri 1009 Stress"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                400,
                300,
                None,
                None,
                Some(instance.into()),
                None,
            )
            .unwrap()
        };

        WINDOW.store(hwnd.0 as isize, Ordering::SeqCst);
        WINDOW_VISIBLE.store(false, Ordering::SeqCst);
        WEBVIEW_ACTIVE.store(false, Ordering::SeqCst);
        EVAL_QUEUE.lock().unwrap_or_else(PoisonError::into_inner).clear();
        JOBS.lock().unwrap_or_else(PoisonError::into_inner).clear();
        UI.with(|u| {
            *u.borrow_mut() = Some(Ui {
                hwnd,
                webview: None,
                controller: None,
                pending: crate::ui_queue::PendingScripts::new(),
                loaded: false,
                started: false,
                generation: 0,
                released: true,
                error_page: false,
                on_message: Rc::new(|_| {}),
            });
        });

        let payload_200k = "x".repeat(200 * 1024);
        let before_bg = process_commit_bytes();

        // Phase 1: `--background` mode — 25,000 ~200 KiB emits (~5 GiB cumulative).
        for i in 0..25_000 {
            crate::engine::emit_coalesced(
                "lists",
                format!("{{\"seq\":{i},\"containers\":[\"{payload_200k}\"],\"type\":\"lists\"}}"),
            );
            crate::engine::emit_coalesced("vm", r#"{"type":"vm","awake":true,"used_mib":512}"#.to_owned());
            crate::engine::emit_coalesced("state", r#"{"type":"state","state":"running"}"#.to_owned());
        }
        assert_eq!(EVAL_QUEUE.lock().unwrap().total_bytes(), 0, "--background mode must queue 0 bytes");
        UI.with(|u| assert_eq!(u.borrow().as_ref().unwrap().pending.total_bytes(), 0));
        let mut msg = MSG::default();
        // SAFETY: peeks WM_RUN on our own test window.
        let had_wm_run = unsafe { PeekMessageW(&mut msg, Some(hwnd), WM_RUN, WM_RUN, PM_REMOVE).as_bool() };
        assert!(!had_wm_run, "--background mode must not post WM_RUN on emit");
        let after_bg_commit = process_commit_bytes();
        // 25,000 * 200 KiB = ~5 GiB of emitted payloads; even when parallel tests
        // (e.g. assemble::tests) allocate in the same test runner process, commit
        // remains orders of magnitude below the multi-GiB leak (< 128 MiB).
        assert!(
            after_bg_commit.saturating_sub(before_bg) < 128 * 1024 * 1024,
            "--background commit leaked: before={} after={}",
            before_bg,
            after_bg_commit
        );

        // Phase 2: Window visible + WebView active, while Win32 UI thread is completely stalled
        // (not pumping messages across >25,000 emits, well past Win32's 10,000 message limit).
        WINDOW_VISIBLE.store(true, Ordering::SeqCst);
        WEBVIEW_ACTIVE.store(true, Ordering::SeqCst);
        with_ui(|ui| {
            ui.started = true;
            ui.released = false;
        });

        let before_stalled = process_commit_bytes();
        let log_chunk = "L".repeat(8 * 1024);
        for i in 0..25_000 {
            crate::engine::emit(format!("{{\"containers\":[\"{payload_200k}\"],\"seq\":{i},\"type\":\"lists\"}}"));
            crate::engine::emit_coalesced("vm", format!("{{\"type\":\"vm\",\"used_mib\":{i}}}"));
            crate::engine::emit_coalesced("state", r#"{"type":"state","state":"running"}"#.to_owned());
            if i < 2_000 {
                crate::engine::emit(format!("{{\"id\":\"c1\",\"parts\":[\"{log_chunk}\"],\"type\":\"logs\"}}"));
            }
            if i % 100 == 0 {
                Handle.set_menu(Menu {
                    vm: "Running".into(),
                    running: vec![("c1".into(), "web".into())],
                    projects: Vec::new(),
                });
            }
        }

        let queued_bytes = EVAL_QUEUE.lock().unwrap().total_bytes();
        assert!(
            queued_bytes <= crate::ui_queue::MAX_STREAM_BYTES + 512 * 1024,
            "stalled EvalQueue exceeded cap: {queued_bytes} bytes"
        );
        let stalled_commit = process_commit_bytes();
        // Parallel tests in the 32-thread `kiri-win` runner spawn `docker compose`
        // subprocesses and YAML buffers concurrently, while >5 GiB of stalled emits
        // would leak multiple GiB if unbounded; `< 256 MiB` plus `queued_bytes` above
        // proves no unbounded HWND/EvalQueue growth.
        assert!(
            stalled_commit.saturating_sub(before_stalled) < 256 * 1024 * 1024,
            "stalled HWND commit leaked across ~5 GiB of emits: before={} stalled={}",
            before_stalled,
            stalled_commit
        );
        eprintln!(
            "[#1009 Win32 commit proof] before_bg={} KiB, after_bg={} KiB, stalled={} KiB (queued={} KiB for >10 GiB cumulative emits)",
            before_bg >> 10,
            after_bg_commit >> 10,
            stalled_commit >> 10,
            queued_bytes >> 10
        );

        // Count WM_RUN messages posted to HWND: wake coalescing must post exactly 1!
        let mut wm_run_count = 0usize;
        // SAFETY: peeks our test window's message queue.
        unsafe {
            while PeekMessageW(&mut msg, Some(hwnd), WM_RUN, WM_RUN, PM_REMOVE).as_bool() {
                wm_run_count += 1;
            }
        }
        assert_eq!(wm_run_count, 1, "expected exactly 1 coalesced WM_RUN wakeup, got {wm_run_count}");

        // Phase 3: Re-entrant run_jobs() while UI is mutably borrowed must NOT post WM_RUN in a spin loop.
        Handle.run(|_| {});
        // Consume the single wakeup posted by Handle.run.
        unsafe {
            while PeekMessageW(&mut msg, Some(hwnd), WM_RUN, WM_RUN, PM_REMOVE).as_bool() {}
        }
        UI.with(|u| {
            let _hold = u.borrow_mut();
            run_jobs();
            // While _hold is active, run_jobs must set DEFERRED_RUN without posting WM_RUN!
            let spun = unsafe { PeekMessageW(&mut msg, Some(hwnd), WM_RUN, WM_RUN, PM_REMOVE).as_bool() };
            assert!(!spun, "re-entrant run_jobs() must not re-post WM_RUN while UI is borrowed");
            assert!(DEFERRED_RUN.get(), "DEFERRED_RUN must be set when UI is busy");
        });
        // Next with_ui call clears DEFERRED_RUN and posts a single WM_RUN, then run_jobs drains everything.
        with_ui(|_| {});
        run_jobs();
        assert_eq!(EVAL_QUEUE.lock().unwrap().total_bytes(), 0);
        UI.with(|u| {
            assert!(
                u.borrow().as_ref().unwrap().pending.total_bytes() <= crate::ui_queue::MAX_PENDING_BYTES,
                "Ui::pending must respect MAX_PENDING_BYTES"
            );
        });

        // Phase 4: Hiding the window clears Ui::pending and EVAL_QUEUE immediately.
        with_ui(Ui::hide);
        assert!(!is_visible());
        UI.with(|u| assert_eq!(u.borrow().as_ref().unwrap().pending.total_bytes(), 0));
        assert_eq!(EVAL_QUEUE.lock().unwrap().total_bytes(), 0);

        // Cleanup test window and static state.
        WEBVIEW_ACTIVE.store(false, Ordering::SeqCst);
        WINDOW_VISIBLE.store(false, Ordering::SeqCst);
        WINDOW.store(0, Ordering::SeqCst);
        UI.with(|u| *u.borrow_mut() = None);
        EVAL_QUEUE.lock().unwrap().clear();
        JOBS.lock().unwrap().clear();
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
    }
}
