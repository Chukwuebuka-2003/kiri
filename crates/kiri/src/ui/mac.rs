//! The Mac window: AppKit and the system WebKit, driven directly through
//! objc2. The page talks to `super::handle` through
//! `webkit.messageHandlers.kiri`.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2::sel;
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate, NSBackingStoreType, NSEvent, NSMenu, NSMenuDelegate, NSMenuItem,
    NSResponder, NSView, NSWindow, NSWindowStyleMask, NSWindowTitleVisibility,
};
use objc2_foundation::{NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};
use objc2_web_kit::{WKNavigationAction, WKNavigationActionPolicy, WKNavigationDelegate, WKScriptMessage, WKScriptMessageHandler, WKUserContentController, WKWebView, WKWebViewConfiguration};

use super::{Cmd, PAGE, diag, emit, engine, json_str, menu_state, prefs, reopen_after_exit, update_check};

thread_local! {
    /// The page, reachable from closures the engine thread schedules on the
    /// main queue. Only ever touched on the main thread.
    static WEBVIEW: RefCell<Option<Retained<WKWebView>>> = const { RefCell::new(None) };
    /// The window, so the page can ask to be dragged or zoomed.
    static WINDOW: RefCell<Option<Retained<NSWindow>>> = const { RefCell::new(None) };
    /// The page's navigation rule (the web view holds its delegate weakly).
    static NAVIGATION: RefCell<Option<Retained<NavigationPolicy>>> = const { RefCell::new(None) };
    /// The host just started loading the page: the one navigation let through.
    static HOST_LOAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The menu bar item; AppKit removes it once it is released.
    static STATUS_ITEM: RefCell<Option<Retained<AnyObject>>> = const { RefCell::new(None) };
    /// Where a page made again (after the window let go of its own) sends
    /// its messages.
    static PAGE_TX: RefCell<Option<Sender<Cmd>>> = const { RefCell::new(None) };
    /// Scripts for a page made again, kept until it says `ready`: the menu
    /// bar's Settings… or a container shows the window and sends at once.
    static QUEUED: RefCell<Option<VecDeque<String>>> = const { RefCell::new(None) };
    /// Rate-limits automatic reloads after `webViewWebContentProcessDidTerminate:`.
    static RELOAD_GUARD: RefCell<super::ReloadGuard> = const { RefCell::new(super::ReloadGuard::new()) };
    /// Set if the crash-loop guard paused reload so reopening the window tries again.
    static NEEDS_RELOAD: Cell<bool> = const { Cell::new(false) };
    /// The last left mouse-down the app received (`watch_presses`), so a
    /// drag the page asks for starts where the button went down.
    static PRESS: RefCell<Option<Retained<objc2_app_kit::NSEvent>>> = const { RefCell::new(None) };
    /// The event monitor that keeps `PRESS`; kept for as long as the app runs.
    static PRESS_MONITOR: RefCell<Option<Retained<AnyObject>>> = const { RefCell::new(None) };
}

/// `autostart` boots the VM as soon as the page has loaded; `view` picks the
/// sidebar section to open on.
pub fn run(autostart: bool, view: Option<String>) -> io::Result<()> {
    let mtm = MainThreadMarker::new().ok_or_else(|| io::Error::other("kiri ui must run on the main thread"))?;
    // An update Later staged that the last quit didn't install: in now, and
    // the new app opens in this one's place.
    if crate::update::staged().is_some() {
        match crate::update::install_staged() {
            Ok(_) => {
                reopen_after_exit();
                return Ok(());
            }
            Err(e) => diag::error!("the staged update did not install", error = e),
        }
    }
    crate::update::clean_stale();
    let (tx, rx) = mpsc::channel();
    let engine_tx = tx.clone();
    let engine = std::thread::Builder::new().name("kiri-engine".into()).spawn(move || engine(rx, engine_tx))?;

    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    set_dock_icon(&app);
    let delegate = AppDelegate::new(mtm, tx.clone(), engine);
    app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));

    set_appearance(prefs()["theme"].as_str().unwrap_or("system"));
    super::seed_last_seen();
    app.setMainMenu(Some(&main_menu(mtm)));
    status_item(mtm, &delegate);
    let window = make_window(mtm, tx, autostart, view)?;
    // SAFETY: the delegate lives as long as the app; it's removed from no centre.
    unsafe {
        let centre: Retained<AnyObject> = msg_send![objc2::class!(NSNotificationCenter), defaultCenter];
        for name in ["NSWindowDidResizeNotification", "NSWindowDidExitFullScreenNotification", "NSWindowDidBecomeKeyNotification", "NSWindowDidResignKeyNotification"] {
            let _: () = msg_send![&*centre, addObserver: &*delegate, selector: sel!(windowLaidOut:), name: &*NSString::from_str(name), object: &*window];
        }
        let _: () = msg_send![&*centre, addObserver: &*delegate, selector: sel!(windowWillClose:), name: &*NSString::from_str("NSWindowWillCloseNotification"), object: &*window];
    }
    window.center();
    window.makeKeyAndOrderFront(None);
    // Before app.run(): the page's first check reads what this keeps.
    super::window_shown(false);
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    app.run();
    Ok(())
}

fn make_window(mtm: MainThreadMarker, tx: Sender<Cmd>, autostart: bool, view: Option<String>) -> io::Result<Retained<NSWindow>> {
    // 1280x800, wide enough for the lists' columns and buttons, and never
    // more than nine tenths of the screen, as on Windows.
    // SAFETY: NSScreen class methods on the main thread; a nil screen gives a zero frame.
    let screen: NSRect = unsafe {
        let main: *mut AnyObject = msg_send![objc2::class!(NSScreen), mainScreen];
        if main.is_null() { NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0)) } else { msg_send![main, visibleFrame] }
    };
    let fit = |want: f64, room: f64| if room > 0.0 { want.min(room * 0.9) } else { want };
    let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(fit(1280.0, screen.size.width), fit(800.0, screen.size.height)));
    let style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable
        | NSWindowStyleMask::FullSizeContentView;
    // SAFETY: standard window construction on the main thread. The window is
    // owned by the returned Retained, so AppKit must not also release it on close.
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            frame,
            style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    // SAFETY: plain property setter on a window we own.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(&NSString::from_str(crate::flavor::APP.get()));
    window.setTitlebarAppearsTransparent(true);
    // The page draws its own header; the title only names the window in Mission Control.
    window.setTitleVisibility(NSWindowTitleVisibility::Hidden);
    window.setMinSize(NSSize::new(760.0, 480.0));

    PAGE_TX.with(|t| *t.borrow_mut() = Some(tx.clone()));
    let webview = make_webview(mtm, frame, tx, autostart, view);
    window.setContentView(Some(&webview));
    read_direction();
    place_lights(&window);
    WEBVIEW.with(|w| *w.borrow_mut() = Some(webview));
    WINDOW.with(|w| *w.borrow_mut() = Some(window.clone()));
    watch_presses();
    Ok(window)
}

/// The page, in a new WebKit view of `frame`'s size.
fn make_webview(mtm: MainThreadMarker, frame: NSRect, tx: Sender<Cmd>, autostart: bool, view: Option<String>) -> Retained<WKWebView> {
    // SAFETY: WebKit objects created and configured on the main thread.
    unsafe {
        let config = WKWebViewConfiguration::new(mtm);
        let handler = MessageHandler::new(mtm, tx, autostart, view);
        config
            .userContentController()
            .addScriptMessageHandler_name(ProtocolObject::from_ref(&*handler), &NSString::from_str("kiri"));
        let webview = WebView::new(mtm, frame, &config);
        webview.setAllowsLinkPreview(false);
        if cfg!(debug_assertions) {
            webview.setInspectable(true);
        }
        // Let the page paint its own background instead of white.
        let no: Retained<AnyObject> = msg_send![objc2::class!(NSNumber), numberWithBool: false];
        let _: () = msg_send![&webview, setValue: &*no, forKey: &*NSString::from_str("drawsBackground")];
        // Only the page itself loads; a link, a dropped file or a script
        // sending the window elsewhere is cancelled, as on Windows.
        let navigation = NavigationPolicy::new(mtm);
        webview.setNavigationDelegate(Some(ProtocolObject::from_ref(&*navigation)));
        NAVIGATION.with(|n| *n.borrow_mut() = Some(navigation));
        RELOAD_GUARD.with(|g| g.borrow_mut().reset());
        load_page(&webview);
        Retained::into_super(webview)
    }
}

/// Loads (or reloads) Kiri's assembled local HTML page into `webview`.
fn load_page(webview: &WKWebView) {
    NEEDS_RELOAD.with(|n| n.set(false));
    HOST_LOAD.with(|h| h.set(true));
    let html = super::assemble::page(PAGE, prefs()["lang"].as_str());
    // SAFETY: main thread, valid WKWebView loading our assembled local HTML.
    unsafe { webview.loadHTMLString_baseURL(&NSString::from_str(&html), None) };
}

/// Recovers when macOS kills the background `WebContent` process (for instance
/// after overnight idle/memory pressure), guarded against crash loops.
fn recover_terminated_webview(webview: &WKWebView) {
    // Ignore callbacks for a WKWebView already detached by `release_page`.
    if !WEBVIEW.with(|w| w.borrow().as_ref().is_some_and(|cur| std::ptr::eq(&**cur, webview))) {
        return;
    }
    let reload = RELOAD_GUARD.with(|g| {
        QUEUED.with(|q| NEEDS_RELOAD.with(|n| super::prepare_terminated_reload(g, q, n)))
    });
    if reload {
        diag::warn!("web content process terminated; reloading window");
        load_page(webview);
    } else {
        diag::warn!("web content process terminated repeatedly; pausing reload");
    }
}

/// The window closed with Settings → Closing the window → Close: it lets go
/// of its page, which ends WebKit's processes for it. The menu bar item and
/// the engine stay; [`show_window`] makes the page again.
fn release_page() {
    if prefs()["closeButton"] != "close" {
        return;
    }
    let Some(webview) = WEBVIEW.with(|w| w.borrow_mut().take()) else { return };
    QUEUED.with(|q| *q.borrow_mut() = None);
    NEEDS_RELOAD.with(|n| n.set(false));
    RELOAD_GUARD.with(|g| g.borrow_mut().reset());
    NAVIGATION.with(|n| *n.borrow_mut() = None);
    // SAFETY: main thread; the content controller holds the message
    // handler, which goes with the name it was added under.
    unsafe { webview.configuration().userContentController().removeScriptMessageHandlerForName(&NSString::from_str("kiri")) };
    WINDOW.with(|w| {
        if let Some(window) = w.borrow().as_ref() {
            window.setContentView(None);
        }
    });
    drop(webview);
    super::page_gone();
}

/// Keeps each left mouse-down AppKit delivers, before the window gets it,
/// for `drag`, and clears it on mouse-up. The monitor hands every event on
/// unchanged.
fn watch_presses() {
    use std::ptr::NonNull;
    use objc2_app_kit::{NSEvent, NSEventMask};
    let handler = block2::RcBlock::new(|event: NonNull<NSEvent>| -> *mut NSEvent {
        // SAFETY: AppKit calls a local monitor on the main thread with a valid event.
        record_press(unsafe { event.as_ref() });
        event.as_ptr()
    });
    let mask = NSEventMask::LeftMouseDown | NSEventMask::LeftMouseUp;
    // SAFETY: an NSEvent class method on the main thread; the handler
    // returns the event it was given, so delivery is as before.
    let monitor: Option<Retained<AnyObject>> =
        unsafe { msg_send![objc2::class!(NSEvent), addLocalMonitorForEventsMatchingMask: mask, handler: &*handler] };
    PRESS_MONITOR.with(|m| *m.borrow_mut() = monitor);
}

fn record_press(event: &objc2_app_kit::NSEvent) {
    use objc2_app_kit::NSEventType;
    let press = if event.r#type() == NSEventType::LeftMouseDown {
        // SAFETY: `event` is a live NSEvent reference; retaining it keeps it
        // alive after the current run-loop turn's autorelease pool drains.
        unsafe { Retained::retain(std::ptr::from_ref(event).cast_mut()) }
    } else {
        None
    };
    PRESS.with(|p| *p.borrow_mut() = press);
}

/// The page's strip across the top (index.html's `.strip`), in points.
const STRIP: f64 = 44.0;

/// Whether the window's language reads right to left. Kept here, read from
/// the settings when the window opens and when the language changes
/// ([`read_direction`]): the traffic lights are placed on every resize, and
/// that mustn't read a file each time.
static RTL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn read_direction() {
    RTL.store(super::lang::rtl(super::lang::resolve(prefs()["lang"].as_str())), std::sync::atomic::Ordering::Relaxed);
}

/// The traffic lights, moved into the page's strip: 20 points in, centred
/// in its height. AppKit lays them out again when the window resizes or
/// leaves full screen, so the delegate calls this then too. In a
/// right-to-left language the page's strip starts on the right, and so do
/// they: close outermost, as macOS itself draws them in Arabic.
fn place_lights(window: &NSWindow) {
    let rtl = RTL.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: AppKit's own window buttons and their superviews, read and
    // moved on the main thread; every object is retained while it's used.
    unsafe {
        let buttons: Vec<Retained<AnyObject>> = (0usize..3).filter_map(|kind| msg_send![window, standardWindowButton: kind]).collect();
        let Some(close) = buttons.first() else { return };
        let bar: Option<Retained<AnyObject>> = msg_send![close, superview];
        let Some(bar) = bar else { return };
        let container: Option<Retained<AnyObject>> = msg_send![&*bar, superview];
        let Some(container) = container else { return };
        let mut frame: NSRect = msg_send![&*container, frame];
        frame.size.height = STRIP;
        frame.origin.y = window.frame().size.height - STRIP;
        let _: () = msg_send![&*container, setFrame: frame];
        let _: () = msg_send![&*bar, setFrame: NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(frame.size.width, STRIP))];
        for (i, b) in buttons.iter().enumerate() {
            let f: NSRect = msg_send![&**b, frame];
            let x = if rtl { frame.size.width - 20.0 - f.size.width - 20.0 * i as f64 } else { 20.0 + 20.0 * i as f64 };
            let _: () = msg_send![&**b, setFrameOrigin: NSPoint::new(x, ((STRIP - f.size.height) / 2.0).round())];
        }
    }
}

/// The brand icon, built in, so the Dock shows Kiri's logo even when the
/// window is started from a terminal rather than from Kiri.app.
const ICON_PNG: &[u8] = include_bytes!("../../../../brand/icon/png/kiri-app-icon-512.png");

fn set_dock_icon(app: &NSApplication) {
    // Kiri Dev always runs from its bundle, whose icon has the DEV band.
    if crate::flavor::dev() {
        return;
    }
    // SAFETY: NSData copies the bytes; NSImage reads them; both are released by Retained.
    unsafe {
        let data: Retained<AnyObject> =
            msg_send![objc2::class!(NSData), dataWithBytes: ICON_PNG.as_ptr().cast::<std::ffi::c_void>(), length: ICON_PNG.len()];
        let image: Option<Retained<AnyObject>> = msg_send![msg_send![objc2::class!(NSImage), alloc], initWithData: &*data];
        if let Some(image) = image {
            let _: () = msg_send![app, setApplicationIconImage: &*image];
        }
    }
}

const MENUBAR_PNG: &[u8] = include_bytes!("../../../../brand/icon/png/kiri-menubar-template@2x.png");

/// Kiri in the menu bar: a template image (macOS tints it for light and dark
/// menu bars) and a menu the delegate fills each time it opens.
fn status_item(mtm: MainThreadMarker, delegate: &AppDelegate) {
    // SAFETY: AppKit's status bar API on the main thread; every object is
    // retained by Retained, and the item is kept for the app's life.
    unsafe {
        let bar: Retained<AnyObject> = msg_send![objc2::class!(NSStatusBar), systemStatusBar];
        let item: Retained<AnyObject> = msg_send![&*bar, statusItemWithLength: -1.0f64];
        let data: Retained<AnyObject> =
            msg_send![objc2::class!(NSData), dataWithBytes: MENUBAR_PNG.as_ptr().cast::<std::ffi::c_void>(), length: MENUBAR_PNG.len()];
        let image: Option<Retained<AnyObject>> = msg_send![msg_send![objc2::class!(NSImage), alloc], initWithData: &*data];
        let button: Option<Retained<AnyObject>> = msg_send![&*item, button];
        if let (Some(image), Some(button)) = (image, button) {
            let _: () = msg_send![&*image, setSize: NSSize::new(22.0, 18.0)];
            let _: () = msg_send![&*image, setTemplate: true];
            let _: () = msg_send![&*button, setImage: &*image];
            let _: () = msg_send![&*button, setToolTip: &*NSString::from_str(crate::flavor::APP.get())];
        }
        let menu = NSMenu::new(mtm);
        menu.setDelegate(Some(ProtocolObject::from_ref(delegate)));
        let _: () = msg_send![&*item, setMenu: &*menu];
        STATUS_ITEM.with(|s| *s.borrow_mut() = Some(item));
    }
}

/// Settings → Appearance → Theme: Kiri's own macOS appearance, so the
/// window, its title-bar buttons and the page (through
/// `prefers-color-scheme`) switch together. "system" follows macOS.
pub(super) fn set_appearance(theme: &str) {
    let name = match theme {
        "dark" => Some("NSAppearanceNameDarkAqua"),
        "light" => Some("NSAppearanceNameAqua"),
        _ => None,
    };
    // SAFETY: main-thread AppKit calls; a nil appearance means "follow the system".
    unsafe {
        let app: Retained<AnyObject> = msg_send![objc2::class!(NSApplication), sharedApplication];
        let appearance: Option<Retained<AnyObject>> = match name {
            Some(n) => msg_send![objc2::class!(NSAppearance), appearanceNamed: &*NSString::from_str(n)],
            None => None,
        };
        let _: () = msg_send![&*app, setAppearance: appearance.as_deref()];
    }
    // AppKit lays the title bar out again for the new appearance, which puts
    // the traffic lights back where it keeps them (#187). Lay it out now and
    // move them into the strip again, as after a resize.
    WINDOW.with(|w| {
        if let Some(w) = w.borrow().as_ref() {
            // SAFETY: main thread; the content view's superview is the
            // window's frame view, which holds the title bar.
            unsafe {
                let content: Option<Retained<AnyObject>> = msg_send![&**w, contentView];
                let frame: Option<Retained<AnyObject>> = content.and_then(|c| msg_send![&*c, superview]);
                if let Some(frame) = frame {
                    let _: () = msg_send![&*frame, layoutSubtreeIfNeeded];
                }
            }
            place_lights(w);
        }
    });
}

/// Shows the window (after it was closed or hidden) and brings Kiri forward,
/// putting the Dock icon back that closing the window took away.
fn show_window(mtm: MainThreadMarker) {
    NSApplication::sharedApplication(mtm).setActivationPolicy(NSApplicationActivationPolicy::Regular);
    WINDOW.with(|w| {
        if let Some(window) = w.borrow().as_ref() {
            // The page was let go of when the window closed: a new one,
            // which opens on its first section, as at launch.
            let mut page_kept = true;
            if WEBVIEW.with(|v| v.borrow().is_none())
                && let Some(tx) = PAGE_TX.with(|t| t.borrow().clone())
            {
                let frame = NSRect::new(NSPoint::new(0.0, 0.0), window.frame().size);
                let webview = make_webview(mtm, frame, tx, false, None);
                QUEUED.with(|q| *q.borrow_mut() = Some(VecDeque::new()));
                window.setContentView(Some(&webview));
                WEBVIEW.with(|v| *v.borrow_mut() = Some(webview));
                place_lights(window);
                page_kept = false;
            } else if NEEDS_RELOAD.with(Cell::get) {
                page_kept = false;
                if let Some(webview) = WEBVIEW.with(|v| v.borrow().clone())
                    && RELOAD_GUARD.with(|g| g.borrow_mut().allow())
                {
                    diag::warn!("reloading web content view on window reopen");
                    QUEUED.with(|q| {
                        q.borrow_mut().get_or_insert_with(VecDeque::new);
                    });
                    load_page(&webview);
                }
            }
            window.makeKeyAndOrderFront(None);
            super::window_shown(page_kept);
        }
    });
    #[allow(deprecated)]
    NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
}

/// The app menu, so the standard shortcuts work: ⌘Q quits (the daemon keeps
/// running), ⌘W closes, ⌘H hides, ⌘, opens Settings, and Edit's keys reach
/// the window's text fields.
fn main_menu(mtm: MainThreadMarker) -> Retained<NSMenu> {
    let l = super::lang::resolve(prefs()["lang"].as_str());
    let tr = |en: &str| super::lang::tr(l, en);
    let app = |en: &str| tr(en).replace("{app}", crate::flavor::APP.get());
    let item = |title: &str, action, key: &str| {
        // SAFETY: standard menu item construction on the main thread.
        unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            )
        }
    };
    let app_menu = NSMenu::new(mtm);
    app_menu.addItem(&item(&tr("Check for Updates…"), sel!(checkForUpdates:), ""));
    app_menu.addItem(&NSMenuItem::separatorItem(mtm));
    app_menu.addItem(&item(&tr("Settings…"), sel!(openSettings:), ","));
    app_menu.addItem(&NSMenuItem::separatorItem(mtm));
    app_menu.addItem(&item(&app("Hide {app}"), sel!(hide:), "h"));
    // ⌘W asks the page first: in the built-in terminal it closes a pane.
    app_menu.addItem(&item(&tr("Close Window"), sel!(closeKey:), "w"));
    app_menu.addItem(&NSMenuItem::separatorItem(mtm));
    app_menu.addItem(&item(&app("Quit {app}"), sel!(terminate:), "q"));
    let app_item = NSMenuItem::new(mtm);
    app_item.setSubmenu(Some(&app_menu));
    // Edit: text fields get ⌘Z ⇧⌘Z ⌘X ⌘C ⌘V ⌘A only from a menu item's key.
    let edit_menu = NSMenu::new(mtm);
    edit_menu.setTitle(&NSString::from_str(&tr("Edit")));
    edit_menu.addItem(&item(&tr("Undo"), sel!(undo:), "z"));
    edit_menu.addItem(&item(&tr("Redo"), sel!(redo:), "Z"));
    edit_menu.addItem(&NSMenuItem::separatorItem(mtm));
    edit_menu.addItem(&item(&tr("Cut"), sel!(cut:), "x"));
    edit_menu.addItem(&item(&tr("Copy"), sel!(copy:), "c"));
    edit_menu.addItem(&item(&tr("Paste"), sel!(paste:), "v"));
    edit_menu.addItem(&item(&tr("Select All"), sel!(selectAll:), "a"));
    let edit_item = NSMenuItem::new(mtm);
    edit_item.setSubmenu(Some(&edit_menu));
    // View: ⌘+ / ⌘− / ⌘0 step the text size Settings → Appearance sets.
    let view_menu = NSMenu::new(mtm);
    view_menu.setTitle(&NSString::from_str(&tr("View")));
    view_menu.addItem(&item(&tr("Actual Size"), sel!(textActualSize:), "0"));
    view_menu.addItem(&item(&tr("Zoom In"), sel!(textBigger:), "+"));
    view_menu.addItem(&item(&tr("Zoom Out"), sel!(textSmaller:), "-"));
    let view_item = NSMenuItem::new(mtm);
    view_item.setSubmenu(Some(&view_menu));
    let bar = NSMenu::new(mtm);
    bar.addItem(&app_item);
    bar.addItem(&edit_item);
    bar.addItem(&view_item);
    bar
}

/// The language setting changed: the menu bar's words follow, and the traffic
/// lights go to the side the page now starts on. The page does its own, and
/// the menu bar icon's menu is drawn fresh each time it opens.
pub(super) fn relang() {
    DispatchQueue::main().exec_async(|| {
        if let Some(mtm) = MainThreadMarker::new() {
            NSApplication::sharedApplication(mtm).setMainMenu(Some(&main_menu(mtm)));
        }
        // The traffic lights change sides with the reading direction.
        read_direction();
        WINDOW.with(|w| {
            if let Some(w) = w.borrow().as_ref() {
                place_lights(w);
            }
        });
    });
}

/// Runs JavaScript in the page. Callable from any thread.
pub(super) fn eval(js: String) {
    DispatchQueue::main().exec_async(move || {
        let Some(js) = QUEUED.with(|q| super::queue_or_pass(&mut q.borrow_mut(), js)) else { return };
        WEBVIEW.with(|w| {
            if let Some(webview) = w.borrow().as_ref() {
                let js = NSString::from_str(&js);
                // SAFETY: on the main thread (main queue), with a live webview.
                unsafe { webview.evaluateJavaScript_completionHandler(&js, None) };
            }
        });
    });
}

/// Quits the app, from any thread.
pub(super) fn quit() {
    DispatchQueue::main().exec_async(|| {
        if let Some(mtm) = MainThreadMarker::new() {
            NSApplication::sharedApplication(mtm).terminate(None);
        }
    });
}

/// The page covers the title bar, and WebKit ignores CSS drag regions, so
/// the page asks for the drag itself on mouse-down over empty chrome. The
/// message lands after the mouse-down, when AppKit's current event is often
/// no longer it (a hand already moving sends mouse-dragged events, a Force
/// Touch trackpad pressure ones), so nothing moved (#337). The drag starts
/// from the real press `watch_presses` kept instead: its place and time,
/// so the window follows the pointer from where the button went down. Only
/// while the button is held: after a quick click the current event is the
/// mouse-up, and a drag started then waits for a release that already
/// happened, holding the window until the next click.
pub(super) fn drag() {
    use objc2_app_kit::NSEvent;
    let Some(mtm) = MainThreadMarker::new() else { return };
    let buttons = NSEvent::pressedMouseButtons();
    WINDOW.with(|w| {
        let Some(window) = w.borrow().clone() else { return };
        if let Some(down) = press_for_drag(window.windowNumber(), buttons, || NSApplication::sharedApplication(mtm).currentEvent()) {
            window.performWindowDragWithEvent(&down);
        }
    });
}

fn press_for_drag(
    window_number: isize,
    buttons: usize,
    current: impl FnOnce() -> Option<Retained<objc2_app_kit::NSEvent>>,
) -> Option<Retained<objc2_app_kit::NSEvent>> {
    use objc2_app_kit::NSEventType;
    if buttons & 1 == 0 {
        PRESS.with(|p| *p.borrow_mut() = None);
        return None;
    }
    let ours = |e: &objc2_app_kit::NSEvent| e.r#type() == NSEventType::LeftMouseDown && e.windowNumber() == window_number;
    // This window's press; without one (none seen yet), the current event if it is a press.
    PRESS.with(|p| p.borrow().clone()).filter(|e| ours(e)).or_else(|| current().filter(|e| ours(e)))
}

/// Closes the window, as the menu's Close Window did before ⌘W went to the page.
/// The page asks from inside WebKit's message callback, and closing can let
/// go of that same page (`release_page`), so the close waits for the main
/// queue's next turn.
pub(super) fn close_window() {
    DispatchQueue::main().exec_async(|| {
        WINDOW.with(|w| {
            if let Some(window) = w.borrow().as_ref() {
                window.performClose(None);
            }
        });
    });
}

pub(super) fn zoom() {
    WINDOW.with(|w| {
        if let Some(window) = w.borrow().as_ref() {
            window.zoom(None);
        }
    });
}

/// The page can't write the clipboard itself.
pub(super) fn copy(text: &str) {
    use std::io::Write;
    if let Ok(mut c) = std::process::Command::new("/usr/bin/pbcopy").stdin(std::process::Stdio::piped()).spawn() {
        let _ = c.stdin.take().map(|mut i| i.write_all(text.as_bytes()));
        let _ = c.wait();
    }
}

/// The clipboard's text, handed to `done` off the main thread.
pub(super) fn paste(done: impl FnOnce(String) + Send + 'static) {
    std::thread::spawn(move || {
        if let Ok(out) = std::process::Command::new("/usr/bin/pbpaste").output() {
            done(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    });
}

/// Open a compose file…: AppKit's own open panel, on the main thread, for
/// .yaml and .yml files (an open panel can't offer file names, only kinds).
/// `done` gets the path, or None when cancelled.
pub(super) fn pick_compose_file(title: &str, _filters: &[String; 2], done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let title = title.to_owned();
    DispatchQueue::main().exec_async(move || {
        // SAFETY: on the main thread (main queue); NSOpenPanel's documented
        // messages, with the argument types AppKit declares.
        let picked = (|| unsafe {
            let panel: Retained<AnyObject> = msg_send![objc2::class!(NSOpenPanel), openPanel];
            let _: () = msg_send![&*panel, setCanChooseFiles: true];
            let _: () = msg_send![&*panel, setCanChooseDirectories: false];
            let _: () = msg_send![&*panel, setAllowsMultipleSelection: false];
            let words = NSString::from_str(&title);
            let _: () = msg_send![&*panel, setTitle: &*words];
            let _: () = msg_send![&*panel, setMessage: &*words];
            let kinds = objc2_foundation::NSArray::from_retained_slice(&[NSString::from_str("yaml"), NSString::from_str("yml")]);
            let _: () = msg_send![&*panel, setAllowedFileTypes: &*kinds];
            let answer: isize = msg_send![&*panel, runModal];
            if answer != 1 {
                return None;
            }
            let url: Option<Retained<AnyObject>> = msg_send![&*panel, URL];
            let path: Option<Retained<NSString>> = msg_send![&*url?, path];
            Some(std::path::PathBuf::from(path?.to_string()))
        })();
        done(picked);
    });
}

/// Settings → Storage → Change…: AppKit's open panel for choosing a folder
/// (with New Folder enabled). `done` gets the path, or None when cancelled.
pub(super) fn pick_folder(title: &str, done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let title = title.to_owned();
    DispatchQueue::main().exec_async(move || {
        // SAFETY: on the main thread (main queue); NSOpenPanel's documented
        // messages, with the argument types AppKit declares.
        let picked = (|| unsafe {
            let panel: Retained<AnyObject> = msg_send![objc2::class!(NSOpenPanel), openPanel];
            let _: () = msg_send![&*panel, setCanChooseFiles: false];
            let _: () = msg_send![&*panel, setCanChooseDirectories: true];
            let _: () = msg_send![&*panel, setCanCreateDirectories: true];
            let _: () = msg_send![&*panel, setAllowsMultipleSelection: false];
            let words = NSString::from_str(&title);
            let _: () = msg_send![&*panel, setTitle: &*words];
            let _: () = msg_send![&*panel, setMessage: &*words];
            let answer: isize = msg_send![&*panel, runModal];
            if answer != 1 {
                return None;
            }
            let url: Option<Retained<AnyObject>> = msg_send![&*panel, URL];
            let path: Option<Retained<NSString>> = msg_send![&*url?, path];
            Some(std::path::PathBuf::from(path?.to_string()))
        })();
        done(picked);
    });
}

/// The installed font families, sorted; `mono` keeps the fixed-pitch ones.
pub(super) fn font_families(mono: bool) -> Vec<String> {
    use objc2_core_foundation::{CFArray, CFDictionary, CFNumber, CFString, CFType};
    use objc2_core_text::{CTFontCollection, CTFontDescriptor, CTFontSymbolicTraits, kCTFontFamilyNameAttribute, kCTFontSymbolicTrait, kCTFontTraitsAttribute};
    // Descriptors, not fonts: opening each fixed-pitch font to ask its family
    // took seconds on first use.
    // SAFETY: CoreText font queries are thread-safe, and every value passed
    // is the type its key takes.
    let descriptors = unsafe {
        let all = if mono {
            let traits = CFDictionary::<CFString, CFType>::from_slices(&[kCTFontSymbolicTrait], &[&CFNumber::new_i32(CTFontSymbolicTraits::TraitMonoSpace.0 as i32)]);
            let attrs = CFDictionary::<CFString, CFType>::from_slices(&[kCTFontTraitsAttribute], &[&traits]);
            let query = CTFontDescriptor::with_attributes(attrs.as_opaque());
            CTFontCollection::with_font_descriptors(Some(CFArray::from_objects(&[&*query]).as_opaque()), None)
        } else {
            CTFontCollection::from_available_fonts(None)
        };
        all.matching_font_descriptors()
    };
    let Some(descriptors) = descriptors else { return Vec::new() };
    // SAFETY: the collection's matches are font descriptors.
    let descriptors = unsafe { descriptors.cast_unchecked::<CTFontDescriptor>() };
    let mut names: Vec<String> = descriptors
        .iter()
        // SAFETY: the family name attribute is a CFString.
        .filter_map(|d| unsafe { d.attribute(kCTFontFamilyNameAttribute) })
        .filter_map(|n| n.downcast::<CFString>().ok().map(|n| n.to_string()))
        .collect();
    // Hidden system faces start with a dot.
    names.retain(|n| !n.starts_with('.'));
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup();
    names
}

struct HandlerIvars {
    tx: Sender<Cmd>,
    autostart: bool,
    view: RefCell<Option<String>>,
}

define_class!(
    // SAFETY: WKWebView is a main-thread AppKit view safe to subclass without Drop.
    #[unsafe(super(WKWebView, NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KiriWebView"]
    struct WebView;

    unsafe impl NSObjectProtocol for WebView {}

    impl WebView {
        /// Kiri renders its own app editing menu (`#app-ctx` in `index.html`).
        /// Clearing any AppKit `NSMenu` items WebKit builds guarantees Safari /
        /// browser items (`Search with Google`, `Look Up`, `Translate`,
        /// `Copy Link with Highlight`, `Share…`, `Speech`, `Services`) never
        /// appear on macOS right-click or Ctrl-click.
        #[unsafe(method(willOpenMenu:withEvent:))]
        fn will_open_menu(&self, menu: &NSMenu, event: &NSEvent) {
            menu.removeAllItems();
            // SAFETY: forwarding `willOpenMenu:withEvent:` to `WKWebView` with valid args.
            let _: () = unsafe { msg_send![super(self), willOpenMenu: menu, withEvent: event] };
        }
    }
);

impl WebView {
    fn new(mtm: MainThreadMarker, frame: NSRect, config: &WKWebViewConfiguration) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(());
        // SAFETY: `WKWebView`'s designated initializer on a freshly allocated subclass instance.
        unsafe { msg_send![super(this), initWithFrame: frame, configuration: config] }
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KiriMessageHandler"]
    #[ivars = HandlerIvars]
    struct MessageHandler;

    unsafe impl NSObjectProtocol for MessageHandler {}

    unsafe impl WKScriptMessageHandler for MessageHandler {
        #[unsafe(method(userContentController:didReceiveScriptMessage:))]
        fn did_receive(&self, _controller: &WKUserContentController, message: &WKScriptMessage) {
            // SAFETY: reading the body of a message WebKit just delivered.
            let body = unsafe { message.body() };
            let Ok(text) = body.downcast::<NSString>() else { return };
            let ivars = self.ivars();
            let text = text.to_string();
            // A page made again has loaded: what was sent meanwhile goes in now.
            let initial_view = if serde_json::from_str::<serde_json::Value>(&text).is_ok_and(|m| m["cmd"] == "ready") {
                for js in QUEUED.with(|q| q.borrow_mut().take()).unwrap_or_default() {
                    eval(js);
                }
                ivars.view.borrow_mut().take()
            } else {
                None
            };
            super::handle(&text, &ivars.tx, ivars.autostart, initial_view.as_deref());
        }
    }
);

impl MessageHandler {
    fn new(mtm: MainThreadMarker, tx: Sender<Cmd>, autostart: bool, view: Option<String>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(HandlerIvars { tx, autostart, view: RefCell::new(view) });
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

struct AppIvars {
    tx: Sender<Cmd>,
    engine: RefCell<Option<JoinHandle<()>>>,
    /// The containers the menu bar menu lists, by item tag.
    shown: RefCell<Vec<(String, Option<String>)>>,
    /// The Compose actions the menu lists, by item tag: project, action.
    compose: RefCell<Vec<(String, String)>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KiriAppDelegate"]
    #[ivars = AppIvars]
    struct AppDelegate;

    unsafe impl NSObjectProtocol for AppDelegate {}

    unsafe impl NSApplicationDelegate for AppDelegate {
        /// Closing the window leaves Kiri in the menu bar only, as the tray
        /// does on Windows: the Dock icon goes until the window opens again.
        #[unsafe(method(applicationShouldTerminateAfterLastWindowClosed:))]
        fn should_terminate_after_last_window(&self, app: &NSApplication) -> bool {
            app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
            false
        }

        /// Clicking the Dock icon brings the window back.
        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn should_handle_reopen(&self, _app: &NSApplication, _visible: bool) -> bool {
            show_window(self.mtm());
            true
        }

        #[unsafe(method(applicationWillTerminate:))]
        fn will_terminate(&self, _note: &NSNotification) {
            // The daemon keeps running (and sleeps when idle); only the
            // engine thread stops.
            let _ = self.ivars().tx.send(Cmd::Quit);
            if let Some(engine) = self.ivars().engine.borrow_mut().take() {
                let _ = engine.join();
            }
            // Later: a downloaded update goes in as the window quits, and
            // the engine moves to it now, not at the next login.
            if !super::update_in_flight() && crate::update::staged().is_some() {
                match crate::update::install_staged() {
                    Ok(version) => {
                        if !super::stop_on_quit()
                            && let Err(e) = crate::update::restart_engine(&version)
                        {
                            diag::error!("the engine did not restart on the update", version = version, error = e);
                        }
                    }
                    Err(e) => diag::error!("the update did not install", error = e),
                }
            }
        }
    }

    unsafe impl NSMenuDelegate for AppDelegate {
        /// The menu bar menu, rebuilt each time it opens.
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, menu: &NSMenu) {
            self.fill_menu(menu);
        }
    }

    impl AppDelegate {
        /// The window resized, left full screen or changed focus: AppKit put
        /// the traffic lights back, so they go into the strip again.
        #[unsafe(method(windowLaidOut:))]
        fn window_laid_out(&self, _note: &NSNotification) {
            WINDOW.with(|w| {
                if let Some(w) = w.borrow().as_ref() {
                    place_lights(w);
                }
            });
        }

        /// The window is closing (its button, ⌘W or Close Window).
        #[unsafe(method(windowWillClose:))]
        fn window_will_close(&self, _note: &NSNotification) {
            super::window_closed();
            release_page();
        }

        #[unsafe(method(openWindow:))]
        fn open_window(&self, _sender: Option<&AnyObject>) {
            show_window(self.mtm());
        }

        /// Settings… (⌘,), in the app menu and the menu bar icon's menu.
        #[unsafe(method(openSettings:))]
        fn open_settings(&self, _sender: Option<&AnyObject>) {
            show_window(self.mtm());
            emit(r#"{"type":"view","view":"settings"}"#.to_owned());
        }

        /// Kiri → Check for Updates…: asks now, and shows the card again
        /// even for a version that was skipped or snoozed.
        #[unsafe(method(checkForUpdates:))]
        fn check_for_updates(&self, _sender: Option<&AnyObject>) {
            show_window(self.mtm());
            std::thread::spawn(|| update_check(true));
        }

        /// ⌘W: the page closes the terminal's pane when it has the focus,
        /// and otherwise asks for the window to close (`close_window`).
        #[unsafe(method(closeKey:))]
        fn close_key(&self, _sender: Option<&AnyObject>) {
            emit(r#"{"type":"closekey"}"#.to_owned());
        }

        #[unsafe(method(textBigger:))]
        fn text_bigger(&self, _sender: Option<&AnyObject>) {
            emit(r#"{"type":"textsize","step":1}"#.to_owned());
        }

        #[unsafe(method(textSmaller:))]
        fn text_smaller(&self, _sender: Option<&AnyObject>) {
            emit(r#"{"type":"textsize","step":-1}"#.to_owned());
        }

        #[unsafe(method(textActualSize:))]
        fn text_actual_size(&self, _sender: Option<&AnyObject>) {
            emit(r#"{"type":"textsize","step":0}"#.to_owned());
        }

        #[unsafe(method(toggleVm:))]
        fn toggle_vm(&self, _sender: Option<&AnyObject>) {
            // Asleep is on (the next docker command wakes it): its switch is Stop, as in the window.
            let running = matches!(menu_state().vm, "Running" | "Asleep");
            let _ = self.ivars().tx.send(if running { Cmd::Stop } else { Cmd::Start });
        }

        /// A running container: its local address in the browser, or its
        /// page in the window when it has no web port.
        #[unsafe(method(openContainer:))]
        fn open_container(&self, sender: Option<&AnyObject>) {
            // SAFETY: the sender is the NSMenuItem the action came from.
            let tag: isize = sender.map_or(-1, |s| unsafe { msg_send![s, tag] });
            let Some((id, url)) = usize::try_from(tag).ok().and_then(|i| self.ivars().shown.borrow().get(i).cloned()) else { return };
            match url {
                Some(url) => {
                    let _ = std::process::Command::new("/usr/bin/open").arg(url).spawn();
                }
                None => {
                    show_window(self.mtm());
                    let mut ev = String::from(r#"{"type":"detail","id":"#);
                    json_str(&mut ev, &id);
                    ev.push('}');
                    emit(ev);
                }
            }
        }

        /// Start all, Stop all or Restart all of a Compose project.
        #[unsafe(method(composeAction:))]
        fn compose_action(&self, sender: Option<&AnyObject>) {
            // SAFETY: the sender is the NSMenuItem the action came from.
            let tag: isize = sender.map_or(-1, |s| unsafe { msg_send![s, tag] });
            let Some((name, action)) = usize::try_from(tag).ok().and_then(|i| self.ivars().compose.borrow().get(i).cloned()) else { return };
            let _ = self.ivars().tx.send(Cmd::Compose { action, name });
        }
    }
);

impl AppDelegate {
    fn fill_menu(&self, menu: &NSMenu) {
        let mtm = self.mtm();
        menu.removeAllItems();
        let state = menu_state();
        // An item for this delegate; a shortcut key is only for the menu's
        // own items, never a project's.
        let make = |title: &str,
                    action: Option<objc2::runtime::Sel>,
                    key: &str,
                    tag: isize|
         -> Retained<NSMenuItem> {
            // SAFETY: standard menu item construction on the main thread; the
            // target is this delegate, which lives for the app's life.
            unsafe {
                let item = NSMenuItem::initWithTitle_action_keyEquivalent(NSMenuItem::alloc(mtm), &NSString::from_str(title), action, &NSString::from_str(key));
                if action.is_some() {
                    item.setTarget(Some(self));
                }
                item.setTag(tag);
                item
            }
        };
        let add = |title: &str, action: Option<objc2::runtime::Sel>, key: &str, tag: isize| {
            let item = make(title, action, key, tag);
            if action.is_none() {
                item.setEnabled(false);
            }
            menu.addItem(&item);
        };
        let l = super::lang::resolve(prefs()["lang"].as_str());
        let tr = |en: &str| super::lang::tr(l, en);
        add(&tr("Linux VM: {state}").replace("{state}", &tr(state.vm)), None, "", 0);
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        let mut shown = self.ivars().shown.borrow_mut();
        shown.clear();
        let mut compose = self.ivars().compose.borrow_mut();
        compose.clear();
        if state.running.is_empty() && state.projects.is_empty() {
            add(&tr("No containers running"), None, "", 0);
        }
        // A Compose project is one workspace: Start all, Stop all and
        // Restart all act on the whole of it, and its services are listed
        // inside, as OrbStack's are.
        for project in state.projects.iter().take(12) {
            let sub = NSMenu::new(mtm);
            let title = if project.running == 0 {
                format!("{} · {}", project.name, tr("Stopped"))
            } else {
                project.name.clone()
            };
            let mut action = |label: &str, enabled: bool, what: &str| {
                let tag = compose.len() as isize;
                compose.push((project.name.clone(), what.to_owned()));
                let item = make(label, enabled.then_some(sel!(composeAction:)), "", tag);
                if !enabled {
                    item.setEnabled(false);
                }
                sub.addItem(&item);
            };
            action(
                &tr("Start all"),
                project.running < project.services.len(),
                "start",
            );
            action(&tr("Stop all"), project.running > 0, "stop");
            action(&tr("Restart all"), project.running > 0, "restart");
            if !project.services.is_empty() {
                sub.addItem(&NSMenuItem::separatorItem(mtm));
            }
            for svc in project.services.iter().take(12) {
                let title = match &svc.url {
                    Some(u) => format!("{}  ·  {}", svc.name, u.trim_start_matches("http://")),
                    None if svc.running => svc.name.clone(),
                    None => format!("{} · {}", svc.name, tr("Stopped")),
                };
                if svc.running {
                    let tag = shown.len() as isize;
                    shown.push((svc.id.clone(), svc.url.clone()));
                    sub.addItem(&make(&title, Some(sel!(openContainer:)), "", tag));
                } else {
                    let item = make(&title, None, "", 0);
                    item.setEnabled(false);
                    sub.addItem(&item);
                }
            }
            if project.services.len() > 12 {
                sub.addItem(&make(
                    &tr("and {n} more…").replace("{n}", &(project.services.len() - 12).to_string()),
                    Some(sel!(openWindow:)),
                    "",
                    0,
                ));
            }
            let parent = make(&title, None, "", 0);
            parent.setSubmenu(Some(&sub));
            menu.addItem(&parent);
        }
        if state.projects.len() > 12 {
            add(
                &tr("and {n} more…").replace("{n}", &(state.projects.len() - 12).to_string()),
                Some(sel!(openWindow:)),
                "",
                0,
            );
        }
        for (id, name, url) in state.running.iter().take(12) {
            let title = match url {
                Some(u) => format!("{name}  ·  {}", u.trim_start_matches("http://")),
                None => name.clone(),
            };
            let tag = shown.len() as isize;
            add(&title, Some(sel!(openContainer:)), "", tag);
            shown.push((id.clone(), url.clone()));
        }
        if state.running.len() > 12 {
            add(&tr("and {n} more…").replace("{n}", &(state.running.len() - 12).to_string()), Some(sel!(openWindow:)), "", 0);
        }
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        add(&tr("Open Kiri"), Some(sel!(openWindow:)), "o", 0);
        add(&tr("Settings…"), Some(sel!(openSettings:)), ",", 0);
        add(&if matches!(state.vm, "Running" | "Asleep") { tr("Stop Linux VM") } else { tr("Start Linux VM") }, Some(sel!(toggleVm:)), "", 0);
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        // SAFETY: standard menu item construction; terminate: goes to the app.
        let quit = unsafe { NSMenuItem::initWithTitle_action_keyEquivalent(NSMenuItem::alloc(mtm), &NSString::from_str(&tr("Quit Kiri")), Some(sel!(terminate:)), &NSString::from_str("q")) };
        menu.addItem(&quit);
    }
}

impl AppDelegate {
    fn new(mtm: MainThreadMarker, tx: Sender<Cmd>, engine: JoinHandle<()>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(AppIvars {
            tx,
            engine: RefCell::new(Some(engine)),
            shown: RefCell::new(Vec::new()),
            compose: RefCell::new(Vec::new()),
        });
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and this type has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "KiriNavigationPolicy"]
    struct NavigationPolicy;

    unsafe impl NSObjectProtocol for NavigationPolicy {}

    unsafe impl WKNavigationDelegate for NavigationPolicy {
        #[unsafe(method(webView:decidePolicyForNavigationAction:decisionHandler:))]
        fn decide(&self, _webview: &WKWebView, action: &WKNavigationAction, decision: &block2::DynBlock<dyn Fn(WKNavigationActionPolicy)>) {
            // SAFETY: reading the action WebKit just handed us, on the main thread.
            let (main_frame, url) = unsafe {
                let main_frame = action.targetFrame().is_some_and(|f| f.isMainFrame());
                let url = action.request().URL().and_then(|u| u.absoluteString()).map(|s| s.to_string()).unwrap_or_default();
                (main_frame, url)
            };
            let allow = super::may_navigate(HOST_LOAD.with(|h| h.replace(false)), main_frame, &url);
            decision.call((if allow { WKNavigationActionPolicy::Allow } else { WKNavigationActionPolicy::Cancel },));
        }

        #[unsafe(method(webViewWebContentProcessDidTerminate:))]
        fn web_content_process_did_terminate(&self, webview: &WKWebView) {
            recover_terminated_webview(webview);
        }
    }
);

impl NavigationPolicy {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(());
        // SAFETY: NSObject's init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

#[cfg(test)]
mod tests {
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2_app_kit::{NSEvent, NSEventModifierFlags, NSEventType};
    use objc2_foundation::NSPoint;

    use super::{PRESS, press_for_drag, record_press};

    fn mouse_event(kind: NSEventType, window_number: isize, event_number: isize) -> Retained<NSEvent> {
        // SAFETY: AppKit event constructor with valid value arguments and a nil graphics context.
        let event: Option<Retained<NSEvent>> = unsafe {
            msg_send![
                objc2::class!(NSEvent),
                mouseEventWithType: kind,
                location: NSPoint::new(24.0, 12.0),
                modifierFlags: NSEventModifierFlags::empty(),
                timestamp: 1.0f64,
                windowNumber: window_number,
                context: Option::<&objc2::runtime::AnyObject>::None,
                eventNumber: event_number,
                clickCount: 1isize,
                pressure: 1.0f32,
            ]
        };
        event.expect("mouse event")
    }

    #[test]
    fn drag_uses_the_kept_press_across_autorelease_pools_until_release() {
        PRESS.with(|p| *p.borrow_mut() = None);

        // A mouse-down captured in an earlier run-loop turn survives the pool
        // drain and is chosen even after the current event has moved on.
        autoreleasepool(|_| {
            let down = mouse_event(NSEventType::LeftMouseDown, 7, 101);
            record_press(&down);
        });
        let dragged = mouse_event(NSEventType::LeftMouseDragged, 7, 102);
        let picked = press_for_drag(7, 1, || Some(dragged)).expect("kept press");
        assert_eq!((picked.r#type(), picked.windowNumber(), picked.eventNumber()), (NSEventType::LeftMouseDown, 7, 101));

        // Another window never takes this window's press, nor lends its own.
        assert!(press_for_drag(8, 1, || None).is_none());
        let other = mouse_event(NSEventType::LeftMouseDown, 8, 103);
        record_press(&other);
        assert!(press_for_drag(7, 1, || Some(other)).is_none());

        // Once the button is up, a late drag message starts nothing and clears the press.
        let down = mouse_event(NSEventType::LeftMouseDown, 7, 104);
        record_press(&down);
        assert!(press_for_drag(7, 0, || None).is_none());
        assert!(PRESS.with(|p| p.borrow().is_none()));

        // A mouse-up also clears the kept press, and without one a live mouse-down fallback works.
        record_press(&down);
        let up = mouse_event(NSEventType::LeftMouseUp, 7, 105);
        record_press(&up);
        assert!(PRESS.with(|p| p.borrow().is_none()));
        assert!(press_for_drag(7, 1, || None).is_none());
        let fallback = press_for_drag(7, 1, || Some(down)).expect("current mouse-down fallback");
        assert_eq!(fallback.eventNumber(), 104);
    }

    #[test]
    fn navigation_policy_registers_web_content_termination_delegate_method() {
        use objc2::{ClassType, sel};
        let cls = super::NavigationPolicy::class();
        assert!(cls.responds_to(sel!(webView:decidePolicyForNavigationAction:decisionHandler:)));
        assert!(cls.responds_to(sel!(webViewWebContentProcessDidTerminate:)));
    }
}
