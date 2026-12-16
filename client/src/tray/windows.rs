//! Windows Win32 `Shell_NotifyIconW` system tray backend.

use std::{
    cell::RefCell,
    collections::VecDeque,
    ffi::c_void,
    mem::size_of,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPV5HEADER, BI_BITFIELDS, DIB_RGB_COLORS,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Shell::{
            Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
            DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, PostMessageW, PostQuitMessage,
            RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON,
            ICONINFO, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, WM_APP, WM_CLOSE,
            WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
        },
    },
};

use super::{app_icon_argb32, copy_wide_truncated, TrayEvent, MENU_ITEMS};
use crate::MutexExt;

const WM_TRAYICON: u32 = WM_APP + 1;
const WM_NOTIFY_BALLOON: u32 = WM_APP + 2;
const TRAY_UID: u32 = 1;

pub(super) struct Shutdown {
    hwnd: Arc<AtomicUsize>,
    closing: Arc<AtomicBool>,
    pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Shutdown {
    pub(super) fn notify(&self, title: &str, body: &str) {
        if self.closing.load(Ordering::SeqCst) {
            return;
        }
        let h = self.hwnd.load(Ordering::SeqCst);
        if h == 0 {
            return;
        }
        {
            let mut q = self.pending_notify.lock_or_recover();
            if q.len() >= 16 {
                q.pop_front();
            }
            q.push_back((title.to_string(), body.to_string()));
        }
        unsafe {
            PostMessageW(h as HWND, WM_NOTIFY_BALLOON, 0, 0);
        }
    }

    pub(super) fn stop(mut self) {
        self.closing.store(true, Ordering::SeqCst);
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            unsafe {
                PostMessageW(h as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct WinState {
    on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
    available: Arc<AtomicBool>,
    pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
    taskbar_created: u32,
    nid: NOTIFYICONDATAW,
    icon_added: bool,
}

thread_local! {
    static STATE: RefCell<Option<WinState>> = const { RefCell::new(None) };
}

pub(super) fn spawn(
    accent: u32,
    available: Arc<AtomicBool>,
    on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
) -> Shutdown {
    let hwnd = Arc::new(AtomicUsize::new(0));
    let closing = Arc::new(AtomicBool::new(false));
    let pending_notify: Arc<Mutex<VecDeque<(String, String)>>> = Arc::default();
    let hwnd_t = hwnd.clone();
    let closing_t = closing.clone();
    let notify_t = pending_notify.clone();
    let handle = thread::Builder::new()
        .name("tray".into())
        .spawn(move || unsafe {
            run_win_tray(accent, available, &hwnd_t, &closing_t, notify_t, on_event);
        })
        .expect("spawning the tray thread");
    Shutdown {
        hwnd,
        closing,
        pending_notify,
        handle: Some(handle),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn create_tray_hicon() -> HICON {
    const SIZE: usize = 32;
    let argb = app_icon_argb32(SIZE);

    let mut header: BITMAPV5HEADER = std::mem::zeroed();
    header.bV5Size = size_of::<BITMAPV5HEADER>() as u32;
    header.bV5Width = SIZE as i32;
    header.bV5Height = -(SIZE as i32); // top-down DIB
    header.bV5Planes = 1;
    header.bV5BitCount = 32;
    header.bV5Compression = BI_BITFIELDS;
    header.bV5RedMask = 0x00ff_0000;
    header.bV5GreenMask = 0x0000_ff00;
    header.bV5BlueMask = 0x0000_00ff;
    header.bV5AlphaMask = 0xff00_0000;

    let hdc = GetDC(null_mut());
    let mut bits: *mut c_void = null_mut();
    let color_bmp = CreateDIBSection(
        hdc,
        &header as *const BITMAPV5HEADER as *const _,
        DIB_RGB_COLORS,
        &mut bits,
        null_mut(),
        0,
    );
    ReleaseDC(null_mut(), hdc);
    if color_bmp.is_null() || bits.is_null() {
        return null_mut();
    }

    // Write BGRA pixels into the DIB.
    let dst = std::slice::from_raw_parts_mut(bits as *mut u8, SIZE * SIZE * 4);
    for (&[a, r, g, b], out) in argb
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0.iter_mut())
    {
        *out = [b, g, r, a];
    }

    let mask_bmp = CreateBitmap(SIZE as i32, SIZE as i32, 1, 1, null());
    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    let hicon = CreateIconIndirect(&info);
    DeleteObject(color_bmp);
    if !mask_bmp.is_null() {
        DeleteObject(mask_bmp);
    }
    hicon
}

unsafe fn run_win_tray(
    _accent: u32,
    available: Arc<AtomicBool>,
    hwnd_slot: &AtomicUsize,
    closing: &AtomicBool,
    pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
    on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
) {
    let hinstance = GetModuleHandleW(null());
    let class_name = wide("AddOnMeTrayWindow");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance,
        lpszClassName: class_name.as_ptr(),
        ..std::mem::zeroed()
    };
    RegisterClassW(&wc);

    let hwnd = CreateWindowExW(
        0,
        class_name.as_ptr(),
        class_name.as_ptr(),
        0,
        0,
        0,
        0,
        0,
        null_mut(),
        null_mut(),
        hinstance,
        null(),
    );
    if hwnd.is_null() {
        return;
    }

    let hicon = create_tray_hicon();
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = hicon;
    let tip = wide("add on me");
    let len = tip.len().min(nid.szTip.len());
    nid.szTip[..len].copy_from_slice(&tip[..len]);

    let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
    // Retry briefly at login when Explorer's taskbar is still starting up, and keep the
    // hidden message loop alive regardless so `TaskbarCreated` adds the icon as soon as it starts.
    let mut icon_added = false;
    for attempt in 0..5 {
        if closing.load(Ordering::SeqCst) {
            break;
        }
        if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
            icon_added = true;
            break;
        }
        if attempt < 4 {
            thread::sleep(Duration::from_millis(500));
        }
    }

    STATE.with(|s| {
        *s.borrow_mut() = Some(WinState {
            on_event: on_event.clone(),
            available: available.clone(),
            pending_notify,
            taskbar_created,
            nid,
            icon_added,
        });
    });
    hwnd_slot.store(hwnd as usize, Ordering::SeqCst);
    if icon_added {
        available.store(true, Ordering::Relaxed);
    }

    if !closing.load(Ordering::SeqCst) {
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    hwnd_slot.store(0, Ordering::SeqCst);
    let was_added = STATE.with(|s| s.borrow().as_ref().is_some_and(|st| st.icon_added));
    if was_added {
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    if !hicon.is_null() {
        DestroyIcon(hicon);
    }
    available.store(false, Ordering::Relaxed);
    STATE.with(|s| *s.borrow_mut() = None);
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_CLOSE {
        DestroyWindow(hwnd);
        return 0;
    }
    if msg == WM_DESTROY {
        PostQuitMessage(0);
        return 0;
    }
    if msg == WM_NOTIFY_BALLOON {
        let payload = STATE.with(|s| {
            let borrow = s.borrow();
            let st = borrow.as_ref()?;
            if !st.icon_added {
                return None;
            }
            let (title, body) = st.pending_notify.lock_or_recover().pop_front()?;
            Some((st.nid, title, body))
        });
        if let Some((mut nid, title, body)) = payload {
            nid.uFlags = NIF_INFO;
            nid.dwInfoFlags = NIIF_INFO;
            copy_wide_truncated(&mut nid.szInfoTitle, &title);
            copy_wide_truncated(&mut nid.szInfo, &body);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
        return 0;
    }
    if msg == WM_TRAYICON {
        let mouse_msg = (lparam as u32) & 0xffff;
        if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK || mouse_msg == NIN_BALLOONUSERCLICK {
            STATE.with(|s| {
                if let Some(st) = s.borrow().as_ref() {
                    (st.on_event)(TrayEvent::Open);
                }
            });
            return 0;
        }
        if mouse_msg == WM_RBUTTONUP {
            let menu = CreatePopupMenu();
            if !menu.is_null() {
                for (idx, (label, _)) in MENU_ITEMS.iter().enumerate() {
                    let w = wide(label);
                    AppendMenuW(menu, MF_STRING, idx + 1, w.as_ptr());
                }
                let mut pt: POINT = std::mem::zeroed();
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                let cmd = TrackPopupMenu(
                    menu,
                    TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                    pt.x,
                    pt.y,
                    0,
                    hwnd,
                    null(),
                );
                PostMessageW(hwnd, WM_NULL, 0, 0);
                DestroyMenu(menu);
                if cmd > 0 {
                    if let Some((_, ev)) = MENU_ITEMS.get((cmd - 1) as usize) {
                        STATE.with(|s| {
                            if let Some(st) = s.borrow().as_ref() {
                                (st.on_event)(*ev);
                            }
                        });
                    }
                }
            }
            return 0;
        }
    }
    let re_add = STATE.with(|s| {
        s.borrow()
            .as_ref()
            .filter(|st| st.taskbar_created != 0 && msg == st.taskbar_created)
            .map(|st| st.nid)
    });
    if let Some(nid) = re_add {
        if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
            STATE.with(|s| {
                if let Some(st) = s.borrow_mut().as_mut() {
                    st.icon_added = true;
                    st.available.store(true, Ordering::Relaxed);
                }
            });
        }
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}
