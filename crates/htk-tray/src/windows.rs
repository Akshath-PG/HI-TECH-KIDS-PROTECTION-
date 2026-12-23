//! The tray icon is a tiny process that is always there. It starts a second process
//! for the window, which ends when the window is closed.

use eframe::egui;
use htk_client::{connect_within, Client, Failure, Request, Status, TeacherInfo, MAX_IMPORT};
use htk_tray::icon::{draw, Look, SIZE};
use htk_tray::{Backend, Screen};
use serde_json::Value;
use std::fs::File;
use std::ptr::null_mut;
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, FindWindowW, GetMessageW, MessageBoxW, SetForegroundWindow, SetTimer,
    ShowWindow, TranslateMessage, MB_ICONINFORMATION, MSG, SW_RESTORE,
};

const TITLE: &str = "HiTech Kids";
const WINDOW: &str = "--window";
const POLL_MS: u32 = 10_000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub fn main() {
    if std::env::args().any(|a| a == WINDOW) {
        window();
    } else if first("Local\\htk-tray") {
        tray();
    }
}

/// False when this user is already running one. Kept until the process ends.
fn first(name: &str) -> bool {
    // SAFETY: the name ends with NUL.
    unsafe {
        let h = CreateMutexW(null_mut(), 0, wide(name).as_ptr());
        !h.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

fn open_window() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).arg(WINDOW).spawn();
    }
}

fn icon(look: Look) -> Icon {
    Icon::from_rgba(draw(look), SIZE, SIZE).expect("the size matches")
}

fn tray() {
    let menu = Menu::with_items(&[&MenuItem::new("Open HiTech Kids", true, None)])
        .expect("a menu with one item");
    let mut look = Look::Offline;
    let build = || {
        TrayIconBuilder::new()
            .with_icon(icon(Look::Offline))
            .with_tooltip(TITLE)
            .with_menu(Box::new(menu.clone()))
            .with_menu_on_left_click(false)
            .build()
    };
    // At sign-in the taskbar may not be there yet.
    let mut tries = 0;
    let tray = loop {
        match build() {
            Ok(t) => break t,
            Err(_) if tries < 60 => {
                tries += 1;
                std::thread::sleep(Duration::from_secs(1));
            }
            Err(_) => return,
        }
    };
    let mut was_open = true;
    let mut poll = || {
        let status = connect_within(Duration::ZERO).and_then(|mut c| c.status());
        let (new, tip) = match &status {
            Err(_) => (Look::Offline, "HiTech Kids: not ready"),
            // The reason is shown only after the teacher PIN.
            Ok(s) if s.teacher_notice => (Look::Notice, "HiTech Kids: please tell your teacher"),
            Ok(_) => (Look::Normal, TITLE),
        };
        if new != look {
            look = new;
            let _ = tray.set_icon(Some(icon(look)));
            let _ = tray.set_tooltip(Some(tip));
        }
        if let Ok(s) = status {
            if was_open && !s.state.is_open() {
                open_window();
            }
            was_open = s.state.is_open();
        }
    };
    poll();
    // SAFETY: an ordinary message loop; `m` is filled in by GetMessageW.
    unsafe {
        let timer = SetTimer(null_mut(), 0, POLL_MS, None);
        let mut m: MSG = std::mem::zeroed();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            if m.hwnd.is_null() && m.wParam == timer {
                poll();
            }
            TranslateMessage(&m);
            DispatchMessageW(&m);
            let mut clicked = MenuEvent::receiver().try_iter().count() > 0;
            for e in TrayIconEvent::receiver().try_iter() {
                clicked |= matches!(
                    e,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: tray_icon::MouseButtonState::Up,
                        ..
                    }
                );
            }
            if clicked {
                open_window();
            }
        }
    }
}

struct Guard;

impl Guard {
    fn client(&self) -> Result<Client<File>, Failure> {
        connect_within(Duration::from_millis(500))
    }
}

impl Backend for Guard {
    fn status(&mut self) -> Result<Status, Failure> {
        self.client()?.status()
    }
    fn teacher(&mut self, pin: &str) -> Result<TeacherInfo, Failure> {
        self.client()?.teacher(pin)
    }
    fn redeem(&mut self, code: &str, new_pin: Option<&str>) -> Result<Value, Failure> {
        let r = Request::RedeemCode { code: code.into(), new_pin: new_pin.map(Into::into) };
        self.client()?.call(&r, &[]).map(|r| r.0)
    }
    fn import(&mut self) -> Option<Result<(), Failure>> {
        let path = rfd::FileDialog::new()
            .set_title("Import a licence or renewal file")
            .add_filter("HiTech Kids licence or renewal", &["htkl", "htkn"])
            .pick_file()?;
        let bad = |message: String| Failure { code: "HTK_E_IO".into(), message };
        let read = || match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_IMPORT as u64 => Err(bad("This file is too large.".into())),
            _ => std::fs::read(&path).map_err(|e| bad(format!("The file cannot be read. ({e})"))),
        };
        Some(read().and_then(|data| self.client()?.call(&Request::ImportLicence, &data).map(drop)))
    }
}

struct Window(Screen<Guard>);

impl eframe::App for Window {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.0.ui(ui));
        });
    }
}

fn window() {
    if !first("Local\\htk-window") {
        // SAFETY: the title ends with NUL; a missing window is handled.
        unsafe {
            let w = FindWindowW(null_mut(), wide(TITLE).as_ptr());
            if !w.is_null() {
                ShowWindow(w, SW_RESTORE);
                SetForegroundWindow(w);
            }
        }
        return;
    }
    let badge = egui::IconData { rgba: draw(Look::Normal), width: SIZE, height: SIZE };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 480.0])
            .with_min_inner_size([420.0, 320.0])
            .with_icon(badge),
        centered: true,
        ..Default::default()
    };
    let start = |cc: &eframe::CreationContext| -> Result<Box<dyn eframe::App>, _> {
        cc.egui_ctx.set_theme(egui::Theme::Light);
        Ok(Box::new(Window(Screen::new(Guard))))
    };
    if eframe::run_native(TITLE, options, Box::new(start)).is_err() {
        // No usable graphics driver: at least say what is going on.
        let text = match Guard.status() {
            Ok(s) => s.message.unwrap_or_else(|| "HiTech Kids is ready.".into()),
            Err(f) => f.message,
        };
        // SAFETY: both texts end with NUL.
        unsafe {
            MessageBoxW(null_mut(), wide(&text).as_ptr(), wide(TITLE).as_ptr(), MB_ICONINFORMATION);
        }
    }
}
