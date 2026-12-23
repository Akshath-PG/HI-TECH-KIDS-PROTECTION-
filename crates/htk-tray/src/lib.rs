//! The window behind the tray icon: what students see when files do not open, and
//! what teachers need to renew. [`Screen`] has no Windows parts, so it can be tested.

pub mod icon;

use egui::{Color32, Frame, RichText, Stroke, TextEdit, Ui};
use htk_client::{Failure, State, Status, TeacherInfo};
use serde_json::Value;

/// How the screen reaches Guard and the user's files.
pub trait Backend {
    fn status(&mut self) -> Result<Status, Failure>;
    fn teacher(&mut self, pin: &str) -> Result<TeacherInfo, Failure>;
    fn redeem(&mut self, code: &str, new_pin: Option<&str>) -> Result<Value, Failure>;
    /// Ask for a file and import it. `None` when the user cancels.
    fn import(&mut self) -> Option<Result<(), Failure>>;
}

const REFRESH: f64 = 5.0;
/// Teacher details disappear by themselves, in case the teacher walks away.
const SHOW_DETAILS: f64 = 60.0;

const BLUE: Color32 = Color32::from_rgb(28, 88, 168);
const GREEN: Color32 = Color32::from_rgb(24, 112, 62);
const RED: Color32 = Color32::from_rgb(170, 38, 38);

pub struct Screen<B> {
    backend: B,
    status: Result<Status, Failure>,
    next_refresh: f64,
    pin: String,
    details: Option<(TeacherInfo, f64)>,
    code: String,
    /// The new PIN, typed twice, once Guard has asked for it.
    new_pin: Option<[String; 2]>,
    teacher_note: Option<Failure>,
    renew_note: Option<Result<String, String>>,
}

impl<B: Backend> Screen<B> {
    pub fn new(mut backend: B) -> Self {
        let status = backend.status();
        Screen {
            backend,
            status,
            next_refresh: REFRESH,
            pin: String::new(),
            details: None,
            code: String::new(),
            new_pin: None,
            teacher_note: None,
            renew_note: None,
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        let now = ui.input(|i| i.time);
        if now >= self.next_refresh {
            self.refresh(now);
        }
        ui.request_repaint_after(std::time::Duration::from_secs_f64(REFRESH));
        if self.details.as_ref().is_some_and(|(_, until)| now >= *until) {
            self.details = None;
        }
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.spacing_mut().button_padding = egui::vec2(12.0, 6.0);
        ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_gray(150));
        self.show_state(ui);
        ui.add_space(8.0);
        ui.label(RichText::new("Renew or fix this computer").size(17.0).strong());
        self.show_renew(ui, now);
        ui.add_space(8.0);
        ui.label(RichText::new("Teachers").size(17.0).strong());
        self.show_teacher(ui, now);
    }

    fn refresh(&mut self, now: f64) {
        self.status = self.backend.status();
        self.next_refresh = now + REFRESH;
    }

    fn show_state(&self, ui: &mut Ui) {
        let (color, title, text) = match &self.status {
            Err(f) => (RED, "Not ready", f.message.clone()),
            Ok(s) => match s.state {
                State::Active => (GREEN, "Ready", "You can open and save your files.".into()),
                State::Grace => (
                    RED,
                    "Licence expired",
                    "Files still open for a few days. Please tell your teacher.".into(),
                ),
                _ => (RED, "Files are locked", s.message.clone().unwrap_or_default()),
            },
        };
        Frame::new().fill(color).corner_radius(8).inner_margin(16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).size(24.0).strong().color(Color32::WHITE));
            ui.label(RichText::new(text).size(16.0).color(Color32::WHITE));
            if self.status.as_ref().is_ok_and(|s| !s.state.is_open()) {
                let safe = "Your saved work is safe and will open again.";
                ui.label(RichText::new(safe).size(14.0).color(Color32::WHITE));
            }
        });
    }

    fn show_renew(&mut self, ui: &mut Ui, now: f64) {
        let label = ui.label("Code from HiTech Kids");
        let mut use_code = false;
        ui.horizontal(|ui| {
            let field = TextEdit::singleline(&mut self.code).desired_width(300.0).char_limit(60);
            let r = ui.add(field).labelled_by(label.id);
            if r.changed() {
                self.new_pin = None;
            }
            use_code = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            use_code |= ui
                .add_enabled(!self.code.trim().is_empty(), egui::Button::new("Use code"))
                .clicked();
        });
        if let Some(pins) = &mut self.new_pin {
            for (text, pin) in
                ["New teacher PIN (4 to 8 digits)", "The same PIN again"].into_iter().zip(pins)
            {
                ui.horizontal(|ui| {
                    let label = ui.label(text);
                    pin_field(ui, pin).labelled_by(label.id);
                });
            }
        }
        if use_code && !self.code.trim().is_empty() {
            self.redeem(now);
        }
        if ui.button("Import a licence or renewal file…").clicked() {
            if let Some(r) = self.backend.import() {
                self.renew_note = Some(match r {
                    Ok(()) => Ok("The file was imported.".into()),
                    Err(f) => Err(f.message),
                });
                self.refresh(now);
            }
        }
        match &self.renew_note {
            Some(Ok(t)) => drop(ui.colored_label(GREEN, t)),
            Some(Err(t)) => drop(ui.colored_label(RED, t)),
            None => {}
        }
    }

    fn redeem(&mut self, now: f64) {
        let new_pin = match &self.new_pin {
            Some([a, b]) if a != b => {
                self.renew_note = Some(Err("The two PINs are different.".into()));
                return;
            }
            Some([a, _]) => Some(a.clone()),
            None => None,
        };
        self.renew_note = Some(match self.backend.redeem(&self.code, new_pin.as_deref()) {
            Ok(done) => {
                self.code.clear();
                self.new_pin = None;
                Ok(match done["action"].as_str() {
                    // No date: students may be watching.
                    Some("renewed") => "The licence was renewed.".into(),
                    Some("clock_unlocked") => "The computer is unlocked.".into(),
                    Some("usb_unlocked") => format!(
                        "Pen drives work for {} minutes. Plug the pen drive in now.",
                        done["minutes"]
                    ),
                    Some("pin_reset") => "The teacher PIN was changed.".into(),
                    _ => "The code worked.".into(),
                })
            }
            Err(f) if f.code == "HTK_E_PIN_NEEDED" => {
                self.new_pin = Some(Default::default());
                Ok("Choose a new teacher PIN, then press Use code again.".into())
            }
            Err(f) => Err(f.message),
        });
        self.refresh(now);
    }

    fn show_teacher(&mut self, ui: &mut Ui, now: f64) {
        if let Some((info, _)) = &self.details {
            details(ui, info);
            if ui.button("Hide").clicked() {
                self.details = None;
            }
            return;
        }
        if self.status.as_ref().is_ok_and(|s| !s.pin_set) {
            ui.label("No teacher PIN has been set on this computer.");
            return;
        }
        let mut show = false;
        ui.horizontal(|ui| {
            let label = ui.label("Teacher PIN");
            let r = pin_field(ui, &mut self.pin).labelled_by(label.id);
            show = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            show |= ui
                .add_enabled(!self.pin.is_empty(), egui::Button::new("Show licence details"))
                .clicked();
        });
        if show && !self.pin.is_empty() {
            match self.backend.teacher(&self.pin) {
                Ok(info) => {
                    self.details = Some((info, now + SHOW_DETAILS));
                    self.teacher_note = None;
                }
                Err(f) => self.teacher_note = Some(f),
            }
            self.pin.clear();
        }
        if let Some(f) = &self.teacher_note {
            ui.colored_label(RED, &f.message);
        }
    }
}

fn pin_field(ui: &mut Ui, pin: &mut String) -> egui::Response {
    ui.add(TextEdit::singleline(pin).password(true).desired_width(90.0).char_limit(8))
}

fn details(ui: &mut Ui, i: &TeacherInfo) {
    let days = i.days_left.unwrap_or_default();
    let (color, summary) = match i.state {
        State::Active if days <= 30 => {
            (RED, format!("Renewal is due in {days} day(s). Please contact HiTech Kids."))
        }
        State::Active => (GREEN, format!("The licence has {days} days left.")),
        State::Grace => {
            (RED, format!("The licence has ended. Files lock in {days} day(s). Please renew now."))
        }
        State::Expired => (RED, "The licence has ended. Please renew.".into()),
        State::Clock => {
            (RED, "Correct the date and time of this computer. Files then open again.".into())
        }
        State::WrongPc => (RED, "The licence is not for this computer.".into()),
        State::Unlicensed => (RED, "No licence has been imported yet.".into()),
    };
    ui.colored_label(color, summary);
    let or_dash = |s: &Option<String>| s.clone().unwrap_or_else(|| "–".into());
    let mut rows = vec![
        ("School", format!("{} ({})", or_dash(&i.school_name), i.school_id)),
        ("Computer", i.pc_id.clone()),
        ("Licence ends", or_dash(&i.valid_until)),
        ("Pen drives", if i.usb_blocked { "Blocked" } else { "Open" }.into()),
    ];
    if i.hardware_changed {
        rows.push(("Hardware", "Changed since the licence was made; tell HiTech Kids".into()));
    }
    egui::Grid::new("details").num_columns(2).spacing([20.0, 6.0]).show(ui, |ui| {
        for (name, value) in rows {
            ui.label(RichText::new(name).color(BLUE));
            ui.label(value);
            ui.end_row();
        }
    });
}
