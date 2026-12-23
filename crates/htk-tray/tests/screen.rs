//! What students and teachers see (specification 7.4 and Appendix A).

use egui_kittest::{kittest::Queryable, Harness};
use htk_client::{Failure, State, Status, TeacherInfo};
use htk_tray::{Backend, Screen};
use serde_json::{json, Value};

struct Fake {
    state: State,
    due: bool,
}

fn fail<T>(code: &str, message: &str) -> Result<T, Failure> {
    Err(Failure { code: code.into(), message: message.into() })
}

impl Backend for Fake {
    fn status(&mut self) -> Result<Status, Failure> {
        Ok(Status {
            state: self.state,
            message: (!self.state.is_open())
                .then(|| "The HiTech Kids licence has ended. Please tell your teacher.".into()),
            teacher_notice: self.due,
            pin_set: true,
            school_name: Some("Test School".into()),
            watermark: None,
            print_policy: None,
            templates_dir: String::new(),
            saved_dir: String::new(),
        })
    }
    fn teacher(&mut self, pin: &str) -> Result<TeacherInfo, Failure> {
        if pin != "2468" {
            return fail("HTK_E_PIN", "That PIN is not right.");
        }
        Ok(TeacherInfo {
            school_id: "SCH-1".into(),
            school_name: Some("Test School".into()),
            pc_id: "PC-01".into(),
            state: self.state,
            valid_until: Some("2027-05-01".into()),
            days_left: Some(12),
            usb_blocked: true,
            hardware_changed: false,
        })
    }
    fn redeem(&mut self, code: &str, new_pin: Option<&str>) -> Result<Value, Failure> {
        match (code, new_pin) {
            ("RENEW", _) => {
                self.state = State::Active;
                Ok(json!({ "action": "renewed", "valid_until": 1 }))
            }
            ("PIN", None) => fail("HTK_E_PIN_NEEDED", ""),
            ("PIN", Some("1357")) => Ok(json!({ "action": "pin_reset" })),
            _ => fail("HTK_E_CODE", "The code is not right."),
        }
    }
    fn import(&mut self) -> Option<Result<(), Failure>> {
        self.state = State::Active;
        Some(Ok(()))
    }
}

fn open<'a>(state: State, due: bool) -> Harness<'a, Screen<Fake>> {
    let screen = Screen::new(Fake { state, due });
    Harness::builder()
        .with_size(egui::vec2(520.0, 560.0))
        .build_ui_state(|ui, s: &mut Screen<Fake>| s.ui(ui), screen)
}

fn sees(h: &Harness<Screen<Fake>>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn enter(h: &mut Harness<Screen<Fake>>, field: &str, text: &str) {
    h.get_by_label(field).focus();
    h.run_steps(2);
    h.get_by_label(field).type_text(text);
    h.run_steps(2);
}

fn click(h: &mut Harness<Screen<Fake>>, button: &str) {
    h.get_by_label(button).click();
    h.run_steps(3);
}

#[test]
fn renewal_date_needs_the_teacher_pin() {
    let mut h = open(State::Active, true);
    assert!(sees(&h, "Ready") && !sees(&h, "2027") && !sees(&h, "Renewal is due"));
    enter(&mut h, "Teacher PIN", "1111");
    click(&mut h, "Show licence details");
    assert!(sees(&h, "That PIN is not right.") && !sees(&h, "2027"));
    enter(&mut h, "Teacher PIN", "2468");
    click(&mut h, "Show licence details");
    assert!(sees(&h, "Renewal is due in 12 day(s)") && sees(&h, "2027-05-01"));
    click(&mut h, "Hide");
    assert!(!sees(&h, "2027"));
}

#[test]
fn renewal_screen_takes_a_code_or_a_file() {
    let mut h = open(State::Expired, true);
    assert!(sees(&h, "Files are locked") && sees(&h, "licence has ended"));
    enter(&mut h, "Code from HiTech Kids", "WRONG");
    click(&mut h, "Use code");
    assert!(sees(&h, "The code is not right.") && sees(&h, "Files are locked"));
    h = open(State::Expired, true);
    enter(&mut h, "Code from HiTech Kids", "RENEW");
    click(&mut h, "Use code");
    assert!(sees(&h, "The licence was renewed.") && sees(&h, "Ready"));
    h = open(State::Expired, true);
    click(&mut h, "Import a licence or renewal file…");
    assert!(sees(&h, "The file was imported.") && sees(&h, "Ready"));
}

#[test]
fn a_pin_reset_code_asks_for_the_new_pin() {
    let mut h = open(State::Active, false);
    enter(&mut h, "Code from HiTech Kids", "PIN");
    click(&mut h, "Use code");
    enter(&mut h, "New teacher PIN (4 to 8 digits)", "1357");
    enter(&mut h, "The same PIN again", "1358");
    click(&mut h, "Use code");
    assert!(sees(&h, "The two PINs are different."));
    h.get_by_label("The same PIN again").focus();
    h.key_press(egui::Key::Backspace);
    h.run_steps(2);
    enter(&mut h, "The same PIN again", "7");
    click(&mut h, "Use code");
    assert!(sees(&h, "The teacher PIN was changed."));
}
