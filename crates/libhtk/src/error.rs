use std::ffi::CStr;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, HtkError>;

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum HtkError {
    #[error("no licence is installed")]
    Licence,
    #[error("the licence has expired")]
    Expired,
    #[error("the PC clock was turned back")]
    ClockTamper,
    #[error("the PC date is wrong; correct it and try again")]
    ClockWrong,
    #[error("the licence does not cover this PC")]
    WrongPc,
    #[error("this belongs to another school or licence")]
    WrongLicence,
    #[error("something equal or newer is already installed")]
    Outdated,
    #[error("signature check failed")]
    Signature,
    #[error("this program is not covered by the licence")]
    ProgramNotAllowed,
    #[error("the program file does not match the signed manifest")]
    ProgramChanged,
    #[error("the code was typed incorrectly")]
    CodeTypo,
    #[error("the code is not valid for this licence or PC")]
    CodeInvalid,
    #[error("the code has already been used")]
    CodeUsed,
    #[error("the file is damaged or was changed")]
    Damaged,
    #[error("not a HiTech Kids file, or an unsupported version")]
    Format,
    #[error("the file belongs to another school or pack")]
    MissingKey,
    #[error("invalid input: {0}")]
    Input(String),
    #[error("read/write error: {0}")]
    Io(String),
}

impl HtkError {
    pub fn code_c(&self) -> &'static CStr {
        use HtkError::*;
        match self {
            Licence | WrongLicence | ProgramNotAllowed => c"HTK_E_LICENCE",
            Expired => c"HTK_E_EXPIRED",
            ClockTamper | ClockWrong => c"HTK_E_CLOCK",
            WrongPc => c"HTK_E_PC",
            Signature => c"HTK_E_SIGNATURE",
            Damaged | Format => c"HTK_E_INTEGRITY",
            MissingKey => c"HTK_E_KEY",
            Outdated => c"HTK_E_OUTDATED",
            ProgramChanged => c"HTK_E_PROGRAM",
            CodeTypo | CodeInvalid | CodeUsed => c"HTK_E_CODE",
            Input(_) => c"HTK_E_INPUT",
            Io(_) => c"HTK_E_IO",
        }
    }

    /// Stable identifier for logs and programs.
    pub fn code(&self) -> &'static str {
        self.code_c().to_str().expect("codes are ASCII")
    }

    /// What a student sees (specification, Appendix A).
    pub fn student_message(&self) -> &'static str {
        match self.code() {
            "HTK_E_LICENCE" => {
                "This computer needs its HiTech Kids licence. Please tell your teacher."
            }
            "HTK_E_SIGNATURE" => {
                "This computer needs its HiTech Kids licence. Please tell your teacher. (ref SIG)"
            }
            "HTK_E_EXPIRED" => "The HiTech Kids licence has ended. Please tell your teacher.",
            "HTK_E_CLOCK" => {
                "The computer's date looks wrong. Please tell your teacher. (ref CLOCK)"
            }
            "HTK_E_PC" => "This computer is not registered. Please tell your teacher.",
            "HTK_E_INTEGRITY" => "This file cannot be opened. Ask your teacher for a new copy.",
            "HTK_E_KEY" => "This file belongs to another school or class.",
            _ => "Something went wrong. Please tell your teacher.",
        }
    }
}

impl From<std::io::Error> for HtkError {
    fn from(e: std::io::Error) -> Self {
        HtkError::Io(e.to_string())
    }
}
