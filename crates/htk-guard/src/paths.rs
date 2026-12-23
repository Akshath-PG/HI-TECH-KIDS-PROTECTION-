//! Checking the paths that programs send.

use htk_client::SUBFOLDERS;
use std::path::PathBuf;

/// Turn `WordCraft/Essay.docx.htk` into a safe relative path. It must name a `.htk`
/// file inside one of the program folders, with only ordinary Windows names.
pub fn saved_file(path: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = path.split(['/', '\\']).collect();
    let (first, rest) = parts.split_first()?;
    let first = SUBFOLDERS.iter().find(|s| s.eq_ignore_ascii_case(first))?;
    let name = rest.last()?;
    let inner = name.len().checked_sub(4).filter(|n| name.is_char_boundary(*n))?;
    if inner == 0 || !name[inner..].eq_ignore_ascii_case(".htk") {
        return None;
    }
    rest.iter().all(|p| is_plain_name(p)).then(|| {
        let mut out = PathBuf::from(first);
        out.extend(rest);
        out
    })
}

fn is_plain_name(p: &str) -> bool {
    let stem = p.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let numbered = |s: &str| {
        let mut c = s.chars();
        matches!((c.next(), c.next()), (Some('0'..='9' | '¹' | '²' | '³'), None))
    };
    let device = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&&*stem)
        || ["COM", "LPT"].iter().any(|d| stem.strip_prefix(d).is_some_and(numbered));
    !p.is_empty()
        && p.len() <= 200
        && !p.ends_with(['.', ' '])
        && !p.contains(|c: char| c.is_control() || "<>:\"|?*/\\".contains(c))
        && !device
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_paths_inside_a_program_folder() {
        for good in ["WordCraft/Essay.docx.htk", "python\\Class 6\\a.py.HTK", "HTML/தமிழ்.html.htk"]
        {
            assert!(saved_file(good).is_some(), "{good}");
        }
        assert!(saved_file("wordcraft/a.htk").unwrap().starts_with("WordCraft"));
        for bad in [
            "",
            "a.htk",
            "WordCraft",
            "WordCraft/",
            "WordCraft/a.docx",
            "WordCraft/.htk",
            "WordCraft/../a.htk",
            "WordCraft/../../.htk/state.htk",
            "../WordCraft/a.htk",
            "C:/WordCraft/a.htk",
            "/WordCraft/a.htk",
            "WordCraft//a.htk",
            "WordCraft/a.docx:x.htk",
            "WordCraft/NUL.htk",
            "WordCraft/com1.txt.htk",
            "WordCraft/x /a.htk",
            "WordCraft/a\n.htk",
            "Desktop/a.htk",
        ] {
            assert!(saved_file(bad).is_none(), "{bad:?}");
        }
    }
}
