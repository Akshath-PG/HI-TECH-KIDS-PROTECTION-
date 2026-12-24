//! The tray icon, drawn in code: a white H on a round badge.

pub const SIZE: u32 = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Normal,
    /// An orange dot: a teacher should look.
    Notice,
    /// Grey: Guard is not answering.
    Offline,
}

/// Straight RGBA pixels, row by row.
pub fn draw(look: Look) -> Vec<u8> {
    let badge = if look == Look::Offline { [120, 120, 120] } else { [28, 88, 168] };
    let inside = |x: f32, y: f32, cx: f32, cy: f32, r: f32| (x - cx).hypot(y - cy) <= r;
    let color = |x: f32, y: f32| -> Option<[u8; 3]> {
        if look == Look::Notice {
            if inside(x, y, 24.5, 24.5, 6.0) {
                return Some([240, 120, 20]);
            }
            if inside(x, y, 24.5, 24.5, 7.5) {
                return None;
            }
        }
        let bar =
            (9.0..23.0).contains(&y) && ((10.0..13.0).contains(&x) || (19.0..22.0).contains(&x));
        let cross = (10.0..22.0).contains(&x) && (14.5..17.5).contains(&y);
        if bar || cross {
            Some([255; 3])
        } else {
            inside(x, y, 16.0, 16.0, 15.5).then_some(badge)
        }
    };
    let mut out = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            // Sixteen samples per pixel give smooth edges.
            let (mut sum, mut n) = ([0u32; 3], 0u32);
            for s in 0..16 {
                let (dx, dy) = ((s % 4) as f32, (s / 4) as f32);
                let at = |v: u32, d: f32| v as f32 + (d + 0.5) / 4.0;
                if let Some(c) = color(at(x, dx), at(y, dy)) {
                    n += 1;
                    sum.iter_mut().zip(c).for_each(|(s, c)| *s += u32::from(c));
                }
            }
            out.extend(sum.map(|s| s.checked_div(n).unwrap_or(0) as u8));
            out.push((n * 255 / 16) as u8);
        }
    }
    out
}
