//! The Ployrix mark as pixel art, drawn by hand after the logo: the orange
//! band that wraps over and down the side of a stack of servers with their
//! lights. Each string is one row of 10 pixels; `.` is transparent,
//! every other letter a colour of [`MARK_PALETTE`]. Two rows make one
//! terminal row (half blocks), so the mark is 10 columns by 4 rows.

pub const MARK_PALETTE: [(u8, (u8, u8, u8)); 9] = [
    // The band: highlight, body, edge, shade, end.
    (b'L', (0xfd, 0xba, 0x74)),
    (b'O', (0xf9, 0x73, 0x16)),
    (b'R', (0xea, 0x58, 0x0c)),
    (b'D', (0xc2, 0x41, 0x0c)),
    (b'E', (0x9a, 0x34, 0x12)),
    // The servers: top edge, face, seam, foot; and their lights.
    (b'T', (0xd4, 0xd4, 0xd8)),
    (b'S', (0x71, 0x71, 0x7a)),
    (b'K', (0x3f, 0x3f, 0x46)),
    (b'e', (0xfb, 0x92, 0x3c)),
];

pub const MARK: [&str; 8] = [
    "..LLLLLL..",
    ".LOOOOOOR.",
    "ROOOOOOORD",
    ".TTTTTT.DD",
    ".SeSSSK.DD",
    ".TTTTTT.DE",
    ".SeSSSK.E.",
    ".KKKKKK...",
];
