//! Turning a [`Surface`] into a FramebufferUpdate (RFC 6143 §7.6.1, §7.7.1).
//!
//! One of these per connection, because what the client has already been sent
//! is per-connection state: two viewers of the same machine are at different
//! points in its history, and the second one to attach needs a whole frame
//! while the first needs three changed rows.
//!
//! # Damage, in bands
//!
//! An incremental update sends the rows that changed, coalesced into runs — a
//! full-width rectangle per run. Not the tightest possible damage (a
//! single-character change in a text mode still sends a 720-pixel row) and
//! deliberately so: a per-pixel bounding box costs a column scan of the whole
//! frame to save bytes on a loopback socket, and the row scan is a `memcmp`
//! the CPU does at cache speed. When a compressed encoding lands, the tighter
//! rectangle is worth computing; with Raw it is not.
//!
//! # Resizing
//!
//! A guest changes video mode whenever it likes and the framebuffer changes
//! shape underneath the connection. A client that asked for the DesktopSize
//! pseudo-encoding (§7.8.2) is told, with a zero-data rectangle carrying the
//! new geometry — alone in its update, because §7.8.2 wants it last and no
//! pixel in the new geometry can precede it — and is given a full frame by the
//! update after that. A client that did not ask is
//! **not** resized — the RFC gives no other way to say it — so it keeps seeing
//! the geometry it was promised in ServerInit, with the new picture cropped
//! into it and any uncovered area black. Wrong-looking, but honest and stable;
//! silently sending rectangles outside the framebuffer the client allocated is
//! how a viewer segfaults.

use alloc::boxed::Box;
use alloc::vec::Vec;

use rsemu_core::host::display::{PixelFormat as SurfaceFormat, Surface};

use super::proto::{PixelFormat, encoding, rect_header, update_header};

/// The per-connection encoder.
#[derive(Debug)]
pub struct FrameEncoder {
    /// The pixel format the client last asked for.
    format: PixelFormat,
    /// The geometry the client believes the framebuffer has.
    announced: (u16, u16),
    /// Whether the client asked for the DesktopSize pseudo-encoding.
    resizable: bool,
    /// A copy of the last surface this client was sent, in *surface* layout.
    /// Empty when the client has been sent nothing it can be compared against.
    last: Vec<u8>,
    /// The shape `last` is in.
    last_shape: (SurfaceFormat, u32, u32),
    /// [`PixelFormat::pack`], tabulated: for each of red, green and blue, the
    /// channel's 256 possible values already scaled to the client's maximum
    /// and shifted into place. Derived from `format` and rebuilt whenever it
    /// changes. See [`pack_table`].
    table: Box<[[u32; 256]; 3]>,
}

/// One client pixel format's packing, as three lookups and two ORs.
///
/// `pack` scales each channel with a multiply and a divide by 255, which is
/// the rounding the RFC implies and is the right thing to compute once. A
/// frame computes it 921 600 times at VGA size for a client whose format is
/// not the server's own — and there are only 256 inputs per channel, so the
/// whole function is 768 words. The entries are `pack`'s own results, one
/// channel at a time, which is why a test can and does compare every one.
fn pack_table(format: PixelFormat) -> Box<[[u32; 256]; 3]> {
    let mut table = Box::new([[0u32; 256]; 3]);
    for value in 0..=255u8 {
        let at = usize::from(value);
        table[0][at] = format.pack([value, 0, 0]);
        table[1][at] = format.pack([0, value, 0]);
        table[2][at] = format.pack([0, 0, value]);
    }
    table
}

impl FrameEncoder {
    /// An encoder for a client that has been told the framebuffer is
    /// `width × height` and has been sent nothing yet.
    #[must_use]
    pub fn new(format: PixelFormat, width: u16, height: u16) -> FrameEncoder {
        FrameEncoder {
            format,
            announced: (width, height),
            resizable: false,
            last: Vec::new(),
            last_shape: (SurfaceFormat::RGBA8888, 0, 0),
            table: pack_table(format),
        }
    }

    /// The format updates are produced in.
    #[must_use]
    pub const fn format(&self) -> PixelFormat {
        self.format
    }

    /// Change the pixel format (§7.5.1).
    ///
    /// Everything the client has is now in the wrong format, so the next update
    /// is a whole frame whatever it asks for.
    pub fn set_format(&mut self, format: PixelFormat) {
        self.format = format;
        self.table = pack_table(format);
        self.invalidate();
    }

    /// Note which encodings the client understands (§7.5.2).
    pub fn set_encodings(&mut self, list: &[i32]) {
        self.resizable = list.contains(&encoding::DESKTOP_SIZE);
    }

    /// Whether this client can be told the framebuffer changed size.
    #[must_use]
    pub const fn resizable(&self) -> bool {
        self.resizable
    }

    /// The geometry this client believes the framebuffer has.
    #[must_use]
    pub const fn announced(&self) -> (u16, u16) {
        self.announced
    }

    /// Forget what the client has, so the next update is a whole frame.
    pub fn invalidate(&mut self) {
        self.last.clear();
        self.last_shape = (SurfaceFormat::RGBA8888, 0, 0);
    }

    /// An update for `surface`, or `None` when an incremental request has
    /// nothing to say.
    ///
    /// A non-incremental request always produces a frame, even an identical
    /// one: the client asked, and RFC 6143 §7.5.3 promises it an answer.
    pub fn update(&mut self, surface: &Surface, incremental: bool) -> Option<Vec<u8>> {
        let shape = (surface.format(), surface.width(), surface.height());
        let comparable = incremental && !self.last.is_empty() && self.last_shape == shape;

        // The guest resized. Tell a client that can hear it; otherwise keep
        // presenting the geometry it was promised.
        let resized = self.resizable
            && (fits(surface.width()), fits(surface.height())) != self.announced
            && surface.width() > 0
            && surface.height() > 0;

        if resized {
            // §7.8.2: "The server changes the desktop size by sending a
            // rectangle with the DesktopSize pseudo-encoding as the last
            // rectangle in an update." Pixels in the new geometry cannot go
            // *before* it — the client has not been told the geometry yet —
            // so the announcement is an update of its own, and the picture
            // follows in the next one: "the server must assume that the client
            // no longer has the previous framebuffer contents. This will
            // usually result in a complete update of the framebuffer at the
            // next update."
            let (w, h) = (fits(surface.width()), fits(surface.height()));
            self.announced = (w, h);
            self.invalidate();
            let mut out = update_header(1).to_vec();
            out.extend_from_slice(&rect_header(0, 0, w, h, encoding::DESKTOP_SIZE));
            return Some(out);
        }

        // One buffer for the whole message, written in place. Each rectangle
        // used to be built in a `Vec` of its own and then copied into the
        // update — a second pass over every pixel of every frame.
        let (aw, ah) = self.announced;
        let mut out = update_header(0).to_vec();
        let mut count = 0usize;
        if comparable {
            for (top, bottom) in self.damaged_bands(surface) {
                // The bands are rows of the *surface*; the rectangles are rows
                // of the framebuffer the client was promised. They differ for
                // a client that could not be told about a resize, and a band
                // below the bottom edge it knows is one it has no memory for —
                // so each is clipped to that edge, and one wholly past it is
                // not sent at all.
                let top = top.min(u32::from(ah));
                let bottom = bottom.min(u32::from(ah));
                if top >= bottom {
                    continue;
                }
                self.raw_rect(&mut out, surface, fits(top), aw, fits(bottom - top));
                count += 1;
            }
            if count == 0 {
                return None;
            }
        } else {
            self.raw_rect(&mut out, surface, 0, aw, ah);
            count = 1;
        }

        self.remember(surface);

        // At most one band per two rows of a sixteen-bit height, so this
        // always fits; the clamp is for the reader, not for the arithmetic.
        #[allow(clippy::cast_possible_truncation)]
        let count = count.min(usize::from(u16::MAX)) as u16;
        out[..4].copy_from_slice(&update_header(count));
        Some(out)
    }

    /// The runs of rows that differ from what the client has.
    ///
    /// Half-open `[top, bottom)` pairs, in order. Only called when the previous
    /// frame has the same shape, so a row's byte range is the same in both.
    fn damaged_bands(&self, surface: &Surface) -> Vec<(u32, u32)> {
        let stride = surface.stride() as usize;
        let mut bands = Vec::new();
        let mut run: Option<u32> = None;
        for y in 0..surface.height() {
            let at = y as usize * stride;
            let now = surface.row(y).unwrap_or(&[]);
            let before = self.last.get(at..at + stride).unwrap_or(&[]);
            let same = now == before;
            match (same, run) {
                (false, None) => run = Some(y),
                (true, Some(top)) => {
                    bands.push((top, y));
                    run = None;
                }
                _ => {}
            }
        }
        if let Some(top) = run {
            bands.push((top, surface.height()));
        }
        bands
    }

    /// Append one Raw-encoded rectangle (§7.7.1), header included, to `out`:
    /// `height` full rows of the announced `width`, starting at row `y`.
    ///
    /// Pixels outside the surface are black rather than absent: the client was
    /// promised a rectangle of this size and has allocated for it.
    fn raw_rect(&self, out: &mut Vec<u8>, surface: &Surface, y: u16, width: u16, height: u16) {
        let bpp = self.format.bytes_per_pixel();
        let row_bytes = usize::from(width) * bpp;
        out.reserve(12 + row_bytes * usize::from(height));
        out.extend_from_slice(&rect_header(0, y, width, height, encoding::RAW));

        // The common case by construction: the session allocates its surface in
        // BGRA8888, and BGRA8888 is byte for byte what the default RFB pixel
        // format asks for. A row is then a copy rather than a repack, which is
        // the difference between one memcpy and 288 000 shifts on a VGA frame.
        let direct = surface.format() == SurfaceFormat::BGRA8888
            && self.format == PixelFormat::DEFAULT
            && u32::from(width) == surface.width();

        // Everything else is a repack, a row at a time: the surface's own
        // bytes walked once, each channel looked up rather than rescaled.
        let step = surface.format().bytes_per_pixel() as usize;
        let [r, g, b] = surface.format().channel_offsets();
        // How many of the rectangle's columns the surface actually has.
        let have = usize::from(width).min(surface.width() as usize);

        for row in 0..u32::from(height) {
            let Some(bytes) = surface.row(u32::from(y) + row) else {
                // Below the surface: black, which packs to zero in every
                // format because every channel scales zero to zero.
                out.resize(out.len() + row_bytes, 0);
                continue;
            };
            if direct {
                out.extend_from_slice(bytes);
                continue;
            }
            let pixels = bytes.chunks_exact(step).take(have);
            let packed = pixels.map(|px| {
                self.table[0][usize::from(px[r])]
                    | self.table[1][usize::from(px[g])]
                    | self.table[2][usize::from(px[b])]
            });
            // The width and byte order are the format's, so they are decided
            // once a row rather than once a pixel. Each arm is `PixelFormat::
            // put` for that width.
            match (self.format.bits_per_pixel, self.format.big_endian) {
                (8, _) => out.extend(packed.map(|v| v as u8)),
                (16, false) => {
                    packed.for_each(|v| out.extend_from_slice(&(v as u16).to_le_bytes()))
                }
                (16, true) => packed.for_each(|v| out.extend_from_slice(&(v as u16).to_be_bytes())),
                (_, false) => packed.for_each(|v| out.extend_from_slice(&v.to_le_bytes())),
                (_, true) => packed.for_each(|v| out.extend_from_slice(&v.to_be_bytes())),
            }
            // To the right of the surface: black again.
            out.resize(out.len() + (usize::from(width) - have) * bpp, 0);
        }
    }

    /// Keep a copy of what the client now has.
    fn remember(&mut self, surface: &Surface) {
        self.last.clear();
        self.last.extend_from_slice(surface.pixels());
        self.last_shape = (surface.format(), surface.width(), surface.height());
    }
}

/// A pixel count as RFB carries it: sixteen bits, saturating.
///
/// A guest can program a CRTC for a width no client could allocate; clamping is
/// the only thing that keeps the wire format honest, and a 65 535-pixel-wide
/// framebuffer is not a case anybody has.
#[inline]
const fn fits(value: u32) -> u16 {
    if value > u16::MAX as u32 {
        u16::MAX
    } else {
        value as u16
    }
}

#[cfg(test)]
mod tests;
