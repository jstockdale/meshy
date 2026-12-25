// SPDX-License-Identifier: BSD-3-Clause
//
// tests/device/common/status_screen.h
//
// What the T3-S3 test firmware puts on the board's display, so that someone
// at the bench can see which firmware is loaded and that it is running: the
// build (and whether it is one that can transmit), the tuning, and counts
// that move as frames arrive.
//
// A board running this firmware used to have a dark display, which looks
// like a dead board to anyone who did not flash it.
//
// The display is a 128 by 64 SSD1306 on I2C. This file is everything that
// does not need the bus: the words of each line, a small font, the drawing
// into a frame buffer laid out as the controller's memory is, and the
// controller's start-up commands. The firmware adds the I2C calls. A desktop
// test (test_status_screen.cpp) renders states and reads the buffer back.
//
// Five lines of sixteen characters:
//
//   MESHY RX ONLY       the build; drawn white-on-black, or black-on-white
//                       for a build that can transmit
//   MC-US-CA            the tuning
//   910.525 62.5 SF7    its frequency in MHz, bandwidth in kHz, spreading
//   RX 140 ERR 21       frames with a good CRC, and receptions that failed
//   NOCRC 0   -95DBM    frames whose header declared no CRC (or, in a build
//                       that can transmit, TX and the frames sent), and the
//                       level of the last good frame
//
// Below them, at the right, a mark that changes every second while the
// firmware's loop runs, and at the left one that lights briefly for each
// reception.
//
// The font is drawn here, three dots by five, and shown at twice that size.
// It has capitals, digits and a little punctuation; small letters are shown
// as capitals. The glyphs are original to this file.
//
// The controller commands are from the SSD1306 data sheet (Solomon Systech,
// Rev 1.1, April 2008: the command table of section 9, the I2C interface
// of 8.1.5, and the software initialisation flow of the application note
// bound with it, Rev 0.4). That the T3-S3's display is an SSD1306 at address
// 0x3C on the board's I2C bus, SDA on GPIO 18 and SCL on GPIO 17, is from
// LilyGO's hardware page for the board (LilyGo-LoRa-Series,
// docs/en/t3_s3_sx1262/t3_s3_sx1262_hw.md, read 2026-12-19). The page does
// not give the panel's size; 128 by 64 is what the board carries.
//
// It is test code, not library API, and it has no dependencies.

#ifndef MESHY_DEVICE_STATUS_SCREEN_H
#define MESHY_DEVICE_STATUS_SCREEN_H

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshy_device {

constexpr int kScreenWidth  = 128;
constexpr int kScreenHeight = 64;
constexpr int kScreenPages  = kScreenHeight / 8;            // the controller's memory is 8 rows to a page
constexpr std::size_t kScreenBytes = static_cast<std::size_t>(kScreenWidth) * kScreenPages;
constexpr std::uint8_t kScreenI2cAddress = 0x3C;

constexpr int kTextCols   = 16;
constexpr int kTextRows   = 5;
constexpr int kCellWidth  = 8;                              // a glyph of 6 and a gap of 2
constexpr int kCellHeight = 12;                             // a glyph of 10 and a gap of 2
constexpr int kTextTop    = 1;                              // the first line's glyphs start one row down

// Start-up commands. They are the software initialisation flow of the data
// sheet's application note, in its order, with two differences: the COM pin
// configuration is 12h, the alternative one, which is the controller's reset
// value and what the data sheet gives for a panel whose rows are split
// between the two sides (the note's example panel uses 02h), and the memory
// addressing mode is set to horizontal, so that a page's bytes can be sent
// in one run. Pre-charge period and VCOMH level are left at their reset
// values.
constexpr std::uint8_t kSsd1306Init[] = {
    0xAE,           // display off while it is set up
    0xA8, 0x3F,     // multiplex ratio: 64 rows
    0xD3, 0x00,     // display offset: none
    0x40,           // display start line 0
    0xA1,           // segment re-map: column address 127 is mapped to SEG0
    0xC8,           // COM output scan direction: remapped
    0xDA, 0x12,     // COM pins: alternative configuration, no left/right remap
    0x81, 0x7F,     // contrast: the note's value, which is also the reset value
    0xA4,           // show what is in the memory
    0xA6,           // normal, not inverse
    0xD5, 0x80,     // clock divide ratio and oscillator frequency: the note's value
    0x8D, 0x14,     // charge pump on
    0x20, 0x00,     // memory addressing mode: horizontal
    0xAF,           // display on
};
// The two ways round the panel can be mounted: segment re-map and COM scan
// direction together turn the picture by half a turn.
constexpr std::uint8_t kSsd1306Upright[]  = { 0xA1, 0xC8 };
constexpr std::uint8_t kSsd1306Turned[]   = { 0xA0, 0xC0 };
// Brightness: the contrast command and the levels key d steps through. The
// first is what the firmware starts with, half the data sheet's reset value:
// the panel is lit for as long as the board is powered, and at the reset
// value it is too bright for a camera pointed at the bench to read.
constexpr std::uint8_t kSsd1306SetContrast = 0x81;         // then the level, 00h to FFh
constexpr std::uint8_t kScreenContrast[]   = { 0x40, 0x10, 0x7F };
constexpr int kScreenContrastCount = sizeof(kScreenContrast) / sizeof(kScreenContrast[0]);
// On I2C a control byte comes first: 00h before a run of commands, 40h
// before a run of display data (data sheet 8.1.5.1: Co = 0, then D/C#).
constexpr std::uint8_t kSsd1306ControlCommands = 0x00;
constexpr std::uint8_t kSsd1306ControlData     = 0x40;
constexpr std::uint8_t kSsd1306SetColumns      = 0x21;      // then first and last column
constexpr std::uint8_t kSsd1306SetPages        = 0x22;      // then first and last page
constexpr std::uint8_t kSsd1306DisplayOff = 0xAE;
constexpr std::uint8_t kSsd1306DisplayOn  = 0xAF;

// ---------------- The font ----------------
// Each glyph is five rows of three dots, top row first, '#' for a lit dot.
struct Glyph {
    char        c;
    const char* dots;       // 15 characters
};

constexpr Glyph kGlyphs[] = {
    { 'A', ".#." "#.#" "###" "#.#" "#.#" },
    { 'B', "##." "#.#" "##." "#.#" "##." },
    { 'C', ".##" "#.." "#.." "#.." ".##" },
    { 'D', "##." "#.#" "#.#" "#.#" "##." },
    { 'E', "###" "#.." "##." "#.." "###" },
    { 'F', "###" "#.." "##." "#.." "#.." },
    { 'G', ".##" "#.." "#.#" "#.#" ".##" },
    { 'H', "#.#" "#.#" "###" "#.#" "#.#" },
    { 'I', "###" ".#." ".#." ".#." "###" },
    { 'J', "..#" "..#" "..#" "#.#" ".#." },
    { 'K', "#.#" "#.#" "##." "#.#" "#.#" },
    { 'L', "#.." "#.." "#.." "#.." "###" },
    { 'M', "#.#" "###" "###" "#.#" "#.#" },
    { 'N', "###" "#.#" "#.#" "#.#" "#.#" },
    { 'O', "###" "#.#" "#.#" "#.#" "###" },
    { 'P', "##." "#.#" "##." "#.." "#.." },
    { 'Q', ".#." "#.#" "#.#" "###" ".##" },
    { 'R', "##." "#.#" "##." "#.#" "#.#" },
    { 'S', ".##" "#.." ".#." "..#" "##." },
    { 'T', "###" ".#." ".#." ".#." ".#." },
    { 'U', "#.#" "#.#" "#.#" "#.#" "###" },
    { 'V', "#.#" "#.#" "#.#" "#.#" ".#." },
    { 'W', "#.#" "#.#" "###" "###" "#.#" },
    { 'X', "#.#" "#.#" ".#." "#.#" "#.#" },
    { 'Y', "#.#" "#.#" ".#." ".#." ".#." },
    { 'Z', "###" "..#" ".#." "#.." "###" },
    { '0', ".#." "#.#" "#.#" "#.#" ".#." },
    { '1', ".#." "##." ".#." ".#." "###" },
    { '2', "##." "..#" ".#." "#.." "###" },
    { '3', "##." "..#" ".#." "..#" "##." },
    { '4', "#.#" "#.#" "###" "..#" "..#" },
    { '5', "###" "#.." "##." "..#" "##." },
    { '6', ".##" "#.." "###" "#.#" "###" },
    { '7', "###" "..#" ".#." ".#." ".#." },
    { '8', "###" "#.#" "###" "#.#" "###" },
    { '9', "###" "#.#" "###" "..#" "##." },
    { ' ', "..." "..." "..." "..." "..." },
    { '-', "..." "..." "###" "..." "..." },
    { '.', "..." "..." "..." "..." ".#." },
    { '/', "..#" "..#" ".#." "#.." "#.." },
    { ':', "..." ".#." "..." ".#." "..." },
    { '+', "..." ".#." "###" ".#." "..." },
    { '?', "###" "..#" ".#." "..." ".#." },
};
constexpr int kGlyphCount = sizeof(kGlyphs) / sizeof(kGlyphs[0]);

// The character a given one is shown as: a small letter as its capital, and
// anything the font does not have as '?'.
inline char shownAs(char c) noexcept {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    for (int i = 0; i < kGlyphCount; ++i) if (kGlyphs[i].c == c) return c;
    return '?';
}

inline const char* glyphDots(char c) noexcept {
    c = shownAs(c);
    for (int i = 0; i < kGlyphCount; ++i) if (kGlyphs[i].c == c) return kGlyphs[i].dots;
    return kGlyphs[kGlyphCount - 1].dots;       // not reached: shownAs returns a character the font has
}

// ---------------- The frame buffer ----------------
// One bit per dot, in the order the controller takes it with horizontal
// addressing: page by page, column by column, bit 0 the top row of the page.
struct FrameBuffer {
    std::uint8_t bytes[kScreenBytes];

    void clear() noexcept { std::memset(bytes, 0, sizeof bytes); }

    bool get(int x, int y) const noexcept {
        if (x < 0 || x >= kScreenWidth || y < 0 || y >= kScreenHeight) return false;
        return (bytes[(y / 8) * kScreenWidth + x] >> (y % 8)) & 1u;
    }

    void set(int x, int y, bool lit) noexcept {
        if (x < 0 || x >= kScreenWidth || y < 0 || y >= kScreenHeight) return;
        std::uint8_t& b = bytes[(y / 8) * kScreenWidth + x];
        const std::uint8_t bit = static_cast<std::uint8_t>(1u << (y % 8));
        b = lit ? static_cast<std::uint8_t>(b | bit) : static_cast<std::uint8_t>(b & ~bit);
    }

    void fill(int x0, int y0, int w, int h, bool lit) noexcept {
        for (int y = y0; y < y0 + h; ++y)
            for (int x = x0; x < x0 + w; ++x) set(x, y, lit);
    }

    // One line of text, at most kTextCols characters. Inverse draws dark
    // glyphs on a lit band the full width of the display.
    void text(int row, const char* s, bool inverse) noexcept {
        if (row < 0 || row >= kTextRows || s == nullptr) return;
        const int y0 = kTextTop + row * kCellHeight;
        fill(0, y0 - 1, kScreenWidth, kCellHeight, inverse);
        for (int col = 0; col < kTextCols && s[col] != '\0'; ++col) {
            const char* dots = glyphDots(s[col]);
            const int   x0   = col * kCellWidth + 1;
            for (int gy = 0; gy < 5; ++gy)
                for (int gx = 0; gx < 3; ++gx)
                    if (dots[gy * 3 + gx] == '#') fill(x0 + gx * 2, y0 + gy * 2, 2, 2, !inverse);
        }
    }
};

// ---------------- What is shown ----------------
enum class ScreenPhase : std::uint8_t {
    Starting,       // the start-up checks are running; the radio is not yet listening
    Running,
    Failed,         // the radio did not start; the firmware has stopped
};

struct ScreenState {
    const char*   build        = "";        // what follows "MESHY " on the first line
    bool          can_transmit = false;     // this build has a code path that can send
    ScreenPhase   phase        = ScreenPhase::Starting;
    const char*   tuning       = "";
    std::uint32_t freq_hz      = 0;
    std::uint32_t bw_hz        = 0;
    std::uint8_t  sf           = 0;
    std::uint32_t rx_ok        = 0;         // receptions with a good CRC
    std::uint32_t rx_err       = 0;         // receptions with a CRC error or a header error
    std::uint32_t no_crc       = 0;         // receptions whose header declared no CRC
    std::uint32_t tx           = 0;         // frames sent
    bool          has_last     = false;     // a good frame has arrived since the tuning was chosen
    int           last_rssi_dbm = 0;
    bool          heartbeat    = false;     // changes every second while the loop runs
    bool          rx_mark      = false;     // lit for a moment after a reception
};

struct ScreenLines {
    char line[kTextRows][kTextCols + 1];
};

// Writes one line, and stops at sixteen characters.
struct LineWriter {
    char* out;
    int   n = 0;

    explicit LineWriter(char* line) noexcept : out(line) { out[0] = '\0'; }

    void put(char c) noexcept {
        if (n < kTextCols) { out[n++] = c; out[n] = '\0'; }
    }
    void str(const char* s) noexcept {
        if (s != nullptr) while (*s != '\0') put(*s++);
    }
    // A number in decimal, with leading zeros up to min_digits.
    void num(std::uint32_t v, int min_digits = 1) noexcept {
        char d[10];
        int  k = 0;
        do { d[k++] = static_cast<char>('0' + v % 10u); v /= 10u; } while (v != 0 && k < 10);
        for (int i = k; i < min_digits; ++i) put('0');
        while (k > 0) put(d[--k]);
    }
    void sgn(int v) noexcept {
        if (v < 0) { put('-'); num(static_cast<std::uint32_t>(-(static_cast<long long>(v)))); }
        else       num(static_cast<std::uint32_t>(v));
    }
};

// The words of the five lines.
inline void screenLines(const ScreenState& s, ScreenLines& out) noexcept {
    for (int r = 0; r < kTextRows; ++r) out.line[r][0] = '\0';
    LineWriter l0(out.line[0]);
    l0.str("MESHY "); l0.str(s.build);
    if (s.phase == ScreenPhase::Starting) {
        LineWriter(out.line[1]).str("STARTING");
        LineWriter(out.line[2]).str("SELF-CHECKS");
        return;
    }
    if (s.phase == ScreenPhase::Failed) {
        LineWriter(out.line[1]).str("RADIO DID NOT");
        LineWriter(out.line[2]).str("START. STOPPED.");
        return;
    }
    LineWriter(out.line[1]).str(s.tuning);

    LineWriter l2(out.line[2]);                 // "910.525 62.5 SF7"
    l2.num(s.freq_hz / 1000000u); l2.put('.'); l2.num((s.freq_hz / 1000u) % 1000u, 3); l2.put(' ');
    l2.num(s.bw_hz / 1000u);
    if ((s.bw_hz % 1000u) / 100u != 0) { l2.put('.'); l2.num((s.bw_hz % 1000u) / 100u); }
    l2.str(" SF"); l2.num(s.sf);

    LineWriter l3(out.line[3]);                 // "RX 140 ERR 21"
    l3.str("RX "); l3.num(s.rx_ok); l3.str(" ERR "); l3.num(s.rx_err);

    char left[kTextCols + 1], right[kTextCols + 1];
    LineWriter lw(left), rw(right);
    if (s.can_transmit) { lw.str("TX "); lw.num(s.tx); }
    else                { lw.str("NOCRC "); lw.num(s.no_crc); }
    if (s.has_last) { rw.sgn(s.last_rssi_dbm); rw.str("DBM"); }
    LineWriter l4(out.line[4]);                 // "NOCRC 0   -95DBM"
    l4.str(left);
    // The level goes to the right-hand edge. Where both do not fit with a
    // space between them, the count wins.
    if (rw.n > 0 && lw.n + 1 + rw.n <= kTextCols) {
        for (int i = lw.n; i < kTextCols - rw.n; ++i) l4.put(' ');
        l4.str(right);
    }
}

// The two marks under the text: rows 61 to 63, four dots wide.
constexpr int kMarkTop = 61, kMarkHeight = 3, kMarkWidth = 4;

inline void renderScreen(const ScreenState& s, FrameBuffer& fb) noexcept {
    ScreenLines l;
    screenLines(s, l);
    fb.clear();
    for (int r = 0; r < kTextRows; ++r) fb.text(r, l.line[r], r == 0 && s.can_transmit);
    if (s.rx_mark)   fb.fill(0, kMarkTop, kMarkWidth, kMarkHeight, true);
    if (s.heartbeat) fb.fill(kScreenWidth - kMarkWidth, kMarkTop, kMarkWidth, kMarkHeight, true);
}

} // namespace meshy_device

#endif // MESHY_DEVICE_STATUS_SCREEN_H
