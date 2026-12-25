// SPDX-License-Identifier: BSD-3-Clause
//
// tests/device/common/test_status_screen.cpp
//
// The T3-S3 firmware's status screen on the desktop (status_screen.h): the
// words of each line for the states the firmware can be in, and the drawing,
// checked by reading the frame buffer back with the same font.
//
// Run by `make device-node`.

#include "status_screen.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace md = meshy_device;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const char* what) {
    if (ok) { ++g_pass; return; }
    ++g_fail;
    std::printf("FAIL %s\n", what);
}

static void checkLine(const md::ScreenLines& l, int row, const char* want, const char* what) {
    const bool ok = std::strcmp(l.line[row], want) == 0;
    if (!ok) std::printf("  line %d is \"%s\", expected \"%s\"\n", row, l.line[row], want);
    check(ok, what);
}

// Reads one character cell of the buffer back: the character whose glyph is
// exactly what is drawn there, or 0 if no glyph matches or a doubled dot is
// drawn half.
static char readCell(const md::FrameBuffer& fb, int row, int col, bool inverse) {
    const int x0 = col * md::kCellWidth + 1, y0 = md::kTextTop + row * md::kCellHeight;
    char dots[16];
    for (int gy = 0; gy < 5; ++gy) {
        for (int gx = 0; gx < 3; ++gx) {
            int lit = 0;
            for (int dy = 0; dy < 2; ++dy)
                for (int dx = 0; dx < 2; ++dx)
                    if (fb.get(x0 + gx * 2 + dx, y0 + gy * 2 + dy) != inverse) ++lit;
            if (lit != 0 && lit != 4) return 0;
            dots[gy * 3 + gx] = lit ? '#' : '.';
        }
    }
    dots[15] = '\0';
    for (int i = 0; i < md::kGlyphCount; ++i)
        if (std::strcmp(md::kGlyphs[i].dots, dots) == 0) return md::kGlyphs[i].c;
    return 0;
}

static std::string readRow(const md::FrameBuffer& fb, int row, bool inverse) {
    std::string s;
    for (int col = 0; col < md::kTextCols; ++col) {
        char c = readCell(fb, row, col, inverse);
        s.push_back(c ? c : '~');
    }
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

static std::string upper(const char* s) {
    std::string out;
    for (; *s; ++s) out.push_back(md::shownAs(*s));
    return out;
}

// Every dot outside the glyph boxes of a row, within the row's band, is the
// background: nothing is drawn in the gaps.
static bool gapsAreBackground(const md::FrameBuffer& fb, int row, bool inverse) {
    const int y0 = md::kTextTop + row * md::kCellHeight;
    for (int y = y0 - 1; y < y0 - 1 + md::kCellHeight; ++y) {
        for (int x = 0; x < md::kScreenWidth; ++x) {
            const int in_x = x % md::kCellWidth, in_y = y - y0;
            const bool in_glyph = in_x >= 1 && in_x <= 6 && in_y >= 0 && in_y < 10;
            if (!in_glyph && fb.get(x, y) != inverse) return false;
        }
    }
    return true;
}

static md::ScreenState running(const char* build, bool can_tx, const char* tuning, std::uint32_t f, std::uint32_t bw, std::uint8_t sf) {
    md::ScreenState s;
    s.build = build; s.can_transmit = can_tx; s.phase = md::ScreenPhase::Running;
    s.tuning = tuning; s.freq_hz = f; s.bw_hz = bw; s.sf = sf;
    return s;
}

int main() {
    // ---- the font ----
    for (int i = 0; i < md::kGlyphCount; ++i) {
        const char* d = md::kGlyphs[i].dots;
        bool shape = std::strlen(d) == 15;
        for (int k = 0; shape && k < 15; ++k) shape = d[k] == '#' || d[k] == '.';
        check(shape, "a glyph is fifteen dots");
        for (int j = i + 1; j < md::kGlyphCount; ++j) {
            check(md::kGlyphs[i].c != md::kGlyphs[j].c, "no character has two glyphs");
            check(std::strcmp(d, md::kGlyphs[j].dots) != 0, "no two characters look the same");
        }
    }
    for (char c = 'A'; c <= 'Z'; ++c) check(md::shownAs(c) == c, "the font has every capital");
    for (char c = '0'; c <= '9'; ++c) check(md::shownAs(c) == c, "the font has every digit");
    for (const char* p = " -./:+?"; *p; ++p) check(md::shownAs(*p) == *p, "the font has the punctuation the lines use");
    for (char c = 'a'; c <= 'z'; ++c) check(md::shownAs(c) == static_cast<char>(c - 'a' + 'A'), "a small letter is shown as its capital");
    check(md::shownAs('_') == '?' && md::shownAs('\x7f') == '?' && md::shownAs('#') == '?', "a character the font lacks is shown as ?");

    // ---- the words ----
    md::ScreenLines l;
    {
        md::ScreenState s = running("RX ONLY", false, "mc-us-ca", 910525000u, 62500u, 7);
        s.rx_ok = 140; s.rx_err = 21; s.no_crc = 0; s.has_last = true; s.last_rssi_dbm = -95;
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY RX ONLY", "receive-only build: first line");
        checkLine(l, 1, "mc-us-ca", "tuning name");
        checkLine(l, 2, "910.525 62.5 SF7", "frequency, a bandwidth with a fraction, spreading factor");
        checkLine(l, 3, "RX 140 ERR 21", "counts");
        checkLine(l, 4, "NOCRC 0   -95DBM", "no-CRC count at the left, level at the right");
    }
    {
        md::ScreenState s = running("RX ONLY", false, "ks-us915-500k", 917250000u, 500000u, 9);
        md::screenLines(s, l);
        checkLine(l, 2, "917.250 500 SF9", "a whole-kilohertz bandwidth has no fraction");
        checkLine(l, 3, "RX 0 ERR 0", "counts start at nought");
        checkLine(l, 4, "NOCRC 0", "no level until a frame has arrived");
    }
    {
        md::ScreenState s = running("RX ONLY", false, "mt-longfast", 906875000u, 250000u, 11);
        md::screenLines(s, l);
        checkLine(l, 2, "906.875 250 SF11", "two-digit spreading factor fits");
        s.freq_hz = 869525000u; s.bw_hz = 125000u; s.sf = 12;
        md::screenLines(s, l);
        checkLine(l, 2, "869.525 125 SF12", "another band");
        s.freq_hz = 921000000u; s.bw_hz = 62500u; s.sf = 7;
        md::screenLines(s, l);
        checkLine(l, 2, "921.000 62.5 SF7", "the kilohertz part keeps its zeros");
        s.freq_hz = 433050000u; s.bw_hz = 7800u; s.sf = 6;
        md::screenLines(s, l);
        checkLine(l, 2, "433.050 7.8 SF6", "a narrow bandwidth");
    }
    {
        md::ScreenState s = running("TEST TX", true, "mc-offnet-921", 921000000u, 62500u, 7);
        s.tx = 48; s.rx_ok = 3; s.has_last = true; s.last_rssi_dbm = -101;
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY TEST TX", "transmit build: first line");
        checkLine(l, 4, "TX 48    -101DBM", "a build that can transmit shows what it sent");
        s.build = "NET ADVERT";
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY NET ADVERT", "the longest build name fills the line");
        s.build = "CONVERSE";
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY CONVERSE", "conversation build");
    }
    {
        // Counts too long for the line: cut at sixteen, and the level gives way.
        md::ScreenState s = running("RX ONLY", false, "mc-spec-default", 915000000u, 250000u, 10);
        s.rx_ok = 4000000000u; s.rx_err = 4000000000u; s.no_crc = 1234567u; s.has_last = true; s.last_rssi_dbm = -120;
        md::screenLines(s, l);
        checkLine(l, 1, "mc-spec-default", "the longest tuning name");
        checkLine(l, 3, "RX 4000000000 ER", "a line is cut at sixteen characters");
        checkLine(l, 4, "NOCRC 1234567", "where count and level do not both fit, the count stays");
        s.no_crc = 1234u; s.last_rssi_dbm = -7;
        md::screenLines(s, l);
        checkLine(l, 4, "NOCRC 1234 -7DBM", "count, one space and level fill the line exactly");
        s.no_crc = 12345u;
        md::screenLines(s, l);
        checkLine(l, 4, "NOCRC 12345", "one character short of fitting: the count alone");
        for (int r = 0; r < md::kTextRows; ++r) check(std::strlen(l.line[r]) <= static_cast<std::size_t>(md::kTextCols), "no line is longer than the display");
        s.last_rssi_dbm = 5;
        s.no_crc = 0;
        md::screenLines(s, l);
        checkLine(l, 4, "NOCRC 0     5DBM", "a level above nought");
    }
    {
        md::ScreenState s;
        s.build = "RX ONLY";
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY RX ONLY", "starting: the build is already shown");
        checkLine(l, 1, "STARTING", "starting");
        checkLine(l, 2, "SELF-CHECKS", "starting, second line");
        checkLine(l, 3, "", "starting: no counts yet");
        s.phase = md::ScreenPhase::Failed;
        md::screenLines(s, l);
        checkLine(l, 1, "RADIO DID NOT", "failed");
        checkLine(l, 2, "START. STOPPED.", "failed, second line");
        s.build = nullptr; s.tuning = nullptr; s.phase = md::ScreenPhase::Running;
        md::screenLines(s, l);
        checkLine(l, 0, "MESHY ", "a missing name is an empty one");
        checkLine(l, 1, "", "a missing tuning name is an empty line");
    }

    // ---- the drawing ----
    md::FrameBuffer fb;
    {
        md::ScreenState s = running("RX ONLY", false, "mc-us-ca", 910525000u, 62500u, 7);
        s.rx_ok = 140; s.rx_err = 21; s.has_last = true; s.last_rssi_dbm = -95;
        md::screenLines(s, l);
        md::renderScreen(s, fb);
        for (int r = 0; r < md::kTextRows; ++r) {
            check(readRow(fb, r, false) == upper(l.line[r]), "a drawn line reads back as its words");
            check(gapsAreBackground(fb, r, false), "nothing is drawn between the characters");
        }
        bool marks_dark = true;
        for (int y = md::kTextTop + md::kTextRows * md::kCellHeight - 1; y < md::kScreenHeight; ++y)
            for (int x = 0; x < md::kScreenWidth; ++x) if (fb.get(x, y)) marks_dark = false;
        check(marks_dark, "with neither mark set, the rows under the text are dark");

        s.heartbeat = true;
        md::FrameBuffer fb2;
        md::renderScreen(s, fb2);
        int differ = 0, differ_outside = 0;
        for (int y = 0; y < md::kScreenHeight; ++y)
            for (int x = 0; x < md::kScreenWidth; ++x)
                if (fb.get(x, y) != fb2.get(x, y)) {
                    ++differ;
                    if (x < md::kScreenWidth - md::kMarkWidth || y < md::kMarkTop) ++differ_outside;
                }
        check(differ == md::kMarkWidth * md::kMarkHeight && differ_outside == 0, "the heartbeat is one mark at the bottom right");

        s.heartbeat = false; s.rx_mark = true;
        md::renderScreen(s, fb2);
        differ = 0; differ_outside = 0;
        for (int y = 0; y < md::kScreenHeight; ++y)
            for (int x = 0; x < md::kScreenWidth; ++x)
                if (fb.get(x, y) != fb2.get(x, y)) {
                    ++differ;
                    if (x >= md::kMarkWidth || y < md::kMarkTop) ++differ_outside;
                }
        check(differ == md::kMarkWidth * md::kMarkHeight && differ_outside == 0, "the reception mark is one mark at the bottom left");
    }
    {
        // A build that can transmit: the first line is dark on a lit band.
        md::ScreenState s = running("NET ADVERT", true, "mc-us-ca", 910525000u, 62500u, 7);
        md::screenLines(s, l);
        md::renderScreen(s, fb);
        check(readRow(fb, 0, true) == upper(l.line[0]), "the first line of a transmit build reads back, inverse");
        check(gapsAreBackground(fb, 0, true), "its band is lit across the whole width");
        check(fb.get(0, 0) && fb.get(md::kScreenWidth - 1, 0) && fb.get(0, md::kCellHeight - 1) && !fb.get(0, md::kCellHeight),
              "the band is the first twelve rows");
        for (int r = 1; r < md::kTextRows; ++r) check(readRow(fb, r, false) == upper(l.line[r]), "the other lines are not inverse");

        md::ScreenState q = s;
        q.can_transmit = false;
        md::FrameBuffer plain;
        md::renderScreen(q, plain);
        check(!plain.get(0, 0) && readRow(plain, 0, false) == upper(l.line[0]), "a build that cannot transmit has no band");
    }
    {
        // Every character of the font, drawn and read back, in each position of a row.
        char all[md::kGlyphCount + 1];
        for (int i = 0; i < md::kGlyphCount; ++i) all[i] = md::kGlyphs[i].c;
        all[md::kGlyphCount] = '\0';
        bool ok = true;
        for (int start = 0; start < md::kGlyphCount; start += md::kTextCols) {
            char line[md::kTextCols + 1];
            std::strncpy(line, all + start, md::kTextCols);
            line[md::kTextCols] = '\0';
            for (int row = 0; row < md::kTextRows; ++row) {
                fb.clear();
                fb.text(row, line, false);
                std::string want(line);
                while (!want.empty() && want.back() == ' ') want.pop_back();
                if (readRow(fb, row, false) != want) ok = false;
                fb.clear();
                fb.text(row, line, true);
                if (readRow(fb, row, true) != want) ok = false;
            }
        }
        check(ok, "every glyph reads back in every row, plain and inverse");

        fb.clear();
        fb.text(0, "0123456789ABCDEFGHIJ", false);
        check(readRow(fb, 0, false) == "0123456789ABCDEF", "text past the sixteenth character is not drawn");
        fb.clear();
        fb.text(-1, "X", false); fb.text(md::kTextRows, "X", false); fb.text(0, nullptr, false);
        bool empty = true;
        for (std::size_t i = 0; i < md::kScreenBytes; ++i) if (fb.bytes[i] != 0) empty = false;
        check(empty, "a row off the display, or no text, draws nothing");
    }
    {
        // The buffer's layout is the controller's: page by page, bit 0 the top row.
        fb.clear();
        fb.set(0, 0, true);  check(fb.bytes[0] == 0x01, "dot (0,0) is bit 0 of the first byte");
        fb.set(0, 7, true);  check(fb.bytes[0] == 0x81, "dot (0,7) is bit 7 of the first byte");
        fb.set(127, 8, true); check(fb.bytes[md::kScreenWidth + 127] == 0x01, "dot (127,8) is bit 0 of the last byte of page 1");
        fb.set(127, 63, true); check(fb.bytes[md::kScreenBytes - 1] == 0x80, "dot (127,63) is bit 7 of the last byte");
        fb.set(0, 0, false); check(fb.bytes[0] == 0x80, "a dot can be put out");
        fb.set(-1, 0, true); fb.set(128, 0, true); fb.set(0, -1, true); fb.set(0, 64, true);
        check(!fb.get(-1, 0) && !fb.get(128, 0) && !fb.get(0, -1) && !fb.get(0, 64), "a dot off the display is ignored");
        check(md::kScreenBytes == 1024, "128 by 64 is 1024 bytes");
        check(md::kTextCols * md::kCellWidth == md::kScreenWidth, "sixteen cells fill the width");
        check(md::kTextTop - 1 + md::kTextRows * md::kCellHeight <= md::kMarkTop, "the marks are below the text");
        check(md::kMarkTop + md::kMarkHeight == md::kScreenHeight, "the marks end at the last row");
    }

    // ---- the controller's start-up ----
    {
        const std::size_t n = sizeof md::kSsd1306Init;
        check(md::kSsd1306Init[0] == 0xAE, "start-up begins with the display off");
        check(md::kSsd1306Init[n - 1] == 0xAF, "and ends with it on");
        bool pump = false, horizontal = false, mux64 = false;
        for (std::size_t i = 0; i + 1 < n; ++i) {
            if (md::kSsd1306Init[i] == 0x8D && md::kSsd1306Init[i + 1] == 0x14) pump = true;
            if (md::kSsd1306Init[i] == 0x20 && md::kSsd1306Init[i + 1] == 0x00) horizontal = true;
            if (md::kSsd1306Init[i] == 0xA8 && md::kSsd1306Init[i + 1] == 0x3F) mux64 = true;
        }
        check(pump, "the charge pump is turned on: without it the panel stays dark");
        check(horizontal, "horizontal addressing, which the page writes rely on");
        check(mux64, "64 rows");
        check(md::kScreenI2cAddress == 0x3C, "the address LilyGO's page gives");
        bool distinct = true;
        for (int i = 0; i < md::kScreenContrastCount; ++i)
            for (int j = i + 1; j < md::kScreenContrastCount; ++j)
                if (md::kScreenContrast[i] == md::kScreenContrast[j]) distinct = false;
        check(md::kScreenContrastCount >= 2 && distinct, "the brightness key has different levels to step through");
        check(md::kScreenContrast[0] < 0x7F, "the starting brightness is below the controller's reset value");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
