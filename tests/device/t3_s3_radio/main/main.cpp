// SPDX-License-Identifier: BSD-3-Clause
//
// Radio test firmware for the LilyGO T3-S3 (ESP32-S3 + SX1262), for all three
// protocol sides. It tunes the radio to a MeshCore, a Meshtastic or a Kestrel
// setting, chosen from the console, and hands every received frame to the
// side of meshy that meshy::identify names from the radio's sync word. This
// is a test tool, not part of the library: meshy has no radio driver.
//
// Receive only by default. The firmware can put the radio into transmit only
// when built with -DMESHY_DEVICE_ALLOW_TX=1, and then only:
//
//   * on the one tuning marked for it, a frequency that is not a MeshCore
//     network's (key 1), where no node listens;
//   * at kTestTxDbm, the radio's lowest power;
//   * when a key is pressed, once per key press;
//   * the frames below: the specification author's synthetic frames, byte
//     for byte (key v), and a few frames this code builds with the same
//     pack's test identities and test channel key (key b).
//
// Those are frames for made-up nodes with published test keys. They are
// never sent on a tuning a real network uses: the transmit routine refuses.
// Auto-ACKs and relay frames meshy builds on the Meshtastic side are counted
// and discarded, never sent.
//
// A second option, -DMESHY_DEVICE_ALLOW_NET_ADVERT=1, is the opposite case:
// one real frame where a network does listen. It adds the keys T, p and A,
// which set the clock, build one signed ADVERT and send it once; the rules
// are with that code below. The two options are separate, so a build made
// for a network need not hold the test frames' transmitter at all.
//
// Console output:
//
//   MeshCore tunings   one JSON line per good frame (raw_frame_hex, RSSI,
//                      SNR, settings), readable by
//                      `meshy-meshcore-sdr decode-hex --file`, and a "# MC"
//                      line with what the frame decoder made of it
//   Meshtastic tunings "RX" and "MESH" lines in the format of
//                      ../t_display_p4_radio, so tools/replay and
//                      tools/analyze.py work on a capture
//   Kestrel tuning     the same JSON line per good frame, and a "# KS" line
//                      with the header fields; a beacon also has its
//                      signature checked. Receive only: nothing here sends
//                      a Kestrel frame.
//   everything else    lines beginning "# "
//
// A frame whose LoRa header declared no CRC reaches the loop looking like a
// good one (tests/device/common/rx_header_crc.h). On a MeshCore tuning it is
// refused: a "# ERR" line with the word no_crc and the bytes. Key h turns
// the refusal off. Where it is off, and on the other protocols' tunings, the
// frame is handed on with a "# NOCRC" line before it.
//
// A capture of a live network holds other people's traffic. Never commit one.
//
// Board wiring is from LilyGO's hardware page for the T3-S3 with SX1262
// (LilyGo-LoRa-Series, docs/en/t3_s3_sx1262/t3_s3_sx1262_hw.md, which gives
// the same pins for V1.2 and V1.3): radio SCK=5 MISO=3 MOSI=6 CS=7 RESET=8
// BUSY=34 DIO1=33. That page says nothing about the oscillator or the RF
// switch, so the firmware finds out: it starts the crystal oscillator and,
// if the radio reports that it did not start, powers a TCXO from DIO3; and
// it lets DIO2 drive the RF switch, which is how SX1262 modules without
// separate switch pins are wired. Both are printed at start-up.
//
// Radio commands, parameter codes and register addresses are from the
// Semtech SX1261/2 data sheet, Rev. 1.2 (June 2019).

#ifndef MESHY_DEVICE_ALLOW_TX
#define MESHY_DEVICE_ALLOW_TX 0
#endif
#ifndef MESHY_DEVICE_ALLOW_NET_ADVERT
#define MESHY_DEVICE_ALLOW_NET_ADVERT 0
#endif
#ifndef MESHY_DEVICE_ALLOW_CONVERSE
#define MESHY_DEVICE_ALLOW_CONVERSE 0
#endif
// Whether this build has any code that can put the radio into transmit.
#define MESHY_DEVICE_CAN_TRANSMIT (MESHY_DEVICE_ALLOW_TX || MESHY_DEVICE_ALLOW_NET_ADVERT || MESHY_DEVICE_ALLOW_CONVERSE)
// Whether it has the off-network test transmitter's way in, which the
// conversation build sends through too.
#define MESHY_DEVICE_TEST_TX (MESHY_DEVICE_ALLOW_TX || MESHY_DEVICE_ALLOW_CONVERSE)
// Whether it needs the time from the host.
#define MESHY_DEVICE_HAS_CLOCK (MESHY_DEVICE_ALLOW_NET_ADVERT || MESHY_DEVICE_ALLOW_CONVERSE)

#include <meshy/protocols.h>

#include "bootloader_random.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "esp_mac.h"
#if MESHY_DEVICE_ALLOW_CONVERSE
#include "esp_random.h"
#endif
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// The specification author's synthetic frames and the pack's test identities
// and channel key, generated at build time (make_frames.py). Data only: the
// receive-only build uses the identities for its start-up checks and has no
// code that could send the frames.
#include "test_frames.inc"

// Seeds, frames and expected values from the Kestrel specification's vector
// packs, generated at build time (make_kestrel_kat.py). Data only.
#include "kestrel_kat.inc"

#if MESHY_DEVICE_ALLOW_CONVERSE
// The small MeshCore node the conversation build runs (tests/device/common).
#include "mc_test_node.h"
#endif

// What a reception is taken for, and whether its LoRa header declared a CRC
// (tests/device/common).
#include "rx_header_crc.h"

// What the board's display shows (tests/device/common).
#include "status_screen.h"

namespace {

namespace mc = meshy::meshcore;
namespace ks = meshy::kestrel;

// ---------------- Tunings ----------------
struct Tuning {
    char            key;
    const char*     name;
    meshy::Protocol protocol;
    uint32_t        freq_hz;
    uint32_t        bw_hz;
    uint8_t         sf;
    uint8_t         cr;             // 5..8 for 4/5..4/8; used for transmit only
    uint16_t        preamble;
    uint8_t         sync_word;
    bool            test_tx;        // the test transmitter may be used here
};

// MeshCore: the fixed parts are the specification's section 5. Key 1 is a
// frequency chosen to be nobody's: it is not in any listing of MeshCore
// network settings, so test frames sent there are heard by no node. Keys 2
// and 3 are a community listing's US setting and the specification's
// default, for listening.
//
// Meshtastic: the US default channels of two presets, filled in at start-up
// from MeshSession::radioConfig().
//
// Kestrel: key k is the radio profile as the Kestrel side's radio.h has it,
// which is the specification's narrow bench profile (906.875 MHz, 250 kHz).
// Key K is the US profile RFC-0004 section 4.1 gives for use over the air:
// channel 29 of its 500 kHz grid, 917.250 MHz, SF9, CR 4/5, with the
// 16-symbol preamble of RFC-0002 section 1.1 (read on 2026-12-19 at commit
// 9d11ef6b0bba of the specification's repository). The Kestrel boards on
// the bench send on K. Both are for listening only.
Tuning g_tunings[] = {
    { '1', "mc-offnet-921",   meshy::Protocol::MeshCore,   921000000u,  62500u,  7, 5, mc::kLoRaPreambleSymbols, mc::kLoRaSyncWord, true  },
    { '2', "mc-us-ca",        meshy::Protocol::MeshCore,   910525000u,  62500u,  7, 5, mc::kLoRaPreambleSymbols, mc::kLoRaSyncWord, false },
    { '3', "mc-spec-default", meshy::Protocol::MeshCore,   mc::kDefaultFrequencyHz, mc::kDefaultBandwidthHz, mc::kDefaultSpreadingFactor,
                                                           mc::kDefaultCodingRate, mc::kLoRaPreambleSymbols, mc::kLoRaSyncWord, false },
    { 'm', "mt-mediumfast",   meshy::Protocol::Meshtastic, 0, 0, 0, 0, 0, 0, false },
    { 'l', "mt-longfast",     meshy::Protocol::Meshtastic, 0, 0, 0, 0, 0, 0, false },
    { 'k', "ks-default",      meshy::Protocol::Kestrel,    ks::kDefaultFrequencyHz, ks::kDefaultBandwidthHz, ks::kDefaultSpreadingFactor,
                                                           ks::kDefaultCodingRate, ks::kLoRaPreambleSymbols, ks::kLoRaSyncWord, false },
    { 'K', "ks-us915-500k",   meshy::Protocol::Kestrel,    917250000u, 500000u, 9, 5, 16, ks::kLoRaSyncWord, false },
};
constexpr int kTuningCount = sizeof(g_tunings) / sizeof(g_tunings[0]);

constexpr gpio_num_t kSclk = GPIO_NUM_5, kMiso = GPIO_NUM_3, kMosi = GPIO_NUM_6;
constexpr gpio_num_t kCs = GPIO_NUM_7, kReset = GPIO_NUM_8, kBusy = GPIO_NUM_34;

spi_device_handle_t g_spi = nullptr;

uint32_t nowMs() { return static_cast<uint32_t>(esp_timer_get_time() / 1000); }
void sleepMs(uint32_t ms) { vTaskDelay(pdMS_TO_TICKS(ms)); }

// ---------------- Status screen ----------------
// The board's display says which firmware this is, whether it is a build
// that can transmit, what it is tuned to, and how many frames have come in,
// so that a board running this does not look dead to someone who did not
// flash it. What is shown, and where the display's wiring and commands come
// from, is in tests/device/common/status_screen.h; here are only the I2C
// calls. If nothing answers at the display's address the firmware says so
// once and carries on without it.
//
// The receive loop sends at most one changed page of the display each time
// round, about 4 ms of bus traffic, so the radio is never left unread for
// longer than that on the display's account. Key o turns the display off
// and on, for a run where its supply or its bus is to be ruled out as a
// source of noise; key f turns the picture round, for a board whose panel
// is mounted the other way up; key d steps its brightness.
constexpr gpio_num_t kOledSda = GPIO_NUM_18, kOledScl = GPIO_NUM_17;

#if MESHY_DEVICE_ALLOW_NET_ADVERT
constexpr char kBuildName[] = "NET ADVERT";
#elif MESHY_DEVICE_ALLOW_CONVERSE
constexpr char kBuildName[] = "CONVERSE";
#elif MESHY_DEVICE_ALLOW_TX
constexpr char kBuildName[] = "TEST TX";
#else
constexpr char kBuildName[] = "RX ONLY";
#endif

i2c_master_dev_handle_t   g_oled = nullptr;
meshy_device::ScreenState g_screen;
meshy_device::FrameBuffer g_fb;                                 // what should be on the display
uint8_t  g_fb_shown[meshy_device::kScreenBytes];                // what was last sent to it
bool     g_page_known[meshy_device::kScreenPages] = {};         // false: that page has to be sent whatever it holds
bool     g_screen_lit = true, g_screen_turned = false;
int      g_screen_contrast = 0;                                 // index into kScreenContrast
uint32_t g_screen_drawn_ms = 0, g_screen_rx_ms = 0, g_screen_errors = 0;

bool oledCommands(const uint8_t* c, size_t n) {
    uint8_t buf[1 + sizeof meshy_device::kSsd1306Init];
    if (g_oled == nullptr || n > sizeof buf - 1) return false;
    buf[0] = meshy_device::kSsd1306ControlCommands;
    std::memcpy(buf + 1, c, n);
    return i2c_master_transmit(g_oled, buf, n + 1, 50) == ESP_OK;
}

bool oledSendPage(int page) {
    const uint8_t where[] = { meshy_device::kSsd1306SetColumns, 0, meshy_device::kScreenWidth - 1,
                              meshy_device::kSsd1306SetPages, (uint8_t)page, (uint8_t)page };
    uint8_t buf[1 + meshy_device::kScreenWidth];
    buf[0] = meshy_device::kSsd1306ControlData;
    std::memcpy(buf + 1, g_fb.bytes + page * meshy_device::kScreenWidth, meshy_device::kScreenWidth);
    return oledCommands(where, sizeof where) && i2c_master_transmit(g_oled, buf, sizeof buf, 50) == ESP_OK;
}

// Brings the frame buffer up to date. No bus traffic.
void screenRender() {
    uint32_t now = nowMs();
    g_screen.heartbeat = ((now / 1000u) & 1u) != 0;
    g_screen.rx_mark   = g_screen_rx_ms != 0 && now - g_screen_rx_ms < 400;
    meshy_device::renderScreen(g_screen, g_fb);
}

// Sends the first page that differs from what the display holds. True if a
// page was sent.
bool screenSendOnePage() {
    if (g_oled == nullptr || !g_screen_lit) return false;
    const int w = meshy_device::kScreenWidth;
    for (int page = 0; page < meshy_device::kScreenPages; ++page) {
        if (g_page_known[page] && std::memcmp(g_fb.bytes + page * w, g_fb_shown + page * w, w) == 0) continue;
        if (oledSendPage(page)) {
            std::memcpy(g_fb_shown + page * w, g_fb.bytes + page * w, w);
            g_page_known[page] = true;
            g_screen_errors = 0;
        } else if (++g_screen_errors >= 20) {
            std::printf("# SCREEN given up: the display stopped answering\n");
            g_oled = nullptr;
        }
        return true;
    }
    return false;
}

// The whole picture at once, for the moments outside the receive loop:
// start-up, a failure, and between the frames of a long transmit run.
void screenShowNow() {
    if (g_oled == nullptr) return;
    screenRender();
    for (int i = 0; i < meshy_device::kScreenPages && screenSendOnePage(); ++i) {}
}

// Once round the receive loop.
void screenService() {
    if (g_oled == nullptr) return;
    uint32_t now = nowMs();
    if (now - g_screen_drawn_ms >= 200) { g_screen_drawn_ms = now; screenRender(); }
    screenSendOnePage();
}

bool screenContrast(int level) {
    const uint8_t c[] = { meshy_device::kSsd1306SetContrast, meshy_device::kScreenContrast[level] };
    return oledCommands(c, sizeof c);
}

void screenStart() {
    g_screen.build        = kBuildName;
    g_screen.can_transmit = MESHY_DEVICE_CAN_TRANSMIT != 0;
    i2c_master_bus_config_t bc = {};
    bc.i2c_port = I2C_NUM_0; bc.sda_io_num = kOledSda; bc.scl_io_num = kOledScl;
    bc.clk_source = I2C_CLK_SRC_DEFAULT; bc.glitch_ignore_cnt = 7; bc.flags.enable_internal_pullup = 1;
    i2c_master_bus_handle_t bus = nullptr;
    if (i2c_new_master_bus(&bc, &bus) != ESP_OK) { std::printf("# SCREEN none: the I2C bus did not start\n"); return; }
    if (i2c_master_probe(bus, meshy_device::kScreenI2cAddress, 50) != ESP_OK) {
        std::printf("# SCREEN none: nothing answers at 0x%02x on SDA=%d SCL=%d\n", meshy_device::kScreenI2cAddress, (int)kOledSda, (int)kOledScl);
        return;
    }
    i2c_device_config_t dc = {};
    dc.dev_addr_length = I2C_ADDR_BIT_LEN_7; dc.device_address = meshy_device::kScreenI2cAddress; dc.scl_speed_hz = 400000;
    if (i2c_master_bus_add_device(bus, &dc, &g_oled) != ESP_OK) { g_oled = nullptr; std::printf("# SCREEN none: the display could not be added to the bus\n"); return; }
    if (!oledCommands(meshy_device::kSsd1306Init, sizeof meshy_device::kSsd1306Init) || !screenContrast(g_screen_contrast)) {
        g_oled = nullptr;
        std::printf("# SCREEN none: the display did not take its start-up commands\n");
        return;
    }
    std::printf("# SCREEN ssd1306 at 0x%02x on SDA=%d SCL=%d, showing \"MESHY %s\" (key o off/on, key f turn the picture round, key d brightness)\n",
                meshy_device::kScreenI2cAddress, (int)kOledSda, (int)kOledScl, kBuildName);
    screenShowNow();
}

void screenLit(bool lit) {
    g_screen_lit = lit;
    const uint8_t c = lit ? meshy_device::kSsd1306DisplayOn : meshy_device::kSsd1306DisplayOff;
    bool ok = oledCommands(&c, 1);
    std::printf("# SCREEN %s%s\n", lit ? "on" : "off", g_oled == nullptr ? " (no display)" : ok ? "" : " (the display did not answer)");
}

void screenDim() {
    g_screen_contrast = (g_screen_contrast + 1) % meshy_device::kScreenContrastCount;
    bool ok = screenContrast(g_screen_contrast);
    std::printf("# SCREEN brightness 0x%02x%s\n", meshy_device::kScreenContrast[g_screen_contrast],
                g_oled == nullptr ? " (no display)" : ok ? "" : " (the display did not answer)");
}

void screenTurn() {
    g_screen_turned = !g_screen_turned;
    bool ok = g_screen_turned ? oledCommands(meshy_device::kSsd1306Turned, sizeof meshy_device::kSsd1306Turned)
                              : oledCommands(meshy_device::kSsd1306Upright, sizeof meshy_device::kSsd1306Upright);
    // The segment re-map applies to what is written afterwards, so every page goes again.
    for (bool& known : g_page_known) known = false;
    std::printf("# SCREEN %s%s\n", g_screen_turned ? "turned" : "upright", g_oled == nullptr ? " (no display)" : ok ? "" : " (the display did not answer)");
}

// ---------------- SX1262 ----------------
bool waitBusy(uint32_t timeout_ms = 200) {
    uint32_t t0 = nowMs();
    while (gpio_get_level(kBusy)) {
        if (nowMs() - t0 > timeout_ms) return false;
        esp_rom_delay_us(50);
    }
    return true;
}

// One SPI transaction of up to 48 bytes; rx may be null.
bool xfer(const uint8_t* tx, uint8_t* rx, size_t n) {
    if (n > 48 || !waitBusy()) return false;
    uint8_t txb[48] = {0}, rxb[48] = {0};
    std::memcpy(txb, tx, n);
    spi_transaction_t t = {};
    t.length = 8 * n;
    t.tx_buffer = txb;
    t.rx_buffer = rxb;
    if (spi_device_polling_transmit(g_spi, &t) != ESP_OK) return false;
    if (rx) std::memcpy(rx, rxb, n);
    return true;
}
bool cmd(std::initializer_list<uint8_t> bytes) {
    uint8_t b[48]; size_t n = 0;
    for (uint8_t x : bytes) b[n++] = x;
    return xfer(b, nullptr, n);
}
uint8_t getStatus() { uint8_t t[2] = {0xC0, 0}, r[2] = {0}; xfer(t, r, 2); return r[1]; }
uint16_t getErrors() { uint8_t t[4] = {0x17, 0, 0, 0}, r[4] = {0}; xfer(t, r, 4); return (uint16_t)((r[2] << 8) | r[3]); }
uint16_t getIrq() { uint8_t t[4] = {0x12, 0, 0, 0}, r[4] = {0}; xfer(t, r, 4); return (uint16_t)((r[2] << 8) | r[3]); }
void clearIrq(uint16_t m) { cmd({0x02, (uint8_t)(m >> 8), (uint8_t)m}); }
bool readReg(uint16_t addr, uint8_t* out, size_t n) {
    uint8_t t[48] = {0x1D, (uint8_t)(addr >> 8), (uint8_t)addr, 0}, r[48] = {0};
    if (n > 40 || !xfer(t, r, 4 + n)) return false;
    std::memcpy(out, r + 4, n);
    return true;
}
bool writeReg(uint16_t addr, const uint8_t* data, size_t n) {
    uint8_t t[48] = {0x0D, (uint8_t)(addr >> 8), (uint8_t)addr};
    if (n > 40) return false;
    std::memcpy(t + 3, data, n);
    return xfer(t, nullptr, 3 + n);
}
bool readRssiInst(float* out) {
    uint8_t t[3] = {0x15, 0, 0}, r[3] = {0};
    if (!xfer(t, r, 3)) return false;
    *out = -0.5f * r[2];
    return true;
}
float rssiInst() { float v = -200.0f; readRssiInst(&v); return v; }
bool readBuffer(uint8_t offset, uint8_t* out, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t chunk = (n - done > 40) ? 40 : (n - done);
        uint8_t t[48] = {0x1E, (uint8_t)(offset + done), 0}, r[48] = {0};
        if (!xfer(t, r, 3 + chunk)) return false;
        std::memcpy(out + done, r + 3, chunk);
        done += chunk;
    }
    return true;
}
#if MESHY_DEVICE_CAN_TRANSMIT
bool writeBuffer(const uint8_t* data, size_t n) {
    size_t done = 0;
    while (done < n) {
        size_t chunk = (n - done > 40) ? 40 : (n - done);
        uint8_t t[48] = {0x0E, (uint8_t)done};
        std::memcpy(t + 2, data + done, chunk);
        if (!xfer(t, nullptr, 2 + chunk)) return false;
        done += chunk;
    }
    return true;
}
#endif

struct RadioState { bool tcxo = false; char version[17] = {0}; };
RadioState g_radio;
bool g_dcdc = true;                     // SetRegulatorMode: DC-DC at start-up; key g switches
bool g_log_every_restart = false;       // key x: print every receiver restart, not only the first five

bool boardInit() {
    gpio_config_t in = {};
    in.pin_bit_mask = 1ULL << kBusy; in.mode = GPIO_MODE_INPUT;
    gpio_config(&in);
    gpio_config_t out = {};
    out.pin_bit_mask = 1ULL << kReset; out.mode = GPIO_MODE_OUTPUT;
    gpio_config(&out);
    gpio_set_level(kReset, 0);                          // hold the radio in reset
    sleepMs(5);
    gpio_set_level(kReset, 1);
    sleepMs(20);

    spi_bus_config_t sb = {};
    sb.mosi_io_num = kMosi; sb.miso_io_num = kMiso; sb.sclk_io_num = kSclk; sb.quadwp_io_num = -1; sb.quadhd_io_num = -1;
    if (spi_bus_initialize(SPI2_HOST, &sb, SPI_DMA_DISABLED) != ESP_OK) { std::printf("# BOARD spi bus init failed\n"); return false; }
    spi_device_interface_config_t sd = {};
    sd.mode = 0; sd.clock_speed_hz = 2 * 1000 * 1000; sd.spics_io_num = kCs; sd.queue_size = 1;
    if (spi_bus_add_device(SPI2_HOST, &sd, &g_spi) != ESP_OK) { std::printf("# BOARD spi device add failed\n"); return false; }
    std::printf("# BOARD busy pin after reset: %d (0 = radio ready)\n", gpio_get_level(kBusy));
    return true;
}

bool radioInit() {
    if (!waitBusy(500)) { std::printf("# RADIO busy stuck high after reset\n"); return false; }
    cmd({0x80, 0x00});                                  // SetStandby(STDBY_RC)
    uint8_t st = getStatus();
    readReg(0x0320, reinterpret_cast<uint8_t*>(g_radio.version), 16);
    for (int i = 0; i < 16; ++i) if (g_radio.version[i] < 32 || g_radio.version[i] > 126) g_radio.version[i] = (g_radio.version[i] == 0) ? ' ' : '?';
    std::printf("# RADIO status=0x%02x (mode %u) version='%s' errors_at_boot=0x%04x\n", st, (st >> 4) & 7, g_radio.version, getErrors());
    if (std::strncmp(g_radio.version, "SX126", 5) != 0) { std::printf("# RADIO this does not look like an SX126x\n"); return false; }

    // Oscillator: try plain crystal first. If the XOSC does not start, the module has a TCXO fed from DIO3.
    cmd({0x07, 0x00, 0x00});                            // ClearDeviceErrors
    cmd({0x80, 0x01});                                  // SetStandby(STDBY_XOSC)
    sleepMs(10);
    uint16_t errors_xosc = getErrors();
    std::printf("# RADIO errors after STDBY_XOSC without TCXO control: 0x%04x%s\n", errors_xosc, (errors_xosc & 0x0020) ? " (XOSC_START_ERR)" : "");
    if (errors_xosc & 0x0020) {
        g_radio.tcxo = true;
        cmd({0x80, 0x00});
        cmd({0x07, 0x00, 0x00});
        cmd({0x97, 0x02, 0x00, 0x01, 0x40});            // SetDIO3AsTcxoCtrl(1.8 V, 320 * 15.625 us = 5 ms)
        cmd({0x80, 0x01});
        sleepMs(10);
        std::printf("# RADIO errors after STDBY_XOSC with DIO3 TCXO 1.8 V: 0x%04x\n", getErrors());
    }
    cmd({0x80, 0x00});
    cmd({0x96, 0x01});                                  // SetRegulatorMode(DC-DC), data sheet 13.1.4
    cmd({0x9D, 0x01});                                  // SetDIO2AsRfSwitchCtrl(enable)
    cmd({0x89, 0x7F});                                  // Calibrate(all)
    waitBusy(500);
    cmd({0x8A, 0x01});                                  // SetPacketType(LoRa)
    cmd({0x8F, 0x00, 0x00});                            // SetBufferBaseAddress(tx 0, rx 0)
    const uint8_t boosted = 0x96;                       // register table: Rx Gain 0x08AC, 0x96 = boosted
    writeReg(0x08AC, &boosted, 1);
    uint16_t errors_final = getErrors();
    std::printf("# RADIO oscillator: %s; RF switch on DIO2; errors after calibration: 0x%04x\n", g_radio.tcxo ? "TCXO on DIO3" : "crystal", errors_final);
    return true;
}

// ---------------- Receiver watchdog ----------------
//
// Left alone in continuous receive near another transmitter, this radio
// goes deaf. Between one reading and the next, 5 ms apart, GetRssiInst
// steps up by about 15 dB (-92 to -77 dBm at 62.5 kHz on this board) and
// stays there, with no interrupt pending and the chip still reporting
// receive mode, and from then on only strong frames get through. What sets
// it off is a node a few metres away transmitting on another frequency,
// megahertz from this one: nearly every such transmission does it, and the
// floor stays up after the transmission has ended. Where this board sits
// that is every few seconds. Sending SetRx again changes nothing;
// SetStandby and then SetRx puts it right at once. Before this watchdog the
// board heard 4 frames in an hour on a network that gives it several a
// minute. docs/VALIDATION.md has the measurements.
//
// The data sheet does not describe this. The nearest it comes is section
// 13.4.9: in LoRa mode the modem locks as soon as it detects a LoRa symbol,
// which can be a false detection. Its remedy there, SetLoRaSymbNumTimeout,
// was tried and is not one for continuous receive: with a symbol count set
// the chip raises Timeout and drops to standby every time that many symbols
// pass with nothing detected, about every 23 ms here.
//
// So the receive loop watches the floor itself and starts reception again,
// through standby, when it has sat 8 dB or more above the quietest seen on
// this tuning for two blocks of readings (about 0.3 s), steadily, with no
// frame arriving. It does the same when a preamble has been detected and,
// after the longest frame this tuning can carry, neither a frame nor an
// error has followed. A restart costs a few milliseconds, so a channel
// whose floor really has risen only costs restarts; they are counted, and
// printed for the first few. Key w turns the watchdog off and on, to see
// the difference; key r restarts reception by hand.
struct RxWatch {
    bool     on = true;
    float    baseline = 0.0f;           // quietest steady floor seen on this tuning, dBm; 0 = none yet
    float    sum = 0.0f, lo = 0.0f, hi = -200.0f;
    int      n = 0;                     // readings in the block being gathered
    uint32_t last_sample_ms = 0;
    int      high_blocks = 0;
    int      deaf_start_blocks = 0;     // consecutive steady blocks with baseline above kWatchDeafFloorDb
    uint32_t preamble_ms = 0;           // when a preamble was first seen without an end; 0 = none
    uint32_t restarts_floor = 0, restarts_preamble = 0;
    uint32_t deaf_ms = 0;               // time spent with the floor up, watchdog on or off
};
RxWatch g_watch;

constexpr int   kWatchBlock       = 30;     // readings per block, one every 5 ms
constexpr float kWatchRiseDb      = 8.0f;
constexpr float kWatchSteadyDb    = 4.0f;   // a block whose readings spread more than this is not a floor
constexpr float kWatchDeafFloorDb = -82.0f; // a steady floor warmer than this on 62.5-250 kHz indicates a deaf-start lockup

void watchNewTuning() {
    RxWatch fresh;
    fresh.on = g_watch.on;
    g_watch = fresh;
}

#if MESHY_DEVICE_CAN_TRANSMIT
// Clear in-progress block / preamble accumulators while preserving the learned
// quiet noise-floor baseline (used when returning to RX right after a TX).
void watchResetTransient() {
    g_watch.sum = 0.0f; g_watch.lo = 0.0f; g_watch.hi = -200.0f; g_watch.n = 0;
    g_watch.high_blocks = 0;
    g_watch.deaf_start_blocks = 0;
    g_watch.preamble_ms = 0;
}
#endif

// Time on the air of the longest frame (255 bytes) on this tuning, with a
// quarter added. Data sheet 6.1.4, explicit header, CRC on. Explicit-header RX
// decodes any incoming coding rate (4/5..4/8), so compute using worst-case 4/8.
uint32_t maxAirtimeMs(const Tuning& t) {
    uint32_t symbol_us = (uint32_t)(((uint64_t)1000000u << t.sf) / t.bw_hz);
    uint32_t de = (symbol_us >= 16380u) ? 2u : 0u;
    uint32_t num = 8u * 255u + 28u + 16u - 4u * t.sf;
    uint32_t den = 4u * (t.sf - de);
    uint32_t payload_symbols = 8u + ((num + den - 1u) / den) * 8u;
    uint64_t us = (uint64_t)(t.preamble + 5u + payload_symbols) * symbol_us;
    return (uint32_t)(us * 5u / 4000u) + 100u;
}

// Standby, then receive again.
void restartReceive(const char* why, float level, bool print) {
    if (print || g_log_every_restart) {
        std::printf("# RXRESTART t=%" PRIu32 " reason=%s level=%.1f baseline=%.1f\n", nowMs(), why, (double)level, (double)g_watch.baseline);
    }
    clearIrq(0xFFFF);
    cmd({0x80, 0x00});                                  // SetStandby(STDBY_RC)
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    g_watch.sum = 0.0f; g_watch.lo = 0.0f; g_watch.hi = -200.0f; g_watch.n = 0;
    g_watch.high_blocks = 0;
    g_watch.deaf_start_blocks = 0;
    g_watch.preamble_ms = 0;
}

// Called once per turn of the receive loop, after any finished frame has
// been read and its interrupt bits cleared. `irq` is what the radio reported
// this turn.
void watchReceiver(const Tuning& t, uint16_t irq) {
    RxWatch& w = g_watch;
    uint32_t now = nowMs();
    bool in_frame = (irq & (0x0004 | 0x0010)) != 0 && (irq & (0x0002 | 0x0020 | 0x0040)) == 0;

    if (in_frame) { if (w.preamble_ms == 0) w.preamble_ms = now ? now : 1; }
    else          w.preamble_ms = 0;
    if (w.on && w.preamble_ms != 0 && now - w.preamble_ms > maxAirtimeMs(t)) {
        restartReceive("preamble_without_frame", rssiInst(), ++w.restarts_preamble <= 5);
        return;
    }

    if (now - w.last_sample_ms < 5) return;
    w.last_sample_ms = now;
    float r = 0.0f;
    if (!readRssiInst(&r)) return;                                                      // ignore transient SPI failure
    if (in_frame) { w.sum = 0.0f; w.lo = 0.0f; w.hi = -200.0f; w.n = 0; return; }     // a frame's power is not the floor
    w.sum += r;
    if (r < w.lo) w.lo = r;
    if (r > w.hi) w.hi = r;
    if (++w.n < kWatchBlock) return;
    float avg = w.sum / (float)w.n;
    bool steady = (w.hi - w.lo) <= kWatchSteadyDb;
    w.sum = 0.0f; w.lo = 0.0f; w.hi = -200.0f; w.n = 0;
    if (!steady) { w.high_blocks = 0; w.deaf_start_blocks = 0; return; }
    if (w.baseline == 0.0f || avg < w.baseline) w.baseline = avg;
    // Guard against a tuning that started already latched deaf (baseline > -82 dBm):
    // after 3 consecutive steady blocks above the sanity ceiling, restart RX and
    // re-learn the true quiet floor.
    if (w.baseline > kWatchDeafFloorDb) {
        w.deaf_ms += (uint32_t)(kWatchBlock * 5);
        if (++w.deaf_start_blocks >= 3 && w.on) {
            w.baseline = 0.0f;
            restartReceive("high_baseline", avg, ++w.restarts_floor <= 5);
        }
        return;
    }
    w.deaf_start_blocks = 0;
    if (avg < w.baseline + kWatchRiseDb) { w.high_blocks = 0; return; }

    w.deaf_ms += (uint32_t)(kWatchBlock * 5);
    if (++w.high_blocks < 2) return;
    if (!w.on) return;                                  // watchdog off: counted, not acted on
    restartReceive("floor", avg, ++w.restarts_floor <= 5);
}

// Data sheet Table 13-48, LoRa ModParam2. A bandwidth not listed is refused.
bool bandwidthCode(uint32_t bw_hz, uint8_t* code) {
    switch (bw_hz) {
        case  62500u: *code = 0x03; return true;
        case 125000u: *code = 0x04; return true;
        case 250000u: *code = 0x05; return true;
        case 500000u: *code = 0x06; return true;
        default:      return false;
    }
}

// Program the modem and start continuous receive.
bool radioListen(const Tuning& t) {
    uint8_t bw = 0;
    if (!bandwidthCode(t.bw_hz, &bw)) { std::printf("# RADIO bandwidth %" PRIu32 " Hz is not supported; not retuned\n", t.bw_hz); return false; }
    if (t.freq_hz < 902000000u || t.freq_hz > 928000000u) { std::printf("# RADIO %" PRIu32 " Hz is outside 902-928 MHz; not retuned\n", t.freq_hz); return false; }
    if (t.sf < 5 || t.sf > 12 || t.cr < 5 || t.cr > 8) { std::printf("# RADIO spreading factor or coding rate out of range; not retuned\n"); return false; }

    cmd({0x80, 0x00});                                  // standby
    cmd({0x98, 0xE1, 0xE9});                            // CalibrateImage(902..928 MHz), data sheet 9.2.1
    waitBusy(500);
    uint32_t frf = (uint32_t)(((uint64_t)t.freq_hz << 25) / 32000000ULL);
    cmd({0x86, (uint8_t)(frf >> 24), (uint8_t)(frf >> 16), (uint8_t)(frf >> 8), (uint8_t)frf});
    // Low data rate optimisation when the symbol lasts 16.38 ms or more (data sheet 13.4.5.2).
    uint32_t symbol_us = (uint32_t)(((uint64_t)1000000u << t.sf) / t.bw_hz);
    uint8_t ldro = (symbol_us >= 16380u) ? 1 : 0;
    cmd({0x8B, t.sf, bw, (uint8_t)(t.cr - 4), ldro});                                       // SetModulationParams
    cmd({0x8C, (uint8_t)(t.preamble >> 8), (uint8_t)t.preamble, 0x00, 0xFF, 0x01, 0x00});    // explicit header, max len, CRC on, standard IQ
    // One-byte LoRa sync word 0xXY maps to the register pair 0xX4 0xY4.
    uint8_t sw[2] = { (uint8_t)((t.sync_word & 0xF0) | 0x04), (uint8_t)(((t.sync_word & 0x0F) << 4) | 0x04) };
    writeReg(0x0740, sw, 2);
    uint8_t iq = 0; readReg(0x0736, &iq, 1); iq |= 0x04; writeReg(0x0736, &iq, 1);         // section 15.4: bit 2 set for standard IQ
    const uint16_t mask = 0x0002 | 0x0020 | 0x0040;     // RxDone | HeaderErr | CrcErr
    const uint16_t status_mask = mask | 0x0004 | 0x0010; // also latch PreambleDetected and HeaderValid: the watchdog and listen-before-talk read them
    cmd({0x08, (uint8_t)(status_mask >> 8), (uint8_t)status_mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    sleepMs(5);
    uint8_t back[2] = {0}; readReg(0x0740, back, 2);
    uint8_t st = getStatus();
    bool sync_ok = back[0] == sw[0] && back[1] == sw[1];
    watchNewTuning();
    std::printf("# RADIO tuned '%s' (%s) %" PRIu32 " Hz (frf=0x%08" PRIx32 ") bw=%" PRIu32 " Hz (code 0x%02x) sf=%u cr=4/%u symbol=%" PRIu32 " us ldro=%u preamble=%u "
                "sync=0x%02x->reg %02x%02x readback %02x%02x (%s); status=0x%02x (mode %u, 5 = RX) errors=0x%04x\n",
                t.name, meshy::to_string(t.protocol), t.freq_hz, frf, t.bw_hz, bw, t.sf, t.cr, symbol_us, ldro, t.preamble, t.sync_word,
                sw[0], sw[1], back[0], back[1], sync_ok ? "ok" : "MISMATCH", st, (st >> 4) & 7, getErrors());
    return ((st >> 4) & 7) == 5 && sync_ok;
}

void printHex(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]); }
bool sameBytes(const uint8_t* a, const uint8_t* b, size_t n) { return std::memcmp(a, b, n) == 0; }

#if MESHY_DEVICE_CAN_TRANSMIT
// Fast return to continuous receive on the same tuning after TX finishes (< 1 ms):
// avoids re-running CalibrateImage/sleepMs(5) while nearby repeaters may already
// be starting their retransmission, and preserves the watchdog's learned noise-floor
// baseline so a post-TX deaf latch is still caught immediately.
bool radioResumeRx(const Tuning& t) {
    // Use STDBY_XOSC (0x01) rather than STDBY_RC (0x00) so a DIO3-powered TCXO
    // stays warm across TX->RX turnaround instead of paying a 5 ms cold restart.
    cmd({0x80, 0x01});                                  // SetStandby(STDBY_XOSC)
    cmd({0x8C, (uint8_t)(t.preamble >> 8), (uint8_t)t.preamble, 0x00, 0xFF, 0x01, 0x00});
    const uint16_t mask = 0x0002 | 0x0020 | 0x0040;     // RxDone | HeaderErr | CrcErr
    const uint16_t status_mask = mask | 0x0004 | 0x0010; // also latch PreambleDetected and HeaderValid
    cmd({0x08, (uint8_t)(status_mask >> 8), (uint8_t)status_mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    waitBusy(50);
    watchResetTransient();
    uint8_t st = getStatus();
    return ((st >> 4) & 7) == 5;
}

// Transmit one frame on tuning `t` at `dbm`, then return to continuous
// receive there. This routine has no say in what may be sent where: each of
// the two callers below has its own rule and checks it first, and nothing
// else calls this.
// Returns 1 if sent, 0 if the radio timed out, -1 if the channel was in use
// (try again), -2 if refused.
int radioTransmitRaw(const Tuning& t, const uint8_t* frame, size_t len, int8_t dbm) {
    if (frame == nullptr || len < 2 || len > 255) { std::printf("# TX refused: bad length %u\n", (unsigned)len); return -2; }
    if (dbm < -9 || dbm > 22) { std::printf("# TX refused: %d dBm is outside the SX1262's range\n", dbm); return -2; }

    // Listen before talk: 300 ms with no preamble or header seen. A frame
    // that finishes arriving meanwhile is the caller's to read first, and a
    // channel that does not go quiet in 5 s is not talked over.
    uint32_t t0 = nowMs();
    int quiet = 0;
    clearIrq(0x0004 | 0x0010);
    while (quiet < 30 && nowMs() - t0 < 5000) {
        uint16_t irq = getIrq();
        if (irq & (0x0002 | 0x0020 | 0x0040)) return -1;
        bool busy = (irq & (0x0004 | 0x0010)) != 0;
        if (busy) clearIrq(0x0004 | 0x0010);
        quiet = busy ? 0 : quiet + 1;
        sleepMs(10);
    }
    if (quiet < 30) return -1;

    cmd({0x80, 0x00});                                                   // standby
    cmd({0x8C, (uint8_t)(t.preamble >> 8), (uint8_t)t.preamble, 0x00, (uint8_t)len, 0x01, 0x00});
    if (!writeBuffer(frame, len)) {
        if (!radioResumeRx(t)) radioListen(t);
        return 0;
    }
    // Data sheet 15.1: bit 2 of 0x0889 set for any LoRa bandwidth other than 500 kHz.
    uint8_t q = 0; readReg(0x0889, &q, 1);
    q = (t.bw_hz == 500000u) ? (uint8_t)(q & ~0x04) : (uint8_t)(q | 0x04);
    writeReg(0x0889, &q, 1);
    cmd({0x95, 0x04, 0x07, 0x00, 0x01});                                 // SetPaConfig: SX1262
    const uint8_t ocp_140ma = 0x38;                                      // data sheet Table 12-1 / 13.1.14: 140 mA OCP for +22 dBm PA
    writeReg(0x08E7, &ocp_140ma, 1);
    cmd({0x8E, (uint8_t)dbm, 0x04});                                     // SetTxParams: power, 200 us ramp
    uint8_t clamp = 0; readReg(0x08D8, &clamp, 1); clamp |= 0x1E; writeReg(0x08D8, &clamp, 1);   // data sheet 15.2: TX clamp
    const uint16_t mask = 0x0001 | 0x0200;                               // TxDone | Timeout
    cmd({0x08, (uint8_t)(mask >> 8), (uint8_t)mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    int64_t u0 = esp_timer_get_time();
    cmd({0x83, 0x02, 0xEE, 0x00});                                       // SetTx, timeout 3 s
    uint16_t irq = 0;
    while (((irq = getIrq()) & mask) == 0 && esp_timer_get_time() - u0 < 4000000) sleepMs(1);
    int64_t u1 = esp_timer_get_time();
    uint16_t errs = getErrors();
    clearIrq(0xFFFF);
    // Return to RX immediately before printing over USB-CDC so no early repeater echo is missed.
    if (!radioResumeRx(t)) radioListen(t);
    std::printf("# TXDONE irq=0x%04x %s on_air_ms=%" PRId64 " power_dbm=%d errors=0x%04x\n", irq,
                (irq & 0x0001) ? "tx_done" : "TIMEOUT", (u1 - u0) / 1000, dbm, errs);
    if (irq & 0x0001) ++g_screen.tx;
    screenShowNow();
    return (irq & 0x0001) ? 1 : 0;
}
#endif // MESHY_DEVICE_CAN_TRANSMIT

#if MESHY_DEVICE_TEST_TX
// The only power the test transmitter uses: the SX1262's minimum.
constexpr int8_t kTestTxDbm = -9;

// The test transmitter's way in, and the rule this firmware exists to keep:
// test frames go out only on the tuning set aside for them.
int radioTransmit(const Tuning& t, const uint8_t* frame, size_t len) {
    if (!t.test_tx || t.protocol != meshy::Protocol::MeshCore || t.freq_hz != 921000000u) {
        std::printf("# TX refused: the test transmitter works only on the off-network tuning (key 1), not on '%s'\n", t.name);
        return -2;
    }
    return radioTransmitRaw(t, frame, len, kTestTxDbm);
}

// Send one test frame, retrying while the channel is busy, and print it.
bool sendTestFrame(const Tuning& t, const char* label, const uint8_t* frame, size_t len) {
    int r = -1;
    for (int attempt = 0; attempt < 5 && r == -1; ++attempt) r = radioTransmit(t, frame, len);
    std::printf("# TX label=%s len=%u sent=%d hex=", label, (unsigned)len, r);
    printHex(frame, len);
    std::printf("\n");
    return r == 1;
}
#endif // MESHY_DEVICE_TEST_TX

#if MESHY_DEVICE_ALLOW_TX
void sendVectorFrames(const Tuning& t) {
    int sent = 0;
    for (size_t i = 0; i < kVectorFrameCount; ++i) {
        if (sendTestFrame(t, kVectorFrames[i].label, kVectorFrames[i].bytes, kVectorFrames[i].len)) ++sent;
        sleepMs(1200);
    }
    std::printf("# TXSET vectors sent=%d of %u\n", sent, (unsigned)kVectorFrameCount);
}

// Frames built here, on the device, by meshy's MeshCore side, with the
// pack's test identities and test channel key.
void sendBuiltFrames(const Tuning& t) {
    int built = 0, sent = 0;
    uint8_t air[mc::kMaxFrameSize];
    size_t  air_len = 0;
    const uint32_t ts = 1765238400u;                    // a fixed time, so a run can be compared with the next

    // 1. A channel text message on the test channel.
    {
        const char text[] = "meshy-t3s3: channel test";
        mc::TxtMsgPlaintext msg;
        msg.timestamp = ts;
        msg.txt_type  = static_cast<uint8_t>(mc::TxtType::Plain);
        msg.body      = mc::const_byte_span{ reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1 };
        uint8_t pt[mc::kTxtMsgMaxPlaintext], payload[mc::kMaxPacketPayload], secret[32], hash = 0;
        size_t  pt_len = 0, payload_len = 0;
        mc::const_byte_span psk{ kTestChannelPsk, sizeof(kTestChannelPsk) };
        mc::Frame f;
        f.route_type   = static_cast<uint8_t>(mc::RouteType::Flood);
        f.payload_type = static_cast<uint8_t>(mc::PayloadType::GrpTxt);
        bool ok = mc::encode_txt_msg_plaintext(msg, mc::byte_span{ pt, sizeof(pt) }, &pt_len) == mc::Status::Ok
               && mc::channel_secret_from_psk(psk, secret) == mc::Status::Ok
               && mc::channel_hash_from_psk(psk, hash) == mc::Status::Ok
               && mc::chan_enc_encrypt(secret, hash, mc::const_byte_span{ pt, pt_len }, mc::byte_span{ payload, sizeof(payload) }, &payload_len) == mc::Status::Ok;
        f.payload = mc::const_byte_span{ payload, payload_len };
        ok = ok && mc::encode_frame(f, mc::byte_span{ air, sizeof(air) }, &air_len) == mc::Status::Ok;
        std::printf("# BUILD grp_txt_test_channel %s\n", ok ? "ok" : "FAILED");
        if (ok) { ++built; if (sendTestFrame(t, "built_grp_txt_test_channel", air, air_len)) ++sent; sleepMs(1200); }
    }

    // 2. A direct text message from test identity alice to test identity
    //    bob, and 3. the acknowledgement bob would send for it.
    {
        const char text[] = "hello bob, from a T3-S3";
        mc::TxtMsgPlaintext msg;
        msg.timestamp = ts + 1;
        msg.txt_type  = static_cast<uint8_t>(mc::TxtType::Plain);
        msg.body      = mc::const_byte_span{ reinterpret_cast<const uint8_t*>(text), sizeof(text) - 1 };
        uint8_t pt[mc::kTxtMsgMaxPlaintext], payload[mc::kMaxPacketPayload];
        size_t  pt_len = 0, payload_len = 0;
        mc::Frame f;
        f.route_type   = static_cast<uint8_t>(mc::RouteType::Flood);
        f.payload_type = static_cast<uint8_t>(mc::PayloadType::TxtMsg);
        bool ok = mc::encode_txt_msg_plaintext(msg, mc::byte_span{ pt, sizeof(pt) }, &pt_len) == mc::Status::Ok
               && mc::pair_enc_encrypt(kTestAliceSeed, kTestBobPub, mc::identity_hash(kTestBobPub), mc::identity_hash(kTestAlicePub),
                                       mc::const_byte_span{ pt, pt_len }, mc::byte_span{ payload, sizeof(payload) }, &payload_len) == mc::Status::Ok;
        f.payload = mc::const_byte_span{ payload, payload_len };
        ok = ok && mc::encode_frame(f, mc::byte_span{ air, sizeof(air) }, &air_len) == mc::Status::Ok;
        std::printf("# BUILD txt_msg_alice_to_bob %s\n", ok ? "ok" : "FAILED");
        if (ok) { ++built; if (sendTestFrame(t, "built_txt_msg_alice_to_bob", air, air_len)) ++sent; sleepMs(1200); }

        // Bob's side: open it with bob's seed, and acknowledge what was read.
        uint8_t opened[mc::kMaxPacketPayload], crc[4], ack[mc::kAckPayloadMaxBytes];
        size_t  opened_len = 0, ack_len = 0;
        mc::TxtMsgPlaintext got;
        mc::Frame a;
        a.route_type   = static_cast<uint8_t>(mc::RouteType::Flood);
        a.payload_type = static_cast<uint8_t>(mc::PayloadType::Ack);
        bool ok2 = ok
                && mc::pair_enc_decrypt(kTestBobSeed, kTestAlicePub, mc::const_byte_span{ payload, payload_len },
                                        mc::byte_span{ opened, sizeof(opened) }, &opened_len) == mc::Status::Ok
                && mc::decode_txt_msg_plaintext(mc::const_byte_span{ opened, opened_len }, got) == mc::Status::Ok
                && got.body.size == sizeof(text) - 1 && std::memcmp(got.body.data, text, sizeof(text) - 1) == 0
                && mc::compute_ack_crc_txt_plain(got.timestamp, got.flags, got.body, kTestAlicePub, crc) == mc::Status::Ok
                && mc::build_ack_payload(crc, mc::byte_span{ ack, sizeof(ack) }, &ack_len) == mc::Status::Ok;
        a.payload = mc::const_byte_span{ ack, ack_len };
        ok2 = ok2 && mc::encode_frame(a, mc::byte_span{ air, sizeof(air) }, &air_len) == mc::Status::Ok;
        std::printf("# BUILD ack_for_that_message %s (decrypted on the device with the other identity: %s)\n", ok2 ? "ok" : "FAILED", ok2 ? "yes" : "no");
        if (ok2) { ++built; if (sendTestFrame(t, "built_ack_bob_to_alice", air, air_len)) ++sent; sleepMs(1200); }
    }
    std::printf("# TXSET built frames built=%d sent=%d\n", built, sent);
}
#endif // MESHY_DEVICE_ALLOW_TX

#if MESHY_DEVICE_HAS_CLOCK
// The time of day, which a frame that carries the time needs. The board has
// no clock of its own that knows it; the host sets it.
uint32_t g_clock_unix = 0, g_clock_set_ms = 0;
bool     clockIsSet() { return g_clock_unix != 0; }
uint32_t unixNow()    { return g_clock_unix + (nowMs() - g_clock_set_ms) / 1000u; }

// Key T: the rest of the line is the time in Unix seconds, from the host.
void readClock() {
    uint64_t v = 0;
    int digits = 0;
    bool bad = false;
    uint32_t t0 = nowMs();
    for (;;) {
        int c = std::fgetc(stdin);
        if (c == '\n' || c == '\r') break;
        if (c >= '0' && c <= '9') { if (digits < 10) v = v * 10 + (uint64_t)(c - '0'); ++digits; continue; }
        if (c > 0) { bad = true; break; }                       // anything else is not a time
        if (nowMs() - t0 > 1000) { bad = true; break; }         // the line never ended
        sleepMs(2);
    }
    // 2026-01-01 to 2040-01-01. A number outside that is a slip, not a clock.
    if (bad || digits < 9 || digits > 10 || v < 1767225600ull || v >= 2208988800ull) {
        std::printf("# CLOCK refused: send T, the time in Unix seconds, and a newline\n");
        return;
    }
    g_clock_unix   = (uint32_t)v;
    g_clock_set_ms = nowMs();
    std::printf("# CLOCK set to %" PRIu32 " (Unix seconds), from the host\n", g_clock_unix);
}
#endif // MESHY_DEVICE_HAS_CLOCK

#if MESHY_DEVICE_ALLOW_NET_ADVERT
// ---------------- One real ADVERT on a MeshCore network ----------------
//
// The other transmitter. The test transmitter sends made-up frames where
// nobody listens; this sends one real frame where a network does: a signed
// ADVERT (specification sections 11.7 and 13) for a node of type chat named
// kNetNodeName, flood-routed, with an empty path and no position, which is
// what a chat node sends when its user asks it to advertise. The rules:
//
//   * only on a MeshCore tuning that is not the test tuning;
//   * one per boot: once it has gone out the firmware refuses another;
//   * only after the host has set the clock (key T), because an ADVERT
//     carries the time and a made-up one would not be a real frame;
//   * key p builds the frame and prints it without sending, so that it can
//     be checked on the desktop first; key A sends exactly those bytes;
//   * the identity is made on the board for this one frame, and its seed is
//     wiped as soon as the ADVERT is signed, so nothing more can be sent
//     as this node, by this firmware or by anyone reading its memory.
//
// kNetTxDbm is the SX1262's full power. A flood frame is worth sending
// only if a repeater hears it.
constexpr int8_t kNetTxDbm      = 22;
constexpr char   kNetNodeName[] = "meshy-test";

uint8_t  g_advert_air[mc::kMaxFrameSize];
size_t   g_advert_air_len     = 0;      // 0 until key p has built the frame
size_t   g_advert_payload_off = 0;      // where the ADVERT payload starts in it
bool     g_advert_sent        = false;
uint32_t g_advert_echoes      = 0;

bool networkTuning(const Tuning& t) { return t.protocol == meshy::Protocol::MeshCore && !t.test_tx; }

// Key p: make the identity, build and sign the ADVERT, read it back the way
// a receiver would, and print it. Sends nothing.
bool buildNetworkAdvert(const Tuning& t) {
    if (g_advert_air_len != 0) { std::printf("# ADVERT already built in this boot; it is not rebuilt\n"); return true; }
    if (!networkTuning(t)) { std::printf("# ADVERT refused: '%s' is not a MeshCore network tuning\n", t.name); return false; }
    if (!clockIsSet()) { std::printf("# ADVERT refused: the clock is not set (key T)\n"); return false; }

    mc::Identity id;
    if (mc::generate_identity(id) != mc::Status::Ok) { std::printf("# ADVERT FAILED: no identity\n"); return false; }

    mc::AdvertAppData ad;
    ad.type     = static_cast<uint8_t>(mc::AdvertType::Chat);
    ad.has_name = true;
    ad.name     = mc::const_byte_span{ reinterpret_cast<const uint8_t*>(kNetNodeName), sizeof(kNetNodeName) - 1 };
    uint8_t app[mc::kAdvertMaxAppData], payload[mc::kAdvertHeaderSize + mc::kAdvertMaxAppData], air[mc::kMaxFrameSize];
    size_t  app_len = 0, payload_len = 0, air_len = 0;
    mc::Advert adv;
    std::memcpy(adv.pubkey, id.pubkey, 32);
    adv.timestamp = unixNow();
    bool ok = mc::encode_advert_app_data(ad, mc::byte_span{ app, sizeof(app) }, &app_len) == mc::Status::Ok;
    adv.app_data = mc::const_byte_span{ app, app_len };
    ok = ok && mc::sign_advert(id.seed, adv) == mc::Status::Ok;
    mc::secure_zero(id.seed, sizeof(id.seed));                  // signed or not, the seed is done with
    ok = ok && mc::encode_advert(adv, mc::byte_span{ payload, sizeof(payload) }, &payload_len) == mc::Status::Ok;
    mc::Frame f;                                                // path-length byte 0: no hops yet, one-byte hashes
    f.route_type   = static_cast<uint8_t>(mc::RouteType::Flood);
    f.payload_type = static_cast<uint8_t>(mc::PayloadType::Advert);
    f.payload      = mc::const_byte_span{ payload, payload_len };
    ok = ok && mc::encode_frame(f, mc::byte_span{ air, sizeof(air) }, &air_len) == mc::Status::Ok;

    // Nothing is kept unless the finished bytes decode, verify and say what
    // was meant.
    mc::Frame back;
    mc::Advert badv;
    mc::AdvertAppData bad;
    ok = ok && mc::decode_frame(mc::const_byte_span{ air, air_len }, back) == mc::Status::Ok
            && back.route_type == static_cast<uint8_t>(mc::RouteType::Flood)
            && back.payload_type == static_cast<uint8_t>(mc::PayloadType::Advert)
            && !back.has_transport_codes && back.path_length_byte == 0 && back.path.size == 0
            && mc::decode_advert(back.payload, badv) == mc::Status::Ok
            && mc::verify_advert(badv)
            && badv.timestamp == adv.timestamp && sameBytes(badv.pubkey, id.pubkey, 32)
            && mc::decode_advert_app_data(badv.app_data, bad) == mc::Status::Ok
            && bad.type == static_cast<uint8_t>(mc::AdvertType::Chat) && bad.has_name
            && !bad.has_lat_lon && !bad.has_feature_1 && !bad.has_feature_2
            && bad.name.size == sizeof(kNetNodeName) - 1
            && std::memcmp(bad.name.data, kNetNodeName, sizeof(kNetNodeName) - 1) == 0;
    if (!ok) { std::printf("# ADVERT FAILED: not built, nothing kept\n"); return false; }

    std::memcpy(g_advert_air, air, air_len);
    g_advert_air_len     = air_len;
    g_advert_payload_off = (size_t)(back.payload.data - air);
    std::printf("# ADVERT built name=%s type=chat timestamp=%" PRIu32 " len=%u self_check=ok pubkey=", kNetNodeName, adv.timestamp, (unsigned)air_len);
    printHex(id.pubkey, 32);
    std::printf(" hex=");
    printHex(g_advert_air, g_advert_air_len);
    std::printf("\n");
    return true;
}

// Key A: send the frame key p built, once. Returns true when there is
// nothing more to try: it went out, or it was refused for good.
bool sendNetworkAdvert(const Tuning& t) {
    if (g_advert_sent) { std::printf("# ADVERT refused: one per boot, and it has gone\n"); return true; }
    if (!networkTuning(t)) { std::printf("# ADVERT refused: '%s' is not a MeshCore network tuning\n", t.name); return true; }
    if (g_advert_air_len == 0) { std::printf("# ADVERT refused: build it first (key p)\n"); return true; }
    int r = radioTransmitRaw(t, g_advert_air, g_advert_air_len, kNetTxDbm);
    if (r == -1) return false;                                  // the channel was in use; the caller tries again
    // A transmit that timed out may still have put something on the air, so
    // it counts: this firmware does not risk a second frame.
    if (r == 1 || r == 0) g_advert_sent = true;
    std::printf("# ADVERT sent=%d tuning=%s freq_hz=%" PRIu32 " power_dbm=%d len=%u hex=", r, t.name, t.freq_hz, kNetTxDbm, (unsigned)g_advert_air_len);
    printHex(g_advert_air, g_advert_air_len);
    std::printf("\n");
    return true;
}

// A received frame that carries our ADVERT's payload is a repeater passing
// it on: the payload of a flooded packet does not change, its path grows.
bool isOurAdvert(const mc::Frame& f) {
    return g_advert_sent && g_advert_air_len != 0
        && f.payload_type == static_cast<uint8_t>(mc::PayloadType::Advert)
        && f.payload.size == g_advert_air_len - g_advert_payload_off
        && std::memcmp(f.payload.data, g_advert_air + g_advert_payload_off, f.payload.size) == 0;
}
#endif // MESHY_DEVICE_ALLOW_NET_ADVERT

#if MESHY_DEVICE_ALLOW_CONVERSE
// ---------------- A conversation with a real device ----------------
//
// The third transmitter. The test transmitter sends fixed frames and the
// ADVERT build sends one frame on a network; this one holds a conversation
// with a real MeshCore device on the bench: it announces itself, takes a
// direct message and acknowledges it, sends one and recognises the
// acknowledgement, exchanges messages on a channel, and logs in to a
// repeater. The node that does it is tests/device/common/mc_test_node.h,
// the same code the desktop test runs against the specification author's
// vectors. The rules:
//
//   * only on the off-network test tuning (key 1) and at the test
//     transmitter's power: every frame goes out through sendTestFrame,
//     which refuses anywhere else;
//   * the node is "carl", one of the published test identities of the
//     specification author's pack, so its key is nobody's secret and
//     nothing new is typed into this file;
//   * the only frame sent unasked is the acknowledgement of a message
//     addressed to the node; everything else is a command from the console;
//   * frames carry the time, so the host sets the clock first (key T).
//
// A command is a line that starts with a colon. The receive loop keeps
// running while one is being typed.
constexpr char kConverseName[] = "meshy-test";

mc_test::Node g_node;
bool          g_node_ready = false;
char          g_line[200];
int           g_line_len   = -1;        // -1: no command line is being collected

// A text as the console can show it: printable ASCII as it is, the rest as dots.
void printText(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) std::putchar((p[i] >= 0x20 && p[i] < 0x7f && p[i] != '"') ? (char)p[i] : '.');
}

bool converseStart() {
    g_node_ready = g_node.init(kTestCarlSeed, kConverseName, static_cast<uint8_t>(mc::AdvertType::Chat)) == mc::Status::Ok
                && sameBytes(g_node.pubkey(), kTestCarlPub, 32);
    // The acknowledgement is due about 200 ms after the message (ruling R1).
    // The transmit routine listens for 300 ms of quiet channel before it
    // sends anything, so no delay is added on top of that.
    g_node.cfg.ack_delay_ms = 0;
    std::printf("# NODE %s name=%s type=chat pubkey=", g_node_ready ? "ready" : "FAILED", kConverseName);
    if (g_node_ready) printHex(g_node.pubkey(), 32);
    std::printf("\n");
    return g_node_ready;
}

bool converseAllowed(const Tuning& t) {
    return g_node_ready && t.test_tx && t.protocol == meshy::Protocol::MeshCore;
}

void converseSend(const Tuning& t, const mc_test::Outgoing& out) {
    if (!out.present) return;
    if (out.delay_ms != 0) sleepMs(out.delay_ms);
    sendTestFrame(t, out.what, out.bytes, out.len);
}

// One received frame, shown to the node. Called for every MeshCore frame
// with a good CRC on the test tuning.
void converseOnFrame(const Tuning& t, const uint8_t* frame, size_t len, uint32_t seq) {
    if (!converseAllowed(t)) return;
    mc_test::Event    ev;
    mc_test::Outgoing reply;
    g_node.receive(frame, len, ev, reply);
    switch (ev.what) {
        case mc_test::What::Advert:
            std::printf("# NODE n=%" PRIu32 " advert peer=%d new=%d type=%u time=%" PRIu32 " key=", seq, ev.contact, ev.new_contact ? 1 : 0,
                        g_node.contact(ev.contact).type, ev.timestamp);
            printHex(g_node.contact(ev.contact).pubkey, 8);
            std::printf("\n");
            break;
        case mc_test::What::AdvertRefused:
            std::printf("# NODE n=%" PRIu32 " advert refused: %s\n", seq, mc::to_string(ev.status));
            break;
        case mc_test::What::Text:
            if (ev.text == nullptr) {
                std::printf("# NODE n=%" PRIu32 " text from=%d unreadable: %s (not acknowledged)\n", seq, ev.contact, mc::to_string(ev.status));
                break;
            }
            std::printf("# NODE n=%" PRIu32 " text from=%d time=%" PRIu32 " type=%u attempt=%u hops=%u len=%u text=\"", seq, ev.contact, ev.timestamp,
                        ev.txt_type, ev.attempt, ev.hop_count, (unsigned)ev.text_len);
            printText(ev.text, ev.text_len);
            std::printf("\" hex=");
            printHex(ev.text, ev.text_len);
            std::printf(" ack=");
            printHex(ev.crc, 4);
            std::printf(" reply=%s%s%s\n", reply.present ? reply.what : "none", ev.status == mc::Status::Ok ? "" : " problem=",
                        ev.status == mc::Status::Ok ? "" : mc::to_string(ev.status));
            break;
        case mc_test::What::Ack:
            std::printf("# NODE n=%" PRIu32 " ack crc=", seq);
            printHex(ev.crc, 4);
            std::printf(" matched=%d\n", ev.ack_matched ? 1 : 0);
            break;
        case mc_test::What::Path:
            std::printf("# NODE n=%" PRIu32 " path from=%d status=%s learned=%d hops=%u ack=", seq, ev.contact, mc::to_string(ev.status),
                        ev.path_learned ? 1 : 0, ev.hop_count);
            printHex(ev.crc, 4);
            std::printf(" matched=%d\n", ev.ack_matched ? 1 : 0);
            break;
        case mc_test::What::ChannelText:
            if (ev.text == nullptr) {
                std::printf("# NODE n=%" PRIu32 " channel unreadable: %s\n", seq, mc::to_string(ev.status));
                break;
            }
            std::printf("# NODE n=%" PRIu32 " channel time=%" PRIu32 " len=%u text=\"", seq, ev.timestamp, (unsigned)ev.text_len);
            printText(ev.text, ev.text_len);
            std::printf("\" hex=");
            printHex(ev.text, ev.text_len);
            std::printf("\n");
            break;
        case mc_test::What::Response:
            std::printf("# NODE n=%" PRIu32 " response from=%d len=%u hex=", seq, ev.contact, (unsigned)ev.data_len);
            printHex(ev.data, ev.data_len);
            std::printf("\n");
            break;
        case mc_test::What::Undecrypted:
            std::printf("# NODE n=%" PRIu32 " type=0x%02x addressed to this node's hash and not opened: %s\n", seq, ev.payload_type, mc::to_string(ev.status));
            break;
        case mc_test::What::Duplicate: std::printf("# NODE n=%" PRIu32 " duplicate\n", seq); break;
        case mc_test::What::NotForUs:  std::printf("# NODE n=%" PRIu32 " not for this node\n", seq); break;
        default:                       std::printf("# NODE n=%" PRIu32 " type=0x%02x not handled\n", seq, ev.payload_type); break;
    }
    converseSend(t, reply);
}

// Hex digits to bytes. False unless the whole string is an even number of
// hex digits that fits.
bool parseHex(const char* s, uint8_t* out, size_t cap, size_t* n) {
    size_t len = std::strlen(s);
    if (len == 0 || (len & 1u) != 0 || len / 2 > cap) return false;
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        int  v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (v < 0) return false;
        if ((i & 1u) == 0) out[i / 2] = (uint8_t)(v << 4); else out[i / 2] |= (uint8_t)v;
    }
    *n = len / 2;
    return true;
}

// "<number> <rest>": the number, and where the rest starts. False if there is no number.
bool splitNumber(char* s, int* number, char** rest) {
    char* end = nullptr;
    long v = std::strtol(s, &end, 10);
    if (end == s || v < 0 || v > 255) return false;
    while (*end == ' ') ++end;
    *number = (int)v;
    *rest   = end;
    return true;
}

void converseHelp() {
    std::printf("# NODE commands: ':a' advert | ':p <64 hex>' add a peer | ':l' list peers | ':m <n> <text>' message to peer n | "
                "':r <n> <k> <text>' the same as attempt k | ':k <hex>' channel key | ':c <text>' channel message | "
                "':g <n> <password>' repeater login | ':G <n> <password>' room login | ':x <n>' PATH return with nothing inside | "
                "':o ack path|flood' | ':o route flood|relays|dest'\n");
}

void converseCommand(const Tuning& t, char* line) {
    const char cmd = line[0];
    char* arg = line + (line[0] != '\0' ? 1 : 0);
    while (*arg == ' ') ++arg;
    if (cmd == '?' || cmd == '\0') { converseHelp(); return; }
    if (!g_node_ready) { std::printf("# NODE refused: the node did not start\n"); return; }

    if (cmd == 'l') {
        for (int i = 0; i < (int)mc_test::kMaxContacts; ++i) {
            const mc_test::Contact& k = g_node.contact(i);
            if (!k.used) continue;
            std::printf("# NODE peer n=%d type=%u path=%s hops=%u key=", i, k.type, k.has_out_path ? "known" : "unknown",
                        k.has_out_path ? mc::hop_count_from_path_byte(k.out_path_byte) : 0u);
            printHex(k.pubkey, 32);
            std::printf("\n");
        }
        return;
    }
    if (cmd == 'p') {
        uint8_t pk[32];
        size_t  n = 0;
        int     idx = (parseHex(arg, pk, sizeof pk, &n) && n == 32) ? g_node.add_contact(pk) : -1;
        if (idx < 0) std::printf("# NODE refused: ':p' wants a usable public key, 64 hex digits, and a free place\n");
        else         std::printf("# NODE peer n=%d added\n", idx);
        return;
    }
    if (cmd == 'k') {
        uint8_t key[32];
        size_t  n = 0;
        bool ok = parseHex(arg, key, sizeof key, &n) && (n == 16 || n == 32)
               && g_node.set_channel(mc::const_byte_span{ key, n }) == mc::Status::Ok;
        mc::secure_zero(key, sizeof key);
        if (ok) std::printf("# NODE channel set, hash=0x%02x\n", g_node.channel_hash());
        else    std::printf("# NODE refused: ':k' wants a channel key of 32 or 64 hex digits\n");
        return;
    }
    if (cmd == 'o') {
        if      (std::strcmp(arg, "ack path") == 0)     g_node.cfg.ack_reply = mc_test::AckReply::PathReturn;
        else if (std::strcmp(arg, "ack flood") == 0)    g_node.cfg.ack_reply = mc_test::AckReply::FloodAck;
        else if (std::strcmp(arg, "route flood") == 0)  g_node.cfg.send_direct = false;
        else if (std::strcmp(arg, "route relays") == 0) { g_node.cfg.send_direct = true; g_node.cfg.direct_form = mc_test::DirectForm::RelaysOnly; }
        else if (std::strcmp(arg, "route dest") == 0)   { g_node.cfg.send_direct = true; g_node.cfg.direct_form = mc_test::DirectForm::RelaysThenDestination; }
        else { converseHelp(); return; }
        std::printf("# NODE options: flood messages are acknowledged with %s; frames to a peer whose path is known go %s\n",
                    g_node.cfg.ack_reply == mc_test::AckReply::PathReturn ? "a PATH return" : "a flood ACK",
                    !g_node.cfg.send_direct ? "by flood" :
                    g_node.cfg.direct_form == mc_test::DirectForm::RelaysOnly ? "direct, the path naming the relays" : "direct, the path naming the relays and then the peer");
        return;
    }

    // Everything below transmits.
    if (!converseAllowed(t)) { std::printf("# NODE refused: the conversation runs only on the off-network tuning (key 1), not on '%s'\n", t.name); return; }
    if (!clockIsSet())       { std::printf("# NODE refused: the clock is not set (key T)\n"); return; }

    mc_test::Outgoing out;
    mc::Status        s = mc::Status::InvalidArgument;
    int               n = -1;
    char*             rest = arg;
    if (cmd == 'a') {
        s = g_node.make_advert(unixNow(), out);
    } else if (cmd == 'c') {
        s = g_node.make_channel_text(mc::const_byte_span{ reinterpret_cast<const uint8_t*>(arg), std::strlen(arg) }, unixNow(), out);
    } else if (cmd == 'm' && splitNumber(arg, &n, &rest)) {
        s = g_node.make_text(n, mc::const_byte_span{ reinterpret_cast<const uint8_t*>(rest), std::strlen(rest) }, unixNow(), 0, out);
    } else if (cmd == 'r' && splitNumber(arg, &n, &rest)) {
        int   attempt = 0;
        char* text = rest;
        if (splitNumber(rest, &attempt, &text)) {
            s = g_node.make_text(n, mc::const_byte_span{ reinterpret_cast<const uint8_t*>(text), std::strlen(text) }, unixNow(), (uint8_t)attempt, out);
        }
    } else if ((cmd == 'g' || cmd == 'G') && splitNumber(arg, &n, &rest)) {
        s = g_node.make_login(n, mc::const_byte_span{ reinterpret_cast<const uint8_t*>(rest), std::strlen(rest) }, unixNow(), cmd == 'G', out);
    } else if (cmd == 'x' && splitNumber(arg, &n, &rest)) {
        uint8_t r4[4];
        esp_fill_random(r4, sizeof r4);
        s = g_node.make_path_return(n, r4, out);
    } else {
        converseHelp();
        return;
    }
    if (s != mc::Status::Ok || !out.present) { std::printf("# NODE refused: ':%c' could not be built: %s\n", cmd, mc::to_string(s)); return; }
    if (cmd == 'm' || cmd == 'r') {
        std::printf("# NODE send text to=%d expecting ack=", n);
        printHex(g_node.pending_crc(), 4);
        std::printf("\n");
    }
    converseSend(t, out);
}

// One character of console input while a command line is being collected.
void converseChar(const Tuning& t, int ch) {
    if (ch == '\r' || ch == '\n') {
        g_line[g_line_len] = '\0';
        g_line_len = -1;
        converseCommand(t, g_line);
        return;
    }
    if (g_line_len < (int)sizeof(g_line) - 1) g_line[g_line_len++] = (char)ch;
}
#endif // MESHY_DEVICE_ALLOW_CONVERSE

const char* routeName(uint8_t rt) {
    switch (static_cast<mc::RouteType>(rt)) {
        case mc::RouteType::TransportFlood:  return "transport_flood";
        case mc::RouteType::Flood:           return "flood";
        case mc::RouteType::Direct:          return "direct";
        case mc::RouteType::TransportDirect: return "transport_direct";
    }
    return "?";
}

// Known-answer checks of the MeshCore side's crypto backend on this device.
void knownAnswers() {
    const mc::detail::CryptoBackend* be = mc::detail::current_backend();
    int pass = 0, fail = 0;
    auto check = [&](const char* what, bool ok) { ok ? ++pass : ++fail; std::printf("# KAT %-34s %s\n", what, ok ? "ok" : "FAIL"); };
    static const uint8_t sha_abc[32] = { 0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                                         0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad };
    uint8_t d[32] = {0};
    bool ok = be->sha256(reinterpret_cast<const uint8_t*>("abc"), 3, d);
    check("SHA-256 (FIPS 180-4, abc)", ok && sameBytes(d, sha_abc, 32));
    static const uint8_t hmac_tc1[32] = { 0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
                                          0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7 };
    uint8_t hkey[20]; std::memset(hkey, 0x0b, sizeof hkey);
    ok = be->hmac_sha256(hkey, sizeof hkey, reinterpret_cast<const uint8_t*>("Hi There"), 8, d);
    check("HMAC-SHA-256 (RFC 4231 case 1)", ok && sameBytes(d, hmac_tc1, 32));
    static const uint8_t aes_pt[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    static const uint8_t aes_ct[16] = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a };
    uint8_t akey[16]; for (int i = 0; i < 16; ++i) akey[i] = (uint8_t)i;
    uint8_t blk[16] = {0};
    ok = be->aes128_ecb_encrypt(akey, aes_pt, blk);
    check("AES-128 encrypt (FIPS 197 C.1)", ok && sameBytes(blk, aes_ct, 16));
    ok = be->aes128_ecb_decrypt(akey, aes_ct, blk);
    check("AES-128 decrypt (FIPS 197 C.1)", ok && sameBytes(blk, aes_pt, 16));
    uint8_t r1[16] = {0}, r2[16] = {0};
    ok = be->random_secure(r1, sizeof r1) && be->random_secure(r2, sizeof r2);
    check("random source answers, twice differently", ok && !sameBytes(r1, r2, 16));
    // Ed25519. mbedTLS has none; this backend's comes from Monocypher.
    // ed25519_available() verifies RFC 8032's first test vector. The pack's
    // two test identities give known public keys for known seeds. Then a
    // signature made here must verify here, and stop verifying when the
    // message changes; and the same through an ADVERT.
    check("Ed25519 verifies RFC 8032 test 1", mc::ed25519_available());
    uint8_t pub[32] = {0}, sig[64] = {0};
    int64_t u0 = esp_timer_get_time();
    ok = be->ed25519_pubkey_from_seed(kTestAliceSeed, pub);
    int64_t u1 = esp_timer_get_time();
    check("Ed25519 public key, test identity 1", ok && sameBytes(pub, kTestAlicePub, 32));
    ok = be->ed25519_pubkey_from_seed(kTestBobSeed, pub);
    check("Ed25519 public key, test identity 2", ok && sameBytes(pub, kTestBobPub, 32));
    static const uint8_t msg[] = "meshy on a device";
    int64_t u2 = esp_timer_get_time();
    ok = be->ed25519_sign(kTestAliceSeed, msg, sizeof(msg) - 1, sig);
    int64_t u3 = esp_timer_get_time();
    bool verified = be->ed25519_verify(kTestAlicePub, sig, msg, sizeof(msg) - 1);
    int64_t u4 = esp_timer_get_time();
    check("Ed25519 sign, then verify", ok && verified);
    check("Ed25519 refuses a changed message", !be->ed25519_verify(kTestAlicePub, sig, msg, sizeof(msg) - 2));
    check("Ed25519 refuses another key", !be->ed25519_verify(kTestBobPub, sig, msg, sizeof(msg) - 1));
    {
        static const uint8_t app_data[5] = { 0x01, 't', 'e', 's', 't' };
        mc::Advert adv;
        std::memcpy(adv.pubkey, kTestAlicePub, 32);
        adv.timestamp = 1765238400u;
        adv.app_data  = mc::const_byte_span{ app_data, sizeof(app_data) };
        bool signed_ok = mc::sign_advert(kTestAliceSeed, adv) == mc::Status::Ok;
        bool good = signed_ok && mc::verify_advert(adv);
        adv.timestamp += 1;
        check("ADVERT signed and verified; a later timestamp refused", good && !mc::verify_advert(adv));
    }
    std::printf("# KAT Ed25519 timing on this device: public key %" PRId64 " us, sign %" PRId64 " us, verify %" PRId64 " us\n",
                u1 - u0, u3 - u2, u4 - u3);
    std::printf("# KAT summary: %d ok, %d failed\n", pass, fail);
}

// ---------------- The Kestrel side on this device ----------------
//
// Every expected value below is the Kestrel specification's, out of its
// vector packs: the device derives, verifies, builds and decrypts, and the
// result is compared with what the specification says it must be. This is
// the Monocypher backend, the one the ESP-IDF component uses. Nothing is
// transmitted.
void kestrelKnownAnswers() {
    int pass = 0, fail = 0;
    auto check = [&](const char* what, bool ok) { ok ? ++pass : ++fail; std::printf("# KAT kestrel %-46s %s\n", what, ok ? "ok" : "FAIL"); };
    auto span  = [](const uint8_t* p, size_t n) { return ks::const_byte_span{ p, n }; };
    const UBaseType_t stack_before = uxTaskGetStackHighWaterMark(nullptr);

    // Identities: an Ed25519 and an X25519 key pair from separate seeds, and
    // the node id the signing key gives.
    ks::NodeIdentity alice, bob;
    int64_t u0 = esp_timer_get_time();
    bool ok = ks::NodeIdentity::from_seeds(kKsAliceEdSeed, kKsAliceXSeed, alice) == ks::Status::Ok;
    int64_t u1 = esp_timer_get_time();
    check("identity 1: keys and node id from its seeds",
          ok && sameBytes(alice.ed_pub, kKsAliceEdPub, 32) && sameBytes(alice.x_pub, kKsAliceXPub, 32) && sameBytes(alice.node_id, kKsAliceNodeId, 8));
    ok = ks::NodeIdentity::from_seeds(kKsBobEdSeed, kKsBobXSeed, bob) == ks::Status::Ok;
    check("identity 2: keys and node id from its seeds",
          ok && sameBytes(bob.ed_pub, kKsBobEdPub, 32) && sameBytes(bob.x_pub, kKsBobXPub, 32) && sameBytes(bob.node_id, kKsBobNodeId, 8));
    check("one seed for both key pairs is refused",
          ks::NodeIdentity::from_seeds(kKsAliceEdSeed, kKsAliceEdSeed, bob) == ks::Status::KeyReuseForbidden);
    ks::NodeIdentity::from_seeds(kKsBobEdSeed, kKsBobXSeed, bob);

    // Beacons: verify the specification's, build the same one here, and
    // refuse its three invalid ones.
    ks::VerifiedBeacon vb;
    int64_t u2 = esp_timer_get_time();
    ks::Status vs = ks::verify_beacon(span(kKsBeaconValid, sizeof kKsBeaconValid), vb);
    int64_t u3 = esp_timer_get_time();
    check("the specification's beacon verifies", vs == ks::Status::Ok && sameBytes(vb.header.src_id, kKsAliceNodeId, 8) && sameBytes(vb.ed_pub, kKsAliceEdPub, 32));
    uint8_t frame[ks::kMaxLoraFrameLen];
    size_t  frame_len = 0;
    int64_t u4 = esp_timer_get_time();
    ks::Status bs = vs == ks::Status::Ok
        ? ks::build_beacon(alice, vb.header.epoch, vb.header.seq, vb.meta_cbor, vb.header.hop_start, vb.header.ok_to_bridge,
                           ks::byte_span{ frame, sizeof frame }, &frame_len)
        : ks::Status::InvalidArgument;
    int64_t u5 = esp_timer_get_time();
    check("the beacon built here is that beacon, byte for byte",
          bs == ks::Status::Ok && frame_len == sizeof kKsBeaconValid && sameBytes(frame, kKsBeaconValid, frame_len));
    bool refused = true;
    for (const KsBadBeacon& b : kKsBadBeacons) {
        ks::VerifiedBeacon scratch;
        ks::Status s = ks::verify_beacon(span(b.bytes, b.len), scratch);
        if (s == ks::Status::Ok) { refused = false; std::printf("# KAT kestrel   accepted the invalid beacon '%s'\n", b.name); }
    }
    check("its three invalid beacons are refused", refused);

    // The Noise_IK handshake, with the specification's ephemeral keys: read
    // its two messages, write the same two, and compare what both sides end
    // up with.
    ks::NoiseHandshake ha, hb;
    ks::DmSession sess_a, sess_b;
    uint8_t p1[64], p2[64];
    size_t  n1 = 0, n2 = 0;
    int64_t u6 = esp_timer_get_time();
    ok = ha.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true, kKsEphemeralAlice) == ks::Status::Ok
      && hb.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, kKsEphemeralBob) == ks::Status::Ok
      && hb.read_msg1(span(kKsMsg1, sizeof kKsMsg1), ks::byte_span{ p1, sizeof p1 }, &n1) == ks::Status::Ok
      && ha.write_msg1(span(p1, n1), ks::byte_span{ frame, sizeof frame }, &frame_len) == ks::Status::Ok
      && frame_len == sizeof kKsMsg1 && sameBytes(frame, kKsMsg1, frame_len);
    check("Noise_IK message 1: read, and written byte for byte", ok);
    ok = ok && ha.read_msg2(span(kKsMsg2, sizeof kKsMsg2), ks::byte_span{ p2, sizeof p2 }, &n2, sess_a) == ks::Status::Ok
            && hb.write_msg2(span(p2, n2), ks::byte_span{ frame, sizeof frame }, &frame_len, sess_b) == ks::Status::Ok
            && frame_len == sizeof kKsMsg2 && sameBytes(frame, kKsMsg2, frame_len);
    int64_t u7 = esp_timer_get_time();
    check("Noise_IK message 2: read, and written byte for byte", ok);
    check("both sides hold the specification's code and hash",
          ok && sess_a.sas_code() == kKsSasCode && sess_b.sas_code() == kKsSasCode
             && sameBytes(sess_a.handshake_hash(), kKsHandshakeHash, 32) && sameBytes(sess_b.handshake_hash(), kKsHandshakeHash, 32));

    // Direct messages: decrypt the specification's three (the third steps
    // the DH ratchet), refuse a replay, and encrypt the same three here.
    struct Dm { const uint8_t* bytes; size_t len; uint8_t pt[64]; size_t pt_len; ks::FrameHeader hdr; ks::Status st; };
    Dm dm[3] = { { kKsDm1, sizeof kKsDm1, {0}, 0, {}, ks::Status::InvalidArgument },
                 { kKsDm2, sizeof kKsDm2, {0}, 0, {}, ks::Status::InvalidArgument },
                 { kKsDm3, sizeof kKsDm3, {0}, 0, {}, ks::Status::InvalidArgument } };
    int64_t u8 = esp_timer_get_time();
    for (Dm& d : dm) d.st = sess_b.decrypt_dm(span(d.bytes, d.len), ks::byte_span{ d.pt, sizeof d.pt }, d.hdr, &d.pt_len);
    int64_t u9 = esp_timer_get_time();
    check("its three direct messages decrypt, the third across a DH step",
          dm[0].st == ks::Status::Ok && dm[1].st == ks::Status::Ok && dm[2].st == ks::Status::Ok);
    {
        // The third message stepped the ratchet, so the first now belongs to a
        // generation that is over, and the third to the current one.
        uint8_t scratch[64]; size_t sl = 0; ks::FrameHeader h;
        check("the first, offered again, is refused: its generation is over",
              sess_b.decrypt_dm(span(kKsDm1, sizeof kKsDm1), ks::byte_span{ scratch, sizeof scratch }, h, &sl) == ks::Status::UnknownDhGeneration);
        check("the third, offered again, is refused as a replay",
              sess_b.decrypt_dm(span(kKsDm3, sizeof kKsDm3), ks::byte_span{ scratch, sizeof scratch }, h, &sl) == ks::Status::ReplayOrMissingKey);
    }
    bool same_out = dm[0].st == ks::Status::Ok && dm[1].st == ks::Status::Ok && dm[2].st == ks::Status::Ok;
    for (int i = 0; i < 3 && same_out; ++i) {
        const Dm& d = dm[i];
        ks::Status es = sess_a.encrypt_dm(d.hdr.epoch, d.hdr.seq, span(d.pt, d.pt_len), d.hdr.hop_start, d.hdr.want_ack, d.hdr.ok_to_bridge,
                                          i == 2 ? kKsRatchetKeyAlice2 : nullptr, ks::byte_span{ frame, sizeof frame }, &frame_len);
        same_out = es == ks::Status::Ok && frame_len == d.len && sameBytes(frame, d.bytes, frame_len);
    }
    check("the same three, encrypted here, are its bytes", same_out);
    ks::VerifiedAck ack;
    check("its ACK receipt verifies, for the message it names",
          sess_a.verify_ack_receipt(span(kKsAck, sizeof kKsAck), ack) == ks::Status::Ok && ack.acked_seq == kKsAckedSeq);

    // Groups: a signed sender-key frame and a forgery by another member,
    // then a symmetric-group frame.
    ks::KeyStore<4, 4> peers;
    bool pinned = peers.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub) == ks::KeyStoreStatus::Ok
               && peers.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub) == ks::KeyStoreStatus::Ok;
    ks::GroupChannel<4> ga, gb;
    ks::DecryptedGroupFrame res;
    uint8_t gpt[128];
    ok = pinned && ga.init(kKsGroupId, ks::GroupMode::SignedSenderKeys) == ks::Status::Ok
                && sameBytes(ga.group_tag(), kKsGroupTag, 4)
                && ga.set_sender_chain(alice.node_id, kKsAliceChain) == ks::Status::Ok;
    check("group Mode A: a frame forged by another member is refused",
          ok && ga.decrypt_group(span(kKsModeAForged, sizeof kKsModeAForged), peers, ks::byte_span{ gpt, sizeof gpt }, res) == ks::Status::InvalidSignature);
    check("group Mode A: the specification's frame decrypts, signed",
          ok && ga.decrypt_group(span(kKsModeAFrame, sizeof kKsModeAFrame), peers, ks::byte_span{ gpt, sizeof gpt }, res) == ks::Status::Ok
             && res.individually_signed);
    ok = gb.init(kKsOtherGroupId, ks::GroupMode::SymmetricGroup, kKsSymSecret) == ks::Status::Ok;
    check("group Mode B: the specification's frame decrypts",
          ok && gb.decrypt_group(span(kKsModeBFrame, sizeof kKsModeBFrame), peers, ks::byte_span{ gpt, sizeof gpt }, res) == ks::Status::Ok
             && !res.individually_signed);
    check("group Mode B: the same frame again is refused",
          ok && gb.decrypt_group(span(kKsModeBFrame, sizeof kKsModeBFrame), peers, ks::byte_span{ gpt, sizeof gpt }, res) == ks::Status::ReplayOrMissingKey);
    ks::secure_zero(gpt, sizeof gpt);

    const UBaseType_t stack_after = uxTaskGetStackHighWaterMark(nullptr);
    std::printf("# KAT kestrel timing on this device: identity %" PRId64 " us, beacon verify %" PRId64 " us, beacon build %" PRId64
                " us, handshake (4 messages, both sides) %" PRId64 " us, 3 direct messages decrypted %" PRId64 " us\n",
                u1 - u0, u3 - u2, u5 - u4, u7 - u6, u9 - u8);
    std::printf("# KAT kestrel stack: %u bytes deeper than anything before it on this task\n",
                (unsigned)((stack_before > stack_after) ? (stack_before - stack_after) * sizeof(StackType_t) : 0));
    std::printf("# KAT kestrel summary: %d ok, %d failed\n", pass, fail);
}

MeshSession  g_session;
MeshRxResult g_rx;
uint8_t      g_frame[256];

// The public channel's key, for checking CHAN-ENC decryption against group
// messages heard on a network. It is the "public" fixture channel of the
// specification author's synthetic pack, which the build already turns into
// kTestChannelPsk (test_frames.inc), so it is taken from there and not typed
// in here. It is the key every user of the protocol has; it is kept in this
// test tool and is not in the protocol library (see
// docs/meshcore/CORRECTIONS.md). Only a status, a length and a timestamp are
// logged: the decrypted text is wiped and never printed.
uint8_t g_pub_secret[32] = {0};
uint8_t g_pub_hash       = 0;
bool    g_pub_ready      = false;

// Fill in a Meshtastic tuning from a session set to that preset's default channel.
void fillMeshtasticTuning(Tuning& t, MeshModemPreset preset, uint32_t node) {
    MeshSession s;
    s.init(REGION_US, preset, ROLE_CLIENT, node);
    s.channels.addDefaultChannel();
    MeshRadioConfig c = s.radioConfig();
    t.freq_hz   = (uint32_t)((double)c.frequency_mhz * 1e6 + 0.5);
    t.bw_hz     = (uint32_t)((double)c.bandwidth_khz * 1000.0 + 0.5);
    t.sf        = c.spreading_factor;
    t.cr        = c.coding_rate;
    t.preamble  = c.preamble_length;
    t.sync_word = c.sync_word;
}

void startMeshtasticSession(const Tuning& t, uint32_t node) {
    MeshModemPreset preset = (t.key == 'l') ? MODEM_LONG_FAST : MODEM_MEDIUM_FAST;
    g_session.init(REGION_US, preset, ROLE_CLIENT, node);
    g_session.channels.addDefaultChannel();
    g_session.pki.generate();
    std::printf("# MESHY session node=%08" PRIx32 " preset=%s channel0 hash=0x%02x tx_ready=%d\n", node, meshPresetName(preset),
                g_session.channels.channels[0].hash, g_session.txReady());
}

} // namespace

extern "C" void app_main(void) {
    // Enable SAR-ADC hardware entropy source for LoRa-only builds where Wi-Fi/BT
    // RF subsystems are disabled so esp_fill_random() / keygen get true TRNG noise.
    bootloader_random_enable();
    sleepMs(1500);      // let the USB console attach before the first lines
#if MESHY_DEVICE_ALLOW_NET_ADVERT
    std::printf("\n# === meshy T3-S3 radio test, ABLE TO SEND ONE REAL ADVERT on a MeshCore network tuning (keys T, p, A; %d dBm) ===\n", kNetTxDbm);
#elif MESHY_DEVICE_ALLOW_CONVERSE
    std::printf("\n# === meshy T3-S3 radio test, ABLE TO HOLD A TEST CONVERSATION with a MeshCore device (tuning 1 only, %d dBm; key T, then lines starting with ':') ===\n", kTestTxDbm);
#elif MESHY_DEVICE_ALLOW_TX
    std::printf("\n# === meshy T3-S3 radio test, with the off-network test transmitter (keys v, b on tuning 1 only, %d dBm) ===\n", kTestTxDbm);
#else
    std::printf("\n# === meshy T3-S3 radio test (receive only: this build cannot transmit) ===\n");
#endif
#if MESHY_DEVICE_ALLOW_NET_ADVERT && MESHY_DEVICE_ALLOW_TX
    std::printf("# also built with the off-network test transmitter (keys v, b on tuning 1 only, %d dBm)\n", kTestTxDbm);
#endif
#if MESHY_DEVICE_ALLOW_CONVERSE && MESHY_DEVICE_ALLOW_TX
    std::printf("# also built with the off-network test transmitter's fixed frames (keys v, b on tuning 1 only, %d dBm)\n", kTestTxDbm);
#endif
    std::printf("# meshy MeshCore support %d.%d.%d, Kestrel support %d.%d.%d; sync words: Meshtastic 0x%02x, MeshCore 0x%02x, Kestrel 0x%02x\n",
                MESHY_MESHCORE_VERSION_MAJOR, MESHY_MESHCORE_VERSION_MINOR, MESHY_MESHCORE_VERSION_PATCH,
                MESHY_KESTREL_VERSION_MAJOR, MESHY_KESTREL_VERSION_MINOR, MESHY_KESTREL_VERSION_PATCH,
                meshy::kSyncWordMeshtastic, meshy::kSyncWordMeshCore, meshy::kSyncWordKestrel);
    screenStart();
    knownAnswers();
    kestrelKnownAnswers();
    {
        mc::const_byte_span psk{ kTestChannelPsk, sizeof(kTestChannelPsk) };
        g_pub_ready = mc::channel_secret_from_psk(psk, g_pub_secret) == mc::Status::Ok
                   && mc::channel_hash_from_psk(psk, g_pub_hash) == mc::Status::Ok;
        std::printf("# PUBLIC_CH ready=%d hash=0x%02x (metadata-only decrypt check; text never logged)\n",
                    g_pub_ready ? 1 : 0, g_pub_hash);
    }

    uint8_t mac[6] = {0};
    esp_efuse_mac_get_default(mac);
    uint32_t node = ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16) | ((uint32_t)mac[4] << 8) | mac[5];
    for (int i = 0; i < kTuningCount; ++i) {
        if (g_tunings[i].key == 'm') fillMeshtasticTuning(g_tunings[i], MODEM_MEDIUM_FAST, node);
        if (g_tunings[i].key == 'l') fillMeshtasticTuning(g_tunings[i], MODEM_LONG_FAST, node);
    }

    // From here the display says the radio did not start, unless it does.
    g_screen.phase = meshy_device::ScreenPhase::Failed;
    if (!boardInit() || !radioInit()) { screenShowNow(); std::printf("# TEST init failed\n# === TEST ABORT ===\n"); return; }

    const Tuning* tuning = &g_tunings[0];
    if (!radioListen(*tuning)) { screenShowNow(); std::printf("# TEST radio did not enter RX\n# === TEST ABORT ===\n"); return; }
    auto screenTuning = [](const Tuning& t) {
        g_screen.phase   = meshy_device::ScreenPhase::Running;
        g_screen.tuning  = t.name;
        g_screen.freq_hz = t.freq_hz; g_screen.bw_hz = t.bw_hz; g_screen.sf = t.sf;
        g_screen.has_last = false;                      // the level shown is of a frame on this tuning
    };
    screenTuning(*tuning);
    screenShowNow();
    std::printf("# TEST ready. keys:");
    for (int i = 0; i < kTuningCount; ++i) std::printf(" %c=%s", g_tunings[i].key, g_tunings[i].name);
    std::printf(", n noise floor, w receiver watchdog off/on, r start reception again, g regulator dcdc/ldo, x log every restart"
                ", o display off/on, f turn the display's picture round, d display brightness");
#if MESHY_DEVICE_ALLOW_TX
    std::printf(", v send the vector frames, b send the built frames");
#endif
#if MESHY_DEVICE_ALLOW_NET_ADVERT
    std::printf(", T<unix seconds> set the clock, p build the ADVERT, A send it once");
#endif
#if MESHY_DEVICE_ALLOW_CONVERSE
    std::printf(", T<unix seconds> set the clock, :? the conversation's commands");
#endif
    std::printf("\n");
#if MESHY_DEVICE_ALLOW_CONVERSE
    converseStart();
#endif
#if MESHY_DEVICE_ALLOW_NET_ADVERT
    bool     advert_wanted = false;
    uint32_t advert_wanted_ms = 0;
#endif

    uint32_t seq = 0, ok_frames = 0, crc_err = 0, hdr_err = 0, mc_ok = 0, mc_bad = 0, mt_parsed = 0, mt_dec = 0, last_stat = nowMs();
    // A frame whose LoRa header declared no CRC reaches us looking like a good
    // one. On a MeshCore tuning it is refused, as a stock node refuses it
    // (rx_header_crc.h); key `h` turns that off and leaves the record.
    uint32_t no_crc = 0;
    bool     require_header_crc = true;
    uint32_t adv_valid = 0, adv_not_valid = 0, grp_pub_ok = 0, grp_pub_fail = 0;
    uint32_t ks_ok = 0, ks_bad = 0, ks_beacon_ok = 0, ks_beacon_bad = 0;
    for (;;) {
        int ch = std::fgetc(stdin);
#if MESHY_DEVICE_ALLOW_CONVERSE
        if (g_line_len >= 0) {                  // inside a command line: the character belongs to it
            if (ch > 0) converseChar(*tuning, ch);
            ch = -1;
        } else if (ch == ':') {
            g_line_len = 0;
            ch = -1;
        }
#endif
        if (ch == 'n') {
            float lo = 0, hi = -200, sum = 0;
            int got = 0;
            for (int i = 0; i < 50; ++i) {
                float r = 0.0f;
                if (readRssiInst(&r)) { if (r < lo) lo = r; if (r > hi) hi = r; sum += r; ++got; }
                sleepMs(2);
            }
            std::printf("# NOISE rssi_inst min=%.1f avg=%.1f max=%.1f dBm n=%d irq=0x%04x status=0x%02x errors=0x%04x\n",
                        (double)lo, got ? (double)(sum / got) : -200.0, (double)hi, got,
                        getIrq(), getStatus(), getErrors());
        } else if (ch == 'w') {
            g_watch.on = !g_watch.on;
            std::printf("# WATCHDOG %s\n", g_watch.on ? "on" : "off");
        } else if (ch == 'r') {
            restartReceive("key", rssiInst(), true);
        } else if (ch == 'h') {
            require_header_crc = !require_header_crc;
            std::printf("# HEADER_CRC %s\n", require_header_crc ? "required_on_meshcore" : "recorded_only");
        } else if (ch == 'o') {
            screenLit(!g_screen_lit);
        } else if (ch == 'f') {
            screenTurn();
        } else if (ch == 'd') {
            screenDim();
        } else if (ch == 'x') {
            // Every restart with its time, for setting them beside something else's clock.
            g_log_every_restart = !g_log_every_restart;
            std::printf("# RXRESTART_LOG %s\n", g_log_every_restart ? "every" : "first_five");
        } else if (ch == 'g') {
            // The radio's own supply: its DC-DC converter (the start-up choice) or its
            // LDO. For comparing how the receiver behaves on each (data sheet 13.1.4).
            g_dcdc = !g_dcdc;
            cmd({0x80, 0x00});                          // SetStandby(STDBY_RC)
            cmd({0x96, (uint8_t)(g_dcdc ? 0x01 : 0x00)});
            std::printf("# REGULATOR %s\n", g_dcdc ? "dcdc" : "ldo");
            radioListen(*tuning);
#if MESHY_DEVICE_ALLOW_TX
        } else if (ch == 'v') {
            sendVectorFrames(*tuning);
        } else if (ch == 'b') {
            sendBuiltFrames(*tuning);
#endif
#if MESHY_DEVICE_HAS_CLOCK
        } else if (ch == 'T') {
            readClock();
#endif
#if MESHY_DEVICE_ALLOW_NET_ADVERT
        } else if (ch == 'p') {
            buildNetworkAdvert(*tuning);
        } else if (ch == 'A') {
            advert_wanted    = true;
            advert_wanted_ms = nowMs();
#endif
        } else if (ch > 0) {
            for (int i = 0; i < kTuningCount; ++i) {
                if (ch != g_tunings[i].key) continue;
                if (radioListen(g_tunings[i])) {
                    tuning = &g_tunings[i];
                    screenTuning(*tuning);
                    if (tuning->protocol == meshy::Protocol::Meshtastic) startMeshtasticSession(*tuning, node);
                } else {
                    radioListen(*tuning);
                }
            }
        }

        uint16_t irq = getIrq();
        if (irq & (0x0002 | 0x0020 | 0x0040)) {
            ++seq;
            uint8_t t[4] = {0x13, 0, 0, 0}, r[4] = {0};         // GetRxBufferStatus
            bool spi_ok = xfer(t, r, 4);
            uint8_t len = r[2], start = r[3];
            uint8_t pt[5] = {0x14, 0, 0, 0, 0}, pr[5] = {0};    // GetPacketStatus
            spi_ok = spi_ok && xfer(pt, pr, 5);
            float rssi = -0.5f * pr[2], snr = 0.25f * (int8_t)pr[3];
            bool crc_bad = (irq & 0x0040) != 0, hdr_bad = (irq & 0x0020) != 0;
            // The CRC setting the radio read from this frame's header. With a
            // header error there was no header to read it from. A register read
            // that fails is an SPI failure like any other on this reception.
            uint8_t hdr_crc_reg = 0;
            bool    hdr_crc = false;
            if (spi_ok && !hdr_bad) {
                const bool reg_ok = readReg(meshy_device::kRegRxHeaderCrc, &hdr_crc_reg, 1);
                hdr_crc = meshy_device::headerDeclaredCrc(reg_ok, hdr_crc_reg);
                spi_ok  = reg_ok && readBuffer(start, g_frame, len);
            }
            clearIrq(irq);
            uint32_t t_ms = nowMs();
            g_screen_rx_ms = t_ms ? t_ms : 1;           // the display's reception mark
            const meshy_device::RxVerdict verdict = meshy_device::rxVerdict(
                irq, hdr_crc, require_header_crc && tuning->protocol == meshy::Protocol::MeshCore);
            if (spi_ok && !hdr_bad && !crc_bad && !hdr_crc) ++no_crc;
            if (!spi_ok) {
                std::printf("# SPI_ERR n=%" PRIu32 " t=%" PRIu32 " irq=0x%04x spi_read_failed\n", seq, t_ms, irq);
            } else if (verdict == meshy_device::RxVerdict::NoCrc) {
                // Refused, and printed with its bytes: a frame nothing checked is
                // not handed to a decoder, and is still worth looking at.
                std::printf("# ERR n=%" PRIu32 " t=%" PRIu32 " irq=0x%04x %s len=%u rssi=%.1f snr=%.2f hdr_crc_reg=0x%02x hex=", seq, t_ms, irq,
                            meshy_device::rxVerdictName(verdict), len, (double)rssi, (double)snr, hdr_crc_reg);
                printHex(g_frame, len);
                std::printf("\n");
            } else if (verdict != meshy_device::RxVerdict::Ok) {
                if (verdict == meshy_device::RxVerdict::HeaderError) ++hdr_err; else ++crc_err;
                std::printf("# ERR n=%" PRIu32 " t=%" PRIu32 " irq=0x%04x %s len=%u rssi=%.1f snr=%.2f\n", seq, t_ms, irq,
                            meshy_device::rxVerdictName(verdict), len, (double)rssi, (double)snr);
            } else {
                ++ok_frames;
                g_screen.has_last      = true;
                g_screen.last_rssi_dbm = static_cast<int>(rssi - 0.5f);
                // Handed on although its header declared no CRC: the refusal is
                // off, or this tuning's protocol has given us no such rule.
                if (!hdr_crc) std::printf("# NOCRC n=%" PRIu32 " hdr_crc_reg=0x%02x\n", seq, hdr_crc_reg);
                // The radio's sync word says which network this frame is from.
                meshy::Identified id = meshy::identify(g_frame, len, tuning->sync_word);
                meshy::dispatch(id,
                    [&](meshy::MeshtasticBytes bytes) {
                        std::printf("RX n=%" PRIu32 " t=%" PRIu32 " len=%u rssi=%.1f snr=%.2f hex=", seq, t_ms, len, (double)rssi, (double)snr);
                        printHex(g_frame, len);
                        std::printf("\n");
                        int64_t u0 = esp_timer_get_time();
                        bool parsed = g_session.processRx(bytes, rssi, snr, &g_rx);
                        int64_t u1 = esp_timer_get_time();
                        size_t ack_len = g_session.pendingAckLen();      // counted, never sent
                        g_session.clearPendingAck();
                        static uint8_t relay[MESH_MAX_PAYLOAD];
                        size_t relay_len = (parsed && g_rx.should_rebroadcast) ? g_session.buildRelay(relay, bytes) : 0;   // built, never sent
                        if (parsed) ++mt_parsed;
                        if (parsed && g_rx.decrypted) ++mt_dec;
                        const MeshRxPacket& p = g_rx.packet;
                        std::printf("MESH n=%" PRIu32 " parsed=%d to=%08" PRIx32 " from=%08" PRIx32 " id=%08" PRIx32
                                    " hl=%u hs=%u wa=%d mq=%d ch=%02x nh=%02x rn=%02x dup=%d own=%d relay=%d relay_len=%u dec=%d pki=%d chidx=%d port=%u plen=%u bitfield=%" PRIu32
                                    " req=%08" PRIx32 " ack_len=%u keymis=%d us=%" PRId64 "\n",
                                    seq, parsed, p.to, p.from, p.id, p.hop_limit, p.hop_start, p.want_ack, p.via_mqtt, p.channel_hash,
                                    p.next_hop, p.relay_node, g_rx.is_duplicate, g_rx.is_own_echo, g_rx.should_rebroadcast, (unsigned)relay_len, g_rx.decrypted, g_rx.is_pki,
                                    g_rx.channel_idx, (unsigned)g_rx.data.portnum, (unsigned)g_rx.data.payload_len, g_rx.data.bitfield,
                                    g_rx.data.request_id, (unsigned)ack_len, g_rx.key_mismatch, u1 - u0);
                    },
                    [&](meshy::MeshCoreBytes bytes) {
                        std::printf("{\"n\":%" PRIu32 ",\"t_ms\":%" PRIu32 ",\"len\":%u,\"rssi_dbm\":%.1f,\"snr_db\":%.2f,\"tuning\":\"%s\",\"freq_hz\":%" PRIu32
                                    ",\"bw_hz\":%" PRIu32 ",\"sf\":%u,\"raw_frame_hex\":\"", seq, t_ms, len, (double)rssi, (double)snr, tuning->name,
                                    tuning->freq_hz, tuning->bw_hz, tuning->sf);
                        printHex(g_frame, len);
                        std::printf("\"}\n");
                        mc::Frame f;
                        mc::Status s = mc::decode_frame(bytes, f);
                        if (s != mc::Status::Ok) {
                            ++mc_bad;
                            std::printf("# MC n=%" PRIu32 " not a MeshCore frame: %s\n", seq, mc::to_string(s));
                            return;
                        }
                        ++mc_ok;
                        uint8_t h[8] = {0};
                        mc::Status hs = mc::packet_hash(f, h);
                        std::printf("# MC n=%" PRIu32 " route=%s type=0x%02x path_byte=0x%02x path_len=%u payload_len=%u hash=", seq, routeName(f.route_type),
                                    f.payload_type, f.path_length_byte, (unsigned)f.path.size, (unsigned)f.payload.size);
                        if (hs == mc::Status::Ok) printHex(h, 8); else std::printf("(%s)", mc::to_string(hs));
                        std::printf("\n");
                        if (f.payload_type == static_cast<uint8_t>(mc::PayloadType::Advert)) {
                            // An ADVERT is signed by the node it describes. The signature
                            // is checked here, on the board; what it says is not printed.
                            mc::Advert adv;
                            mc::Status as = mc::decode_advert(f.payload, adv);
                            int64_t v0 = esp_timer_get_time();
                            bool sig_ok = as == mc::Status::Ok && mc::verify_advert(adv);
                            int64_t v1 = esp_timer_get_time();
                            if (sig_ok) ++adv_valid; else ++adv_not_valid;
                            std::printf("# ADV n=%" PRIu32 " decode=%s signature=%s verify_us=%" PRId64 "\n", seq, mc::to_string(as),
                                        sig_ok ? "valid" : "NOT_VALID", v1 - v0);
                        } else if (g_pub_ready && f.payload_type == static_cast<uint8_t>(mc::PayloadType::GrpTxt)) {
                            mc::ChanEncEnvelope env;
                            if (mc::decode_chan_enc_envelope(f.payload, env) == mc::Status::Ok
                                && env.channel_hash == g_pub_hash) {
                                uint8_t pt[mc::kMaxPacketPayload];
                                size_t  pt_len = 0;
                                mc::Status ds = mc::chan_enc_decrypt(g_pub_secret, f.payload,
                                                                     mc::byte_span{ pt, sizeof(pt) }, &pt_len);
                                if (ds == mc::Status::Ok) {
                                    mc::TxtMsgPlaintext msg;
                                    mc::Status ts = mc::decode_txt_msg_plaintext(mc::const_byte_span{ pt, pt_len }, msg);
                                    ++grp_pub_ok;
                                    std::printf("# GRP_DEC n=%" PRIu32 " ch_hash=0x%02x decrypt=ok txt=%s body_len=%u ts=%" PRIu32 "\n",
                                                seq, env.channel_hash, mc::to_string(ts),
                                                ts == mc::Status::Ok ? (unsigned)msg.body.size : 0u,
                                                ts == mc::Status::Ok ? msg.timestamp : 0u);
                                } else {
                                    ++grp_pub_fail;
                                    std::printf("# GRP_DEC n=%" PRIu32 " ch_hash=0x%02x decrypt=%s\n",
                                                seq, env.channel_hash, mc::to_string(ds));
                                }
                                mc::secure_zero(pt, sizeof(pt));
                            }
                        }
#if MESHY_DEVICE_ALLOW_NET_ADVERT
                        if (isOurAdvert(f)) {
                            ++g_advert_echoes;
                            std::printf("# ECHO n=%" PRIu32 " our ADVERT, passed on by a repeater: path_byte=0x%02x path_len=%u rssi=%.1f snr=%.2f (%" PRIu32 " heard so far)\n",
                                        seq, f.path_length_byte, (unsigned)f.path.size, (double)rssi, (double)snr, g_advert_echoes);
                        }
#endif
#if MESHY_DEVICE_ALLOW_CONVERSE
                        converseOnFrame(*tuning, g_frame, len, seq);
#endif
                    },
                    [&](meshy::KestrelBytes bytes) {
                        std::printf("{\"n\":%" PRIu32 ",\"t_ms\":%" PRIu32 ",\"len\":%u,\"rssi_dbm\":%.1f,\"snr_db\":%.2f,\"tuning\":\"%s\",\"freq_hz\":%" PRIu32
                                    ",\"bw_hz\":%" PRIu32 ",\"sf\":%u,\"raw_frame_hex\":\"", seq, t_ms, len, (double)rssi, (double)snr, tuning->name,
                                    tuning->freq_hz, tuning->bw_hz, tuning->sf);
                        printHex(g_frame, len);
                        std::printf("\"}\n");
                        ks::Frame f;
                        ks::Status s = ks::decode_frame(bytes, f);
                        if (s != ks::Status::Ok) {
                            ++ks_bad;
                            std::printf("# KS n=%" PRIu32 " not a Kestrel frame: %s\n", seq, ks::status_to_string(s));
                            return;
                        }
                        ++ks_ok;
                        std::printf("# KS n=%" PRIu32 " type=%u hops=%u/%u want_ack=%d broadcast=%d epoch=%u seq=%" PRIu32 " body_len=%u\n", seq,
                                    static_cast<unsigned>(f.header.frame_type), f.header.hop_limit, f.header.hop_start, f.header.want_ack,
                                    f.header.is_broadcast, f.header.epoch, f.header.seq, (unsigned)f.body.size);
                        if (f.header.frame_type == ks::FrameType::BeaconIdentity) {
                            // A beacon proves its own node id and is signed. Checked here;
                            // what it says about its node is not printed.
                            ks::VerifiedBeacon vb;
                            ks::Status bs = ks::verify_beacon(ks::const_byte_span{ bytes.data(), bytes.size() }, vb);
                            if (bs == ks::Status::Ok) ++ks_beacon_ok; else ++ks_beacon_bad;
                            std::printf("# KSB n=%" PRIu32 " beacon=%s\n", seq, ks::status_to_string(bs));
                        }
                    },
                    [&](const meshy::Identified&) {
                        std::printf("# RX n=%" PRIu32 " not identified (sync word 0x%02x)\n", seq, tuning->sync_word);
                    });
            }
        }
        watchReceiver(*tuning, irq);
#if MESHY_DEVICE_ALLOW_NET_ADVERT
        // After the receive handling above, so that a frame which arrived
        // while listening before talking is read before the next try.
        if (advert_wanted) {
            if (sendNetworkAdvert(*tuning)) {
                advert_wanted = false;
            } else if (nowMs() - advert_wanted_ms > 30000) {
                std::printf("# ADVERT not sent: the channel stayed in use for 30 s\n");
                advert_wanted = false;
            }
        }
#endif
        if (nowMs() - last_stat >= 30000) {
            last_stat = nowMs();
            std::printf("# STAT t=%" PRIu32 " tuning=%s ok=%" PRIu32 " crc_err=%" PRIu32 " hdr_err=%" PRIu32 " no_crc=%" PRIu32 " mc_ok=%" PRIu32 " mc_bad=%" PRIu32
                        " mt_parsed=%" PRIu32 " mt_decrypted=%" PRIu32 " rssi_inst=%.1f status=0x%02x floor=%.1f watchdog=%s restarts_floor=%" PRIu32
                        " restarts_preamble=%" PRIu32 " deaf_ms=%" PRIu32 " adverts_valid=%" PRIu32 " adverts_not_valid=%" PRIu32
                        " grp_pub_ok=%" PRIu32 " grp_pub_fail=%" PRIu32 " ks_ok=%" PRIu32 " ks_bad=%" PRIu32 " ks_beacons_valid=%" PRIu32
                        " ks_beacons_not_valid=%" PRIu32 " regulator=%s header_crc=%s\n", last_stat, tuning->name, ok_frames, crc_err, hdr_err, no_crc,
                        mc_ok, mc_bad, mt_parsed, mt_dec, (double)rssiInst(), getStatus(), (double)g_watch.baseline, g_watch.on ? "on" : "off",
                        g_watch.restarts_floor, g_watch.restarts_preamble, g_watch.deaf_ms, adv_valid, adv_not_valid, grp_pub_ok, grp_pub_fail,
                        ks_ok, ks_bad, ks_beacon_ok, ks_beacon_bad, g_dcdc ? "dcdc" : "ldo",
                        require_header_crc ? "required_on_meshcore" : "recorded_only");
        }
        g_screen.rx_ok  = ok_frames;
        g_screen.rx_err = crc_err + hdr_err;
        g_screen.no_crc = no_crc;
        screenService();
        sleepMs(2);
    }
}
