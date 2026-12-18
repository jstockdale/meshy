// SPDX-License-Identifier: BSD-3-Clause
//
// MeshCore frame sniffer for the LilyGO T-Display-P4 V1 (ESP32-P4 + SX1262).
// It tunes the radio to a MeshCore network's settings, prints every frame
// the radio receives, and prints what meshy's MeshCore frame parser made of
// it. This is a test tool, not part of the library: meshy has no radio
// driver.
//
// Receive only. There is no transmit code in this file, under any build
// flag: nothing here issues the radio's SetTx command or configures its
// power amplifier.
//
// Console output. Every line begins with "# " except the one line per good
// frame, which is JSON, so that
//
//   grep '^{' capture.log > frames.jsonl
//   meshy-meshcore-sdr decode-hex --file frames.jsonl [--keys KEYS]
//
// decodes a capture on the desktop (tools/meshcore). Lines:
//
//   {...}     a frame with a good CRC: sequence number, time, length, RSSI,
//             SNR, radio settings, and the bytes as raw_frame_hex
//   # MC      what meshy::identify and meshy::meshcore::decode_frame said
//   # ERR     a frame the radio rejected (header or CRC error), or one whose
//             LoRa header declared no CRC (no_crc, with its bytes); key h
//             turns that refusal off, and such a frame then gets # NOCRC
//   # STAT    counters, every 30 s
//   # KAT     known-answer checks of the crypto backend, once at boot
//
// Frames are printed as received, encrypted payloads included; nothing is
// decrypted on the device. A capture still holds other people's traffic:
// never commit one (tests/device/README.md).
//
// Board wiring is from LilyGO's lilygo_device_driver (t_display_p4/v1), as
// in ../t_display_p4_radio: SPI2 SCLK=2 MOSI=3 MISO=4, radio CS=24, BUSY=6;
// XL9535 expander at I2C 0x20 on SDA=7 SCL=8 with IO0 = 3V3 enable, IO1 =
// antenna select (1 internal, 0 external), IO16 = radio reset, IO17 = radio
// DIO1.
//
// Radio commands, parameter codes and register addresses are from the
// Semtech SX1261/2 data sheet, Rev. 1.2 (June 2019); the table or section
// is cited where each is used. The LoRa settings every MeshCore node shares
// (sync word, preamble, CRC, header mode) are section 5 of the MeshCore
// protocol specification, through meshy/meshcore/detail/radio.h.

#include <meshy/protocols.h>

#include "bootloader_random.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// What a reception is taken for, and whether its LoRa header declared a CRC
// (tests/device/common).
#include "rx_header_crc.h"

namespace {

namespace mc = meshy::meshcore;

// ---------------- Radio settings ----------------
//
// Section 5 of the specification fixes the sync word, preamble, CRC and
// header mode, and leaves frequency, bandwidth, spreading factor and coding
// rate to each network. `spec` below is the specification's own default.
// The others are regional settings taken from public community listings
// (the same table tools/meshcore's `list-presets` prints, which names its
// sources); they are not normative, and a network may use something else.
// The coding rate matters only for transmit: a LoRa receiver reads it from
// each frame's header.
struct Tuning {
    char        key;
    const char* name;
    uint32_t    freq_hz;
    uint32_t    bw_hz;
    uint8_t     sf;
};
const Tuning kTunings[] = {
    { '1', "spec-default", mc::kDefaultFrequencyHz, mc::kDefaultBandwidthHz, mc::kDefaultSpreadingFactor },
    { '2', "us-ca",        910525000u,  62500u,  7 },
    { '3', "au-narrow",    916575000u,  62500u,  7 },
    { '4', "au-mid",       915075000u, 125000u,  9 },
    { '5', "au-wide",      915800000u, 250000u, 10 },
    { '6', "nz",           917375000u,  62500u,  7 },
    { '7', "eu-uk-narrow", 869618000u,  62500u,  8 },
};
constexpr int kTuningCount = sizeof(kTunings) / sizeof(kTunings[0]);

constexpr gpio_num_t kSclk = GPIO_NUM_2, kMosi = GPIO_NUM_3, kMiso = GPIO_NUM_4;
constexpr gpio_num_t kCs = GPIO_NUM_24, kBusy = GPIO_NUM_6;
constexpr gpio_num_t kSda = GPIO_NUM_7, kScl = GPIO_NUM_8;
constexpr uint8_t kXlAddr = 0x20;

i2c_master_dev_handle_t g_xl = nullptr;
spi_device_handle_t g_spi = nullptr;

uint32_t nowMs() { return static_cast<uint32_t>(esp_timer_get_time() / 1000); }
void sleepMs(uint32_t ms) { vTaskDelay(pdMS_TO_TICKS(ms)); }

// ---------------- XL9535 ----------------
bool xlRead(uint8_t reg, uint8_t* v) {
    return i2c_master_transmit_receive(g_xl, &reg, 1, v, 1, 100) == ESP_OK;
}
bool xlWrite(uint8_t reg, uint8_t v) {
    uint8_t b[2] = { reg, v };
    return i2c_master_transmit(g_xl, b, 2, 100) == ESP_OK;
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

struct RadioState { bool tcxo = false; char version[17] = {0}; };
RadioState g_radio;
uint8_t g_out0 = 0, g_out1 = 0;

bool boardInit() {
    i2c_master_bus_config_t bc = {};
    bc.i2c_port = I2C_NUM_0; bc.sda_io_num = kSda; bc.scl_io_num = kScl;
    bc.clk_source = I2C_CLK_SRC_DEFAULT; bc.glitch_ignore_cnt = 7; bc.flags.enable_internal_pullup = true;
    i2c_master_bus_handle_t bus = nullptr;
    if (i2c_new_master_bus(&bc, &bus) != ESP_OK) { std::printf("# BOARD i2c bus init failed\n"); return false; }
    esp_err_t pr = i2c_master_probe(bus, kXlAddr, 100);
    std::printf("# BOARD xl9535 probe at 0x20: %s\n", pr == ESP_OK ? "ACK" : "no answer");
    if (pr != ESP_OK) return false;
    i2c_device_config_t dc = {};
    dc.dev_addr_length = I2C_ADDR_BIT_LEN_7; dc.device_address = kXlAddr; dc.scl_speed_hz = 100000;
    if (i2c_master_bus_add_device(bus, &dc, &g_xl) != ESP_OK) return false;

    uint8_t cfg0 = 0, cfg1 = 0;
    xlRead(0x02, &g_out0); xlRead(0x03, &g_out1); xlRead(0x06, &cfg0); xlRead(0x07, &cfg1);

    // Same order as the vendor driver: load the latches, then switch direction.
    g_out0 = (uint8_t)((g_out0 & ~0x01) | 0x02);   // IO0 = 0 (3V3 enable, as the vendor drives it), IO1 = 1 (internal antenna)
    g_out1 = (uint8_t)(g_out1 & ~0x40);            // IO16 = 0 (radio held in reset)
    bool ok = xlWrite(0x02, g_out0) && xlWrite(0x03, g_out1);
    cfg0 = (uint8_t)(cfg0 & ~0x03);                // IO0, IO1 outputs
    cfg1 = (uint8_t)((cfg1 & ~0x40) | 0x80);       // IO16 output, IO17 (DIO1) input
    ok = ok && xlWrite(0x06, cfg0) && xlWrite(0x07, cfg1);
    sleepMs(5);
    g_out1 |= 0x40;                                // release radio reset
    ok = ok && xlWrite(0x03, g_out1);
    sleepMs(20);
    std::printf("# BOARD xl9535 out=%02x %02x cfg=%02x %02x ok=%d\n", g_out0, g_out1, cfg0, cfg1, ok);
    if (!ok) return false;

    gpio_config_t gc = {};
    gc.pin_bit_mask = 1ULL << kBusy; gc.mode = GPIO_MODE_INPUT;
    gpio_config(&gc);
    spi_bus_config_t sb = {};
    sb.mosi_io_num = kMosi; sb.miso_io_num = kMiso; sb.sclk_io_num = kSclk; sb.quadwp_io_num = -1; sb.quadhd_io_num = -1;
    if (spi_bus_initialize(SPI2_HOST, &sb, SPI_DMA_DISABLED) != ESP_OK) { std::printf("# BOARD spi bus init failed\n"); return false; }
    spi_device_interface_config_t sd = {};
    sd.mode = 0; sd.clock_speed_hz = 2 * 1000 * 1000; sd.spics_io_num = kCs; sd.queue_size = 1;
    if (spi_bus_add_device(SPI2_HOST, &sd, &g_spi) != ESP_OK) { std::printf("# BOARD spi device add failed\n"); return false; }
    std::printf("# BOARD busy pin after reset: %d (0 = radio ready)\n", gpio_get_level(kBusy));
    return true;
}

void setAntenna(bool internal) {
    g_out0 = internal ? (uint8_t)(g_out0 | 0x02) : (uint8_t)(g_out0 & ~0x02);
    xlWrite(0x02, g_out0);
    std::printf("# BOARD antenna: %s (VCTL=%d)\n", internal ? "internal" : "external", internal ? 1 : 0);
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
    if (errors_xosc & 0x0020) {                         // XOSC_START_ERR
        g_radio.tcxo = true;
        cmd({0x80, 0x00});
        cmd({0x07, 0x00, 0x00});
        cmd({0x97, 0x02, 0x00, 0x01, 0x40});            // SetDIO3AsTcxoCtrl(1.8 V, 320 * 15.625 us = 5 ms)
        cmd({0x80, 0x01});
        sleepMs(10);
    }
    cmd({0x80, 0x00});
    cmd({0x96, 0x01});                                  // SetRegulatorMode(DC-DC), data sheet 13.1.4
    cmd({0x9D, 0x01});                                  // SetDIO2AsRfSwitchCtrl(enable)
    cmd({0x89, 0x7F});                                  // Calibrate(all)
    waitBusy(500);
    cmd({0x8A, 0x01});                                  // SetPacketType(LoRa)
    cmd({0x8F, 0x00, 0x00});                            // SetBufferBaseAddress(tx 0, rx 0)
    const uint8_t boosted = 0x96;                       // register table: Rx Gain 0x08AC, 0x96 = boosted, 0x94 = power saving
    writeReg(0x08AC, &boosted, 1);
    std::printf("# RADIO oscillator: %s; errors after calibration: 0x%04x\n", g_radio.tcxo ? "TCXO on DIO3" : "crystal", getErrors());
    return true;
}

// ---------------- Receiver watchdog ----------------
// Ported from tests/device/t3_s3_radio (docs/VALIDATION.md): recovers from
// SX1262 continuous-RX deaf lockups where GetRssiInst jumps ~15 dB and stays
// stuck with no IRQ pending, or a false preamble latches without ending.
struct RxWatch {
    bool     on = true;
    float    baseline = 0.0f;
    float    sum = 0.0f, lo = 0.0f, hi = -200.0f;
    int      n = 0;
    uint32_t last_sample_ms = 0;
    int      high_blocks = 0;
    int      deaf_start_blocks = 0;
    uint32_t preamble_ms = 0;
    uint32_t restarts_floor = 0, restarts_preamble = 0;
    uint32_t deaf_ms = 0;
};
RxWatch g_watch;

constexpr int   kWatchBlock       = 30;
constexpr float kWatchRiseDb      = 8.0f;
constexpr float kWatchSteadyDb    = 4.0f;
constexpr float kWatchDeafFloorDb = -82.0f;

void watchNewTuning() {
    RxWatch fresh;
    fresh.on = g_watch.on;
    g_watch = fresh;
}

uint32_t maxAirtimeMs(const Tuning& t) {
    uint32_t symbol_us = (uint32_t)(((uint64_t)1000000u << t.sf) / t.bw_hz);
    uint32_t de = (symbol_us >= 16380u) ? 2u : 0u;
    uint32_t num = 8u * 255u + 28u + 16u - 4u * t.sf;
    uint32_t den = 4u * (t.sf - de);
    // Explicit-header RX decodes any coding rate (4/5..4/8), so budget worst-case CR 4/8.
    uint32_t payload_symbols = 8u + ((num + den - 1u) / den) * 8u;
    uint64_t us = (uint64_t)(mc::kLoRaPreambleSymbols + 5u + payload_symbols) * symbol_us;
    return (uint32_t)(us * 5u / 4000u) + 100u;
}

void restartReceive(const char* why, float level, bool print) {
    if (print) {
        std::printf("# RXRESTART t=%" PRIu32 " reason=%s level=%.1f baseline=%.1f\n",
                    nowMs(), why, (double)level, (double)g_watch.baseline);
    }
    clearIrq(0xFFFF);
    cmd({0x80, 0x00});                                  // SetStandby(STDBY_RC)
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    g_watch.sum = 0.0f; g_watch.lo = 0.0f; g_watch.hi = -200.0f; g_watch.n = 0;
    g_watch.high_blocks = 0;
    g_watch.deaf_start_blocks = 0;
    g_watch.preamble_ms = 0;
}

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
    if (!readRssiInst(&r)) return;
    if (in_frame) { w.sum = 0.0f; w.lo = 0.0f; w.hi = -200.0f; w.n = 0; return; }
    w.sum += r;
    if (r < w.lo) w.lo = r;
    if (r > w.hi) w.hi = r;
    if (++w.n < kWatchBlock) return;
    float avg = w.sum / (float)w.n;
    bool steady = (w.hi - w.lo) <= kWatchSteadyDb;
    w.sum = 0.0f; w.lo = 0.0f; w.hi = -200.0f; w.n = 0;
    if (!steady) { w.high_blocks = 0; w.deaf_start_blocks = 0; return; }
    if (w.baseline == 0.0f || avg < w.baseline) w.baseline = avg;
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
    if (!w.on) return;
    restartReceive("floor", avg, ++w.restarts_floor <= 5);
}

// Data sheet Table 13-48, LoRa ModParam2: the code for each bandwidth this
// sniffer supports. A bandwidth that is not in the list is refused: the
// radio is never left on a setting other than the one asked for.
bool bandwidthCode(uint32_t bw_hz, uint8_t* code) {
    switch (bw_hz) {
        case  62500u: *code = 0x03; return true;        // LORA_BW_62
        case 125000u: *code = 0x04; return true;        // LORA_BW_125
        case 250000u: *code = 0x05; return true;        // LORA_BW_250
        case 500000u: *code = 0x06; return true;        // LORA_BW_500
        default:      return false;
    }
}

// Data sheet section 9.2.1, image calibration: freq1, freq2 for the band
// the frequency is in. Bands the board's radio module is not built for are
// refused.
bool imageCalibration(uint32_t freq_hz, uint8_t* f1, uint8_t* f2) {
    if (freq_hz >= 902000000u && freq_hz <= 928000000u) { *f1 = 0xE1; *f2 = 0xE9; return true; }
    if (freq_hz >= 863000000u && freq_hz <= 870000000u) { *f1 = 0xD7; *f2 = 0xDB; return true; }
    return false;
}

// Program the modem for a MeshCore network and start continuous receive.
bool radioListen(const Tuning& t) {
    uint8_t bw = 0, cal1 = 0, cal2 = 0;
    if (!bandwidthCode(t.bw_hz, &bw)) { std::printf("# RADIO bandwidth %" PRIu32 " Hz is not supported; not retuned\n", t.bw_hz); return false; }
    if (!imageCalibration(t.freq_hz, &cal1, &cal2)) { std::printf("# RADIO %" PRIu32 " Hz is outside 863-870 and 902-928 MHz; not retuned\n", t.freq_hz); return false; }
    if (t.sf < 5 || t.sf > 12) { std::printf("# RADIO spreading factor %u is out of range; not retuned\n", t.sf); return false; }

    cmd({0x80, 0x00});                                  // standby
    cmd({0x98, cal1, cal2});                            // CalibrateImage for this band
    waitBusy(500);
    uint32_t frf = (uint32_t)(((uint64_t)t.freq_hz << 25) / 32000000ULL);
    cmd({0x86, (uint8_t)(frf >> 24), (uint8_t)(frf >> 16), (uint8_t)(frf >> 8), (uint8_t)frf});
    // Low data rate optimisation: the data sheet (13.4.5.2) sets it when the
    // symbol time is 16.38 ms or more, which is also the specification's
    // rule. Both ends must agree on it, so it follows the rule and nothing
    // else. Symbol time is 2^SF / BW.
    uint32_t symbol_us = (uint32_t)(((uint64_t)1000000u << t.sf) / t.bw_hz);
    uint8_t ldro = (symbol_us >= 16380u) ? 1 : 0;
    // SetModulationParams: SF, BW code, CR code (Table 13-49: 4/5 = 0x01), LDRO.
    // The coding rate set here is for transmit; receive takes it from each header.
    cmd({0x8B, t.sf, bw, (uint8_t)(mc::kDefaultCodingRate - 4), ldro});
    // SetPacketParams (Tables 13-66 to 13-70): preamble length, explicit
    // header (0x00), maximum payload length, CRC on (0x01), standard IQ (0x00).
    const uint16_t preamble = mc::kLoRaPreambleSymbols;
    cmd({0x8C, (uint8_t)(preamble >> 8), (uint8_t)preamble, 0x00, 0xFF, 0x01, 0x00});
    // One-byte LoRa sync word 0xXY maps to the register pair 0xX4 0xY4 at
    // 0x0740/0x0741; the data sheet's register table gives 0x1424 for a
    // private network, which is what MeshCore's 0x12 becomes.
    const uint8_t sync = mc::kLoRaSyncWord;
    uint8_t sw[2] = { (uint8_t)((sync & 0xF0) | 0x04), (uint8_t)(((sync & 0x0F) << 4) | 0x04) };
    writeReg(0x0740, sw, 2);
    uint8_t iq = 0; readReg(0x0736, &iq, 1); iq |= 0x04; writeReg(0x0736, &iq, 1);   // section 15.4: bit 2 set for standard IQ
    const uint16_t mask = 0x0002 | 0x0020 | 0x0040;     // RxDone | HeaderErr | CrcErr
    const uint16_t status_mask = mask | 0x0004 | 0x0010; // also latch PreambleDetected and HeaderValid for the watchdog
    cmd({0x08, (uint8_t)(status_mask >> 8), (uint8_t)status_mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    sleepMs(5);
    uint8_t back[2] = {0}; readReg(0x0740, back, 2);
    uint8_t st = getStatus();
    bool sync_ok = back[0] == sw[0] && back[1] == sw[1] && back[0] == 0x14 && back[1] == 0x24;
    watchNewTuning();
    std::printf("# RADIO tuned '%s' %" PRIu32 " Hz (frf=0x%08" PRIx32 ") bw=%" PRIu32 " Hz (code 0x%02x) sf=%u symbol=%" PRIu32 " us ldro=%u preamble=%u "
                "sync=0x%02x->reg %02x%02x readback %02x%02x (%s) image_cal=%02x %02x; status=0x%02x (mode %u, 5 = RX) errors=0x%04x\n",
                t.name, t.freq_hz, frf, t.bw_hz, bw, t.sf, symbol_us, ldro, preamble, sync, sw[0], sw[1], back[0], back[1],
                sync_ok ? "ok" : "MISMATCH", cal1, cal2, st, (st >> 4) & 7, getErrors());
    return ((st >> 4) & 7) == 5 && sync_ok;
}

void printHex(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]); }

const char* routeName(uint8_t rt) {
    switch (static_cast<mc::RouteType>(rt)) {
        case mc::RouteType::TransportFlood:  return "transport_flood";
        case mc::RouteType::Flood:           return "flood";
        case mc::RouteType::Direct:          return "direct";
        case mc::RouteType::TransportDirect: return "transport_direct";
    }
    return "?";
}
const char* payloadName(uint8_t pt) {
    switch (static_cast<mc::PayloadType>(pt)) {
        case mc::PayloadType::Req:       return "REQ";
        case mc::PayloadType::Response:  return "RESPONSE";
        case mc::PayloadType::TxtMsg:    return "TXT_MSG";
        case mc::PayloadType::Ack:       return "ACK";
        case mc::PayloadType::Advert:    return "ADVERT";
        case mc::PayloadType::GrpTxt:    return "GRP_TXT";
        case mc::PayloadType::GrpData:   return "GRP_DATA";
        case mc::PayloadType::AnonReq:   return "ANON_REQ";
        case mc::PayloadType::Path:      return "PATH";
        case mc::PayloadType::Trace:     return "TRACE";
        case mc::PayloadType::Multipart: return "MULTIPART";
        case mc::PayloadType::Control:   return "CONTROL";
        case mc::PayloadType::RawCustom: return "RAW_CUSTOM";
    }
    return "reserved";
}

// Known-answer checks of the crypto backend on this device, from the
// standards that define the primitives. They say whether the MeshCore
// side's hashing and encryption work here; they are not a test suite.
bool sameBytes(const uint8_t* a, const uint8_t* b, size_t n) { return std::memcmp(a, b, n) == 0; }
void knownAnswers() {
    const mc::detail::CryptoBackend* be = mc::detail::current_backend();
    int pass = 0, fail = 0;
    auto check = [&](const char* what, bool ok) { ok ? ++pass : ++fail; std::printf("# KAT %-34s %s\n", what, ok ? "ok" : "FAIL"); };

    // FIPS 180-4, SHA-256 of "abc".
    static const uint8_t sha_abc[32] = { 0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                                         0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad };
    uint8_t d[32] = {0};
    bool ok = be->sha256(reinterpret_cast<const uint8_t*>("abc"), 3, d);
    check("SHA-256 (FIPS 180-4, abc)", ok && sameBytes(d, sha_abc, 32));

    // RFC 4231 test case 1, HMAC-SHA-256.
    static const uint8_t hmac_tc1[32] = { 0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
                                          0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7 };
    uint8_t hkey[20]; std::memset(hkey, 0x0b, sizeof hkey);
    ok = be->hmac_sha256(hkey, sizeof hkey, reinterpret_cast<const uint8_t*>("Hi There"), 8, d);
    check("HMAC-SHA-256 (RFC 4231 case 1)", ok && sameBytes(d, hmac_tc1, 32));

    // FIPS 197 appendix C.1, AES-128.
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

    // Ed25519: mbedTLS has none, so this backend's comes from Monocypher.
    // ed25519_available() verifies RFC 8032's first test vector with it.
    check("Ed25519 verifies RFC 8032 test 1", mc::ed25519_available());
    std::printf("# KAT summary: %d ok, %d failed\n", pass, fail);
}

uint8_t g_frame[256];

// The public channel's key (kPublicChannelPsk) and the hash byte it must give
// (kPublicChannelHash). The build takes both from the "public" fixture channel
// of the specification author's synthetic pack (make_public_channel.py), so
// neither is typed in here. It is the key every user of the protocol has; it
// is kept in this test tool and is not in the protocol library (see
// docs/meshcore/CORRECTIONS.md). The sniffer uses it to report whether a group
// message decrypts: a status, a length and a timestamp. The text is wiped and
// never printed.
#include "public_channel.inc"
uint8_t g_pub_secret[32] = {0};
uint8_t g_pub_hash       = 0;
bool    g_pub_ready      = false;

} // namespace

extern "C" void app_main(void) {
    // Enable hardware TRNG entropy source for LoRa-only builds where Wi-Fi/BT
    // RF subsystems are disabled.
    bootloader_random_enable();
    std::printf("\n# === meshy MeshCore sniffer (receive only: this firmware has no transmit code) ===\n");
    std::printf("# meshy MeshCore support %d.%d.%d; frame=%u bytes max, payload=%u max, path=%u max; sizeof(Frame)=%u\n",
                MESHY_MESHCORE_VERSION_MAJOR, MESHY_MESHCORE_VERSION_MINOR, MESHY_MESHCORE_VERSION_PATCH,
                (unsigned)mc::kMaxFrameSize, (unsigned)mc::kMaxPacketPayload, (unsigned)mc::kMaxPath, (unsigned)sizeof(mc::Frame));
    knownAnswers();
    {
        mc::const_byte_span psk{ kPublicChannelPsk, sizeof(kPublicChannelPsk) };
        g_pub_ready = mc::channel_secret_from_psk(psk, g_pub_secret) == mc::Status::Ok
                   && mc::channel_hash_from_psk(psk, g_pub_hash) == mc::Status::Ok
                   && g_pub_hash == kPublicChannelHash;   // what the device computes is what the pack states
        std::printf("# PUBLIC_CH ready=%d hash=0x%02x (metadata-only decrypt check; text never logged)\n",
                    g_pub_ready ? 1 : 0, g_pub_hash);
    }

    if (!boardInit() || !radioInit()) { std::printf("# SNIFF init failed\n# === SNIFF ABORT ===\n"); return; }

    const Tuning* tuning = &kTunings[0];
    if (!radioListen(*tuning)) { std::printf("# SNIFF radio did not enter RX\n# === SNIFF ABORT ===\n"); return; }
    std::printf("# SNIFF ready. keys:");
    for (int i = 0; i < kTuningCount; ++i) std::printf(" %c=%s", kTunings[i].key, kTunings[i].name);
    std::printf(", i/e antenna, n noise floor, w watchdog off/on, r restart rx\n");

    uint32_t seq = 0, ok_frames = 0, crc_err = 0, hdr_err = 0, well_formed = 0, malformed = 0, ambiguous = 0, last_stat = nowMs();
    // A frame whose LoRa header declared no CRC reaches us looking like a good
    // one. It is refused, as a stock node refuses it (rx_header_crc.h); key
    // `h` turns that off and leaves the record.
    uint32_t no_crc = 0;
    bool     require_header_crc = true;
    uint32_t adv_valid = 0, adv_not_valid = 0, grp_pub_ok = 0, grp_pub_fail = 0;
    for (;;) {
        int ch = std::fgetc(stdin);
        if (ch == 'i' || ch == 'e') { setAntenna(ch == 'i'); }
        else if (ch == 'w') {
            g_watch.on = !g_watch.on;
            std::printf("# WATCHDOG %s\n", g_watch.on ? "on" : "off");
        } else if (ch == 'r') {
            restartReceive("key", rssiInst(), true);
        } else if (ch == 'h') {
            require_header_crc = !require_header_crc;
            std::printf("# HEADER_CRC %s\n", require_header_crc ? "required" : "recorded_only");
        } else if (ch == 'n') {
            float lo = 0, hi = -200, sum = 0;
            int got = 0;
            for (int i = 0; i < 50; ++i) {
                float r = 0.0f;
                if (readRssiInst(&r)) { if (r < lo) lo = r; if (r > hi) hi = r; sum += r; ++got; }
                sleepMs(2);
            }
            std::printf("# NOISE rssi_inst min=%.1f avg=%.1f max=%.1f dBm n=%d\n",
                        (double)lo, got ? (double)(sum / got) : -200.0, (double)hi, got);
        } else {
            for (int i = 0; i < kTuningCount; ++i) {
                if (ch != kTunings[i].key) continue;
                // On a refusal the radio is in standby; go back to where it was.
                if (radioListen(kTunings[i])) tuning = &kTunings[i];
                else radioListen(*tuning);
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
            const meshy_device::RxVerdict verdict = meshy_device::rxVerdict(irq, hdr_crc, require_header_crc);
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
                // Handed on although its header declared no CRC: the refusal is off.
                if (!hdr_crc) std::printf("# NOCRC n=%" PRIu32 " hdr_crc_reg=0x%02x\n", seq, hdr_crc_reg);
                std::printf("{\"n\":%" PRIu32 ",\"t_ms\":%" PRIu32 ",\"len\":%u,\"rssi_dbm\":%.1f,\"snr_db\":%.2f,\"preset\":\"%s\",\"freq_hz\":%" PRIu32
                            ",\"bw_hz\":%" PRIu32 ",\"sf\":%u,\"raw_frame_hex\":\"", seq, t_ms, len, (double)rssi, (double)snr, tuning->name,
                            tuning->freq_hz, tuning->bw_hz, tuning->sf);
                printHex(g_frame, len);
                std::printf("\"}\n");

                // The radio was set to MeshCore's sync word, so that is the
                // protocol; what the bytes alone would have said is printed
                // beside it, to show how often they cannot tell.
                int64_t u0 = esp_timer_get_time();
                meshy::Identified by_radio = meshy::identify(g_frame, len, mc::kLoRaSyncWord);
                meshy::Identified by_bytes = meshy::identify(g_frame, len);
                if (by_bytes.ambiguous()) ++ambiguous;
                meshy::dispatch(by_radio,
                    [&](meshy::MeshtasticBytes) {
                        std::printf("# MC n=%" PRIu32 " unexpected: identified as Meshtastic on a MeshCore sync word\n", seq);
                    },
                    [&](meshy::MeshCoreBytes bytes) {
                        mc::Frame f;
                        mc::Status s = mc::decode_frame(bytes, f);
                        if (s != mc::Status::Ok) {
                            ++malformed;
                            std::printf("# MC n=%" PRIu32 " not a MeshCore frame: %s (by_bytes=%s)\n", seq, mc::to_string(s),
                                        meshy::to_string(by_bytes.protocol()));
                            return;
                        }
                        ++well_formed;
                        uint8_t h[8] = {0};
                        mc::Status hs = mc::packet_hash(f, h);
                        int64_t u1 = esp_timer_get_time();
                        bool trace = f.payload_type == static_cast<uint8_t>(mc::PayloadType::Trace);
                        std::printf("# MC n=%" PRIu32 " route=%s type=%s(0x%02x) ", seq, routeName(f.route_type), payloadName(f.payload_type), f.payload_type);
                        if (trace) std::printf("trace_cursor=%u ", f.path_length_byte);
                        else std::printf("hops=%u hash_size=%u ", mc::hop_count_from_path_byte(f.path_length_byte),
                                         mc::hash_size_for_code(mc::size_code_from_path_byte(f.path_length_byte)));
                        std::printf("path_len=%u payload_len=%u ", (unsigned)f.path.size, (unsigned)f.payload.size);
                        if (f.has_transport_codes) std::printf("tc=%04x,%04x ", f.transport_code_1, f.transport_code_2);
                        std::printf("hash=");
                        if (hs == mc::Status::Ok) printHex(h, 8); else std::printf("(%s)", mc::to_string(hs));
                        std::printf(" by_bytes=%s%s us=%" PRId64 "\n", meshy::to_string(by_bytes.protocol()),
                                    by_bytes.ambiguous() ? "(ambiguous)" : "", u1 - u0);
                        if (f.payload_type == static_cast<uint8_t>(mc::PayloadType::Advert)) {
                            mc::Advert adv;
                            mc::Status as = mc::decode_advert(f.payload, adv);
                            int64_t v0 = esp_timer_get_time();
                            bool sig_ok = as == mc::Status::Ok && mc::verify_advert(adv);
                            int64_t v1 = esp_timer_get_time();
                            if (sig_ok) ++adv_valid; else ++adv_not_valid;
                            std::printf("# ADV n=%" PRIu32 " decode=%s signature=%s verify_us=%" PRId64 "\n",
                                        seq, mc::to_string(as), sig_ok ? "valid" : "NOT_VALID", v1 - v0);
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
                    },
                    [&](const meshy::Identified&) {
                        std::printf("# MC n=%" PRIu32 " unexpected: not identified on a MeshCore sync word\n", seq);
                    });
            }
        }
        watchReceiver(*tuning, irq);
        if (nowMs() - last_stat >= 30000) {
            last_stat = nowMs();
            std::printf("# STAT t=%" PRIu32 " preset=%s ok=%" PRIu32 " crc_err=%" PRIu32 " hdr_err=%" PRIu32 " no_crc=%" PRIu32 " header_crc=%s well_formed=%" PRIu32 " malformed=%" PRIu32
                        " ambiguous_by_bytes=%" PRIu32 " rssi_inst=%.1f status=0x%02x floor=%.1f watchdog=%s restarts_floor=%" PRIu32
                        " restarts_preamble=%" PRIu32 " deaf_ms=%" PRIu32 " adverts_valid=%" PRIu32 " adverts_not_valid=%" PRIu32
                        " grp_pub_ok=%" PRIu32 " grp_pub_fail=%" PRIu32 "\n", last_stat, tuning->name, ok_frames, crc_err, hdr_err,
                        no_crc, require_header_crc ? "required" : "recorded_only", well_formed, malformed, ambiguous, (double)rssiInst(), getStatus(), (double)g_watch.baseline,
                        g_watch.on ? "on" : "off", g_watch.restarts_floor, g_watch.restarts_preamble, g_watch.deaf_ms,
                        adv_valid, adv_not_valid, grp_pub_ok, grp_pub_fail);
        }
        sleepMs(2);
    }
}
