// SPDX-License-Identifier: BSD-3-Clause
//
// Hardware test firmware for the LilyGO T-Display-P4 V1 (ESP32-P4 + SX1262).
// It tunes the radio from a meshy radio config, hands every received frame to
// MeshSession::processRx, and prints what meshy made of it. This is a test
// tool, not part of the library: meshy itself has no radio driver.
//
// Receive only by default. The firmware can put the radio into transmit only
// when built with -DMESHY_DEVICE_ALLOW_TX=1, and then only to send one of the
// fixed text broadcasts in kMessages when its digit key arrives on the
// console. Auto-ACKs and relay frames that meshy builds are counted and
// discarded in both builds; they are never sent.
//
// Console output, one line per event (tests/device/tools reads these):
//   RX    a frame with a good CRC: time, length, RSSI, SNR, hex
//   MESH  what processRx reported for it
//   APP   the decoded payload, by port
//   ERR   a frame the radio rejected (header or CRC error)
//   NOCRC the RX frame that follows declared no CRC in its LoRa header, so
//         nothing checked it; it is handed on all the same
//   TX / TXLBT / TXDONE / ECHO   transmit build only; ECHO is one of our own
//         packets heard back from another station
//
// Board wiring is from LilyGO's lilygo_device_driver (t_display_p4/v1): SPI2
// SCLK=2 MOSI=3 MISO=4, radio CS=24, BUSY=6; XL9535 expander at I2C 0x20 on
// SDA=7 SCL=8 with IO0 = 3V3 enable (the vendor driver drives it 0), IO1 =
// antenna select (1 internal, 0 external), IO16 = radio reset, IO17 = radio
// DIO1. Radio commands and register addresses are from the Semtech SX1261/2
// datasheet.

#ifndef MESHY_DEVICE_ALLOW_TX
#define MESHY_DEVICE_ALLOW_TX 0
#endif

#include <meshy/meshy.h>

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Whether a received frame's LoRa header declared a CRC (tests/device/common).
#include "rx_header_crc.h"

namespace {

// The only things the transmit build will ever put on the air: text
// broadcasts on channel 0, one per digit key. Edit these for your own test.
const char* const kMessages[] = {
    "meshy tx test 1",
    "meshy tx test 2",
    "meshy tx test 3",
    "meshy tx test 4",
};
constexpr int kMessageCount = sizeof(kMessages) / sizeof(kMessages[0]);
constexpr int8_t kMaxTxDbm = 22;      // SX1262 ceiling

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
#if MESHY_DEVICE_ALLOW_TX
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

MeshModemPreset g_tx_preset = MODEM_MEDIUM_FAST;

struct RadioState { bool tcxo = false; uint16_t errors_boot = 0, errors_xosc = 0, errors_final = 0; char version[17] = {0}; };
RadioState g_radio;
uint8_t g_out0 = 0, g_out1 = 0;

bool boardInit() {
    // I2C + expander
    i2c_master_bus_config_t bc = {};
    bc.i2c_port = I2C_NUM_0; bc.sda_io_num = kSda; bc.scl_io_num = kScl;
    bc.clk_source = I2C_CLK_SRC_DEFAULT; bc.glitch_ignore_cnt = 7; bc.flags.enable_internal_pullup = true;
    i2c_master_bus_handle_t bus = nullptr;
    if (i2c_new_master_bus(&bc, &bus) != ESP_OK) { std::printf("BOARD i2c bus init failed\n"); return false; }
    esp_err_t pr = i2c_master_probe(bus, kXlAddr, 100);
    std::printf("BOARD xl9535 probe at 0x20: %s\n", pr == ESP_OK ? "ACK" : "no answer");
    if (pr != ESP_OK) return false;
    i2c_device_config_t dc = {};
    dc.dev_addr_length = I2C_ADDR_BIT_LEN_7; dc.device_address = kXlAddr; dc.scl_speed_hz = 100000;
    if (i2c_master_bus_add_device(bus, &dc, &g_xl) != ESP_OK) return false;

    uint8_t in0 = 0, in1 = 0, cfg0 = 0, cfg1 = 0;
    xlRead(0x00, &in0); xlRead(0x01, &in1); xlRead(0x02, &g_out0); xlRead(0x03, &g_out1); xlRead(0x06, &cfg0); xlRead(0x07, &cfg1);
    std::printf("BOARD xl9535 before: in=%02x %02x out=%02x %02x cfg=%02x %02x\n", in0, in1, g_out0, g_out1, cfg0, cfg1);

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
    xlRead(0x00, &in0); xlRead(0x01, &in1); xlRead(0x06, &cfg0); xlRead(0x07, &cfg1);
    std::printf("BOARD xl9535 after:  in=%02x %02x out=%02x %02x cfg=%02x %02x ok=%d\n", in0, in1, g_out0, g_out1, cfg0, cfg1, ok);
    if (!ok) return false;

    // BUSY + SPI
    gpio_config_t gc = {};
    gc.pin_bit_mask = 1ULL << kBusy; gc.mode = GPIO_MODE_INPUT;
    gpio_config(&gc);
    spi_bus_config_t sb = {};
    sb.mosi_io_num = kMosi; sb.miso_io_num = kMiso; sb.sclk_io_num = kSclk; sb.quadwp_io_num = -1; sb.quadhd_io_num = -1;
    if (spi_bus_initialize(SPI2_HOST, &sb, SPI_DMA_DISABLED) != ESP_OK) { std::printf("BOARD spi bus init failed\n"); return false; }
    spi_device_interface_config_t sd = {};
    sd.mode = 0; sd.clock_speed_hz = 2 * 1000 * 1000; sd.spics_io_num = kCs; sd.queue_size = 1;
    if (spi_bus_add_device(SPI2_HOST, &sd, &g_spi) != ESP_OK) { std::printf("BOARD spi device add failed\n"); return false; }
    std::printf("BOARD busy pin after reset: %d (0 = radio ready)\n", gpio_get_level(kBusy));
    return true;
}

void setAntenna(bool internal) {
    g_out0 = internal ? (uint8_t)(g_out0 | 0x02) : (uint8_t)(g_out0 & ~0x02);
    xlWrite(0x02, g_out0);
    std::printf("BOARD antenna: %s (VCTL=%d)\n", internal ? "internal" : "external", internal ? 1 : 0);
}

bool radioInit() {
    if (!waitBusy(500)) { std::printf("RADIO busy stuck high after reset\n"); return false; }
    cmd({0x80, 0x00});                                  // SetStandby(STDBY_RC)
    uint8_t st = getStatus();
    readReg(0x0320, reinterpret_cast<uint8_t*>(g_radio.version), 16);
    for (int i = 0; i < 16; ++i) if (g_radio.version[i] < 32 || g_radio.version[i] > 126) g_radio.version[i] = (g_radio.version[i] == 0) ? ' ' : '?';
    g_radio.errors_boot = getErrors();
    std::printf("RADIO status=0x%02x (mode %u) version='%s' errors_at_boot=0x%04x\n", st, (st >> 4) & 7, g_radio.version, g_radio.errors_boot);
    if (std::strncmp(g_radio.version, "SX126", 5) != 0) { std::printf("RADIO this does not look like an SX126x\n"); return false; }

    // Oscillator: try plain crystal first. If the XOSC does not start, the module has a TCXO fed from DIO3.
    cmd({0x07, 0x00, 0x00});                            // ClearDeviceErrors
    cmd({0x80, 0x01});                                  // SetStandby(STDBY_XOSC)
    sleepMs(10);
    g_radio.errors_xosc = getErrors();
    std::printf("RADIO errors after STDBY_XOSC without TCXO control: 0x%04x%s\n", g_radio.errors_xosc,
                (g_radio.errors_xosc & 0x0020) ? " (XOSC_START_ERR)" : "");
    if (g_radio.errors_xosc & 0x0020) {
        g_radio.tcxo = true;
        cmd({0x80, 0x00});
        cmd({0x07, 0x00, 0x00});
        cmd({0x97, 0x02, 0x00, 0x01, 0x40});            // SetDIO3AsTcxoCtrl(1.8 V, 320 * 15.625 us = 5 ms)
        cmd({0x80, 0x01});
        sleepMs(10);
        std::printf("RADIO errors after STDBY_XOSC with DIO3 TCXO 1.8 V: 0x%04x\n", getErrors());
    }
    cmd({0x80, 0x00});
    cmd({0x9D, 0x01});                                  // SetDIO2AsRfSwitchCtrl(enable)
    cmd({0x89, 0x7F});                                  // Calibrate(all)
    waitBusy(500);
    cmd({0x98, 0xE1, 0xE9});                            // CalibrateImage(902..928 MHz)
    waitBusy(500);
    cmd({0x8A, 0x01});                                  // SetPacketType(LoRa)
    cmd({0x8F, 0x00, 0x00});                            // SetBufferBaseAddress(tx 0, rx 0)
    const uint8_t boosted = 0x96;
    writeReg(0x08AC, &boosted, 1);                      // RX boosted gain
    g_radio.errors_final = getErrors();
    std::printf("RADIO oscillator: %s; errors after calibration: 0x%04x\n", g_radio.tcxo ? "TCXO on DIO3" : "crystal", g_radio.errors_final);
    return true;
}

// Program the modem from a meshy radio config and start continuous receive.
bool radioListen(const MeshRadioConfig& c) {
    cmd({0x80, 0x00});
    uint32_t freq_hz = (uint32_t)((double)c.frequency_mhz * 1e6 + 0.5);
    uint32_t frf = (uint32_t)(((uint64_t)freq_hz << 25) / 32000000ULL);
    cmd({0x86, (uint8_t)(frf >> 24), (uint8_t)(frf >> 16), (uint8_t)(frf >> 8), (uint8_t)frf});
    uint8_t bw = (c.bandwidth_khz >= 499.0f) ? 0x06 : (c.bandwidth_khz >= 249.0f) ? 0x05 : 0x04;
    float t_sym_ms = (float)(1u << c.spreading_factor) / c.bandwidth_khz;
    uint8_t ldro = (t_sym_ms >= 16.38f) ? 1 : 0;
    cmd({0x8B, c.spreading_factor, bw, (uint8_t)(c.coding_rate - 4), ldro});                 // SetModulationParams
    cmd({0x8C, (uint8_t)(c.preamble_length >> 8), (uint8_t)c.preamble_length, 0x00, 0xFF, 0x01, 0x00}); // explicit header, max len, CRC on, standard IQ
    // One-byte LoRa sync word 0xXY maps to the SX126x register pair 0xX4 0xY4.
    uint8_t sw[2] = { (uint8_t)((c.sync_word & 0xF0) | 0x04), (uint8_t)(((c.sync_word & 0x0F) << 4) | 0x04) };
    writeReg(0x0740, sw, 2);
    uint8_t iq = 0; readReg(0x0736, &iq, 1); iq |= 0x04; writeReg(0x0736, &iq, 1);         // standard-IQ setting per datasheet
    const uint16_t mask = 0x0002 | 0x0020 | 0x0040;     // RxDone | HeaderErr | CrcErr
    const uint16_t status_mask = mask | 0x0004 | 0x0010; // also latch PreambleDetected and HeaderValid for listen-before-talk
    cmd({0x08, (uint8_t)(status_mask >> 8), (uint8_t)status_mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    cmd({0x82, 0xFF, 0xFF, 0xFF});                      // SetRx(continuous)
    sleepMs(5);
    uint8_t back[2] = {0}; readReg(0x0740, back, 2);
    uint8_t st = getStatus();
    std::printf("RADIO tuned %.4f MHz (frf=0x%08" PRIx32 ") sf=%u bw=%.0f kHz cr=4/%u ldro=%u preamble=%u sync=0x%02x->reg %02x%02x readback %02x%02x; status=0x%02x (mode %u, 5 = RX) errors=0x%04x\n",
                (double)c.frequency_mhz, frf, c.spreading_factor, (double)c.bandwidth_khz, c.coding_rate, ldro,
                c.preamble_length, c.sync_word, sw[0], sw[1], back[0], back[1], st, (st >> 4) & 7, getErrors());
    return ((st >> 4) & 7) == 5;
}

// Transmit one frame, then return to continuous receive on the same settings.
// Listen-before-talk: wait for the channel to sit near the noise floor.
int radioTransmit(const MeshRadioConfig& c, const uint8_t* frame, size_t len, int8_t dbm, float floor_dbm) {
#if !MESHY_DEVICE_ALLOW_TX
    (void)c; (void)frame; (void)len; (void)dbm; (void)floor_dbm;
    return 0;       // receive-only build: there is no transmit path
#else
    // Listen before talk. The channel counts as clear after 300 ms in which the
    // receiver saw no preamble or header and the RSSI stayed within 4 dB of the
    // noise floor. LoRa frames can sit below the floor, so the preamble
    // detector matters more than the RSSI reading.
    uint32_t t0 = nowMs();
    int quiet = 0, preambles = 0;
    float last = 0, peak = -200;
    clearIrq(0x0004 | 0x0010);
    while (quiet < 30 && nowMs() - t0 < 8000) {
        uint16_t irq = getIrq();
        if (irq & (0x0002 | 0x0020 | 0x0040)) return -1;        // a frame just arrived; let the main loop read it first
        if (!readRssiInst(&last)) { quiet = 0; sleepMs(10); continue; }
        if (last > peak) peak = last;
        bool busy = last > floor_dbm + 4.0f;
        if (irq & (0x0004 | 0x0010)) { busy = true; ++preambles; clearIrq(0x0004 | 0x0010); }
        quiet = busy ? 0 : quiet + 1;
        sleepMs(10);
    }
    std::printf("TXLBT waited %" PRIu32 " ms, last rssi %.1f peak %.1f dBm (floor %.1f), preambles seen %d, %s\n", nowMs() - t0,
                (double)last, (double)peak, (double)floor_dbm, preambles, quiet >= 30 ? "clear" : "still busy, sending anyway after timeout");

    cmd({0x80, 0x00});                                                   // standby
    cmd({0x8C, (uint8_t)(c.preamble_length >> 8), (uint8_t)c.preamble_length, 0x00, (uint8_t)len, 0x01, 0x00});
    if (!writeBuffer(frame, len)) return 0;
    uint8_t q = 0; readReg(0x0889, &q, 1); q |= 0x04; writeReg(0x0889, &q, 1);   // datasheet: set for any LoRa BW other than 500 kHz
    cmd({0x95, 0x04, 0x07, 0x00, 0x01});                                 // SetPaConfig: SX1262, up to +22 dBm
    cmd({0x8E, (uint8_t)dbm, 0x04});                                     // SetTxParams: power, 200 us ramp
    uint8_t clamp = 0; readReg(0x08D8, &clamp, 1); clamp |= 0x1E; writeReg(0x08D8, &clamp, 1);   // datasheet: TX clamp for antenna mismatch
    const uint16_t mask = 0x0001 | 0x0200;                               // TxDone | Timeout
    cmd({0x08, (uint8_t)(mask >> 8), (uint8_t)mask, (uint8_t)(mask >> 8), (uint8_t)mask, 0, 0, 0, 0});
    clearIrq(0xFFFF);
    int64_t u0 = esp_timer_get_time();
    cmd({0x83, 0x02, 0xEE, 0x00});                                       // SetTx, timeout 3 s
    uint16_t irq = 0;
    while (((irq = getIrq()) & mask) == 0 && esp_timer_get_time() - u0 < 4000000) sleepMs(1);
    int64_t u1 = esp_timer_get_time();
    uint16_t errs = getErrors();
    std::printf("TXDONE irq=0x%04x %s on_air_ms=%" PRId64 " expected_airtime_ms=%" PRIu32 " errors=0x%04x\n", irq,
                (irq & 0x0001) ? "tx_done" : "TIMEOUT", (u1 - u0) / 1000, meshPacketAirtimeMs(g_tx_preset, len), errs);
    clearIrq(0xFFFF);
    return (irq & 0x0001) ? 1 : 0;
#endif
}

void printHex(const uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]); }
void printText(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) { char ch = (char)p[i]; std::putchar((ch >= 32 && ch < 127 && ch != '"') ? ch : '.'); }
}

MeshSession g_session;
MeshRxResult g_rx;
uint8_t g_frame[256];

void startSession(MeshModemPreset preset, uint32_t node) {
    g_session.init(REGION_US, preset, ROLE_CLIENT, node);
    g_session.channels.addDefaultChannel();
    g_session.pki.generate();
    // The id the next transmission will carry, worked out on a copy of the
    // generator so that looking does not use it up.
    MeshPacketIdGen peek = g_session.id_gen;
    uint32_t next_id = peek.next();
    std::printf("MESHY session node=%08" PRIx32 " preset=%s channel0 name='%s' hash=0x%02x key_len=%d next_packet_id=%08" PRIx32 "\n", node,
                meshPresetName(preset), g_session.channels.effectiveName(0), g_session.channels.channels[0].hash,
                g_session.channels.channels[0].key.length, next_id);
    std::printf("MESHY tx_ready=%d ids_permuted=%d\n", g_session.txReady(), g_session.id_gen.permuted);
    // Two backoff draws, so a capture shows whether they repeat from boot to boot.
    std::printf("MESHY backoff_sample_ms=%" PRIu32 ",%" PRIu32 "\n", meshRebroadcastDelayMs(preset, ROLE_CLIENT, 10.0f),
                meshRebroadcastDelayMs(preset, ROLE_CLIENT, 10.0f));
}

} // namespace

extern "C" void app_main(void) {
#if MESHY_DEVICE_ALLOW_TX
    std::printf("\n=== meshy listener with test transmit (digit keys 1-%d send a fixed text broadcast) ===\n", kMessageCount);
#else
    std::printf("\n=== meshy listener (receive only: this build cannot transmit) ===\n");
#endif
    uint8_t mac[6] = {0};
    esp_efuse_mac_get_default(mac);
    uint32_t node = ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16) | ((uint32_t)mac[4] << 8) | mac[5];

    if (!boardInit() || !radioInit()) { std::printf("LISTEN init failed\n=== LISTEN ABORT ===\n"); return; }

    MeshModemPreset preset = MODEM_MEDIUM_FAST;
    startSession(preset, node);
    if (!radioListen(g_session.radioConfig())) { std::printf("LISTEN radio did not enter RX\n=== LISTEN ABORT ===\n"); return; }
#if MESHY_DEVICE_ALLOW_TX
    std::printf("LISTEN ready. keys: i/e antenna, m/l/s preset MediumFast/LongFast/ShortFast, n noise floor, 1-%d transmit\n", kMessageCount);
#else
    std::printf("LISTEN ready. keys: i/e antenna, m/l/s preset MediumFast/LongFast/ShortFast, n noise floor\n");
#endif

    // Noise floor for listen-before-talk.
    float floor_dbm = -110.0f;
    {
        float sum = 0; int got = 0;
        for (int i = 0; i < 100; ++i) {
            float r = 0.0f;
            if (readRssiInst(&r)) { sum += r; ++got; }
            sleepMs(5);
        }
        if (got > 0) floor_dbm = sum / got;
    }
    std::printf("NOISE startup floor %.1f dBm\n", (double)floor_dbm);

    struct Sent { uint32_t id; uint32_t t_ms; uint8_t frame[MESH_MAX_PAYLOAD]; size_t len; int echoes; };
    static Sent sent[8];
    int sent_count = 0;

    static uint8_t pending[MESH_MAX_PAYLOAD];
    size_t pending_len = 0;
    char pending_msg = 0;
    uint32_t pending_not_before = 0;

    uint32_t seq = 0, ok_frames = 0, crc_err = 0, hdr_err = 0, last_stat = nowMs();
    // Frames whose LoRa header declared no CRC: counted and marked with a NOCRC
    // line, and handed on as before. Nothing checked their payload
    // (rx_header_crc.h).
    uint32_t no_crc = 0;
    for (;;) {
        int ch = std::fgetc(stdin);
        if (ch == 'i' || ch == 'e') { setAntenna(ch == 'i'); }
        else if (ch == 'm' || ch == 'l' || ch == 's') {
            preset = (ch == 'm') ? MODEM_MEDIUM_FAST : (ch == 'l') ? MODEM_LONG_FAST : MODEM_SHORT_FAST;
            startSession(preset, node);
            radioListen(g_session.radioConfig());
#if MESHY_DEVICE_ALLOW_TX
        } else if (ch >= '1' && ch < '1' + kMessageCount && sent_count < 8 && pending_len == 0) {
            // Build the frame once; it is sent from the main loop when the channel is clear.
            pending_msg = (char)ch;
            pending_len = g_session.buildTextTx(0, MESH_ADDR_BROADCAST, kMessages[ch - '1'], /*want_ack=*/false, /*ok_to_mqtt=*/false, pending);
            if (pending_len == 0) std::printf("TX build failed for message %c\n", ch);
            else { pending_not_before = nowMs() + meshTxDelayMs(preset, 25.0f); }   // meshy's random pre-TX backoff
#endif
        } else if (ch == 'n') {
            float lo = 0, hi = -200, sum = 0;
            int got = 0;
            for (int i = 0; i < 50; ++i) {
                float r = 0.0f;
                if (readRssiInst(&r)) { if (r < lo) lo = r; if (r > hi) hi = r; sum += r; ++got; }
                sleepMs(2);
            }
            std::printf("NOISE rssi_inst min=%.1f avg=%.1f max=%.1f dBm n=%d\n",
                        (double)lo, got ? (double)(sum / got) : -200.0, (double)hi, got);
        }

        uint16_t irq = getIrq();
        if (irq & (0x0002 | 0x0020 | 0x0040)) {
            ++seq;
            uint8_t t[4] = {0x13, 0, 0, 0}, r[4] = {0};
            bool spi_ok = xfer(t, r, 4);
            uint8_t len = r[2], start = r[3];
            uint8_t pt[5] = {0x14, 0, 0, 0, 0}, pr[5] = {0};
            spi_ok = spi_ok && xfer(pt, pr, 5);
            float rssi = -0.5f * pr[2], snr = 0.25f * (int8_t)pr[3];
            bool hdr_bad = (irq & 0x0020) != 0;
            uint8_t hdr_crc_reg = 0;
            bool    hdr_crc = false;
            if (spi_ok && !hdr_bad) {
                const bool reg_ok = readReg(meshy_device::kRegRxHeaderCrc, &hdr_crc_reg, 1);
                hdr_crc = meshy_device::headerDeclaredCrc(reg_ok, hdr_crc_reg);
                spi_ok  = reg_ok && readBuffer(start, g_frame, len);
            }
            clearIrq(irq);
            uint32_t t_ms = nowMs();
            const meshy_device::RxVerdict verdict = meshy_device::rxVerdict(irq, hdr_crc, false);
            if (!spi_ok) {
                std::printf("SPI_ERR n=%" PRIu32 " t=%" PRIu32 " irq=0x%04x spi_read_failed\n", seq, t_ms, irq);
            } else if (verdict != meshy_device::RxVerdict::Ok) {
                if (verdict == meshy_device::RxVerdict::HeaderError) ++hdr_err; else ++crc_err;
                std::printf("ERR n=%" PRIu32 " t=%" PRIu32 " irq=0x%04x %s len=%u rssi=%.1f snr=%.2f\n", seq, t_ms, irq,
                            meshy_device::rxVerdictName(verdict), len, (double)rssi, (double)snr);
            } else {
                ++ok_frames;
                if (!hdr_crc) {
                    ++no_crc;
                    std::printf("NOCRC n=%" PRIu32 " hdr_crc_reg=0x%02x\n", seq, hdr_crc_reg);
                }
                std::printf("RX n=%" PRIu32 " t=%" PRIu32 " len=%u rssi=%.1f snr=%.2f hex=", seq, t_ms, len, (double)rssi, (double)snr);
                printHex(g_frame, len);
                std::printf("\n");

                int64_t u0 = esp_timer_get_time();
                bool parsed = g_session.processRx(g_frame, len, rssi, snr, &g_rx);
                int64_t u1 = esp_timer_get_time();
                size_t ack_len = g_session.pendingAckLen();      // counted, never sent
                g_session.clearPendingAck();
                static uint8_t relay[MESH_MAX_PAYLOAD];
                size_t relay_len = (parsed && g_rx.should_rebroadcast) ? g_session.buildRelay(relay, g_frame, len) : 0;   // built, never sent
                const MeshRxPacket& p = g_rx.packet;
                std::printf("MESH n=%" PRIu32 " parsed=%d to=%08" PRIx32 " from=%08" PRIx32 " id=%08" PRIx32
                            " hl=%u hs=%u wa=%d mq=%d ch=%02x nh=%02x rn=%02x dup=%d own=%d relay=%d relay_len=%u dec=%d pki=%d chidx=%d port=%u plen=%u bitfield=%" PRIu32
                            " req=%08" PRIx32 " ack_len=%u keymis=%d us=%" PRId64 "\n",
                            seq, parsed, p.to, p.from, p.id, p.hop_limit, p.hop_start, p.want_ack, p.via_mqtt, p.channel_hash,
                            p.next_hop, p.relay_node, g_rx.is_duplicate, g_rx.is_own_echo, g_rx.should_rebroadcast, (unsigned)relay_len, g_rx.decrypted, g_rx.is_pki,
                            g_rx.channel_idx, (unsigned)g_rx.data.portnum, (unsigned)g_rx.data.payload_len, g_rx.data.bitfield,
                            g_rx.data.request_id, (unsigned)ack_len, g_rx.key_mismatch, u1 - u0);
                if (parsed && p.from == node) {
                    for (int si = 0; si < sent_count; ++si) {
                        if (sent[si].id != p.id) continue;
                        ++sent[si].echoes;
                        // A relay may change only hop_limit (flags) and relay_node; everything else must be ours.
                        bool same = len == sent[si].len && std::memcmp(g_frame, sent[si].frame, 12) == 0
                                 && (g_frame[12] & 0xF8) == (sent[si].frame[12] & 0xF8) && g_frame[13] == sent[si].frame[13]
                                 && g_frame[14] == sent[si].frame[14]
                                 && std::memcmp(g_frame + 16, sent[si].frame + 16, len - 16) == 0;
                        std::printf("ECHO n=%" PRIu32 " id=%08" PRIx32 " copy=%d delay_ms=%" PRIu32 " hl=%u hs=%u rn=%02x rssi=%.1f snr=%.2f bytes_match=%d\n",
                                    seq, p.id, sent[si].echoes, t_ms - sent[si].t_ms, p.hop_limit, p.hop_start, p.relay_node,
                                    (double)rssi, (double)snr, same);
                    }
                }
                if (parsed && g_rx.decrypted) {
                    const MeshData& d = g_rx.data;
                    if (d.portnum == PORT_TEXT_MESSAGE) {
                        std::printf("APP n=%" PRIu32 " text=\"", seq); printText(d.payload, d.payload_len); std::printf("\"\n");
                    } else if (d.portnum == PORT_NODEINFO) {
                        MeshUser u{};
                        bool okd = meshDecodeUser(d.payload, d.payload_len, &u);
                        std::printf("APP n=%" PRIu32 " user ok=%d id=\"", seq, okd); printText((const uint8_t*)u.id, std::strlen(u.id));
                        std::printf("\" long=\""); printText((const uint8_t*)u.long_name, std::strlen(u.long_name));
                        std::printf("\" short=\""); printText((const uint8_t*)u.short_name, std::strlen(u.short_name));
                        std::printf("\" hw=%u role=%u licensed=%d keylen=%u unmsg=%d stored_keys=%u\n", u.hw_model, u.role, u.is_licensed,
                                    u.public_key_len, u.is_unmessagable, (unsigned)g_session.node_keys.count);
                    } else if (d.portnum == PORT_POSITION) {
                        MeshPosition pos{};
                        bool okd = meshDecodePosition(d.payload, d.payload_len, &pos);
                        std::printf("APP n=%" PRIu32 " position ok=%d lat_i=%" PRId32 " lon_i=%" PRId32 " alt=%" PRId32 " time=%" PRIu32 " prec=%" PRIu32 "\n",
                                    seq, okd, pos.latitude_i, pos.longitude_i, pos.altitude, pos.time, pos.precision_bits);
                    } else if (d.portnum == PORT_TELEMETRY) {
                        MeshTelemetry tm{};
                        bool okd = meshDecodeTelemetry(d.payload, d.payload_len, &tm);
                        std::printf("APP n=%" PRIu32 " telemetry ok=%d time=%" PRIu32 " has_dm=%d batt=%" PRIu32 " volt=%.3f chutil=%.2f airtx=%.2f up=%" PRIu32 "\n",
                                    seq, okd, tm.time, tm.has_device_metrics, tm.device_metrics.battery_level, (double)tm.device_metrics.voltage,
                                    (double)tm.device_metrics.channel_utilization, (double)tm.device_metrics.air_util_tx, tm.device_metrics.uptime_seconds);
                    } else if (d.portnum == PORT_ROUTING) {
                        std::printf("APP n=%" PRIu32 " routing is_ack_or_nak=%d has_err=%d err=%u for=%08" PRIx32 "\n", seq, g_rx.is_ack_or_nak,
                                    g_rx.has_routing_error, (unsigned)g_rx.routing_error, g_rx.ack_for_packet_id);
                    } else {
                        std::printf("APP n=%" PRIu32 " other port=%u\n", seq, (unsigned)d.portnum);
                    }
                }
            }
        }
        if (pending_len > 0 && (int32_t)(nowMs() - pending_not_before) >= 0 && (getIrq() & (0x0002 | 0x0020 | 0x0040)) == 0) {
            MeshRadioConfig rc = g_session.radioConfig();
            int8_t dbm = rc.tx_power_dbm > kMaxTxDbm ? kMaxTxDbm : rc.tx_power_dbm;
            g_tx_preset = preset;
            int r = radioTransmit(rc, pending, pending_len, dbm, floor_dbm);
            if (r >= 0) {
                std::printf("TX msg=%c text=\"%s\" id=%08" PRIx32 " len=%u power_dbm=%d freq=%.4f sent=%d hex=", pending_msg,
                            kMessages[pending_msg - '1'], meshReadU32LE(pending + 8), (unsigned)pending_len, dbm, (double)rc.frequency_mhz, r);
                printHex(pending, pending_len);
                std::printf("\n");
                if (r == 1) {
                    Sent& sref = sent[sent_count++];
                    sref.id = meshReadU32LE(pending + 8); sref.t_ms = nowMs(); sref.len = pending_len; sref.echoes = 0;
                    std::memcpy(sref.frame, pending, pending_len);
                }
                pending_len = 0;
                radioListen(rc);
            }   // r == -1: a frame arrived during listen-before-talk; try again on the next pass
        }
        if (nowMs() - last_stat >= 30000) {
            last_stat = nowMs();
            std::printf("STAT t=%" PRIu32 " ok=%" PRIu32 " crc_err=%" PRIu32 " hdr_err=%" PRIu32 " no_crc=%" PRIu32 " rssi_inst=%.1f status=0x%02x keys=%u\n", last_stat, ok_frames,
                        crc_err, hdr_err, no_crc, (double)rssiInst(), getStatus(), (unsigned)g_session.node_keys.count);
        }
        sleepMs(2);
    }
}
