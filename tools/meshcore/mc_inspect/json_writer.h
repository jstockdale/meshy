// SPDX-License-Identifier: BSD-3-Clause
//
// tools/meshcore/mc_inspect/json_writer.h
//
// Minimal streaming JSON emitter for mc-inspect.  Builds one object into a
// std::string; the caller writes the finished line.  Correctness rules:
//
//   * commas are inserted by a per-container "first element" stack, so no
//     trailing or missing commas are possible as long as begin/end calls
//     pair up (checked by balanced() in debug paths and by the tests, which
//     parse every line);
//   * strings are escaped per RFC 8259: '"', '\\' and every byte below 0x20
//     are escaped; bytes >= 0x80 are copied only through utf8() after the
//     caller has validated them (utf8_valid), so the output is always valid
//     UTF-8;
//   * numbers are integers only (no floating point formatting); decimal
//     fixed-point values are built from integers by the caller.

#ifndef MC_INSPECT_JSON_WRITER_H
#define MC_INSPECT_JSON_WRITER_H

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace mci {

// Strict UTF-8 validation: rejects overlong forms, surrogates (U+D800..DFFF),
// code points above U+10FFFF and truncated sequences.
inline bool utf8_valid(const std::uint8_t* p, std::size_t n) noexcept {
    std::size_t i = 0;
    while (i < n) {
        const std::uint8_t c = p[i];
        if (c < 0x80u) { ++i; continue; }
        std::size_t len = 0;
        std::uint32_t cp = 0;
        if ((c & 0xE0u) == 0xC0u)      { len = 2; cp = c & 0x1Fu; }
        else if ((c & 0xF0u) == 0xE0u) { len = 3; cp = c & 0x0Fu; }
        else if ((c & 0xF8u) == 0xF0u) { len = 4; cp = c & 0x07u; }
        else return false;
        if (n - i < len) return false;
        for (std::size_t k = 1; k < len; ++k) {
            const std::uint8_t cc = p[i + k];
            if ((cc & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if ((len == 2 && cp < 0x80u) || (len == 3 && cp < 0x800u) ||
            (len == 4 && cp < 0x10000u)) return false;          // overlong
        if (cp >= 0xD800u && cp <= 0xDFFFu) return false;         // surrogate
        if (cp > 0x10FFFFu) return false;
        i += len;
    }
    return true;
}

class JsonWriter {
public:
    JsonWriter() { out_.reserve(2048); }

    void begin_object() { value_prefix(); out_.push_back('{'); first_.push_back(true); }
    void end_object()   { out_.push_back('}'); pop(); }
    void begin_array()  { value_prefix(); out_.push_back('['); first_.push_back(true); }
    void end_array()    { out_.push_back(']'); pop(); }

    // Object member name.  Names are compile-time ASCII literals.
    void key(const char* k) {
        element_prefix();
        out_.push_back('"');
        escape(reinterpret_cast<const std::uint8_t*>(k), std::char_traits<char>::length(k));
        out_.push_back('"');
        out_.push_back(':');
        after_key_ = true;
    }

    // ASCII string value (literal or tool-generated text).
    void str(const char* s) {
        value_prefix();
        out_.push_back('"');
        escape(reinterpret_cast<const std::uint8_t*>(s), std::char_traits<char>::length(s));
        out_.push_back('"');
    }
    void str(const std::string& s) {
        value_prefix();
        out_.push_back('"');
        escape(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
        out_.push_back('"');
    }
    // Bytes the caller has checked with utf8_valid().
    void utf8(const std::uint8_t* p, std::size_t n) {
        value_prefix();
        out_.push_back('"');
        escape(p, n);
        out_.push_back('"');
    }
    void hex(const std::uint8_t* p, std::size_t n) {
        static const char kDigits[] = "0123456789abcdef";
        value_prefix();
        out_.push_back('"');
        for (std::size_t i = 0; i < n; ++i) {
            out_.push_back(kDigits[(p[i] >> 4) & 0x0F]);
            out_.push_back(kDigits[p[i] & 0x0F]);
        }
        out_.push_back('"');
    }
    void u64(std::uint64_t v) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "%llu", static_cast<unsigned long long>(v));
        number(buf);
    }
    void i64(std::int64_t v) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(v));
        number(buf);
    }
    // A pre-formatted JSON number (e.g. a fixed-point decimal built from
    // integers).  The caller guarantees the text is a valid JSON number.
    void number(const char* text) {
        value_prefix();
        out_ += text;
    }
    void boolean(bool b) { value_prefix(); out_ += (b ? "true" : "false"); }
    void null()          { value_prefix(); out_ += "null"; }

    bool balanced() const { return first_.empty() && !after_key_; }
    const std::string& text() const { return out_; }

private:
    void element_prefix() {
        if (!first_.empty()) {
            if (!first_.back()) out_.push_back(',');
            first_.back() = false;
        }
    }
    void value_prefix() {
        if (after_key_) { after_key_ = false; return; }
        element_prefix();
    }
    void pop() { if (!first_.empty()) first_.pop_back(); }
    void escape(const std::uint8_t* p, std::size_t n) {
        static const char kDigits[] = "0123456789abcdef";
        for (std::size_t i = 0; i < n; ++i) {
            const std::uint8_t c = p[i];
            switch (c) {
                case '"':  out_ += "\\\""; break;
                case '\\': out_ += "\\\\"; break;
                case '\n': out_ += "\\n";  break;
                case '\r': out_ += "\\r";  break;
                case '\t': out_ += "\\t";  break;
                default:
                    if (c < 0x20u) {
                        out_ += "\\u00";
                        out_.push_back(kDigits[(c >> 4) & 0x0F]);
                        out_.push_back(kDigits[c & 0x0F]);
                    } else {
                        out_.push_back(static_cast<char>(c));
                    }
            }
        }
    }

    std::string       out_;
    std::vector<bool> first_;
    bool              after_key_ = false;
};

}  // namespace mci

#endif  // MC_INSPECT_JSON_WRITER_H
