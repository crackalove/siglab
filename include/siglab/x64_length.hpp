#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace siglab {

enum class X64DecodeStatus : uint8_t {
    Ok = 0,
    NeedMoreBytes,
    InvalidOpcode,
    Unsupported,
    TooLong,
};

enum class X64OpcodeMap : uint8_t {
    OneByte = 0,
    Map0F = 1,
    Map0F38 = 2,
    Map0F3A = 3,
};

const char* x64_decode_status_text(X64DecodeStatus status);

// Result of decoding one x86-64 instruction. The decoder is table driven and
// reports enough metadata for signature generation: where displacement,
// relative branch fields and pointer-sized immediates live.
struct X64Insn {
    X64DecodeStatus status = X64DecodeStatus::NeedMoreBytes;
    std::string error;

    uint8_t length = 0;
    X64OpcodeMap map = X64OpcodeMap::OneByte;
    uint8_t opcode = 0;          // final opcode byte (after 0F / 0F 38 / 0F 3A)
    uint8_t opcode_offset = 0;   // file offset of the final opcode byte
    uint8_t prefix_count = 0;    // legacy prefixes (LOCK/REP/segment/66/67)
    uint8_t rex = 0;
    bool rex_w = false;

    bool prefix_lock = false;
    bool prefix_repne = false;
    bool prefix_rep = false;
    bool prefix_opsize = false;
    bool prefix_addrsize = false;
    uint8_t segment_prefix = 0;

    uint8_t operand_size = 4;    // 2, 4 or 8 bytes
    uint8_t address_size = 8;    // 8 or 4 bytes

    bool has_modrm = false;
    uint8_t modrm = 0;
    uint8_t modrm_offset = 0;
    bool has_sib = false;
    uint8_t sib = 0;
    uint8_t sib_offset = 0;

    uint8_t disp_offset = 0;
    uint8_t disp_size = 0;
    // True for an address-dependent disp32: RIP-relative [rip+disp32]
    // (mod=00, rm=101) or SIB with no base (mod=00, base=101).
    bool address_disp = false;
    bool rip_relative = false;
    bool sib_no_base = false;

    bool is_relative = false;
    uint8_t rel_offset = 0;
    uint8_t rel_size = 0;

    uint8_t imm_offset = 0;
    uint8_t imm_size = 0;        // first immediate (or imm16 of ENTER)
    bool has_second_imm = false;
    uint8_t second_imm_offset = 0;
    uint8_t second_imm_size = 0;

    // A 4/8-byte immediate or moffs field that may hold an absolute address.
    // Used only when --wildcard-abs is enabled.
    bool abs_imm_candidate = false;
    uint8_t abs_imm_offset = 0;
    uint8_t abs_imm_size = 0;

    // Number of bytes occupied by prefixes, REX, opcode map escape(s) and the
    // final opcode. Useful for structural quality scoring.
    size_t structural_bytes() const noexcept;
};

// Decodes a single instruction from the beginning of `data[0..size)`.
// Never reads past `data + size` and never reports a length above 15.
X64Insn decode_x64(const uint8_t* data, size_t size);

} // namespace siglab
