#include "siglab/x64_length.hpp"

#include <array>
#include <cstdio>

namespace siglab {

namespace {

enum class ImmKind : uint8_t {
    None = 0,
    Imm8,
    Imm16,
    ImmZ,       // imm16 with 66, otherwise imm32 (also with REX.W: imm32)
    ImmMovR,    // B8+rd: imm64 with REX.W, imm16 with 66, otherwise imm32
    Moffs,      // address-sized absolute offset (8 bytes, or 4 with 67)
    Rel8,
    Rel32,
    Enter,      // imm16 + imm8 (C8)
};

enum class Special : uint8_t {
    None = 0,
    GroupF6,    // F6 /0,/1: imm8
    GroupF7,    // F7 /0,/1: immz
    GroupFE,    // FE /0,/1 only
    GroupFF,    // FF /0..6 (not /7)
};

struct OpAttrs {
    bool modrm = false;
    ImmKind imm = ImmKind::None;
    Special special = Special::None;
    bool invalid = true;
    bool unsupported = false;
};

constexpr OpAttrs A(bool modrm = false, ImmKind imm = ImmKind::None,
                    Special special = Special::None) {
    OpAttrs a;
    a.modrm = modrm;
    a.imm = imm;
    a.special = special;
    a.invalid = false;
    return a;
}

constexpr OpAttrs Bad() {
    OpAttrs a;
    a.invalid = true;
    return a;
}

constexpr OpAttrs Unsupported() {
    OpAttrs a;
    a.unsupported = true;
    a.invalid = false;
    return a;
}

constexpr std::array<OpAttrs, 256> make_one_byte_table() {
    std::array<OpAttrs, 256> t{};
    for (auto& e : t) e.invalid = true;
    auto set = [&t](int i, OpAttrs a) { t[static_cast<size_t>(i)] = a; };
    auto range = [&t](int lo, int hi, OpAttrs a) {
        for (int i = lo; i <= hi; ++i) t[static_cast<size_t>(i)] = a;
    };

    // ALU groups: 00-05, 08-0D, 10-15, 18-1D, 20-25, 28-2D, 30-35, 38-3D.
    for (int base : {0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38}) {
        range(base, base + 3, A(true));
        set(base + 4, A(false, ImmKind::Imm8));
        set(base + 5, A(false, ImmKind::ImmZ));
    }
    // 06/07/0E/16/17/1E/1F/27/2F/37/3F stay invalid in 64-bit mode.

    range(0x50, 0x5F, A());                 // push/pop r64
    set(0x62, Unsupported());               // EVEX prefix / BOUND (invalid in x64)
    set(0x63, A(true));                     // movsxd
    set(0x68, A(false, ImmKind::ImmZ));     // push imm32/imm16
    set(0x69, A(true, ImmKind::ImmZ));      // imul r, r/m, imm
    set(0x6A, A(false, ImmKind::Imm8));     // push imm8
    set(0x6B, A(true, ImmKind::Imm8));      // imul r, r/m, imm8
    range(0x6C, 0x6F, A());                 // ins/outs

    range(0x70, 0x7F, A(false, ImmKind::Rel8)); // jcc rel8
    set(0x80, A(true, ImmKind::Imm8));
    set(0x81, A(true, ImmKind::ImmZ));
    set(0x83, A(true, ImmKind::Imm8));
    range(0x84, 0x8F, A(true));             // test/xchg/mov/lea/pop r/m

    range(0x90, 0x99, A());                 // nop/xchg/cbw/cwd/cdq/cqo etc.
    range(0x9B, 0x9F, A());                 // wait/pushfq/popfq/sahf/lahf
    range(0xA0, 0xA3, A(false, ImmKind::Moffs));
    range(0xA4, 0xA7, A());                 // movs/cmps
    set(0xA8, A(false, ImmKind::Imm8));
    set(0xA9, A(false, ImmKind::ImmZ));
    range(0xAA, 0xAF, A());                 // stos/lods/scas

    range(0xB0, 0xB7, A(false, ImmKind::Imm8));    // mov r8, imm8
    range(0xB8, 0xBF, A(false, ImmKind::ImmMovR)); // mov r, imm

    set(0xC0, A(true, ImmKind::Imm8));
    set(0xC1, A(true, ImmKind::Imm8));
    set(0xC2, A(false, ImmKind::Imm16));    // ret imm16
    set(0xC3, A());                         // ret
    set(0xC4, Unsupported());               // VEX3 / LES (invalid in x64)
    set(0xC5, Unsupported());               // VEX2 / LDS (invalid in x64)
    set(0xC6, A(true, ImmKind::Imm8));
    set(0xC7, A(true, ImmKind::ImmZ));
    set(0xC8, A(false, ImmKind::Enter));    // enter imm16, imm8
    set(0xC9, A());                         // leave
    set(0xCA, A(false, ImmKind::Imm16));    // retf imm16
    set(0xCB, A());                         // retf
    set(0xCC, A());                         // int3
    set(0xCD, A(false, ImmKind::Imm8));     // int imm8
    set(0xCF, A());                         // iret
    range(0xD0, 0xD3, A(true));             // shifts by 1/CL
    set(0xD7, A());                         // xlat
    range(0xD8, 0xDF, A(true));             // x87 escapes

    range(0xE0, 0xE3, A(false, ImmKind::Rel8)); // loop/jrcxz rel8
    set(0xE4, A(false, ImmKind::Imm8));
    set(0xE5, A(false, ImmKind::Imm8));
    set(0xE6, A(false, ImmKind::Imm8));
    set(0xE7, A(false, ImmKind::Imm8));
    set(0xE8, A(false, ImmKind::Rel32));    // call rel32
    set(0xE9, A(false, ImmKind::Rel32));    // jmp rel32
    set(0xEB, A(false, ImmKind::Rel8));     // jmp rel8
    range(0xEC, 0xEF, A());                 // in/out dx

    set(0xF1, A());                         // int1
    set(0xF4, A());                         // hlt
    set(0xF5, A());                         // cmc
    set(0xF6, A(true, ImmKind::None, Special::GroupF6));
    set(0xF7, A(true, ImmKind::None, Special::GroupF7));
    range(0xF8, 0xFD, A());                 // clc/stc/cli/sti/cld/std
    set(0xFE, A(true, ImmKind::None, Special::GroupFE));
    set(0xFF, A(true, ImmKind::None, Special::GroupFF));
    return t;
}

constexpr std::array<OpAttrs, 256> make_two_byte_table() {
    std::array<OpAttrs, 256> t{};
    for (auto& e : t) e.invalid = true;
    auto set = [&t](int i, OpAttrs a) { t[static_cast<size_t>(i)] = a; };
    auto range = [&t](int lo, int hi, OpAttrs a) {
        for (int i = lo; i <= hi; ++i) t[static_cast<size_t>(i)] = a;
    };

    range(0x00, 0x03, A(true));             // group 6/7, lar, lsl
    range(0x05, 0x09, A());                 // syscall, clts, sysret, invd, wbinvd
    set(0x0B, A());                         // ud2
    set(0x0D, A(true));                     // prefetchw
    set(0x0E, A());                         // femms
    set(0x0F, A(true, ImmKind::Imm8));      // 3DNow!: modrm + opcode suffix byte
    range(0x10, 0x1F, A(true));             // SSE moves / prefetch / nop / endbr
    range(0x20, 0x23, A(true));             // mov cr/dr
    range(0x28, 0x2F, A(true));             // SSE conversions / ucomis / ldmxcsr
    range(0x30, 0x35, A());                 // wrmsr/rdtsc/rdmsr/rdpmc/sysenter/sysexit
    range(0x40, 0x4F, A(true));             // cmovcc
    range(0x50, 0x6F, A(true));             // SSE/MMX ALU and moves
    set(0x70, A(true, ImmKind::Imm8));      // pshuf*
    range(0x71, 0x73, A(true, ImmKind::Imm8)); // group 12/13/14 shifts
    range(0x74, 0x76, A(true));
    set(0x77, A());                         // emms
    range(0x78, 0x79, A(true));             // vmread/vmwrite (and SSE4A)
    range(0x7C, 0x7F, A(true));
    range(0x80, 0x8F, A(false, ImmKind::Rel32)); // jcc rel32
    range(0x90, 0x9F, A(true));             // setcc
    set(0xA0, A());                         // push fs
    set(0xA1, A());                         // pop fs
    set(0xA2, A());                         // cpuid
    set(0xA3, A(true));                     // bt
    set(0xA4, A(true, ImmKind::Imm8));      // shld imm8
    set(0xA5, A(true));                     // shld cl
    set(0xA8, A());                         // push gs
    set(0xA9, A());                         // pop gs
    set(0xAA, A());                         // rsm
    set(0xAB, A(true));                     // bts
    set(0xAC, A(true, ImmKind::Imm8));      // shrd imm8
    set(0xAD, A(true));                     // shrd cl
    set(0xAE, A(true));                     // group 15 (fxsave, fences, ...)
    set(0xAF, A(true));                     // imul
    range(0xB0, 0xB7, A(true));             // cmpxchg/lss/btr/lfs/lgs/movzx
    set(0xB8, A(true));                     // popcnt (F3)
    set(0xB9, A(true));                     // ud1
    set(0xBA, A(true, ImmKind::Imm8));      // group 8 bt imm8
    range(0xBB, 0xBF, A(true));             // btc/bsf/tzcnt/bsr/lzcnt/movsx
    set(0xC0, A(true));
    set(0xC1, A(true));
    set(0xC2, A(true, ImmKind::Imm8));
    set(0xC3, A(true));
    set(0xC4, A(true, ImmKind::Imm8));
    set(0xC5, A(true, ImmKind::Imm8));
    set(0xC6, A(true, ImmKind::Imm8));
    set(0xC7, A(true));
    range(0xC8, 0xCF, A());                 // bswap r
    range(0xD0, 0xFF, A(true));             // SSE/MMX/AES/etc., all ModRM
    return t;
}

constexpr auto kOneByte = make_one_byte_table();
constexpr auto kTwoByte = make_two_byte_table();

X64Insn fail(X64Insn out, X64DecodeStatus status, std::string message) {
    out.status = status;
    out.error = std::move(message);
    return out;
}

std::string hex8(uint8_t value) {
    char buf[8]{};
    std::snprintf(buf, sizeof(buf), "0x%02X", static_cast<unsigned>(value));
    return buf;
}

bool is_legacy_prefix(uint8_t b) {
    switch (b) {
    case 0xF0: case 0xF2: case 0xF3:
    case 0x26: case 0x2E: case 0x36: case 0x3E: case 0x64: case 0x65:
    case 0x66: case 0x67:
        return true;
    default:
        return false;
    }
}

bool is_known_0f38_opcode(uint8_t op) {
    switch (op) {
    case 0x00: case 0x01: case 0x02: case 0x03: case 0x04: case 0x05:
    case 0x06: case 0x07: case 0x08: case 0x09: case 0x0A: case 0x0B: // SSSE3
    case 0x10: case 0x14: case 0x15: case 0x17:                     // pblendvb/blendv*/ptest
    case 0x1C: case 0x1D: case 0x1E:                               // pabs*
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: // pmovsx*
    case 0x28: case 0x29: case 0x2A: case 0x2B:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: // pmovzx*
    case 0x37: case 0x38: case 0x39: case 0x3A: case 0x3B:
    case 0x3C: case 0x3D: case 0x3E: case 0x3F: case 0x40: case 0x41:
    case 0x80: case 0x81: case 0x82:                               // invept/invvpid/invpcid
    case 0xC8: case 0xC9: case 0xCA: case 0xCB: case 0xCC: case 0xCD: // SHA
    case 0xDB: case 0xDC: case 0xDD: case 0xDE: case 0xDF:         // AES-NI
    case 0xF0: case 0xF1:                                         // MOVBE / CRC32
    case 0xF6:                                                    // ADCX / ADOX
    case 0xF8: case 0xF9:                                         // ENQCMD*/MOVDIR*
        return true;
    default:
        return false;
    }
}

bool is_known_0f3a_opcode(uint8_t op) {
    switch (op) {
    case 0x08: case 0x09: case 0x0A: case 0x0B: // roundps/pd/ss/sd
    case 0x0C: case 0x0D: case 0x0E: case 0x0F: // blendps/pd, pblendw, palignr
    case 0x14: case 0x15: case 0x16: case 0x17: // pextrb/w/d/q, extractps
    case 0x20: case 0x21: case 0x22:            // pinsrb, insertps, pinsrd/q
    case 0x40: case 0x41: case 0x42: case 0x44: // dpps, dppd, mpsadbw, pclmulqdq
    case 0x60: case 0x61: case 0x62: case 0x63: // pcmpestr*/pcmpistr*
    case 0xCC:                                  // sha1rnds4
    case 0xDF:                                  // aeskeygenassist
        return true;
    default:
        return false;
    }
}

// Heuristic for "looks like an absolute address", used only by --wildcard-abs.
bool looks_like_absolute_address(uint64_t value, size_t size) {
    if (size == 4) {
        // Positive 32-bit user-space address range; excludes small constants
        // and sign-extended negative immediates.
        return value >= 0x10000ull && value <= 0x7FFFFFFFull;
    }
    if (size == 8) {
        return (value >= 0x10000ull && value <= 0x00007FFFFFFFFFFFull) ||
               (value >= 0xFFFF800000000000ull);
    }
    return false;
}

} // namespace

const char* x64_decode_status_text(X64DecodeStatus status) {
    switch (status) {
    case X64DecodeStatus::Ok: return "ok";
    case X64DecodeStatus::NeedMoreBytes: return "truncated instruction";
    case X64DecodeStatus::InvalidOpcode: return "invalid or undefined opcode";
    case X64DecodeStatus::Unsupported: return "unsupported instruction encoding";
    case X64DecodeStatus::TooLong: return "instruction exceeds 15 bytes";
    }
    return "unknown decode error";
}

size_t X64Insn::structural_bytes() const noexcept {
    if (status != X64DecodeStatus::Ok) return 0;
    size_t count = static_cast<size_t>(prefix_count) + (rex != 0 ? 1u : 0u);
    switch (map) {
    case X64OpcodeMap::OneByte: count += 1; break;
    case X64OpcodeMap::Map0F: count += 2; break;
    case X64OpcodeMap::Map0F38: count += 3; break;
    case X64OpcodeMap::Map0F3A: count += 3; break;
    }
    if (has_modrm) count += 1;
    if (has_sib) count += 1;
    return count;
}

X64Insn decode_x64(const uint8_t* data, size_t size) {
    X64Insn out;
    if (data == nullptr || size == 0) {
        return fail(std::move(out), X64DecodeStatus::NeedMoreBytes, "empty input");
    }

    size_t pos = 0;
    bool p66 = false;
    bool p67 = false;
    bool rex_w = false;

    // Legacy prefixes. Maximum instruction length is 15 bytes; leave room for
    // at least the opcode byte.
    while (pos < size && is_legacy_prefix(data[pos])) {
        if (pos >= 15) {
            return fail(std::move(out), X64DecodeStatus::TooLong,
                        "instruction exceeds 15 bytes");
        }
        const uint8_t b = data[pos++];
        ++out.prefix_count;
        switch (b) {
        case 0xF0: out.prefix_lock = true; break;
        case 0xF2: out.prefix_repne = true; out.prefix_rep = false; break;
        case 0xF3: out.prefix_rep = true; out.prefix_repne = false; break;
        case 0x26: case 0x2E: case 0x36: case 0x3E: case 0x64: case 0x65:
            out.segment_prefix = b;
            break;
        case 0x66: p66 = true; out.prefix_opsize = true; break;
        case 0x67: p67 = true; out.prefix_addrsize = true; break;
        default: break;
        }
    }

    // REX must follow legacy prefixes and immediately precede the opcode.
    // Consecutive REX bytes are tolerated; the last one wins.
    while (pos < size && (data[pos] & 0xF0) == 0x40) {
        if (pos >= 15) {
            return fail(std::move(out), X64DecodeStatus::TooLong,
                        "instruction exceeds 15 bytes");
        }
        out.rex = data[pos++];
        rex_w = (out.rex & 0x08) != 0;
    }
    out.rex_w = rex_w;

    if (pos >= size) {
        return fail(std::move(out), X64DecodeStatus::NeedMoreBytes,
                    "truncated instruction: prefix without opcode");
    }
    if (pos >= 15) {
        return fail(std::move(out), X64DecodeStatus::TooLong,
                    "instruction exceeds 15 bytes");
    }

    auto consume = [&](size_t count, uint8_t* first_offset, X64Insn& target) -> bool {
        if (pos + count > 15) {
            target = fail(std::move(target), X64DecodeStatus::TooLong,
                          "instruction exceeds 15 bytes");
            return false;
        }
        if (pos + count > size) {
            target = fail(std::move(target), X64DecodeStatus::NeedMoreBytes,
                          "truncated instruction: expected " + std::to_string(count) +
                              " more byte(s) at offset " + std::to_string(pos));
            return false;
        }
        if (first_offset != nullptr) *first_offset = static_cast<uint8_t>(pos);
        pos += count;
        return true;
    };

    const uint8_t opcode_pos = static_cast<uint8_t>(pos);
    const uint8_t first = data[pos++];
    OpAttrs attrs;
    out.opcode_offset = opcode_pos;
    out.opcode = first;
    out.map = X64OpcodeMap::OneByte;

    if (first == 0x0F) {
        if (pos >= 15) {
            return fail(std::move(out), X64DecodeStatus::TooLong,
                        "instruction exceeds 15 bytes");
        }
        if (pos >= size) {
            return fail(std::move(out), X64DecodeStatus::NeedMoreBytes,
                        "truncated 0F opcode");
        }
        const uint8_t second = data[pos++];
        if (second == 0x38 || second == 0x3A) {
            if (pos >= 15) {
                return fail(std::move(out), X64DecodeStatus::TooLong,
                            "instruction exceeds 15 bytes");
            }
            if (pos >= size) {
                return fail(std::move(out), X64DecodeStatus::NeedMoreBytes,
                            "truncated 0F 38/3A opcode");
            }
            const uint8_t third = data[pos++];
            out.map = second == 0x38 ? X64OpcodeMap::Map0F38 : X64OpcodeMap::Map0F3A;
            out.opcode = third;
            out.opcode_offset = static_cast<uint8_t>(pos - 1);
            const bool known = second == 0x38 ? is_known_0f38_opcode(third)
                                              : is_known_0f3a_opcode(third);
            if (!known) {
                return fail(std::move(out), X64DecodeStatus::Unsupported,
                            std::string("unsupported ") +
                                (second == 0x38 ? "0F 38" : "0F 3A") + " opcode " + hex8(third));
            }
            // Known legacy 0F 38 opcodes take a ModRM byte; 0F 3A adds imm8.
            attrs = A(true, second == 0x3A ? ImmKind::Imm8 : ImmKind::None);
        } else {
            out.map = X64OpcodeMap::Map0F;
            out.opcode = second;
            out.opcode_offset = static_cast<uint8_t>(pos - 1);
            attrs = kTwoByte[second];
        }
    } else {
        attrs = kOneByte[first];
    }

    if (attrs.unsupported) {
        return fail(std::move(out), X64DecodeStatus::Unsupported,
                    "unsupported VEX/EVEX encoding at opcode " + hex8(out.opcode));
    }
    if (attrs.invalid) {
        return fail(std::move(out), X64DecodeStatus::InvalidOpcode,
                    "invalid or undefined opcode " + hex8(out.opcode) +
                        (out.map == X64OpcodeMap::OneByte ? "" : " (0F map)"));
    }

    const uint8_t operand_size = rex_w ? 8 : (p66 ? 2 : 4);
    const uint8_t address_size = p67 ? 4 : 8;
    out.operand_size = operand_size;
    out.address_size = address_size;

    uint8_t modrm_reg = 0;
    if (attrs.modrm) {
        if (!consume(1, &out.modrm_offset, out)) return out;
        out.has_modrm = true;
        out.modrm = data[out.modrm_offset];
        const uint8_t mod = static_cast<uint8_t>((out.modrm >> 6) & 3);
        const uint8_t reg = static_cast<uint8_t>((out.modrm >> 3) & 7);
        const uint8_t rm = static_cast<uint8_t>(out.modrm & 7);
        modrm_reg = reg;

        // Validate group opcodes that have architecturally invalid extensions.
        if (attrs.special == Special::GroupFE && reg > 1) {
            return fail(std::move(out), X64DecodeStatus::InvalidOpcode,
                        "invalid FE group extension /" + std::to_string(reg));
        }
        if (attrs.special == Special::GroupFF && reg > 6) {
            return fail(std::move(out), X64DecodeStatus::InvalidOpcode,
                        "invalid FF group extension /7");
        }

        bool has_sib = false;
        uint8_t sib_base = 0;
        if (mod != 3 && rm == 4) {
            has_sib = true;
        }
        size_t disp_size = 0;
        bool address_disp = false;
        bool rip_relative = false;
        bool sib_no_base = false;

        if (has_sib) {
            if (!consume(1, &out.sib_offset, out)) return out;
            out.has_sib = true;
            out.sib = data[out.sib_offset];
            sib_base = static_cast<uint8_t>(out.sib & 7);
            if (mod == 0) {
                if (sib_base == 5) {
                    disp_size = 4;
                    sib_no_base = true;
                    address_disp = true;
                }
            } else if (mod == 1) {
                disp_size = 1;
            } else if (mod == 2) {
                disp_size = 4;
            }
        } else if (mod != 3) {
            if (mod == 0 && rm == 5) {
                disp_size = 4;
                rip_relative = true;
                address_disp = true;
            } else if (mod == 1) {
                disp_size = 1;
            } else if (mod == 2) {
                disp_size = 4;
            }
        }

        if (disp_size != 0) {
            if (!consume(disp_size, &out.disp_offset, out)) return out;
            out.disp_size = static_cast<uint8_t>(disp_size);
            out.address_disp = address_disp;
            out.rip_relative = rip_relative;
            out.sib_no_base = sib_no_base;
        }
    }

    ImmKind imm_kind = attrs.imm;
    switch (attrs.special) {
    case Special::GroupF6:
        imm_kind = modrm_reg <= 1 ? ImmKind::Imm8 : ImmKind::None;
        break;
    case Special::GroupF7:
        imm_kind = modrm_reg <= 1 ? ImmKind::ImmZ : ImmKind::None;
        break;
    case Special::GroupFE:
    case Special::GroupFF:
    case Special::None:
        break;
    }

    if (imm_kind == ImmKind::Rel8 || imm_kind == ImmKind::Rel32) {
        const size_t size_rel = imm_kind == ImmKind::Rel8 ? 1 : 4;
        if (!consume(size_rel, &out.rel_offset, out)) return out;
        out.rel_size = static_cast<uint8_t>(size_rel);
        out.is_relative = true;
        out.length = static_cast<uint8_t>(pos);
        out.status = X64DecodeStatus::Ok;
        return out;
    }

    if (imm_kind == ImmKind::Enter) {
        if (!consume(2, &out.imm_offset, out)) return out;
        out.imm_size = 2;
        if (!consume(1, &out.second_imm_offset, out)) return out;
        out.second_imm_size = 1;
        out.has_second_imm = true;
        out.length = static_cast<uint8_t>(pos);
        out.status = X64DecodeStatus::Ok;
        return out;
    }

    size_t imm_size = 0;
    switch (imm_kind) {
    case ImmKind::Imm8: imm_size = 1; break;
    case ImmKind::Imm16: imm_size = 2; break;
    case ImmKind::ImmZ: imm_size = operand_size == 2 ? 2 : 4; break;
    case ImmKind::ImmMovR: imm_size = operand_size == 8 ? 8 : (operand_size == 2 ? 2 : 4); break;
    case ImmKind::Moffs: imm_size = address_size == 8 ? 8 : 4; break;
    case ImmKind::None:
    case ImmKind::Rel8:
    case ImmKind::Rel32:
    case ImmKind::Enter:
        imm_size = 0;
        break;
    }
    if (imm_size != 0) {
        if (!consume(imm_size, &out.imm_offset, out)) return out;
        out.imm_size = static_cast<uint8_t>(imm_size);
        if (imm_size == 4 || imm_size == 8) {
            // moffs is always an absolute address; immediates only count as
            // candidates when their value looks like a pointer.
            bool candidate = false;
            if (imm_kind == ImmKind::Moffs) {
                candidate = true;
            } else {
                uint64_t value = 0;
                for (size_t k = 0; k < imm_size; ++k) {
                    value |= static_cast<uint64_t>(data[out.imm_offset + k]) << (8 * k);
                }
                candidate = looks_like_absolute_address(value, imm_size);
            }
            if (candidate) {
                out.abs_imm_candidate = true;
                out.abs_imm_offset = out.imm_offset;
                out.abs_imm_size = static_cast<uint8_t>(imm_size);
            }
        }
    }

    out.length = static_cast<uint8_t>(pos);
    out.status = X64DecodeStatus::Ok;
    return out;
}

} // namespace siglab
