#include "test_framework.hpp"

#include "siglab/x64_length.hpp"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

using namespace siglab;

namespace {

X64Insn dec(std::initializer_list<int> bytes) {
    std::vector<uint8_t> data;
    data.reserve(bytes.size());
    for (int b : bytes) data.push_back(static_cast<uint8_t>(b));
    return decode_x64(data.data(), data.size());
}

void expect_ok(std::initializer_list<int> bytes, size_t length) {
    const X64Insn insn = dec(bytes);
    SL_CHECK_MSG(insn.status == X64DecodeStatus::Ok,
                 "status=" + std::string(x64_decode_status_text(insn.status)) + " error=" +
                     insn.error);
    SL_CHECK_MSG(insn.length == length,
                 "length=" + std::to_string(insn.length) + " expected=" + std::to_string(length) +
                     " error=" + insn.error);
}

} // namespace

SL_TEST(x64_basic_mov_and_returns) {
    expect_ok({0x48, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12}, 7);
    expect_ok({0x48, 0x89, 0x5C, 0x24, 0x08}, 5);
    expect_ok({0xC3}, 1);
    expect_ok({0xCC}, 1);
    expect_ok({0x90}, 1);
    expect_ok({0x48, 0x83, 0xEC, 0x28}, 4);
    expect_ok({0x48, 0x81, 0xEC, 0x28, 0x01, 0x00, 0x00}, 7);
    expect_ok({0x66, 0x48, 0x89, 0x05, 0x78, 0x56, 0x34, 0x12}, 8);
}

SL_TEST(x64_rip_relative_detection) {
    X64Insn i = dec({0x48, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_TRUE(i.has_modrm);
    SL_TRUE(i.address_disp);
    SL_TRUE(i.rip_relative);
    SL_FALSE(i.sib_no_base);
    SL_EQ(int(i.modrm_offset), 2);
    SL_EQ(int(i.disp_offset), 3);
    SL_EQ(int(i.disp_size), 4);
    SL_EQ(int(i.modrm), 0x05);
    SL_FALSE(i.is_relative);

    i = dec({0x4C, 0x8D, 0x25, 0x00, 0x10, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 7);
    SL_TRUE(i.rip_relative);
    SL_EQ(i.structural_bytes(), size_t{3}); // REX + opcode + ModRM

    i = dec({0xF2, 0x0F, 0x10, 0x05, 0x11, 0x22, 0x33, 0x44});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 8);
    SL_TRUE(i.rip_relative);
    SL_EQ(int(i.disp_offset), 4);

    i = dec({0x67, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 7);
    SL_TRUE(i.address_disp); // EIP-relative with 32-bit address size
    SL_EQ(int(i.address_size), 4);
}

SL_TEST(x64_sib_displacements) {
    // SIB with no base: disp32 is address-dependent.
    X64Insn i = dec({0x48, 0x8B, 0x04, 0x25, 0x78, 0x56, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 8);
    SL_TRUE(i.has_sib);
    SL_TRUE(i.address_disp);
    SL_FALSE(i.rip_relative);
    SL_TRUE(i.sib_no_base);
    SL_EQ(int(i.sib), 0x25);
    SL_EQ(int(i.disp_offset), 4);
    SL_EQ(int(i.disp_size), 4);

    // [rsp] SIB, no displacement.
    i = dec({0x48, 0x8B, 0x04, 0x24});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_TRUE(i.has_sib);
    SL_FALSE(i.address_disp);
    SL_EQ(int(i.disp_size), 0);

    // [rsp+0x10] SIB + disp8.
    i = dec({0x48, 0x8B, 0x44, 0x24, 0x10});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    SL_EQ(int(i.disp_offset), 4);
    SL_EQ(int(i.disp_size), 1);
    SL_FALSE(i.address_disp);

    // [rsp+0x100] SIB + disp32 (not address-dependent).
    i = dec({0x48, 0x8B, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 8);
    SL_EQ(int(i.disp_size), 4);
    SL_FALSE(i.address_disp);

    // [rbp-8] disp8.
    i = dec({0x48, 0x8B, 0x45, 0xF8});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_EQ(int(i.disp_offset), 3);
    SL_EQ(int(i.disp_size), 1);
    SL_FALSE(i.address_disp);
}

SL_TEST(x64_relatives_and_jumps) {
    X64Insn i = dec({0xE8, 0x11, 0x22, 0x33, 0x44});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    SL_TRUE(i.is_relative);
    SL_EQ(int(i.rel_offset), 1);
    SL_EQ(int(i.rel_size), 4);
    SL_FALSE(i.address_disp);

    i = dec({0xE9, 0x11, 0x22, 0x33, 0x44});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    SL_TRUE(i.is_relative);
    SL_EQ(int(i.rel_size), 4);

    i = dec({0xEB, 0xFE});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);
    SL_EQ(int(i.rel_size), 1);

    for (int op = 0x70; op <= 0x7F; ++op) {
        i = dec({op, 0x10});
        SL_CHECK(i.status == X64DecodeStatus::Ok);
        SL_EQ(int(i.length), 2);
        SL_TRUE(i.is_relative);
        SL_EQ(int(i.rel_size), 1);
    }

    i = dec({0x0F, 0x84, 0x12, 0x34, 0x56, 0x78});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);
    SL_TRUE(i.is_relative);
    SL_EQ(int(i.rel_offset), 2);
    SL_EQ(int(i.rel_size), 4);
    SL_EQ(int(i.map), int(X64OpcodeMap::Map0F));

    i = dec({0x0F, 0x85, 0x00, 0x00, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);

    // loop / jrcxz family
    i = dec({0xE3, 0x05});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_TRUE(i.is_relative);
    SL_EQ(int(i.rel_size), 1);
}

SL_TEST(x64_indirect_calls_and_prefixes) {
    X64Insn i = dec({0xFF, 0x15, 0x12, 0x34, 0x56, 0x78});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);
    SL_TRUE(i.rip_relative);
    SL_EQ(int(i.disp_offset), 2);
    SL_FALSE(i.is_relative);

    i = dec({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);
    SL_TRUE(i.rip_relative);

    i = dec({0xF0, 0x48, 0x0F, 0xB1, 0x0D, 0x78, 0x56, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 9);
    SL_TRUE(i.prefix_lock);
    SL_TRUE(i.rex_w);
    SL_TRUE(i.has_modrm);
    SL_TRUE(i.rip_relative);
    SL_EQ(int(i.prefix_count), 1);
    SL_EQ(int(i.rex), 0x48);
    SL_EQ(int(i.disp_offset), 5);
    SL_EQ(i.structural_bytes(), size_t{5}); // F0 48 0F B1 ModRM

    i = dec({0xF3, 0x0F, 0x1E, 0xFA});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_TRUE(i.prefix_rep);
    SL_TRUE(i.has_modrm);
    SL_EQ(int(i.modrm), 0xFA);
    SL_EQ(int(i.opcode), 0x1E);

    i = dec({0xF2, 0xF3, 0x64, 0x66, 0x67, 0x48, 0x90});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 7);
    SL_EQ(int(i.segment_prefix), 0x64);
    SL_TRUE(i.prefix_opsize);
    SL_TRUE(i.prefix_addrsize);
    SL_TRUE(i.rex_w);
    SL_EQ(int(i.operand_size), 8);
    SL_EQ(int(i.address_size), 4);

    i = dec({0x0F, 0x1F, 0x44, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    i = dec({0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);
}

SL_TEST(x64_immediates_and_absolute_candidates) {
    X64Insn i = dec({0xB8, 0x78, 0x56, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    SL_TRUE(i.abs_imm_candidate);
    SL_EQ(int(i.abs_imm_offset), 1);
    SL_EQ(int(i.abs_imm_size), 4);

    i = dec({0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0xF6, 0x7F, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 10);
    SL_TRUE(i.abs_imm_candidate);
    SL_EQ(int(i.imm_offset), 2);
    SL_EQ(int(i.imm_size), 8);
    SL_EQ(int(i.abs_imm_size), 8);

    // A small 64-bit immediate does not look like a pointer.
    i = dec({0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_FALSE(i.abs_imm_candidate);

    i = dec({0x66, 0xB8, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_FALSE(i.abs_imm_candidate);

    i = dec({0x66, 0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 11);
    SL_EQ(int(i.imm_size), 8);

    // mov rax, moffs64
    i = dec({0x48, 0xA1, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 10);
    SL_TRUE(i.abs_imm_candidate);
    SL_EQ(int(i.abs_imm_offset), 2);
    SL_EQ(int(i.abs_imm_size), 8);

    // addr-size override shrinks moffs to 4 bytes
    i = dec({0x67, 0xA1, 0x78, 0x56, 0x34, 0x12});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);
    SL_EQ(int(i.abs_imm_size), 4);

    // C7 /0 imm32 (REX.W still imm32). A tiny immediate is not an address.
    i = dec({0x48, 0xC7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 9);
    SL_FALSE(i.abs_imm_candidate);
    SL_EQ(int(i.imm_offset), 5);
    SL_EQ(int(i.imm_size), 4);

    // C7 with an address-like imm32 is still an absolute candidate.
    i = dec({0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x10, 0x40, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 9);
    SL_TRUE(i.abs_imm_candidate);
    SL_EQ(int(i.abs_imm_offset), 5);
    SL_EQ(int(i.abs_imm_size), 4);

    // enter imm16, imm8
    i = dec({0xC8, 0x10, 0x00, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_EQ(int(i.imm_offset), 1);
    SL_EQ(int(i.imm_size), 2);
    SL_TRUE(i.has_second_imm);
    SL_EQ(int(i.second_imm_offset), 3);
    SL_EQ(int(i.second_imm_size), 1);

    // ret imm16
    i = dec({0xC2, 0x08, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 3);
    SL_EQ(int(i.imm_size), 2);
    SL_FALSE(i.abs_imm_candidate);
}

SL_TEST(x64_groups_and_escape_maps) {
    X64Insn i = dec({0xF6, 0xC0, 0x01});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 3);
    SL_EQ(int(i.imm_size), 1);

    i = dec({0xF6, 0xD0}); // not r/m8: no immediate
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);
    SL_EQ(int(i.imm_size), 0);

    i = dec({0x48, 0xF7, 0xC0, 0x01, 0x00, 0x00, 0x00}); // test rax, imm32
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 7);
    SL_EQ(int(i.imm_size), 4);

    i = dec({0x48, 0xF7, 0xD0}); // not rax
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 3);
    SL_EQ(int(i.imm_size), 0);

    i = dec({0x0F, 0x38, 0x00, 0xC1}); // pshufb xmm0, xmm1
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_CHECK(i.map == X64OpcodeMap::Map0F38);
    SL_TRUE(i.has_modrm);
    SL_EQ(int(i.imm_size), 0);

    i = dec({0x0F, 0x3A, 0x0F, 0xC1, 0x08}); // palignr xmm0, xmm1, 8
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 5);
    SL_CHECK(i.map == X64OpcodeMap::Map0F3A);
    SL_TRUE(i.has_modrm);
    SL_EQ(int(i.imm_offset), 4);
    SL_EQ(int(i.imm_size), 1);

    i = dec({0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08});
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 6);

    i = dec({0x0F, 0x38, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44}); // RIP-rel under 0F38
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 8);
    SL_TRUE(i.rip_relative);

    i = dec({0x0F, 0x0F, 0xC1, 0xBF}); // 3DNow! modrm + imm8 suffix
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_EQ(int(i.imm_size), 1);

    i = dec({0x0F, 0x0B}); // ud2
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);

    i = dec({0x0F, 0x77}); // emms
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);

    i = dec({0x0F, 0xC8}); // bswap eax
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);

    i = dec({0x0F, 0x70, 0xC1, 0x1B}); // pshufw mm0, mm1, 1Bh
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 4);
    SL_EQ(int(i.imm_size), 1);

    i = dec({0xFF, 0xD0}); // call rax
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);

    i = dec({0x8F, 0xC0}); // pop rax
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 2);
}

SL_TEST(x64_errors_are_honest) {
    X64Insn i = dec({0x06});
    SL_CHECK(i.status == X64DecodeStatus::InvalidOpcode);
    i = dec({0x62, 0xF1, 0x7C, 0x48, 0x28, 0xC1});
    SL_CHECK(i.status == X64DecodeStatus::Unsupported);
    i = dec({0xC5, 0xF8, 0x77});
    SL_CHECK(i.status == X64DecodeStatus::Unsupported);
    i = dec({0x0F, 0x04});
    SL_CHECK(i.status == X64DecodeStatus::InvalidOpcode);
    // Reserved 0F 38 / 0F 3A opcodes are rejected instead of being guessed.
    i = dec({0x0F, 0x38, 0x0C, 0xC0});
    SL_CHECK(i.status == X64DecodeStatus::Unsupported);
    SL_CHECK(i.error.find("0F 38") != std::string::npos);
    i = dec({0x0F, 0x3A, 0x01, 0xC0, 0x00});
    SL_CHECK(i.status == X64DecodeStatus::Unsupported);
    SL_CHECK(i.error.find("0F 3A") != std::string::npos);
    // Known legacy entries in both maps still decode with the right lengths.
    expect_ok({0x66, 0x0F, 0x38, 0x10, 0xC1}, 5);       // pblendvb
    expect_ok({0x66, 0x0F, 0x3A, 0x14, 0xC1, 0x00}, 6); // pextrb
    i = dec({0xFE, 0xD0});
    SL_CHECK(i.status == X64DecodeStatus::InvalidOpcode);
    i = dec({0xFF, 0xF8});
    SL_CHECK(i.status == X64DecodeStatus::InvalidOpcode);

    i = dec({0xE8, 0x11, 0x22});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);
    i = dec({0x48, 0x8B, 0x05, 0x11});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);
    i = dec({0x0F});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);
    i = dec({0x0F, 0x38});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);
    i = dec({0x48});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);
    i = dec({});
    SL_CHECK(i.status == X64DecodeStatus::NeedMoreBytes);

    std::vector<uint8_t> prefixes(15, 0x66);
    prefixes.push_back(0x90);
    i = decode_x64(prefixes.data(), prefixes.size());
    SL_CHECK(i.status == X64DecodeStatus::TooLong);

    // 14 prefixes + 1-byte opcode = 15 bytes: valid maximum length.
    std::vector<uint8_t> max_ok(14, 0x66);
    max_ok.push_back(0x90);
    i = decode_x64(max_ok.data(), max_ok.size());
    SL_CHECK(i.status == X64DecodeStatus::Ok);
    SL_EQ(int(i.length), 15);
}
