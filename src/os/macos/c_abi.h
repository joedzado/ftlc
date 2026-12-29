// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#ifndef FTL_MACOS_C_ABI_TYPES_H
#define FTL_MACOS_C_ABI_TYPES_H

#include "support/common.h"

namespace Ftl::Macos {

enum class CAbiKind : u8 {
    Void = 0,
    Int,        // scalar integer / pointer / bool / enum (size 1, 2, 4, 8)
    Float,      // scalar float (4) or double (8)
    Vec,        // 64-bit (8) or 128-bit (16) SIMD vector in V register
    Hfa,        // Homogeneous Floating-Point Aggregate: 1..4 of float(4) or double(8)
    Composite,  // By-value trivially-copyable struct/union <= 16B (non-HFA) in 1..2 GPRs
    Indirect,   // By-value trivially-copyable struct/union > 16B (non-HFA): pointer in GPR (or X8 for return)
};

struct CAbiItem {
    CAbiKind kind = CAbiKind::Void;
    u8 elem_size = 0;   // 1,2,4,8 for Int; 4,8 for Float/Hfa; 8,16 for Vec
    u8 count = 1;       // 1..4 for Hfa
    u8 align = 1;       // natural C alignment (capped to 16)
    bool is_signed = false;
    bool is_bool = false;
    u32 size = 0;
};

struct CAbiSig {
    Vec<CAbiItem> params{};
    CAbiItem ret{};
    bool is_variadic = false;
    bool valid = false;

    static u32 align_up(u32 v, u32 a) { return a <= 1 ? v : (v + a - 1) & ~(a - 1); }

    bool has_sret() const {
        return ret.kind == CAbiKind::Vec || ret.kind == CAbiKind::Hfa || ret.kind == CAbiKind::Composite
            || ret.kind == CAbiKind::Indirect;
    }

    // Returns true when FTLC's default scalar register/stack convention differs from Darwin ARM64 AAPCS64.
    bool needs_shim() const {
        if (!valid) return false;
        if (has_sret() || (ret.kind == CAbiKind::Int && ret.elem_size < 4)) return true;
        u32 gp = 0, fp = 0;
        for (const CAbiItem& p : params) {
            if (p.kind != CAbiKind::Int && p.kind != CAbiKind::Float) return true;
            if (p.kind == CAbiKind::Int) {
                if (p.elem_size < 4) return true;
                if (gp < 8) ++gp;
                else if (p.elem_size < 8) return true;
            } else {
                if (fp < 8) ++fp;
                else if (p.elem_size < 8) return true;
            }
        }
        return false;
    }
};

struct CParamLoc {
    bool in_reg = false;
    bool is_fp = false;
    u8 reg = 0;
    u8 count = 1;
    u32 stack_off = 0;
    u32 copy_off = 0; // non-zero offset below FP for Indirect (>16B) caller-copied buffer
};

inline u32 layout_darwin_params(const CAbiSig& sig, Vec<CParamLoc>& out, u32& indirect_end_below_fp, u32 base_below_fp) {
    out.assign(sig.params.size(), {});
    u32 gp = 0, fp = 0, stack_off = 0, copy_cur = base_below_fp;
    for (usize i = 0; i < sig.params.size(); ++i) {
        const CAbiItem& p = sig.params[i];
        CParamLoc& l = out[i];
        switch (p.kind) {
            case CAbiKind::Int:
                if (gp < 8) {
                    l.in_reg = true;
                    l.reg = u8(gp++);
                } else {
                    stack_off = CAbiSig::align_up(stack_off, p.elem_size);
                    l.stack_off = stack_off;
                    stack_off += p.elem_size;
                }
                break;
            case CAbiKind::Float:
            case CAbiKind::Vec:
                if (fp < 8) {
                    l.in_reg = true;
                    l.is_fp = true;
                    l.reg = u8(fp++);
                } else {
                    stack_off = CAbiSig::align_up(stack_off, p.elem_size);
                    l.stack_off = stack_off;
                    stack_off += p.elem_size;
                }
                break;
            case CAbiKind::Hfa:
                l.count = p.count;
                l.is_fp = true;
                if (fp + p.count <= 8) {
                    l.in_reg = true;
                    l.reg = u8(fp);
                    fp += p.count;
                } else {
                    fp = 8;
                    stack_off = CAbiSig::align_up(stack_off, std::max<u8>(p.elem_size, p.align));
                    l.stack_off = stack_off;
                    stack_off += u32(p.count) * u32(p.elem_size);
                }
                break;
            case CAbiKind::Composite: {
                u8 words = u8((p.size + 7) / 8);
                l.count = words;
                if (gp + words <= 8) {
                    l.in_reg = true;
                    l.reg = u8(gp);
                    gp += words;
                } else {
                    gp = 8;
                    stack_off = CAbiSig::align_up(stack_off, std::max<u8>(8, p.align));
                    l.stack_off = stack_off;
                    stack_off += u32(words) * 8;
                }
                break;
            }
            case CAbiKind::Indirect:
                copy_cur = CAbiSig::align_up(copy_cur + p.size, std::max<u32>(16, p.align));
                l.copy_off = copy_cur;
                if (gp < 8) {
                    l.in_reg = true;
                    l.reg = u8(gp++);
                } else {
                    stack_off = CAbiSig::align_up(stack_off, 8);
                    l.stack_off = stack_off;
                    stack_off += 8;
                }
                break;
            case CAbiKind::Void: break;
        }
    }
    indirect_end_below_fp = CAbiSig::align_up(copy_cur, 16);
    return stack_off;
}

} // namespace Ftl::Macos
#endif // FTL_MACOS_C_ABI_TYPES_H

#if defined(FTL_MACOS_C_ABI_AST) && !defined(FTL_MACOS_C_ABI_AST_DONE)
#define FTL_MACOS_C_ABI_AST_DONE 1
#include "front/ast.h"

namespace Ftl::Macos {
struct CAbiAst {
    static bool c_trivially_copyable(const Type* t) {
        while (t && t->kind == TypeKind::Array) t = t->base;
        if (!t) return false;
        if (t->is_scalar()) return t->size <= 8;
        if (!t->is_struct() || !t->sd || !t->size) return false;
        if (!trivially_copyable(const_cast<Type*>(t))) return false;
        const StructDef* sd = t->sd;
        return !sd->dtor && !sd->polymorphic && sd->vbases.empty();
    }

    static bool hfa_walk(const Type* t, u8& elem, u32& count) {
        if (!t) return false;
        if (t->kind == TypeKind::Float && t->size == 4) {
            if (elem && elem != 4) return false;
            elem = 4;
            return ++count <= 4;
        }
        if (t->is_float() && t->size == 8) {
            if (elem && elem != 8) return false;
            elem = 8;
            return ++count <= 4;
        }
        if (t->kind == TypeKind::Array) {
            if (t->count < 0 || t->count > 4) return false;
            for (i64 k = 0; k < t->count; ++k)
                if (!hfa_walk(t->base, elem, count)) return false;
            return true;
        }
        if (!t->is_struct() || !t->sd || t->is_vector()) return false;
        const StructDef* sd = t->sd;
        if (sd->dtor || sd->polymorphic || !sd->vbases.empty()) return false;
        if (sd->is_union) {
            u32 best = 0;
            for (const Field& fd : sd->fields) {
                if (fd.bit_width || !fd.ty || fd.ty->size == 0) continue;
                u32 sub = 0;
                if (!hfa_walk(fd.ty, elem, sub)) return false;
                best = std::max(best, sub);
            }
            if (!best || count + best > 4) return false;
            count += best;
            return true;
        }
        for (const BaseSpec& b : sd->bases) {
            if (b.is_virtual) return false;
            if (b.ty && b.ty->size > 0 && !hfa_walk(b.ty, elem, count)) return false;
        }
        for (const Field& fd : sd->fields) {
            if (fd.bit_width) return false;
            if (!fd.ty || fd.ty->size == 0) continue;
            if (fd.in_union || fd.variant) return false;
            if (!hfa_walk(fd.ty, elem, count)) return false;
        }
        return true;
    }

    static bool classify_type(const Type* t, CAbiItem& out) {
        if (!t) return false;
        if (t->kind == TypeKind::Void) {
            out = {};
            return true;
        }
        if (t->kind == TypeKind::Ref) {
            if (!t->copy_in || !t->base) return false;
            t = t->base;
        }
        if (t->is_float()) {
            if (t->size != 4 && t->size != 8) return false;
            out = {CAbiKind::Float, u8(t->size), 1, u8(t->size), true, false, t->size};
            return true;
        }
        if (t->is_scalar()) {
            if (t->size != 1 && t->size != 2 && t->size != 4 && t->size != 8) return false;
            if (t->bitw) return false;
            bool is_b = (t->kind == TypeKind::Bool);
            bool sgn = !is_b && !t->is_unsigned() && !t->is_ptr();
            out = {CAbiKind::Int, u8(t->size), 1, u8(t->size), sgn, is_b, t->size};
            return true;
        }
        if (!t->is_struct() || !c_trivially_copyable(t)) return false;
        u8 al = u8(std::clamp<u32>(t->align, 1, 16));
        if (t->is_vector() && (t->size == 8 || t->size == 16)) {
            out = {CAbiKind::Vec, u8(t->size), 1, u8(t->size), false, false, t->size};
            return true;
        }
        if (t->size <= 32) {
            u8 elem = 0;
            u32 cnt = 0;
            if (hfa_walk(t, elem, cnt) && cnt >= 1 && cnt <= 4 && cnt * u32(elem) == t->size) {
                out = {CAbiKind::Hfa, elem, u8(cnt), std::max<u8>(al, elem), true, false, t->size};
                return true;
            }
        }
        if (t->size <= 16) {
            out = {CAbiKind::Composite, 8, u8((t->size + 7) / 8), al, false, false, t->size};
            return true;
        }
        out = {CAbiKind::Indirect, 8, 1, al, false, false, t->size};
        return true;
    }

    static CAbiSig from_func(const Func* f) {
        CAbiSig s;
        if (!f || !f->ty || (f->cls && !f->is_static)) return s;
        if (!classify_type(f->ty->base, s.ret)) return s;
        s.is_variadic = f->ty->variadic;
        usize first = f->ty->base->is_aggregate() ? 1 : 0;
        if (f->ty->params.size() < first) return s;
        s.params.reserve(f->ty->params.size() - first);
        for (usize i = first; i < f->ty->params.size(); ++i) {
            CAbiItem it;
            if (!classify_type(f->ty->params[i], it) || it.kind == CAbiKind::Void) return s;
            s.params.push_back(it);
        }
        s.valid = true;
        return s;
    }

    static CAbiSig from_fnptr_type(const Type* fty) {
        CAbiSig s;
        if (!fty || fty->kind != TypeKind::Func || fty->variadic) return s;
        if (!classify_type(fty->base, s.ret)) return s;
        s.params.reserve(fty->params.size());
        for (const Type* p : fty->params) {
            CAbiItem it;
            if (!classify_type(p, it) || it.kind == CAbiKind::Void) return s;
            s.params.push_back(it);
        }
        s.valid = true;
        return s;
    }
};
} // namespace Ftl::Macos
#endif // FTL_MACOS_C_ABI_AST

#if defined(FTL_MACOS_C_ABI_CODEGEN) && !defined(FTL_MACOS_C_ABI_CODEGEN_DONE)
#define FTL_MACOS_C_ABI_CODEGEN_DONE 1
namespace Ftl::Backend::A64Abi {

using namespace Ftl::A64;
using namespace Ftl::Macos;

inline void emit_add_signed(A64Asm& a, u32 rd, u32 rn, i64 off, u32 scratch) {
    if (off == 0) {
        if (rd != rn) a.ins(mov_sp(rd, rn));
        return;
    }
    u64 mag = off < 0 ? u64(-off) : u64(off);
    if (mag < 4096) {
        a.ins(off < 0 ? sub_imm(1, rd, rn, u32(mag)) : add_imm(1, rd, rn, u32(mag)));
        return;
    }
    if ((mag & 0xfff) == 0 && (mag >> 12) < 4096) {
        a.ins(off < 0 ? sub_imm(1, rd, rn, u32(mag >> 12), 1) : add_imm(1, rd, rn, u32(mag >> 12), 1));
        return;
    }
    a.mov_imm(1, scratch, mag);
    a.ins(off < 0 ? sub_reg(1, rd, rn, scratch) : add_reg(1, rd, rn, scratch));
}

inline void emit_mem(A64Asm& a, u32 size_log2, u32 opc, bool fp, u32 rt, u32 base, i64 off, u32 scratch = 12) {
    u32 scale = size_log2 == 4 ? 4 : size_log2;
    if (off >= 0 && (u64(off) & ((1ull << scale) - 1)) == 0 && (u64(off) >> scale) < 4096) {
        a.ins(ldst_uimm(size_log2, opc, fp, rt, base, u32(off)));
        return;
    }
    if (off >= -256 && off <= 255) {
        a.ins(ldst_unscaled(size_log2, opc, fp, rt, base, i32(off)));
        return;
    }
    emit_add_signed(a, scratch, base, off, scratch);
    a.ins(ldst_uimm(size_log2, opc, fp, rt, scratch, 0));
}

inline void emit_copy_bytes(A64Asm& a, u32 dst, i64 dst_off, u32 src, i64 src_off, u32 len, u32 val_reg = 11,
                            u32 addr_reg = 12) {
    u32 at = 0;
    while (at + 8 <= len) {
        emit_mem(a, 3, 1, false, val_reg, src, src_off + at, addr_reg);
        emit_mem(a, 3, 0, false, val_reg, dst, dst_off + at, addr_reg);
        at += 8;
    }
    if (at + 4 <= len) {
        emit_mem(a, 2, 1, false, val_reg, src, src_off + at, addr_reg);
        emit_mem(a, 2, 0, false, val_reg, dst, dst_off + at, addr_reg);
        at += 4;
    }
    if (at + 2 <= len) {
        emit_mem(a, 1, 1, false, val_reg, src, src_off + at, addr_reg);
        emit_mem(a, 1, 0, false, val_reg, dst, dst_off + at, addr_reg);
        at += 2;
    }
    if (at < len) {
        emit_mem(a, 0, 1, false, val_reg, src, src_off + at, addr_reg);
        emit_mem(a, 0, 0, false, val_reg, dst, dst_off + at, addr_reg);
    }
}

// Loads 1..8 bytes from [src + off] into 64-bit GPR rd (little-endian) without reading past off + n.
inline void emit_pack_word(A64Asm& a, u32 rd, u32 src, i64 off, u32 n, u32 tmp = 11, u32 addr_reg = 12) {
    if (n >= 8) {
        emit_mem(a, 3, 1, false, rd, src, off, addr_reg);
        return;
    }
    a.ins(movz(1, rd, 0));
    u32 at = 0;
    if (n >= 4) {
        emit_mem(a, 2, 1, false, rd, src, off, addr_reg);
        at = 4;
    }
    if (n - at >= 2) {
        emit_mem(a, 1, 1, false, tmp, src, off + at, addr_reg);
        if (at == 0) a.ins(mov_reg(1, rd, tmp));
        else {
            a.ins(lsl_imm(1, tmp, tmp, at * 8));
            a.ins(logic_reg(Logic::Orr, 1, rd, rd, tmp));
        }
        at += 2;
    }
    if (n - at >= 1) {
        emit_mem(a, 0, 1, false, tmp, src, off + at, addr_reg);
        if (at == 0) a.ins(mov_reg(1, rd, tmp));
        else {
            a.ins(lsl_imm(1, tmp, tmp, at * 8));
            a.ins(logic_reg(Logic::Orr, 1, rd, rd, tmp));
        }
    }
}

// Stores 1..8 low bytes of 64-bit GPR rs into [dst + off] without writing past off + n.
inline void emit_unpack_word(A64Asm& a, u32 rs, u32 dst, i64 off, u32 n, u32 tmp = 11, u32 addr_reg = 12) {
    if (n >= 8) {
        emit_mem(a, 3, 0, false, rs, dst, off, addr_reg);
        return;
    }
    u32 cur = rs, at = 0;
    if (n >= 4) {
        emit_mem(a, 2, 0, false, cur, dst, off, addr_reg);
        if (n > 4) {
            a.ins(lsr_imm(1, tmp, rs, 32));
            cur = tmp;
        }
        at = 4;
    }
    if (n - at >= 2) {
        emit_mem(a, 1, 0, false, cur, dst, off + at, addr_reg);
        if (n - at > 2) {
            a.ins(lsr_imm(1, tmp, cur, 16));
            cur = tmp;
        }
        at += 2;
    }
    if (n - at >= 1) emit_mem(a, 0, 0, false, cur, dst, off + at, addr_reg);
}

inline void emit_ext_int32(A64Asm& a, u32 reg, const CAbiItem& it, bool to64 = false) {
    if (it.is_bool) {
        a.mov_imm(0, 11, 1);
        a.ins(logic_reg(Logic::And, 0, reg, reg, 11));
    } else if (it.elem_size == 1) {
        a.ins(it.is_signed ? sxtb(to64 ? 1 : 0, reg, reg) : uxtb(reg, reg));
    } else if (it.elem_size == 2) {
        a.ins(it.is_signed ? sxth(to64 ? 1 : 0, reg, reg) : uxth(reg, reg));
    } else if (it.elem_size == 4) {
        a.ins(it.is_signed && to64 ? sxtw(reg, reg) : mov_reg(0, reg, reg));
    }
}

// Emits an FTLC -> Darwin ARM64 AAPCS64 call thunk (direct to target_fn, or indirect via FTLC arg 0 when indirect=true).
template <class Out, class EmitCallFn>
void emit_darwin_import_thunk(const CAbiSig& sig, Out& out, const IR::Function* target_fn, bool indirect,
                              EmitCallFn&& do_call) {
    A64Asm& a = out.a;
    if (indirect) {
        // cmp x0, #0x10000; if < 0x10000 (null or unmapped), return zero.
        a.ins(0xF140401Fu);
        usize ok = a.pos();
        a.ins(b_cond(HS, 0));
        a.ins(movz(1, 0, 0));
        a.ins(0x2F00E400u); // movi d0, #0
        a.ins(ret());
        a.set(ok, b_cond(HS, i64(a.pos()) - i64(ok)));
    }

    // Frame below FP (x29):
    //   [x29 - 16] : saved x19, x20
    //   [x29 - 80 .. -24] : saved incoming FTLC x0..x7
    //   [x29 - 144 .. -88]: saved incoming FTLC d0..d7
    //   below -144: Indirect (>16B) by-value argument scratch copies
    Vec<CParamLoc> clocs;
    u32 local_bytes = 144;
    u32 c_stack = layout_darwin_params(sig, clocs, local_bytes, 144);
    local_bytes = CAbiSig::align_up(local_bytes, 16);

    a.ins(ldstp(false, false, 3, FP, LR, SP, -16)); // stp x29, x30, [sp, #-16]!
    a.ins(mov_sp(FP, SP));
    emit_add_signed(a, SP, FP, -i64(local_bytes), 9);
    a.ins(ldstp(false, false, 2, 19, 20, FP, -16));
    for (u32 r = 0; r < 8; r += 2) a.ins(ldstp(false, false, 2, r, r + 1, FP, -80 + i32(r * 8)));
    for (u32 r = 0; r < 8; r += 2) a.ins(ldstp(false, true, 2, r, r + 1, FP, -144 + i32(r * 8)));

    // Map each incoming FTLC argument to its [FP + off] slot.
    u32 f_gp = 0, f_fp = 0, f_stk = 0;
    auto next_ftlc_slot = [&](bool is_fp_arg) -> i64 {
        if (is_fp_arg) {
            if (f_fp < 8) return -144 + i64(f_fp++) * 8;
            return 16 + i64(f_stk++) * 8;
        }
        if (f_gp < 8) return -80 + i64(f_gp++) * 8;
        return 16 + i64(f_stk++) * 8;
    };

    if (indirect) {
        i64 fp_slot = next_ftlc_slot(false);
        emit_mem(a, 3, 1, false, 20, FP, fp_slot, 12); // x20 = raw function pointer
    }
    if (sig.has_sret()) {
        i64 sret_slot = next_ftlc_slot(false);
        emit_mem(a, 3, 1, false, 19, FP, sret_slot, 12); // x19 = FTLC return buffer pointer
    }

    Vec<i64> in_slots(sig.params.size(), 0);
    for (usize i = 0; i < sig.params.size(); ++i)
        in_slots[i] = next_ftlc_slot(sig.params[i].kind == CAbiKind::Float);

    if (sig.is_variadic) {
        // Last two FTLC args on variadic shim calls: (va_count, va_ptr).
        i64 cnt_slot = next_ftlc_slot(false);
        i64 ptr_slot = next_ftlc_slot(false);
        u32 va_base = CAbiSig::align_up(c_stack, 8);
        emit_mem(a, 3, 1, false, 9, FP, cnt_slot, 12);  // x9 = va_count
        emit_mem(a, 3, 1, false, 10, FP, ptr_slot, 12); // x10 = va_ptr
        // out_bytes = align_up(va_base + 8 * va_count, 16)
        a.ins(lsl_imm(1, 11, 9, 3));
        emit_add_signed(a, 11, 11, i64(va_base + 15), 12);
        a.mov_imm(1, 12, ~u64{15});
        a.ins(logic_reg(Logic::And, 1, 11, 11, 12));
        a.ins(sub_reg(1, SP, SP, 11));
        usize done = a.pos();
        a.ins(cbz(1, 9, 0));
        emit_add_signed(a, 11, SP, i64(va_base), 12);
        usize loop = a.pos();
        a.ins(ldst_post(3, 1, false, 12, 10, 8));
        a.ins(ldst_post(3, 0, false, 12, 11, 8));
        a.ins(subs_imm(1, 9, 9, 1));
        a.ins(b_cond(NE, i64(loop) - i64(a.pos())));
        a.set(done, cbz(1, 9, i64(a.pos()) - i64(done)));
    } else if (c_stack > 0) {
        emit_add_signed(a, SP, SP, -i64(CAbiSig::align_up(c_stack, 16)), 9);
    }

    // Populate outgoing Darwin stack slots first, then outgoing registers x0..x7 / v0..v7 so scratch regs x9..x12
    // and v16 are completely free throughout.
    for (int pass = 0; pass < 2; ++pass) {
        bool do_regs = (pass == 1);
        for (usize i = 0; i < sig.params.size(); ++i) {
            const CAbiItem& p = sig.params[i];
            const CParamLoc& l = clocs[i];
            if (l.in_reg != do_regs && p.kind != CAbiKind::Indirect) continue;
            if (p.kind == CAbiKind::Indirect) {
                if (pass == 0) {
                    // Copy >16B struct to our local frame buffer [FP - l.copy_off] once in pass 0.
                    emit_mem(a, 3, 1, false, 9, FP, in_slots[i], 12);
                    emit_add_signed(a, 10, FP, -i64(l.copy_off), 12);
                    emit_copy_bytes(a, 10, 0, 9, 0, p.size, 11, 12);
                    if (!l.in_reg) emit_mem(a, 3, 0, false, 10, SP, i64(l.stack_off), 12);
                } else if (l.in_reg) {
                    emit_add_signed(a, l.reg, FP, -i64(l.copy_off), 12);
                }
                continue;
            }
            switch (p.kind) {
                case CAbiKind::Int: {
                    u32 dst = l.in_reg ? l.reg : 9;
                    emit_mem(a, 3, 1, false, dst, FP, in_slots[i], 12);
                    if (p.elem_size < 4) emit_ext_int32(a, dst, p, false);
                    if (!l.in_reg) {
                        u32 sz = p.elem_size == 8 ? 3 : p.elem_size == 4 ? 2 : p.elem_size == 2 ? 1 : 0;
                        emit_mem(a, sz, 0, false, 9, SP, i64(l.stack_off), 12);
                    }
                    break;
                }
                case CAbiKind::Float: {
                    u32 sz = p.elem_size == 8 ? 3 : 2;
                    u32 vdst = l.in_reg ? l.reg : 16;
                    emit_mem(a, sz, 1, true, vdst, FP, in_slots[i], 12);
                    if (!l.in_reg) emit_mem(a, sz, 0, true, 16, SP, i64(l.stack_off), 12);
                    break;
                }
                case CAbiKind::Vec: {
                    emit_mem(a, 3, 1, false, 9, FP, in_slots[i], 12);
                    u32 sz = p.elem_size == 16 ? 4 : 3;
                    u32 vdst = l.in_reg ? l.reg : 16;
                    emit_mem(a, sz, 1, true, vdst, 9, 0, 12);
                    if (!l.in_reg) emit_mem(a, sz, 0, true, 16, SP, i64(l.stack_off), 12);
                    break;
                }
                case CAbiKind::Hfa: {
                    emit_mem(a, 3, 1, false, 9, FP, in_slots[i], 12);
                    u32 sz = p.elem_size == 8 ? 3 : 2;
                    for (u8 j = 0; j < p.count; ++j) {
                        u32 vdst = l.in_reg ? u32(l.reg + j) : 16;
                        emit_mem(a, sz, 1, true, vdst, 9, i64(j) * p.elem_size, 12);
                        if (!l.in_reg) emit_mem(a, sz, 0, true, 16, SP, i64(l.stack_off) + i64(j) * p.elem_size, 12);
                    }
                    break;
                }
                case CAbiKind::Composite: {
                    emit_mem(a, 3, 1, false, 9, FP, in_slots[i], 12);
                    for (u8 w = 0; w < l.count; ++w) {
                        u32 rem = p.size - u32(w) * 8;
                        u32 chunk = std::min<u32>(8, rem);
                        u32 dst = l.in_reg ? u32(l.reg + w) : 10;
                        emit_pack_word(a, dst, 9, i64(w) * 8, chunk, 11, 12);
                        if (!l.in_reg) emit_mem(a, 3, 0, false, 10, SP, i64(l.stack_off) + i64(w) * 8, 12);
                    }
                    break;
                }
                default: break;
            }
        }
    }

    if (sig.ret.kind == CAbiKind::Indirect) a.ins(mov_reg(1, 8, 19));

    if (indirect) a.ins(0xD63F0000u | (20u << 5)); // blr x20
    else do_call(target_fn);

    switch (sig.ret.kind) {
        case CAbiKind::Void:
        case CAbiKind::Float:
        case CAbiKind::Indirect: break;
        case CAbiKind::Int:
            emit_ext_int32(a, 0, sig.ret, false);
            break;
        case CAbiKind::Vec:
            emit_mem(a, sig.ret.elem_size == 16 ? 4 : 3, 0, true, 0, 19, 0, 12);
            break;
        case CAbiKind::Hfa: {
            u32 sz = sig.ret.elem_size == 8 ? 3 : 2;
            for (u8 j = 0; j < sig.ret.count; ++j)
                emit_mem(a, sz, 0, true, j, 19, i64(j) * sig.ret.elem_size, 12);
            break;
        }
        case CAbiKind::Composite:
            emit_unpack_word(a, 0, 19, 0, std::min<u32>(8, sig.ret.size), 11, 12);
            if (sig.ret.size > 8) emit_unpack_word(a, 1, 19, 8, sig.ret.size - 8, 11, 12);
            break;
    }

    a.ins(ldstp(true, false, 2, 19, 20, FP, -16));
    a.ins(mov_sp(SP, FP));
    a.ins(ldstp(true, false, 1, FP, LR, SP, 16));
    a.ins(ret());
}

// Emits a Darwin ARM64 AAPCS64 -> FTLC callback / export thunk.
template <class Out, class EmitCallFn>
void emit_darwin_export_thunk(const CAbiSig& sig, Out& out, const IR::Function* ftlc_fn, const IR::Function* attach_fn,
                              EmitCallFn&& do_call) {
    A64Asm& a = out.a;
    // Frame below FP (x29):
    //   [x29 - 16]          : saved x19, x20
    //   [x29 - 80 .. -24]   : saved incoming Darwin x0..x7
    //   [x29 - 88]          : saved incoming Darwin x8 (sret for >16B non-HFA)
    //   [x29 - 160 .. -96]  : saved incoming Darwin d0..d7 (or q0..q7 when Vec present -> 128B at -288..-160)
    bool any_vec16 = (sig.ret.kind == CAbiKind::Vec && sig.ret.elem_size == 16)
        || std::ranges::any_of(sig.params, [](const CAbiItem& p) { return p.kind == CAbiKind::Vec && p.elem_size == 16; });
    u32 fp_save_bytes = any_vec16 ? 128 : 64;
    i64 fp_save_base = -96 - i64(fp_save_bytes);
    u32 cur_below = u32(-fp_save_base);

    u32 ret_buf_off = 0;
    if (sig.has_sret() && sig.ret.kind != CAbiKind::Indirect) {
        cur_below = CAbiSig::align_up(cur_below + std::max<u32>(16, sig.ret.size), 16);
        ret_buf_off = cur_below;
    }

    Vec<CParamLoc> clocs;
    u32 unused_indirect = 0;
    layout_darwin_params(sig, clocs, unused_indirect, 0);

    Vec<u32> param_buf_off(sig.params.size(), 0);
    for (usize i = 0; i < sig.params.size(); ++i) {
        const CAbiItem& p = sig.params[i];
        if (p.kind == CAbiKind::Vec || p.kind == CAbiKind::Hfa || p.kind == CAbiKind::Composite) {
            u32 alloc_sz = std::max<u32>(16, p.size);
            cur_below = CAbiSig::align_up(cur_below + alloc_sz, 16);
            param_buf_off[i] = cur_below;
        }
    }
    u32 local_bytes = CAbiSig::align_up(cur_below, 16);

    a.ins(ldstp(false, false, 3, FP, LR, SP, -16));
    a.ins(mov_sp(FP, SP));
    emit_add_signed(a, SP, FP, -i64(local_bytes), 9);
    a.ins(ldstp(false, false, 2, 19, 20, FP, -16));
    for (u32 r = 0; r < 8; r += 2) a.ins(ldstp(false, false, 2, r, r + 1, FP, -80 + i32(r * 8)));
    emit_mem(a, 3, 0, false, 8, FP, -88, 12);
    if (any_vec16) {
        for (u32 r = 0; r < 8; ++r) emit_mem(a, 4, 0, true, r, FP, fp_save_base + i64(r) * 16, 12);
    } else {
        for (u32 r = 0; r < 8; r += 2) a.ins(ldstp(false, true, 2, r, r + 1, FP, i32(fp_save_base + i64(r) * 8)));
    }

    if (attach_fn) do_call(attach_fn);

    // Materialize by-value Hfa/Composite/Vec arguments into their local scratch buffers.
    u32 fp_stride = any_vec16 ? 16 : 8;
    for (usize i = 0; i < sig.params.size(); ++i) {
        const CAbiItem& p = sig.params[i];
        const CParamLoc& l = clocs[i];
        if (!param_buf_off[i]) continue;
        emit_add_signed(a, 9, FP, -i64(param_buf_off[i]), 12);
        if (p.kind == CAbiKind::Vec) {
            u32 sz = p.elem_size == 16 ? 4 : 3;
            i64 src_off = l.in_reg ? (fp_save_base + i64(l.reg) * fp_stride) : (16 + i64(l.stack_off));
            emit_mem(a, sz, 1, true, 16, FP, src_off, 12);
            emit_mem(a, sz, 0, true, 16, 9, 0, 12);
        } else if (p.kind == CAbiKind::Hfa) {
            u32 sz = p.elem_size == 8 ? 3 : 2;
            for (u8 j = 0; j < p.count; ++j) {
                i64 src_off = l.in_reg ? (fp_save_base + i64(l.reg + j) * fp_stride)
                                       : (16 + i64(l.stack_off) + i64(j) * p.elem_size);
                emit_mem(a, sz, 1, true, 16, FP, src_off, 12);
                emit_mem(a, sz, 0, true, 16, 9, i64(j) * p.elem_size, 12);
            }
        } else if (p.kind == CAbiKind::Composite) {
            for (u8 w = 0; w < l.count; ++w) {
                i64 src_off = l.in_reg ? (-80 + i64(l.reg + w) * 8) : (16 + i64(l.stack_off) + i64(w) * 8);
                emit_mem(a, 3, 1, false, 10, FP, src_off, 12);
                u32 chunk = std::min<u32>(8, p.size - u32(w) * 8);
                emit_unpack_word(a, 10, 9, i64(w) * 8, chunk, 11, 12);
            }
        }
    }

    // Compute FTLC target outgoing argument locations.
    struct FtlOut {
        bool in_reg = false;
        bool is_fp = false;
        u8 reg = 0;
        u32 stk = 0;
    };
    u32 f_gp = 0, f_fp = 0, f_stk = 0;
    auto alloc_ftl = [&](bool fp_arg) -> FtlOut {
        if (fp_arg) {
            if (f_fp < 8) return {true, true, u8(f_fp++), 0};
            return {false, true, 0, f_stk++};
        }
        if (f_gp < 8) return {true, false, u8(f_gp++), 0};
        return {false, false, 0, f_stk++};
    };

    FtlOut sret_out{};
    if (sig.has_sret()) {
        sret_out = alloc_ftl(false);
        if (sig.ret.kind == CAbiKind::Indirect) emit_mem(a, 3, 1, false, 19, FP, -88, 12);
        else emit_add_signed(a, 19, FP, -i64(ret_buf_off), 12);
    }
    Vec<FtlOut> fouts(sig.params.size());
    for (usize i = 0; i < sig.params.size(); ++i) fouts[i] = alloc_ftl(sig.params[i].kind == CAbiKind::Float);

    if (f_stk > 0) emit_add_signed(a, SP, SP, -i64(CAbiSig::align_up(f_stk * 8, 16)), 9);

    for (int pass = 0; pass < 2; ++pass) {
        bool do_regs = (pass == 1);
        if (sig.has_sret() && sret_out.in_reg == do_regs) {
            if (do_regs) a.ins(mov_reg(1, sret_out.reg, 19));
            else emit_mem(a, 3, 0, false, 19, SP, i64(sret_out.stk) * 8, 12);
        }
        for (usize i = 0; i < sig.params.size(); ++i) {
            const CAbiItem& p = sig.params[i];
            const CParamLoc& l = clocs[i];
            const FtlOut& fo = fouts[i];
            if (fo.in_reg != do_regs) continue;
            if (p.kind == CAbiKind::Float) {
                u32 sz = p.elem_size == 8 ? 3 : 2;
                i64 src_off = l.in_reg ? (fp_save_base + i64(l.reg) * fp_stride) : (16 + i64(l.stack_off));
                u32 vdst = fo.in_reg ? fo.reg : 16;
                emit_mem(a, sz, 1, true, vdst, FP, src_off, 12);
                if (!fo.in_reg) emit_mem(a, sz, 0, true, 16, SP, i64(fo.stk) * 8, 12);
            } else if (p.kind == CAbiKind::Int) {
                u32 dst = fo.in_reg ? fo.reg : 9;
                if (l.in_reg) {
                    emit_mem(a, 3, 1, false, dst, FP, -80 + i64(l.reg) * 8, 12);
                    emit_ext_int32(a, dst, p, false);
                } else {
                    i64 src_off = 16 + i64(l.stack_off);
                    if (p.elem_size == 8) emit_mem(a, 3, 1, false, dst, FP, src_off, 12);
                    else if (p.elem_size == 4) emit_mem(a, 2, 1, false, dst, FP, src_off, 12);
                    else if (p.elem_size == 2) emit_mem(a, 1, p.is_signed ? 3 : 1, false, dst, FP, src_off, 12);
                    else {
                        emit_mem(a, 0, p.is_signed ? 3 : 1, false, dst, FP, src_off, 12);
                        if (p.is_bool) emit_ext_int32(a, dst, p, false);
                    }
                }
                if (!fo.in_reg) emit_mem(a, 3, 0, false, 9, SP, i64(fo.stk) * 8, 12);
            } else if (p.kind == CAbiKind::Indirect) {
                u32 dst = fo.in_reg ? fo.reg : 9;
                i64 src_off = l.in_reg ? (-80 + i64(l.reg) * 8) : (16 + i64(l.stack_off));
                emit_mem(a, 3, 1, false, dst, FP, src_off, 12);
                if (!fo.in_reg) emit_mem(a, 3, 0, false, 9, SP, i64(fo.stk) * 8, 12);
            } else {
                u32 dst = fo.in_reg ? fo.reg : 9;
                emit_add_signed(a, dst, FP, -i64(param_buf_off[i]), 12);
                if (!fo.in_reg) emit_mem(a, 3, 0, false, 9, SP, i64(fo.stk) * 8, 12);
            }
        }
    }

    do_call(ftlc_fn);

    switch (sig.ret.kind) {
        case CAbiKind::Void:
        case CAbiKind::Float:
        case CAbiKind::Indirect: break;
        case CAbiKind::Int:
            emit_ext_int32(a, 0, sig.ret, false);
            break;
        case CAbiKind::Vec:
            emit_mem(a, sig.ret.elem_size == 16 ? 4 : 3, 1, true, 0, 19, 0, 12);
            break;
        case CAbiKind::Hfa: {
            u32 sz = sig.ret.elem_size == 8 ? 3 : 2;
            for (u8 j = 0; j < sig.ret.count; ++j)
                emit_mem(a, sz, 1, true, j, 19, i64(j) * sig.ret.elem_size, 12);
            break;
        }
        case CAbiKind::Composite:
            emit_pack_word(a, 0, 19, 0, std::min<u32>(8, sig.ret.size), 11, 12);
            if (sig.ret.size > 8) emit_pack_word(a, 1, 19, 8, sig.ret.size - 8, 11, 12);
            break;
    }

    a.ins(ldstp(true, false, 2, 19, 20, FP, -16));
    a.ins(mov_sp(SP, FP));
    a.ins(ldstp(true, false, 1, FP, LR, SP, 16));
    a.ins(ret());
}

} // namespace Ftl::Backend::A64Abi
#endif
