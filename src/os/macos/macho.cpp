// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#include "backend/backend.h"
#include "support/parallel.h"
#include "support/sha256.h"

namespace Ftl::Backend {

using namespace IR;

namespace {

constexpr u64 exe_image_base = 0x100000000;
constexpr u64 page = os_info.max_page;
constexpr usize headers_size = 4096;
constexpr usize stub_size = 12, sign_page = 4096;
constexpr u32 min_macos = 11 << 16, sdk_macos = 14 << 16;

struct Section {
    StringView name;
    u64 addr, size, off;
    u32 align = 0, flags = 0;
};
struct Segment {
    StringView name;
    u64 addr = 0, vm_size = 0, off = 0, size = 0;
    u32 prot = 0, flags = 0;
    Vec<Section> sections = {};
};
struct Bytes {
    u64 addr;
    Vec<u8> data = {};
    [[nodiscard]] u64 end() const { return addr + data.size(); }
    void align(u64 al) {
        if (al <= 1) return;
        data.resize((end() + al - 1) / al * al - addr, 0);
    }
    u64 put(const void* p, usize n) {
        u64 at = end();
        if (n > 0) data.insert(data.end(), static_cast<const u8*>(p), static_cast<const u8*>(p) + n);
        return at;
    }
    void set(u64 at, u64 v) { std::memcpy(data.data() + (at - addr), &v, 8); }
};

u64 round_page(u64 n) { return (n + page - 1) & ~(page - 1); }

void put_sleb(String& o, i64 v) {
    bool more = true;
    while (more) {
        u8 b = u8(v & 0x7f);
        v >>= 7;
        bool sign_bit = (b & 0x40) != 0;
        if ((v == 0 && !sign_bit) || (v == -1 && sign_bit)) more = false;
        else b |= 0x80;
        o += char(b);
    }
}

void put_name16(String& o, StringView s) {
    o += s.substr(0, 16);
    o.append(16 - min<usize>(s.size(), 16), '\0');
}
void put_segment(String& o, const Segment& s) {
    put_le<u32>(o, 0x19), put_le<u32>(o, u32(72 + 80 * s.sections.size()));
    put_name16(o, s.name);
    for (u64 v : {s.addr, s.vm_size, s.off, s.size}) put_le(o, v);
    for (u32 v : {s.prot, s.prot, u32(s.sections.size()), s.flags}) put_le(o, v);
    for (const Section& x : s.sections) {
        put_name16(o, x.name), put_name16(o, s.name);
        put_le(o, x.addr), put_le(o, x.size);
        for (u32 v : {u32(x.off), x.align, 0u, 0u, x.flags, 0u, 0u, 0u}) put_le(o, v);
    }
}
void put_string_command(String& o, u32 cmd, InitList<u32> fields, StringView s) {
    u32 at = u32(12 + 4 * fields.size()), size = (at + u32(s.size()) + 8) & ~7u;
    for (u32 v : {cmd, size, at}) put_le(o, v);
    for (u32 v : fields) put_le(o, v);
    o += s;
    o.append(size - at - s.size(), '\0');
}

String rebase_opcodes(const Vec<u64>& at, const Vec<Segment>& segs) {
    String o = "\x11";
    for (usize i = 0; i < at.size();) {
        usize n = 1;
        while (i + n < at.size() && at[i + n] == at[i] + 8 * n) ++n;
        usize s = 0;
        while (s + 1 < segs.size() && at[i] >= segs[s].addr + segs[s].vm_size) ++s;
        o += char(0x20 | s), put_uleb(o, at[i] - segs[s].addr);
        o += '\x60', put_uleb(o, n);
        i += n;
    }
    return o += '\0';
}
struct Import {
    String symbol;
    usize library;
    bool weak = false;
};
struct ExtraBind {
    u64 addr;
    String symbol;
    usize library;
    i64 addend = 0;
    bool weak = false;
};
String bind_opcodes(const Vec<Import>& imports, usize got_seg, u64 got_off, const Vec<ExtraBind>& extra,
                    const Vec<Segment>& segs) {
    if (imports.empty() && extra.empty()) return {};
    String o = "\x51";
    if (!imports.empty()) {
        o += char(0x70 | got_seg), put_uleb(o, got_off);
        for (const Import& i : imports) {
            o += '\x20', put_uleb(o, i.library);
            o += char(0x40 | (i.weak ? 1 : 0)), o += i.symbol, o += '\0';
            o += '\x90';
        }
    }
    i64 cur_addend = 0;
    for (const ExtraBind& eb : extra) {
        usize s = 0;
        while (s + 1 < segs.size() && eb.addr >= segs[s].addr + segs[s].vm_size) ++s;
        o += char(0x70 | s), put_uleb(o, eb.addr - segs[s].addr);
        o += '\x20', put_uleb(o, eb.library);
        o += char(0x40 | (eb.weak ? 1 : 0)), o += eb.symbol, o += '\0';
        if (eb.addend != cur_addend) {
            o += '\x60', put_sleb(o, eb.addend);
            cur_addend = eb.addend;
        }
        o += '\x90';
    }
    return o += '\0';
}
void put_export_node(String& o, Span<const Pair<String, u64>> names, usize depth) {
    auto put3 = [](String& to, usize v) {
        for (u32 k = 0; k < 3; ++k) to += char((v >> 7 * k & 127) | (k < 2 ? 128 : 0));
    };
    String leaf;
    if (names[0].first.size() == depth) leaf += '\0', put_uleb(leaf, names[0].second), names = names.subspan(1);
    o += char(leaf.size()), o += leaf;
    usize count = o.size();
    o += '\0';
    Vec<Pair<usize, Span<const Pair<String, u64>>>> children;
    while (!names.empty()) {
        char c = names[0].first[depth];
        usize n = 1;
        while (n < names.size() && names[n].first[depth] == c) ++n;
        o += c, o += '\0', children.push_back({o.size(), names.first(n)}), put3(o, 0);
        ++o[count], names = names.subspan(n);
    }
    for (auto [at, group] : children) {
        String here;
        put3(here, o.size()), o.replace(at, 3, here);
        put_export_node(o, group, depth + 1);
    }
}

usize signature_size(usize file_size, StringView ident) {
    return (20 + 88 + ident.size() + 1 + 32 * ((file_size + sign_page - 1) / sign_page) + 15) & ~usize{15};
}
void put_be32(String& o, u32 v) { put_le(o, std::byteswap(v)); }
void put_be64(String& o, u64 v) { put_le(o, std::byteswap(v)); }
String signature(StringView file, StringView ident, u64 text_size, Vec<Array<u8, 32>>& hashes) {
    usize pages = hashes.size(), hash_off = 88 + ident.size() + 1, cd_size = hash_off + 32 * pages;
    String o;
    for (u32 v : {0xfade0cc0u, u32(20 + cd_size), 1u, 0u, 20u}) put_be32(o, v);
    for (u32 v : {0xfade0c02u, u32(cd_size), 0x20400u, 0x20002u,
                  u32(hash_off), 88u, 0u, u32(pages), u32(file.size())})
        put_be32(o, v);
    o += "\x20\x02", o += '\0', o += '\x0c';
    for (int k = 0; k < 4; ++k) put_be32(o, 0);
    for (u64 v : {u64{0}, u64{0}, text_size, u64{1}}) put_be64(o, v);
    o += ident, o += '\0';
    for (const auto& h : hashes) o.append(reinterpret_cast<const char*>(h.data()), h.size());
    return o;
}

} // namespace

usize text_start(const LinkImage& img) { return (headers_size + img.code_align - 1) & ~usize(img.code_align - 1); }

void write_macho_object(const char* path, LinkImage& img, IR::Module& m) {
    Vec<u8> glob_live(m.globals.size(), 0), str_live(m.strings.size(), 0), has_cb_reloc(m.globals.size(), 0);
    Vec<i32> work;
    auto mark_live = [&](bool is_string, i32 k) {
        if (k < 0) return;
        u8& l = (is_string ? str_live : glob_live)[usize(k)];
        if (!l && !is_string) work.push_back(k);
        l = 1;
    };
    for (const auto& [gi, _] : m.host_var_exports) mark_live(false, gi);
    for (const auto& r : m.host_cb_relocs)
        if (r.global >= 0 && usize(r.global) < m.globals.size()) has_cb_reloc[usize(r.global)] = 1;
    for (const Reloc& r : img.relocs)
        if (r.kind != RelocKind::A64Call26) mark_live(r.is_string, r.index);
    while (!work.empty()) {
        i32 k = take_back(work);
        if (m.reloc_ext_vars.contains(k) || m.host_var_imports.contains(k)) continue;
        for (const Global::Reloc& gr : m.globals[usize(k)].relocs)
            if (gr.global_index >= 0) mark_live(false, gr.global_index);
            else if (gr.string_index >= 0) mark_live(true, gr.string_index);
    }

    struct ObjSecOut {
        StringView sect, seg;
        u32 align_log2 = 4, flags = 0;
        bool zerofill = false;
        u64 orig_addr = 0, size = 0;
        Vec<u8> bytes;
        Vec<Pair<u32, u32>> relocs;
    };
    auto align_up = [](u64 v, u64 al) { return al <= 1 ? v : (v + al - 1) & ~(al - 1); };
    auto put_bytes = [&](ObjSecOut& s, const void* p, usize n, u32 al) -> u64 {
        u64 off = align_up(s.bytes.size(), al);
        if (off > s.bytes.size()) s.bytes.resize(usize(off), 0);
        if (n > 0) s.bytes.insert(s.bytes.end(), static_cast<const u8*>(p), static_cast<const u8*>(p) + n);
        return off;
    };
    auto put_reloc = [](ObjSecOut& s, u32 addr, u32 sym_or_sect, u32 pcrel, u32 length, u32 is_ext, u32 type) {
        u32 w2 = (sym_or_sect & 0xffffffu) | (pcrel << 24) | (length << 25) | (is_ext << 27) | (type << 28);
        s.relocs.push_back({addr, w2});
    };

    ObjSecOut sec_text{"__text", "__TEXT", u32(std::countr_zero(max<u32>(16, img.code_align))), 0x80000400u, false};
    if (img.code_size > 0) sec_text.bytes.assign(img.code, img.code + img.code_size);
    ObjSecOut sec_const{"__const", "__TEXT", 4, 0, false};
    ObjSecOut sec_dconst{"__const", "__DATA_CONST", 4, 0, false};
    ObjSecOut sec_data{"__data", "__DATA", 4, 0, false};
    ObjSecOut sec_bss{"__bss", "__DATA", 4, 0x1u, true};

    Vec<u64> str_off(m.strings.size(), 0);
    for (usize i = 0; i < m.strings.size(); ++i)
        if (str_live[i]) str_off[i] = put_bytes(sec_const, m.strings[i].c_str(), m.strings[i].size() + 1, 1);

    enum : u8 { SecNone = 0, SecText, SecConst, SecDConst, SecData, SecBss };
    Vec<u8> glob_sec(m.globals.size(), SecNone);
    Vec<u64> glob_off(m.globals.size(), 0);
    for (usize i = 0; i < m.globals.size(); ++i) {
        if (!glob_live[i] || m.reloc_ext_vars.contains(i32(i))) continue;
        const Global& g = m.globals[i];
        u32 al = max<u32>(1, g.align);
        if (m.host_var_imports.contains(i32(i))) {
            u64 z = 0;
            glob_sec[i] = SecDConst;
            glob_off[i] = put_bytes(sec_dconst, &z, 8, 8);
        } else if (g.zero) {
            glob_sec[i] = SecBss;
            u64 off = align_up(sec_bss.size, al);
            glob_off[i] = off;
            sec_bss.size = off + g.size;
        } else if (g.readonly && g.relocs.empty() && !has_cb_reloc[i]) {
            glob_sec[i] = SecConst;
            glob_off[i] = put_bytes(sec_const, g.data.data(), g.data.size(), al);
            if (g.size > g.data.size()) sec_const.bytes.resize(usize(glob_off[i] + g.size), 0);
        } else if (g.readonly || g.name.starts_with("__ftl_cb.")) {
            glob_sec[i] = SecDConst;
            glob_off[i] = put_bytes(sec_dconst, g.data.data(), g.data.size(), al);
            if (g.size > g.data.size()) sec_dconst.bytes.resize(usize(glob_off[i] + g.size), 0);
        } else {
            glob_sec[i] = SecData;
            glob_off[i] = put_bytes(sec_data, g.data.data(), g.data.size(), al);
            if (g.size > g.data.size()) sec_data.bytes.resize(usize(glob_off[i] + g.size), 0);
        }
    }

    sec_text.size = sec_text.bytes.size();
    sec_const.size = sec_const.bytes.size();
    sec_dconst.size = sec_dconst.bytes.size();
    sec_data.size = sec_data.bytes.size();

    ObjSecOut sec_mod_init{"__mod_init_func", "__DATA_CONST", 3, 0x9u, false};
    if (m.shared_lib && sec_text.size > 0) {
        sec_mod_init.bytes.assign(8, 0);
        sec_mod_init.size = 8;
    }

    ObjSecOut* all_secs[6] = {&sec_text, &sec_const, &sec_dconst, &sec_data, &sec_bss, &sec_mod_init};
    u8 sec_idx[7] = {};
    Vec<ObjSecOut*> out_secs;
    u64 vm_cur = 0;
    for (u8 k = 0; k < 6; ++k) {
        if (all_secs[k]->size == 0) continue;
        vm_cur = align_up(vm_cur, u64{1} << all_secs[k]->align_log2);
        all_secs[k]->orig_addr = vm_cur;
        vm_cur += all_secs[k]->size;
        out_secs.push_back(all_secs[k]);
        sec_idx[k + 1] = u8(out_secs.size());
    }

    struct NlistOut {
        u32 strx;
        u8 type, sect;
        u16 desc;
        u64 value;
    };
    Vec<NlistOut> syms;
    String strtab(1, '\0');
    auto add_sym = [&](StringView name, u8 type, u8 sect, u16 desc, u64 value) -> u32 {
        u32 strx = u32(strtab.size());
        strtab.append(name.data(), name.size());
        strtab += '\0';
        u32 idx = u32(syms.size());
        syms.push_back({strx, type, sect, desc, value});
        return idx;
    };

    StringSet seen_ext;
    UnorderedMap<const Function*, u32> func_sym;
    for (const auto& [f, name] : m.host_exports) {
        if (f->text_pos < 0 || !sec_idx[SecText]) continue;
        String raw = "_" + name;
        if (!seen_ext.insert(raw).second) continue;
        func_sym.try_emplace(f, add_sym(raw, 0x0fu, sec_idx[SecText], 0, sec_text.orig_addr + u64(f->text_pos)));
    }
    Vec<u32> glob_sym(m.globals.size(), ~0u);
    for (const auto& [gi, name] : m.host_var_exports) {
        if (gi < 0 || usize(gi) >= m.globals.size() || !glob_live[usize(gi)]) continue;
        u8 s = glob_sec[usize(gi)];
        if (!s || !sec_idx[s]) continue;
        String raw = "_" + name;
        if (!seen_ext.insert(raw).second) continue;
        glob_sym[usize(gi)] = add_sym(raw, 0x0fu, sec_idx[s], 0, all_secs[s - 1]->orig_addr + glob_off[usize(gi)]);
    }
    UnorderedMap<String, u32> undef_syms;
    auto undef_sym = [&](const String& raw_name, bool weak) -> u32 {
        auto [it, fresh] = undef_syms.try_emplace(raw_name, 0);
        if (fresh) it->second = add_sym(raw_name, 0x01u, 0, weak ? 0x0040u : 0u, 0);
        else if (!weak) syms[it->second].desc &= ~0x0040u;
        return it->second;
    };
    Vec<u32> str_sym(m.strings.size(), ~0u);
    auto sym_for_string = [&](i32 si) -> u32 {
        u32& slot = str_sym[usize(si)];
        if (slot == ~0u)
            slot = add_sym("L.s" + std::to_string(si), 0x0eu, sec_idx[SecConst], 0, sec_const.orig_addr + str_off[usize(si)]);
        return slot;
    };
    auto sym_for_global = [&](i32 gi) -> u32 {
        if (auto it = m.reloc_ext_vars.find(gi); it != m.reloc_ext_vars.end())
            return undef_sym(it->second, false);
        u32& slot = glob_sym[usize(gi)];
        if (slot == ~0u) {
            u8 s = glob_sec[usize(gi)];
            slot = add_sym("L.g" + std::to_string(gi), 0x0eu, sec_idx[s], 0, all_secs[s - 1]->orig_addr + glob_off[usize(gi)]);
        }
        return slot;
    };
    auto sym_for_func = [&](const Function* f) -> u32 {
        if (f->text_pos >= 0) {
            auto [it, fresh] = func_sym.try_emplace(f, 0);
            if (fresh)
                it->second = add_sym("L.f" + std::to_string(syms.size()), 0x0eu, sec_idx[SecText], 0,
                                     sec_text.orig_addr + u64(f->text_pos));
            return it->second;
        }
        String raw;
        if (auto it = m.host_imports.find(f); it != m.host_imports.end()) raw = "_" + it->second.second;
        else if (f->name.starts_with("__ftl_import.")) raw = "_" + f->name.substr(13);
        else if (target_host_function(f->name)) raw = "_" + f->name.substr(target_host_prefixes[0].prefix.size());
        else raw = "_" + f->name;
        return undef_sym(raw, m.weak_host_imports.contains(f));
    };

    for (const Reloc& r : img.relocs) {
        switch (r.kind) {
            case RelocKind::A64Call26: {
                if (r.func->text_pos >= 0) {
                    i64 off = i64(r.func->text_pos) - i64(r.at);
                    u32 w;
                    std::memcpy(&w, sec_text.bytes.data() + r.at, 4);
                    w = (w & 0xFC000000u) | (u32(off >> 2) & 0x03FFFFFFu);
                    std::memcpy(sec_text.bytes.data() + r.at, &w, 4);
                } else {
                    put_reloc(sec_text, r.at, sym_for_func(r.func), 1, 2, 1, 2);
                }
                break;
            }
            case RelocKind::A64AdrPage21: {
                if (r.addend != 0) put_reloc(sec_text, r.at, u32(r.addend) & 0xffffffu, 0, 2, 0, 10);
                u32 sym = r.is_string ? sym_for_string(r.index) : sym_for_global(r.index);
                put_reloc(sec_text, r.at, sym, 1, 2, 1, 3);
                break;
            }
            case RelocKind::A64Lo12: {
                if (r.addend != 0) put_reloc(sec_text, r.at, u32(r.addend) & 0xffffffu, 0, 2, 0, 10);
                u32 sym = r.is_string ? sym_for_string(r.index) : sym_for_global(r.index);
                put_reloc(sec_text, r.at, sym, 0, 2, 1, 4);
                break;
            }
            default: fatal("internal: relocation %d in a Mach-O object", int(r.kind));
        }
    }

    for (usize i = 0; i < m.globals.size(); ++i) {
        if (!glob_live[i] || m.reloc_ext_vars.contains(i32(i))) continue;
        u8 s = glob_sec[i];
        if (s != SecDConst && s != SecData) continue;
        ObjSecOut& sec = *all_secs[s - 1];
        if (auto it = m.host_var_imports.find(i32(i)); it != m.host_var_imports.end()) {
            u32 sym = undef_sym("_" + it->second.second, m.weak_var_imports.contains(i32(i)));
            put_reloc(sec, u32(glob_off[i]), sym, 0, 3, 1, 0);
            continue;
        }
        for (const Global::Reloc& gr : m.globals[i].relocs) {
            u64 off = glob_off[i] + gr.offset;
            i64 add = gr.addend;
            std::memcpy(sec.bytes.data() + off, &add, 8);
            u32 sym = gr.global_index >= 0 ? sym_for_global(gr.global_index) : sym_for_string(gr.string_index);
            put_reloc(sec, u32(off), sym, 0, 3, 1, 0);
        }
    }
    for (const auto& cb : m.host_cb_relocs) {
        if (cb.global < 0 || usize(cb.global) >= m.globals.size() || !glob_live[usize(cb.global)]) continue;
        u8 s = glob_sec[usize(cb.global)];
        if (s != SecDConst && s != SecData) continue;
        ObjSecOut& sec = *all_secs[s - 1];
        u64 off = glob_off[usize(cb.global)] + cb.offset;
        u64 z = 0;
        std::memcpy(sec.bytes.data() + off, &z, 8);
        put_reloc(sec, u32(off), sym_for_func(cb.wrapper), 0, 3, 1, 0);
    }
    if (sec_mod_init.size > 0 && sec_idx[SecText]) {
        u32 init_sym = add_sym("L.init", 0x0eu, sec_idx[SecText], 0, sec_text.orig_addr);
        put_reloc(sec_mod_init, 0, init_sym, 0, 3, 1, 0);
    }

    u32 seg_cmd_size = u32(72 + 80 * out_secs.size());
    u32 sym_cmd_size = 24;
    u32 sizeofcmds = seg_cmd_size + sym_cmd_size;
    u64 data_off = align_up(32 + sizeofcmds, 16);
    Vec<u64> sec_foff(out_secs.size(), 0);
    u64 cur = data_off;
    for (usize i = 0; i < out_secs.size(); ++i) {
        if (out_secs[i]->zerofill) continue;
        cur = align_up(cur, u64{1} << out_secs[i]->align_log2);
        sec_foff[i] = cur;
        cur += out_secs[i]->size;
    }
    u64 filesize = cur - data_off;
    Vec<u64> sec_reloff(out_secs.size(), 0);
    for (usize i = 0; i < out_secs.size(); ++i) {
        if (out_secs[i]->relocs.empty()) continue;
        cur = align_up(cur, 4);
        sec_reloff[i] = cur;
        cur += out_secs[i]->relocs.size() * 8;
    }
    cur = align_up(cur, 8);
    u32 symoff = u32(cur);
    cur += syms.size() * 16;
    u32 stroff = u32(cur);
    u32 strsize = u32(strtab.size());
    cur += strsize;

    String out;
    out.reserve(usize(cur));
    for (u32 v : {0xfeedfacfu, 0x0100000cu, 0u, 1u, 2u, sizeofcmds, 0u, 0u}) put_le(out, v);
    put_le<u32>(out, 0x19u), put_le<u32>(out, seg_cmd_size);
    put_name16(out, "");
    for (u64 v : {u64{0}, vm_cur, data_off, filesize}) put_le(out, v);
    for (u32 v : {7u, 7u, u32(out_secs.size()), 0u}) put_le(out, v);
    for (usize i = 0; i < out_secs.size(); ++i) {
        const ObjSecOut& s = *out_secs[i];
        put_name16(out, s.sect), put_name16(out, s.seg);
        put_le(out, s.orig_addr), put_le(out, s.size);
        for (u32 v : {u32(sec_foff[i]), s.align_log2, u32(sec_reloff[i]), u32(s.relocs.size()), s.flags, 0u, 0u, 0u})
            put_le(out, v);
    }
    for (u32 v : {0x02u, sym_cmd_size, symoff, u32(syms.size()), stroff, strsize}) put_le(out, v);
    for (usize i = 0; i < out_secs.size(); ++i) {
        if (out_secs[i]->zerofill) continue;
        out.resize(usize(sec_foff[i]), '\0');
        out.append(reinterpret_cast<const char*>(out_secs[i]->bytes.data()), out_secs[i]->bytes.size());
    }
    for (usize i = 0; i < out_secs.size(); ++i) {
        if (out_secs[i]->relocs.empty()) continue;
        out.resize(usize(sec_reloff[i]), '\0');
        for (auto [addr, w2] : out_secs[i]->relocs) put_le(out, addr), put_le(out, w2);
    }
    out.resize(symoff, '\0');
    for (const NlistOut& n : syms) {
        put_le(out, n.strx);
        out += char(n.type), out += char(n.sect);
        put_le(out, n.desc), put_le(out, n.value);
    }
    out.append(strtab.data(), strtab.size());
    write_output_file(path, {out}, false);
}

void write_executable(const char* path, LinkImage& img, IR::Module& m) {
    if (m.relocatable) {
        write_macho_object(path, img, m);
        return;
    }
    const u64 base_addr = m.shared_lib ? 0 : exe_image_base;
    usize native_text_est = 0;
    if (m.native_objs && !m.native_objs->empty()) {
        for (const auto& obj : m.native_objs->objects)
            for (const auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Text) native_text_est += usize(sec.size) + 16;
    }
    Vec<const IR::Function*> pre_veneer_fns, post_veneer_fns;
    UnorderedMap<const IR::Function*, usize> pre_veneer_idx, post_veneer_idx;
    constexpr u64 kBranchLimit = 120ull << 20;
    constexpr u64 kLowSplit = 124ull << 20;
    if (img.code_size + native_text_est >= kBranchLimit) {
        for (const Reloc& r : img.relocs) {
            if (r.kind != RelocKind::A64Call26 || !r.func) continue;
            bool far = m.native_obj_funcs.contains(r.func) || r.func->text_pos < 0
                || std::llabs(i64(r.func->text_pos) - i64(r.at)) >= i64(kBranchLimit);
            if (!far) continue;
            if (r.at < kLowSplit) {
                if (pre_veneer_idx.try_emplace(r.func, pre_veneer_fns.size()).second)
                    pre_veneer_fns.push_back(r.func);
            } else {
                if (post_veneer_idx.try_emplace(r.func, post_veneer_fns.size()).second)
                    post_veneer_fns.push_back(r.func);
            }
        }
    }
    usize pre_off = text_start(img);
    usize pre_size = pre_veneer_fns.size() * 12;
    usize text_off = pre_size ? ((pre_off + pre_size + img.code_align - 1) & ~usize(img.code_align - 1)) : pre_off;
    u64 text_addr = base_addr + text_off;
    u64 pre_addr = base_addr + pre_off;
    Vec<u8> glob_live(m.globals.size(), 0), str_live(m.strings.size(), 0);
    Vec<i32> work;
    auto live = [&](bool is_string, i32 k) {
        if (k < 0) return;
        u8& l = (is_string ? str_live : glob_live)[usize(k)];
        if (!l && !is_string) work.push_back(k);
        l = 1;
    };
    for (const auto& [_, gi] : m.ftlc_vars_for_obj) live(false, gi);
    for (const auto& [gi, _] : m.host_var_exports) live(false, gi);

    Vec<StringView> libraries{target_host_prefixes[0].module};
    auto lib_ordinal = [&](StringView lib_name) -> usize {
        StringView library = lib_name == "env" ? libraries[0] : lib_name;
        auto at = find(libraries, library);
        usize ord = usize(at - libraries.begin()) + 1;
        if (at == libraries.end()) libraries.push_back(library);
        return ord;
    };

    Vec<Import> imports;
    UnorderedMap<const Function*, usize> import_index;
    UnorderedMap<String, usize> named_import_index;
    auto add_named_import = [&](const String& raw_sym, StringView lib_name, bool is_weak) -> usize {
        auto [it, fresh] = named_import_index.try_emplace(raw_sym, imports.size());
        if (fresh) imports.push_back({raw_sym, lib_ordinal(lib_name), is_weak});
        else if (!is_weak) imports[it->second].weak = false;
        return it->second;
    };

    for (const Reloc& r : img.relocs) {
        if (r.kind != RelocKind::A64Call26) live(r.is_string, r.index);
        else if (m.native_obj_funcs.contains(r.func)) continue;
        else if (auto it = m.host_imports.find(r.func); r.func->text_pos < 0
                 && (it != m.host_imports.end() || target_host_function(r.func->name))
                 && import_index.try_emplace(r.func, 0).second) {
            bool is_weak = m.weak_host_imports.contains(r.func);
            String raw_sym = it == m.host_imports.end()
                ? "_" + r.func->name.substr(target_host_prefixes[0].prefix.size())
                : "_" + it->second.second;
            if (it == m.host_imports.end() && raw_sym == "_realpath") raw_sym += "$DARWIN_EXTSN";
            StringView lib = it == m.host_imports.end() ? libraries[0] : StringView(it->second.first);
            import_index[r.func] = add_named_import(raw_sym, lib, is_weak);
        }
    }

    // Scan native Mach-O .o BRANCH26 relocations to dylib imports before finalizing n_func_imports so they get stubs.
    Vec<String> local_got_syms;
    UnorderedMap<String, usize> local_got_index;
    auto ensure_local_got = [&](const String& key) -> usize {
        auto [it, fresh] = local_got_index.try_emplace(key, local_got_syms.size());
        if (fresh) local_got_syms.push_back(key);
        return it->second;
    };

    Ftl::Macos::NativeObjSet* nobjs = m.native_objs.get();
    if (nobjs && !nobjs->empty()) {
        for (usize oi = 0; oi < nobjs->objects.size(); ++oi) {
            const auto& obj = *nobjs->objects[oi];
            for (const auto& sec : obj.sections) {
                if (sec.kind == Ftl::Macos::ObjSecKind::Skip) continue;
                for (const auto& rel : sec.relocs) {
                    if (!rel.is_extern || rel.sym_or_sect >= obj.symbols.size()) continue;
                    const auto& sym = obj.symbols[rel.sym_or_sect];
                    if (rel.type == 2 || rel.type == 3) { // ARM64_RELOC_BRANCH26 / PAGE21
                        if (sym.is_undef() && !nobjs->defined.contains(sym.name)
                            && !m.ftlc_exports_for_obj.contains(sym.name)) {
                            if (auto dit = m.obj_dylib_imports.find(sym.name); dit != m.obj_dylib_imports.end()) {
                                bool wk = sym.is_weak_ref() || m.obj_weak_imports.contains(sym.name);
                                add_named_import("_" + dit->second.second, dit->second.first, wk);
                            }
                        }
                    }
                }
            }
        }
    }

    while (!work.empty())
        for (const auto& r : m.globals[take_back(work)].relocs)
            if (r.global_index >= 0 || r.string_index >= 0)
                live(r.global_index < 0, r.global_index < 0 ? r.string_index : r.global_index);

    usize n_func_imports = imports.size();

    // Remaining GOT-only dylib imports (FTLC extern data variables + native .o GOT_LOAD / POINTER_TO_GOT relocs).
    UnorderedMap<usize, usize> var_import_slot;
    for (usize i = 0; i < m.globals.size(); ++i) {
        if (!glob_live[i]) continue;
        auto it = m.host_var_imports.find(i32(i));
        if (it == m.host_var_imports.end()) continue;
        bool wk = m.weak_var_imports.contains(i32(i));
        var_import_slot[i] = add_named_import("_" + it->second.second, it->second.first, wk);
    }

    if (nobjs && !nobjs->empty()) {
        for (usize oi = 0; oi < nobjs->objects.size(); ++oi) {
            const auto& obj = *nobjs->objects[oi];
            for (const auto& sec : obj.sections) {
                if (sec.kind == Ftl::Macos::ObjSecKind::Skip) continue;
                for (const auto& rel : sec.relocs) {
                    if (rel.type != 5 && rel.type != 6 && rel.type != 7) continue;
                    if (rel.is_extern && rel.sym_or_sect < obj.symbols.size()) {
                        const auto& sym = obj.symbols[rel.sym_or_sect];
                        if (sym.is_undef() && !nobjs->defined.contains(sym.name)
                            && !m.ftlc_exports_for_obj.contains(sym.name)
                            && !m.ftlc_vars_for_obj.contains(sym.name)) {
                            if (auto dit = m.obj_dylib_imports.find(sym.name); dit != m.obj_dylib_imports.end()) {
                                bool wk = sym.is_weak_ref() || m.obj_weak_imports.contains(sym.name);
                                add_named_import("_" + dit->second.second, dit->second.first, wk);
                                continue;
                            }
                        }
                        String key = sym.is_ext()
                            ? "E:" + sym.name
                            : "L:" + std::to_string(oi) + ":" + std::to_string(rel.sym_or_sect);
                        ensure_local_got(key);
                    } else if (!rel.is_extern) {
                        String key = "S:" + std::to_string(oi) + ":" + std::to_string(rel.sym_or_sect);
                        ensure_local_got(key);
                    }
                }
            }
        }
    }

    enum : u8 { Text, Const, Data };
    Vec<u8> place(m.globals.size(), Data);
    auto constant = [&](usize i) { place[i] = m.globals[i].relocs.empty() ? Text : Const; };
    for (usize i = 0; i < m.globals.size(); ++i)
        if (m.globals[i].readonly && !m.globals[i].zero && !m.globals[i].tls) constant(i);
    for (i32 g : m.const_pool) constant(usize(g));
    for (const auto& r : m.host_cb_relocs) {
        usize gi = usize(r.global);
        if (m.globals[gi].readonly || m.globals[gi].name.starts_with("__ftl_cb.")) place[gi] = Const;
    }

    // Place native .o __TEXT,__text sections right after FTLC's generated code.
    usize total_text_size = img.code_size;
    u32 max_text_align = img.code_align;
    if (nobjs && !nobjs->empty()) {
        for (auto& obj : nobjs->objects) {
            for (auto& sec : obj->sections) {
                if (sec.kind != Ftl::Macos::ObjSecKind::Text) continue;
                u32 al = std::max<u32>(4, 1u << sec.align_log2);
                max_text_align = std::max(max_text_align, al);
                total_text_size = (total_text_size + al - 1) & ~usize(al - 1);
                sec.final_addr = text_addr + total_text_size;
                total_text_size += usize(sec.size);
            }
        }
    }

    Vec<u64> str_addr(m.strings.size(), 0), glob_addr(m.globals.size(), 0);
    auto put_globals = [&](Bytes& to, u8 where) {
        for (usize i = 0; i < m.globals.size(); ++i) {
            const auto& g = m.globals[i];
            if (g.zero || g.tls || !glob_live[i] || i32(i) == img.tcb || place[i] != where
                || var_import_slot.contains(i) || m.native_obj_vars.contains(i32(i)))
                continue;
            to.align(g.align);
            glob_addr[i] = to.put(g.data.data(), g.data.size());
        }
    };

    u64 post_addr = (text_addr + total_text_size + 15) & ~u64{15};
    usize nobj_branch_cap = 0;
    if (nobjs && !nobjs->empty() && img.code_size + native_text_est >= kBranchLimit) {
        for (const auto& obj : nobjs->objects)
            for (const auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Text)
                    for (const auto& rel : sec.relocs)
                        if (rel.type == 2) ++nobj_branch_cap;
    }
    Vec<u64> nobj_post_veneers;
    UnorderedMap<u64, u64> nobj_post_veneer_map;
    u64 nobj_post_addr = post_addr + post_veneer_fns.size() * 12;
    usize post_size = (post_veneer_fns.size() + nobj_branch_cap) * 12;
    u64 stubs = (post_addr + post_size + 15) & ~u64{15};
    Bytes ro{stubs + n_func_imports * stub_size};
    UnorderedMap<StringView, u64> pooled;
    for (usize i = 0; i < m.strings.size(); ++i) {
        if (!str_live[i]) continue;
        auto [it, fresh] = pooled.emplace(StringView(m.strings[i]), ro.end());
        str_addr[i] = it->second;
        if (fresh) ro.put(m.strings[i].c_str(), m.strings[i].size() + 1);
    }
    put_globals(ro, Text);
    if (nobjs && !nobjs->empty()) {
        for (auto& obj : nobjs->objects)
            for (auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Const) {
                    ro.align(1ull << sec.align_log2);
                    sec.final_addr = ro.put(sec.bytes.data(), sec.bytes.size());
                }
    }

    Bytes con{round_page(ro.end())};
    u64 got = con.addr;
    con.data.resize(imports.size() * 8, 0);
    for (auto [gi, slot_idx] : var_import_slot) glob_addr[gi] = got + 8 * slot_idx;

    u64 local_got_base = con.end();
    con.data.resize(con.data.size() + local_got_syms.size() * 8, 0);

    UnorderedMap<usize, u64> native_var_slot_addr;
    for (const auto& [gi, _] : m.native_obj_vars) {
        if (!glob_live[usize(gi)]) continue;
        con.align(8);
        u64 z = 0;
        u64 slot = con.put(&z, 8);
        glob_addr[usize(gi)] = slot;
        native_var_slot_addr[usize(gi)] = slot;
    }

    put_globals(con, Const);
    if (nobjs && !nobjs->empty()) {
        for (auto& obj : nobjs->objects)
            for (auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::DataConst) {
                    con.align(1ull << sec.align_log2);
                    sec.final_addr = con.put(sec.bytes.data(), sec.bytes.size());
                }
    }

    // Optional __mod_init_func section inside __DATA_CONST (for -dynamiclib entry + Clang .o constructors).
    bool has_obj_mod_init = false;
    if (nobjs)
        for (const auto& obj : nobjs->objects)
            for (const auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::ModInit && sec.size > 0) has_obj_mod_init = true;
    u64 mod_init_addr = 0, mod_init_size = 0;
    if (m.shared_lib || has_obj_mod_init) {
        con.align(8);
        mod_init_addr = con.end();
        if (m.shared_lib) {
            u64 z = 0;
            con.put(&z, 8);
        }
        if (nobjs)
            for (auto& obj : nobjs->objects)
                for (auto& sec : obj->sections)
                    if (sec.kind == Ftl::Macos::ObjSecKind::ModInit) {
                        con.align(8);
                        sec.final_addr = con.put(sec.bytes.data(), sec.bytes.size());
                    }
        mod_init_size = con.end() - mod_init_addr;
    }
    bool defer_obj_inits = false;
    if (!m.shared_lib && mod_init_size > 0)
        for (usize i = 0; i < m.globals.size(); ++i)
            if (glob_live[i] && m.globals[i].name == "__ftl_obj_inits_bounds" && m.globals[i].size == 16)
                defer_obj_inits = true;
    u64 con_const_size = (mod_init_size && !defer_obj_inits) ? (mod_init_addr - con.addr) : con.data.size();

    Bytes data{round_page(con.end())};
    put_globals(data, Data);
    if (nobjs && !nobjs->empty()) {
        for (auto& obj : nobjs->objects)
            for (auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Data) {
                    data.align(1ull << sec.align_log2);
                    sec.final_addr = data.put(sec.bytes.data(), sec.bytes.size());
                }
    }

    u32 tls_align = 64;
    for (usize i = 0; i < m.globals.size(); ++i)
        if (m.globals[i].tls && glob_live[i]) {
            if (m.globals[i].align > 4096)
                fatal(
                    "thread-local '%s' is aligned to %u bytes: ftlc supports at most 4096", m.globals[i].name.c_str(),
                    m.globals[i].align
                );
            tls_align = max(tls_align, m.globals[i].align);
        }
    data.align(tls_align);
    u64 tls_start = data.end(), tls_init_start = 0;
    for (bool zero : {true, false})
        for (usize i = 0; i < m.globals.size(); ++i) {
            const auto& g = m.globals[i];
            if (!g.tls || !glob_live[i] || g.zero != zero) continue;
            data.align(g.align);
            glob_addr[i] = data.end();
            if (!zero && !tls_init_start) tls_init_start = glob_addr[i];
            if (zero) data.data.resize(data.data.size() + g.size, 0);
            else data.put(g.data.data(), g.data.size());
        }
    data.align(tls_align);
    u64 tcb = data.end(), tls_size = tcb - tls_start, tls_init = tls_init_start ? tcb - tls_init_start : 0;
    glob_addr[img.tcb] = tcb;
    data.data.resize(data.data.size() + 64 + tls_init, 0);
    u64 tls_image = tcb + 64 - (tls_size - tls_init), bss = data.end();
    for (bool big : {false, true})
        for (usize i = 0; i < m.globals.size(); ++i) {
            const auto& g = m.globals[i];
            if (!g.zero || g.tls || !glob_live[i] || var_import_slot.contains(i) || m.native_obj_vars.contains(i32(i))
                || (g.size >= (1u << 20)) != big)
                continue;
            bss = (bss + g.align - 1) / g.align * g.align;
            glob_addr[i] = bss;
            bss += g.size;
        }
    UnorderedMap<String, u64> common_addrs;
    if (nobjs && !nobjs->empty()) {
        for (auto& obj : nobjs->objects) {
            for (auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Zero) {
                    u64 al = 1ull << sec.align_log2;
                    bss = (bss + al - 1) & ~(al - 1);
                    sec.final_addr = bss;
                    bss += sec.size;
                }
            for (auto& sym : obj->symbols) {
                if ((sym.type & 0xe0u) == 0 && sym.is_common() && !sym.name.empty()) {
                    auto def_it = nobjs->defined.find(sym.name);
                    if (def_it != nobjs->defined.end()) {
                        const auto& dsym = nobjs->objects[def_it->second.first]->symbols[def_it->second.second];
                        if (dsym.is_sect()) continue;
                    }
                    auto [cit, fresh] = common_addrs.try_emplace(sym.name, 0);
                    if (fresh) {
                        u64 al = std::min<u64>(16, std::bit_floor(std::max<u64>(1, sym.value)));
                        bss = (bss + al - 1) & ~(al - 1);
                        cit->second = bss;
                        bss += sym.value;
                    }
                    sym.common_addr = cit->second;
                }
            }
        }
    }

    auto resolve_obj_sym = [&](usize oi, const Ftl::Macos::ObjSymbol& sym, bool& is_dylib_imp,
                               usize& imp_idx) -> u64 {
        is_dylib_imp = false;
        imp_idx = 0;
        const auto& obj = *nobjs->objects[oi];
        if (sym.is_sect()) {
            if (sym.sect == 0 || sym.sect > obj.sections.size()) return 0;
            const auto& sec = obj.sections[sym.sect - 1];
            return sec.final_addr + (sym.value - sec.orig_addr);
        }
        if (sym.is_common()) {
            if (auto cit = common_addrs.find(sym.name); cit != common_addrs.end()) return cit->second;
        }
        if (!sym.name.empty()) {
            if (auto dit = nobjs->defined.find(sym.name); dit != nobjs->defined.end()) {
                const auto& dobj = *nobjs->objects[dit->second.first];
                const auto& dsym = dobj.symbols[dit->second.second];
                if (dsym.is_sect() && dsym.sect > 0 && dsym.sect <= dobj.sections.size()) {
                    const auto& dsec = dobj.sections[dsym.sect - 1];
                    return dsec.final_addr + (dsym.value - dsec.orig_addr);
                }
                if (dsym.is_common()) return common_addrs[sym.name];
            }
            if (auto fit = m.ftlc_exports_for_obj.find(sym.name); fit != m.ftlc_exports_for_obj.end())
                if (fit->second->text_pos >= 0) return text_addr + u64(fit->second->text_pos);
            if (auto vit = m.ftlc_vars_for_obj.find(sym.name); vit != m.ftlc_vars_for_obj.end())
                return glob_addr[usize(vit->second)];
            if (auto nit = named_import_index.find(sym.name); nit != named_import_index.end()) {
                is_dylib_imp = true;
                imp_idx = nit->second;
                return got + 8 * imp_idx;
            }
            if (auto oit = m.obj_dylib_imports.find(sym.name); oit != m.obj_dylib_imports.end()) {
                // Only referenced by a data UNSIGNED relocation (not BRANCH26/GOT); handled via ExtraBind.
                is_dylib_imp = true;
                return 0;
            }
            if (sym.is_weak_ref() || m.obj_weak_imports.contains(sym.name)) return 0;
        }
        fatal("undefined symbol '%s' referenced from '%s'", sym.name.c_str(), obj.origin.c_str());
    };

    auto resolve_named_obj_sym = [&](const String& raw_name) -> u64 {
        if (!nobjs) fatal("internal: missing native object set for '%s'", raw_name.c_str());
        auto dit = nobjs->defined.find(raw_name);
        if (dit == nobjs->defined.end()) fatal("internal: missing native symbol '%s'", raw_name.c_str());
        bool dummy_imp = false;
        usize dummy_idx = 0;
        return resolve_obj_sym(dit->second.first, nobjs->objects[dit->second.first]->symbols[dit->second.second],
                               dummy_imp, dummy_idx);
    };

    Vec<u64> pointers;
    Vec<ExtraBind> extra_binds;
    auto pointer = [&](u64 at, u64 v) { (at < data.addr ? con : data).set(at, v), pointers.push_back(at); };
    pointer(tcb, tcb);
    if (m.shared_lib && mod_init_addr) pointer(mod_init_addr, text_addr);
    for (auto [gi, slot_addr] : native_var_slot_addr)
        pointer(slot_addr, resolve_named_obj_sym(m.native_obj_vars.at(i32(gi))));

    // Populate local GOT slots for native .o GOT accesses to non-dylib targets.
    if (nobjs && !local_got_syms.empty()) {
        for (usize li = 0; li < local_got_syms.size(); ++li) {
            const String& key = local_got_syms[li];
            u64 slot = local_got_base + 8 * li, target = 0;
            if (key.starts_with("E:")) {
                String nm = key.substr(2);
                if (nobjs->defined.contains(nm)) target = resolve_named_obj_sym(nm);
                else if (auto fit = m.ftlc_exports_for_obj.find(nm); fit != m.ftlc_exports_for_obj.end())
                    target = text_addr + u64(fit->second->text_pos);
                else if (auto vit = m.ftlc_vars_for_obj.find(nm); vit != m.ftlc_vars_for_obj.end())
                    target = glob_addr[usize(vit->second)];
            } else if (key.starts_with("L:")) {
                usize c = key.find(':', 2);
                usize oi = std::strtoull(key.substr(2, c - 2).c_str(), nullptr, 10);
                usize si = std::strtoull(key.substr(c + 1).c_str(), nullptr, 10);
                bool d1 = false;
                usize d2 = 0;
                target = resolve_obj_sym(oi, nobjs->objects[oi]->symbols[si], d1, d2);
            } else if (key.starts_with("S:")) {
                usize c = key.find(':', 2);
                usize oi = std::strtoull(key.substr(2, c - 2).c_str(), nullptr, 10);
                usize s1 = std::strtoull(key.substr(c + 1).c_str(), nullptr, 10);
                if (s1 > 0 && s1 <= nobjs->objects[oi]->sections.size())
                    target = nobjs->objects[oi]->sections[s1 - 1].final_addr;
            }
            if (target != 0) pointer(slot, target);
        }
    }

    for (usize i = 0; i < m.globals.size(); ++i) {
        const auto& g = m.globals[i];
        if (g.zero || !glob_live[i] || var_import_slot.contains(i) || m.native_obj_vars.contains(i32(i))) continue;
        for (const auto& r : g.relocs) {
            u64 v = (r.global_index >= 0 ? glob_addr[r.global_index]
                                         : str_addr[r.string_index]) + u64(r.addend);
            pointer(glob_addr[i] + r.offset, v);
            if (g.tls) pointer(glob_addr[i] + r.offset + 64 + tls_init, v);
        }
        if (g.name == "__ftl_tls_info" && g.size == 40) {
            pointer(glob_addr[i], tls_image), pointer(glob_addr[i] + 16, tcb);
            data.set(glob_addr[i] + 8, tls_size), data.set(glob_addr[i] + 24, tls_align),
                data.set(glob_addr[i] + 32, tls_init);
        }
        if (defer_obj_inits && g.name == "__ftl_obj_inits_bounds" && g.size == 16) {
            pointer(glob_addr[i], mod_init_addr);
            pointer(glob_addr[i] + 8, mod_init_addr + mod_init_size);
        }
    }
    if (tls_init)
        std::memcpy(
            data.data.data() + (tcb + 64 - data.addr), data.data.data() + (tls_init_start - data.addr), tls_init
        );
    for (const auto& r : m.host_cb_relocs)
        if (glob_live[usize(r.global)] && r.wrapper->text_pos >= 0)
            pointer(glob_addr[usize(r.global)] + r.offset, text_addr + u64(r.wrapper->text_pos));

    auto patch = [](u8* at, u32 bits) {
        u32 w;
        std::memcpy(&w, at, 4);
        w |= bits;
        std::memcpy(at, &w, 4);
    };
    auto adrp = [&](u8* at, u64 pc, u64 addr) {
        i64 pages = i64(addr >> 12) - i64(pc >> 12);
        if (pages >= i64{1} << 20 || pages < -(i64{1} << 20))
            fatal("static data too large: an object lies more than 4 GiB from the code");
        patch(at, u32(pages & 3) << 29 | (u32(pages >> 2) & 0x7FFFF) << 5);
    };

    // Apply ARM64 relocations inside native Mach-O .o sections.
    if (nobjs && !nobjs->empty()) {
        for (usize oi = 0; oi < nobjs->objects.size(); ++oi) {
            auto& obj = *nobjs->objects[oi];
            for (auto& sec : obj.sections) {
                if (sec.kind == Ftl::Macos::ObjSecKind::Skip || sec.kind == Ftl::Macos::ObjSecKind::Zero
                    || sec.relocs.empty())
                    continue;
                u8* sec_buf = nullptr;
                if (sec.kind == Ftl::Macos::ObjSecKind::Text) sec_buf = sec.bytes.data();
                else if (sec.kind == Ftl::Macos::ObjSecKind::Const)
                    sec_buf = ro.data.data() + (sec.final_addr - ro.addr);
                else if (sec.kind == Ftl::Macos::ObjSecKind::DataConst || sec.kind == Ftl::Macos::ObjSecKind::ModInit)
                    sec_buf = con.data.data() + (sec.final_addr - con.addr);
                else sec_buf = data.data.data() + (sec.final_addr - data.addr);

                i64 pending_addend = 0;
                bool has_sub = false;
                u64 sub_addr = 0;
                for (const auto& rel : sec.relocs) {
                    if (rel.type == 10) { // ARM64_RELOC_ADDEND
                        i32 s24 = i32(rel.sym_or_sect & 0xffffffu);
                        if (s24 & 0x800000) s24 |= ~0xffffff;
                        pending_addend = s24;
                        continue;
                    }
                    bool is_imp = false;
                    usize imp_i = 0;
                    u64 target = 0, orig_base = 0;
                    if (rel.is_extern) {
                        if (rel.sym_or_sect < obj.symbols.size())
                            target = resolve_obj_sym(oi, obj.symbols[rel.sym_or_sect], is_imp, imp_i);
                    } else if (rel.sym_or_sect > 0 && rel.sym_or_sect <= obj.sections.size()) {
                        const auto& tsec = obj.sections[rel.sym_or_sect - 1];
                        target = tsec.final_addr;
                        orig_base = tsec.orig_addr;
                    }
                    if (rel.type == 1) { // ARM64_RELOC_SUBTRACTOR
                        sub_addr = target;
                        has_sub = true;
                        continue;
                    }
                    if (rel.addr >= sec.size) {
                        pending_addend = 0;
                        has_sub = false;
                        continue;
                    }
                    u8* at = sec_buf + rel.addr;
                    u64 pc = sec.final_addr + rel.addr;
                    auto got_slot_for = [&]() -> u64 {
                        if (is_imp) return got + 8 * imp_i;
                        String key;
                        if (rel.is_extern) {
                            const auto& sym = obj.symbols[rel.sym_or_sect];
                            key = sym.is_ext() ? "E:" + sym.name
                                               : "L:" + std::to_string(oi) + ":" + std::to_string(rel.sym_or_sect);
                        } else {
                            key = "S:" + std::to_string(oi) + ":" + std::to_string(rel.sym_or_sect);
                        }
                        return local_got_base + 8 * local_got_index.at(key);
                    };
                    switch (rel.type) {
                        case 0: { // ARM64_RELOC_UNSIGNED
                            if (rel.length == 3) {
                                i64 inl = 0;
                                std::memcpy(&inl, at, 8);
                                if (is_imp && !has_sub) {
                                    const auto& sym = obj.symbols[rel.sym_or_sect];
                                    const auto& di = m.obj_dylib_imports.at(sym.name);
                                    bool wk = sym.is_weak_ref() || m.obj_weak_imports.contains(sym.name);
                                    extra_binds.push_back(
                                        {pc, "_" + di.second, lib_ordinal(di.first), inl + pending_addend, wk}
                                    );
                                    u64 z = 0;
                                    std::memcpy(at, &z, 8);
                                } else {
                                    u64 v = u64(i64(target - orig_base) + inl + pending_addend)
                                        - (has_sub ? sub_addr : 0);
                                    std::memcpy(at, &v, 8);
                                    if (!has_sub && v != 0 && pc >= con.addr) pointers.push_back(pc);
                                }
                            } else if (rel.length == 2) {
                                i32 inl = 0;
                                std::memcpy(&inl, at, 4);
                                u32 v = u32(i64(target - orig_base) + inl + pending_addend - (has_sub ? i64(sub_addr) : 0));
                                std::memcpy(at, &v, 4);
                            }
                            break;
                        }
                        case 2: { // ARM64_RELOC_BRANCH26
                            u64 dest = is_imp ? (stubs + imp_i * stub_size) : u64(i64(target) + pending_addend);
                            u32 w = 0;
                            std::memcpy(&w, at, 4);
                            i64 off = i64(dest - pc);
                            if (off >= (i64{1} << 27) || off < -(i64{1} << 27)) {
                                if (nobj_branch_cap > 0) {
                                    auto [vit, fresh] = nobj_post_veneer_map.try_emplace(dest, 0);
                                    if (fresh) {
                                        vit->second = nobj_post_addr + nobj_post_veneers.size() * 12;
                                        nobj_post_veneers.push_back(dest);
                                    }
                                    off = i64(vit->second - pc);
                                }
                            }
                            if (off >= (i64{1} << 27) || off < -(i64{1} << 27)) fatal("text too large for a64 branches");
                            w = (w & 0xFC000000u) | (u32(off >> 2) & 0x03FFFFFFu);
                            std::memcpy(at, &w, 4);
                            break;
                        }
                        case 3: { // ARM64_RELOC_PAGE21
                            u64 base_t = is_imp ? (stubs + imp_i * stub_size) : (target - orig_base);
                            u64 dest = u64(i64(base_t) + pending_addend);
                            u32 w = 0;
                            std::memcpy(&w, at, 4);
                            w &= ~0x60FFFFE0u;
                            std::memcpy(at, &w, 4);
                            adrp(at, pc, dest);
                            break;
                        }
                        case 4: { // ARM64_RELOC_PAGEOFF12
                            u64 base_t = is_imp ? (stubs + imp_i * stub_size) : (target - orig_base);
                            u64 dest = u64(i64(base_t) + pending_addend);
                            u32 w = 0;
                            std::memcpy(&w, at, 4);
                            u32 scale = ((w & 0x3B000000u) == 0x39000000u) ? a64_lo12_scale(w) : 0;
                            w &= ~(0xFFFu << 10);
                            w |= u32((dest & 0xFFFu) >> scale) << 10;
                            std::memcpy(at, &w, 4);
                            break;
                        }
                        case 5: { // ARM64_RELOC_GOT_LOAD_PAGE21
                            u64 slot = got_slot_for();
                            u32 w = 0;
                            std::memcpy(&w, at, 4);
                            w &= ~0x60FFFFE0u;
                            std::memcpy(at, &w, 4);
                            adrp(at, pc, slot);
                            break;
                        }
                        case 6: { // ARM64_RELOC_GOT_LOAD_PAGEOFF12
                            u64 slot = got_slot_for();
                            u32 w = 0;
                            std::memcpy(&w, at, 4);
                            w &= ~(0xFFFu << 10);
                            w |= u32((slot & 0xFFFu) >> 3) << 10;
                            std::memcpy(at, &w, 4);
                            break;
                        }
                        case 7: { // ARM64_RELOC_POINTER_TO_GOT
                            u64 slot = got_slot_for();
                            if (rel.pcrel && rel.length == 2) {
                                u32 v = u32(i64(slot) - i64(pc));
                                std::memcpy(at, &v, 4);
                            } else if (!rel.pcrel && rel.length == 3) {
                                std::memcpy(at, &slot, 8);
                                if (pc >= con.addr) pointers.push_back(pc);
                            }
                            break;
                        }
                        default: break;
                    }
                    pending_addend = 0;
                    has_sub = false;
                }
            }
        }
    }

    sort(pointers);
    pointers.erase(std::unique(pointers.begin(), pointers.end()), pointers.end());

    auto resolve_fn_target = [&](const IR::Function* fn) -> u64 {
        if (auto nit = m.native_obj_funcs.find(fn); nit != m.native_obj_funcs.end())
            return resolve_named_obj_sym(nit->second);
        if (auto it = import_index.find(fn); it != import_index.end())
            return stubs + it->second * stub_size;
        if (fn->text_pos >= 0) return text_addr + u64(fn->text_pos);
        return 0;
    };

    for (const Reloc& r : img.relocs) {
        u8* at = img.code + r.at;
        u64 pc = text_addr + r.at;
        u64 addr = r.kind == RelocKind::A64Call26
            ? 0
            : (r.is_string ? str_addr : glob_addr)[r.index] + u64(r.addend);
        switch (r.kind) {
            case RelocKind::A64Call26: {
                if (r.func->undefined && !m.native_obj_funcs.contains(r.func) && !import_index.contains(r.func)) break;
                addr = resolve_fn_target(r.func);
                if (!addr) fatal("internal: call to unemitted function '{}'", r.func->name);
                i64 off = i64(addr - pc);
                if (off >= (i64{1} << 27) || off < -(i64{1} << 27)) {
                    if (r.at < kLowSplit) {
                        auto vit = pre_veneer_idx.find(r.func);
                        if (vit != pre_veneer_idx.end()) off = i64(pre_addr + vit->second * 12 - pc);
                    } else {
                        auto vit = post_veneer_idx.find(r.func);
                        if (vit != post_veneer_idx.end()) off = i64(post_addr + vit->second * 12 - pc);
                    }
                }
                if (off >= (i64{1} << 27) || off < -(i64{1} << 27))
                    fatal("text too large for a64 branches (code=%llu pre=%llu post=%llu at=%llu off=%lld)",
                          (unsigned long long)img.code_size, (unsigned long long)pre_size,
                          (unsigned long long)post_size, (unsigned long long)r.at, (long long)off);
                patch(at, u32(off >> 2) & 0x3FFFFFF);
                break;
            }
            case RelocKind::A64MovTpOff32: {
                u32 v = u32(addr - tcb);
                patch(at, (v & 0xFFFF) << 5), patch(at + 4, (v >> 16) << 5);
                break;
            }
            case RelocKind::A64AdrPage21: adrp(at, pc, addr); break;
            case RelocKind::A64Lo12: {
                u32 w;
                std::memcpy(&w, at, 4);
                u32 scale = a64_lo12_scale(w);
                if (addr & ((1u << scale) - 1)) fatal("internal: a misaligned low-12 relocation");
                patch(at, u32((addr & 0xFFF) >> scale) << 10);
                break;
            }
            default: fatal("internal: relocation %d in a Mach-O image", int(r.kind));
        }
    }

    Vec<Segment> segs;
    auto off_of = [&](u64 addr) { return addr - base_addr; };
    if (!m.shared_lib) segs.push_back({.name = "__PAGEZERO", .vm_size = exe_image_base});
    segs.push_back(
        {.name = "__TEXT",
         .addr = base_addr,
         .vm_size = con.addr - base_addr,
         .size = con.addr - base_addr,
         .prot = 5}
    );
    usize text_sec_size = (post_size ? (off_of(post_addr) + post_size - pre_off) : (text_off - pre_off + total_text_size));
    segs.back().sections = {
        {"__text", pre_addr, text_sec_size, pre_off, u32(std::countr_zero(max_text_align)), 0x80000400},
        {"__stubs", stubs, ro.addr - stubs, off_of(stubs), 2, 0x80000400},
        {"__const", ro.addr, ro.data.size(), off_of(ro.addr)}
    };
    usize data_const_seg_idx = segs.size();
    segs.push_back(
        {"__DATA_CONST", con.addr, data.addr - con.addr, off_of(con.addr), data.addr - con.addr, 3, 0x10, {}}
    );
    segs.back().sections = {{"__const", con.addr, con_const_size, off_of(con.addr), 3}};
    if (mod_init_size > 0 && !defer_obj_inits)
        segs.back().sections.push_back(
            {"__mod_init_func", mod_init_addr, mod_init_size, off_of(mod_init_addr), 3, 0x9}
        );
    segs.push_back(
        {"__DATA",
         data.addr,
         round_page(bss) - data.addr,
         off_of(data.addr),
         round_page(data.end()) - data.addr,
         3,
         0,
         {}}
    );
    segs.back().sections = {
        {"__data", data.addr, data.data.size(), off_of(data.addr), 3}, {"__bss", data.end(), bss - data.end(), 0, 0, 1}
    };
    u64 vm_end = round_page(bss);
    String file;
    file.reserve(segs.back().off + segs.back().size + (1 << 16));
    file.append(pre_off, '\0');
    auto emit_veneer = [&](u64 vaddr, u64 target) {
        u32 w[3] = {0x90000010, 0x91000210 | u32(target & 0xFFF) << 10, 0xD61F0200};
        adrp(reinterpret_cast<u8*>(w), vaddr, target);
        file.append(reinterpret_cast<const char*>(w), sizeof w);
    };
    for (usize k = 0; k < pre_veneer_fns.size(); ++k)
        emit_veneer(pre_addr + k * 12, resolve_fn_target(pre_veneer_fns[k]));
    auto put_at = [&](u64 off, const void* p, usize n) {
        if (off > file.size()) file.append(off - file.size(), '\0');
        if (n > 0) file.append(static_cast<const char*>(p), n);
    };
    put_at(text_off, img.code, img.code_size);
    if (nobjs && !nobjs->empty()) {
        for (const auto& obj : nobjs->objects)
            for (const auto& sec : obj->sections)
                if (sec.kind == Ftl::Macos::ObjSecKind::Text && !sec.bytes.empty())
                    put_at(off_of(sec.final_addr), sec.bytes.data(), sec.bytes.size());
    }
    if (!post_veneer_fns.empty() || !nobj_post_veneers.empty()) {
        if (off_of(post_addr) > file.size()) file.append(off_of(post_addr) - file.size(), '\0');
        for (usize k = 0; k < post_veneer_fns.size(); ++k)
            emit_veneer(post_addr + k * 12, resolve_fn_target(post_veneer_fns[k]));
        for (usize k = 0; k < nobj_post_veneers.size(); ++k)
            emit_veneer(nobj_post_addr + k * 12, nobj_post_veneers[k]);
    }
    file.append(off_of(stubs) - file.size(), '\0');
    for (usize k = 0; k < n_func_imports; ++k) {
        u64 slot = got + 8 * k;
        u32 w[3] = {0x90000010, 0xF9400210 | u32((slot & 0xFFF) >> 3) << 10, 0xD61F0200};
        adrp(reinterpret_cast<u8*>(w), stubs + k * stub_size, slot);
        file.append(reinterpret_cast<const char*>(w), sizeof w);
    }
    put_at(off_of(ro.addr), ro.data.data(), ro.data.size());
    put_at(off_of(con.addr), con.data.data(), con.data.size());
    put_at(off_of(data.addr), data.data.data(), data.data.size());
    file.append(segs.back().off + segs.back().size - file.size(), '\0');

    u8 sec_in_text = 1, sec_in_text_const = 3, sec_in_data_const = 4,
       sec_in_data = u8(4 + (mod_init_size > 0 ? 1 : 0) + 1), sec_in_bss = u8(sec_in_data + 1);

    String symbols, strings(1, '\0');
    u32 n_local = 0, n_extdef = 0;
    auto symbol = [&](StringView name, u8 type, u8 section, u16 desc, u64 addr) {
        put_le(symbols, u32(strings.size())), put_le(symbols, type), put_le(symbols, section);
        put_le(symbols, desc), put_le(symbols, addr);
        strings += name, strings += '\0';
    };
    auto local = [&](StringView name, u8 section, u64 addr) {
        String shown = "_";
        append_shown_name(shown, name);
        symbol(shown, 0x0e, section, 0, addr), ++n_local;
    };
    if (img.debug || img.symbols || debug_env().syms)
        for (const Function* f : m.funcs)
            if (f->text_pos >= 0) local(f->name, sec_in_text, text_addr + u64(f->text_pos));
    if (img.debug || img.symbols)
        for (usize i = 0; i < m.globals.size(); ++i) {
            const Global& g = m.globals[i];
            if (!glob_live[i] || g.tls || var_import_slot.contains(i) || m.native_obj_vars.contains(i32(i))
                || g.name.empty() || g.name[0] == '.')
                continue;
            local(
                g.name,
                g.zero                  ? sec_in_bss
                    : place[i] == Text  ? sec_in_text_const
                    : place[i] == Const ? sec_in_data_const
                                        : sec_in_data,
                glob_addr[i]
            );
        }

    struct ExpSym {
        String name;
        u64 off;
        u8 sect;
        u64 vm_addr;
    };
    Vec<ExpSym> exp_syms;
    for (const auto& [f, name] : m.host_exports)
        if (f->text_pos >= 0)
            exp_syms.push_back({"_" + name, text_off + u64(f->text_pos), sec_in_text, text_addr + u64(f->text_pos)});
    for (const auto& [gi, name] : m.host_var_exports)
        if (gi >= 0 && usize(gi) < m.globals.size() && glob_live[usize(gi)]) {
            usize idx = usize(gi);
            u8 sc = m.globals[idx].zero ? sec_in_bss
                : place[idx] == Text    ? sec_in_text_const
                : place[idx] == Const   ? sec_in_data_const
                                        : sec_in_data;
            exp_syms.push_back({"_" + name, off_of(glob_addr[idx]), sc, glob_addr[idx]});
        }
    sort(exp_syms, [](const ExpSym& a, const ExpSym& b) { return a.name < b.name; });
    exp_syms.erase(
        std::unique(exp_syms.begin(), exp_syms.end(), [](const ExpSym& a, const ExpSym& b) { return a.name == b.name; }),
        exp_syms.end()
    );
    Vec<Pair<String, u64>> exported;
    exported.reserve(exp_syms.size());
    for (const ExpSym& es : exp_syms) {
        symbol(es.name, 0x0f, es.sect, 0, es.vm_addr);
        ++n_extdef;
        exported.push_back({es.name, es.off});
    }

    for (const Import& i : imports)
        symbol(i.symbol, 1, 0, u16(i.library << 8) | (i.weak ? 0x0040u : 0u), 0);

    String exports;
    if (!exported.empty()) put_export_node(exports, exported, 0);
    Vec<Pair<const char*, String>> parts;
    if (img.debug) parts = dwarf_sections(img, text_addr, m, glob_addr);
    Vec<String> names;
    for (const auto& part : parts) names.push_back("__" + String(part.first + 1));
    if (img.debug) {
        Segment dwarf{.name = "__DWARF", .addr = vm_end, .off = file.size(), .flags = 4};
        for (usize k = 0; k < parts.size(); ++k) {
            const String& bytes = parts[k].second;
            dwarf.sections.push_back(
                {StringView(names[k]), vm_end + file.size() - dwarf.off, bytes.size(), file.size(), 0, 0x02000000}
            );
            file += bytes;
        }
        dwarf.size = file.size() - dwarf.off;
        file.append(round_page(file.size()) - file.size(), '\0');
        segs.push_back(std::move(dwarf));
    }
    Segment link{.name = "__LINKEDIT", .addr = vm_end, .off = file.size(), .prot = 1};
    auto blob = [&](const String& s) {
        if (s.empty()) return 0u;
        file.append((8 - file.size() % 8) % 8, '\0');
        file += s;
        return u32(file.size() - s.size());
    };
    String rebase = rebase_opcodes(pointers, segs),
           bind = bind_opcodes(imports, data_const_seg_idx, 0, extra_binds, segs);
    u32 rebase_off = blob(rebase), bind_off = blob(bind), exports_off = blob(exports),
        sym_off = blob(symbols), str_off = blob(strings);
    file.append((16 - file.size() % 16) % 16, '\0');
    String ident(StringView(path).substr(StringView(path).rfind('/') + 1));
    usize sign_off = file.size(), sign_size = signature_size(sign_off, ident);
    link.size = sign_off + sign_size - link.off, link.vm_size = round_page(link.size);
    segs.push_back(std::move(link));

    String lc;
    u32 extra_cmds = 0;
    for (const Segment& s : segs) put_segment(lc, s);
    u32 n_imports = u32(imports.size());
    auto words = [&](InitList<u32> l) {
        for (u32 v : l) put_le(lc, v);
        ++extra_cmds;
    };
    words(
        {0x80000022, 48, rebase_off, u32((rebase.size() + 7) & ~7ull), bind_off, u32((bind.size() + 7) & ~7ull), 0, 0, 0,
         0, exports_off, u32((exports.size() + 7) & ~7ull)}
    );
    words({2, 24, sym_off, n_local + n_extdef + n_imports, str_off, u32(strings.size())});
    words({0xb, 80, 0, n_local, n_local, n_extdef, n_local + n_extdef, n_imports, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    if (m.shared_lib) {
        String iname = m.install_name.empty() ? String(path) : m.install_name;
        put_string_command(lc, 0xd, {1, 0x10000, 0x10000}, iname);
        ++extra_cmds;
    } else {
        put_string_command(lc, 0xe, {}, "/usr/lib/dyld");
        ++extra_cmds;
    }
    usize uuid = 32 + lc.size() + 8;
    words({0x1b, 24, 0, 0, 0, 0});
    words({0x32, 24, 1, min_macos, sdk_macos, 0});
    if (!m.shared_lib) words({0x80000028, 24, u32(text_off), 0, 0, 0});
    for (StringView l : libraries) {
        u32 cur_v = 0x10000, compat_v = 0x10000;
        if (auto vit = m.dylib_versions.find(String(l)); vit != m.dylib_versions.end())
            cur_v = vit->second.first, compat_v = vit->second.second;
        put_string_command(
            lc, 0xc, {2, cur_v, compat_v},
            l.contains('/') ? String(l) : "/System/Library/Frameworks/" + String(l) + ".framework/" + String(l)
        );
        ++extra_cmds;
    }
    for (const String& rp : m.rpaths) {
        put_string_command(lc, 0x8000001c, {}, rp);
        ++extra_cmds;
    }
    words({0x1d, 16, u32(sign_off), u32(sign_size)});
    u32 n_commands = u32(segs.size()) + extra_cmds;
    u32 filetype = m.shared_lib ? 6u : 2u;
    u32 mh_flags = m.shared_lib ? 0x00100085u : 0x00200085u;
    String head;
    for (u32 v : {0xfeedfacfu, 0x0100000cu, 0u, filetype, n_commands, u32(lc.size()), mh_flags, 0u})
        put_le(head, v);
    head += lc;
    if (head.size() > headers_size) fatal("internal: the Mach-O load commands take %zu bytes", head.size());
    file.replace(0, head.size(), head);

    Vec<Array<u8, 32>> hashes((sign_off + sign_page - 1) / sign_page);
    static constexpr char zeros[sign_page] = {};
    static const Array<u8, 32> zero_hash = sha256(StringView(zeros, sign_page));
    auto hash_page = [&](usize k) {
        StringView page = StringView(file).substr(k * sign_page, sign_page);
        hashes[k] = page == StringView(zeros, sign_page) ? zero_hash : sha256(page);
    };
    parallel_runs(hashes.size(), 32, hashes.size() * 12000, [&](usize, usize from, usize to) {
        for (usize k = from; k < to; ++k) hash_page(k);
    });
    auto id = sha256(StringView(reinterpret_cast<const char*>(hashes.data()), hashes.size() * 32));
    id[6] = u8((id[6] & 0x0F) | 0x40),
    id[8] = u8((id[8] & 0x3F) | 0x80);
    file.replace(uuid, 16, reinterpret_cast<const char*>(id.data()), 16);
    hash_page(0);
    String sign = signature(file, ident, con.addr - base_addr, hashes);
    sign.resize(sign_size, '\0');
    write_output_file(path, {file, sign}, true);
}

constexpr StringView object_magic = "FTLCUNIT";
String object_file(const String& payload) {
    String out;
    for (u32 v : {0xfeedfacfu, 0x0100000cu, 0u, 1u, 1u, 40u, 0u, 0u, 0x31u, 40u}) put_le(out, v);
    put_name16(out, "FTLC");
    put_le(out, u64{72}), put_le(out, u64(object_magic.size() + payload.size()));
    out += object_magic, out += payload;
    return out;
}
StringView object_unit_section(StringView o) {
    if (o.size() >= 72 && get_le<u32>(o, 0) == 0xfeedfacf && o.substr(40, 5) == StringView("FTLC\0", 5))
        o = o.substr(72, get_le<u64>(o, 64));
    return o.starts_with(object_magic) ? o.substr(object_magic.size()) : StringView();
}

} // namespace Ftl::Backend
