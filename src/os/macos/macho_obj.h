// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once

#include "support/containers.h"
#include <cstdlib>
#include <cstring>

namespace Ftl::Macos {

enum class ObjSecKind : u8 { Skip = 0, Text, Const, DataConst, Data, Zero, ModInit };

struct ObjReloc {
    u32 addr = 0;
    u32 sym_or_sect = 0;
    u8 pcrel = 0;
    u8 length = 0; // 2 = 4B, 3 = 8B
    u8 is_extern = 0;
    u8 type = 0; // ARM64_RELOC_* (0..10)
};

struct ObjSection {
    String seg_name;
    String sect_name;
    u64 orig_addr = 0;
    u64 size = 0;
    Vec<u8> bytes;
    Vec<ObjReloc> relocs;
    u64 final_addr = 0;
    u32 align_log2 = 0;
    ObjSecKind kind = ObjSecKind::Skip;
};

struct ObjSymbol {
    String name;
    u8 type = 0; // N_TYPE | N_EXT | N_PEXT
    u8 sect = 0; // 1-based section index when (type & 0x0e) == 0x0e
    u16 desc = 0;
    u64 value = 0;
    u64 common_addr = 0;
    [[nodiscard]] bool is_ext() const { return (type & 0x01u) != 0; }
    [[nodiscard]] bool is_sect() const { return (type & 0x0eu) == 0x0eu; }
    [[nodiscard]] bool is_common() const { return (type & 0x0eu) == 0x00u && is_ext() && value > 0; }
    [[nodiscard]] bool is_undef() const { return (type & 0x0eu) == 0x00u && value == 0; }
    [[nodiscard]] bool is_weak_ref() const { return (desc & 0x0040u) != 0; }
};

struct MachoObject {
    String origin;
    Vec<ObjSection> sections;
    Vec<ObjSymbol> symbols;

    static u32 rd_le32(const u8* p) {
        u32 v;
        std::memcpy(&v, p, 4);
        return v;
    }
    static u64 rd_le64(const u8* p) {
        u64 v;
        std::memcpy(&v, p, 8);
        return v;
    }
    static u32 rd_be32(const u8* p) { return std::byteswap(rd_le32(p)); }
    static u64 rd_be64(const u8* p) { return std::byteswap(rd_le64(p)); }

    // Extracts arm64 slice if data is a universal binary; otherwise returns data unchanged.
    static StringView extract_arm64_slice(StringView d) {
        if (d.size() < 8) return d;
        const u8* buf = reinterpret_cast<const u8*>(d.data());
        u32 magic = rd_le32(buf);
        if (magic != 0xbebafecau && magic != 0xbfbafecau) return d;
        bool fat64 = (magic == 0xbfbafecau);
        u32 nfat = rd_be32(buf + 4);
        usize stride = fat64 ? 32 : 20, best = 0;
        if (8 + stride * usize(nfat) > d.size()) return {};
        for (u32 i = 0; i < nfat; ++i) {
            usize at = 8 + usize(i) * stride;
            if (rd_be32(buf + at) != 0x0100000cu) continue;
            best = at;
            if ((rd_be32(buf + at + 4) & 0xffffffu) == 0) break;
        }
        if (!best) return {};
        usize off = fat64 ? usize(rd_be64(buf + best + 8)) : usize(rd_be32(buf + best + 8));
        usize sz = fat64 ? usize(rd_be64(buf + best + 16)) : usize(rd_be32(buf + best + 12));
        if (off > d.size() || sz > d.size() - off) return {};
        return d.substr(off, sz);
    }

    static bool is_macho_object_or_archive(StringView raw) {
        StringView d = extract_arm64_slice(raw);
        if (d.size() >= 32) {
            const u8* b = reinterpret_cast<const u8*>(d.data());
            if (rd_le32(b) == 0xfeedfacfu && rd_le32(b + 4) == 0x0100000cu && rd_le32(b + 12) == 1u) return true;
        }
        if (d.starts_with("!<arch>\n")) return true;
        return false;
    }

    bool parse(StringView raw, StringView what, String& err) {
        origin = String(what);
        StringView slice = extract_arm64_slice(raw);
        if (slice.size() < 32) {
            err = "'" + origin + "': truncated Mach-O object";
            return false;
        }
        const u8* base = reinterpret_cast<const u8*>(slice.data());
        usize slen = slice.size();
        if (rd_le32(base) != 0xfeedfacfu || rd_le32(base + 4) != 0x0100000cu || rd_le32(base + 12) != 1u) {
            err = "'" + origin + "': not an arm64 Mach-O relocatable object (.o)";
            return false;
        }
        u32 ncmds = rd_le32(base + 16), sizeofcmds = rd_le32(base + 20);
        if (32 + usize(sizeofcmds) > slen) {
            err = "'" + origin + "': invalid load commands";
            return false;
        }
        u32 symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
        usize pos = 32;
        for (u32 ci = 0; ci < ncmds && pos + 8 <= 32 + usize(sizeofcmds); ++ci) {
            u32 cmd = rd_le32(base + pos), cmdsize = rd_le32(base + pos + 4);
            if (cmdsize < 8 || pos + cmdsize > 32 + usize(sizeofcmds)) break;
            if (cmd == 0x19u && cmdsize >= 72) { // LC_SEGMENT_64
                u32 nsects = rd_le32(base + pos + 64);
                if (72 + usize(nsects) * 80 <= cmdsize) {
                    sections.reserve(sections.size() + nsects);
                    for (u32 si = 0; si < nsects; ++si) {
                        const u8* sh = base + pos + 72 + usize(si) * 80;
                        ObjSection sec;
                        sec.sect_name = String(reinterpret_cast<const char*>(sh),
                                               ::strnlen(reinterpret_cast<const char*>(sh), 16));
                        sec.seg_name = String(reinterpret_cast<const char*>(sh + 16),
                                              ::strnlen(reinterpret_cast<const char*>(sh + 16), 16));
                        sec.orig_addr = rd_le64(sh + 32);
                        sec.size = rd_le64(sh + 40);
                        u32 foff = rd_le32(sh + 48);
                        sec.align_log2 = std::min<u32>(rd_le32(sh + 52), 12);
                        u32 reloff = rd_le32(sh + 56), nreloc = rd_le32(sh + 60), flags = rd_le32(sh + 64);
                        u32 stype = flags & 0xffu;
                        bool is_debug = (flags & 0x02000000u) != 0 || sec.seg_name == "__DWARF"
                            || sec.seg_name == "__LD" || sec.sect_name == "__eh_frame"
                            || sec.sect_name == "__compact_unwind";
                        if (is_debug) {
                            sec.kind = ObjSecKind::Skip;
                        } else if (stype == 0x01u || stype == 0x0cu) { // S_ZEROFILL / S_GB_ZEROFILL
                            sec.kind = ObjSecKind::Zero;
                        } else if (stype == 0x09u) { // S_MOD_INIT_FUNC_POINTERS
                            sec.kind = ObjSecKind::ModInit;
                        } else if (flags & 0x80000400u) { // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
                            sec.kind = ObjSecKind::Text;
                        } else if (sec.seg_name == "__TEXT") {
                            sec.kind = ObjSecKind::Const;
                        } else if (sec.seg_name == "__DATA_CONST") {
                            sec.kind = ObjSecKind::DataConst;
                        } else {
                            sec.kind = ObjSecKind::Data;
                        }
                        if (sec.kind != ObjSecKind::Skip && sec.kind != ObjSecKind::Zero && sec.size > 0) {
                            if (usize(foff) + usize(sec.size) > slen) {
                                err = "'" + origin + "': section '" + sec.sect_name + "' out of bounds";
                                return false;
                            }
                            sec.bytes.assign(base + foff, base + foff + usize(sec.size));
                        }
                        if (sec.kind != ObjSecKind::Skip && nreloc > 0) {
                            if (usize(reloff) + usize(nreloc) * 8 > slen) {
                                err = "'" + origin + "': relocation table out of bounds";
                                return false;
                            }
                            sec.relocs.reserve(nreloc);
                            bool has_abs_ptr = false;
                            bool prev_sub = false;
                            for (u32 ri = 0; ri < nreloc; ++ri) {
                                const u8* rp = base + reloff + usize(ri) * 8;
                                u32 r_addr = rd_le32(rp), w2 = rd_le32(rp + 4);
                                ObjReloc r;
                                r.addr = r_addr;
                                r.sym_or_sect = w2 & 0xffffffu;
                                r.pcrel = u8((w2 >> 24) & 1);
                                r.length = u8((w2 >> 25) & 3);
                                r.is_extern = u8((w2 >> 27) & 1);
                                r.type = u8((w2 >> 28) & 0xf);
                                if (r.type == 0 && r.length == 3 && !r.pcrel && !prev_sub) has_abs_ptr = true;
                                prev_sub = (r.type == 1);
                                sec.relocs.push_back(r);
                            }
                            if (sec.kind == ObjSecKind::Const && has_abs_ptr) sec.kind = ObjSecKind::DataConst;
                        }
                        sections.push_back(std::move(sec));
                    }
                }
            } else if (cmd == 0x02u && cmdsize >= 24) { // LC_SYMTAB
                symoff = rd_le32(base + pos + 8);
                nsyms = rd_le32(base + pos + 12);
                stroff = rd_le32(base + pos + 16);
                strsize = rd_le32(base + pos + 20);
            }
            pos += cmdsize;
        }
        if (nsyms > 0) {
            if (usize(symoff) + usize(nsyms) * 16 > slen || usize(stroff) + usize(strsize) > slen) {
                err = "'" + origin + "': symbol table out of bounds";
                return false;
            }
            symbols.reserve(nsyms);
            for (u32 i = 0; i < nsyms; ++i) {
                const u8* ent = base + symoff + usize(i) * 16;
                u32 strx = rd_le32(ent);
                ObjSymbol sym;
                sym.type = ent[4];
                sym.sect = ent[5];
                sym.desc = u16(ent[6]) | (u16(ent[7]) << 8);
                sym.value = rd_le64(ent + 8);
                if (strx < strsize) {
                    const char* s = reinterpret_cast<const char*>(base + stroff + strx);
                    sym.name = String(s, ::strnlen(s, strsize - strx));
                }
                symbols.push_back(std::move(sym));
            }
        }
        return true;
    }
};

struct NativeObjSet {
    Vec<Unique<MachoObject>> objects;
    struct ArchiveMember {
        String label;
        String bytes;
        Unique<MachoObject> parsed;
        bool pulled = false;
    };
    Vec<ArchiveMember> archive_members;
    UnorderedMap<String, Pair<usize, usize>> defined; // raw Mach-O symbol ("_foo") -> (obj_idx, sym_idx)

    bool add_file(StringView path, StringView file_bytes, bool lazy_archive, String& err) {
        StringView d = MachoObject::extract_arm64_slice(file_bytes);
        if (d.empty()) {
            err = "'" + String(path) + "': no arm64 slice found";
            return false;
        }
        if (!d.starts_with("!<arch>\n")) {
            auto obj = std::make_unique<MachoObject>();
            if (!obj->parse(d, path, err)) return false;
            register_object(std::move(obj));
            return true;
        }
        StringView long_names;
        for (usize at = 8; at + 60 <= d.size();) {
            StringView name = d.substr(at, 16);
            usize size = std::strtoull(String(d.substr(at + 48, 10)).c_str(), nullptr, 10);
            StringView body = d.substr(at + 60, std::min(size, d.size() - at - 60));
            bool table = name.starts_with("/ ") || name.starts_with("// ") || name.starts_with("/SYM64/");
            if (name.starts_with("// ")) long_names = body;
            usize off = name[0] == '/' && !table ? std::strtoull(String(name.substr(1)).c_str(), nullptr, 10) : ~usize{0};
            StringView m = off < long_names.size() ? long_names.substr(off) : name;
            String member(m.substr(0, m.find(off < long_names.size() ? "/\n" : "/")));
            if (name.starts_with("#1/")) {
                usize len = std::min<usize>(std::strtoull(String(name.substr(3)).c_str(), nullptr, 10), body.size());
                member = String(body.substr(0, len));
                while (!member.empty() && member.back() == '\0') member.pop_back();
                body.remove_prefix(len);
            }
            if (member.starts_with("__.SYMDEF")) table = true;
            if (!table && !body.empty()) {
                String label = String(path) + "(" + member + ")";
                auto obj = std::make_unique<MachoObject>();
                if (!obj->parse(body, label, err)) return false;
                if (lazy_archive) {
                    archive_members.push_back({std::move(label), String(body), std::move(obj), false});
                } else {
                    register_object(std::move(obj));
                }
            }
            if (size >= d.size() - at - 60) break;
            at += 60 + size + (size & 1);
        }
        return true;
    }

    void register_object(Unique<MachoObject> obj) {
        usize oidx = objects.size();
        objects.push_back(std::move(obj));
        const MachoObject& cur = *objects[oidx];
        for (usize si = 0; si < cur.symbols.size(); ++si) {
            const ObjSymbol& s = cur.symbols[si];
            if ((s.type & 0xe0u) != 0 || !s.is_ext() || s.name.empty()) continue;
            if (s.is_sect() || s.is_common()) {
                auto [it, fresh] = defined.try_emplace(s.name, Pair<usize, usize>{oidx, si});
                if (!fresh) {
                    // Defined section beats tentative common.
                    const ObjSymbol& prev = objects[it->second.first]->symbols[it->second.second];
                    if (prev.is_common() && s.is_sect()) it->second = {oidx, si};
                }
            }
        }
    }

    // Pulls archive members on demand until no unresolved symbol in `wanted` (plus transitive object undefs) matches.
    void pull_archives(const StringSet& initial_wanted) {
        StringSet unresolved = initial_wanted;
        auto collect_obj_undefs = [&](const MachoObject& o) {
            for (const ObjSymbol& s : o.symbols)
                if ((s.type & 0xe0u) == 0 && s.is_undef() && !s.name.empty() && !defined.contains(s.name))
                    unresolved.insert(s.name);
        };
        for (const auto& o : objects) collect_obj_undefs(*o);
        for (const auto& [sym, _] : defined) unresolved.erase(sym);

        for (bool progress = true; progress && !unresolved.empty();) {
            progress = false;
            for (ArchiveMember& am : archive_members) {
                if (am.pulled || !am.parsed) continue;
                bool needed = false;
                for (const ObjSymbol& s : am.parsed->symbols) {
                    if ((s.type & 0xe0u) == 0 && s.is_ext() && (s.is_sect() || s.is_common())
                        && unresolved.contains(s.name)) {
                        needed = true;
                        break;
                    }
                }
                if (!needed) continue;
                am.pulled = true;
                progress = true;
                Unique<MachoObject> pulled = std::move(am.parsed);
                register_object(std::move(pulled));
                for (const auto& [sym, _] : defined) unresolved.erase(sym);
                collect_obj_undefs(*objects.back());
            }
        }
    }

    [[nodiscard]] bool empty() const { return objects.empty(); }
    [[nodiscard]] bool defines_c(StringView c_name) const { return defined.contains("_" + String(c_name)); }
};

} // namespace Ftl::Macos
