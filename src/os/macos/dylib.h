// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once

#include "support/containers.h"
#include <cstdlib>
#include <cstring>

namespace Ftl::Macos {

struct DylibExports {
    // Maps un-underscored C symbol name -> Mach-O install name (first-seen wins).
    UnorderedMap<String, String> sym_to_lib;

    bool load(StringView path, String& err) {
        String data = read_file(String(path).c_str());
        if (data.empty()) {
            err = "cannot read '" + String(path) + "'";
            return false;
        }
        if (path.ends_with(".tbd")) return parse_tbd(data, path, err);
        return parse_macho(data, path, err);
    }

   private:
    static u32 rd_le32(const u8* p) {
        u32 v;
        std::memcpy(&v, p, 4);
        return v;
    }
    static u32 rd_be32(const u8* p) { return std::byteswap(rd_le32(p)); }
    static u64 rd_be64(const u8* p) {
        u64 v;
        std::memcpy(&v, p, 8);
        return std::byteswap(v);
    }

    static bool read_uleb(const u8* base, usize size, usize& pos, u64& out) {
        out = 0;
        u32 shift = 0;
        while (pos < size) {
            u8 b = base[pos++];
            if (shift < 64) out |= u64(b & 0x7f) << shift;
            if (!(b & 0x80)) return true;
            shift += 7;
            if (shift > 70) return false;
        }
        return false;
    }

    void add_symbol(StringView raw, const String& install_name) {
        if (raw.empty()) return;
        if (raw.starts_with('_')) raw.remove_prefix(1);
        if (raw.empty()) return;
        sym_to_lib.try_emplace(String(raw), install_name);
    }

    void walk_trie(const u8* trie, usize trie_size, usize off, String& prefix, const String& install_name, int depth) {
        if (off >= trie_size || depth > 128) return;
        usize pos = off;
        u64 term_size = 0;
        if (!read_uleb(trie, trie_size, pos, term_size)) return;
        if (term_size > 0) add_symbol(prefix, install_name);
        if (term_size > trie_size - pos) return;
        pos += usize(term_size);
        if (pos >= trie_size) return;
        u8 n_children = trie[pos++];
        usize saved_len = prefix.size();
        for (u8 i = 0; i < n_children; ++i) {
            while (pos < trie_size && trie[pos] != 0) prefix.push_back(char(trie[pos++]));
            if (pos >= trie_size) {
                prefix.resize(saved_len);
                return;
            }
            ++pos; // skip NUL
            u64 child_off = 0;
            if (!read_uleb(trie, trie_size, pos, child_off)) {
                prefix.resize(saved_len);
                return;
            }
            walk_trie(trie, trie_size, usize(child_off), prefix, install_name, depth + 1);
            prefix.resize(saved_len);
        }
    }

    static String resolve_realpath(StringView path) {
        String s(path);
        if (char* r = ::realpath(s.c_str(), nullptr)) {
            String out(r);
            std::free(r);
            return out;
        }
        return s;
    }

    bool parse_macho(const String& data, StringView path, String& err) {
        const u8* buf = reinterpret_cast<const u8*>(data.data());
        usize len = data.size();
        if (len < 32) {
            err = "'" + String(path) + "': truncated Mach-O";
            return false;
        }
        usize slice_off = 0, slice_size = len;
        u32 magic = rd_le32(buf);
        if (magic == 0xbebafecau || magic == 0xbfbafecau) {
            // Fat / universal binary (big-endian header)
            bool fat64 = (magic == 0xbfbafecau);
            u32 nfat = rd_be32(buf + 4);
            usize ent_size = fat64 ? 32 : 20;
            bool found = false;
            for (u32 i = 0; i < nfat; ++i) {
                usize eoff = 8 + usize(i) * ent_size;
                if (eoff + ent_size > len) break;
                u32 cputype = rd_be32(buf + eoff);
                if (cputype == 0x0100000cu) { // CPU_TYPE_ARM64
                    slice_off = fat64 ? usize(rd_be64(buf + eoff + 8)) : usize(rd_be32(buf + eoff + 8));
                    slice_size = fat64 ? usize(rd_be64(buf + eoff + 16)) : usize(rd_be32(buf + eoff + 12));
                    found = true;
                    break;
                }
            }
            if (!found || slice_off + 32 > len || slice_off + slice_size > len) {
                err = "'" + String(path) + "': no arm64 slice in universal binary";
                return false;
            }
        }
        const u8* base = buf + slice_off;
        if (rd_le32(base) != 0xfeedfacfu) {
            err = "'" + String(path) + "': not a 64-bit Mach-O dylib";
            return false;
        }
        u32 cputype = rd_le32(base + 4);
        if (cputype != 0x0100000cu) {
            err = "'" + String(path) + "': not an arm64 Mach-O dylib";
            return false;
        }
        u32 ncmds = rd_le32(base + 16);
        u32 sizeofcmds = rd_le32(base + 20);
        if (32 + usize(sizeofcmds) > slice_size) {
            err = "'" + String(path) + "': invalid load commands size";
            return false;
        }
        String install_name;
        u32 export_off = 0, export_size = 0;
        u32 symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
        usize pos = 32;
        for (u32 i = 0; i < ncmds && pos + 8 <= 32 + usize(sizeofcmds); ++i) {
            u32 cmd = rd_le32(base + pos);
            u32 cmdsize = rd_le32(base + pos + 4);
            if (cmdsize < 8 || pos + cmdsize > 32 + usize(sizeofcmds)) break;
            if (cmd == 0x0000000du && cmdsize >= 24) { // LC_ID_DYLIB
                u32 name_off = rd_le32(base + pos + 8);
                if (name_off < cmdsize) {
                    const char* s = reinterpret_cast<const char*>(base + pos + name_off);
                    usize max_n = cmdsize - name_off;
                    install_name.assign(s, ::strnlen(s, max_n));
                }
            } else if (cmd == 0x80000033u && cmdsize >= 16) { // LC_DYLD_EXPORTS_TRIE
                export_off = rd_le32(base + pos + 8);
                export_size = rd_le32(base + pos + 12);
            } else if ((cmd == 0x22u || cmd == 0x80000022u) && cmdsize >= 48) { // LC_DYLD_INFO[_ONLY]
                if (!export_size) {
                    export_off = rd_le32(base + pos + 40);
                    export_size = rd_le32(base + pos + 44);
                }
            } else if (cmd == 0x02u && cmdsize >= 24) { // LC_SYMTAB
                symoff = rd_le32(base + pos + 8);
                nsyms = rd_le32(base + pos + 12);
                stroff = rd_le32(base + pos + 16);
                strsize = rd_le32(base + pos + 20);
            }
            pos += cmdsize;
        }
        if (install_name.empty() || install_name.starts_with('@')) install_name = resolve_realpath(path);
        if (export_size > 0 && usize(export_off) + usize(export_size) <= slice_size) {
            String prefix;
            walk_trie(base + export_off, export_size, 0, prefix, install_name, 0);
        } else if (nsyms > 0 && usize(symoff) + usize(nsyms) * 16 <= slice_size
                   && usize(stroff) + usize(strsize) <= slice_size) {
            for (u32 i = 0; i < nsyms; ++i) {
                const u8* ent = base + symoff + usize(i) * 16;
                u32 strx = rd_le32(ent);
                u8 type = ent[4];
                if ((type & 0xe0u) == 0 && (type & 0x0eu) == 0x0eu && (type & 0x01u) != 0 && strx < strsize) {
                    const char* s = reinterpret_cast<const char*>(base + stroff + strx);
                    usize max_n = strsize - strx;
                    add_symbol(StringView(s, ::strnlen(s, max_n)), install_name);
                }
            }
        }
        return true;
    }

    static StringView trim(StringView s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
            s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
            s.remove_suffix(1);
        return s;
    }

    static StringView unquote(StringView s) {
        s = trim(s);
        if (s.size() >= 2 && ((s.front() == '\'' && s.back() == '\'') || (s.front() == '"' && s.back() == '"'))) {
            s.remove_prefix(1);
            s.remove_suffix(1);
        }
        return s;
    }

    bool parse_tbd(const String& data, StringView path, String& err) {
        String install_name;
        // First pass: find top-level install-name
        usize pos = 0;
        while (pos < data.size()) {
            usize nl = data.find('\n', pos);
            if (nl == String::npos) nl = data.size();
            StringView line(data.data() + pos, nl - pos);
            StringView t = trim(line);
            if (t.starts_with("install-name:")) {
                install_name = String(unquote(t.substr(13)));
                break;
            }
            pos = nl + 1;
        }
        if (install_name.empty()) {
            err = "'" + String(path) + "': missing install-name in .tbd";
            return false;
        }
        // Second pass: collect symbols from exports blocks targeting arm64 (or untargeted)
        bool in_exports = false;
        bool target_ok = true;
        bool in_symbols = false;
        bool in_targets = false;
        String targets_buf;
        pos = 0;
        auto parse_sym_list = [&](StringView chunk) {
            usize p = 0;
            while (p < chunk.size()) {
                usize c = chunk.find(',', p);
                if (c == StringView::npos) c = chunk.size();
                StringView tok = unquote(chunk.substr(p, c - p));
                if (!tok.empty() && !tok.starts_with("$ld$")) add_symbol(tok, install_name);
                p = c + 1;
            }
        };
        auto finish_targets = [&]() {
            target_ok = targets_buf.find("arm64") != String::npos;
            targets_buf.clear();
            in_targets = false;
        };
        while (pos < data.size()) {
            usize nl = data.find('\n', pos);
            if (nl == String::npos) nl = data.size();
            StringView line(data.data() + pos, nl - pos);
            pos = nl + 1;
            StringView t = trim(line);
            if (t.empty() || t.starts_with('#')) continue;
            if (t == "---" || t == "...") {
                in_exports = false;
                in_symbols = false;
                in_targets = false;
                continue;
            }
            if (in_symbols) {
                usize rb = t.find(']');
                if (rb != StringView::npos) {
                    if (target_ok) parse_sym_list(t.substr(0, rb));
                    in_symbols = false;
                } else if (target_ok) {
                    parse_sym_list(t);
                }
                continue;
            }
            if (in_targets) {
                usize rb = t.find(']');
                if (rb != StringView::npos) {
                    targets_buf += t.substr(0, rb);
                    finish_targets();
                } else {
                    targets_buf += t;
                }
                continue;
            }
            if (!line.empty() && line[0] != ' ' && line[0] != '\t' && line[0] != '-') {
                in_exports = t.starts_with("exports:");
                target_ok = true;
                continue;
            }
            if (!in_exports) continue;
            if (t.starts_with("- ")) t = trim(t.substr(2));
            if (t.starts_with("targets:") || t.starts_with("archs:")) {
                usize lb = t.find('[');
                if (lb != StringView::npos) {
                    StringView rest = t.substr(lb + 1);
                    usize rb = rest.find(']');
                    if (rb != StringView::npos) {
                        targets_buf = String(rest.substr(0, rb));
                        finish_targets();
                    } else {
                        targets_buf = String(rest);
                        in_targets = true;
                    }
                }
            } else if (t.starts_with("symbols:")) {
                usize lb = t.find('[');
                if (lb != StringView::npos) {
                    StringView rest = t.substr(lb + 1);
                    usize rb = rest.find(']');
                    if (rb != StringView::npos) {
                        if (target_ok) parse_sym_list(rest.substr(0, rb));
                    } else {
                        if (target_ok) parse_sym_list(rest);
                        in_symbols = true;
                    }
                }
            }
        }
        return true;
    }
};

} // namespace Ftl::Macos
