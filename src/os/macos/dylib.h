// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once

#include "support/containers.h"
#include "support/track.h"
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Ftl::Macos {

struct DylibId {
    String name;
    u32 current_ver = 0x10000;
    u32 compat_ver = 0x10000;
};

struct MappedBlob {
    const char* ptr = nullptr;
    usize len = 0;
    bool mmapped = false;
    String fallback{};

    MappedBlob() = default;
    MappedBlob(const MappedBlob&) = delete;
    MappedBlob& operator=(const MappedBlob&) = delete;
    MappedBlob(MappedBlob&& o) noexcept
        : ptr(o.ptr), len(o.len), mmapped(o.mmapped), fallback(std::move(o.fallback)) {
        if (!mmapped) ptr = fallback.data();
        o.ptr = nullptr;
        o.len = 0;
        o.mmapped = false;
    }
    ~MappedBlob() { reset(); }

    void reset() {
        if (mmapped && ptr && len) ::munmap(const_cast<char*>(ptr), len);
        ptr = nullptr;
        len = 0;
        mmapped = false;
        fallback.clear();
    }

    bool open_file(StringView path, String& err) {
        reset();
        String p(path);
        int fd = ::open(p.c_str(), O_RDONLY);
        if (fd < 0) {
            err = "cannot open '" + p + "'";
            return false;
        }
        struct stat st;
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            ::close(fd);
            err = "cannot read '" + p + "'";
            return false;
        }
        usize sz = usize(st.st_size);
        void* m = ::mmap(nullptr, sz, PROT_READ, MAP_PRIVATE, fd, 0);
        ::close(fd);
        if (m == MAP_FAILED) {
            err = "cannot mmap '" + p + "'";
            return false;
        }
        ptr = static_cast<const char*>(m);
        len = sz;
        mmapped = true;
        return true;
    }

    [[nodiscard]] StringView view() const { return {ptr, len}; }
    [[nodiscard]] bool empty() const { return len == 0; }
};

struct DylibFile {
    String path;
    MappedBlob blob;
    DylibId id;
    usize provider = 0;
    StringView slice;
    StringView trie;
    StringView pending_tbd;
    Vec<String> reexports;
    u32 symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    bool symtab_loaded = false;
    bool tracked = false;
    StringSet symbols; // raw Mach-O symbol names (with leading '_')

    bool load(StringView file_path, usize prov, String& err) {
        path = String(file_path);
        provider = prov;
        if (!blob.open_file(file_path, err)) return false;
        if (file_path.ends_with(".tbd")) return parse_tbd_header(err);
        return parse_macho(err);
    }

    void track_if_needed() {
        if (!tracked && Ftl::Track::on()) {
            tracked = true;
            Ftl::Track::read(path, blob.view());
        }
    }

    // Queries raw Mach-O symbol name (e.g. "_curl_easy_init").
    bool has(StringView raw_sym, const StringSet& needed) {
        track_if_needed();
        if (!pending_tbd.empty()) {
            StringView rest = pending_tbd;
            pending_tbd = {};
            parse_tbd_exports(rest, needed);
        }
        if (!trie.empty()) return probe_trie(raw_sym);
        if (!symtab_loaded && nsyms > 0) load_symtab(needed);
        return symbols.contains(String(raw_sym));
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

    static bool read_uleb(const u8* base, usize size, usize& pos, usize& out) {
        out = 0;
        for (u32 shift = 0; shift < 42 && pos < size; shift += 7) {
            u8 b = base[pos++];
            out |= usize(b & 0x7f) << shift;
            if (!(b & 0x80)) return true;
        }
        return false;
    }

    // On-demand O(|raw_sym|) walk down the Mach-O export trie without faulting or indexing unused exports.
    bool probe_trie(StringView rem) const {
        const u8* base = reinterpret_cast<const u8*>(trie.data());
        usize size = trie.size(), pos = 0;
        for (int depth = 0; depth < 256; ++depth) {
            usize term_size = 0;
            if (!read_uleb(base, size, pos, term_size)) return false;
            if (rem.empty()) return term_size != 0;
            if (term_size > size - pos) return false;
            pos += term_size;
            if (pos >= size) return false;
            u32 children = base[pos++];
            bool matched = false;
            for (u32 i = 0; i < children; ++i) {
                usize start = pos;
                while (pos < size && base[pos] != 0) ++pos;
                if (pos >= size || pos == start) return false;
                StringView edge(reinterpret_cast<const char*>(base + start), pos - start);
                ++pos; // skip NUL
                usize next = 0;
                if (!read_uleb(base, size, pos, next)) return false;
                if (rem.starts_with(edge)) {
                    if (next >= size) return false;
                    rem.remove_prefix(edge.size());
                    pos = next;
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        }
        return false;
    }

    void load_symtab(const StringSet& needed) {
        symtab_loaded = true;
        const u8* base = reinterpret_cast<const u8*>(slice.data());
        usize slen = slice.size();
        if (usize(symoff) + usize(nsyms) * 16 > slen || usize(stroff) + usize(strsize) > slen) return;
        for (u32 i = 0; i < nsyms; ++i) {
            const u8* ent = base + symoff + usize(i) * 16;
            u32 strx = rd_le32(ent);
            u8 type = ent[4];
            if ((type & 0xe0u) == 0 && (type & 0x0eu) == 0x0eu && (type & 0x01u) != 0 && strx < strsize) {
                const char* s = reinterpret_cast<const char*>(base + stroff + strx);
                usize n = ::strnlen(s, strsize - strx);
                StringView sv(s, n);
                if (sv.starts_with('_') && needed.contains(String(sv.substr(1)))) symbols.insert(String(sv));
            }
        }
    }

    static String resolve_realpath(StringView p) {
        String s(p);
        if (char* r = ::realpath(s.c_str(), nullptr)) {
            String out(r);
            std::free(r);
            Ftl::Track::canon(s, out);
            return out;
        }
        return s;
    }

    bool parse_macho(String& err) {
        StringView data = blob.view();
        const u8* buf = reinterpret_cast<const u8*>(data.data());
        usize len = data.size();
        if (len < 32) {
            err = "'" + path + "': truncated Mach-O";
            return false;
        }
        usize slice_off = 0, slice_size = len;
        u32 magic = rd_le32(buf);
        if (magic == 0xbebafecau || magic == 0xbfbafecau) {
            bool fat64 = (magic == 0xbfbafecau);
            u32 nfat = rd_be32(buf + 4);
            usize stride = fat64 ? 32 : 20, best = 0;
            if (8 + stride * usize(nfat) > len) {
                err = "'" + path + "': truncated universal header";
                return false;
            }
            for (u32 i = 0; i < nfat; ++i) {
                usize at = 8 + usize(i) * stride;
                if (rd_be32(buf + at) != 0x0100000cu) continue;
                best = at;
                if ((rd_be32(buf + at + 4) & 0xffffffu) == 0) break; // prefer plain arm64 over arm64e
            }
            if (!best) {
                err = "'" + path + "': no arm64 slice in universal binary";
                return false;
            }
            slice_off = fat64 ? usize(rd_be64(buf + best + 8)) : usize(rd_be32(buf + best + 8));
            slice_size = fat64 ? usize(rd_be64(buf + best + 16)) : usize(rd_be32(buf + best + 12));
            if (slice_off > len || slice_size > len - slice_off || slice_size < 32) {
                err = "'" + path + "': invalid arm64 slice bounds";
                return false;
            }
        }
        slice = StringView(data.data() + slice_off, slice_size);
        const u8* base = buf + slice_off;
        if (rd_le32(base) != 0xfeedfacfu) {
            err = "'" + path + "': not a 64-bit Mach-O dylib";
            return false;
        }
        if (rd_le32(base + 4) != 0x0100000cu) {
            err = "'" + path + "': not an arm64 Mach-O dylib";
            return false;
        }
        u32 ncmds = rd_le32(base + 16), sizeofcmds = rd_le32(base + 20);
        if (32 + usize(sizeofcmds) > slice_size) {
            err = "'" + path + "': invalid load commands size";
            return false;
        }
        u32 export_off = 0, export_size = 0;
        usize pos = 32;
        for (u32 i = 0; i < ncmds && pos + 8 <= 32 + usize(sizeofcmds); ++i) {
            u32 cmd = rd_le32(base + pos), cmdsize = rd_le32(base + pos + 4);
            if (cmdsize < 8 || pos + cmdsize > 32 + usize(sizeofcmds)) break;
            if ((cmd == 0x0du || cmd == 0x8000001fu) && cmdsize >= 24) { // LC_ID_DYLIB / LC_REEXPORT_DYLIB
                u32 name_off = rd_le32(base + pos + 8);
                if (name_off < cmdsize) {
                    const char* s = reinterpret_cast<const char*>(base + pos + name_off);
                    String nm(s, ::strnlen(s, cmdsize - name_off));
                    if (cmd == 0x0du) {
                        id.name = std::move(nm);
                        id.current_ver = rd_le32(base + pos + 16);
                        id.compat_ver = rd_le32(base + pos + 20);
                    } else if (!nm.empty()) {
                        reexports.push_back(std::move(nm));
                    }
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
        if (id.name.empty() || id.name.starts_with('@')) id.name = resolve_realpath(path);
        if (!id.current_ver) id.current_ver = 0x10000;
        if (!id.compat_ver) id.compat_ver = 0x10000;
        if (export_size > 0 && usize(export_off) + usize(export_size) <= slice_size)
            trie = slice.substr(export_off, export_size);
        return true;
    }

    static StringView strip_pad(StringView s) {
        auto pad = [](char c) { return u8(c) <= ' ' || c == '\'' || c == '"'; };
        while (!s.empty() && pad(s.front())) s.remove_prefix(1);
        while (!s.empty() && pad(s.back())) s.remove_suffix(1);
        return s;
    }
    static StringView cut_char(StringView& s, char c) {
        usize at = s.find(c);
        StringView v = s.substr(0, at);
        s.remove_prefix(at == StringView::npos ? s.size() : at + 1);
        return v;
    }
    static u32 parse_packed_ver(StringView s) {
        u32 v = 0;
        for (int k = 0; k < 3; ++k) {
            u32 n = 0;
            StringView part = strip_pad(cut_char(s, '.'));
            for (char c : part) {
                if (c < '0' || c > '9') break;
                n = n * 10 + u32(c - '0');
            }
            if (k == 0) v |= (std::min<u32>(n, 0xffffu)) << 16;
            else if (k == 1) v |= (std::min<u32>(n, 0xffu)) << 8;
            else v |= std::min<u32>(n, 0xffu);
        }
        return v ? v : 0x10000;
    }

    bool parse_tbd_header(String& err) {
        StringView text = blob.view();
        while (!text.empty()) {
            StringView tail = text;
            StringView line = cut_char(text, '\n');
            StringView t = strip_pad(line);
            if (t.empty() || t.starts_with('#') || t.starts_with("---")) continue;
            if (t == "...") break;
            StringView key = strip_pad(cut_char(line, ':'));
            if (key.starts_with("- ")) key = strip_pad(key.substr(2));
            StringView val = strip_pad(line);
            if (key == "install-name" && id.name.empty()) id.name = String(val);
            else if (key == "current-version") id.current_ver = parse_packed_ver(val);
            else if (key == "compatibility-version") id.compat_ver = parse_packed_ver(val);
            else if (val.empty() && (key == "exports" || key == "reexports" || key == "reexported-libraries")) {
                pending_tbd = tail;
                break;
            }
        }
        if (id.name.empty()) {
            err = "'" + path + "': missing install-name in .tbd";
            return false;
        }
        return true;
    }

    void parse_tbd_exports(StringView text, const StringSet& needed) {
        bool top = true, doc_active = true, target_ok = true, exporting = false;
        while (!text.empty()) {
            StringView tail = text;
            StringView line = cut_char(text, '\n');
            StringView t = strip_pad(line);
            if (t.empty() || t.starts_with('#') || t == "...") continue;
            if (t.starts_with("---")) {
                top = false;
                doc_active = false;
                target_ok = true;
                exporting = false;
                continue;
            }
            StringView key = strip_pad(cut_char(line, ':'));
            if (key.starts_with("- ")) key = strip_pad(key.substr(2));
            StringView val = strip_pad(line);
            if (key == "install-name" && !top) {
                auto it = std::ranges::find(reexports, val);
                doc_active = (it != reexports.end());
                if (doc_active) reexports.erase(it);
                continue;
            }
            if (val.empty() && !key.empty()) {
                if (key == "exports" || key == "reexports" || key == "reexported-libraries")
                    exporting = true, target_ok = true;
                continue;
            }
            if (val.starts_with('[')) {
                usize lb = tail.find('[');
                if (lb == StringView::npos) break;
                text = tail.substr(lb + 1);
                usize rb = text.find(']');
                if (rb == StringView::npos) break;
                StringView list = text.substr(0, rb);
                text.remove_prefix(rb + 1);
                bool is_targets = (key == "targets" || key == "archs");
                bool is_syms = exporting && (key == "symbols" || key == "weak-symbols" || key == "weak-def-symbols");
                bool is_libs = exporting && (key == "libraries" || key == "re-exports");
                if (is_targets) {
                    target_ok = false;
                    while (!list.empty()) {
                        StringView tok = strip_pad(cut_char(list, ','));
                        if (tok.find("arm64") != StringView::npos) target_ok = true;
                    }
                    continue;
                }
                if (!doc_active || !target_ok || (!is_syms && !is_libs)) continue;
                while (!list.empty()) {
                    StringView tok = strip_pad(cut_char(list, ','));
                    if (tok.empty() || tok.starts_with("$ld$")) continue;
                    if (is_libs) {
                        if (!contains(reexports, String(tok))) reexports.push_back(String(tok));
                    } else if (tok.starts_with('_') && needed.contains(String(tok.substr(1)))) {
                        symbols.insert(String(tok));
                    }
                }
            }
        }
    }
};

struct DylibSet {
    Vec<Unique<DylibFile>> files;
    Vec<DylibId> ids;
    usize expanded = 0;
    String sdk_root;

    bool add(StringView path, String& err) {
        auto f = std::make_unique<DylibFile>();
        if (!f->load(path, ids.size(), err)) return false;
        for (const DylibId& existing : ids)
            if (existing.name == f->id.name) return true;
        ids.push_back(f->id);
        files.push_back(std::move(f));
        return true;
    }

    // Looks up un-underscored C symbol name; lazily expands LC_REEXPORT_DYLIB / .tbd re-exports on miss.
    const DylibId* lookup(StringView c_name, const StringSet& needed) {
        if (files.empty() || c_name.empty()) return nullptr;
        String raw = "_" + String(c_name);
        usize k = 0;
        for (;;) {
            while (k < files.size()) {
                DylibFile& f = *files[k++];
                if (f.has(raw, needed)) return &ids[f.provider];
            }
            if (expanded >= files.size()) return nullptr;
            usize p_idx = expanded++;
            usize prov = files[p_idx]->provider;
            String parent_path = files[p_idx]->path;
            Vec<String> kids = files[p_idx]->reexports;
            for (const String& child : kids) {
                bool dup = false;
                for (const auto& ef : files)
                    if (ef->id.name == child) {
                        dup = true;
                        break;
                    }
                if (dup) continue;
                String resolved = resolve_reexport(parent_path, child);
                if (resolved.empty()) continue;
                auto cf = std::make_unique<DylibFile>();
                String err;
                if (cf->load(resolved, prov, err)) files.push_back(std::move(cf));
            }
        }
    }

   private:
    static bool readable_tracked(const String& p) {
        Ftl::Track::probe(p);
        return ::access(p.c_str(), R_OK) == 0;
    }

    String resolve_reexport(StringView parent_path, StringView child) const {
        if (child.starts_with("@loader_path/") || child.starts_with("@rpath/")) {
            usize slash = parent_path.rfind('/');
            String dir = slash == StringView::npos ? "" : String(parent_path.substr(0, slash + 1));
            String cand = dir + String(child.substr(child.find('/') + 1));
            if (readable_tracked(cand)) return cand;
        }
        if (child.starts_with('/')) {
            String no_ext(child);
            if (no_ext.ends_with(".dylib")) no_ext.resize(no_ext.size() - 6);
            usize sys_pos = std::min(parent_path.find("/System/Library/"), parent_path.find("/usr/lib/"));
            if (sys_pos != StringView::npos) {
                String tbd = String(parent_path.substr(0, sys_pos)) + no_ext + ".tbd";
                if (readable_tracked(tbd)) return tbd;
            }
            if (!sdk_root.empty()) {
                String tbd = sdk_root + no_ext + ".tbd";
                if (readable_tracked(tbd)) return tbd;
            }
            String direct(child);
            if (readable_tracked(direct)) return direct;
        }
        return {};
    }
};

} // namespace Ftl::Macos
