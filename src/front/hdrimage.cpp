// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#include "front/hdrimage.h"

#include <cstring>

namespace Ftl {

namespace {

constexpr char hdr_magic[8] = {'F', 'T', 'L', 'H', 'D', 'R', '0', '1'};
enum : u32 { HValNone, HValU32, HValU64, HValSym, HValStr, HValLazy, HValBack };

struct HdrWriter {
    String out;
    void put_u8(u8 v) { out.push_back(char(v)); }
    void put_u32(u32 v) { put_le(out, v); }
    void put_u64(u64 v) { put_le(out, v); }
    void str(StringView s) {
        put_u32(u32(s.size()));
        out.append(s);
    }
    void tokens(const Token* t, usize n, u32 str_base) {
        String words, suf, esc, val;
        u32 nsuf = 0, nesc = 0, prev = n ? t[0].line : 0;
        put_u32(u32(n));
        put_u32(prev);
        for (usize i = 0; i < n; ++i) {
            Tok k = t[i].kind;
            u64 v = 0;
            std::memcpy(&v, &t[i].ival, 8);
            u32 cls = k == Tok::Ident                        ? HValSym
                    : k == Tok::StrLit || k == Tok::PPNumber ? HValStr
                    : k == Tok::LazyBody                     ? HValLazy
                    : v == 0                                 ? HValNone
                    : k != Tok::FloatLit && v < (1ULL << 32) ? HValU32
                                                             : HValU64;
            if (cls == HValStr) {
                if (v >= str_base) v -= str_base;
                else cls = HValU32; // references pre-existing lib string
            }
            u32 col = t[i].col < 8192 ? t[i].col : 0;
            i64 d = i64(t[i].line) - i64(prev);
            prev = t[i].line;
            if (d < -128 || d >= 128) d = 0, put_le(esc, u32(i)), put_le(esc, prev), ++nesc;
            put_le(words, u32(k) | (t[i].line_start ? 1u << 7 : 0) | (col << 8) | (cls << 21) | (u32(d) << 24));
            if (t[i].suffix) {
                put_le(suf, u32(i));
                suf.push_back(char(t[i].suffix));
                ++nsuf;
            }
            if (cls == HValU64) put_le(val, v);
            else if (cls != HValNone) put_le(val, u32(v));
        }
        put_u32(nsuf);
        put_u32(nesc);
        out.append(words);
        out.append(suf);
        out.append(esc);
        out.append(val);
    }
};

struct HdrReader {
    const u8* p = nullptr;
    const u8* end = nullptr;
    bool ok = true;
    bool need(usize n) {
        if (usize(end - p) < n) ok = false;
        return ok;
    }
    u8 read_u8() { return need(1) ? *p++ : 0; }
    u32 read_u32() {
        if (!need(4)) return 0;
        u32 v;
        std::memcpy(&v, p, 4);
        p += 4;
        return v;
    }
    u64 read_u64() {
        if (!need(8)) return 0;
        u64 v;
        std::memcpy(&v, p, 8);
        p += 8;
        return v;
    }
    StringView str() {
        u32 n = read_u32();
        if (!need(n)) return {};
        StringView s(reinterpret_cast<const char*>(p), n);
        p += n;
        return s;
    }
    void tokens(Vec<Token>& dst, u32 str_base) {
        u32 n = read_u32();
        u32 line = read_u32(), nsuf = read_u32(), nesc = read_u32();
        usize head = usize(n) * 4 + usize(nsuf) * 5 + usize(nesc) * 8;
        if (!need(head)) return;
        const u8* words = p;
        const u8* sufs = words + 4 * usize(n);
        const u8* escs = sufs + 5 * usize(nsuf);
        p += head;
        usize first = dst.size();
        dst.resize(first + n);
        Token* t = dst.data() + first;
        u32 esc_k = 0;
        u32 next_esc = esc_k < nesc ? u32_at(escs) : n;
        for (u32 i = 0; i < n && ok; ++i) {
            if (i == next_esc) {
                line = u32_at(escs + 8 * usize(esc_k) + 4);
                ++esc_k;
                next_esc = esc_k < nesc ? u32_at(escs + 8 * usize(esc_k)) : n;
            }
            u32 m = u32_at(words + 4 * usize(i));
            line += u32(i32(m) >> 24);
            u32 cls = (m >> 21) & 7;
            u64 v = 0;
            if (cls == HValU64) v = read_u64();
            else if (cls != HValNone) v = read_u32();
            if (cls == HValStr) v += str_base;
            Token& tok = t[i];
            tok.kind = static_cast<Tok>(m & 0x7f);
            tok.suffix = 0;
            tok.line_start = (m & 0x80) != 0;
            tok.space = false;
            tok.line = line;
            tok.col = (m >> 8) & 8191;
            tok.spelling = 0;
            std::memcpy(&tok.ival, &v, 8);
        }
        for (u32 k = 0; k < nsuf && ok; ++k) {
            u32 at = u32_at(sufs + 5 * usize(k));
            if (at >= n) { ok = false; break; }
            t[at].suffix = sufs[5 * usize(k) + 4];
        }
    }
};

struct TopChunk {
    usize begin = 0, end = 0;
    u32 decl_sym = 0;
    bool always_needed = true;
};

static Vec<TopChunk> split_top_chunks(const Token* toks, usize n) {
    Vec<TopChunk> chunks;
    if (n == 0) return chunks;
    int brace = 0, paren = 0, brack = 0;
    usize start = 0;
    for (usize i = 0; i < n; ++i) {
        Tok k = toks[i].kind;
        if (k == Tok::LBrace) ++brace;
        else if (k == Tok::RBrace && brace > 0) --brace;
        else if (k == Tok::LParen) ++paren;
        else if (k == Tok::RParen && paren > 0) --paren;
        else if (k == Tok::LBrack) ++brack;
        else if (k == Tok::RBrack && brack > 0) --brack;
        bool at_end = (i + 1 == n) || (brace == 0 && paren == 0 && brack == 0 && (k == Tok::Semi || k == Tok::RBrace));
        if (at_end && (i + 1 - start >= 64 || i + 1 == n)) {
            chunks.push_back({start, i + 1, 0, true});
            start = i + 1;
        }
    }
    if (start < n) chunks.push_back({start, n, 0, true});
    return chunks;
}

} // namespace

String write_header_image(const HdrImageBuild& in) {
    HdrWriter w;
    w.out.append(hdr_magic, 8);
    w.put_u64(layout_hash);
    w.put_u32(in.nbase);

    // 1. User symbol delta [nbase .. interner().size())
    Interner& intr = interner();
    u32 total_sym = intr.size();
    u32 n_user_sym = total_sym > in.nbase ? total_sym - in.nbase : 0;
    w.put_u32(n_user_sym);
    String sym_blob;
    Vec<u32> sym_offs;
    sym_offs.reserve(usize(n_user_sym) + 1);
    sym_offs.push_back(0);
    for (u32 s = in.nbase; s < total_sym; ++s) {
        StringView sv = intr.name(s);
        sym_blob.append(sv);
        sym_offs.push_back(u32(sym_blob.size()));
    }
    w.str(sym_blob);
    for (u32 off : sym_offs) w.put_u32(off);

    // 2. lx.strings delta
    const Vec<String>& strs = in.lx->strings;
    u32 n_user_str = strs.size() > in.str_base ? u32(strs.size() - in.str_base) : 0;
    w.put_u32(n_user_str);
    String str_blob;
    Vec<u32> str_offs;
    str_offs.reserve(usize(n_user_str) + 1);
    str_offs.push_back(0);
    for (u32 i = in.str_base; i < strs.size(); ++i) {
        str_blob.append(strs[i]);
        str_offs.push_back(u32(str_blob.size()));
    }
    w.str(str_blob);
    for (u32 off : str_offs) w.put_u32(off);

    // 3. LineMapEntry slice
    u32 n_lm = in.line_map ? u32(in.line_map->size()) : 0;
    w.put_u32(n_lm);
    w.put_u32(in.prefix_next_line);
    if (in.line_map) {
        for (const LineMapEntry& e : *in.line_map) {
            w.str(e.file);
            w.put_u32(e.first);
            w.put_u32(e.orig_line);
        }
    }

    // 4. Prefix signature + builtin headers + flags
    w.str(in.prefix_sig);
    u32 n_bh = in.builtin_headers ? u32(in.builtin_headers->size()) : 0;
    w.put_u32(n_bh);
    if (in.builtin_headers)
        for (const String& bh : *in.builtin_headers) w.str(bh);
    w.put_u8(in.lx->exc_coro_words);
    u8 flags = (in.lx->alloc_op ? 1 : 0) | (in.lx->restrict_forms ? 2 : 0) | (in.lx->may_alias ? 4 : 0);
    w.put_u8(flags);

    // 5. Active MacroTable delta
    Vec<Pair<u32, const Macro*>> macros;
    if (in.macro_table) {
        const auto* mt = static_cast<const MacroTable*>(in.macro_table);
        for (const auto& [sym, m] : mt->map) {
            if (in.user_macros && !in.user_macros->contains(sym)) continue;
            macros.push_back({sym, &m});
        }
        sort(macros, [](const auto& a, const auto& b) { return a.first < b.first; });
    }
    HdrWriter mw;
    for (const auto& [sym, m] : macros) {
        mw.put_u32(sym);
        mw.put_u8(m->function_like ? 1 : 0);
        mw.put_u8(m->variadic ? 1 : 0);
        mw.put_u32(u32(m->params.size()));
        for (u32 p : m->params) mw.put_u32(p);
        mw.tokens(m->body.data(), m->body.size(), in.str_base);
    }
    w.put_u32(u32(macros.size()));
    w.str(mw.out);

    // 6. Top-level token chunks
    const Vec<Token>& all_toks = in.lx->tokens;
    usize tok_end = all_toks.size();
    if (tok_end > in.tok_base && all_toks[tok_end - 1].kind == Tok::Eof) --tok_end;
    usize ntok = tok_end > in.tok_base ? tok_end - in.tok_base : 0;
    const Token* tdata = ntok ? all_toks.data() + in.tok_base : nullptr;
    Vec<TopChunk> chunks = split_top_chunks(tdata, ntok);
    w.put_u32(u32(ntok));
    w.put_u32(u32(chunks.size()));
    HdrWriter cw;
    Vec<u32> chunk_ends;
    Vec<u32> chunk_flags;
    chunk_ends.reserve(chunks.size());
    chunk_flags.reserve(chunks.size());
    for (const TopChunk& c : chunks) {
        cw.tokens(tdata + c.begin, c.end - c.begin, in.str_base);
        chunk_ends.push_back(u32(cw.out.size()));
        chunk_flags.push_back(c.always_needed ? 1u : 0u);
    }
    for (usize i = 0; i < chunks.size(); ++i) {
        w.put_u32(chunk_ends[i]);
        w.put_u32(chunk_flags[i]);
    }
    w.str(cw.out);
    w.put_u32(0); // sym_index entries (reserved for selective chunk lookup)
    return std::move(w.out);
}

bool load_header_image(const void* data, usize size, HdrImageView& out) {
    out = {};
    if (!data || size < 16 || std::memcmp(data, hdr_magic, 8) != 0) return false;
    out.data = static_cast<const u8*>(data);
    out.size = size;
    HdrReader r{out.data + 8, out.data + size};
    if (r.read_u64() != layout_hash) return false;
    out.nbase = r.read_u32();
    out.n_user_sym = r.read_u32();
    out.sym_blob = r.str();
    usize sym_tab = (usize(out.n_user_sym) + 1) * 4;
    if (!r.need(sym_tab)) return false;
    out.sym_offs = r.p;
    r.p += sym_tab;

    out.n_user_str = r.read_u32();
    out.str_blob = r.str();
    usize str_tab = (usize(out.n_user_str) + 1) * 4;
    if (!r.need(str_tab)) return false;
    out.str_offs = r.p;
    r.p += str_tab;

    out.n_line_map = r.read_u32();
    out.prefix_next_line = r.read_u32();
    out.line_map_ptr = r.p;
    for (u32 i = 0; i < out.n_line_map && r.ok; ++i) {
        r.str();
        r.read_u32();
        r.read_u32();
    }
    if (!r.ok) return false;

    out.prefix_sig = r.str();
    u32 n_bh = r.read_u32();
    out.builtin_headers.reserve(n_bh);
    for (u32 i = 0; i < n_bh && r.ok; ++i) out.builtin_headers.push_back(r.str());
    out.exc_coro_words = r.read_u8();
    out.flags = r.read_u8();
    if (!r.ok) return false;

    out.n_macros = r.read_u32();
    StringView mblob = r.str();
    out.macros_ptr = reinterpret_cast<const u8*>(mblob.data());
    out.macros_end = out.macros_ptr + mblob.size();

    out.total_tokens = r.read_u32();
    out.n_chunks = r.read_u32();
    usize cdir_bytes = usize(out.n_chunks) * 8;
    if (!r.need(cdir_bytes)) return false;
    out.chunks_dir = r.p;
    r.p += cdir_bytes;
    StringView cblob = r.str();
    out.chunks_data = reinterpret_cast<const u8*>(cblob.data());
    out.chunks_end = out.chunks_data + cblob.size();
    out.n_sym_index = r.read_u32();
    out.sym_index_ptr = r.p;
    return r.ok;
}

bool seed_header_image_syms_and_macros(const HdrImageView& img, LexResult& lx, Vec<LineMapEntry>& out_map,
                                       Shared<void>& out_macros) {
    Interner& intr = interner();
    if (intr.size() != img.nbase) return false;
    for (u32 i = 0; i < img.n_user_sym; ++i) {
        u32 a = u32_at(img.sym_offs + 4 * usize(i));
        u32 b = u32_at(img.sym_offs + 4 * usize(i + 1));
        if (b < a || b > img.sym_blob.size()) return false;
        intr.intern(img.sym_blob.substr(a, b - a));
    }
    u32 str_base = u32(lx.strings.size());
    lx.strings.reserve(lx.strings.size() + img.n_user_str);
    for (u32 i = 0; i < img.n_user_str; ++i) {
        u32 a = u32_at(img.str_offs + 4 * usize(i));
        u32 b = u32_at(img.str_offs + 4 * usize(i + 1));
        if (b < a || b > img.str_blob.size()) return false;
        lx.strings.emplace_back(img.str_blob.substr(a, b - a));
    }
    HdrReader lr{img.line_map_ptr, img.data + img.size};
    out_map.reserve(out_map.size() + img.n_line_map);
    for (u32 i = 0; i < img.n_line_map && lr.ok; ++i) {
        StringView file = lr.str();
        u32 first = lr.read_u32();
        u32 orig = lr.read_u32();
        out_map.push_back({String(file), first, orig});
    }
    if (!lr.ok) return false;
    lx.exc_coro_words |= img.exc_coro_words;
    if (img.flags & 1) lx.alloc_op = true;
    if (img.flags & 2) lx.restrict_forms = true;
    if (img.flags & 4) lx.may_alias = true;

    auto mt = std::make_shared<MacroTable>();
    HdrReader mr{img.macros_ptr, img.macros_end};
    for (u32 i = 0; i < img.n_macros && mr.ok; ++i) {
        u32 sym = mr.read_u32();
        Macro m;
        m.function_like = mr.read_u8() != 0;
        m.variadic = mr.read_u8() != 0;
        u32 np = mr.read_u32();
        m.params.reserve(np);
        for (u32 k = 0; k < np && mr.ok; ++k) m.params.push_back(mr.read_u32());
        mr.tokens(m.body, str_base);
        if (mr.ok) mt->map.try_emplace(sym, std::move(m));
    }
    if (!mr.ok) return false;
    out_macros = std::move(mt);
    return true;
}

bool decode_header_image_tokens(const HdrImageView& img, LexResult& lx, u32 str_base, Vec<Token>& out_tokens,
                                const Vec<u8>* /*sym_used*/) {
    (void)lx;
    out_tokens.reserve(out_tokens.size() + img.total_tokens);
    u32 prev_end = 0;
    for (u32 ci = 0; ci < img.n_chunks; ++ci) {
        u32 c_end = u32_at(img.chunks_dir + 8 * usize(ci));
        if (c_end < prev_end || c_end > usize(img.chunks_end - img.chunks_data)) return false;
        HdrReader cr{img.chunks_data + prev_end, img.chunks_data + c_end};
        cr.tokens(out_tokens, str_base);
        if (!cr.ok) return false;
        prev_end = c_end;
    }
    return true;
}

} // namespace Ftl
