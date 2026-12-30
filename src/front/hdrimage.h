// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once

#include "front/lexer.h"

namespace Ftl {

struct HdrImageBuild {
    u32 nbase = 0;
    u32 str_base = 0;
    u32 tok_base = 0;
    u32 prefix_next_line = 1;
    StringView prefix_sig;
    const Vec<String>* builtin_headers = nullptr;
    const Vec<LineMapEntry>* line_map = nullptr;
    const LexResult* lx = nullptr;
    const void* macro_table = nullptr; // const MacroTable*
    const UnorderedSet<u32>* base_macros = nullptr;
};

struct HdrImageView {
    const u8* data = nullptr;
    usize size = 0;
    u32 nbase = 0;
    u32 n_user_sym = 0;
    StringView sym_blob;
    const u8* sym_offs = nullptr;
    u32 n_user_str = 0;
    StringView str_blob;
    const u8* str_offs = nullptr;
    u32 n_line_map = 0;
    const u8* line_map_ptr = nullptr;
    u32 prefix_next_line = 1;
    StringView prefix_sig;
    Vec<StringView> builtin_headers;
    u8 exc_coro_words = 0;
    u8 flags = 0;
    u32 n_macros = 0;
    const u8* macros_ptr = nullptr;
    const u8* macros_end = nullptr;
    u32 n_chunks = 0;
    const u8* chunks_dir = nullptr;
    const u8* chunks_data = nullptr;
    const u8* chunks_end = nullptr;
    u32 n_sym_index = 0;
    const u8* sym_index_ptr = nullptr;
    u32 total_tokens = 0;
};

String write_header_image(const HdrImageBuild& in);
bool load_header_image(const void* data, usize size, HdrImageView& out);
bool seed_header_image_syms_and_macros(const HdrImageView& img, LexResult& lx, Vec<LineMapEntry>& out_map,
                                       Shared<void>& out_macros);
bool decode_header_image_tokens(const HdrImageView& img, LexResult& lx, u32 str_base, Vec<Token>& out_tokens,
                                const Vec<u8>* sym_used = nullptr);

}
