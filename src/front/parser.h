// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once
#include "front/ast.h"
#include "front/lexer.h"
#include "ir/passes.h"

namespace Ftl {

Program parse(LexResult& lx, usize user_start, bool cxx);

struct ParseSetup {
    const Vec<u8>* main_lines = nullptr;
    const Vec<u8>* foreign_lines = nullptr;
    const Vec<Pair<u32, u32>>* line_reads = nullptr;
    const Vec<Pair<u32, u32>>* foreign_reads = nullptr;
    const Vec<Vec<u32>>* unit_reads = nullptr;
    const Vec<Vec<u32>>* exact_reads = nullptr;
    const Vec<Vec<u32>>* read_after = nullptr;
    const Vec<u8>* unit_langs = nullptr;
    usize c_lib_begin = 0, c_lib_end = 0;
    bool main_optional = false;
    bool shared_lib = false;
    bool cross_shard = false;
    Vec<Pair<int, String>> extra_rt_pipes;
    Vec<String> extra_rt_syms;
    StringSet shard_defined_syms;
    StringSet shard_undef_syms;
    struct ShardInlineVar {
        u32 size = 0;
        u32 align = 8;
        Vec<u8> data;
        Vec<Pair<u32, i64>> self_relocs;
    };
    UnorderedMap<String, ShardInlineVar> shard_inline_vars;
};
extern ParseSetup parse_setup;

void report_unused_functions(const Program& prog, const UnorderedSet<const Func*>& reached);
void report_inline_notes(const Program& prog, Vec<IR::InlineNote> notes);

void set_target_vector_bytes(int bytes);
extern int target_vector_bytes;
extern u64 target_isa_bits;
inline constexpr u64 isa_lowered = u64{1} << 63;
extern u64 (*target_attr_isa)(StringView spec);

}
