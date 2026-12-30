// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#pragma once
#include "front/ast.h"
#include "ir/ir.h"

namespace Ftl::IR {

inline void (*undefined_vars_hook)() = nullptr;
struct UndefinedUse {
    Func* fn;
    Func* user;
    Function* irf;
};

struct LowerOptions {
    bool lifetime_marks = false;
    bool strict_aliasing = false;
    bool debug = false;
    bool debug_vars = false;
    bool call_scan = false;
    bool nonnull = false;
    bool link = false;
    bool has_dylibs = false;
    bool relocatable = false;
    bool has_native_objs = false;
    const Vec<String>* units = nullptr;
    UnorderedSet<const Func*>* reached = nullptr;
    Vec<UndefinedUse>* undefined = nullptr;
    Vec<Pair<const Var*, Func*>>* undefined_vars = nullptr;
};

[[noreturn]] void report_undefined(Program& prog, const Vec<UndefinedUse>& undefined, const Vec<String>* units);
[[noreturn]] void report_undefined_vars_list(const Vec<Pair<const Var*, Func*>>& uses);

[[nodiscard]] int sysv_words(Type* t, char* w);

[[nodiscard]] Module lower(Program& prog, const LowerOptions& opts);
String cxx_mangle_func(const Func* f);
Function* host_wrapper(Function* f, Function* attach = nullptr, const Func* ast_fn = nullptr, Module* mod = nullptr);

}
