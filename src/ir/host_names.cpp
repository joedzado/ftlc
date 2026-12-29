// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#include "ir/builder.h"
#include "ir/lower.h"
#if defined(FTL_OS_MACOS)
#define FTL_MACOS_C_ABI_AST 1
#include "os/macos/c_abi.h"
#endif

namespace Ftl::IR {

static bool narrow_pointer(const Type* t) { return target_ptr_size == 4 && t->kind == TypeKind::Ptr; }

static void make_dummy_noinline_body(Function* fn) {
    fn->is_runtime = true;
    fn->attrs |= FnAttr::NoInline;
    IRBuilder b(*fn, fn->new_block());
    for (usize k = 0; k < fn->params.size(); ++k) {
        Inst* arg = fn->new_inst(Op::Arg, fn->params[k]);
        arg->imm = i64(k);
        fn->blocks[0]->insert_at(k, arg);
    }
    Inst* bar = b.make(Op::Syscall, Ty::I64);
    bar->imm = asm_imm(AsmOp::Barrier);
    if (fn->ret_ty == Ty::None) {
        b.make(Op::Ret, Ty::None);
    } else if (fn->ret_ty == Ty::I64) {
        b.make(Op::Ret, Ty::None, {bar});
    } else if (fn->ret_ty == Ty::I32) {
        b.make(Op::Ret, Ty::None, {b.make(Op::Trunc, Ty::I32, {bar})});
    } else if (fn->ret_ty == Ty::F64) {
        b.make(Op::Ret, Ty::None, {b.make(Op::Bitcast, Ty::F64, {bar})});
    } else if (fn->ret_ty == Ty::F32) {
        b.make(Op::Ret, Ty::None, {b.make(Op::Bitcast, Ty::F32, {b.make(Op::Trunc, Ty::I32, {bar})})});
    } else {
        b.make(Op::Ret, Ty::None, {b.constant(fn->ret_ty, 0)});
    }
}

Function* host_wrapper(Function* f, Function* attach, const Func* ast_fn, Module* mod) {
    const Type* ft = ast_fn ? ast_fn->ty : nullptr;
#if defined(FTL_OS_MACOS)
    if (ast_fn && mod) {
        Ftl::Macos::CAbiSig sig = Ftl::Macos::CAbiAst::from_func(ast_fn);
        if (sig.valid && sig.needs_shim()) {
            // Plain IR forwarding body so pass_in_registers can freely rewrite f without changing the ABI boundary.
            Function* body = arena().make<Function>();
            body->name = "__ftl_cb_body." + f->name;
            body->params = f->params;
            body->ret_ty = f->ret_ty;
            body->ret_bool = f->ret_bool;
            body->attrs |= FnAttr::NoInline;
            IRBuilder bb(*body, body->new_block());
            Vec<Inst*> ops;
            for (usize k = 0; k < f->params.size(); ++k) {
                Inst* arg = body->new_inst(Op::Arg, f->params[k]);
                arg->imm = i64(k);
                body->blocks[0]->insert_at(k, arg);
                ops.push_back(arg);
            }
            Inst* call = bb.make(Op::Call, f->ret_ty);
            for (Inst* o : ops) call->ops.push_back(o);
            call->callee = f;
            if (f->ret_ty == Ty::None) bb.make(Op::Ret, Ty::None);
            else bb.make(Op::Ret, Ty::None, {call});
            mod->funcs.push_back(body);

            Function* w = arena().make<Function>();
            w->name = "__ftl_export." + f->name;
            w->ret_ty = Ty::None;
            make_dummy_noinline_body(w);
            mod->darwin_export_thunks[w] = {body, f->is_runtime ? nullptr : attach, std::move(sig)};
            return w;
        }
    }
#else
    (void)ast_fn;
    (void)mod;
#endif
    Function* w = arena().make<Function>();
    w->name = "__ftl_export." + f->name;
    w->params = f->params, w->ret_ty = f->ret_ty, w->ret_bool = f->ret_bool;
    IRBuilder b(*w, w->new_block());
    if (attach && !f->is_runtime) b.make(Op::Call, Ty::None)->callee = attach;
    Vec<Inst*> args;
    for (usize k = 0; k < f->params.size(); ++k) {
        bool narrow = arch_info.arch == Arch::A64
            && f->params[k] == Ty::I32;
        bool pointer = ft && k < ft->params.size() && narrow_pointer(ft->params[k]);
        Inst* arg = w->new_inst(Op::Arg, narrow ? w->params[k] = Ty::I64 : pointer ? w->params[k] = Ty::I32 : f->params[k]);
        arg->imm = i64(k);
        w->blocks[0]->insert_at(k, arg);
        args.push_back(narrow ? b.make(Op::Trunc, Ty::I32, {arg}) : pointer ? b.make(Op::ZExt, Ty::I64, {arg}) : arg);
    }
    Inst* call = b.make(Op::Call, f->ret_ty);
    call->callee = f;
    for (Inst* arg : args) call->ops.push_back(arg);
    if (ft && narrow_pointer(ft->base)) w->ret_ty = Ty::I32, call = b.make(Op::Trunc, Ty::I32, {call});
    if (f->ret_ty == Ty::None) b.make(Op::Ret, Ty::None);
    else b.make(Op::Ret, Ty::None, {call});
    return w;
}

void lower_host_names(const Program& prog, Module& mod, Function* (*irf_of)(const Func*)) {
    Vec<Pair<Function*, const Func*>> named;
    for (const auto& [f, names] : prog.host_names)
        if (Function* irf = irf_of(f)) named.push_back({irf, f});
    sort(named, [](const auto& a, const auto& b) { return a.first->name < b.first->name; });
    auto text = [](u32 sym) { return String(interner().name(sym - 1)); };
    for (auto [irf, f] : named) {
        const Array<u32, 3>& names = prog.host_names.at(f);
        if constexpr (!target_os_macos) {
            auto number = [](const Type* t) { return t->is_scalar() && t->size <= 8; };
            bool numbers =
                (f->ty->base->kind == TypeKind::Void || number(f->ty->base)) && std::ranges::all_of(f->ty->params, number);
            if (f->va || !numbers)
                fatal(f->loc, "'{}' is imported or exported: its parameters and result must be numbers or pointers",
                      irf->name);
            if constexpr (target_os_unix) {
                auto code = [](const Type* t) { return t->kind == TypeKind::Ptr && t->base->kind == TypeKind::Func; };
                if (any_of(f->ty->params, code))
                    fatal(
                        f->loc,
                        "'{}' is named to the host: a function pointer of FTLC's is no address the host can call: "
                        "declare the parameter void* and pass the address the system finds for a function with "
                        "export_name ({})",
                        irf->name, arch_info.arch == Arch::A64 ? "dlsym" : "GetProcAddress");
                for (int left[2] = {8, 8}; const Type* t : f->ty->params)
                    if (arch_info.arch == Arch::A64 && --left[t->is_float()] < 0 && t->size < 8)
                        fatal(
                            f->loc, "'{}' is named to the host: a parameter passed on the stack must have 8 bytes",
                            irf->name);
            }
        } else {
#if defined(FTL_OS_MACOS)
            if (f->va || !Ftl::Macos::CAbiAst::from_func(f).valid)
                fatal(f->loc, "'{}' is imported or exported with a non-C-ABI type", irf->name);
#endif
        }
        if (!f->body && (names[0] || names[1])) {
            mod.host_imports[irf] = {names[0] ? text(names[0]) : String("env"), names[1] ? text(names[1]) : irf->name};
            for (usize k = 0; k < f->ty->params.size(); ++k)
                if (narrow_pointer(f->ty->params[k])) irf->params[k] = Ty::I32;
            if (narrow_pointer(f->ty->base)) irf->ret_ty = Ty::I32;
        }
        if (f->body && names[2]) {
            Function* attach = nullptr;
            if constexpr (target_os_macos)
                for (Function* fn : mod.funcs)
                    if (fn->is_runtime && fn->name == "__ftl_host_attach_if_needed") {
                        attach = fn;
                        break;
                    }
            Function* w = host_wrapper(irf, attach, f, &mod);
            mod.funcs.push_back(w);
            mod.host_exports.push_back({w, text(names[2])});
        }
    }
}

} // namespace Ftl::IR
