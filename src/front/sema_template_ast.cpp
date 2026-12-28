// MIT License, see LICENSE
// Parsed Template Body AST + pure type-level evaluator for unevaluated (decltype) return-type deduction.
// Eliminates Func*/LazyBody/Expr*/Stmt*/Var*/prvalue_temp instantiation for type-level TMP.

namespace Ftl {
namespace {

struct TBody;
struct TStmt;
struct TExpr;
struct TType;

struct TTArg {
    enum class Kind : u8 { Type, Value, Pack };
    TType* ty = nullptr;
    TExpr* expr = nullptr;
    u32 pack_idx = 0;
    Kind kind = Kind::Type;
    bool pack_from_owner = false;
};

struct TType {
    enum class Kind : u8 {
        Concrete,
        TParam,
        OwnerTParam,
        OwnerSelf,
        NestedOfType,
        DecltypeLocal,
        DecltypeExpr,
        TemplateInst,
        NestedTemplateInst,
        CtadPlaceholder,
    };
    Kind kind = Kind::Concrete;
    Type* concrete = nullptr;
    TemplateDef* td = nullptr;
    TType* base = nullptr;
    TExpr* expr = nullptr;
    u32 idx = 0;
    u32 sym = 0;
    SmallVec<TTArg, 4> targs;
};

struct TExpr {
    enum class Kind : u8 {
        ParamRef,
        LocalRef,
        TParamVal,
        OwnerTParamVal,
        OwnerStaticVal,
        IntLit,
        EmptyInit,
        MemberAccess,
        Binary,
        Unary,
        Construct,
        CallDirect,
        CallMemberType,
        TypeTrait,
    };
    i64 ival = 0;
    Type* ty = nullptr;
    TType* tty = nullptr;
    TType* tty2 = nullptr;
    const Entry* entry = nullptr;
    TExpr* a = nullptr;
    TExpr* b = nullptr;
    SmallVec<TTArg, 4> targs;
    SmallVec<TExpr*, 4> args;
    SrcLoc loc{};
    u32 idx = 0;
    u32 sym = 0;
    Kind kind = Kind::IntLit;
    Tok op = Tok::Eof;
    u8 trait_kind = 0; // 1 = is_base_of_v, 2 = is_same_v
    bool braced = false;
};

struct TStmt {
    enum class Kind : u8 { Block, AutoVar, IfConstexpr, Return, ExprStmt };
    Kind kind = Kind::Block;
    SrcLoc loc{};
    u32 name = 0;
    u32 local_idx = 0;
    bool is_constexpr = false;
    TExpr* expr = nullptr;
    TStmt* then_s = nullptr;
    TStmt* else_s = nullptr;
    SmallVec<TStmt*, 4> stmts;
};

struct TBody {
    TStmt* root = nullptr;
    u32 num_locals = 0;
    u32 param_count = 0;
};

struct TBodyParser {
    Parser& ps;
    const Vec<Token>& toks;
    usize p = 0;
    u32 ns_scope = 0;
    Type* cls = nullptr;
    TemplateDef* td = nullptr;
    TemplateDef* owner_tmpl = nullptr;
    Vec<u32> param_syms;
    Vec<u32> tparam_syms;
    Vec<bool> tparam_is_type;
    Vec<bool> tparam_is_pack;
    Vec<u32> owner_tparam_syms;
    Vec<bool> owner_tparam_is_type;
    Vec<bool> owner_tparam_is_pack;
    Vec<Pair<u32, u32>> locals;
    u32 next_local = 0;
    bool ok = true;

    const Token& peek(usize off = 0) const { return toks[min(p + off, toks.size() - 1)]; }
    bool is(Tok k) const { return peek().kind == k; }
    bool accept(Tok k) {
        if (!is(k)) return false;
        ++p;
        return true;
    }
    bool fail() {
        ok = false;
        return false;
    }

    int find_local(u32 sym) const {
        for (usize i = locals.size(); i-- > 0;)
            if (locals[i].first == sym) return int(locals[i].second);
        return -1;
    }
    int find_param(u32 sym) const {
        for (usize i = 0; i < param_syms.size(); ++i)
            if (param_syms[i] == sym) return int(i);
        return -1;
    }
    int find_tparam(u32 sym) const {
        for (usize i = 0; i < tparam_syms.size(); ++i)
            if (tparam_syms[i] == sym) return int(i);
        return -1;
    }
    int find_owner_tparam(u32 sym) const {
        for (usize i = 0; i < owner_tparam_syms.size(); ++i)
            if (owner_tparam_syms[i] == sym) return int(i);
        return -1;
    }

    void skip_attrs() {
        while (is(Tok::LBrack) && peek(1).kind == Tok::LBrack) {
            p += 2;
            int d = 2;
            while (d > 0 && !is(Tok::Eof)) {
                if (is(Tok::LBrack)) ++d;
                else if (is(Tok::RBrack)) --d;
                ++p;
            }
        }
    }

    u32 find_ns(u32 sym) const {
        for (u32 ns = ns_scope;; ns = ps.nss_[ns].parent) {
            if (const Entry* e = ps.lookup_in(ns, sym, false); e && e->kind == EntryKind::Namespace)
                return u32(e->value);
            if (!ns) break;
        }
        return UINT32_MAX;
    }

    const Entry* lookup_ns_chain(u32 sym) const {
        for (u32 ns = ns_scope;; ns = ps.nss_[ns].parent) {
            if (const Entry* e = ps.lookup_in(ns, sym, false)) return e;
            if (!ns) break;
        }
        return nullptr;
    }

    bool parse_targ_list(SmallVec<TTArg, 4>& out) {
        if (!accept(Tok::Lt)) return fail();
        if (accept(Tok::Gt)) return true;
        while (ok) {
            if (is(Tok::Ident) && peek(1).kind == Tok::Ellipsis) {
                u32 sym = peek().sym;
                int ti = find_tparam(sym);
                if (ti >= 0 && tparam_is_pack[ti]) {
                    p += 2;
                    TTArg a;
                    a.kind = TTArg::Kind::Pack;
                    a.pack_idx = u32(ti);
                    a.pack_from_owner = false;
                    out.push_back(a);
                } else if (int oi = find_owner_tparam(sym); oi >= 0 && owner_tparam_is_pack[oi]) {
                    p += 2;
                    TTArg a;
                    a.kind = TTArg::Kind::Pack;
                    a.pack_idx = u32(oi);
                    a.pack_from_owner = true;
                    out.push_back(a);
                } else {
                    return fail();
                }
            } else {
                usize sv = p;
                bool is_val = false;
                if (is(Tok::IntLit) || is(Tok::CharLit) || is(Tok::KwTrue) || is(Tok::KwFalse)
                    || is(Tok::Minus) || is(Tok::Plus) || is(Tok::LParen)) {
                    is_val = true;
                } else if (is(Tok::Ident)) {
                    u32 sym = peek().sym;
                    if (find_local(sym) >= 0) is_val = true;
                    else if (int ti = find_tparam(sym); ti >= 0 && !tparam_is_type[ti]) is_val = true;
                    else if (int oi = find_owner_tparam(sym); oi >= 0 && !owner_tparam_is_type[oi]) is_val = true;
                    else if (cls && cls->is_struct() && cls->sd && (ps.lazy_named(cls->sd, sym), ps.static_slot(cls->sd, sym, false) >= 0)) is_val = true;
                    else if (peek(1).kind == Tok::ColonColon) {
                        if (cls && cls->is_struct() && cls->sd) {
                            if (Type* nt = cls->sd->nested_named(sym); nt && nt->is_enum) is_val = true;
                        }
                        if (!is_val) {
                            if (const Entry* e = lookup_ns_chain(sym);
                                e && e->kind == EntryKind::Type && static_cast<Type*>(e->p)->is_enum)
                                is_val = true;
                        }
                    }
                }
                if (is_val) {
                    TExpr* e = parse_expr(true);
                    if (!ok || !e) return false;
                    TTArg a;
                    a.kind = TTArg::Kind::Value;
                    a.expr = e;
                    out.push_back(a);
                } else {
                    p = sv;
                    TType* t = parse_type();
                    if (!ok || !t) return false;
                    TTArg a;
                    a.kind = TTArg::Kind::Type;
                    a.ty = t;
                    out.push_back(a);
                }
            }
            if (accept(Tok::Comma)) continue;
            if (accept(Tok::Gt)) return true;
            if (is(Tok::Shr)) return fail();
            return fail();
        }
        return false;
    }

    TType* make_ttype(TType::Kind k) {
        TType* t = arena().make<TType>();
        t->kind = k;
        return t;
    }

    TType* parse_type() {
        accept(Tok::KwTypename);
        if (is(Tok::Ident) && peek().sym == S_decltype) {
            ++p;
            if (!accept(Tok::LParen)) return fail(), nullptr;
            if (is(Tok::Ident) && peek(1).kind == Tok::RParen) {
                int li = find_local(peek().sym);
                if (li >= 0) {
                    p += 2;
                    TType* t = make_ttype(TType::Kind::DecltypeLocal);
                    t->idx = u32(li);
                    return t;
                }
            }
            TExpr* inner = parse_expr(false);
            if (!ok || !inner || !accept(Tok::RParen)) return fail(), nullptr;
            TType* t = make_ttype(TType::Kind::DecltypeExpr);
            t->expr = inner;
            return t;
        }
        if (is(Tok::KwChar)) { ++p; TType* t = make_ttype(TType::Kind::Concrete); t->concrete = char_type; return t; }
        if (is(Tok::KwInt)) { ++p; TType* t = make_ttype(TType::Kind::Concrete); t->concrete = int_type; return t; }
        if (is(Tok::KwBool)) { ++p; TType* t = make_ttype(TType::Kind::Concrete); t->concrete = bool_type; return t; }
        if (!is(Tok::Ident)) return fail(), nullptr;

        u32 sym = peek().sym;
        ++p;
        TType* cur = nullptr;
        u32 cur_ns = UINT32_MAX;

        if (int ti = find_tparam(sym); ti >= 0 && tparam_is_type[ti]) {
            cur = make_ttype(TType::Kind::TParam);
            cur->idx = u32(ti);
        } else if (int oi = find_owner_tparam(sym); oi >= 0 && owner_tparam_is_type[oi]) {
            cur = make_ttype(TType::Kind::OwnerTParam);
            cur->idx = u32(oi);
        } else if (owner_tmpl && sym == owner_tmpl->name) {
            if (is(Tok::Lt)) {
                cur = make_ttype(TType::Kind::TemplateInst);
                cur->td = owner_tmpl;
                if (!parse_targ_list(cur->targs)) return nullptr;
            } else {
                cur = make_ttype(TType::Kind::OwnerSelf);
            }
        } else if (cls && cls->is_struct() && cls->sd && cls->sd->nested_named(sym)) {
            cur = make_ttype(TType::Kind::NestedOfType);
            cur->base = make_ttype(TType::Kind::OwnerSelf);
            cur->sym = sym;
        } else if (u32 ns = find_ns(sym); ns != UINT32_MAX && is(Tok::ColonColon)) {
            cur_ns = ns;
        } else if (const Entry* e = lookup_ns_chain(sym)) {
            if (e->kind == EntryKind::Type) {
                cur = make_ttype(TType::Kind::Concrete);
                cur->concrete = static_cast<Type*>(e->p);
            } else if (e->kind == EntryKind::Template) {
                TemplateDef* ctd = static_cast<TemplateDef*>(e->p);
                if (!ctd->is_class) return fail(), nullptr;
                if (is(Tok::Lt)) {
                    cur = make_ttype(TType::Kind::TemplateInst);
                    cur->td = ctd;
                    if (!parse_targ_list(cur->targs)) return nullptr;
                } else {
                    cur = make_ttype(TType::Kind::CtadPlaceholder);
                    cur->td = ctd;
                }
            } else {
                return fail(), nullptr;
            }
        } else {
            return fail(), nullptr;
        }

        while (accept(Tok::ColonColon)) {
            accept(Tok::KwTemplate);
            if (!is(Tok::Ident)) return fail(), nullptr;
            u32 m = peek().sym;
            ++p;
            if (cur_ns != UINT32_MAX) {
                const Entry* e = ps.lookup_in(cur_ns, m, false);
                if (!e) return fail(), nullptr;
                if (e->kind == EntryKind::Namespace) {
                    cur_ns = u32(e->value);
                } else if (e->kind == EntryKind::Type) {
                    cur_ns = UINT32_MAX;
                    cur = make_ttype(TType::Kind::Concrete);
                    cur->concrete = static_cast<Type*>(e->p);
                } else if (e->kind == EntryKind::Template) {
                    cur_ns = UINT32_MAX;
                    TemplateDef* ctd = static_cast<TemplateDef*>(e->p);
                    if (!ctd->is_class) return fail(), nullptr;
                    if (is(Tok::Lt)) {
                        cur = make_ttype(TType::Kind::TemplateInst);
                        cur->td = ctd;
                        if (!parse_targ_list(cur->targs)) return nullptr;
                    } else {
                        cur = make_ttype(TType::Kind::CtadPlaceholder);
                        cur->td = ctd;
                    }
                } else {
                    return fail(), nullptr;
                }
            } else if (cur) {
                if (is(Tok::Lt)) {
                    TType* nt = make_ttype(TType::Kind::NestedTemplateInst);
                    nt->base = cur;
                    nt->sym = m;
                    if (!parse_targ_list(nt->targs)) return nullptr;
                    cur = nt;
                } else {
                    TType* nt = make_ttype(TType::Kind::NestedOfType);
                    nt->base = cur;
                    nt->sym = m;
                    cur = nt;
                }
            } else {
                return fail(), nullptr;
            }
        }
        if (!cur) return fail(), nullptr;
        return cur;
    }

    TExpr* make_texpr(TExpr::Kind k, SrcLoc loc) {
        TExpr* e = arena().make<TExpr>();
        e->kind = k;
        e->loc = loc;
        return e;
    }

    bool parse_arg_list(SmallVec<TExpr*, 4>& out, Tok close_tok) {
        if (accept(close_tok)) return true;
        while (ok) {
            TExpr* a = parse_expr(false);
            if (!ok || !a) return false;
            out.push_back(a);
            if (accept(Tok::Comma)) continue;
            if (accept(close_tok)) return true;
            return fail();
        }
        return false;
    }

    TExpr* parse_primary() {
        SrcLoc loc = peek().loc();
        if (accept(Tok::LParen)) {
            TExpr* e = parse_expr(false);
            if (!ok || !e || !accept(Tok::RParen)) return fail(), nullptr;
            return e;
        }
        if (is(Tok::LBrace) && peek(1).kind == Tok::RBrace) {
            p += 2;
            return make_texpr(TExpr::Kind::EmptyInit, loc);
        }
        if (is(Tok::IntLit)) {
            TExpr* e = make_texpr(TExpr::Kind::IntLit, loc);
            e->ival = i64(peek().ival);
            e->ty = int_type;
            ++p;
            return e;
        }
        if (is(Tok::KwTrue) || is(Tok::KwFalse)) {
            TExpr* e = make_texpr(TExpr::Kind::IntLit, loc);
            e->ival = is(Tok::KwTrue) ? 1 : 0;
            e->ty = bool_type;
            ++p;
            return e;
        }
        if (is(Tok::KwTypename) || (is(Tok::Ident) && peek().sym == S_decltype)) {
            TType* t = parse_type();
            if (!ok || !t) return nullptr;
            bool braced = is(Tok::LBrace);
            if (!accept(braced ? Tok::LBrace : Tok::LParen)) return fail(), nullptr;
            TExpr* e = make_texpr(TExpr::Kind::Construct, loc);
            e->tty = t;
            e->braced = braced;
            if (!parse_arg_list(e->args, braced ? Tok::RBrace : Tok::RParen)) return nullptr;
            return e;
        }
        if (!is(Tok::Ident)) return fail(), nullptr;

        u32 sym = peek().sym;

        static const u32 sym_std = interner().intern("std");
        static const u32 sym_is_base_of_v = interner().intern("is_base_of_v");
        static const u32 sym_is_same_v = interner().intern("is_same_v");
        if (sym == sym_std && peek(1).kind == Tok::ColonColon && peek(2).kind == Tok::Ident
            && (peek(2).sym == sym_is_base_of_v || peek(2).sym == sym_is_same_v) && peek(3).kind == Tok::Lt) {
            u8 tk = peek(2).sym == sym_is_base_of_v ? 1 : 2;
            p += 4;
            TType* t1 = parse_type();
            if (!ok || !t1 || !accept(Tok::Comma)) return fail(), nullptr;
            TType* t2 = parse_type();
            if (!ok || !t2 || !accept(Tok::Gt)) return fail(), nullptr;
            TExpr* e = make_texpr(TExpr::Kind::TypeTrait, loc);
            e->trait_kind = tk;
            e->tty = t1;
            e->tty2 = t2;
            return e;
        }

        if (int li = find_local(sym); li >= 0 && peek(1).kind != Tok::ColonColon) {
            ++p;
            TExpr* e = make_texpr(TExpr::Kind::LocalRef, loc);
            e->idx = u32(li);
            return e;
        }
        if (int pi = find_param(sym); pi >= 0 && peek(1).kind != Tok::ColonColon) {
            ++p;
            TExpr* e = make_texpr(TExpr::Kind::ParamRef, loc);
            e->idx = u32(pi);
            return e;
        }
        if (int ti = find_tparam(sym); ti >= 0 && !tparam_is_type[ti] && peek(1).kind != Tok::ColonColon) {
            ++p;
            TExpr* e = make_texpr(TExpr::Kind::TParamVal, loc);
            e->idx = u32(ti);
            return e;
        }
        if (int oi = find_owner_tparam(sym); oi >= 0 && !owner_tparam_is_type[oi] && peek(1).kind != Tok::ColonColon) {
            ++p;
            TExpr* e = make_texpr(TExpr::Kind::OwnerTParamVal, loc);
            e->idx = u32(oi);
            return e;
        }
        if (cls && cls->is_struct() && cls->sd && peek(1).kind != Tok::ColonColon
            && (ps.lazy_named(cls->sd, sym), ps.static_slot(cls->sd, sym, false) >= 0)) {
            ++p;
            TExpr* e = make_texpr(TExpr::Kind::OwnerStaticVal, loc);
            e->sym = sym;
            return e;
        }

        if (cls && cls->is_struct() && cls->sd && peek(1).kind != Tok::ColonColon
            && (!ps.member_templates_named(cls->sd, sym).empty() || !ps.methods_named(cls->sd, sym).empty())) {
            ++p;
            SmallVec<TTArg, 4> targs;
            if (is(Tok::Lt) && !parse_targ_list(targs)) return nullptr;
            if (!accept(Tok::LParen)) return fail(), nullptr;
            TExpr* e = make_texpr(TExpr::Kind::CallMemberType, loc);
            e->tty = make_ttype(TType::Kind::OwnerSelf);
            e->sym = sym;
            e->targs = std::move(targs);
            if (!parse_arg_list(e->args, Tok::RParen)) return nullptr;
            return e;
        }

        usize sv = p;
        u32 ns = find_ns(sym);
        if (ns != UINT32_MAX && peek(1).kind == Tok::ColonColon) {
            p += 2;
            while (is(Tok::Ident) && peek(1).kind == Tok::ColonColon) {
                const Entry* e = ps.lookup_in(ns, peek().sym, false);
                if (!e || e->kind != EntryKind::Namespace) break;
                ns = u32(e->value);
                p += 2;
            }
            if (!is(Tok::Ident)) return fail(), nullptr;
            u32 m = peek().sym;
            const Entry* e = ps.lookup_in(ns, m, false);
            if (e && (e->kind == EntryKind::Func || (e->kind == EntryKind::Template && !static_cast<TemplateDef*>(e->p)->is_class))) {
                ++p;
                SmallVec<TTArg, 4> targs;
                if (is(Tok::Lt) && !parse_targ_list(targs)) return nullptr;
                if (!accept(Tok::LParen)) return fail(), nullptr;
                TExpr* c = make_texpr(TExpr::Kind::CallDirect, loc);
                c->entry = e;
                c->sym = m;
                c->targs = std::move(targs);
                if (!parse_arg_list(c->args, Tok::RParen)) return nullptr;
                return c;
            }
            if (e && e->kind == EntryKind::Type && static_cast<Type*>(e->p)->is_enum && peek(1).kind == Tok::ColonColon) {
                p += 2;
                if (!is(Tok::Ident)) return fail(), nullptr;
                u32 ev = peek().sym;
                ++p;
                Type* et = static_cast<Type*>(e->p);
                for (const auto& [en, val] : ps.enum_def(et)->scope) {
                    if (en == ev) {
                        TExpr* lit = make_texpr(TExpr::Kind::IntLit, loc);
                        lit->ival = val;
                        lit->ty = et;
                        return lit;
                    }
                }
                return fail(), nullptr;
            }
            p = sv;
        }

        if (peek(1).kind != Tok::ColonColon) {
            if (const Entry* e = lookup_ns_chain(sym);
                e && (e->kind == EntryKind::Func || (e->kind == EntryKind::Template && !static_cast<TemplateDef*>(e->p)->is_class))) {
                ++p;
                SmallVec<TTArg, 4> targs;
                if (is(Tok::Lt) && !parse_targ_list(targs)) return nullptr;
                if (!accept(Tok::LParen)) return fail(), nullptr;
                TExpr* c = make_texpr(TExpr::Kind::CallDirect, loc);
                c->entry = e;
                c->sym = sym;
                c->targs = std::move(targs);
                if (!parse_arg_list(c->args, Tok::RParen)) return nullptr;
                return c;
            }
        }

        p = sv;
        if (peek(1).kind == Tok::ColonColon) {
            Type* et = nullptr;
            if (cls && cls->is_struct() && cls->sd) {
                if (Type* nt = cls->sd->nested_named(sym); nt && nt->is_enum) et = nt;
            }
            if (!et) {
                if (const Entry* e = lookup_ns_chain(sym); e && e->kind == EntryKind::Type && static_cast<Type*>(e->p)->is_enum)
                    et = static_cast<Type*>(e->p);
            }
            if (et) {
                p += 2;
                if (!is(Tok::Ident)) return fail(), nullptr;
                u32 ev = peek().sym;
                ++p;
                if (const auto* ed = ps.enum_def(et)) {
                    for (const auto& [en, val] : ed->scope) {
                        if (en == ev) {
                            TExpr* lit = make_texpr(TExpr::Kind::IntLit, loc);
                            lit->ival = val;
                            lit->ty = et;
                            return lit;
                        }
                    }
                }
                return fail(), nullptr;
            }
        }

        TType* t = parse_type();
        if (!ok || !t) return nullptr;
        if (is(Tok::LParen) && (t->kind == TType::Kind::NestedOfType || t->kind == TType::Kind::NestedTemplateInst)) {
            bool is_call = true;
            if (t->kind == TType::Kind::NestedTemplateInst) {
                if (t->base && (t->base->kind == TType::Kind::OwnerSelf || (t->base->kind == TType::Kind::TemplateInst && t->base->td == owner_tmpl))
                    && cls && cls->is_struct() && cls->sd) {
                    const auto& mts = ps.member_templates_named(cls->sd, t->sym);
                    if (!mts.empty() && mts[0]->is_class) is_call = false;
                }
            }
            if (is_call) {
                ++p;
                TExpr* c = make_texpr(TExpr::Kind::CallMemberType, loc);
                c->tty = t->base;
                c->sym = t->sym;
                if (t->kind == TType::Kind::NestedTemplateInst) c->targs = std::move(t->targs);
                if (!parse_arg_list(c->args, Tok::RParen)) return nullptr;
                return c;
            }
        }
        bool braced = is(Tok::LBrace);
        if (!accept(braced ? Tok::LBrace : Tok::LParen)) return fail(), nullptr;
        TExpr* c = make_texpr(TExpr::Kind::Construct, loc);
        c->tty = t;
        c->braced = braced;
        if (!parse_arg_list(c->args, braced ? Tok::RBrace : Tok::RParen)) return nullptr;
        return c;
    }

    TExpr* parse_postfix() {
        TExpr* e = parse_primary();
        if (!ok || !e) return nullptr;
        while (accept(Tok::Dot)) {
            if (!is(Tok::Ident) || peek(1).kind == Tok::LParen) return fail(), nullptr;
            TExpr* m = make_texpr(TExpr::Kind::MemberAccess, peek().loc());
            m->a = e;
            m->sym = peek().sym;
            ++p;
            e = m;
        }
        return e;
    }

    TExpr* parse_unary() {
        if (is(Tok::Bang) || is(Tok::Minus) || is(Tok::Plus)) {
            Tok op = peek().kind;
            SrcLoc loc = peek().loc();
            ++p;
            TExpr* a = parse_unary();
            if (!ok || !a) return nullptr;
            TExpr* u = make_texpr(TExpr::Kind::Unary, loc);
            u->op = op;
            u->a = a;
            return u;
        }
        return parse_postfix();
    }

    TExpr* parse_add() {
        TExpr* lhs = parse_unary();
        if (!ok || !lhs) return nullptr;
        while (is(Tok::Plus) || is(Tok::Minus)) {
            Tok op = peek().kind;
            SrcLoc loc = peek().loc();
            ++p;
            TExpr* rhs = parse_unary();
            if (!ok || !rhs) return nullptr;
            TExpr* b = make_texpr(TExpr::Kind::Binary, loc);
            b->op = op;
            b->a = lhs;
            b->b = rhs;
            lhs = b;
        }
        return lhs;
    }

    TExpr* parse_expr(bool in_targ) {
        TExpr* lhs = parse_add();
        if (!ok || !lhs) return nullptr;
        if (!in_targ && (is(Tok::Lt) || is(Tok::Le) || is(Tok::Gt) || is(Tok::Ge) || is(Tok::EqEq) || is(Tok::Ne))) {
            Tok op = peek().kind;
            SrcLoc loc = peek().loc();
            ++p;
            TExpr* rhs = parse_add();
            if (!ok || !rhs) return nullptr;
            TExpr* b = make_texpr(TExpr::Kind::Binary, loc);
            b->op = op;
            b->a = lhs;
            b->b = rhs;
            lhs = b;
        }
        return lhs;
    }

    TStmt* parse_stmt() {
        skip_attrs();
        SrcLoc loc = peek().loc();
        if (is(Tok::LBrace)) return parse_block();
        if (accept(Tok::KwReturn)) {
            TStmt* s = arena().make<TStmt>();
            s->kind = TStmt::Kind::Return;
            s->loc = loc;
            if (!is(Tok::Semi)) {
                s->expr = parse_expr(false);
                if (!ok || !s->expr) return nullptr;
            }
            if (!accept(Tok::Semi)) return fail(), nullptr;
            return s;
        }
        if (is(Tok::KwIf) && peek(1).kind == Tok::KwConstexpr) {
            p += 2;
            if (!accept(Tok::LParen)) return fail(), nullptr;
            TExpr* cond = parse_expr(false);
            if (!ok || !cond || !accept(Tok::RParen)) return fail(), nullptr;
            usize lmark = locals.size();
            TStmt* ts = parse_stmt();
            locals.resize(lmark);
            if (!ok || !ts) return nullptr;
            TStmt* es = nullptr;
            if (accept(Tok::KwElse)) {
                es = parse_stmt();
                locals.resize(lmark);
                if (!ok || !es) return nullptr;
            }
            TStmt* s = arena().make<TStmt>();
            s->kind = TStmt::Kind::IfConstexpr;
            s->loc = loc;
            s->expr = cond;
            s->then_s = ts;
            s->else_s = es;
            return s;
        }
        bool is_ce = accept(Tok::KwConstexpr);
        if (accept(Tok::KwAuto)) {
            if (!is(Tok::Ident)) return fail(), nullptr;
            u32 name = peek().sym;
            ++p;
            if (!accept(Tok::Assign)) return fail(), nullptr;
            TExpr* init = parse_expr(false);
            if (!ok || !init || !accept(Tok::Semi)) return fail(), nullptr;
            u32 lidx = next_local++;
            locals.push_back({name, lidx});
            TStmt* s = arena().make<TStmt>();
            s->kind = TStmt::Kind::AutoVar;
            s->loc = loc;
            s->name = name;
            s->local_idx = lidx;
            s->is_constexpr = is_ce;
            s->expr = init;
            return s;
        }
        return fail(), nullptr;
    }

    TStmt* parse_block() {
        SrcLoc loc = peek().loc();
        if (!accept(Tok::LBrace)) return fail(), nullptr;
        TStmt* b = arena().make<TStmt>();
        b->kind = TStmt::Kind::Block;
        b->loc = loc;
        usize lmark = locals.size();
        while (ok && !is(Tok::RBrace) && !is(Tok::Eof)) {
            TStmt* s = parse_stmt();
            if (!ok || !s) return nullptr;
            b->stmts.push_back(s);
        }
        locals.resize(lmark);
        if (!accept(Tok::RBrace)) return fail(), nullptr;
        return b;
    }

    TBody* parse() {
        TStmt* root = parse_block();
        if (!ok || !root) return nullptr;
        TBody* tb = arena().make<TBody>();
        tb->root = root;
        tb->num_locals = next_local;
        tb->param_count = u32(param_syms.size());
        return tb;
    }
};

// Pure type-level evaluator: computes return Type* of an auto-return template body without creating Func*/Expr*/Stmt*/Var*
struct TypeOnlyEval {
    Parser& ps;
    Type* cls;
    TemplateDef* td;
    const Vec<TArg>& targs_in; // indexed by td->params index
    const ThinVec<PlainPair<u32, TArg>>* owner_bindings;
    const SmallVec<Type*, 8>& param_types;
    SmallVec<Type*, 16> local_types;
    SmallVec<TArg, 16> local_vals;
    SmallVec<bool, 16> has_local_val;
    Type* ret_type = nullptr;
    u32 depth = 0;
    bool ok = true;

    bool fail() {
        ok = false;
        return false;
    }

    static Expr make_dummy_expr(Type* ty, SrcLoc loc) {
        Expr e{};
        e.kind = ExprKind::Int;
        e.ty = ty;
        e.loc = loc;
        return e;
    }

    // Parse/cache TBody for any TemplateDef* (using its FastFuncSig param names + body_pos)
    TBody* get_tbody_for_td(TemplateDef* ctd, Type* ccls) {
        if (!ctd || ctd->fast_sig_state != 1 || !ctd->fast_sig) return nullptr;
        const auto* fs = ctd->fast_sig;
        usize body_pos = fs->body_pos;
        if (body_pos >= ps.toks_.size()) return nullptr;
        if (ps.toks_[body_pos].kind == Tok::LazyBody) body_pos = ps.materialize_lazy(body_pos);
        if (ps.toks_[body_pos].kind != Tok::LBrace) return nullptr;
        TemplateDef* owner_tmpl = (ccls && ccls->is_struct() && ccls->sd) ? ccls->sd->tmpl : nullptr;
        u64 cache_key = u64(body_pos) | (reinterpret_cast<uptr>(owner_tmpl) << 24);
        auto it = ps.tbody_cache_.find(cache_key);
        if (it != ps.tbody_cache_.end()) return it->second;
        u32 cns = (ccls && ccls->is_struct() && ccls->sd) ? ccls->sd->ns : ctd->ns;
        TBodyParser bp{ps, ps.toks_, body_pos, cns, ccls, ctd, owner_tmpl};
        for (u32 sym : fs->param_names) bp.param_syms.push_back(sym);
        for (const TParamDef& tp : ctd->params) {
            bp.tparam_syms.push_back(tp.sym);
            bp.tparam_is_type.push_back(tp.is_type);
            bp.tparam_is_pack.push_back(tp.is_pack);
        }
        if (owner_tmpl) {
            for (const TParamDef& tp : owner_tmpl->params) {
                bp.owner_tparam_syms.push_back(tp.sym);
                bp.owner_tparam_is_type.push_back(tp.is_type);
                bp.owner_tparam_is_pack.push_back(tp.is_pack);
            }
        }
        TBody* tb = bp.parse();
        ps.tbody_cache_.emplace(cache_key, tb);
        return tb;
    }

    // Recursively evaluate a callee template's return type directly without instantiating Func*
    Type* eval_callee_template(TemplateDef* ctd, Type* ccls, const Vec<TArg>& bound, const SmallVec<Type*, 8>& arg_tys) {
        if (depth > 256) return fail(), nullptr;
        // Fast case 1: explicit non-auto return type in td->pattern -> substitute directly!
        if (ctd->pattern && ctd->pattern->kind == TypeKind::Func) {
            Type* rb = ctd->pattern->base;
            if (rb && rb != void_type && rb != ps.auto_ret_ && rb != ps.auto_ref_ret_ && rb != ps.decltype_auto_ret_
                && ps.can_fast_subst(rb, ctd)) {
                Type* r = ps.subst_sig_type(rb, ctd, bound);
                if (r) return r;
            }
        }
        // Fast case 2: auto return type with cached TBody -> recurse purely at type level!
        if (TBody* tb = get_tbody_for_td(ctd, ccls)) {
            const ThinVec<PlainPair<u32, TArg>>* ob =
                (ccls && ccls->is_struct() && ccls->sd) ? &ccls->sd->bindings : nullptr;
            Override sv_cls(ps.cur_class_, ccls);
            Override sv_ns(ps.cur_ns_, (ccls && ccls->is_struct() && ccls->sd) ? ccls->sd->ns : ctd->ns);
            TypeOnlyEval sub{ps, ccls, ctd, bound, ob, arg_tys};
            sub.depth = depth + 1;
            sub.local_types.assign(tb->num_locals, nullptr);
            sub.local_vals.resize(tb->num_locals);
            sub.has_local_val.assign(tb->num_locals, false);
            if (sub.eval_stmt(tb->root) && sub.ret_type) return sub.ret_type;
        }
        return nullptr;
    }

    bool eval_targ_list(const SmallVec<TTArg, 4>& in, Vec<TArg>& out) {
        out.reserve(in.size());
        for (const TTArg& a : in) {
            if (a.kind == TTArg::Kind::Pack) {
                Type* pk = nullptr;
                if (a.pack_from_owner) {
                    if (!owner_bindings || a.pack_idx >= owner_bindings->size()) return fail();
                    pk = (*owner_bindings)[a.pack_idx].second.ty;
                } else {
                    if (a.pack_idx >= targs_in.size()) return fail();
                    pk = targs_in[a.pack_idx].ty;
                }
                if (!pk || !is_arg_pack(pk)) return fail();
                for (Type* el : pk->params) {
                    if (el->ntv && !el->nt_obj() && !el->nt_fn() && !el->vph) {
                        TArg v;
                        v.value = el->count;
                        v.vty = el->base;
                        out.push_back(v);
                    } else {
                        out.push_back(TArg{el, 0});
                    }
                }
            } else if (a.kind == TTArg::Kind::Type) {
                Type* t = eval_type(a.ty);
                if (!ok || !t) return fail();
                out.push_back(TArg{t, 0});
            } else {
                TArg v;
                if (!eval_const_targ(a.expr, v)) return fail();
                out.push_back(v);
            }
        }
        return true;
    }

    bool eval_const_targ(const TExpr* e, TArg& out) {
        if (!e) return fail();
        switch (e->kind) {
            case TExpr::Kind::IntLit:
                out = TArg{nullptr, e->ival};
                out.vty = (e->ty && e->ty->is_enum) ? e->ty : nullptr;
                return true;
            case TExpr::Kind::TParamVal:
                if (e->idx >= targs_in.size()) return fail();
                out = targs_in[e->idx];
                return true;
            case TExpr::Kind::OwnerTParamVal:
                if (!owner_bindings || e->idx >= owner_bindings->size()) return fail();
                out = (*owner_bindings)[e->idx].second;
                return true;
            case TExpr::Kind::OwnerStaticVal: {
                if (!cls || !cls->is_struct() || !cls->sd) return fail();
                ps.lazy_named(cls->sd, e->sym);
                i64 slot = ps.static_slot(cls->sd, e->sym, false);
                if (slot < 0) return fail();
                Var* g = cls->sd->statics[usize(slot)].second;
                if (!g || !g->ty || !g->ty->is_class()) return fail();
                out = TArg{};
                out.set_obj(g);
                return true;
            }
            case TExpr::Kind::LocalRef:
                if (e->idx >= has_local_val.size() || !has_local_val[e->idx]) return fail();
                out = local_vals[e->idx];
                return true;
            case TExpr::Kind::Binary: {
                TArg la, ra;
                if (!eval_const_targ(e->a, la) || !eval_const_targ(e->b, ra)) return false;
                if (la.obj() || ra.obj() || la.ty || ra.ty) return fail();
                i64 v = 0;
                switch (e->op) {
                    case Tok::Plus: v = la.value + ra.value; break;
                    case Tok::Minus: v = la.value - ra.value; break;
                    case Tok::Lt: v = la.value < ra.value; break;
                    case Tok::Le: v = la.value <= ra.value; break;
                    case Tok::Gt: v = la.value > ra.value; break;
                    case Tok::Ge: v = la.value >= ra.value; break;
                    case Tok::EqEq: v = la.value == ra.value; break;
                    case Tok::Ne: v = la.value != ra.value; break;
                    default: return fail();
                }
                out = TArg{nullptr, v};
                out.vty = (e->op == Tok::Plus || e->op == Tok::Minus) ? (la.vty ? la.vty : ulong_type) : bool_type;
                return true;
            }
            case TExpr::Kind::Unary: {
                TArg la;
                if (!eval_const_targ(e->a, la) || la.obj() || la.ty) return fail();
                i64 v = e->op == Tok::Bang ? !la.value : e->op == Tok::Minus ? -la.value : la.value;
                out = TArg{nullptr, v};
                out.vty = e->op == Tok::Bang ? bool_type : la.vty;
                return true;
            }
            case TExpr::Kind::TypeTrait: {
                Type* t1 = eval_type(e->tty);
                Type* t2 = eval_type(e->tty2);
                if (!ok || !t1 || !t2) return fail();
                bool res = e->trait_kind == 1
                    ? (t1->is_struct() && t2->is_struct() && (t1->sd == t2->sd || ps.is_base_of(t1, t2, nullptr)))
                    : ps.same_type(t1, t2);
                out = TArg{nullptr, res ? 1 : 0};
                out.vty = bool_type;
                return true;
            }
            default: return fail();
        }
    }

    Type* eval_type(const TType* t) {
        if (!t) return fail(), nullptr;
        switch (t->kind) {
            case TType::Kind::Concrete: return t->concrete;
            case TType::Kind::TParam:
                if (t->idx >= targs_in.size() || !targs_in[t->idx].ty) return fail(), nullptr;
                return targs_in[t->idx].ty;
            case TType::Kind::OwnerTParam:
                if (!owner_bindings || t->idx >= owner_bindings->size() || !(*owner_bindings)[t->idx].second.ty)
                    return fail(), nullptr;
                return (*owner_bindings)[t->idx].second.ty;
            case TType::Kind::OwnerSelf:
                return cls;
            case TType::Kind::DecltypeLocal:
                if (t->idx >= local_types.size() || !local_types[t->idx]) return fail(), nullptr;
                return local_types[t->idx];
            case TType::Kind::DecltypeExpr: {
                Type* r = eval_expr_type(t->expr);
                if (!ok || !r) return fail(), nullptr;
                return r->kind == TypeKind::Ref && r->copy_in ? r->base : r;
            }
            case TType::Kind::NestedOfType: {
                Type* base = eval_type(t->base);
                if (!ok || !base || !base->is_struct() || !base->sd) return fail(), nullptr;
                ps.complete_lazy(base);
                Type* nt = base->sd->nested_named(t->sym);
                if (!nt) return fail(), nullptr;
                return nt;
            }
            case TType::Kind::TemplateInst: {
                Vec<TArg> targs;
                if (!eval_targ_list(t->targs, targs)) return nullptr;
                Type* r = ps.instantiate_class(t->td, std::move(targs));
                if (!r) return fail(), nullptr;
                return r;
            }
            case TType::Kind::NestedTemplateInst: {
                Type* base = eval_type(t->base);
                if (!ok || !base || !base->is_struct() || !base->sd) return fail(), nullptr;
                ps.complete_lazy(base);
                const auto& mts = ps.member_templates_named(base->sd, t->sym);
                TemplateDef* mtd = nullptr;
                for (TemplateDef* m : mts)
                    if (m->is_class) { mtd = m; break; }
                if (!mtd) return fail(), nullptr;
                Vec<TArg> targs;
                if (!eval_targ_list(t->targs, targs)) return nullptr;
                Type* r = ps.instantiate_class(mtd, std::move(targs));
                if (!r) return fail(), nullptr;
                return r;
            }
            case TType::Kind::CtadPlaceholder: {
                Type* ph = ps.dep_type();
                ph->tmpl = t->td;
                ph->count = Type::ctad_count;
                return ph;
            }
        }
        return fail(), nullptr;
    }

    Type* eval_expr_type(const TExpr* e) {
        if (!e) return fail(), nullptr;
        switch (e->kind) {
            case TExpr::Kind::ParamRef:
                if (e->idx >= param_types.size()) return fail(), nullptr;
                return param_types[e->idx];
            case TExpr::Kind::LocalRef:
                if (e->idx >= local_types.size() || !local_types[e->idx]) return fail(), nullptr;
                return local_types[e->idx];
            case TExpr::Kind::IntLit:
                return e->ty ? e->ty : int_type;
            case TExpr::Kind::TParamVal:
            case TExpr::Kind::OwnerTParamVal:
            case TExpr::Kind::OwnerStaticVal: {
                TArg v;
                if (!eval_const_targ(e, v)) return nullptr;
                if (v.obj()) return v.obj()->ty;
                if (v.ty) return fail(), nullptr;
                return v.vty ? v.vty : ulong_type;
            }
            case TExpr::Kind::EmptyInit:
                return fail(), nullptr;
            case TExpr::Kind::MemberAccess: {
                Type* ot = eval_expr_type(e->a);
                if (!ok || !ot) return fail(), nullptr;
                ot = Parser::unref(ot);
                if (!ot->is_struct() || !ot->sd) return fail(), nullptr;
                ps.complete_lazy(ot);
                u32 off = 0;
                const VBase* via = nullptr;
                if (const Field* fld = ps.find_field(ot, e->sym, &off, &via); fld && !via) return fld->ty;
                ps.lazy_named(ot->sd, e->sym);
                if (i64 slot = ps.static_slot(ot->sd, e->sym, false); slot >= 0) {
                    if (Var* g = ot->sd->statics[usize(slot)].second) return g->ty;
                }
                return fail(), nullptr;
            }
            case TExpr::Kind::TypeTrait:
                return bool_type;
            case TExpr::Kind::Binary:
            case TExpr::Kind::Unary: {
                TArg v;
                if (eval_const_targ(e, v) && !v.obj() && !v.ty) return v.vty ? v.vty : int_type;
                return fail(), nullptr;
            }
            case TExpr::Kind::Construct: {
                if (e->tty->kind == TType::Kind::CtadPlaceholder) {
                    Vec<Expr> storage;
                    Vec<Expr*> dargs;
                    storage.reserve(e->args.size());
                    dargs.reserve(e->args.size());
                    for (const TExpr* a : e->args) {
                        Type* at = eval_expr_type(a);
                        if (!ok || !at) return nullptr;
                        storage.push_back(make_dummy_expr(Types::unqual(Parser::unref(at)), a->loc));
                        dargs.push_back(&storage.back());
                    }
                    Type* ph = eval_type(e->tty);
                    Type* r = ps.ctad_deduce_class(ph, dargs, e->loc, !e->braced, false);
                    if (!r) return fail(), nullptr;
                    return r;
                }
                // Non-CTAD constructor: its type IS eval_type(e->tty)!
                return eval_type(e->tty);
            }
            case TExpr::Kind::CallDirect: {
                Vec<TArg> explicit_targs;
                if (!e->targs.empty() && !eval_targ_list(e->targs, explicit_targs)) return nullptr;
                SmallVec<Type*, 8> arg_tys;
                Vec<Expr> storage;
                Vec<Expr*> dargs;
                arg_tys.reserve(e->args.size());
                storage.reserve(e->args.size());
                dargs.reserve(e->args.size());
                for (const TExpr* a : e->args) {
                    Type* at = eval_expr_type(a);
                    if (!ok || !at) return nullptr;
                    Type* uat = Types::unqual(Parser::unref(at));
                    arg_tys.push_back(uat);
                    storage.push_back(make_dummy_expr(uat, a->loc));
                    dargs.push_back(&storage.back());
                }
                if (e->entry->kind == EntryKind::Template) {
                    TemplateDef* first = static_cast<TemplateDef*>(e->entry->p);
                    // Fast path when no plain overloads match and exactly one template deduces
                    bool has_plain = !explicit_targs.empty() ? false : (first->plain != nullptr);
                    if (!has_plain) {
                        TemplateDef* matched = nullptr;
                        Vec<TArg> matched_bound;
                        int n_match = 0;
                        for (TemplateDef* ctd = first; ctd; ctd = ctd->next) {
                            if (ps.ruled_out(ctd, dargs)) continue;
                            Vec<TArg> b = explicit_targs;
                            if (ps.deduce(ctd, dargs, b)) {
                                ++n_match;
                                if (n_match == 1) matched = ctd, matched_bound = std::move(b);
                                else break;
                            }
                        }
                        if (n_match == 1 && matched) {
                            if (Type* r = eval_callee_template(matched, nullptr, matched_bound, arg_tys)) return r;
                        }
                    }
                }
                Expr* ex = ps.call_overload_set_impl(e->entry, dargs, explicit_targs.empty() ? nullptr : &explicit_targs, e->loc);
                if (!ex || !ex->ty) return fail(), nullptr;
                return Types::unqual(Parser::unref(ex->ty));
            }
            case TExpr::Kind::CallMemberType: {
                Type* target_cls = eval_type(e->tty);
                if (!ok || !target_cls || !target_cls->is_struct() || !target_cls->sd) return fail(), nullptr;
                ps.complete_lazy(target_cls);
                Vec<TArg> explicit_targs;
                if (!e->targs.empty() && !eval_targ_list(e->targs, explicit_targs)) return nullptr;
                SmallVec<Type*, 8> arg_tys;
                Vec<Expr> storage;
                Vec<Expr*> dargs;
                arg_tys.reserve(e->args.size());
                storage.reserve(e->args.size());
                dargs.reserve(e->args.size());
                for (const TExpr* a : e->args) {
                    Type* at = eval_expr_type(a);
                    if (!ok || !at) return nullptr;
                    Type* uat = Types::unqual(Parser::unref(at));
                    arg_tys.push_back(uat);
                    storage.push_back(make_dummy_expr(uat, a->loc));
                    dargs.push_back(&storage.back());
                }
                if (!explicit_targs.empty()) {
                    const auto& mts = ps.member_templates_named(target_cls->sd, e->sym);
                    if (mts.empty()) return fail(), nullptr;
                    TemplateDef* matched = nullptr;
                    Vec<TArg> matched_bound;
                    int n_match = 0;
                    for (TemplateDef* mtd : mts) {
                        if (ps.ruled_out(mtd, dargs)) continue;
                        Vec<TArg> b = explicit_targs;
                        if (ps.deduce(mtd, dargs, b)) {
                            ++n_match;
                            if (n_match == 1) matched = mtd, matched_bound = std::move(b);
                            else break;
                        }
                    }
                    if (n_match == 1 && matched) {
                        if (Type* r = eval_callee_template(matched, target_cls, matched_bound, arg_tys)) return r;
                    }
                    Func* fn = ps.member_template_for(mts, dargs, explicit_targs, nullptr, e->loc);
                    if (!fn) return fail(), nullptr;
                    ps.deduce_ret_now(fn);
                    return Types::unqual(Parser::unref(fn->ty->base));
                }
                // No explicit template args (e.g. Actions::apply or grammar::rule)
                const auto& plain = ps.methods_named_plain(target_cls->sd, e->sym);
                const auto& mts = ps.member_templates_named(target_cls->sd, e->sym);
                if (plain.empty() && !mts.empty() && target_cls->sd->bases.empty()) {
                    // Pure member-template dispatch (e.g. pcre_actions::apply!)
                    const Vec<TemplateDef*>* cand_tds = &mts;
                    Vec<TemplateDef*> narrowed;
                    if (mts.size() >= 16 && !dargs.empty() && target_cls->sd->complete && !ps.ctor_defaults_changed_) {
                        Type* a0 = arg_tys[0];
                        if (a0->is_struct() && a0->sd && !a0->sd->lazy && a0->sd->complete && a0->sd->bases.empty()
                            && ps.lacks_conversions(a0)) {
                            MethodIndex* ix = target_cls->sd->method_index;
                            auto& ai = ix->tmpl_by_arg0[e->sym];
                            if (ai.n == mts.size()) {
                                if (auto it = ai.exact.find(a0->sd); it != ai.exact.end())
                                    narrowed.insert(narrowed.end(), it->second.begin(), it->second.end());
                                narrowed.insert(narrowed.end(), ai.other.begin(), ai.other.end());
                                cand_tds = &narrowed;
                            }
                        }
                    }
                    TemplateDef* matched = nullptr;
                    Vec<TArg> matched_bound;
                    int n_match = 0;
                    for (TemplateDef* mtd : *cand_tds) {
                        if (ps.ruled_out(mtd, dargs)) continue;
                        Vec<TArg> b;
                        if (ps.deduce(mtd, dargs, b)) {
                            ++n_match;
                            if (n_match == 1) matched = mtd, matched_bound = std::move(b);
                            else break;
                        }
                    }
                    if (n_match == 1 && matched) {
                        if (Type* r = eval_callee_template(matched, target_cls, matched_bound, arg_tys)) return r;
                    }
                }
                Vec<Func*> cands;
                bool tmpl = ps.has_member_template_named(target_cls, e->sym);
                ps.collect_methods(target_cls, e->sym, cands, tmpl);
                if (tmpl) ps.add_member_templates(target_cls, e->sym, dargs, cands, false);
                Func* fn = ps.pick_overload(cands, dargs, e->loc, "function", e->sym);
                if (!fn) return fail(), nullptr;
                ps.deduce_ret_now(fn);
                return Types::unqual(Parser::unref(fn->ty->base));
            }
        }
        return fail(), nullptr;
    }

    bool eval_stmt(const TStmt* s) {
        if (!s) return fail();
        switch (s->kind) {
            case TStmt::Kind::Block:
                for (const TStmt* c : s->stmts)
                    if (!eval_stmt(c)) return false;
                return true;
            case TStmt::Kind::IfConstexpr: {
                TArg cv;
                if (!eval_const_targ(s->expr, cv) || cv.obj() || cv.ty) return fail();
                if (cv.value) return eval_stmt(s->then_s);
                if (s->else_s) return eval_stmt(s->else_s);
                return true;
            }
            case TStmt::Kind::AutoVar: {
                if (s->is_constexpr) {
                    TArg cv;
                    if (eval_const_targ(s->expr, cv)) {
                        local_vals[s->local_idx] = cv;
                        has_local_val[s->local_idx] = true;
                        local_types[s->local_idx] = cv.obj() ? cv.obj()->ty : (cv.vty ? cv.vty : ulong_type);
                        return true;
                    }
                }
                Type* vt = eval_expr_type(s->expr);
                if (!ok || !vt) return false;
                local_types[s->local_idx] = Types::unqual(Parser::unref(vt));
                return true;
            }
            case TStmt::Kind::Return: {
                if (!s->expr) {
                    ret_type = void_type;
                    return true;
                }
                Type* rt = eval_expr_type(s->expr);
                if (!ok || !rt) return false;
                ret_type = Types::unqual(Parser::unref(rt));
                return true;
            }
            case TStmt::Kind::ExprStmt:
                return eval_expr_type(s->expr) != nullptr;
        }
        return fail();
    }
};

bool Parser::try_deduce_return_type_only(Func* f) {
    if (!f->lazy || !f->inst_of || f->is_ctor || f->runtime || (f->attrs & FnAttr::Naked) || f->friend_of()
        || !contracts_.empty() || !cxx() || f->body)
        return false;
    TemplateDef* td = f->inst_of;
    if (td->def || td->is_ctor || !td->member_specs.empty()) return false;
    if (!f->cls || !f->is_static) return false;
    usize body_pos = f->lazy->pos;
    if (body_pos >= toks_.size()) return false;
    if (toks_[body_pos].kind == Tok::LazyBody) body_pos = f->lazy->pos = u32(materialize_lazy(body_pos));
    if (toks_[body_pos].kind != Tok::LBrace) return false;

    TemplateDef* owner_tmpl = (f->cls && f->cls->is_struct() && f->cls->sd) ? f->cls->sd->tmpl : nullptr;
    u64 cache_key = u64(body_pos) | (reinterpret_cast<uptr>(owner_tmpl) << 24);
    TBody* tb = nullptr;
    auto it = tbody_cache_.find(cache_key);
    if (it != tbody_cache_.end()) {
        tb = it->second;
    } else {
        u32 fns = (f->cls && f->cls->is_struct() && f->cls->sd) ? f->cls->sd->ns : f->ns;
        TBodyParser bp{*this, toks_, body_pos, fns, f->cls, td, owner_tmpl};
        for (usize i = f->hidden; i < f->lazy->params.size(); ++i)
            bp.param_syms.push_back(f->lazy->params[i]->name);
        for (const TParamDef& tp : td->params) {
            bp.tparam_syms.push_back(tp.sym);
            bp.tparam_is_type.push_back(tp.is_type);
            bp.tparam_is_pack.push_back(tp.is_pack);
        }
        if (owner_tmpl) {
            for (const TParamDef& tp : owner_tmpl->params) {
                bp.owner_tparam_syms.push_back(tp.sym);
                bp.owner_tparam_is_type.push_back(tp.is_type);
                bp.owner_tparam_is_pack.push_back(tp.is_pack);
            }
        }
        tb = bp.parse();
        tbody_cache_.emplace(cache_key, tb);
    }
    if (!tb) return false;

    Vec<TArg> targs;
    targs.reserve(f->lazy->bindings.size());
    for (const auto& [sym, a] : f->lazy->bindings) targs.push_back(a);

    SmallVec<Type*, 8> param_tys;
    for (usize i = f->hidden; i < f->lazy->params.size(); ++i)
        param_tys.push_back(Types::unqual(unref(f->lazy->params[i]->ty)));

    const ThinVec<PlainPair<u32, TArg>>* owner_bindings =
        (f->cls && f->cls->is_struct() && f->cls->sd) ? &f->cls->sd->bindings : nullptr;

    Override sv_cls(cur_class_, f->cls);
    Override sv_ns(cur_ns_, (f->cls && f->cls->is_struct() && f->cls->sd) ? f->cls->sd->ns : f->ns);

    TypeOnlyEval ev{*this, f->cls, td, targs, owner_bindings, param_tys};
    ev.local_types.assign(tb->num_locals, nullptr);
    ev.local_vals.resize(tb->num_locals);
    ev.has_local_val.assign(tb->num_locals, false);

    if (!ev.eval_stmt(tb->root) || !ev.ret_type) return false;

    f->ret_by_auto = true;
    f->ty = func(ev.ret_type, f->ty->params, f->ty->variadic);
    if (ev.ret_type->is_aggregate() && f->hidden == 0) {
        Vec<Var*> pv = f->lazy->params.vec();
        add_sret_param(f->ty, pv);
        f->lazy->params = std::move(pv);
        f->hidden = 1;
    }
    return true;
}

} // namespace
} // namespace Ftl
