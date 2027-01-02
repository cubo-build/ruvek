use syn::punctuated::Punctuated;
use syn::{
    Expr, GenericArgument, Lit, Path, PathArguments, PathSegment, PointerMutability, ReturnType,
    Type, TypeParamBound,
};

pub(super) fn type_name(ty: &Type) -> String {
    match ty {
        Type::Path(path) => {
            let qualified = path
                .qself
                .as_ref()
                .map(|qself| format!("<{}>::", type_name(&qself.ty)));
            format!("{}{}", qualified.unwrap_or_default(), path_name(&path.path))
        }
        Type::Reference(reference) => {
            let lifetime = reference
                .lifetime
                .as_ref()
                .map(|lifetime| format!("'{} ", lifetime.ident));
            let mutability = if reference.mutability.is_some() {
                "mut "
            } else {
                ""
            };
            let elem = type_name(&reference.elem);
            format!("&{}{mutability}{elem}", lifetime.unwrap_or_default())
        }
        Type::Paren(inner) => type_name(&inner.elem),
        Type::Group(inner) => type_name(&inner.elem),
        Type::Array(_)
        | Type::FnPtr(_)
        | Type::ImplTrait(_)
        | Type::Infer(_)
        | Type::Macro(_)
        | Type::Never(_)
        | Type::Ptr(_)
        | Type::Slice(_)
        | Type::TraitObject(_)
        | Type::Tuple(_)
        | Type::Verbatim(_)
        | _ => compound_name(ty),
    }
}

fn compound_name(ty: &Type) -> String {
    match ty {
        Type::Array(array) => format!("[{}; {}]", type_name(&array.elem), expr_name(&array.len)),
        Type::Slice(slice) => format!("[{}]", type_name(&slice.elem)),
        Type::Ptr(pointer) => {
            let mutability = match pointer.mutability {
                PointerMutability::Const(_) => "const",
                PointerMutability::Mut(_) => "mut",
            };
            format!("*{mutability} {}", type_name(&pointer.elem))
        }
        Type::Tuple(tuple) => format!("({})", joined(tuple.elems.iter().map(type_name))),
        Type::TraitObject(object) => format!("dyn {}", bounds_name(&object.bounds)),
        Type::ImplTrait(bounds) => format!("impl {}", bounds_name(&bounds.bounds)),
        Type::FnPtr(pointer) => {
            let inputs = joined(pointer.inputs.iter().map(|arg| type_name(&arg.ty)));
            format!("fn({inputs}){}", return_name(&pointer.output))
        }
        Type::Never(_) => "!".to_owned(),
        Type::Path(_)
        | Type::Reference(_)
        | Type::Paren(_)
        | Type::Group(_)
        | Type::Infer(_)
        | Type::Macro(_)
        | Type::Verbatim(_)
        | _ => "_".to_owned(),
    }
}

pub(super) fn path_name(path: &Path) -> String {
    let leading = if path.leading_colon.is_some() {
        "::"
    } else {
        ""
    };
    let segments = path.segments.iter().map(segment_name);
    format!("{leading}{}", segments.collect::<Vec<_>>().join("::"))
}

fn segment_name(segment: &PathSegment) -> String {
    let arguments = match &segment.arguments {
        PathArguments::None => String::new(),
        PathArguments::AngleBracketed(angle) => {
            format!("<{}>", joined(angle.args.iter().map(argument_name)))
        }
        PathArguments::Parenthesized(paren) => {
            let inputs = joined(paren.inputs.iter().map(|arg| type_name(&arg.ty)));
            format!("({inputs}){}", return_name(&paren.output))
        }
    };
    format!("{}{arguments}", segment.ident)
}

fn argument_name(argument: &GenericArgument) -> String {
    match argument {
        GenericArgument::Lifetime(lifetime) => format!("'{}", lifetime.ident),
        GenericArgument::Type(ty) => type_name(ty),
        GenericArgument::Const(expr) => expr_name(expr),
        GenericArgument::AssocType(assoc) => format!("{} = {}", assoc.ident, type_name(&assoc.ty)),
        GenericArgument::AssocConst(assoc) => {
            format!("{} = {}", assoc.ident, expr_name(&assoc.value))
        }
        GenericArgument::Constraint(constraint) => {
            format!("{}: {}", constraint.ident, bounds_name(&constraint.bounds))
        }
        _ => "_".to_owned(),
    }
}

fn bounds_name<P>(bounds: &Punctuated<TypeParamBound, P>) -> String {
    let names = bounds.iter().map(|bound| match bound {
        TypeParamBound::Trait(bound) => {
            let maybe = if bound.maybe.is_some() { "?" } else { "" };
            format!("{maybe}{}", path_name(&bound.path))
        }
        TypeParamBound::Lifetime(lifetime) => format!("'{}", lifetime.ident),
        TypeParamBound::PreciseCapture(_) | TypeParamBound::Verbatim(_) | _ => "_".to_owned(),
    });
    names.collect::<Vec<_>>().join(" + ")
}

fn return_name(output: &ReturnType) -> String {
    match output {
        ReturnType::Default => String::new(),
        ReturnType::Type(_, ty) => format!(" -> {}", type_name(ty)),
    }
}

fn expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Lit(literal) => match &literal.lit {
            Lit::Int(int) => int.base10_digits().to_owned(),
            Lit::Bool(flag) => flag.value.to_string(),
            Lit::Char(chr) => format!("{:?}", chr.value()),
            Lit::Str(text) => format!("{:?}", text.value()),
            Lit::Byte(_)
            | Lit::ByteStr(_)
            | Lit::CStr(_)
            | Lit::Float(_)
            | Lit::Verbatim(_)
            | _ => "_".to_owned(),
        },
        Expr::Path(path) => path_name(&path.path),
        Expr::Block(_) | _ => "_".to_owned(),
    }
}

fn joined(names: impl Iterator<Item = String>) -> String {
    names.collect::<Vec<_>>().join(", ")
}
