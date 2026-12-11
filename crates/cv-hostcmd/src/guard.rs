use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use syn::{visit::Visit, Attribute, Expr, ItemFn, ItemMod, Lit, Macro, Meta};

#[test]
fn production_commands_use_cv_hostcmd() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut test_modules = BTreeSet::new();
    let mut violations = BTreeSet::new();
    for krate in fs::read_dir(crates).unwrap().map(Result::unwrap) {
        let src = krate.path().join("src");
        if krate.file_name() != "cv-hostcmd" && src.is_dir() {
            scan(&src, &mut test_modules, &mut violations);
        }
    }
    let violations: Vec<_> = violations.difference(&test_modules).collect();
    assert!(
        violations.is_empty(),
        "use cv-hostcmd for production commands: {violations:?}"
    );
}

fn scan(dir: &Path, test_modules: &mut BTreeSet<PathBuf>, violations: &mut BTreeSet<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap().map(Result::unwrap) {
        let path = entry.path();
        if path.is_dir() && entry.file_name() != "tests" {
            scan(&path, test_modules, violations);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).unwrap();
            let syntax = syn::parse_file(&source)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            if test_only(&syntax.attrs) {
                continue;
            }
            let parent = path.parent().unwrap();
            let stem = path.file_stem().unwrap();
            let module_dir = match stem.to_str().unwrap() {
                "lib" | "main" | "mod" => parent.to_owned(),
                _ => parent.join(stem),
            };
            let mut guard = Guard {
                module_dir,
                test_modules,
                hit: false,
            };
            guard.visit_file(&syntax);
            if guard.hit {
                violations.insert(path);
            }
        }
    }
}

struct Guard<'a> {
    module_dir: PathBuf,
    test_modules: &'a mut BTreeSet<PathBuf>,
    hit: bool,
}

impl<'ast> Visit<'ast> for Guard<'_> {
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        let name = module.ident.to_string();
        if test_only(&module.attrs) {
            if module.content.is_none() {
                self.test_modules
                    .insert(self.module_dir.join(format!("{name}.rs")));
                self.test_modules
                    .insert(self.module_dir.join(name).join("mod.rs"));
                for attribute in &module.attrs {
                    if let Meta::NameValue(value) = &attribute.meta {
                        if value.path.is_ident("path") {
                            if let Expr::Lit(expr) = &value.value {
                                if let Lit::Str(path) = &expr.lit {
                                    self.test_modules.insert(self.module_dir.join(path.value()));
                                }
                            }
                        }
                    }
                }
            }
        } else {
            self.module_dir.push(name);
            syn::visit::visit_item_mod(self, module);
            self.module_dir.pop();
        }
    }

    fn visit_item_fn(&mut self, function: &'ast ItemFn) {
        if !test_only(&function.attrs) {
            syn::visit::visit_item_fn(self, function);
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let mut segments = path.segments.iter().rev().map(|segment| &segment.ident);
        self.hit |= segments.next().is_some_and(|name| name == "new")
            && segments.next().is_some_and(|name| name == "Command");
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let tokens = mac.tokens.to_string();
        let tokens: Vec<_> = tokens.split_whitespace().collect();
        self.hit |= tokens
            .windows(3)
            .any(|tokens| tokens == ["Command", "::", "new"]);
    }
}

fn test_only(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Path>()
                .is_ok_and(|condition| condition.is_ident("test"))
    })
}
