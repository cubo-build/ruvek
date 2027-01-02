// SPDX-FileCopyrightText: 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0

//! Clippy lint group membership and left-to-right CLI lint flag precedence resolution.

use std::collections::BTreeSet;

use super::{CliLintLevel, RuleLevel};

/// Primary Clippy category groups. Every Clippy lint belongs to exactly one primary category,
/// and `clippy::all` consists of `Correctness`, `Suspicious`, `Style`, `Complexity`, and `Perf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClippyGroup {
    Correctness,
    Suspicious,
    Style,
    Complexity,
    Perf,
    Pedantic,
    Restriction,
    Nursery,
    Cargo,
}

impl ClippyGroup {
    fn in_group_flag(self, normalized_group: &str) -> bool {
        match normalized_group {
            "clippy::all" => matches!(
                self,
                Self::Correctness | Self::Suspicious | Self::Style | Self::Complexity | Self::Perf
            ),
            "clippy::correctness" => self == Self::Correctness,
            "clippy::suspicious" => self == Self::Suspicious,
            "clippy::style" => self == Self::Style,
            "clippy::complexity" => self == Self::Complexity,
            "clippy::perf" => self == Self::Perf,
            "clippy::pedantic" => self == Self::Pedantic,
            "clippy::restriction" => self == Self::Restriction,
            "clippy::nursery" => self == Self::Nursery,
            "clippy::cargo" => self == Self::Cargo,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupMembership {
    Member,
    NotMember,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EffectiveRuleState {
    Unset,
    Known {
        level: CliLintLevel,
        weakened_by_cli: bool,
    },
    AmbiguousWeakened,
}

pub(super) fn normalize_lint_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedCliFlag {
    Level(CliLintLevel),
    ForceWarn,
}

/// Evaluates `configured` (`active_rules`) followed by `extra_args` in left-to-right `rustc`
/// CLI precedence order, considering only lint flags and groups actually pertinent to `rule_id`,
/// and resolving the special `warnings` pseudo-group separately on final `Warn`-level rules.
pub(super) fn resolve_effective_rule_state(
    rule_id: &str,
    configured: Option<RuleLevel>,
    extra_args: &[String],
) -> EffectiveRuleState {
    let normalized_rule = normalize_lint_name(rule_id);
    let mut state = match configured {
        Some(RuleLevel::Warn) => EffectiveRuleState::Known {
            level: CliLintLevel::Warn,
            weakened_by_cli: false,
        },
        Some(RuleLevel::Deny) => EffectiveRuleState::Known {
            level: CliLintLevel::Deny,
            weakened_by_cli: false,
        },
        None => EffectiveRuleState::Unset,
    };
    let mut forbid_locked = false;
    let mut force_warn_locked = false;
    let mut warnings_level: Option<CliLintLevel> = None;
    let mut warnings_forbid_locked = false;
    let mut unknown_lints_allowed = false;
    let mut unknown_lints_forbid_locked = false;

    for (flag, raw_target) in cli_lint_flags(extra_args) {
        let target = normalize_lint_name(raw_target);

        if target == "unknown_lints" {
            match flag {
                ParsedCliFlag::Level(CliLintLevel::Forbid) => {
                    unknown_lints_forbid_locked = true;
                    unknown_lints_allowed = false;
                }
                ParsedCliFlag::Level(level) if !unknown_lints_forbid_locked => {
                    unknown_lints_allowed = level == CliLintLevel::Allow;
                }
                ParsedCliFlag::ForceWarn => {
                    unknown_lints_allowed = false;
                }
                ParsedCliFlag::Level(_) => {}
            }
        }

        // In `rustc`, `warnings` ignores CLI order relative to individual lints/groups and
        // applies after normal level resolution to all lints whose final level would be `Warn`.
        if target == "warnings" {
            match flag {
                ParsedCliFlag::Level(CliLintLevel::Forbid) => {
                    warnings_forbid_locked = true;
                    warnings_level = Some(CliLintLevel::Forbid);
                }
                ParsedCliFlag::Level(level) if !warnings_forbid_locked => {
                    warnings_level = Some(level);
                }
                ParsedCliFlag::ForceWarn => {
                    warnings_level = Some(CliLintLevel::Warn);
                }
                ParsedCliFlag::Level(_) => {}
            }
            continue;
        }

        if target == normalized_rule {
            apply_direct_or_member_flag(
                flag,
                &mut state,
                &mut forbid_locked,
                &mut force_warn_locked,
            );
            continue;
        }

        if let Some(membership) = clippy_group_membership(&normalized_rule, &target) {
            match membership {
                GroupMembership::NotMember => {}
                GroupMembership::Member => {
                    apply_direct_or_member_flag(
                        flag,
                        &mut state,
                        &mut forbid_locked,
                        &mut force_warn_locked,
                    );
                }
                GroupMembership::Unknown => {
                    if !force_warn_locked
                        && !forbid_locked
                        && matches!(
                            flag,
                            ParsedCliFlag::ForceWarn
                                | ParsedCliFlag::Level(CliLintLevel::Allow | CliLintLevel::Warn)
                        )
                    {
                        state = EffectiveRuleState::AmbiguousWeakened;
                    }
                }
            }
        }
    }

    if !force_warn_locked && let Some(w_level) = warnings_level {
        match state {
            EffectiveRuleState::Known {
                level: CliLintLevel::Warn,
                ..
            } => match w_level {
                CliLintLevel::Allow => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Allow,
                        weakened_by_cli: true,
                    };
                }
                CliLintLevel::Deny => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Deny,
                        weakened_by_cli: false,
                    };
                }
                CliLintLevel::Forbid => {
                    state = EffectiveRuleState::Known {
                        level: CliLintLevel::Forbid,
                        weakened_by_cli: false,
                    };
                }
                CliLintLevel::Warn => {}
            },
            EffectiveRuleState::Unset if w_level == CliLintLevel::Allow => {
                state = EffectiveRuleState::AmbiguousWeakened;
            }
            _ => {}
        }
    }

    if (unknown_lints_allowed || warnings_level == Some(CliLintLevel::Allow))
        && let Some(lint) = normalized_rule.strip_prefix("clippy::")
        && classify_clippy_lint(lint).is_none()
    {
        return EffectiveRuleState::AmbiguousWeakened;
    }

    state
}

fn apply_direct_or_member_flag(
    flag: ParsedCliFlag,
    state: &mut EffectiveRuleState,
    forbid_locked: &mut bool,
    force_warn_locked: &mut bool,
) {
    match flag {
        ParsedCliFlag::ForceWarn => {
            *force_warn_locked = true;
            *state = EffectiveRuleState::Known {
                level: CliLintLevel::Warn,
                weakened_by_cli: true,
            };
        }
        ParsedCliFlag::Level(CliLintLevel::Forbid) if !*force_warn_locked => {
            *forbid_locked = true;
            *state = EffectiveRuleState::Known {
                level: CliLintLevel::Forbid,
                weakened_by_cli: false,
            };
        }
        ParsedCliFlag::Level(level) if !*force_warn_locked && !*forbid_locked => {
            *state = EffectiveRuleState::Known {
                level,
                weakened_by_cli: matches!(level, CliLintLevel::Allow | CliLintLevel::Warn),
            };
        }
        ParsedCliFlag::Level(_) => {}
    }
}

pub(super) fn referenced_cli_lints(extra_args: &[String]) -> BTreeSet<String> {
    cli_lint_flags(extra_args)
        .into_iter()
        .map(|(_, target)| normalize_lint_name(target))
        .collect()
}

fn cli_lint_flags(extra_args: &[String]) -> Vec<(ParsedCliFlag, &str)> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < extra_args.len() {
        let arg = extra_args[index].as_str();
        let parsed = match arg {
            "-A" | "--allow" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Allow), val.as_str()))
            }
            "-W" | "--warn" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Warn), val.as_str()))
            }
            "-D" | "--deny" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Deny), val.as_str()))
            }
            "-F" | "--forbid" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::Level(CliLintLevel::Forbid), val.as_str()))
            }
            "--force-warn" => {
                index += 1;
                extra_args
                    .get(index)
                    .map(|val| (ParsedCliFlag::ForceWarn, val.as_str()))
            }
            _ => strip_attached_lint_flag(arg),
        };
        if let Some((flag, target)) = parsed
            && !target.is_empty()
        {
            out.push((flag, target));
        }
        index += 1;
    }
    out
}

fn strip_attached_lint_flag(arg: &str) -> Option<(ParsedCliFlag, &str)> {
    if let Some(val) = arg.strip_prefix("--force-warn=") {
        return Some((ParsedCliFlag::ForceWarn, val));
    }
    for (short, long, level) in [
        ("-A", "--allow=", CliLintLevel::Allow),
        ("-W", "--warn=", CliLintLevel::Warn),
        ("-D", "--deny=", CliLintLevel::Deny),
        ("-F", "--forbid=", CliLintLevel::Forbid),
    ] {
        if let Some(val) = arg.strip_prefix(long) {
            return Some((ParsedCliFlag::Level(level), val));
        }
        if let Some(val) = arg.strip_prefix(short) {
            return Some((
                ParsedCliFlag::Level(level),
                val.strip_prefix('=').unwrap_or(val),
            ));
        }
    }
    None
}

fn is_known_clippy_group(target: &str) -> bool {
    matches!(
        target,
        "clippy::all"
            | "clippy::correctness"
            | "clippy::suspicious"
            | "clippy::style"
            | "clippy::complexity"
            | "clippy::perf"
            | "clippy::pedantic"
            | "clippy::restriction"
            | "clippy::nursery"
            | "clippy::cargo"
    )
}

fn clippy_group_membership(normalized_rule: &str, target_group: &str) -> Option<GroupMembership> {
    let lint = normalized_rule.strip_prefix("clippy::")?;
    if !is_known_clippy_group(target_group) {
        return None;
    }
    // `clippy::cargo` is the closed set of Cargo.toml manifest lints in Clippy.
    if target_group == "clippy::cargo" {
        return Some(if is_cargo_group_lint(lint) {
            GroupMembership::Member
        } else {
            GroupMembership::NotMember
        });
    }
    if is_cargo_group_lint(lint) {
        return Some(GroupMembership::NotMember);
    }
    match classify_clippy_lint(lint) {
        Some(category) => Some(if category.in_group_flag(target_group) {
            GroupMembership::Member
        } else {
            GroupMembership::NotMember
        }),
        None => Some(GroupMembership::Unknown),
    }
}

fn is_cargo_group_lint(lint: &str) -> bool {
    matches!(
        lint,
        "cargo_common_metadata"
            | "multiple_crate_versions"
            | "negative_feature_names"
            | "redundant_feature_names"
            | "wildcard_dependencies"
    )
}

fn classify_clippy_lint(lint: &str) -> Option<ClippyGroup> {
    if is_cargo_group_lint(lint) {
        return Some(ClippyGroup::Cargo);
    }
    match lint {
        // Correctness
        "absurd_extreme_comparisons"
        | "almost_swapped"
        | "approx_constant"
        | "async_yields_async"
        | "bad_bit_mask"
        | "cast_slice_different_sizes"
        | "deprecated_semver"
        | "derive_ord_xor_partial_ord"
        | "derived_hash_with_manual_eq"
        | "eager_transmute"
        | "enum_clike_unportable_variant"
        | "eq_op"
        | "erasing_op"
        | "ifs_same_cond"
        | "infinite_iter"
        | "inherent_to_string_shadow_display"
        | "invalid_regex"
        | "iter_next_loop"
        | "iterator_step_by_zero"
        | "mem_replace_with_uninit"
        | "min_max"
        | "mistyped_literal_suffixes"
        | "mut_from_ref"
        | "never_loop"
        | "nonsensical_open_options"
        | "not_unsafe_ptr_arg_deref"
        | "out_of_bounds_indexing"
        | "panicking_unwrap"
        | "possible_missing_comma"
        | "read_line_without_trim"
        | "recursive_format_impl"
        | "reversed_empty_ranges"
        | "self_assignment"
        | "size_of_in_element_count"
        | "suspicious_splitn"
        | "transmute_null_to_fn"
        | "transmuting_null"
        | "unit_cmp"
        | "unit_hash"
        | "unit_return_expecting_ord"
        | "unsound_collection_transmute"
        | "unused_io_amount"
        | "useless_attribute"
        | "wrong_transmute"
        | "zst_offset" => Some(ClippyGroup::Correctness),

        // Suspicious
        "almost_complete_range"
        | "arc_with_non_send_sync"
        | "await_holding_lock"
        | "await_holding_refcell_ref"
        | "blanket_clippy_restriction_lints"
        | "cast_abs_to_unsigned"
        | "cast_enum_truncation"
        | "cast_nan_to_int"
        | "cast_slice_from_raw_parts"
        | "crate_in_macro_def"
        | "drop_non_drop"
        | "duplicate_underscore_argument"
        | "empty_line_after_doc_comments"
        | "empty_line_after_outer_attr"
        | "eval_order_dependence"
        | "float_equality_without_abs"
        | "for_kv_map"
        | "forget_non_drop"
        | "from_over_into"
        | "inconsistent_digit_grouping"
        | "iter_out_of_bounds"
        | "let_underscore_future"
        | "let_underscore_lock"
        | "lines_filter_map_ok"
        | "manual_unwrap_or_default"
        | "map_flatten"
        | "misrefactored_assign_op"
        | "multi_assignments"
        | "mut_range_bound"
        | "mutable_key_type"
        | "octal_escapes"
        | "path_ends_with_ext"
        | "permissions_set_readonly_false"
        | "print_in_format_impl"
        | "rc_clone_in_vec_init"
        | "redundant_locals"
        | "suspicious_arithmetic_impl"
        | "suspicious_assignment_formatting"
        | "suspicious_command_arg_space"
        | "suspicious_doc_comments"
        | "suspicious_else_formatting"
        | "suspicious_map"
        | "suspicious_op_assign_impl"
        | "suspicious_open_options"
        | "suspicious_to_owned"
        | "suspicious_unary_op_formatting"
        | "unconditional_recursion"
        | "unnecessary_clippy_cfg"
        | "zombie_processes" => Some(ClippyGroup::Suspicious),

        // Style
        "assertions_on_constants"
        | "assign_op_pattern"
        | "blocks_in_conditions"
        | "bool_assert_comparison"
        | "chars_last_cmp"
        | "chars_next_cmp"
        | "collapsible_else_if"
        | "collapsible_if"
        | "collapsible_match"
        | "comparison_chain"
        | "comparison_to_empty"
        | "default_instead_of_iter_empty"
        | "disallowed_macros"
        | "disallowed_methods"
        | "disallowed_names"
        | "disallowed_script_idents"
        | "disallowed_types"
        | "doc_lazy_continuation"
        | "doc_overindented_list_items"
        | "enum_variant_names"
        | "err_expect"
        | "excessive_precision"
        | "field_reassign_with_default"
        | "fn_to_numeric_cast"
        | "from_str_radix_10"
        | "implicit_return"
        | "implicit_saturating_add"
        | "implicit_saturating_sub"
        | "init_numbered_fields"
        | "into_iter_on_ref"
        | "io_other_error"
        | "is_digit_ascii_radix"
        | "items_after_test_module"
        | "iter_next_slice"
        | "iter_nth_zero"
        | "iter_skip_next"
        | "len_without_is_empty"
        | "len_zero"
        | "let_and_return"
        | "let_unit_value"
        | "main_recursion"
        | "manual_async_fn"
        | "manual_bits"
        | "manual_c_str_literals"
        | "manual_dangling_ptr"
        | "manual_div_ceil"
        | "manual_find"
        | "manual_hash_one"
        | "manual_inspect"
        | "manual_is_ascii_check"
        | "manual_is_finite"
        | "manual_is_infinite"
        | "manual_is_multiple_of"
        | "manual_is_power_of_two"
        | "manual_main_separator_str"
        | "manual_next_back"
        | "manual_non_exhaustive"
        | "manual_ok_err"
        | "manual_option_as_slice"
        | "manual_pattern_char_comparison"
        | "manual_range_contains"
        | "manual_range_patterns"
        | "manual_rem_euclid"
        | "manual_repeat_n"
        | "manual_rotate"
        | "manual_saturating_arithmetic"
        | "manual_slice_fill"
        | "manual_slice_size_calculation"
        | "manual_str_cased"
        | "manual_strip"
        | "manual_try_fold"
        | "manual_while_let_some"
        | "map_clone"
        | "map_collect_result_unit"
        | "map_identity"
        | "match_like_matches_macro"
        | "match_overlapping_arm"
        | "match_ref_pats"
        | "match_result_ok"
        | "match_single_binding"
        | "mem_replace_option_with_none"
        | "mem_replace_with_default"
        | "missing_enforced_import_renames"
        | "missing_safety_doc"
        | "mixed_attributes_style"
        | "mixed_case_hex_literals"
        | "module_inception"
        | "must_use_unit"
        | "mut_mutex_lock"
        | "needless_borrow"
        | "needless_borrows_for_generic_args"
        | "needless_doctest_main"
        | "needless_else"
        | "needless_late_init"
        | "needless_option_as_deref"
        | "needless_option_take"
        | "needless_parens_on_range_literals"
        | "needless_pub_self"
        | "needless_question_mark"
        | "needless_range_loop"
        | "needless_return"
        | "needless_return_with_question_mark"
        | "needless_update"
        | "neg_multiply"
        | "new_ret_no_self"
        | "new_without_default"
        | "non_canonical_clone_impl"
        | "non_canonical_partial_ord_impl"
        | "non_minimal_cfg"
        | "nonminimal_bool"
        | "obfuscated_if_else"
        | "ok_expect"
        | "op_ref"
        | "option_env_unwrap"
        | "option_map_or_none"
        | "option_map_unit_fn"
        | "partialeq_ne_impl"
        | "partialeq_to_none"
        | "print_literal"
        | "print_with_newline"
        | "println_empty_string"
        | "ptr_arg"
        | "ptr_eq"
        | "question_mark"
        | "redundant_closure"
        | "redundant_field_names"
        | "redundant_guards"
        | "redundant_pattern"
        | "redundant_pattern_matching"
        | "redundant_slicing"
        | "redundant_static_lifetimes"
        | "result_large_err"
        | "result_map_or_into_option"
        | "result_map_unit_fn"
        | "result_unit_err"
        | "same_item_push"
        | "seek_from_current"
        | "seek_to_start_instead_of_rewind"
        | "self_named_constructors"
        | "should_implement_trait"
        | "single_component_path_imports"
        | "single_match"
        | "string_extend_chars"
        | "tabs_in_doc_comments"
        | "to_digit_is_some"
        | "to_string_in_format_args"
        | "toplevel_ref_arg"
        | "trim_split_whitespace"
        | "uninlined_format_args"
        | "unit_arg"
        | "unnecessary_fallible_conversions"
        | "unnecessary_fold"
        | "unnecessary_lazy_evaluations"
        | "unnecessary_literal_unwrap"
        | "unnecessary_map_or"
        | "unnecessary_mut_passed"
        | "unnecessary_owned_empty_strings"
        | "unnecessary_result_map_or_else"
        | "unneeded_struct_pattern"
        | "unneeded_wildcard_pattern"
        | "unsafe_removed_from_name"
        | "unused_enumerate_index"
        | "unused_unit"
        | "upper_case_acronyms"
        | "while_immutable_condition"
        | "write_literal"
        | "write_with_newline"
        | "writeln_empty_string"
        | "wrong_self_convention"
        | "zero_divided_by_zero"
        | "zero_prefixed_literal"
        | "zero_ptr" => Some(ClippyGroup::Style),

        // Complexity
        "bind_instead_of_map"
        | "bool_comparison"
        | "borrow_as_ptr"
        | "borrow_deref_ref"
        | "char_lit_as_u8"
        | "clone_on_copy"
        | "deprecated_cfg_attr"
        | "deref_addrof"
        | "diverging_sub_expression"
        | "double_comparisons"
        | "double_must_use"
        | "double_neg"
        | "double_parens"
        | "duration_subsec"
        | "explicit_auto_deref"
        | "explicit_counter_loop"
        | "explicit_write"
        | "extra_unused_lifetimes"
        | "extra_unused_type_parameters"
        | "filter_map_bool_then"
        | "filter_next"
        | "flat_map_identity"
        | "get_last_with_len"
        | "identity_op"
        | "inspect_for_each"
        | "int_plus_one"
        | "iter_count"
        | "iter_kv_map"
        | "manual_clamp"
        | "manual_filter"
        | "manual_filter_map"
        | "manual_find_map"
        | "manual_flatten"
        | "manual_map"
        | "manual_split_once"
        | "manual_swap"
        | "manual_unwrap_or"
        | "map_all_any_identity"
        | "needless_arbitrary_self_type"
        | "needless_as_bytes"
        | "needless_bool"
        | "needless_bool_assign"
        | "needless_lifetimes"
        | "needless_match"
        | "needless_splitn"
        | "no_effect"
        | "no_effect_replace"
        | "only_used_in_recursion"
        | "option_as_ref_deref"
        | "option_filter_map"
        | "or_then_unwrap"
        | "precedence"
        | "range_zip_with_len"
        | "redundant_as_str"
        | "redundant_async_block"
        | "redundant_at_rest_pattern"
        | "repeat_once"
        | "reserve_after_initialization"
        | "search_is_some"
        | "short_circuit_statement"
        | "single_element_loop"
        | "skip_while_next"
        | "swap_ptr_to_ref"
        | "temporary_assignment"
        | "too_many_arguments"
        | "transmute_bytes_to_str"
        | "transmute_float_to_int"
        | "transmute_int_to_bool"
        | "transmute_int_to_char"
        | "transmute_int_to_non_zero"
        | "transmute_num_to_bytes"
        | "transmute_ptr_to_ref"
        | "type_complexity"
        | "unit_ref"
        | "unnecessary_cast"
        | "unnecessary_filter_map"
        | "unnecessary_find_map"
        | "unnecessary_first_then_check"
        | "unnecessary_min_or_max"
        | "unnecessary_operation"
        | "unnecessary_sort_by"
        | "unnecessary_unwrap"
        | "useless_asref"
        | "useless_concat"
        | "useless_conversion"
        | "useless_format"
        | "useless_nonzero_new_unchecked"
        | "useless_transmute"
        | "vec_box"
        | "while_let_loop"
        | "wildcard_in_or_patterns" => Some(ClippyGroup::Complexity),

        // Perf
        "box_collection"
        | "boxed_local"
        | "cmp_owned"
        | "collapsible_str_replace"
        | "expect_fun_call"
        | "extend_with_drain"
        | "format_collect"
        | "format_in_format_args"
        | "iter_nth"
        | "iter_overeager_cloned"
        | "large_const_arrays"
        | "large_enum_variant"
        | "manual_ignore_case_cmp"
        | "manual_memcpy"
        | "manual_retain"
        | "manual_str_repeat"
        | "map_entry"
        | "missing_const_for_thread_local"
        | "missing_spin_loop"
        | "needless_collect"
        | "or_fun_call"
        | "readonly_write_lock"
        | "redundant_allocation"
        | "regex_creation_in_loops"
        | "result_filter_map"
        | "single_char_pattern"
        | "slow_vector_initialization"
        | "to_string_trait_impl"
        | "unbuffered_bytes"
        | "unnecessary_to_owned"
        | "useless_vec"
        | "vec_init_then_push"
        | "waker_clone_wake" => Some(ClippyGroup::Perf),

        // Pedantic
        "borrow_as_ptr_pedantic"
        | "case_sensitive_file_extension_comparisons"
        | "cast_lossless"
        | "cast_possible_truncation"
        | "cast_possible_wrap"
        | "cast_precision_loss"
        | "cast_ptr_alignment"
        | "cast_sign_loss"
        | "checked_conversions"
        | "cloned_instead_of_copied"
        | "copy_iterator"
        | "default_trait_access"
        | "doc_link_with_quotes"
        | "doc_markdown"
        | "empty_enum"
        | "empty_enum_variants_with_brackets"
        | "enum_glob_use"
        | "expl_impl_clone_on_copy"
        | "explicit_deref_methods"
        | "explicit_into_iter_loop"
        | "explicit_iter_loop"
        | "filter_map_next"
        | "flat_map_option"
        | "float_cmp"
        | "fn_params_excessive_bools"
        | "format_push_string"
        | "from_iter_instead_of_collect"
        | "if_not_else"
        | "if_then_some_else_none"
        | "ignored_unit_patterns"
        | "implicit_clone"
        | "implicit_hasher"
        | "inconsistent_struct_constructor"
        | "index_refutable_slice"
        | "inefficient_to_string"
        | "inline_always"
        | "into_iter_without_iter"
        | "invalid_upcast_comparisons"
        | "items_after_statements"
        | "iter_filter_is_ok"
        | "iter_filter_is_some"
        | "iter_not_returning_iterator"
        | "iter_without_into_iter"
        | "large_digit_groups"
        | "large_futures"
        | "large_stack_arrays"
        | "large_types_passed_by_value"
        | "linkedlist"
        | "macro_use_imports"
        | "manual_assert"
        | "manual_instant_elapsed"
        | "manual_is_variant_and"
        | "manual_let_else"
        | "manual_ok_or"
        | "manual_string_new"
        | "many_single_char_names"
        | "map_unwrap_or"
        | "match_bool"
        | "match_on_vec_items"
        | "match_same_arms"
        | "match_wild_err_arm"
        | "match_wildcard_for_single_variants"
        | "maybe_infinite_iter"
        | "mismatching_type_param_order"
        | "missing_errors_doc"
        | "missing_fields_in_debug"
        | "missing_panics_doc"
        | "module_name_repetitions"
        | "must_use_candidate"
        | "mut_mut"
        | "naive_bytecount"
        | "needless_bitwise_bool"
        | "needless_continue"
        | "needless_for_each"
        | "needless_pass_by_ref_mut"
        | "needless_pass_by_value"
        | "needless_raw_string_hashes"
        | "no_effect_underscore_binding"
        | "no_mangle_with_rust_abi"
        | "option_as_ref_cloned"
        | "option_option"
        | "ptr_as_ptr"
        | "ptr_cast_constness"
        | "ptr_offset_with_cast"
        | "pub_underscore_fields"
        | "range_minus_one"
        | "range_plus_one"
        | "redundant_closure_for_method_calls"
        | "redundant_else"
        | "ref_as_ptr"
        | "ref_binding_to_reference"
        | "ref_option"
        | "ref_option_ref"
        | "return_self_not_must_use"
        | "same_functions_in_if_condition"
        | "semicolon_if_nothing_returned"
        | "should_panic_without_expect"
        | "similar_names"
        | "single_char_lifetime_names"
        | "single_match_else"
        | "stable_sort_primitive"
        | "str_split_at_newline"
        | "string_add_assign"
        | "struct_excessive_bools"
        | "struct_field_names"
        | "too_many_lines"
        | "trivially_copy_pass_by_ref"
        | "unchecked_duration_subtraction"
        | "unicode_not_nfc"
        | "uninlined_format_args_pedantic"
        | "unnested_or_patterns"
        | "unreadable_literal"
        | "unsafe_derive_deserialize"
        | "unused_async"
        | "unused_self"
        | "used_underscore_binding"
        | "verbose_bit_mask"
        | "wildcard_imports"
        | "zero_sized_map_values" => Some(ClippyGroup::Pedantic),

        // Restriction
        "allow_attributes"
        | "allow_attributes_without_reason"
        | "arithmetic_side_effects"
        | "as_conversions"
        | "as_ptr_cast_mut"
        | "as_underscore"
        | "assertions_on_result_states"
        | "cfg_not_test"
        | "clone_on_ref_ptr"
        | "create_dir"
        | "dbg_macro"
        | "decimal_literal_representation"
        | "default_numeric_fallback"
        | "default_union_representation"
        | "deref_by_slicing"
        | "empty_drop"
        | "empty_structs_with_brackets"
        | "error_impl_error"
        | "exhaustive_enums"
        | "exhaustive_structs"
        | "exit"
        | "expect_used"
        | "field_scoped_visibility_modifiers"
        | "filetype_is_file"
        | "float_arithmetic"
        | "float_cmp_const"
        | "fn_to_numeric_cast_any"
        | "get_unwrap"
        | "host_endian_bytes"
        | "ignore_without_reason"
        | "impl_trait_in_params"
        | "indexing_slicing"
        | "infinite_loop"
        | "inline_asm_x86_att_syntax"
        | "inline_asm_x86_intel_syntax"
        | "integer_division"
        | "integer_division_remainder_used"
        | "iter_over_hash_type"
        | "large_include_file"
        | "let_underscore_must_use"
        | "let_underscore_untyped"
        | "little_endian_bytes"
        | "lossy_float_literal"
        | "map_err_ignore"
        | "map_with_unused_argument_over_ranges"
        | "mem_forget"
        | "min_ident_chars"
        | "missing_assert_message"
        | "missing_asserts_for_indexing"
        | "missing_docs_in_private_items"
        | "missing_inline_in_public_items"
        | "missing_trait_methods"
        | "mixed_read_write_in_expression"
        | "mod_module_files"
        | "modulo_arithmetic"
        | "multiple_inherent_impl"
        | "multiple_unsafe_ops_per_block"
        | "mutex_atomic"
        | "needless_raw_strings"
        | "non_ascii_literal"
        | "non_zero_suggestions"
        | "panic"
        | "panic_in_result_fn"
        | "partial_pub_fields"
        | "pathbuf_init_then_push"
        | "pattern_type_mismatch"
        | "print_stderr"
        | "print_stdout"
        | "pub_use"
        | "pub_with_shorthand"
        | "pub_without_shorthand"
        | "question_mark_used"
        | "rc_buffer"
        | "rc_mutex"
        | "redundant_type_annotations"
        | "ref_patterns"
        | "renamed_function_params"
        | "rest_pat_in_fully_bound_structs"
        | "same_name_method"
        | "self_named_module_files"
        | "semicolon_inside_block"
        | "semicolon_outside_block"
        | "separated_literal_suffix"
        | "shadow_reuse"
        | "shadow_same"
        | "shadow_unrelated"
        | "single_call_fn"
        | "std_instead_of_alloc"
        | "std_instead_of_core"
        | "str_to_string"
        | "string_add"
        | "string_lit_chars_any"
        | "string_slice"
        | "string_to_string"
        | "suspicious_xor_used_as_pow"
        | "tests_outside_test_module"
        | "todo"
        | "try_err"
        | "undocumented_unsafe_blocks"
        | "unimplemented"
        | "unnecessary_safety_comment"
        | "unnecessary_safety_doc"
        | "unnecessary_self_imports"
        | "unneeded_field_pattern"
        | "unreachable"
        | "unseparated_literal_suffix"
        | "unwrap_in_result"
        | "unwrap_used"
        | "use_debug"
        | "verbose_file_reads"
        | "wildcard_enum_match_arm" => Some(ClippyGroup::Restriction),

        // Nursery
        "branches_sharing_code"
        | "clear_with_drain"
        | "cognitive_complexity"
        | "collection_is_never_read"
        | "debug_assert_with_mut_call"
        | "derive_partial_eq_without_eq"
        | "equatable_if_let"
        | "fallible_impl_from"
        | "future_not_send"
        | "imprecise_flops"
        | "iter_on_empty_collections"
        | "iter_on_single_items"
        | "iter_with_drain"
        | "large_stack_frames"
        | "literal_string_with_formatting_args"
        | "missing_const_for_fn"
        | "mutex_integer"
        | "non_send_fields_in_send_ty"
        | "nonstandard_macro_braces"
        | "option_if_let_else"
        | "path_buf_push_overwrite"
        | "read_zero_byte_vec"
        | "redundant_clone"
        | "redundant_pub_crate"
        | "significant_drop_in_scrutinee"
        | "significant_drop_tightening"
        | "single_option_map"
        | "string_lit_as_bytes"
        | "suboptimal_flops"
        | "suspicious_operation_groupings"
        | "trailing_empty_array"
        | "trait_duplication_in_bounds"
        | "transmute_undefined_repr"
        | "trivial_regex"
        | "tuple_array_conversions"
        | "unused_peekable"
        | "unused_rounding"
        | "use_self"
        | "useless_let_if_seq"
        | "while_float" => Some(ClippyGroup::Nursery),

        _ => None,
    }
}
