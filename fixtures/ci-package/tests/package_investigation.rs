//! Paired control vs. candidate investigation tests for `cubo-build/ruvek#69`
//! ("Evaluate local package inventory completeness").

use std::fs;

use ruvek_package_inventory_fixture::evaluator::{
    CoverageGap, DistributionDecision, EvaluationReport, FindingKind, OverallVerdict,
    evaluate_candidate, evaluate_control,
};
use ruvek_package_inventory_fixture::inventory::{
    ComponentInventory, ComponentRole, NoticeInventory, ProvenanceStatus, copy_bundle, snapshot_dir,
};
use ruvek_package_inventory_fixture::synthetic::{
    HOST_DARWIN_TARGET, LINUX_X86_TARGET, SyntheticPackage, TempDirGuard,
};

#[test]
fn control_known_included_dependency_matches_identity_and_notice() {
    let fixture = SyntheticPackage::create("control", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let bundle = fixture
        .build_clean_bundle("clean-darwin", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");

    let control = evaluate_control(&fixture.workspace_root, &bundle).expect("control eval");
    let candidate =
        evaluate_candidate(&fixture.workspace_root, &opts, &bundle).expect("candidate eval");

    // Known transitive dependency `leaf-core 0.2.0` has matching identity and NOTICE evidence
    let raw_comps = fs::read_to_string(&bundle.components_path).expect("read components");
    let comp_inv = ComponentInventory::from_json_str(&raw_comps).expect("parse components");
    let leaf_comp = comp_inv
        .components
        .iter()
        .find(|c| c.name == "leaf-core")
        .expect("leaf-core present");
    assert_eq!(leaf_comp.version, "0.2.0");
    assert_eq!(leaf_comp.license.as_deref(), Some("Apache-2.0"));
    assert_eq!(
        leaf_comp.checksum.as_deref(),
        Some("1111111111111111111111111111111111111111111111111111111111111111")
    );
    assert_eq!(leaf_comp.role, ComponentRole::Shipped);

    let raw_notices = fs::read_to_string(&bundle.notices_path).expect("read notices");
    let notice_inv = NoticeInventory::from_json_str(&raw_notices).expect("parse notices");
    assert!(
        notice_inv.notices.iter().any(|n| n.name == "leaf-core"
            && n.version == "0.2.0"
            && n.notice_filename == "NOTICE")
    );

    // Candidate confirms complete local match with 0 findings and 0 gaps,
    // while refusing to treat an unsigned local file as distribution-ready.
    assert_eq!(candidate.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert_eq!(
        candidate.distribution_decision,
        DistributionDecision::DeferredWithoutProvenance
    );
    assert!(candidate.findings.is_empty());
    assert!(candidate.coverage_gaps.is_empty());
    assert_eq!(candidate.counts.shipped_pkgs, 3); // mid-lib, leaf-core, mac-bridge
    assert_eq!(candidate.counts.build_pkgs, 1); // codegen-helper
    assert_eq!(candidate.counts.dev_only_pkgs, 2); // test-harness, dev-leaf
    assert_eq!(candidate.counts.notices_checked, 5); // leaf-core(2) + mid-lib + mac-bridge + codegen-helper

    // Control sees direct Cargo.toml entries (including linux-bridge and optional tls-addon!)
    // because it does not filter by target or features.
    assert_eq!(control.verdict, OverallVerdict::Mismatch);
}

#[test]
fn negative_removed_transitive_component_in_copy_is_located() {
    let fixture = SyntheticPackage::create("rm-comp", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot original before");

    // Mutate ONLY a disposable copy of the inventory bundle
    let mutated =
        copy_bundle(&original, &fixture.disposable_copy_dir("no-leaf")).expect("copy bundle");
    let raw = fs::read_to_string(&mutated.components_path).expect("read copy");
    let mut comp_inv = ComponentInventory::from_json_str(&raw).expect("parse copy");
    comp_inv.components.retain(|c| c.name != "leaf-core");
    fs::write(
        &mutated.components_path,
        comp_inv.to_json().to_json_string(),
    )
    .expect("write mutated copy");

    let control = evaluate_control(&fixture.workspace_root, &mutated).expect("control eval");
    let candidate =
        evaluate_candidate(&fixture.workspace_root, &opts, &mutated).expect("candidate eval");

    // Candidate locates the exact omitted transitive component and its dependency path
    assert_eq!(candidate.verdict, OverallVerdict::Mismatch);
    assert_eq!(
        candidate.distribution_decision,
        DistributionDecision::BlockedByMismatch
    );
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::MissingComponent {
            name,
            version,
            role: ComponentRole::Shipped,
            dependency_path,
        } if name == "leaf-core"
            && version == "0.2.0"
            && dependency_path == "pkg-app@0.1.0 --[normal]--> mid-lib@0.1.0 --[normal]--> leaf-core@0.2.0"
    )));

    // Control does NOT locate `leaf-core` because it only inspects direct Cargo.toml entries
    assert!(!control.findings.iter().any(|f| matches!(
        f,
        FindingKind::MissingComponent { name, .. } if name == "leaf-core"
    )));

    // Original bundle is byte-for-byte untouched
    let after_orig = snapshot_dir(&original.dir).expect("snapshot original after");
    assert_eq!(before_orig, after_orig);

    // Post-failure clean control passes without state poisoning
    let post_failure =
        evaluate_candidate(&fixture.workspace_root, &opts, &original).expect("post-failure eval");
    assert_eq!(post_failure.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(post_failure.findings.is_empty());
}

#[test]
fn negative_removed_required_notice_in_copy_is_located() {
    let fixture = SyntheticPackage::create("rm-notice", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot original before");

    // Remove `leaf-core` NOTICE ONLY in the disposable copy
    let mutated =
        copy_bundle(&original, &fixture.disposable_copy_dir("no-notice")).expect("copy bundle");
    let raw = fs::read_to_string(&mutated.notices_path).expect("read copy notices");
    let mut notice_inv = NoticeInventory::from_json_str(&raw).expect("parse copy notices");
    notice_inv
        .notices
        .retain(|n| !(n.name == "leaf-core" && n.notice_filename == "NOTICE"));
    fs::write(&mutated.notices_path, notice_inv.to_json().to_json_string())
        .expect("write mutated notices");

    let control = evaluate_control(&fixture.workspace_root, &mutated).expect("control eval");
    let candidate =
        evaluate_candidate(&fixture.workspace_root, &opts, &mutated).expect("candidate eval");

    assert_eq!(candidate.verdict, OverallVerdict::Mismatch);
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::MissingNotice {
            name,
            version,
            notice_filename,
        } if name == "leaf-core" && version == "0.2.0" && notice_filename == "NOTICE"
    )));
    // Control never checks notices at all
    assert_eq!(control.counts.notices_checked, 0);

    // Original untouched + post-failure clean control passes
    assert_eq!(before_orig, snapshot_dir(&original.dir).expect("after"));
    let post_failure =
        evaluate_candidate(&fixture.workspace_root, &opts, &original).expect("post-failure eval");
    assert_eq!(post_failure.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(post_failure.findings.is_empty());
}

#[test]
fn negative_revision_and_checksum_drift_in_copy() {
    let fixture = SyntheticPackage::create("drift", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot before");

    let mutated =
        copy_bundle(&original, &fixture.disposable_copy_dir("drift")).expect("copy bundle");
    let raw = fs::read_to_string(&mutated.components_path).expect("read copy");
    let mut comp_inv = ComponentInventory::from_json_str(&raw).expect("parse copy");
    comp_inv.revision = "rev-0000-stale".to_owned();
    if let Some(leaf) = comp_inv
        .components
        .iter_mut()
        .find(|c| c.name == "leaf-core")
    {
        leaf.checksum =
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned());
    }
    fs::write(
        &mutated.components_path,
        comp_inv.to_json().to_json_string(),
    )
    .expect("write drifted copy");

    let candidate =
        evaluate_candidate(&fixture.workspace_root, &opts, &mutated).expect("candidate eval");
    assert_eq!(candidate.verdict, OverallVerdict::Mismatch);
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::RevisionMismatch { expected, observed }
            if expected == "rev-0001-synthetic" && observed == "rev-0000-stale"
    )));
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::IdentityMismatch { name, field: "checksum", .. } if name == "leaf-core"
    )));

    assert_eq!(
        before_orig,
        snapshot_dir(&original.dir).expect("snapshot after")
    );
}

#[test]
fn single_factor_feature_set_coverage_mismatch() {
    let fixture = SyntheticPackage::create("features", false).expect("create synthetic package");
    let default_opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let extra_tls_opts = fixture.resolve_options(HOST_DARWIN_TARGET, &["extra-tls"]);

    // Inventory generated for `default` features only
    let default_bundle = fixture
        .build_clean_bundle(
            "default-feats",
            &default_opts,
            ProvenanceStatus::UnsignedLocal,
        )
        .expect("build default bundle");
    // Checked against `--features extra-tls`
    let mismatch = evaluate_candidate(&fixture.workspace_root, &extra_tls_opts, &default_bundle)
        .expect("mismatch eval");
    assert_eq!(mismatch.verdict, OverallVerdict::Mismatch);
    assert!(
        mismatch
            .findings
            .iter()
            .any(|f| matches!(f, FindingKind::FeatureCoverageMismatch { .. }))
    );
    assert!(mismatch.findings.iter().any(|f| matches!(
        f,
        FindingKind::MissingComponent { name, version, .. }
            if name == "tls-addon" && version == "0.3.0"
    )));

    // Matching `--features extra-tls` inventory passes local completeness
    let matching_bundle = fixture
        .build_clean_bundle(
            "extra-tls-feats",
            &extra_tls_opts,
            ProvenanceStatus::UnsignedLocal,
        )
        .expect("build extra-tls bundle");
    let matched = evaluate_candidate(&fixture.workspace_root, &extra_tls_opts, &matching_bundle)
        .expect("matched eval");
    assert_eq!(matched.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert_eq!(matched.counts.shipped_pkgs, 4); // mid-lib, leaf-core, mac-bridge, tls-addon
    assert!(matched.findings.is_empty());
}

#[test]
fn single_factor_target_triple_coverage_mismatch() {
    let fixture = SyntheticPackage::create("targets", false).expect("create synthetic package");
    let darwin_opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let linux_opts = fixture.resolve_options(LINUX_X86_TARGET, &[]);

    // Inventory generated for Darwin checked against Linux target graph
    let darwin_bundle = fixture
        .build_clean_bundle("darwin", &darwin_opts, ProvenanceStatus::UnsignedLocal)
        .expect("build darwin bundle");
    let mismatch = evaluate_candidate(&fixture.workspace_root, &linux_opts, &darwin_bundle)
        .expect("linux vs darwin eval");
    assert_eq!(mismatch.verdict, OverallVerdict::Mismatch);
    assert!(mismatch.findings.iter().any(|f| matches!(
        f,
        FindingKind::TargetCoverageMismatch { expected, observed }
            if expected == LINUX_X86_TARGET && observed == HOST_DARWIN_TARGET
    )));
    assert!(mismatch.findings.iter().any(|f| matches!(
        f,
        FindingKind::MissingComponent { name, .. } if name == "linux-bridge"
    )));
    assert!(mismatch.findings.iter().any(|f| matches!(
        f,
        FindingKind::UnexpectedComponent { name, .. } if name == "mac-bridge"
    )));

    // Matching Linux inventory passes local completeness
    let linux_bundle = fixture
        .build_clean_bundle("linux", &linux_opts, ProvenanceStatus::UnsignedLocal)
        .expect("build linux bundle");
    let matched = evaluate_candidate(&fixture.workspace_root, &linux_opts, &linux_bundle)
        .expect("linux eval");
    assert_eq!(matched.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(matched.findings.is_empty());
}

#[test]
fn regression_dev_only_dependency_and_unsigned_inventory_retain_distinct_classifications() {
    let fixture =
        SyntheticPackage::create("reg-dev-prov", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);

    // 1. Unsigned local inventory retains distinct `UnsignedLocal` + `DeferredWithoutProvenance`
    let unsigned_bundle = fixture
        .build_clean_bundle("unsigned", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build unsigned bundle");
    let unsigned_report = evaluate_candidate(&fixture.workspace_root, &opts, &unsigned_bundle)
        .expect("unsigned eval");
    assert_eq!(
        unsigned_report.verdict,
        OverallVerdict::LocalCompleteUnsigned
    );
    assert_eq!(unsigned_report.provenance, ProvenanceStatus::UnsignedLocal);
    assert_eq!(
        unsigned_report.distribution_decision,
        DistributionDecision::DeferredWithoutProvenance
    );

    // 2. Development-only dependencies (`test-harness` and transitive `dev-leaf`) remain
    // distinctly classified as `DevOnly` (not mixed into shipped count)
    assert_eq!(unsigned_report.counts.dev_only_pkgs, 2);
    assert!(
        unsigned_report
            .dev_only_components
            .contains("test-harness@0.1.0")
    );
    assert!(
        unsigned_report
            .dev_only_components
            .contains("dev-leaf@0.1.0")
    );

    // 3. Misclassifying a dev-only dependency as `shipped` in a disposable copy is rejected
    let misclassified = copy_bundle(
        &unsigned_bundle,
        &fixture.disposable_copy_dir("dev-as-shipped"),
    )
    .expect("copy bundle");
    let raw = fs::read_to_string(&misclassified.components_path).expect("read copy");
    let mut comp_inv = ComponentInventory::from_json_str(&raw).expect("parse copy");
    if let Some(dev_entry) = comp_inv
        .components
        .iter_mut()
        .find(|c| c.name == "test-harness")
    {
        dev_entry.role = ComponentRole::Shipped;
    }
    fs::write(
        &misclassified.components_path,
        comp_inv.to_json().to_json_string(),
    )
    .expect("write misclassified copy");

    let mis_report = evaluate_candidate(&fixture.workspace_root, &opts, &misclassified)
        .expect("misclassified eval");
    assert_eq!(mis_report.verdict, OverallVerdict::Mismatch);
    assert!(mis_report.findings.iter().any(|f| matches!(
        f,
        FindingKind::DevOnlyMisclassifiedAsShipped { name, version }
            if name == "test-harness" && version == "0.1.0"
    )));

    // 4. Verified external receipt classification is distinct from unsigned local
    let verified_bundle = fixture
        .build_clean_bundle("verified", &opts, ProvenanceStatus::VerifiedExternalReceipt)
        .expect("build verified bundle");
    let verified_report = evaluate_candidate(&fixture.workspace_root, &opts, &verified_bundle)
        .expect("verified eval");
    assert_eq!(verified_report.verdict, OverallVerdict::CompleteVerified);
    assert_eq!(
        verified_report.provenance,
        ProvenanceStatus::VerifiedExternalReceipt
    );
    assert_eq!(
        verified_report.distribution_decision,
        DistributionDecision::EligiblePendingExternalPolicy
    );
    assert_ne!(unsigned_report.verdict, verified_report.verdict);
    assert_ne!(
        unsigned_report.distribution_decision,
        verified_report.distribution_decision
    );
}

#[test]
fn negative_incomplete_coverage_lockfile_and_unchecksummed_dep_fail_closed() {
    // Case A: missing Cargo.lock fails closed WITHOUT mutating workspace
    let fixture_missing =
        SyntheticPackage::create("missing-lock", false).expect("create synthetic package");
    let opts = fixture_missing.resolve_options(HOST_DARWIN_TARGET, &[]);
    let bundle = fixture_missing
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let lock_path = fixture_missing.workspace_root.join("Cargo.lock");
    let saved_lock = fs::read(&lock_path).expect("save Cargo.lock");
    fs::remove_file(&lock_path).expect("remove Cargo.lock");

    let missing_report = evaluate_candidate(&fixture_missing.workspace_root, &opts, &bundle)
        .expect("missing lock eval");
    assert_eq!(missing_report.verdict, OverallVerdict::Incomplete);
    assert_eq!(
        missing_report.distribution_decision,
        DistributionDecision::BlockedByIncompleteCoverage
    );
    assert!(
        missing_report
            .coverage_gaps
            .contains(&CoverageGap::MissingLockfile)
    );
    assert!(
        !lock_path.exists(),
        "candidate must not recreate Cargo.lock as a side effect"
    );

    // Case B: malformed Cargo.lock fails closed
    fs::write(&lock_path, "not valid toml = = [\n").expect("write malformed lock");
    let malformed_report = evaluate_candidate(&fixture_missing.workspace_root, &opts, &bundle)
        .expect("malformed lock eval");
    assert_eq!(malformed_report.verdict, OverallVerdict::Incomplete);
    assert!(
        malformed_report
            .coverage_gaps
            .iter()
            .any(|g| matches!(g, CoverageGap::MalformedLockfile(_)))
    );

    // Post-failure clean control: restore Cargo.lock and confirm clean pass
    fs::write(&lock_path, saved_lock).expect("restore Cargo.lock");
    let recovered = evaluate_candidate(&fixture_missing.workspace_root, &opts, &bundle)
        .expect("recovered eval");
    assert_eq!(recovered.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(recovered.coverage_gaps.is_empty());

    // Case C: external unchecksummed path dependency fails closed with MissingChecksum
    let fixture_path =
        SyntheticPackage::create("path-dep", true).expect("create package with path dep");
    let path_opts = fixture_path.resolve_options(HOST_DARWIN_TARGET, &[]);
    let path_bundle = fixture_path
        .build_clean_bundle("with-path", &path_opts, ProvenanceStatus::UnsignedLocal)
        .expect("build path bundle");
    let path_report = evaluate_candidate(&fixture_path.workspace_root, &path_opts, &path_bundle)
        .expect("path dep eval");
    assert_eq!(path_report.verdict, OverallVerdict::Incomplete);
    assert!(path_report.coverage_gaps.iter().any(|g| matches!(
        g,
        CoverageGap::MissingChecksum { name, version }
            if name == "local-unchecksummed" && version == "0.1.0"
    )));
}

#[test]
fn observed_paired_comparison_summary() {
    let fixture = SyntheticPackage::create("summary", false).expect("create synthetic package");
    let darwin_opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let linux_opts = fixture.resolve_options(LINUX_X86_TARGET, &[]);
    let extra_tls_opts = fixture.resolve_options(HOST_DARWIN_TARGET, &["extra-tls"]);

    let clean_darwin = fixture
        .build_clean_bundle(
            "clean-darwin",
            &darwin_opts,
            ProvenanceStatus::UnsignedLocal,
        )
        .expect("clean darwin");
    let clean_verified = fixture
        .build_clean_bundle(
            "clean-verified",
            &darwin_opts,
            ProvenanceStatus::VerifiedExternalReceipt,
        )
        .expect("clean verified");
    let clean_extra_tls = fixture
        .build_clean_bundle(
            "clean-extra-tls",
            &extra_tls_opts,
            ProvenanceStatus::UnsignedLocal,
        )
        .expect("clean extra-tls");
    let clean_linux = fixture
        .build_clean_bundle("clean-linux", &linux_opts, ProvenanceStatus::UnsignedLocal)
        .expect("clean linux");

    // Mutated copy 1: removed transitive component `leaf-core`
    let no_leaf = copy_bundle(&clean_darwin, &fixture.disposable_copy_dir("sum-no-leaf"))
        .expect("copy no-leaf");
    {
        let mut inv = ComponentInventory::from_json_str(
            &fs::read_to_string(&no_leaf.components_path).expect("read"),
        )
        .expect("parse");
        inv.components.retain(|c| c.name != "leaf-core");
        fs::write(&no_leaf.components_path, inv.to_json().to_json_string()).expect("write");
    }

    // Mutated copy 2: removed required NOTICE for `leaf-core`
    let no_notice = copy_bundle(&clean_darwin, &fixture.disposable_copy_dir("sum-no-notice"))
        .expect("copy no-notice");
    {
        let mut inv = NoticeInventory::from_json_str(
            &fs::read_to_string(&no_notice.notices_path).expect("read"),
        )
        .expect("parse");
        inv.notices
            .retain(|n| !(n.name == "leaf-core" && n.notice_filename == "NOTICE"));
        fs::write(&no_notice.notices_path, inv.to_json().to_json_string()).expect("write");
    }

    // Mutated copy 3: dev-only misclassified as shipped
    let dev_shipped = copy_bundle(
        &clean_darwin,
        &fixture.disposable_copy_dir("sum-dev-shipped"),
    )
    .expect("copy dev-shipped");
    {
        let mut inv = ComponentInventory::from_json_str(
            &fs::read_to_string(&dev_shipped.components_path).expect("read"),
        )
        .expect("parse");
        if let Some(entry) = inv.components.iter_mut().find(|c| c.name == "test-harness") {
            entry.role = ComponentRole::Shipped;
        }
        fs::write(&dev_shipped.components_path, inv.to_json().to_json_string()).expect("write");
    }

    let mut rows: Vec<(&str, EvaluationReport)> = Vec::new();
    let cases = [
        ("clean-darwin-unsigned", &darwin_opts, &clean_darwin),
        ("clean-darwin-verified", &darwin_opts, &clean_verified),
        ("remove-transitive-leaf", &darwin_opts, &no_leaf),
        ("remove-required-notice", &darwin_opts, &no_notice),
        ("dev-as-shipped", &darwin_opts, &dev_shipped),
        (
            "feature-mismatch(extra-tls)",
            &extra_tls_opts,
            &clean_darwin,
        ),
        (
            "feature-match(extra-tls)",
            &extra_tls_opts,
            &clean_extra_tls,
        ),
        ("target-mismatch(linux)", &linux_opts, &clean_darwin),
        ("target-match(linux)", &linux_opts, &clean_linux),
    ];

    for (label, opts, bundle) in cases {
        let ctrl = evaluate_control(&fixture.workspace_root, bundle).expect("control");
        let cand = evaluate_candidate(&fixture.workspace_root, opts, bundle).expect("candidate");
        rows.push((label, ctrl));
        rows.push((label, cand));
    }

    // Missing lockfile case (separate fixture so main fixture stays intact)
    let fixture_ml = SyntheticPackage::create("sum-ml", false).expect("ml fixture");
    let ml_opts = fixture_ml.resolve_options(HOST_DARWIN_TARGET, &[]);
    let ml_bundle = fixture_ml
        .build_clean_bundle("ml", &ml_opts, ProvenanceStatus::UnsignedLocal)
        .expect("ml bundle");
    fs::remove_file(fixture_ml.workspace_root.join("Cargo.lock")).expect("remove lock");
    rows.push((
        "missing-lockfile",
        evaluate_control(&fixture_ml.workspace_root, &ml_bundle).expect("ctrl ml"),
    ));
    rows.push((
        "missing-lockfile",
        evaluate_candidate(&fixture_ml.workspace_root, &ml_opts, &ml_bundle).expect("cand ml"),
    ));

    // Unchecksummed external path dependency case
    let fixture_pd = SyntheticPackage::create("sum-pd", true).expect("pd fixture");
    let pd_opts = fixture_pd.resolve_options(HOST_DARWIN_TARGET, &[]);
    let pd_bundle = fixture_pd
        .build_clean_bundle("pd", &pd_opts, ProvenanceStatus::UnsignedLocal)
        .expect("pd bundle");
    rows.push((
        "unchecksummed-path-dep",
        evaluate_control(&fixture_pd.workspace_root, &pd_bundle).expect("ctrl pd"),
    ));
    rows.push((
        "unchecksummed-path-dep",
        evaluate_candidate(&fixture_pd.workspace_root, &pd_opts, &pd_bundle).expect("cand pd"),
    ));

    println!(
        "| Case | Evaluator | Verdict | Distribution | Shipped | Build | DevOnly | Notices | Findings | Gaps | Lock_us | Meta_us | Parse_us | Cmp_us | Total_us |"
    );
    println!(
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for (label, report) in &rows {
        println!(
            "| `{}` | `{}` | `{}` | `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            label,
            report.evaluator,
            report.verdict.as_str(),
            report.distribution_decision.as_str(),
            report.counts.shipped_pkgs,
            report.counts.build_pkgs,
            report.counts.dev_only_pkgs,
            report.counts.notices_checked,
            report.counts.findings,
            report.counts.coverage_gaps,
            report.timings.lockfile_us,
            report.timings.metadata_us,
            report.timings.inventory_parse_us,
            report.timings.compare_us,
            report.timings.total_us,
        );
    }

    assert_eq!(rows.len(), 22);
}

#[test]
fn regression_temp_dir_collision_preserves_preexisting_directory() {
    let parent = TempDirGuard::new("collision-parent").expect("create parent");
    // Pre-create the exact first candidate path generated by `TempDirGuard::new_in`
    let occupied = parent.root.join("ruvek-ci-pkg-col-4242-999-7");
    fs::create_dir(&occupied).expect("create occupied dir");
    let sentinel = occupied.join("keep.txt");
    fs::write(&sentinel, b"do-not-delete").expect("write sentinel");

    let fresh_path = {
        let allocated = TempDirGuard::new_in_with_seed(&parent.root, "col", 4242, 999, 7)
            .expect("allocate non-colliding dir via real allocator");
        assert_eq!(
            allocated.root,
            parent.root.join("ruvek-ci-pkg-col-4242-999-8-r1")
        );
        assert!(allocated.root.is_dir());
        assert_eq!(
            fs::read(&sentinel).expect("sentinel while alive"),
            b"do-not-delete"
        );
        allocated.root.clone()
    };

    assert!(!fresh_path.exists(), "exclusive dir cleaned on drop");
    assert!(occupied.is_dir(), "pre-existing dir preserved");
    assert_eq!(
        fs::read(&sentinel).expect("sentinel after drop"),
        b"do-not-delete"
    );
}

#[test]
fn regression_notice_source_and_license_checked_even_when_bytes_match() {
    let fixture = SyntheticPackage::create("notice-id", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot before");

    let mutated =
        copy_bundle(&original, &fixture.disposable_copy_dir("notice-tamper")).expect("copy bundle");
    let raw = fs::read_to_string(&mutated.notices_path).expect("read copy notices");
    let mut notice_inv = NoticeInventory::from_json_str(&raw).expect("parse copy notices");
    let leaf_notice = notice_inv
        .notices
        .iter_mut()
        .find(|n| n.name == "leaf-core" && n.notice_filename == "NOTICE")
        .expect("leaf-core NOTICE present");
    // Preserve identical `byte_len` and `digest_hex` while altering `source` and `license`
    leaf_notice.source = Some("registry+https://example.invalid/tampered-index".to_owned());
    leaf_notice.license = Some("MIT".to_owned());
    fs::write(&mutated.notices_path, notice_inv.to_json().to_json_string())
        .expect("write tampered notices");

    let candidate =
        evaluate_candidate(&fixture.workspace_root, &opts, &mutated).expect("candidate eval");
    assert_eq!(candidate.verdict, OverallVerdict::Mismatch);
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::NoticeIdentityMismatch {
            name,
            version,
            notice_filename,
            field: "source",
            ..
        } if name == "leaf-core" && version == "0.2.0" && notice_filename == "NOTICE"
    )));
    assert!(candidate.findings.iter().any(|f| matches!(
        f,
        FindingKind::NoticeIdentityMismatch {
            name,
            version,
            notice_filename,
            field: "license",
            ..
        } if name == "leaf-core" && version == "0.2.0" && notice_filename == "NOTICE"
    )));

    assert_eq!(
        before_orig,
        snapshot_dir(&original.dir).expect("snapshot after")
    );
    let post_failure =
        evaluate_candidate(&fixture.workspace_root, &opts, &original).expect("post-failure eval");
    assert_eq!(post_failure.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(post_failure.findings.is_empty());
}

#[test]
fn regression_duplicate_keys_and_shipped_after_dev_only_rejected() {
    let fixture = SyntheticPackage::create("dup-keys", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot before");

    // 1. Duplicate component key: append a `Shipped` entry after the existing `DevOnly` entry
    let dup_comp_copy =
        copy_bundle(&original, &fixture.disposable_copy_dir("dup-comp")).expect("copy bundle");
    let raw_comps = fs::read_to_string(&dup_comp_copy.components_path).expect("read comps");
    let mut comp_inv = ComponentInventory::from_json_str(&raw_comps).expect("parse comps");
    let mut forged = comp_inv
        .components
        .iter()
        .find(|c| c.name == "test-harness")
        .expect("test-harness present")
        .clone();
    assert_eq!(forged.role, ComponentRole::DevOnly);
    forged.role = ComponentRole::Shipped;
    comp_inv.components.push(forged);
    fs::write(
        &dup_comp_copy.components_path,
        comp_inv.to_json().to_json_string(),
    )
    .expect("write dup comps");

    let dup_comp_report =
        evaluate_candidate(&fixture.workspace_root, &opts, &dup_comp_copy).expect("dup comp eval");
    assert_eq!(dup_comp_report.verdict, OverallVerdict::Mismatch);
    assert!(dup_comp_report.findings.iter().any(|f| matches!(
        f,
        FindingKind::DuplicateComponent { name, version, roles, .. }
            if name == "test-harness"
                && version == "0.1.0"
                && roles == &[ComponentRole::DevOnly, ComponentRole::Shipped]
    )));
    assert!(dup_comp_report.findings.iter().any(|f| matches!(
        f,
        FindingKind::DevOnlyMisclassifiedAsShipped { name, version }
            if name == "test-harness" && version == "0.1.0"
    )));

    // 2. Duplicate notice key: append a duplicate `leaf-core` NOTICE record
    let dup_notice_copy =
        copy_bundle(&original, &fixture.disposable_copy_dir("dup-notice")).expect("copy bundle");
    let raw_notices = fs::read_to_string(&dup_notice_copy.notices_path).expect("read notices");
    let mut notice_inv = NoticeInventory::from_json_str(&raw_notices).expect("parse notices");
    let dup_notice = notice_inv
        .notices
        .iter()
        .find(|n| n.name == "leaf-core" && n.notice_filename == "NOTICE")
        .expect("leaf-core NOTICE present")
        .clone();
    notice_inv.notices.push(dup_notice);
    fs::write(
        &dup_notice_copy.notices_path,
        notice_inv.to_json().to_json_string(),
    )
    .expect("write dup notices");

    let dup_notice_report = evaluate_candidate(&fixture.workspace_root, &opts, &dup_notice_copy)
        .expect("dup notice eval");
    assert_eq!(dup_notice_report.verdict, OverallVerdict::Mismatch);
    assert!(dup_notice_report.findings.iter().any(|f| matches!(
        f,
        FindingKind::DuplicateNotice { name, version, notice_filename, .. }
            if name == "leaf-core" && version == "0.2.0" && notice_filename == "NOTICE"
    )));

    // Original bundle untouched + post-failure clean control passes
    assert_eq!(
        before_orig,
        snapshot_dir(&original.dir).expect("snapshot after")
    );
    let post_failure =
        evaluate_candidate(&fixture.workspace_root, &opts, &original).expect("post-failure eval");
    assert_eq!(post_failure.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(post_failure.findings.is_empty());
}

#[test]
fn regression_extra_unmatched_notice_alongside_valid_leaf_notice_is_rejected() {
    let fixture =
        SyntheticPackage::create("extra-notice", false).expect("create synthetic package");
    let opts = fixture.resolve_options(HOST_DARWIN_TARGET, &[]);
    let original = fixture
        .build_clean_bundle("orig", &opts, ProvenanceStatus::UnsignedLocal)
        .expect("build clean bundle");
    let before_orig = snapshot_dir(&original.dir).expect("snapshot before");

    // In a disposable copy, keep the valid `leaf-core` NOTICE intact and append an extra
    // `leaf-core` NOTICE carrying a different `source` and `license` (same bytes/digest).
    let mutated = copy_bundle(&original, &fixture.disposable_copy_dir("extra-leaf-notice"))
        .expect("copy bundle");
    let raw_notices = fs::read_to_string(&mutated.notices_path).expect("read notices");
    let mut notice_inv = NoticeInventory::from_json_str(&raw_notices).expect("parse notices");
    let mut extra_notice = notice_inv
        .notices
        .iter()
        .find(|n| n.name == "leaf-core" && n.notice_filename == "NOTICE")
        .expect("valid leaf-core NOTICE present")
        .clone();
    extra_notice.source = Some("registry+https://example.invalid/shadow-index".to_owned());
    extra_notice.license = Some("MIT".to_owned());
    notice_inv.notices.push(extra_notice);
    fs::write(&mutated.notices_path, notice_inv.to_json().to_json_string())
        .expect("write notices with extra unmatched entry");

    let report =
        evaluate_candidate(&fixture.workspace_root, &opts, &mutated).expect("extra notice eval");
    assert_eq!(report.verdict, OverallVerdict::Mismatch);
    assert!(report.findings.iter().any(|f| matches!(
        f,
        FindingKind::UnexpectedNotice {
            name,
            version,
            source,
            license,
            notice_filename,
        } if name == "leaf-core"
            && version == "0.2.0"
            && source.as_deref() == Some("registry+https://example.invalid/shadow-index")
            && license.as_deref() == Some("MIT")
            && notice_filename == "NOTICE"
    )));

    // Original bundle untouched + post-failure clean control passes
    assert_eq!(
        before_orig,
        snapshot_dir(&original.dir).expect("snapshot after")
    );
    let post_failure =
        evaluate_candidate(&fixture.workspace_root, &opts, &original).expect("post-failure eval");
    assert_eq!(post_failure.verdict, OverallVerdict::LocalCompleteUnsigned);
    assert!(post_failure.findings.is_empty());
}
