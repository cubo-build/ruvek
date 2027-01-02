pub mod cfg;
pub mod leaks;
pub mod manifest;
pub mod oracle;
#[allow(dead_code)]
mod surface;
mod uses;

pub use manifest::{
    ChangedEntry, ControlVerdict, CountOnlySurface, CoverageGap, CoverageGapKind, EntryKind,
    LeakedType, Location, ManifestEntry, ParsedRustFile, SemanticCompatibility,
    StableSurfaceManifest, SurfaceConfig, SurfaceDiff, SurfaceVerdict, compare_count_only,
    compare_manifests, is_test_only,
};
pub use oracle::{
    ConsumerSpec, CrateRevision, ExpectedDiagnostic, OracleOutcome, PairOracleReport, check_pair,
};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{ParsedRustFile, surface};

    #[test]
    fn surface_walker_collects_exports_across_scopes() {
        let parsed = ParsedRustFile::parse(
            PathBuf::from("src/demo.rs"),
            "pub struct Alpha;\nmod inner { pub fn hidden() {} }\n",
        )
        .expect("parse demo");

        let mut entries = Vec::new();
        surface::walk(&parsed, surface::ApiScope::All, |export, module| {
            let _ = (export.node, export.attrs, export.vis);
            entries.push((module.to_owned(), export.kind, export.name().to_owned()));
        });
        assert_eq!(
            entries,
            vec![
                ("demo".to_owned(), "struct", "Alpha".to_owned()),
                ("demo::inner".to_owned(), "fn", "hidden".to_owned()),
            ]
        );
    }
}
