#[cfg(windows)]
use super::native_msi;
use std::path::Path;

pub(super) struct MsiTableRows {
    pub(super) files: Vec<Vec<String>>,
    pub(super) directories: Vec<Vec<String>>,
    pub(super) components: Vec<Vec<String>>,
    pub(super) media: Vec<(u64, u64, String)>,
    /// `(Feature, Feature_Parent)` rows from the `Feature` table (empty when absent).
    pub(super) features: Vec<Vec<String>>,
    /// `(Feature_, Component_)` rows from the `FeatureComponents` table (empty when absent).
    pub(super) feature_components: Vec<Vec<String>>,
}

#[cfg(not(windows))]
pub(super) fn read_msi_table_rows(_path: &Path) -> Option<MsiTableRows> {
    None
}

#[cfg(windows)]
pub(super) fn read_msi_table_rows(path: &Path) -> Option<MsiTableRows> {
    native_msi::read_tables(path)
}
