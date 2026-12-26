//! MSI Feature-tree resolution and component selection.
//!
//! Windows Installer links files to components (`File.Component_`), components to
//! features (`FeatureComponents`) and features to parent features (`Feature.Feature_Parent`).
//! A [`MsiFeatureFilter`] selects or excludes components by expanding include/exclude
//! feature identifiers through that hierarchy.

use crate::types::MsiFeatureFilter;
use std::collections::{HashMap, HashSet, VecDeque};

/// Result of resolving an MSI feature filter against the `Feature` /
/// `FeatureComponents` table rows.
#[derive(Debug, Clone, Default)]
pub(super) struct FeatureSelection {
    /// Lower-cased component identifiers that belong to at least one selected feature.
    pub(super) components: HashSet<String>,
    /// Lower-cased components that are referenced by any `FeatureComponents` row.
    pub(super) associated_components: HashSet<String>,
    /// `true` when `include` was non-empty (whitelist mode); `false` means exclude-only mode,
    /// where components not referenced by any feature are kept.
    pub(super) include_mode: bool,
    /// Human-readable warnings for unknown/empty features or empty selections.
    pub(super) warnings: Vec<String>,
}

impl FeatureSelection {
    /// Whether `component` (original case) should be extracted.
    pub(super) fn keeps_component(&self, component: &str) -> bool {
        let key = component.trim().to_ascii_lowercase();
        if self.components.contains(&key) {
            return true;
        }
        !self.include_mode && !self.associated_components.contains(&key)
    }
}

fn normalize_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Expand a set of feature keys and optionally their descendants through the parent map.
fn expand_features(
    seeds: &[String],
    children: &HashMap<String, Vec<String>>,
    include_children: bool,
) -> HashSet<String> {
    let mut out: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for seed in seeds {
        if out.insert(seed.clone()) {
            queue.push_back(seed.clone());
        }
    }
    if include_children {
        while let Some(feat) = queue.pop_front() {
            if let Some(kids) = children.get(&feat) {
                for kid in kids {
                    if out.insert(kid.clone()) {
                        queue.push_back(kid.clone());
                    }
                }
            }
        }
    }
    out
}

/// Resolve `filter` against raw MSI table rows.
///
/// * `features`: rows shaped `[Feature, Feature_Parent]` (extra columns ignored).
/// * `feature_components`: rows shaped `[Feature_, Component_]`.
pub(super) fn resolve_feature_components(
    features: &[Vec<String>],
    feature_components: &[Vec<String>],
    filter: &MsiFeatureFilter,
) -> FeatureSelection {
    let mut warnings = Vec::new();
    let include_mode = !filter.include.is_empty();

    // Build the feature hierarchy from real Feature rows.
    let mut original_names: HashMap<String, String> = HashMap::new();
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for row in features {
        let Some(raw_name) = row.first() else {
            continue;
        };
        let key = normalize_key(raw_name);
        if key.is_empty() {
            continue;
        }
        original_names.insert(key.clone(), raw_name.trim().to_string());
        let parent_key = row.get(1).map(|p| normalize_key(p)).unwrap_or_default();
        if !parent_key.is_empty() {
            children.entry(parent_key).or_default().push(key);
        }
    }

    if filter.is_active() && features.is_empty() {
        warnings.push(
            "MSI Feature filter requested but the Feature table is empty or unavailable"
                .to_string(),
        );
    }

    let mut requested_include: Vec<String> = Vec::new();
    for raw in &filter.include {
        let key = normalize_key(raw);
        if key.is_empty() {
            continue;
        }
        if !original_names.contains_key(&key) {
            warnings.push(format!(
                "MSI Feature filter: included feature '{}' not found in Feature table",
                raw.trim()
            ));
        }
        requested_include.push(key);
    }
    let mut requested_exclude: Vec<String> = Vec::new();
    for raw in &filter.exclude {
        let key = normalize_key(raw);
        if key.is_empty() {
            continue;
        }
        if !original_names.contains_key(&key) {
            warnings.push(format!(
                "MSI Feature filter: excluded feature '{}' not found in Feature table",
                raw.trim()
            ));
        }
        requested_exclude.push(key);
    }

    let all_features: HashSet<String> = original_names.keys().cloned().collect();
    let mut selected = if include_mode {
        expand_features(&requested_include, &children, filter.include_children)
    } else {
        all_features.clone()
    };
    if !requested_exclude.is_empty() {
        let excluded = expand_features(&requested_exclude, &children, filter.exclude_children);
        selected.retain(|feat| !excluded.contains(feat));
    }
    // Only real features plus descendants that actually exist in the Feature table count.
    selected.retain(|feat| all_features.contains(feat));

    let mut components: HashSet<String> = HashSet::new();
    let mut associated_components: HashSet<String> = HashSet::new();
    for row in feature_components {
        if row.len() < 2 {
            continue;
        }
        let feat_key = normalize_key(&row[0]);
        let comp_key = normalize_key(&row[1]);
        if comp_key.is_empty() {
            continue;
        }
        associated_components.insert(comp_key.clone());
        if selected.contains(&feat_key) {
            components.insert(comp_key);
        }
    }

    if include_mode && !filter.include.is_empty() && components.is_empty() {
        warnings.push(
            "MSI Feature filter matched no components; no files will be extracted".to_string(),
        );
    }

    FeatureSelection {
        components,
        associated_components,
        include_mode,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feature_rows() -> Vec<Vec<String>> {
        vec![
            vec!["Core".into(), "".into()],
            vec!["Docs".into(), "".into()],
            vec!["DocsHelp".into(), "Docs".into()],
            vec!["Tools".into(), "".into()],
            vec!["ToolsExtra".into(), "Tools".into()],
        ]
    }

    fn component_rows() -> Vec<Vec<String>> {
        vec![
            vec!["Core".into(), "cmpCore".into()],
            vec!["Docs".into(), "cmpDocs".into()],
            vec!["DocsHelp".into(), "cmpHelp".into()],
            vec!["Tools".into(), "cmpTools".into()],
            vec!["ToolsExtra".into(), "cmpExtra".into()],
        ]
    }

    #[test]
    fn include_expands_children_and_exclude_removes_subtree() {
        let filter = MsiFeatureFilter {
            include: vec!["docs".into()],
            exclude: vec!["DocsHelp".into()],
            include_children: true,
            exclude_children: true,
        };
        let sel = resolve_feature_components(&feature_rows(), &component_rows(), &filter);
        assert!(sel.keeps_component("cmpDocs"));
        assert!(!sel.keeps_component("cmpHelp"));
        assert!(!sel.keeps_component("cmpCore"));
        assert!(sel.warnings.is_empty(), "{:?}", sel.warnings);

        let no_children = MsiFeatureFilter {
            include: vec!["Tools".into()],
            include_children: false,
            ..Default::default()
        };
        let sel = resolve_feature_components(&feature_rows(), &component_rows(), &no_children);
        assert!(sel.keeps_component("cmpTools"));
        assert!(!sel.keeps_component("cmpExtra"));
    }

    #[test]
    fn exclude_only_mode_keeps_unassociated_components() {
        let filter = MsiFeatureFilter {
            exclude: vec!["Tools".into()],
            ..Default::default()
        };
        let sel = resolve_feature_components(&feature_rows(), &component_rows(), &filter);
        assert!(sel.keeps_component("cmpCore"));
        assert!(sel.keeps_component("cmpDocs"));
        assert!(sel.keeps_component("cmpHelp"));
        assert!(!sel.keeps_component("cmpTools"));
        assert!(!sel.keeps_component("cmpExtra"));
        assert!(sel.keeps_component("orphanComponent"));
    }

    #[test]
    fn unknown_features_produce_warnings() {
        let filter = MsiFeatureFilter {
            include: vec!["Missing".into()],
            exclude: vec!["AlsoMissing".into()],
            ..Default::default()
        };
        let sel = resolve_feature_components(&feature_rows(), &component_rows(), &filter);
        assert!(sel.warnings.iter().any(|w| w.contains("'Missing'")));
        assert!(sel.warnings.iter().any(|w| w.contains("'AlsoMissing'")));
        assert!(sel
            .warnings
            .iter()
            .any(|w| w.contains("matched no components")));
        assert!(!sel.keeps_component("cmpCore"));
    }
}
