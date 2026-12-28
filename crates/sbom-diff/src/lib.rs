#![doc = include_str!("../readme.md")]

use sbom_model::versions::{is_version_downgrade_for_ecosystem, Version};
use sbom_model::{
    is_hash_algorithm_downgrade, licensings_equivalent, parse_purl, Component, ComponentId,
    DependencyKind, Sbom,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub mod policy;
pub mod renderer;

/// structured tracking of document metadata changes between two SBOMs.
///
/// instead of a simple boolean, this captures exactly which metadata fields
/// differ, making it possible to render meaningful output and gate CI on
/// specific metadata changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataChange {
    /// timestamp changed: (old, new).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<(Option<String>, Option<String>)>,
    /// tools changed: (old, new).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<(Vec<String>, Vec<String>)>,
    /// authors changed: (old, new).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authors: Option<(Vec<String>, Vec<String>)>,
}

impl MetadataChange {
    /// returns true if no metadata fields actually differ.
    pub fn is_empty(&self) -> bool {
        self.timestamp.is_none() && self.tools.is_none() && self.authors.is_none()
    }
}

/// per-ecosystem counts of added, removed, and changed components.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EcosystemCounts {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

/// the result of comparing two SBOMs.
///
/// contains lists of added, removed, and changed components,
/// as well as dependency edge changes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Diff {
    /// components present in the new SBOM but not the old.
    pub added: Vec<Component>,
    /// components present in the old SBOM but not the new.
    pub removed: Vec<Component>,
    /// components present in both with field-level changes.
    pub changed: Vec<ComponentChange>,
    /// dependency edge changes between components.
    pub edge_diffs: Vec<EdgeDiff>,
    /// structured metadata change details, or `None` if metadata is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_changed: Option<MetadataChange>,
    /// total number of components in the old SBOM.
    pub old_total: usize,
    /// total number of components in the new SBOM.
    pub new_total: usize,
    /// number of components present in both SBOMs with no changes.
    pub unchanged: usize,
    /// human-readable display names for component IDs that appear in edge diffs.
    ///
    /// maps hash-based IDs (`h:...`) to `name@version` or `name` so that edge
    /// diff output is readable without cross-referencing the full component list.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub component_names: BTreeMap<ComponentId, String>,
    /// the ecosystems the diff was taken over, as [`DiffOptions::ecosystems`] sets
    /// it; empty for a diff of every ecosystem.
    ///
    /// grouping by ecosystem files a changed component under its new ecosystem,
    /// or under its old one when only the old one is kept.
    #[serde(skip)]
    pub ecosystem_filter: EcosystemFilter,
}

impl Diff {
    /// returns `true` if the diff contains no changes of any kind.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.edge_diffs.is_empty()
            && self.metadata_changed.is_none()
    }

    /// groups added/removed/changed counts by package ecosystem.
    ///
    /// components without an ecosystem are grouped under `"unknown"`.
    pub fn ecosystem_breakdown(&self) -> BTreeMap<String, EcosystemCounts> {
        let mut breakdown: BTreeMap<String, EcosystemCounts> = BTreeMap::new();

        for comp in &self.added {
            let eco = comp.ecosystem.as_deref().unwrap_or("unknown").to_string();
            breakdown.entry(eco).or_default().added += 1;
        }

        for comp in &self.removed {
            let eco = comp.ecosystem.as_deref().unwrap_or("unknown").to_string();
            breakdown.entry(eco).or_default().removed += 1;
        }

        for change in &self.changed {
            let eco = self
                .ecosystem_filter
                .change_ecosystem(change)
                .unwrap_or("unknown")
                .to_string();
            breakdown.entry(eco).or_default().changed += 1;
        }

        breakdown
    }

    /// groups the full diff by ecosystem, returning per-ecosystem slices.
    ///
    /// components without an ecosystem are grouped under `"unknown"`.
    pub fn group_by_ecosystem(&self) -> GroupedDiff {
        group_components_by_ecosystem(
            self.added.iter().cloned(),
            self.removed.iter().cloned(),
            self.changed.iter().cloned(),
            self.edge_diffs.clone(),
            self.metadata_changed.clone(),
            &self.ecosystem_filter,
        )
    }

    /// keeps the edge diffs `keep` accepts, after it trims them, and the names they still use.
    fn retain_edges(&mut self, keep: impl FnMut(&mut EdgeDiff) -> bool) {
        self.edge_diffs.retain_mut(keep);

        let mut referenced_ids = BTreeSet::new();
        for edge in &self.edge_diffs {
            referenced_ids.insert(&edge.parent);
            referenced_ids.extend(edge.added.keys());
            referenced_ids.extend(edge.removed.keys());
            referenced_ids.extend(edge.kind_changed.keys());
        }
        self.component_names
            .retain(|id, _| referenced_ids.contains(id));
    }

    /// keeps only the changes to the fields in `only`: a changed component left
    /// with none counts as unchanged, and edge diffs are dropped unless `only`
    /// holds [`Field::Deps`].
    pub fn retain_fields(&mut self, only: &[Field]) {
        let changed = self.changed.len();
        self.changed.retain_mut(|change| {
            change.changes.retain(|fc| only.contains(&fc.field()));
            change.is_downgrade &= only.contains(&Field::Version);
            change.is_hash_algorithm_downgrade &= only.contains(&Field::Hashes);
            !change.changes.is_empty()
        });
        self.unchanged += changed - self.changed.len();
        if !only.contains(&Field::Deps) {
            self.edge_diffs.clear();
            self.component_names.clear();
        }
    }
}

/// the loop behind [`Diff::group_by_ecosystem`].
fn group_components_by_ecosystem(
    added: impl IntoIterator<Item = Component>,
    removed: impl IntoIterator<Item = Component>,
    changed: impl IntoIterator<Item = ComponentChange>,
    edge_diffs: Vec<EdgeDiff>,
    metadata_changed: Option<MetadataChange>,
    filter: &EcosystemFilter,
) -> GroupedDiff {
    let mut ecosystems: BTreeMap<String, EcosystemDiff> = BTreeMap::new();

    for c in added {
        let eco = c.ecosystem.as_deref().unwrap_or("unknown").to_string();
        ecosystems.entry(eco).or_default().added.push(c);
    }
    for c in removed {
        let eco = c.ecosystem.as_deref().unwrap_or("unknown").to_string();
        ecosystems.entry(eco).or_default().removed.push(c);
    }
    for c in changed {
        let eco = filter.change_ecosystem(&c).unwrap_or("unknown").to_string();
        ecosystems.entry(eco).or_default().changed.push(c);
    }

    GroupedDiff {
        by_ecosystem: ecosystems,
        edge_diffs,
        metadata_changed,
    }
}

/// diff grouped by package ecosystem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupedDiff {
    pub by_ecosystem: BTreeMap<String, EcosystemDiff>,
    pub edge_diffs: Vec<EdgeDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_changed: Option<MetadataChange>,
}

impl GroupedDiff {
    /// derives per-ecosystem counts from the already-grouped data.
    ///
    /// this avoids a redundant traversal when both grouped components and
    /// counts are needed — call [`Diff::group_by_ecosystem`] once, then
    /// derive counts from the result.
    pub fn ecosystem_breakdown(&self) -> BTreeMap<String, EcosystemCounts> {
        self.by_ecosystem
            .iter()
            .map(|(eco, eco_diff)| {
                (
                    eco.clone(),
                    EcosystemCounts {
                        added: eco_diff.added.len(),
                        removed: eco_diff.removed.len(),
                        changed: eco_diff.changed.len(),
                    },
                )
            })
            .collect()
    }
}

/// per-ecosystem slice of added, removed, and changed components.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EcosystemDiff {
    pub added: Vec<Component>,
    pub removed: Vec<Component>,
    pub changed: Vec<ComponentChange>,
}

/// the name reports show for a component: its purl, else `name@version`, else `name`.
pub(crate) fn component_label(comp: &Component) -> Cow<'_, str> {
    match (&comp.purl, &comp.version) {
        (Some(purl), _) => Cow::Borrowed(purl),
        (None, Some(version)) => Cow::Owned(format!("{}@{}", comp.name, version)),
        (None, None) => Cow::Borrowed(&comp.name),
    }
}

/// a component that exists in both SBOMs with detected changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentChange {
    /// the component identifier (from the new SBOM).
    pub id: ComponentId,
    /// the component as it appeared in the old SBOM.
    pub old: Component,
    /// the component as it appears in the new SBOM.
    pub new: Component,
    /// list of specific field changes detected.
    pub changes: Vec<FieldChange>,
    /// true when the version change is a downgrade (higher to lower).
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_downgrade: bool,
    /// true when the strongest hash algorithm got weaker.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_hash_algorithm_downgrade: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

/// the ecosystem a matched pair's versions should be ordered in: the side that
/// declares one, or `None` when the two sides declare different ecosystems and
/// neither ruleset applies. feeds
/// [`sbom_model::versions::is_version_downgrade_for_ecosystem`].
pub fn pair_ecosystem<'a>(old: &'a Component, new: &'a Component) -> Option<&'a str> {
    match (old.ecosystem.as_deref(), new.ecosystem.as_deref()) {
        (Some(a), Some(b)) if a != b => None,
        (a, b) => a.or(b),
    }
}

/// a dependency edge change for a single parent component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeDiff {
    /// the parent component whose dependencies changed.
    pub parent: ComponentId,
    /// dependencies added in the new SBOM, with their dependency kind.
    pub added: BTreeMap<ComponentId, DependencyKind>,
    /// dependencies removed from the old SBOM, with their dependency kind.
    pub removed: BTreeMap<ComponentId, DependencyKind>,
    /// dependencies whose kind changed between old and new (old_kind, new_kind).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kind_changed: BTreeMap<ComponentId, (DependencyKind, DependencyKind)>,
}

/// a specific field that changed between two versions of a component.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FieldChange {
    /// version changed: (old, new).
    Version(Option<String>, Option<String>),
    /// licenses changed: (old, new).
    License(BTreeSet<String>, BTreeSet<String>),
    /// the declared SPDX license expression changed while the flattened
    /// identifier set stayed the same: (old, new). a `WITH` exception being
    /// added or dropped, or `OR` becoming `AND`, shows up here.
    LicenseExpression(Option<String>, Option<String>),
    /// supplier changed: (old, new).
    Supplier(Option<String>, Option<String>),
    /// package URL changed: (old, new).
    Purl(Option<String>, Option<String>),
    /// description changed: (old, new).
    Description(Option<String>, Option<String>),
    /// hashes changed: (old, new).
    Hashes(BTreeMap<String, String>, BTreeMap<String, String>),
    /// ecosystem changed: (old, new).
    Ecosystem(Option<String>, Option<String>),
}

impl FieldChange {
    fn field(&self) -> Field {
        match self {
            FieldChange::Version(..) => Field::Version,
            FieldChange::License(..) | FieldChange::LicenseExpression(..) => Field::License,
            FieldChange::Supplier(..) => Field::Supplier,
            FieldChange::Purl(..) => Field::Purl,
            FieldChange::Description(..) => Field::Description,
            FieldChange::Hashes(..) => Field::Hashes,
            FieldChange::Ecosystem(..) => Field::Ecosystem,
        }
    }
}

/// fields that can be compared and filtered.
///
/// use with [`DiffOptions::only`] to limit comparison to specific fields.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum Field {
    /// package version.
    Version,
    /// license identifiers.
    License,
    /// supplier/publisher.
    Supplier,
    /// package URL.
    Purl,
    /// human-readable description.
    Description,
    /// checksums.
    Hashes,
    /// package ecosystem.
    Ecosystem,
    /// dependency edges.
    Deps,
}

/// how many same-identity candidates a reconciliation bucket may hold before
/// the version alignment gives up and pairs them by id.
const MAX_ALIGNED_CANDIDATES: usize = 256;

/// a component's (ecosystem, purl namespace) during reconciliation; `None` in
/// either slot is unknown and matches any value.
type IdentityKey = (Option<String>, Option<String>);

/// a purl without a namespace yields `Some("")`, unlike a missing or unparseable purl.
fn identity_key(component: &Component) -> IdentityKey {
    let namespace = component
        .parsed_purl()
        .map(|purl| purl.namespace().unwrap_or_default().to_string());
    (component.ecosystem.clone(), namespace)
}

fn identity_keys_compatible(a: &IdentityKey, b: &IdentityKey) -> bool {
    let compatible = |a: &Option<String>, b: &Option<String>| a.is_none() || b.is_none() || a == b;
    compatible(&a.0, &b.0) && compatible(&a.1, &b.1)
}

/// a parseable purl's (type, namespace, name), canonicalised as in the component's id.
type PurlIdentity = (String, Option<String>, String);

/// the qualifiers that, with the subpath, tell the variants of a package apart.
const VARIANT_QUALIFIERS: [&str; 5] = ["arch", "classifier", "platform", "subdir", "type"];

/// a purl's subpath and [`VARIANT_QUALIFIERS`].
type PurlVariant = (Option<String>, [Option<String>; 5]);

/// what a component with a parseable purl pairs on.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PurlKey {
    package: PurlIdentity,
    /// the subpath of a go purl without its major version: every module of a
    /// repository has versions of its own, so it is as good as another package.
    go_module: Option<String>,
    /// the major version that ends a go purl's subpath.
    go_major: Option<String>,
    /// `None` when the package has one variant per side, and nothing to tell apart.
    variant: Option<PurlVariant>,
}

impl PurlKey {
    fn new(component: &Component) -> Option<Self> {
        let purl = component.parsed_purl()?;
        let qualifier = |key: &str| {
            let value = purl.qualifiers().get(key)?.to_string();
            // a package built for every platform may be any of its variants, and conda's
            // `type` is the format of the file.
            let any = matches!(key, "arch" | "subdir")
                && matches!(value.as_str(), "all" | "any" | "noarch");
            (!any && (key != "type" || purl.ty() != "conda")).then_some(value)
        };
        let mut subpath = purl.subpath().map(str::to_string);
        let (mut go_module, mut go_major) = (None, None);
        if purl.ty() == "golang" {
            (go_module, go_major) = split_go_major(&subpath.take().unwrap_or_default());
        }
        Some(Self {
            package: (
                purl.ty().to_string(),
                purl.namespace().map(str::to_string),
                purl.name().to_string(),
            ),
            go_module,
            go_major,
            variant: Some((subpath, VARIANT_QUALIFIERS.map(qualifier))),
        })
    }

    /// the key that every version and variant of the package shares.
    fn any_variant(&self) -> Self {
        Self {
            go_major: None,
            variant: None,
            ..self.clone()
        }
    }

    /// whether the purl has neither a subpath nor a variant qualifier, which leaves the
    /// variant unknown.
    fn is_unqualified(&self) -> bool {
        self.variant == Some(PurlVariant::default())
    }
}

/// splits the major version (`v2` and up) off the end of a go module's path:
/// `sdk/storage/v2` is (`sdk/storage`, `v2`).
fn split_go_major(path: &str) -> (Option<String>, Option<String>) {
    let non_empty = |part: &str| (!part.is_empty()).then(|| part.to_string());
    let (parent, last) = path.rsplit_once('/').unwrap_or(("", path));
    let is_major = last.strip_prefix('v').is_some_and(|digits| {
        digits.bytes().all(|b| b.is_ascii_digit())
            && !digits.starts_with('0')
            && !matches!(digits, "" | "1")
    });
    if is_major {
        (non_empty(parent), non_empty(last))
    } else {
        (non_empty(path), None)
    }
}

/// the packages, by [`PurlKey::any_variant`], that one sbom lists in several variants.
fn packages_in_several_variants(keys: &BTreeMap<ComponentId, PurlKey>) -> BTreeSet<PurlKey> {
    let mut variants: BTreeMap<PurlKey, BTreeSet<&Option<PurlVariant>>> = BTreeMap::new();
    for key in keys.values() {
        variants
            .entry(key.any_variant())
            .or_default()
            .insert(&key.variant);
    }
    variants.retain(|_, variants| variants.len() > 1);
    variants.into_keys().collect()
}

/// groups the components that are not in `matched` by a key made from their own.
fn purl_buckets(
    keys: &BTreeMap<ComponentId, PurlKey>,
    matched: &HashSet<ComponentId>,
    bucket: impl Fn(&PurlKey) -> PurlKey,
) -> BTreeMap<PurlKey, Vec<ComponentId>> {
    let mut buckets: BTreeMap<PurlKey, Vec<ComponentId>> = BTreeMap::new();
    for (id, key) in keys {
        if !matched.contains(id) {
            buckets.entry(bucket(key)).or_default().push(id.clone());
        }
    }
    buckets
}

/// whether two purls are equal once parsed; an unparseable purl compares as a string.
fn purls_equal(old: Option<&str>, new: Option<&str>) -> bool {
    old == new
        || match (old.map(parse_purl), new.map(parse_purl)) {
            (Some(Some(a)), Some(Some(b))) => a == b,
            _ => false,
        }
}

/// the ecosystems a diff and its gates cover, as `--include-ecosystem` and
/// `--exclude-ecosystem` select them.
///
/// names match case-insensitively, and a component without an ecosystem is in `unknown`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EcosystemFilter {
    include: BTreeSet<String>,
    exclude: BTreeSet<String>,
}

impl EcosystemFilter {
    /// keeps the ecosystems in `include` (all of them when it is empty) not in `exclude`.
    pub fn new<S: AsRef<str>>(
        include: impl IntoIterator<Item = S>,
        exclude: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            include: include
                .into_iter()
                .map(|eco| eco.as_ref().to_ascii_lowercase())
                .collect(),
            exclude: exclude
                .into_iter()
                .map(|eco| eco.as_ref().to_ascii_lowercase())
                .collect(),
        }
    }

    /// whether the filter names no ecosystem, and so keeps everything.
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// whether the filter keeps `ecosystem`; `None` is `unknown`.
    pub fn matches(&self, ecosystem: Option<&str>) -> bool {
        let ecosystem = ecosystem.unwrap_or("unknown").to_ascii_lowercase();
        (self.include.is_empty() || self.include.contains(&ecosystem))
            && !self.exclude.contains(&ecosystem)
    }

    fn keeps(&self, component: &Component) -> bool {
        self.matches(component.ecosystem.as_deref())
    }

    /// the ecosystem a change is grouped under: its new one, or its old one
    /// when the filter keeps only that.
    fn change_ecosystem<'a>(&self, change: &'a ComponentChange) -> Option<&'a str> {
        if !self.keeps(&change.new) && self.keeps(&change.old) {
            change.old.ecosystem.as_deref()
        } else {
            change.new.ecosystem.as_deref()
        }
    }

    /// `sbom` cut down to the components the filter keeps and the dependency edges between them.
    pub fn restrict<'a>(&self, sbom: &'a Sbom) -> Cow<'a, Sbom> {
        if self.is_empty() {
            return Cow::Borrowed(sbom);
        }
        let mut restricted = Sbom::default();
        restricted.metadata = sbom.metadata.clone();
        restricted.components = sbom
            .components
            .iter()
            .filter(|(_, c)| self.keeps(c))
            .map(|(id, c)| (id.clone(), c.clone()))
            .collect();
        restricted.warnings = sbom.warnings.clone();
        keep_edges_between_components(&mut restricted, &sbom.dependencies);
        Cow::Owned(restricted)
    }
}

/// sets `sbom`'s dependency edges to those in `dependencies` with both ends in its components.
fn keep_edges_between_components(
    sbom: &mut Sbom,
    dependencies: &BTreeMap<ComponentId, BTreeMap<ComponentId, DependencyKind>>,
) {
    sbom.dependencies.clear();
    for (parent, children) in dependencies {
        if !sbom.components.contains_key(parent) {
            continue;
        }
        for (child, kind) in children {
            if sbom.components.contains_key(child) {
                sbom.insert_dependency(parent.clone(), child.clone(), *kind);
            }
        }
    }
    sbom.rebuild_reverse_deps();
}

/// SBOM comparison engine.
///
/// compares two SBOMs and produces a [`Diff`] describing the changes.
/// components are matched first by ID (purl), then by the purl's type,
/// namespace and name, within one variant of a package when it has several
/// and names them,
/// then by identity (name, ecosystem and purl namespace).
pub struct Differ;

/// what [`Differ::diff`] compares and reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffOptions {
    /// the fields to report; every field when empty.
    pub only: Vec<Field>,
    /// the ecosystems to compare.
    pub ecosystems: EcosystemFilter,
}

impl Differ {
    /// compares two SBOMs and returns the differences.
    ///
    /// both SBOMs are normalized in place before comparison to ignore irrelevant
    /// differences like ordering or metadata timestamps.
    ///
    /// added and removed components are kept by their own ecosystem and a changed
    /// component when either side's is kept; a kept change counts in both totals.
    /// an edge change is kept when its parent is kept on either side and its child
    /// on the side the edge is on: the new side for an added dependency, the old
    /// side for a removed one, and either side for a changed kind.
    ///
    /// # Example
    ///
    /// ```
    /// use sbom_diff::{DiffOptions, Differ, EcosystemFilter, Field};
    /// use sbom_model::Sbom;
    ///
    /// let old = Sbom::default();
    /// let new = Sbom::default();
    ///
    /// // compare all fields
    /// let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
    ///
    /// // compare only version and license changes of npm packages
    /// let options = DiffOptions {
    ///     only: vec![Field::Version, Field::License],
    ///     ecosystems: EcosystemFilter::new(["npm"], []),
    /// };
    /// let diff = Differ::diff(old, new, &options);
    /// ```
    pub fn diff(old: Sbom, new: Sbom, options: &DiffOptions) -> Diff {
        let mut diff = Self::diff_filtered(old, new, &options.ecosystems);
        if !options.only.is_empty() {
            diff.retain_fields(&options.only);
        }
        diff
    }

    fn diff_all(mut old: Sbom, mut new: Sbom) -> Diff {
        // compare metadata before normalize() strips volatile fields
        let metadata_changed = {
            let mut mc = MetadataChange {
                timestamp: None,
                tools: None,
                authors: None,
            };
            if old.metadata.timestamp != new.metadata.timestamp {
                mc.timestamp = Some((
                    old.metadata.timestamp.clone(),
                    new.metadata.timestamp.clone(),
                ));
            }
            if old.metadata.tools != new.metadata.tools {
                mc.tools = Some((old.metadata.tools.clone(), new.metadata.tools.clone()));
            }
            if old.metadata.authors != new.metadata.authors {
                mc.authors = Some((old.metadata.authors.clone(), new.metadata.authors.clone()));
            }
            if mc.is_empty() {
                None
            } else {
                Some(mc)
            }
        };

        old.normalize();
        new.normalize();

        // phase 1: collect match decisions using only borrows — no component
        // clones. we record (old_id, new_id, field_changes) triples for pairs
        // that actually differ and track all matched IDs for later draining.
        let mut changed_pairs: Vec<(ComponentId, ComponentId, Vec<FieldChange>)> = Vec::new();
        let mut matched_old: HashSet<ComponentId> = HashSet::new();
        let mut matched_new: HashSet<ComponentId> = HashSet::new();

        // track old_id -> new_id mappings for edge reconciliation
        let mut id_mapping: BTreeMap<ComponentId, ComponentId> = BTreeMap::new();

        // 1. match by ID
        for (id, new_comp) in &new.components {
            if let Some(old_comp) = old.components.get(id) {
                matched_old.insert(id.clone());
                matched_new.insert(id.clone());
                id_mapping.insert(id.clone(), id.clone());

                let fields = Self::compute_fields(old_comp, new_comp);
                if !fields.is_empty() {
                    changed_pairs.push((id.clone(), id.clone(), fields));
                }
            }
        }

        // 2. reconciliation by the purl's (type, namespace, name), whatever the name field says.
        // a package listed in several variants on either side pairs each with itself only, as
        // an unrelated variant's version says nothing about this one's; one without a variant
        // pairs with any when the other side has none like it. a go module pairs within one
        // major version first.
        let purl_keys = |sbom: &Sbom| -> BTreeMap<ComponentId, PurlKey> {
            let key = |(id, comp): (&ComponentId, _)| Some((id.clone(), PurlKey::new(comp)?));
            sbom.components.iter().filter_map(key).collect()
        };
        let (old_keys, new_keys) = (purl_keys(&old), purl_keys(&new));
        let mut several_variants = packages_in_several_variants(&old_keys);
        several_variants.extend(packages_in_several_variants(&new_keys));
        let across_versions = |key: &PurlKey| {
            let package = key.any_variant();
            if several_variants.contains(&package) {
                PurlKey {
                    go_major: None,
                    ..key.clone()
                }
            } else {
                package
            }
        };
        let mut identity_pairs: Vec<(ComponentId, ComponentId)> = Vec::new();
        for exact in [true, false] {
            let bucket = |key: &PurlKey| {
                if exact {
                    key.clone()
                } else {
                    across_versions(key)
                }
            };
            let old_by_purl = purl_buckets(&old_keys, &matched_old, bucket);
            for (key, new_ids) in &purl_buckets(&new_keys, &matched_new, bucket) {
                if let Some(old_ids) = old_by_purl.get(key) {
                    identity_pairs.extend(Self::align_by_version(old_ids, new_ids, &old, &new));
                }
            }
            for (old_id, new_id) in &identity_pairs {
                matched_old.insert(old_id.clone());
                matched_new.insert(new_id.clone());
            }
        }
        let pairs = Self::pair_unqualified(
            (&old, &old_keys, &matched_old),
            (&new, &new_keys, &matched_new),
        );
        for (old_id, new_id) in &pairs {
            matched_old.insert(old_id.clone());
            matched_new.insert(new_id.clone());
        }
        identity_pairs.extend(pairs);

        // a package left over on both sides was kept apart above, and its name must not
        // pair it after all.
        let left_over = |keys: &BTreeMap<ComponentId, PurlKey>, matched: &HashSet<ComponentId>| {
            keys.iter()
                .filter(|(id, _)| !matched.contains(*id))
                .map(|(_, key)| key.package.clone())
                .collect::<BTreeSet<PurlIdentity>>()
        };
        let kept_apart = &left_over(&old_keys, &matched_old) & &left_over(&new_keys, &matched_new);
        let is_kept_apart = |keys: &BTreeMap<ComponentId, PurlKey>, id: &ComponentId| {
            keys.get(id)
                .is_some_and(|key| kept_apart.contains(&key.package))
        };

        // what is left matches by "identity" (name, ecosystem, purl namespace):
        // a purl renamed under one name, or a component without a purl.
        // an ecosystem or namespace of None is a wildcard that matches any value.
        //
        // the map is keyed by name, then by (ecosystem, namespace), so the
        // wildcard lookup is O(k) where k is the number of distinct keys sharing
        // that name, rather than a linear scan of the entire map.
        let mut old_identity_map: BTreeMap<String, BTreeMap<IdentityKey, Vec<ComponentId>>> =
            BTreeMap::new();
        for (id, comp) in &old.components {
            if !matched_old.contains(id) && !is_kept_apart(&old_keys, id) {
                old_identity_map
                    .entry(comp.name.clone())
                    .or_default()
                    .entry(identity_key(comp))
                    .or_default()
                    .push(id.clone());
            }
        }
        let mut new_identity_map: BTreeMap<String, BTreeMap<IdentityKey, Vec<ComponentId>>> =
            BTreeMap::new();
        for (id, comp) in &new.components {
            if !matched_new.contains(id) && !is_kept_apart(&new_keys, id) {
                new_identity_map
                    .entry(comp.name.clone())
                    .or_default()
                    .entry(identity_key(comp))
                    .or_default()
                    .push(id.clone());
            }
        }

        // 2a. exact (ecosystem, namespace, name) matches are resolved a whole
        // bucket at a time, so several versions of one package pair up in
        // version order.
        for (name, new_by_key) in &new_identity_map {
            let Some(old_by_key) = old_identity_map.get_mut(name) else {
                continue;
            };
            for (key, new_ids) in new_by_key {
                let Some(old_ids) = old_by_key.get_mut(key) else {
                    continue;
                };
                let pairs = Self::align_by_version(old_ids, new_ids, &old, &new);
                let consumed: HashSet<ComponentId> =
                    pairs.iter().map(|(old_id, _)| old_id.clone()).collect();
                old_ids.retain(|id| !consumed.contains(id));
                identity_pairs.extend(pairs);
            }
        }
        for (_, new_id) in &identity_pairs {
            matched_new.insert(new_id.clone());
        }

        // 2b. what is left falls through to the wildcard cases, aligned by
        // version as well; a new component pools every old key of that name it
        // is compatible with, so the version-nearest candidate wins over the
        // alphabetically first.
        for (name, new_by_key) in &new_identity_map {
            let Some(old_by_key) = old_identity_map.get_mut(name) else {
                continue;
            };
            for (key, new_ids) in new_by_key {
                let new_ids: Vec<ComponentId> = new_ids
                    .iter()
                    .filter(|id| !matched_new.contains(*id))
                    .cloned()
                    .collect();
                if new_ids.is_empty() {
                    continue;
                }
                let old_ids: Vec<ComponentId> = old_by_key
                    .iter()
                    .filter(|(old_key, _)| identity_keys_compatible(key, old_key))
                    .flat_map(|(_, ids)| ids.iter().cloned())
                    .collect();
                let pairs = Self::align_by_version(&old_ids, &new_ids, &old, &new);
                let consumed: HashSet<ComponentId> =
                    pairs.iter().map(|(old_id, _)| old_id.clone()).collect();
                for ids in old_by_key.values_mut() {
                    ids.retain(|id| !consumed.contains(id));
                }
                for (_, new_id) in &pairs {
                    matched_new.insert(new_id.clone());
                }
                identity_pairs.extend(pairs);
            }
        }

        identity_pairs.sort_by(|a, b| a.1.cmp(&b.1));
        for (old_id, new_id) in identity_pairs {
            let (Some(old_comp), Some(new_comp)) =
                (old.components.get(&old_id), new.components.get(&new_id))
            else {
                continue;
            };
            matched_old.insert(old_id.clone());
            matched_new.insert(new_id.clone());
            id_mapping.insert(old_id.clone(), new_id.clone());

            let fields = Self::compute_fields(old_comp, new_comp);
            if !fields.is_empty() {
                changed_pairs.push((old_id, new_id, fields));
            }
        }

        // 3. compute totals (must happen before draining the maps)
        let old_total = old.components.len();
        let new_total = new.components.len();
        let matched = matched_old.len();
        let unchanged = matched - changed_pairs.len();

        // 4. compute edge diffs (needs dependencies, not component values)
        let edge_diffs = Self::compute_edge_diffs(&old, &new, &id_mapping);

        // 5. build human-readable name map (needs component maps intact)
        let component_names = Self::build_component_names(&old, &new, &edge_diffs);

        // phase 2: drain components by moving them out of the maps, avoiding
        // all Component::clone() calls.

        // 6. drain changed pairs — swap_remove moves values out of the IndexMap
        let mut changed = Vec::with_capacity(changed_pairs.len());
        for (old_id, new_id, fields) in changed_pairs {
            let old_comp = old.components.swap_remove(&old_id).unwrap();
            let new_comp = new.components.swap_remove(&new_id).unwrap();
            let ecosystem = pair_ecosystem(&old_comp, &new_comp);
            let downgrade = fields.iter().any(|f| match f {
                FieldChange::Version(Some(old_ver), Some(new_ver)) => {
                    is_version_downgrade_for_ecosystem(ecosystem, old_ver, new_ver)
                }
                _ => false,
            });
            let hash_downgrade = fields.iter().any(|f| match f {
                FieldChange::Hashes(old_hashes, new_hashes) => {
                    is_hash_algorithm_downgrade(old_hashes, new_hashes)
                }
                _ => false,
            });
            changed.push(ComponentChange {
                id: new_comp.id.clone(),
                old: old_comp,
                new: new_comp,
                changes: fields,
                is_downgrade: downgrade,
                is_hash_algorithm_downgrade: hash_downgrade,
            });
        }

        // 7. remove unchanged matched components and sort the rest by id
        old.components.retain(|id, _| !matched_old.contains(id));
        new.components.retain(|id, _| !matched_new.contains(id));
        old.components.sort_keys();
        new.components.sort_keys();

        // 8. drain remaining: everything left is unmatched
        let added: Vec<Component> = new.components.into_values().collect();
        let removed: Vec<Component> = old.components.into_values().collect();

        Diff {
            added,
            removed,
            changed,
            edge_diffs,
            metadata_changed,
            old_total,
            new_total,
            unchanged,
            component_names,
            ecosystem_filter: EcosystemFilter::default(),
        }
    }

    fn diff_filtered(old: Sbom, new: Sbom, filter: &EcosystemFilter) -> Diff {
        if filter.is_empty() {
            return Self::diff_all(old, new);
        }
        let ecosystems = |sbom: &Sbom| -> BTreeMap<ComponentId, Option<String>> {
            sbom.components
                .iter()
                .map(|(id, c)| (id.clone(), c.ecosystem.clone()))
                .collect()
        };
        let (mut old_ecosystems, new_ecosystems) = (ecosystems(&old), ecosystems(&new));
        let new_kept_total = new.components.values().filter(|c| filter.keeps(c)).count();

        let mut diff = Self::diff_all(old, new);
        // edge diffs name a matched component by its new id
        old_ecosystems.extend(
            diff.changed
                .iter()
                .map(|c| (c.id.clone(), c.old.ecosystem.clone())),
        );
        let kept = |side: &BTreeMap<ComponentId, Option<String>>,
                    other: &BTreeMap<ComponentId, Option<String>>,
                    id: &ComponentId| {
            side.get(id)
                .or_else(|| other.get(id))
                .is_none_or(|eco| filter.matches(eco.as_deref()))
        };
        let kept_old = |id: &ComponentId| kept(&old_ecosystems, &new_ecosystems, id);
        let kept_new = |id: &ComponentId| kept(&new_ecosystems, &old_ecosystems, id);

        diff.added.retain(|c| filter.keeps(c));
        diff.removed.retain(|c| filter.keeps(c));
        diff.changed
            .retain(|c| filter.keeps(&c.old) || filter.keeps(&c.new));
        diff.retain_edges(|edge| {
            if !kept_old(&edge.parent) && !kept_new(&edge.parent) {
                return false;
            }
            edge.added.retain(|child, _| kept_new(child));
            edge.removed.retain(|child, _| kept_old(child));
            edge.kind_changed
                .retain(|child, _| kept_old(child) || kept_new(child));
            !(edge.added.is_empty() && edge.removed.is_empty() && edge.kind_changed.is_empty())
        });

        let changed_new = diff.changed.iter().filter(|c| filter.keeps(&c.new)).count();
        // cannot underflow: the kept added components and the changes kept by their
        // new side are disjoint subsets of the kept new components, and normalize()
        // does not touch an ecosystem.
        diff.unchanged = new_kept_total - diff.added.len() - changed_new;
        let matched = diff.changed.len() + diff.unchanged;
        diff.old_total = diff.removed.len() + matched;
        diff.new_total = diff.added.len() + matched;
        diff.ecosystem_filter = filter.clone();
        diff
    }

    /// [`diff_filtered`](Self::diff_filtered), and `new` cut down to the components
    /// the diff covers and the dependency edges between them.
    ///
    /// the components are the ones the filter keeps, as in
    /// [`EcosystemFilter::restrict`], plus the new side of each change kept only
    /// by its old ecosystem, so a gate on the new sbom sees what the diff gates see.
    /// with an empty filter, the scope is a copy of `new`.
    pub(crate) fn diff_with_scope(old: Sbom, new: Sbom, filter: &EcosystemFilter) -> (Diff, Sbom) {
        let mut scope = filter.restrict(&new).into_owned();
        if filter.is_empty() {
            return (Self::diff_all(old, new), scope);
        }
        let dependencies = new.dependencies.clone();

        let diff = Self::diff_filtered(old, new, filter);
        let mut widened = false;
        for change in diff.changed.iter().filter(|c| !filter.keeps(&c.new)) {
            scope
                .components
                .insert(change.id.clone(), change.new.clone());
            widened = true;
        }
        if widened {
            keep_edges_between_components(&mut scope, &dependencies);
        }
        (diff, scope)
    }

    /// pairs what is left of a package between a side that lists it without a variant and
    /// one that always names the variant: the unnamed one may be any of those.
    ///
    /// a pair is a downgrade only when the unnamed component is one against every version
    /// of the package on the other side; otherwise it may have been the variant that wasn't.
    fn pair_unqualified(
        (old, old_keys, matched_old): (
            &Sbom,
            &BTreeMap<ComponentId, PurlKey>,
            &HashSet<ComponentId>,
        ),
        (new, new_keys, matched_new): (
            &Sbom,
            &BTreeMap<ComponentId, PurlKey>,
            &HashSet<ComponentId>,
        ),
    ) -> Vec<(ComponentId, ComponentId)> {
        let is_downgrade = |old_id: &ComponentId, new_id: &ComponentId| {
            let (Some(old), Some(new)) = (old.components.get(old_id), new.components.get(new_id))
            else {
                return false;
            };
            let (Some(old_version), Some(new_version)) = (&old.version, &new.version) else {
                return false;
            };
            is_version_downgrade_for_ecosystem(pair_ecosystem(old, new), old_version, new_version)
        };
        let without_variant = |keys: &BTreeMap<ComponentId, PurlKey>| -> BTreeSet<PurlKey> {
            let unqualified = keys.values().filter(|key| key.is_unqualified());
            unqualified.map(PurlKey::any_variant).collect()
        };
        let (old_without, new_without) = (without_variant(old_keys), without_variant(new_keys));
        let listed_old = purl_buckets(old_keys, &HashSet::new(), PurlKey::any_variant);
        let listed_new = purl_buckets(new_keys, &HashSet::new(), PurlKey::any_variant);
        let mut left_old = purl_buckets(old_keys, matched_old, PurlKey::any_variant);
        let left_new = purl_buckets(new_keys, matched_new, PurlKey::any_variant);

        let mut pairs = Vec::new();
        for (package, mut new_ids) in left_new {
            let old_is_unnamed = old_without.contains(&package);
            if old_is_unnamed == new_without.contains(&package) {
                continue;
            }
            let (Some(mut old_ids), Some(all_old), Some(all_new)) = (
                left_old.remove(&package),
                listed_old.get(&package),
                listed_new.get(&package),
            ) else {
                continue;
            };
            if old_is_unnamed {
                old_ids.retain(|id| old_keys.get(id).is_some_and(PurlKey::is_unqualified));
            } else {
                new_ids.retain(|id| new_keys.get(id).is_some_and(PurlKey::is_unqualified));
            }
            let mut aligned = Self::align_by_version(&old_ids, &new_ids, old, new);
            aligned.retain(|(old_id, new_id)| {
                !is_downgrade(old_id, new_id)
                    || if old_is_unnamed {
                        all_new.iter().all(|id| is_downgrade(old_id, id))
                    } else {
                        all_old.iter().all(|id| is_downgrade(id, new_id))
                    }
            });
            pairs.append(&mut aligned);
        }
        pairs
    }

    /// pairs same-identity candidates by aligning them in version order, so that
    /// pairings never cross; unequal counts and ties resolve to the smallest
    /// total distance in the merged version order, then to the fewest downgrades.
    ///
    /// candidates whose versions admit no total order — absent, opaque, or of
    /// mixed [`Version`] variants — are paired by id instead, as are buckets
    /// above [`MAX_ALIGNED_CANDIDATES`].
    fn align_by_version(
        old_ids: &[ComponentId],
        new_ids: &[ComponentId],
        old: &Sbom,
        new: &Sbom,
    ) -> Vec<(ComponentId, ComponentId)> {
        let by_id = || -> Vec<(ComponentId, ComponentId)> {
            old_ids
                .iter()
                .cloned()
                .zip(new_ids.iter().cloned())
                .collect()
        };

        if old_ids.is_empty() || new_ids.is_empty() {
            return Vec::new();
        }
        if old_ids.len() > MAX_ALIGNED_CANDIDATES || new_ids.len() > MAX_ALIGNED_CANDIDATES {
            return by_id();
        }

        let mut merged: Vec<(Version, u8, &ComponentId)> =
            Vec::with_capacity(old_ids.len() + new_ids.len());
        for (side, ids, sbom) in [(0u8, old_ids, old), (1u8, new_ids, new)] {
            for id in ids {
                let component = sbom.components.get(id);
                let Some(version) = component.and_then(|c| c.version.as_deref()) else {
                    return by_id();
                };
                let ecosystem = component.and_then(|c| c.ecosystem.as_deref());
                merged.push((Version::parse_for_ecosystem(ecosystem, version), side, id));
            }
        }
        // `sort_by` needs a strict weak ordering; comparability is an equivalence, so
        // one class check against the first element rules out a mixed-class bucket.
        let first = &merged[0].0;
        if first.partial_cmp_lenient(first).is_none()
            || merged
                .iter()
                .any(|(version, ..)| first.partial_cmp_lenient(version).is_none())
        {
            return by_id();
        }
        // a semver pre-release is read by PEP 440 against a `Pep440` member and by semver
        // otherwise, so `1.0.0-a1 < 1.0.0-dev1 < 1.0.0a0 < 1.0.0-a1`.
        let (mut prerelease, mut pep440) = (false, false);
        for (version, ..) in &merged {
            match version {
                Version::Semver(v) => prerelease |= !v.pre.is_empty(),
                Version::Pep440(_) => pep440 = true,
                _ => {}
            }
        }
        if prerelease && pep440 {
            return by_id();
        }
        merged.sort_by(|a, b| {
            a.0.partial_cmp_lenient(&b.0)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(b.2))
        });

        let (mut old_ranked, mut new_ranked) = (Vec::new(), Vec::new());
        for (rank, (version, side, id)) in merged.iter().enumerate() {
            if *side == 0 {
                old_ranked.push((rank, *id, version));
            } else {
                new_ranked.push((rank, *id, version));
            }
        }

        let (n, m) = (old_ranked.len(), new_ranked.len());
        let cost = |i: usize, j: usize| {
            (
                old_ranked[i].0.abs_diff(new_ranked[j].0),
                usize::from(old_ranked[i].2.is_downgrade(new_ranked[j].2)),
            )
        };
        let better = |a: (usize, usize, usize), b: (usize, usize, usize)| {
            a.0 > b.0 || (a.0 == b.0 && (a.1, a.2) < (b.1, b.2))
        };
        let paired_with = |(pairs, distance, downgrades): (usize, usize, usize), i, j| {
            let (extra_distance, extra_downgrade) = cost(i, j);
            (
                pairs + 1,
                distance + extra_distance,
                downgrades + extra_downgrade,
            )
        };

        // score[i][j]: best (pairs, total distance, downgrades) from candidates i and j on
        let mut score = vec![vec![(0usize, 0usize, 0usize); m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                let mut best = paired_with(score[i + 1][j + 1], i, j);
                if better(score[i + 1][j], best) {
                    best = score[i + 1][j];
                }
                if better(score[i][j + 1], best) {
                    best = score[i][j + 1];
                }
                score[i][j] = best;
            }
        }

        let mut pairs = Vec::with_capacity(n.min(m));
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            let take = paired_with(score[i + 1][j + 1], i, j);
            if !better(score[i + 1][j], take) && !better(score[i][j + 1], take) {
                pairs.push((old_ranked[i].1.clone(), new_ranked[j].1.clone()));
                i += 1;
                j += 1;
            } else if better(score[i + 1][j], score[i][j + 1]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        pairs
    }

    /// computes dependency edge differences between two SBOMs.
    ///
    /// uses the id_mapping to translate old component IDs to new IDs when
    /// components were matched by identity rather than exact ID match.
    /// tracks dependency kind for added/removed edges and detects kind changes
    /// (e.g. a dependency moving from dev to runtime).
    fn compute_edge_diffs(
        old: &Sbom,
        new: &Sbom,
        id_mapping: &BTreeMap<ComponentId, ComponentId>,
    ) -> Vec<EdgeDiff> {
        let mut edge_diffs = Vec::new();

        // borrow references instead of cloning every ID pair
        let reverse_mapping: BTreeMap<&ComponentId, &ComponentId> = id_mapping
            .iter()
            .map(|(old_id, new_id)| (new_id, old_id))
            .collect();

        // collect parent IDs as references — avoids cloning every key
        let mut all_parents: BTreeSet<&ComponentId> = new.dependencies.keys().collect();
        for old_parent in old.dependencies.keys() {
            all_parents.insert(id_mapping.get(old_parent).unwrap_or(old_parent));
        }

        let empty_deps = BTreeMap::new();

        for parent_id in all_parents {
            // borrow the new dependency map instead of cloning it
            let new_children = new.dependencies.get(parent_id).unwrap_or(&empty_deps);

            let old_parent_id = reverse_mapping.get(parent_id).copied().unwrap_or(parent_id);

            // old children needs translated keys, but use reference keys
            let old_children: BTreeMap<&ComponentId, DependencyKind> = old
                .dependencies
                .get(old_parent_id)
                .map(|children| {
                    children
                        .iter()
                        .map(|(id, &kind)| (id_mapping.get(id).unwrap_or(id), kind))
                        .collect()
                })
                .unwrap_or_default();

            let new_keys: BTreeSet<&ComponentId> = new_children.keys().collect();
            let old_keys: BTreeSet<&ComponentId> = old_children.keys().copied().collect();

            // clone IDs only for entries that actually differ
            let added: BTreeMap<ComponentId, DependencyKind> = new_keys
                .difference(&old_keys)
                .map(|&id| (id.clone(), new_children[id]))
                .collect();
            let removed: BTreeMap<ComponentId, DependencyKind> = old_keys
                .difference(&new_keys)
                .map(|&id| (id.clone(), old_children[id]))
                .collect();

            let kind_changed: BTreeMap<ComponentId, (DependencyKind, DependencyKind)> = new_keys
                .intersection(&old_keys)
                .filter_map(|&id| {
                    let old_kind = old_children[id];
                    let new_kind = new_children[id];
                    if old_kind != new_kind {
                        Some((id.clone(), (old_kind, new_kind)))
                    } else {
                        None
                    }
                })
                .collect();

            if !added.is_empty() || !removed.is_empty() || !kind_changed.is_empty() {
                edge_diffs.push(EdgeDiff {
                    parent: parent_id.clone(),
                    added,
                    removed,
                    kind_changed,
                });
            }
        }

        edge_diffs
    }

    /// builds a human-readable display name map for component IDs in edge diffs.
    ///
    /// only includes entries for hash-based IDs (`h:...`) since purl-based IDs
    /// are already human-readable. looks up component names from both SBOMs.
    fn build_component_names(
        old: &Sbom,
        new: &Sbom,
        edge_diffs: &[EdgeDiff],
    ) -> BTreeMap<ComponentId, String> {
        let mut names = BTreeMap::new();

        // collect all IDs that appear in edge diffs
        let mut ids = BTreeSet::new();
        for edge in edge_diffs {
            ids.insert(&edge.parent);
            ids.extend(edge.added.keys());
            ids.extend(edge.removed.keys());
            ids.extend(edge.kind_changed.keys());
        }

        // only resolve hash-based IDs — purls are already readable
        for id in ids {
            if !id.as_str().starts_with("h:") {
                continue;
            }

            // try new SBOM first (edge diffs use new-SBOM IDs), then old
            let comp = new.components.get(id).or_else(|| old.components.get(id));
            if let Some(comp) = comp {
                names.insert(id.clone(), component_label(comp).into_owned());
            }
        }

        names
    }

    /// compares two components field-by-field, returning the list of
    /// [`FieldChange`]s. an empty vector means the components are identical.
    ///
    /// this is a pure comparison — it does not construct a [`ComponentChange`]
    /// or clone either component. the caller is responsible for building the
    /// final struct from owned values.
    fn compute_fields(old: &Component, new: &Component) -> Vec<FieldChange> {
        let mut changes = Vec::new();

        if old.version != new.version {
            changes.push(FieldChange::Version(
                old.version.clone(),
                new.version.clone(),
            ));
        }

        if !licensings_equivalent(old.licensing(), new.licensing()) {
            changes.push(if old.licenses != new.licenses {
                FieldChange::License(old.licenses.clone(), new.licenses.clone())
            } else {
                FieldChange::LicenseExpression(
                    old.license_expression.clone(),
                    new.license_expression.clone(),
                )
            });
        }

        if old.supplier != new.supplier {
            changes.push(FieldChange::Supplier(
                old.supplier.clone(),
                new.supplier.clone(),
            ));
        }

        if !purls_equal(old.purl.as_deref(), new.purl.as_deref()) {
            changes.push(FieldChange::Purl(old.purl.clone(), new.purl.clone()));
        }

        if old.description != new.description {
            changes.push(FieldChange::Description(
                old.description.clone(),
                new.description.clone(),
            ));
        }

        if old.hashes != new.hashes {
            changes.push(FieldChange::Hashes(old.hashes.clone(), new.hashes.clone()));
        }

        if old.ecosystem != new.ecosystem {
            changes.push(FieldChange::Ecosystem(
                old.ecosystem.clone(),
                new.ecosystem.clone(),
            ));
        }

        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_diff_added_removed() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        let c2 = Component::new("pkg-b".to_string(), Some("1.0".to_string()));

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.changed.len(), 0);
    }

    #[test]
    fn test_diff_changed() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        let mut c2 = c1.clone();
        c2.version = Some("1.1".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.added.len(), 0);
        assert_eq!(diff.removed.len(), 0);
        assert_eq!(diff.changed.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Version(_, _)
        ));
    }

    #[test]
    fn test_diff_field_changes() {
        fn component(edit: impl FnOnce(&mut Component)) -> Component {
            let mut c = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
            edit(&mut c);
            c
        }
        let some = |s: &str| Some(s.to_string());

        for (old_c, new_c, expected) in [
            (
                component(|c| c.licenses = BTreeSet::from(["MIT".into()])),
                component(|c| c.licenses = BTreeSet::from(["Apache-2.0".into()])),
                FieldChange::License(
                    BTreeSet::from(["MIT".into()]),
                    BTreeSet::from(["Apache-2.0".into()]),
                ),
            ),
            (
                component(|c| c.supplier = some("Acme Corp")),
                component(|c| c.supplier = some("New Corp")),
                FieldChange::Supplier(some("Acme Corp"), some("New Corp")),
            ),
            (
                component(|c| {
                    c.hashes.insert("sha256".into(), "aaa".into());
                }),
                component(|c| {
                    c.hashes.insert("sha256".into(), "bbb".into());
                }),
                FieldChange::Hashes(
                    BTreeMap::from([("sha256".into(), "aaa".into())]),
                    BTreeMap::from([("sha256".into(), "bbb".into())]),
                ),
            ),
            (
                component(|c| c.description = some("Old description")),
                component(|c| c.description = some("New description")),
                FieldChange::Description(some("Old description"), some("New description")),
            ),
            // a description added or removed is a change in its direction
            (
                component(|_| {}),
                component(|c| c.description = some("A new description")),
                FieldChange::Description(None, some("A new description")),
            ),
            (
                component(|c| c.description = some("Had a description")),
                component(|_| {}),
                FieldChange::Description(some("Had a description"), None),
            ),
        ] {
            let mut old = Sbom::default();
            let mut new = Sbom::default();
            old.components.insert(old_c.id.clone(), old_c);
            new.components.insert(new_c.id.clone(), new_c);

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), 1, "{expected:?}");
            assert_eq!(diff.changed[0].changes, vec![expected]);
        }
    }

    #[test]
    fn test_diff_description_filtering() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        c1.description = Some("Old".into());
        let mut c2 = c1.clone();
        c2.version = Some("2.0".into());
        c2.description = Some("New".into());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        // only description: should see description change but not version
        let diff = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Description],
                ..Default::default()
            },
        );
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Description(_, _)
        ));

        // only version: should see version change but not description
        let diff = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Version],
                ..Default::default()
            },
        );
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Version(_, _)
        ));
    }

    #[test]
    fn test_diff_ecosystem_change() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        c1.ecosystem = Some("npm".to_string());
        let mut c2 = c1.clone();
        c2.ecosystem = Some("cargo".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Ecosystem(_, _)
        ));

        if let FieldChange::Ecosystem(ref o, ref n) = diff.changed[0].changes[0] {
            assert_eq!(o.as_deref(), Some("npm"));
            assert_eq!(n.as_deref(), Some("cargo"));
        }
    }

    #[test]
    fn test_diff_ecosystem_change_from_none() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        let mut c2 = c1.clone();
        c2.ecosystem = Some("npm".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Ecosystem(None, Some(_))
        ));
    }

    #[test]
    fn test_diff_ecosystem_filtering() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        c1.ecosystem = Some("npm".to_string());
        let mut c2 = c1.clone();
        c2.version = Some("2.0".into());
        c2.ecosystem = Some("cargo".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        // only ecosystem: should see ecosystem change but not version
        let diff = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Ecosystem],
                ..Default::default()
            },
        );
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Ecosystem(_, _)
        ));

        // only version: should see version change but not ecosystem
        let diff = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Version],
                ..Default::default()
            },
        );
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert!(matches!(
            diff.changed[0].changes[0],
            FieldChange::Version(_, _)
        ));
    }

    #[test]
    fn test_diff_multiple_field_changes() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        c1.licenses.insert("MIT".into());
        c1.supplier = Some("Old Corp".into());
        c1.hashes.insert("sha256".into(), "aaa".into());

        let mut c2 = c1.clone();
        c2.version = Some("2.0".into());
        c2.licenses = BTreeSet::from(["Apache-2.0".into()]);
        c2.supplier = Some("New Corp".into());
        c2.hashes.insert("sha256".into(), "bbb".into());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes.len(), 4);
    }

    #[test]
    fn test_diff_no_changes() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        old.components.insert(c.id.clone(), c.clone());
        new.components.insert(c.id.clone(), c);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());
        assert!(diff.edge_diffs.is_empty());
    }

    #[test]
    fn test_diff_metadata_changed_timestamp() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        old.metadata.timestamp = Some("2024-01-01".into());
        new.metadata.timestamp = Some("2024-01-02".into());

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let mc = diff.metadata_changed.as_ref().unwrap();
        assert_eq!(
            mc.timestamp,
            Some((Some("2024-01-01".into()), Some("2024-01-02".into())))
        );
        assert!(mc.tools.is_none());
        assert!(mc.authors.is_none());
        assert!(!diff.is_empty());
    }

    #[test]
    fn test_diff_metadata_changed_tools() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        old.metadata.tools = vec!["syft".into()];
        new.metadata.tools = vec!["trivy".into()];

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let mc = diff.metadata_changed.as_ref().unwrap();
        assert!(mc.timestamp.is_none());
        assert_eq!(mc.tools, Some((vec!["syft".into()], vec!["trivy".into()])));
        assert!(mc.authors.is_none());
    }

    #[test]
    fn test_diff_metadata_changed_authors() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        old.metadata.authors = vec!["alice".into()];
        new.metadata.authors = vec!["bob".into()];

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let mc = diff.metadata_changed.as_ref().unwrap();
        assert!(mc.timestamp.is_none());
        assert!(mc.tools.is_none());
        assert_eq!(mc.authors, Some((vec!["alice".into()], vec!["bob".into()])));
    }

    #[test]
    fn test_diff_metadata_unchanged() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        old.metadata.timestamp = Some("2024-01-01".into());
        new.metadata.timestamp = Some("2024-01-01".into());
        old.metadata.tools = vec!["syft".into()];
        new.metadata.tools = vec!["syft".into()];

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.metadata_changed.is_none());
    }

    #[test]
    fn test_diff_metadata_changed_multiple_fields() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        old.metadata.timestamp = Some("2024-01-01".into());
        new.metadata.timestamp = Some("2024-01-02".into());
        old.metadata.tools = vec!["syft".into()];
        new.metadata.tools = vec!["trivy".into()];
        old.metadata.authors = vec!["alice".into()];
        new.metadata.authors = vec!["bob".into()];

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            diff.metadata_changed,
            Some(MetadataChange {
                timestamp: Some((Some("2024-01-01".into()), Some("2024-01-02".into()))),
                tools: Some((vec!["syft".into()], vec!["trivy".into()])),
                authors: Some((vec!["alice".into()], vec!["bob".into()])),
            })
        );
    }

    #[test]
    fn test_purl_change_same_ecosystem_name_is_change_not_add_remove() {
        // component with purl in old, different purl in new (same ecosystem+name)
        // should be treated as a CHANGE with Purl field change, not add/remove
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // old: lodash with one purl
        let mut c_old = Component::new("lodash".to_string(), Some("4.17.20".to_string()));
        c_old.purl = Some("pkg:npm/lodash@4.17.20".to_string());
        c_old.ecosystem = Some("npm".to_string());
        c_old.id = ComponentId::new(c_old.purl.as_deref(), &[]);

        // new: lodash with updated purl (version bump)
        let mut c_new = Component::new("lodash".to_string(), Some("4.17.21".to_string()));
        c_new.purl = Some("pkg:npm/lodash@4.17.21".to_string());
        c_new.ecosystem = Some("npm".to_string());
        c_new.id = ComponentId::new(c_new.purl.as_deref(), &[]);

        old.components.insert(c_old.id.clone(), c_old);
        new.components.insert(c_new.id.clone(), c_new);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.added.len(), 0, "Should not have added components");
        assert_eq!(diff.removed.len(), 0, "Should not have removed components");

        assert_eq!(diff.changed.len(), 1, "Should have one changed component");

        let changes = &diff.changed[0].changes;
        assert!(changes
            .iter()
            .any(|c| matches!(c, FieldChange::Version(_, _))));
        assert!(changes.iter().any(|c| matches!(c, FieldChange::Purl(_, _))));
    }

    #[test]
    fn test_purl_removed_is_change() {
        // component with purl in old, no purl in new (same name)
        // this is realistic: old SBOM from tool that adds purls, new from tool that doesn't
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c_old = Component::new("lodash".to_string(), Some("4.17.21".to_string()));
        c_old.purl = Some("pkg:npm/lodash@4.17.21".to_string());
        c_old.ecosystem = Some("npm".to_string()); // Extracted from purl
        c_old.id = ComponentId::new(c_old.purl.as_deref(), &[]);

        // new component without purl - ecosystem is None (realistic!)
        let mut c_new = Component::new("lodash".to_string(), Some("4.17.21".to_string()));
        c_new.purl = None;
        c_new.ecosystem = None; // No purl means no ecosystem extraction
                                // ID will be hash-based since no purl
        c_new.id = ComponentId::new(None, &[("name", "lodash"), ("version", "4.17.21")]);

        old.components.insert(c_old.id.clone(), c_old);
        new.components.insert(c_new.id.clone(), c_new);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.added.len(), 0, "Should not have added components");
        assert_eq!(diff.removed.len(), 0, "Should not have removed components");
        assert_eq!(diff.changed.len(), 1, "Should have one changed component");

        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| matches!(c, FieldChange::Purl(_, _))));
    }

    #[test]
    fn test_purl_added_is_change() {
        // component with no purl in old, purl in new
        // this is realistic: old SBOM without purls, new from better tooling
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c_old = Component::new("lodash".to_string(), Some("4.17.21".to_string()));
        c_old.purl = None;
        c_old.ecosystem = None; // No purl means no ecosystem (realistic!)
        c_old.id = ComponentId::new(None, &[("name", "lodash"), ("version", "4.17.21")]);

        let mut c_new = Component::new("lodash".to_string(), Some("4.17.21".to_string()));
        c_new.purl = Some("pkg:npm/lodash@4.17.21".to_string());
        c_new.ecosystem = Some("npm".to_string()); // Extracted from purl
        c_new.id = ComponentId::new(c_new.purl.as_deref(), &[]);

        old.components.insert(c_old.id.clone(), c_old);
        new.components.insert(c_new.id.clone(), c_new);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.added.len(), 0, "Should not have added components");
        assert_eq!(diff.removed.len(), 0, "Should not have removed components");
        assert_eq!(diff.changed.len(), 1, "Should have one changed component");
        assert!(diff.changed[0].changes.contains(&FieldChange::Purl(
            None,
            Some("pkg:npm/lodash@4.17.21".to_string())
        )));
    }

    #[test]
    fn test_same_name_different_ecosystems_not_matched() {
        // two components with same name but different ecosystems should NOT match
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // old: "utils" from npm
        let mut c_old = Component::new("utils".to_string(), Some("1.0.0".to_string()));
        c_old.purl = Some("pkg:npm/utils@1.0.0".to_string());
        c_old.ecosystem = Some("npm".to_string());
        c_old.id = ComponentId::new(c_old.purl.as_deref(), &[]);

        // new: "utils" from pypi (different ecosystem!)
        let mut c_new = Component::new("utils".to_string(), Some("1.0.0".to_string()));
        c_new.purl = Some("pkg:pypi/utils@1.0.0".to_string());
        c_new.ecosystem = Some("pypi".to_string());
        c_new.id = ComponentId::new(c_new.purl.as_deref(), &[]);

        old.components.insert(c_old.id.clone(), c_old);
        new.components.insert(c_new.id.clone(), c_new);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.added.len(), 1, "pypi/utils should be added");
        assert_eq!(diff.removed.len(), 1, "npm/utils should be removed");
        assert_eq!(
            diff.changed.len(),
            0,
            "Should not match different ecosystems"
        );
    }

    #[test]
    fn test_same_name_both_no_ecosystem_matched() {
        // components with same name and both having None ecosystem should match
        // (backwards compatibility for SBOMs without purls)
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut c_old = Component::new("mystery-pkg".to_string(), Some("1.0.0".to_string()));
        c_old.ecosystem = None;

        let mut c_new = Component::new("mystery-pkg".to_string(), Some("2.0.0".to_string()));
        c_new.ecosystem = None;

        old.components.insert(c_old.id.clone(), c_old);
        new.components.insert(c_new.id.clone(), c_new);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.added.len(), 0);
        assert_eq!(diff.removed.len(), 0);
        assert_eq!(
            diff.changed.len(),
            1,
            "Same name with None ecosystems should match"
        );
    }

    #[test]
    fn test_edge_diff_added_removed() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("parent".to_string(), Some("1.0".to_string()));
        let c2 = Component::new("child-a".to_string(), Some("1.0".to_string()));
        let c3 = Component::new("child-b".to_string(), Some("1.0".to_string()));

        let parent_id = c1.id.clone();
        let child_a_id = c2.id.clone();
        let child_b_id = c3.id.clone();

        // add all components to both SBOMs
        old.components.insert(c1.id.clone(), c1.clone());
        old.components.insert(c2.id.clone(), c2.clone());
        old.components.insert(c3.id.clone(), c3.clone());

        new.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);
        new.components.insert(c3.id.clone(), c3);

        // old: parent -> child-a
        old.dependencies
            .entry(parent_id.clone())
            .or_default()
            .insert(child_a_id.clone(), DependencyKind::Runtime);

        // new: parent -> child-b (removed child-a, added child-b)
        new.dependencies
            .entry(parent_id.clone())
            .or_default()
            .insert(child_b_id.clone(), DependencyKind::Runtime);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        assert_eq!(diff.edge_diffs.len(), 1);
        assert_eq!(diff.edge_diffs[0].parent, parent_id);
        assert!(diff.edge_diffs[0].added.contains_key(&child_b_id));
        assert!(diff.edge_diffs[0].removed.contains_key(&child_a_id));
    }

    #[test]
    fn test_edge_diff_with_identity_reconciliation() {
        // test that edge diffs work when components are matched by identity
        // (different IDs but same name/ecosystem)
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // parent with purl in old
        let mut parent_old = Component::new("parent".to_string(), Some("1.0".to_string()));
        parent_old.purl = Some("pkg:npm/parent@1.0".to_string());
        parent_old.ecosystem = Some("npm".to_string());
        parent_old.id = ComponentId::new(parent_old.purl.as_deref(), &[]);

        // parent with different purl in new (same name/ecosystem)
        let mut parent_new = Component::new("parent".to_string(), Some("1.1".to_string()));
        parent_new.purl = Some("pkg:npm/parent@1.1".to_string());
        parent_new.ecosystem = Some("npm".to_string());
        parent_new.id = ComponentId::new(parent_new.purl.as_deref(), &[]);

        // child component (same in both)
        let child = Component::new("child".to_string(), Some("1.0".to_string()));

        old.components
            .insert(parent_old.id.clone(), parent_old.clone());
        old.components.insert(child.id.clone(), child.clone());

        new.components
            .insert(parent_new.id.clone(), parent_new.clone());
        new.components.insert(child.id.clone(), child.clone());

        // old: parent -> child
        old.dependencies
            .entry(parent_old.id.clone())
            .or_default()
            .insert(child.id.clone(), DependencyKind::Runtime);

        // new: parent -> child (same edge, but parent has different ID)
        new.dependencies
            .entry(parent_new.id.clone())
            .or_default()
            .insert(child.id.clone(), DependencyKind::Runtime);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        // components should be matched by identity, so no spurious edge changes
        // (the edge parent->child exists in both, just under different parent IDs)
        assert_eq!(
            diff.edge_diffs.len(),
            0,
            "No edge changes expected when parent is reconciled by identity"
        );
    }

    #[test]
    fn test_edge_diff_filtering() {
        // test that --only filtering excludes edge diffs when deps not included
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("parent".to_string(), Some("1.0".to_string()));
        let c2 = Component::new("child".to_string(), Some("1.0".to_string()));

        let parent_id = c1.id.clone();
        let child_id = c2.id.clone();

        old.components.insert(c1.id.clone(), c1.clone());
        old.components.insert(c2.id.clone(), c2.clone());

        new.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        // new has an edge that old doesn't
        new.dependencies
            .entry(parent_id.clone())
            .or_default()
            .insert(child_id, DependencyKind::Runtime);

        // without filtering - should have edge diff
        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.edge_diffs.len(), 1);

        // with filtering to only Version - should NOT have edge diff
        let diff_filtered = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Version],
                ..Default::default()
            },
        );
        assert_eq!(diff_filtered.edge_diffs.len(), 0);

        // with filtering to include Deps - should have edge diff
        let diff_with_deps = Differ::diff(
            old.clone(),
            new.clone(),
            &DiffOptions {
                only: vec![Field::Deps],
                ..Default::default()
            },
        );
        assert_eq!(diff_with_deps.edge_diffs.len(), 1);
    }

    #[test]
    fn retain_fields_keeps_only_the_named_fields() {
        let mut a = Component::new("a".into(), Some("2.0".into()));
        a.description = Some("old".into());
        let mut b = Component::new("b".into(), Some("1.0".into()));
        b.licenses = BTreeSet::from(["MIT".into(), "Apache-2.0".into()]);
        b.license_expression = Some("MIT OR Apache-2.0".into());
        let old = sbom_of(vec![a.clone(), b.clone()]);
        a.version = Some("1.0".into());
        a.description = Some("new".into());
        b.license_expression = Some("MIT AND Apache-2.0".into());
        let mut new = sbom_of(vec![a.clone(), b.clone()]);
        new.dependencies
            .entry(a.id.clone())
            .or_default()
            .insert(b.id.clone(), DependencyKind::Runtime);

        let mut diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        diff.retain_fields(&[Field::Description]);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(
            diff.changed[0].changes,
            [FieldChange::Description(
                Some("old".into()),
                Some("new".into())
            )]
        );
        assert!(!diff.changed[0].is_downgrade);
        assert_eq!(diff.unchanged, 1);
        assert!(diff.edge_diffs.is_empty());
        assert!(diff.component_names.is_empty());

        let mut diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        diff.retain_fields(&[Field::License, Field::Deps]);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(
            diff.changed[0].changes,
            [FieldChange::LicenseExpression(
                Some("MIT OR Apache-2.0".into()),
                Some("MIT AND Apache-2.0".into())
            )]
        );
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.edge_diffs.len(), 1);
        assert_eq!(diff.component_names.len(), 2);
    }

    #[test]
    fn test_ecosystem_breakdown_empty_diff() {
        let old = Sbom::default();
        let new = Sbom::default();

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.is_empty());
        assert!(diff.ecosystem_breakdown().is_empty());
    }

    #[test]
    fn test_group_by_ecosystem_empty_diff() {
        let old = Sbom::default();
        let new = Sbom::default();

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let grouped = diff.group_by_ecosystem();
        assert!(grouped.by_ecosystem.is_empty());
        assert!(grouped.edge_diffs.is_empty());
        assert!(grouped.metadata_changed.is_none());
        assert!(grouped.ecosystem_breakdown().is_empty());
    }

    #[test]
    fn test_group_by_ecosystem_groups_correctly() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // npm removed
        let mut c1 = Component::new("lodash".into(), Some("4.17.21".into()));
        c1.ecosystem = Some("npm".into());
        old.components.insert(c1.id.clone(), c1);

        // npm added
        let mut c2 = Component::new("express".into(), Some("4.18.0".into()));
        c2.ecosystem = Some("npm".into());
        new.components.insert(c2.id.clone(), c2);

        // cargo added
        let mut c3 = Component::new("serde".into(), Some("1.0.0".into()));
        c3.ecosystem = Some("cargo".into());
        new.components.insert(c3.id.clone(), c3);

        // npm changed
        let mut c4_old = Component::new("react".into(), Some("17.0.0".into()));
        c4_old.ecosystem = Some("npm".into());
        let mut c4_new = Component::new("react".into(), Some("18.0.0".into()));
        c4_new.ecosystem = Some("npm".into());
        old.components.insert(c4_old.id.clone(), c4_old);
        new.components.insert(c4_new.id.clone(), c4_new);

        // unknown added
        let c5 = Component::new("mystery".into(), Some("1.0".into()));
        new.components.insert(c5.id.clone(), c5);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let grouped = diff.group_by_ecosystem();

        let npm = grouped.by_ecosystem.get("npm").unwrap();
        assert_eq!(npm.added.len(), 1);
        assert_eq!(npm.removed.len(), 1);
        assert_eq!(npm.changed.len(), 1);

        let cargo = grouped.by_ecosystem.get("cargo").unwrap();
        assert_eq!(cargo.added.len(), 1);
        assert_eq!(cargo.removed.len(), 0);
        assert_eq!(cargo.changed.len(), 0);

        let unknown = grouped.by_ecosystem.get("unknown").unwrap();
        assert_eq!(unknown.added.len(), 1);
        assert_eq!(unknown.removed.len(), 0);
        assert_eq!(unknown.changed.len(), 0);

        // the direct breakdown has the same counts, and the derived one matches it
        let counts = |added, removed, changed| EcosystemCounts {
            added,
            removed,
            changed,
        };
        let direct_counts = diff.ecosystem_breakdown();
        assert_eq!(
            direct_counts,
            BTreeMap::from([
                ("cargo".to_string(), counts(1, 0, 0)),
                ("npm".to_string(), counts(1, 1, 1)),
                ("unknown".to_string(), counts(1, 0, 0)),
            ])
        );
        assert_eq!(grouped.ecosystem_breakdown(), direct_counts);
    }

    #[test]
    fn test_totals_no_changes() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        let c2 = Component::new("pkg-b".to_string(), Some("2.0".to_string()));

        old.components.insert(c1.id.clone(), c1.clone());
        old.components.insert(c2.id.clone(), c2.clone());
        new.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.old_total, 2);
        assert_eq!(diff.new_total, 2);
        assert_eq!(diff.unchanged, 2);
    }

    #[test]
    fn test_totals_with_changes() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0".to_string()));
        let mut c1_updated = c1.clone();
        c1_updated.version = Some("1.1".to_string());
        let c2 = Component::new("pkg-b".to_string(), Some("2.0".to_string()));
        let c3 = Component::new("pkg-c".to_string(), Some("3.0".to_string()));
        let c4 = Component::new("pkg-d".to_string(), Some("4.0".to_string()));

        old.components.insert(c1.id.clone(), c1);
        old.components.insert(c2.id.clone(), c2.clone());
        old.components.insert(c3.id.clone(), c3);
        new.components.insert(c1_updated.id.clone(), c1_updated);
        new.components.insert(c2.id.clone(), c2);
        new.components.insert(c4.id.clone(), c4);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.old_total, 3);
        assert_eq!(diff.new_total, 3);
        assert_eq!(diff.added.len(), 1); // c4
        assert_eq!(diff.removed.len(), 1); // c3
        assert_eq!(diff.changed.len(), 1); // c1
        assert_eq!(diff.unchanged, 1); // c2
    }

    #[test]
    fn test_component_names_for_hash_ids_in_edge_diffs() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // components without purls → hash-based IDs
        let parent = Component::new("my-app".to_string(), Some("1.0".to_string()));
        let child_a = Component::new("dep-old".to_string(), Some("0.1".to_string()));
        let child_b = Component::new("dep-new".to_string(), Some("0.2".to_string()));

        old.components.insert(parent.id.clone(), parent.clone());
        old.components.insert(child_a.id.clone(), child_a.clone());
        new.components.insert(parent.id.clone(), parent.clone());
        new.components.insert(child_b.id.clone(), child_b.clone());

        // set up edges: old parent -> child_a, new parent -> child_b
        old.dependencies.insert(
            parent.id.clone(),
            BTreeMap::from([(child_a.id.clone(), DependencyKind::Runtime)]),
        );
        new.dependencies.insert(
            parent.id.clone(),
            BTreeMap::from([(child_b.id.clone(), DependencyKind::Runtime)]),
        );

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        // all IDs in edge diffs should be hash-based (no purls)
        assert!(diff.edge_diffs[0].parent.as_str().starts_with("h:"));

        // component_names should resolve all hash IDs to readable names
        assert_eq!(
            diff.component_names[&diff.edge_diffs[0].parent],
            "my-app@1.0"
        );
        for id in diff.edge_diffs[0]
            .added
            .keys()
            .chain(diff.edge_diffs[0].removed.keys())
        {
            assert!(diff.component_names.contains_key(id), "{id:?}");
        }
    }

    #[test]
    fn test_component_names_skips_purl_ids() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let mut parent = Component::new("parent".to_string(), Some("1.0".to_string()));
        parent.purl = Some("pkg:npm/parent@1.0".to_string());
        parent.id = ComponentId::new(parent.purl.as_deref(), &[]);

        let mut child_a = Component::new("child-a".to_string(), Some("1.0".to_string()));
        child_a.purl = Some("pkg:npm/child-a@1.0".to_string());
        child_a.id = ComponentId::new(child_a.purl.as_deref(), &[]);

        let mut child_b = Component::new("child-b".to_string(), Some("1.0".to_string()));
        child_b.purl = Some("pkg:npm/child-b@1.0".to_string());
        child_b.id = ComponentId::new(child_b.purl.as_deref(), &[]);

        old.components.insert(parent.id.clone(), parent.clone());
        old.components.insert(child_a.id.clone(), child_a.clone());
        new.components.insert(parent.id.clone(), parent.clone());
        new.components.insert(child_b.id.clone(), child_b.clone());

        old.dependencies.insert(
            parent.id.clone(),
            BTreeMap::from([(child_a.id.clone(), DependencyKind::Runtime)]),
        );
        new.dependencies.insert(
            parent.id.clone(),
            BTreeMap::from([(child_b.id.clone(), DependencyKind::Runtime)]),
        );

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

        // component_names should be empty — all IDs are purl-based
        assert!(diff.component_names.is_empty());
    }

    #[test]
    fn test_ecosystem_filter_prunes_component_names() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        // npm parent (hash-based IDs → entries in component_names)
        let mut npm_parent = Component::new("npm-app".into(), Some("1.0".into()));
        npm_parent.ecosystem = Some("npm".into());
        let mut npm_child = Component::new("npm-dep".into(), Some("1.0".into()));
        npm_child.ecosystem = Some("npm".into());

        // cargo parent
        let mut cargo_parent = Component::new("cargo-app".into(), Some("1.0".into()));
        cargo_parent.ecosystem = Some("cargo".into());
        let mut cargo_child = Component::new("cargo-dep".into(), Some("1.0".into()));
        cargo_child.ecosystem = Some("cargo".into());

        old.components
            .insert(npm_parent.id.clone(), npm_parent.clone());
        old.components
            .insert(cargo_parent.id.clone(), cargo_parent.clone());

        new.components
            .insert(npm_parent.id.clone(), npm_parent.clone());
        new.components
            .insert(npm_child.id.clone(), npm_child.clone());
        new.components
            .insert(cargo_parent.id.clone(), cargo_parent.clone());
        new.components
            .insert(cargo_child.id.clone(), cargo_child.clone());

        new.dependencies.insert(
            npm_parent.id.clone(),
            BTreeMap::from([(npm_child.id.clone(), DependencyKind::Runtime)]),
        );
        new.dependencies.insert(
            cargo_parent.id.clone(),
            BTreeMap::from([(cargo_child.id.clone(), DependencyKind::Runtime)]),
        );

        let unfiltered = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        let diff = Differ::diff(
            old,
            new,
            &DiffOptions {
                ecosystems: EcosystemFilter::new(["npm"], []),
                ..Default::default()
            },
        );

        // the cargo edge's names are gone, the npm edge's are not
        assert_eq!(unfiltered.component_names.len(), 4);
        let names: BTreeSet<&str> = diff.component_names.values().map(String::as_str).collect();
        assert_eq!(names, BTreeSet::from(["npm-app@1.0", "npm-dep@1.0"]));
        for id in diff.component_names.keys() {
            // every remaining name should be referenced by a remaining edge diff
            let referenced = diff.edge_diffs.iter().any(|e| {
                &e.parent == id
                    || e.added.contains_key(id)
                    || e.removed.contains_key(id)
                    || e.kind_changed.contains_key(id)
            });
            assert!(referenced, "stale component_name entry for {}", id);
        }
    }

    #[test]
    fn ecosystem_filter_matches() {
        for (include, exclude, ecosystem, kept) in [
            (&[][..], &[][..], Some("npm"), true),
            (&["npm"], &[], Some("NPM"), true),
            (&["NPM"], &[], Some("npm"), true),
            (&["npm"], &[], None, false),
            (&["unknown"], &[], None, true),
            (&[], &["Unknown"], None, false),
            (&[], &["npm"], Some("pypi"), true),
            (&["npm", "cargo"], &["cargo"], Some("cargo"), false),
        ] {
            assert_eq!(
                EcosystemFilter::new(include, exclude).matches(ecosystem),
                kept,
                "{include:?} {exclude:?} {ecosystem:?}"
            );
        }
    }

    #[test]
    fn restrict_finds_cycles_among_kept_components() {
        let mut sbom = Sbom::default();
        let [a, x, b] = [("cargo", "a"), ("golang", "x"), ("npm", "b")].map(|(eco, name)| {
            let purl = format!("pkg:{eco}/{name}@1.0");
            let mut c = Component::new(name.into(), Some("1.0".into()));
            c.id = ComponentId::new(Some(&purl), &[]);
            c.purl = Some(purl);
            c.ecosystem = Some(eco.into());
            sbom.components.insert(c.id.clone(), c.clone());
            c.id
        });
        for (parent, child) in [(&a, &x), (&x, &b), (&b, &a), (&a, &b)] {
            sbom.insert_dependency(parent.clone(), child.clone(), DependencyKind::Runtime);
        }

        assert_eq!(
            sbom.detect_cycles(),
            [vec![a.clone(), x.clone(), b.clone(), a.clone()]]
        );
        let no_golang = EcosystemFilter::new([], ["golang"]).restrict(&sbom);
        assert_eq!(
            no_golang.detect_cycles(),
            [vec![a.clone(), b.clone(), a.clone()]]
        );
        let edges: Vec<_> = no_golang
            .dependencies
            .iter()
            .flat_map(|(parent, children)| children.keys().map(move |child| (parent, child)))
            .collect();
        assert_eq!(edges, [(&a, &b), (&b, &a)]);
        assert!(EcosystemFilter::new(["npm"], [])
            .restrict(&sbom)
            .detect_cycles()
            .is_empty());
    }

    #[test]
    fn diff_filtered_keeps_an_edge_change_when_both_ends_are_kept() {
        let comp = |name: &str, eco: Option<&str>, purl: bool| {
            let mut c = Component::new(name.into(), Some("1.0".into()));
            c.ecosystem = eco.map(Into::into);
            if purl {
                let purl = format!("pkg:{}/{name}@1.0", eco.unwrap());
                c.id = ComponentId::new(Some(&purl), &[]);
                c.purl = Some(purl);
            }
            c
        };
        let parents =
            ["adds", "removes", "kinds", "solo"].map(|name| comp(name, Some("npm"), false));
        let old_comps = [
            &parents[..],
            &[
                comp("lost", Some("npm"), true),
                comp("gained", None, false),
                comp("g", Some("golang"), false),
            ],
        ]
        .concat();
        let new_comps = [
            &parents[..],
            &[
                comp("lost", None, false),
                comp("gained", Some("npm"), true),
                comp("g", Some("golang"), false),
                comp("p", Some("golang"), false),
            ],
        ]
        .concat();
        let names: BTreeMap<_, _> = old_comps
            .iter()
            .chain(&new_comps)
            .map(|c| (c.id.clone(), c.name.clone()))
            .collect();
        let sbom = |comps: &[Component], edges: &[(&str, &str, DependencyKind)]| {
            let mut sbom = Sbom::default();
            for c in comps {
                sbom.components.insert(c.id.clone(), c.clone());
            }
            let id = |name: &str| comps.iter().find(|c| c.name == name).unwrap().id.clone();
            for &(parent, child, kind) in edges {
                sbom.insert_dependency(id(parent), id(child), kind);
            }
            sbom
        };
        let (runtime, dev) = (DependencyKind::Runtime, DependencyKind::Dev);
        let old = sbom(
            &old_comps,
            &[
                ("removes", "lost", runtime),
                ("removes", "gained", runtime),
                ("kinds", "lost", runtime),
                ("kinds", "gained", runtime),
                ("kinds", "g", runtime),
            ],
        );
        let new = sbom(
            &new_comps,
            &[
                ("adds", "lost", runtime),
                ("adds", "gained", runtime),
                ("adds", "g", runtime),
                ("kinds", "lost", dev),
                ("kinds", "gained", dev),
                ("solo", "g", runtime),
                ("kinds", "g", dev),
                ("p", "gained", runtime),
            ],
        );

        for (filter, expected) in [
            (
                EcosystemFilter::new(["npm"], []),
                ["adds +gained", "kinds ~gained ~lost", "removes -lost"],
            ),
            (
                EcosystemFilter::new([], ["golang"]),
                [
                    "adds +gained +lost",
                    "kinds ~gained ~lost",
                    "removes -gained -lost",
                ],
            ),
        ] {
            let diff = Differ::diff(
                old.clone(),
                new.clone(),
                &DiffOptions {
                    ecosystems: filter.clone(),
                    ..Default::default()
                },
            );
            let mut edges: Vec<_> = diff
                .edge_diffs
                .iter()
                .map(|e| {
                    let mut children: Vec<_> = e
                        .added
                        .keys()
                        .map(|id| ('+', id))
                        .chain(e.removed.keys().map(|id| ('-', id)))
                        .chain(e.kind_changed.keys().map(|id| ('~', id)))
                        .map(|(sign, id)| format!("{sign}{}", names[id]))
                        .collect();
                    children.sort();
                    format!("{} {}", names[&e.parent], children.join(" "))
                })
                .collect();
            edges.sort();
            assert_eq!(edges, expected, "{filter:?}");
            let mut kept: Vec<_> = diff.component_names.values().map(String::as_str).collect();
            kept.sort();
            assert_eq!(
                kept,
                ["adds@1.0", "kinds@1.0", "lost@1.0", "removes@1.0"],
                "{filter:?}"
            );
        }
    }

    #[test]
    fn diff_filtered_groups_a_change_by_its_kept_side() {
        let mut old = Sbom::default();
        let mut c = Component::new("a".into(), Some("1.0".into()));
        let purl = "pkg:npm/a@1.0";
        c.id = ComponentId::new(Some(purl), &[]);
        c.purl = Some(purl.into());
        c.ecosystem = Some("npm".into());
        old.components.insert(c.id.clone(), c);
        let mut new = Sbom::default();
        let c = Component::new("a".into(), Some("1.0".into()));
        new.components.insert(c.id.clone(), c);

        for (filter, group) in [
            (EcosystemFilter::new(["npm"], []), "npm"),
            (EcosystemFilter::new(["unknown"], []), "unknown"),
            (EcosystemFilter::default(), "unknown"),
        ] {
            let diff = Differ::diff(
                old.clone(),
                new.clone(),
                &DiffOptions {
                    ecosystems: filter.clone(),
                    ..Default::default()
                },
            );
            let groups: Vec<_> = diff.ecosystem_breakdown().into_keys().collect();
            assert_eq!(groups, [group], "{filter:?}");
            let groups: Vec<_> = diff.group_by_ecosystem().by_ecosystem.into_keys().collect();
            assert_eq!(groups, [group], "{filter:?}");
        }
    }

    #[test]
    fn test_diff_owned_identity() {
        let mut sbom = Sbom::default();

        // build a non-trivial SBOM with varied component fields
        let mut parent = Component::new("my-app".to_string(), Some("2.0.0".to_string()));
        parent.purl = Some("pkg:cargo/my-app@2.0.0".to_string());
        parent.ecosystem = Some("cargo".to_string());
        parent.licenses.insert("MIT".into());
        parent.supplier = Some("Acme Corp".into());
        parent.id = ComponentId::new(parent.purl.as_deref(), &[]);

        let mut dep_a = Component::new("dep-a".to_string(), Some("1.0.0".to_string()));
        dep_a.purl = Some("pkg:cargo/dep-a@1.0.0".to_string());
        dep_a.ecosystem = Some("cargo".to_string());
        dep_a.licenses.insert("Apache-2.0".into());
        dep_a
            .hashes
            .insert("sha256".into(), "abcdef1234567890".into());
        dep_a.id = ComponentId::new(dep_a.purl.as_deref(), &[]);

        let mut dep_b = Component::new("dep-b".to_string(), Some("0.5.0".to_string()));
        dep_b.ecosystem = Some("cargo".to_string());
        dep_b.description = Some("A helper library".into());

        sbom.components.insert(parent.id.clone(), parent.clone());
        sbom.components.insert(dep_a.id.clone(), dep_a.clone());
        sbom.components.insert(dep_b.id.clone(), dep_b.clone());

        // add dependency edges: parent -> dep-a (runtime), parent -> dep-b (dev)
        sbom.dependencies
            .entry(parent.id.clone())
            .or_default()
            .insert(dep_a.id.clone(), DependencyKind::Runtime);
        sbom.dependencies
            .entry(parent.id.clone())
            .or_default()
            .insert(dep_b.id.clone(), DependencyKind::Dev);

        let copy = sbom.clone();
        let diff = Differ::diff(sbom, copy, &DiffOptions::default());

        assert_eq!(
            diff.added.len(),
            0,
            "identical SBOMs should have no added components"
        );
        assert_eq!(
            diff.removed.len(),
            0,
            "identical SBOMs should have no removed components"
        );
        assert_eq!(
            diff.changed.len(),
            0,
            "identical SBOMs should have no changed components"
        );
        assert_eq!(
            diff.edge_diffs.len(),
            0,
            "identical SBOMs should have no edge diffs"
        );
        assert_eq!(
            diff.metadata_changed, None,
            "identical SBOMs should have no metadata changes"
        );
        assert_eq!(diff.old_total, 3);
        assert_eq!(diff.new_total, 3);
        assert_eq!(diff.unchanged, 3);
    }

    #[test]
    fn test_diff_detects_version_downgrade() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("2.0.0".to_string()));
        let mut c2 = c1.clone();
        c2.version = Some("1.0.0".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0].is_downgrade);
    }

    #[test]
    fn diff_flags_a_hash_algorithm_downgrade_in_the_fields_it_keeps_and_in_json() {
        for (old_algo, new_algo, only, flagged) in [
            ("sha-256", "md5", vec![], true),
            ("md5", "sha-256", vec![], false),
            ("sha-256", "md5", vec![Field::Hashes], true),
            ("sha-256", "md5", vec![Field::Version], false),
        ] {
            let mut c1 = Component::new("pkg-a".into(), Some("1.0.0".into()));
            c1.hashes.insert(old_algo.into(), "aa".into());
            let mut c2 = Component::new("pkg-a".into(), Some("1.1.0".into()));
            c2.hashes.insert(new_algo.into(), "bb".into());

            let options = DiffOptions {
                only,
                ..DiffOptions::default()
            };
            let diff = Differ::diff(sbom_of(vec![c1]), sbom_of(vec![c2]), &options);
            assert_eq!(
                diff.changed[0].is_hash_algorithm_downgrade, flagged,
                "{old_algo} -> {new_algo} under {:?}",
                options.only
            );
            let json = serde_json::to_string(&diff).unwrap();
            assert_eq!(
                json.contains("is_hash_algorithm_downgrade"),
                flagged,
                "{json}"
            );
            let read_back: Diff = serde_json::from_str(&json).unwrap();
            assert_eq!(
                read_back.changed[0].is_hash_algorithm_downgrade, flagged,
                "{json}"
            );
        }
    }

    #[test]
    fn diff_options_apply_the_field_and_the_ecosystem_filter() {
        let component = |name: &str, version: &str, ecosystem: &str| {
            let mut c = Component::new(name.into(), Some(version.into()));
            c.ecosystem = Some(ecosystem.into());
            c.description = Some(version.into());
            c
        };
        let old = sbom_of(vec![
            component("a", "1.0.0", "npm"),
            component("b", "1.0.0", "cargo"),
        ]);
        let new = sbom_of(vec![
            component("a", "2.0.0", "npm"),
            component("b", "2.0.0", "cargo"),
        ]);
        let options = DiffOptions {
            only: vec![Field::Version],
            ecosystems: EcosystemFilter::new(["npm"], []),
        };

        let diff = Differ::diff(old, new, &options);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].new.name, "a");
        assert_eq!(
            diff.changed[0].changes,
            vec![FieldChange::Version(
                Some("1.0.0".into()),
                Some("2.0.0".into())
            )]
        );
    }

    #[test]
    fn test_diff_upgrade_not_marked_as_downgrade() {
        let mut old = Sbom::default();
        let mut new = Sbom::default();

        let c1 = Component::new("pkg-a".to_string(), Some("1.0.0".to_string()));
        let mut c2 = c1.clone();
        c2.version = Some("2.0.0".to_string());

        old.components.insert(c1.id.clone(), c1);
        new.components.insert(c2.id.clone(), c2);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert!(!diff.changed[0].is_downgrade);
    }

    #[test]
    fn deb_revision_upgrade_is_not_a_downgrade() {
        for (old_ver, new_ver) in [
            ("1.2.3-1ubuntu2", "1.2.3-2"),
            ("1.2.3-1build1", "1.2.3-2"),
            ("1.2.3-1+deb11u1", "1.2.3-1+deb11u2"),
            ("1.0~rc1", "1.0"),
            ("1.0", "1.0-1"),
        ] {
            let old = sbom_of(vec![deb_component("libfoo", old_ver)]);
            let new = sbom_of(vec![deb_component("libfoo", new_ver)]);

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), 1, "{old_ver} -> {new_ver}");
            assert!(
                !diff.changed[0].is_downgrade,
                "{old_ver} -> {new_ver} is an upgrade per dpkg"
            );
        }
    }

    #[test]
    fn deb_revision_downgrade_is_still_flagged() {
        for (old_ver, new_ver) in [
            ("1.2.3-2", "1.2.3-1ubuntu2"),
            ("1.0", "1.0~rc1"),
            ("2:1.0-1", "1:9.0-1"),
        ] {
            let old = sbom_of(vec![deb_component("libfoo", old_ver)]);
            let new = sbom_of(vec![deb_component("libfoo", new_ver)]);

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), 1, "{old_ver} -> {new_ver}");
            assert!(
                diff.changed[0].is_downgrade,
                "{old_ver} -> {new_ver} is a downgrade per dpkg"
            );
        }
    }

    #[test]
    fn npm_prerelease_downgrade_is_unaffected() {
        let old = sbom_of(vec![npm_component("libfoo", "1.0.0")]);
        let new = sbom_of(vec![npm_component("libfoo", "1.0.0-alpha.1")]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0].is_downgrade);
    }

    #[test]
    fn deb_versions_align_by_dpkg_order() {
        let versions =
            |vs: [&str; 2]| sbom_of(vs.iter().map(|v| deb_component("libfoo", v)).collect());
        let old = versions(["1.2.3-1ubuntu2", "2.0.0-1"]);
        let new = versions(["1.2.3-2", "2.0.1-1"]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("1.2.3-1ubuntu2", "1.2.3-2"), ("2.0.0-1", "2.0.1-1")])
        );
        assert!(!diff.changed.iter().any(|c| c.is_downgrade));
    }

    #[test]
    fn pair_ecosystem_needs_the_two_sides_to_agree() {
        let deb = deb_component("libfoo", "1.0");
        let npm = npm_component("libfoo", "1.0");
        let plain = plain_component("libfoo", "1.0");

        assert_eq!(pair_ecosystem(&deb, &deb), Some("deb"));
        assert_eq!(pair_ecosystem(&deb, &plain), Some("deb"));
        assert_eq!(pair_ecosystem(&plain, &deb), Some("deb"));
        assert_eq!(pair_ecosystem(&deb, &npm), None);
        assert_eq!(pair_ecosystem(&plain, &plain), None);
    }

    #[test]
    fn a_pair_whose_ecosystem_changed_keeps_the_string_only_reading() {
        let mut old = npm_component("libfoo", "1.2.3-1ubuntu2");
        let mut new = deb_component("libfoo", "1.2.3-2");
        old.id = ComponentId::new(None, &[("name", "libfoo")]);
        new.id = old.id.clone();

        let diff = Differ::diff(
            sbom_of(vec![old]),
            sbom_of(vec![new]),
            &DiffOptions::default(),
        );
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0].is_downgrade);
    }

    fn deb_component(name: &str, version: &str) -> Component {
        purl_component("deb", name, version)
    }

    fn purl_component(ecosystem: &str, name: &str, version: &str) -> Component {
        let purl = format!("pkg:{ecosystem}/{name}@{version}");
        let mut comp = Component::new(name.to_string(), Some(version.to_string()));
        comp.ecosystem = Some(ecosystem.to_string());
        comp.id = ComponentId::new(Some(&purl), &[]);
        comp.purl = Some(purl);
        comp
    }

    fn npm_component(name: &str, version: &str) -> Component {
        purl_component("npm", name, version)
    }

    fn namespaced_component(
        ecosystem: &str,
        namespace: &str,
        name: &str,
        version: &str,
    ) -> Component {
        let namespace = namespace.replace('@', "%40");
        let purl = format!("pkg:{ecosystem}/{namespace}/{name}@{version}");
        let mut comp = Component::new(name.to_string(), Some(version.to_string()));
        comp.ecosystem = Some(ecosystem.to_string());
        comp.id = ComponentId::new(Some(&purl), &[]);
        comp.purl = Some(purl);
        comp
    }

    fn plain_component(name: &str, version: &str) -> Component {
        Component::new(name.to_string(), Some(version.to_string()))
    }

    fn sbom_of(components: Vec<Component>) -> Sbom {
        let mut sbom = Sbom::default();
        for comp in components {
            sbom.components.insert(comp.id.clone(), comp);
        }
        sbom
    }

    /// the `(old version, new version)` of every changed component, sorted.
    fn version_pairs(diff: &Diff) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = diff
            .changed
            .iter()
            .map(|c| {
                (
                    c.old.version.clone().unwrap_or_default(),
                    c.new.version.clone().unwrap_or_default(),
                )
            })
            .collect();
        pairs.sort();
        pairs
    }

    fn expect_pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = expected
            .iter()
            .map(|(o, n)| (o.to_string(), n.to_string()))
            .collect();
        pairs.sort();
        pairs
    }

    #[test]
    fn test_identity_reconciliation_pairs_same_version_line() {
        for (old_versions, new_versions, expected) in [
            (
                ["9.0.0", "10.0.0"],
                ["9.0.1", "10.0.1"],
                [("9.0.0", "9.0.1"), ("10.0.0", "10.0.1")],
            ),
            (
                ["1.0.0", "2.0.0"],
                ["1.1.0", "2.1.0"],
                [("1.0.0", "1.1.0"), ("2.0.0", "2.1.0")],
            ),
        ] {
            let old = sbom_of(
                old_versions
                    .iter()
                    .map(|v| npm_component("libfoo", v))
                    .collect(),
            );
            let new = sbom_of(
                new_versions
                    .iter()
                    .map(|v| npm_component("libfoo", v))
                    .collect(),
            );

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(version_pairs(&diff), expect_pairs(&expected));
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), 0);
            assert!(
                !diff.changed.iter().any(|c| c.is_downgrade),
                "upgrading both version lines must not report a downgrade, got {:?}",
                version_pairs(&diff)
            );
        }
    }

    #[test]
    fn test_identity_reconciliation_without_purls_pairs_same_version_line() {
        let versions = |vs: [&str; 3]| {
            sbom_of(
                vs.iter()
                    .map(|v| Component::new("libfoo".to_string(), Some(v.to_string())))
                    .collect(),
            )
        };
        let old = versions(["1.0.0", "2.0.0", "3.0.0"]);
        let new = versions(["1.0.1", "2.0.1", "3.0.1"]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("1.0.0", "1.0.1"), ("2.0.0", "2.0.1"), ("3.0.0", "3.0.1")])
        );
        assert!(!diff.changed.iter().any(|c| c.is_downgrade));
    }

    #[test]
    fn test_identity_reconciliation_more_old_than_new() {
        for (survivor, expected) in [("3.0.1", ("3.0.0", "3.0.1")), ("1.0.1", ("1.0.0", "1.0.1"))] {
            let old = sbom_of(
                ["1.0.0", "2.0.0", "3.0.0"]
                    .iter()
                    .map(|v| npm_component("libfoo", v))
                    .collect(),
            );
            let new = sbom_of(vec![npm_component("libfoo", survivor)]);

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(version_pairs(&diff), expect_pairs(&[expected]));
            assert_eq!(diff.removed.len(), 2);
            assert_eq!(diff.added.len(), 0);
            assert!(!diff.changed.iter().any(|c| c.is_downgrade));
        }
    }

    #[test]
    fn test_identity_reconciliation_more_new_than_old() {
        for (survivor, others, expected) in [
            ("1.0.0", ["1.0.1", "2.0.0", "3.0.0"], ("1.0.0", "1.0.1")),
            ("3.0.0", ["1.0.0", "2.0.0", "3.0.1"], ("3.0.0", "3.0.1")),
        ] {
            let old = sbom_of(vec![npm_component("libfoo", survivor)]);
            let new = sbom_of(others.iter().map(|v| npm_component("libfoo", v)).collect());

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(version_pairs(&diff), expect_pairs(&[expected]));
            assert_eq!(diff.added.len(), 2);
            assert_eq!(diff.removed.len(), 0);
            assert!(!diff.changed.iter().any(|c| c.is_downgrade));
        }
    }

    #[test]
    fn test_identity_reconciliation_opaque_versions_stay_deterministic() {
        let old = sbom_of(vec![
            npm_component("libfoo", "nightly-zeta"),
            npm_component("libfoo", "nightly-alpha"),
        ]);
        let new = sbom_of(vec![
            npm_component("libfoo", "nightly-omega"),
            npm_component("libfoo", "nightly-beta"),
        ]);

        // opaque versions have no order, so the candidates pair in id order
        let versions = |sbom: &Sbom| -> Vec<String> {
            sbom.components
                .values()
                .map(|c| c.version.clone().unwrap_or_default())
                .collect()
        };
        let mut expected: Vec<(String, String)> =
            versions(&old).into_iter().zip(versions(&new)).collect();
        expected.sort();

        for _ in 0..3 {
            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(version_pairs(&diff), expected);
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), 0);
        }
    }

    /// the bucket must be big enough for std's sort to check its comparator; a
    /// handful of candidates cannot trip it.
    #[test]
    fn test_identity_reconciliation_mixed_version_variants_do_not_panic() {
        let deb_and_semver = |new: bool| -> Vec<Component> {
            (0..14)
                .map(|k| {
                    let (i, suffix) = (2 * k + 1, u8::from(new));
                    let version = if k % 2 == 0 {
                        format!("{i}.0.{suffix}")
                    } else {
                        format!("{i}:{}.0-{suffix}", i + 1)
                    };
                    npm_component("libfoo", &version)
                })
                .collect()
        };
        let opaque_and_semver = |new: bool| -> Vec<Component> {
            (0..14)
                .map(|k| {
                    let (i, side) = (2 * k + 1, if new { 'b' } else { 'a' });
                    let version = if k % 2 == 0 {
                        format!("{i}.0.{}", u8::from(new))
                    } else {
                        format!("{side}{i:07x}deadbeef")
                    };
                    npm_component("libfoo", &version)
                })
                .collect()
        };

        let builders: [&dyn Fn(bool) -> Vec<Component>; 2] = [&deb_and_semver, &opaque_and_semver];
        for build in builders {
            let old = sbom_of(build(false));
            let new = sbom_of(build(true));

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), 14);
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), 0);
        }
    }

    /// a four-part version and a pre-release are mutually comparable, so this
    /// bucket reaches the sort.
    #[test]
    fn test_identity_reconciliation_prerelease_with_numeric_does_not_panic() {
        for groups in [12, 26] {
            let old = sbom_of(
                (1..=groups)
                    .flat_map(|i| {
                        [
                            npm_component("libfoo", &format!("{i}.2.3")),
                            npm_component("libfoo", &format!("{i}.2.3.0")),
                        ]
                    })
                    .collect(),
            );
            let new = sbom_of(
                (1..=groups)
                    .map(|i| npm_component("libfoo", &format!("{i}.2.3-rc.1")))
                    .collect(),
            );

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), groups);
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), groups);
        }
    }

    #[test]
    fn test_identity_reconciliation_prerelease_with_numeric_pairs_by_version() {
        let old = sbom_of(vec![
            npm_component("libfoo", "9.0.0.0"),
            npm_component("libfoo", "10.0.0.0"),
        ]);
        let new = sbom_of(vec![
            npm_component("libfoo", "9.0.1-rc.1"),
            npm_component("libfoo", "10.0.1-rc.1"),
        ]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("9.0.0.0", "9.0.1-rc.1"), ("10.0.0.0", "10.0.1-rc.1")])
        );
        assert!(!diff.changed.iter().any(|c| c.is_downgrade));
    }

    #[test]
    fn test_identity_reconciliation_prerelease_numeric_and_pep440_do_not_panic() {
        for groups in [12, 26] {
            let old = sbom_of(
                (1..=groups)
                    .flat_map(|i| {
                        [
                            npm_component("libfoo", &format!("{i}.0.0.0")),
                            npm_component("libfoo", &format!("{i}.0.0.post0")),
                        ]
                    })
                    .collect(),
            );
            let new = sbom_of(
                (1..=groups)
                    .map(|i| npm_component("libfoo", &format!("{i}.0.0-post.1")))
                    .collect(),
            );

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), groups);
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), groups);
        }
    }

    #[test]
    fn test_identity_reconciliation_prerelease_and_pep440_do_not_panic() {
        for groups in [26, 30] {
            let old = sbom_of(
                (1..=groups)
                    .flat_map(|i| {
                        [
                            npm_component("libfoo", &format!("{i}.0.0-a1")),
                            npm_component("libfoo", &format!("{i}.0.0-dev1")),
                        ]
                    })
                    .collect(),
            );
            let new = sbom_of(
                (1..=groups)
                    .map(|i| npm_component("libfoo", &format!("{i}.0.0a0")))
                    .collect(),
            );

            let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
            assert_eq!(diff.changed.len(), groups);
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), groups);
        }
    }

    #[test]
    fn test_identity_reconciliation_ignores_insertion_order() {
        for versions in [["9.0.0", "10.0.0"], ["nightly-zeta", "nightly-alpha"]] {
            let forward = Differ::diff(
                sbom_of(vec![
                    npm_component("libfoo", versions[0]),
                    npm_component("libfoo", versions[1]),
                ]),
                sbom_of(vec![
                    npm_component("libfoo", "4.0.0"),
                    npm_component("libfoo", "5.0.0"),
                ]),
                &DiffOptions::default(),
            );
            let reversed = Differ::diff(
                sbom_of(vec![
                    npm_component("libfoo", versions[1]),
                    npm_component("libfoo", versions[0]),
                ]),
                sbom_of(vec![
                    npm_component("libfoo", "5.0.0"),
                    npm_component("libfoo", "4.0.0"),
                ]),
                &DiffOptions::default(),
            );
            assert_eq!(version_pairs(&forward), version_pairs(&reversed));
        }
    }

    #[test]
    fn test_edge_diff_with_two_versions_of_one_package() {
        let child_a = Component::new("child-a".to_string(), Some("1.0.0".to_string()));
        let child_b = Component::new("child-b".to_string(), Some("1.0.0".to_string()));

        let build = |parent_versions: [&str; 2]| {
            let parents = parent_versions.map(|v| npm_component("libfoo", v));
            let mut sbom = sbom_of(vec![
                parents[0].clone(),
                parents[1].clone(),
                child_a.clone(),
                child_b.clone(),
            ]);
            for (parent, child) in parents.iter().zip([&child_a, &child_b]) {
                sbom.dependencies
                    .entry(parent.id.clone())
                    .or_default()
                    .insert(child.id.clone(), DependencyKind::Runtime);
            }
            sbom
        };

        let diff = Differ::diff(
            build(["1.0.0", "2.0.0"]),
            build(["1.0.1", "2.0.1"]),
            &DiffOptions::default(),
        );
        assert_eq!(
            diff.edge_diffs.len(),
            0,
            "both parents kept their dependency, got {:?}",
            diff.edge_diffs
        );
    }

    /// a purl-less re-export drops the ecosystem, so every component takes the
    /// wildcard path.
    #[test]
    fn test_wildcard_reconciliation_pairs_same_version_line() {
        for (old_comps, new_comps) in [
            (
                vec![
                    npm_component("libfoo", "1.0.0"),
                    npm_component("libfoo", "2.0.0"),
                ],
                vec![
                    plain_component("libfoo", "1.0.0"),
                    plain_component("libfoo", "2.0.0"),
                ],
            ),
            (
                vec![
                    plain_component("libfoo", "1.0.0"),
                    plain_component("libfoo", "2.0.0"),
                ],
                vec![
                    npm_component("libfoo", "1.0.0"),
                    npm_component("libfoo", "2.0.0"),
                ],
            ),
        ] {
            let diff = Differ::diff(
                sbom_of(old_comps),
                sbom_of(new_comps),
                &DiffOptions::default(),
            );
            assert_eq!(
                version_pairs(&diff),
                expect_pairs(&[("1.0.0", "1.0.0"), ("2.0.0", "2.0.0")])
            );
            assert_eq!(diff.added.len(), 0);
            assert_eq!(diff.removed.len(), 0);
            assert!(
                !diff.changed.iter().any(|c| c.is_downgrade),
                "re-serializing the same versions must not report a downgrade, got {:?}",
                version_pairs(&diff)
            );
        }
    }

    #[test]
    fn test_wildcard_reconciliation_prefers_version_nearest_candidate() {
        let old = sbom_of(vec![
            npm_component("libfoo", "2.0.0"),
            purl_component("pypi", "libfoo", "1.0.0"),
        ]);
        let new = sbom_of(vec![plain_component("libfoo", "1.0.1")]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(version_pairs(&diff), expect_pairs(&[("1.0.0", "1.0.1")]));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 0);
        assert!(!diff.changed.iter().any(|c| c.is_downgrade));
    }

    #[test]
    fn test_wildcard_reconciliation_breaks_version_ties_deterministically() {
        let old = sbom_of(
            ["cargo", "npm", "pypi"]
                .iter()
                .map(|eco| purl_component(eco, "libfoo", "1.0.0"))
                .collect(),
        );
        let new = sbom_of(vec![plain_component("libfoo", "1.0.1")]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(
            diff.changed[0].old.id.as_str(),
            "pkg:pypi/libfoo@1.0.0",
            "equal versions must resolve by merged version order, not ecosystem name"
        );
        assert_eq!(diff.removed.len(), 2);
        assert_eq!(diff.added.len(), 0);
    }

    #[test]
    fn test_exact_ecosystem_match_beats_a_nearer_wildcard() {
        let old = sbom_of(vec![
            npm_component("libfoo", "1.0.0"),
            plain_component("libfoo", "2.0.0"),
        ]);
        let new = sbom_of(vec![npm_component("libfoo", "2.0.1")]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(version_pairs(&diff), expect_pairs(&[("1.0.0", "2.0.1")]));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 0);
    }

    #[test]
    fn maven_artifacts_in_different_groups_do_not_pair() {
        let old = sbom_of(vec![namespaced_component(
            "maven",
            "org.jetbrains",
            "annotations",
            "13.0",
        )]);
        let new = sbom_of(vec![namespaced_component(
            "maven",
            "com.google.code.findbugs",
            "annotations",
            "3.0.1",
        )]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.changed.is_empty(), "got {:?}", version_pairs(&diff));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 1);
    }

    #[test]
    fn npm_scoped_packages_do_not_pair_with_unscoped_namesakes() {
        let old = sbom_of(vec![
            npm_component("react", "18.2.0"),
            namespaced_component("npm", "@types", "react", "18.2.79"),
        ]);
        let new = sbom_of(vec![
            npm_component("react", "19.0.0"),
            namespaced_component("npm", "@types", "react", "18.3.12"),
        ]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("18.2.0", "19.0.0"), ("18.2.79", "18.3.12")])
        );
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());

        let old = sbom_of(vec![npm_component("react", "18.2.0")]);
        let new = sbom_of(vec![namespaced_component(
            "npm", "@types", "react", "18.3.12",
        )]);
        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.changed.is_empty(), "got {:?}", version_pairs(&diff));
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 1);
    }

    #[test]
    fn npm_scoped_siblings_pair_within_their_scope() {
        let old = sbom_of(vec![
            namespaced_component("npm", "@babel", "parser", "7.24.0"),
            namespaced_component("npm", "@typescript-eslint", "parser", "7.0.0"),
            namespaced_component("npm", "@babel", "core", "7.24.0"),
        ]);
        let new = sbom_of(vec![
            namespaced_component("npm", "@babel", "parser", "7.25.0"),
            namespaced_component("npm", "@typescript-eslint", "parser", "8.0.0"),
            namespaced_component("npm", "@angular", "core", "17.0.0"),
        ]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("7.0.0", "8.0.0"), ("7.24.0", "7.25.0")])
        );
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].id.as_str(), "pkg:npm/%40babel/core@7.24.0");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id.as_str(), "pkg:npm/%40angular/core@17.0.0");
    }

    #[test]
    fn a_component_without_a_purl_pairs_with_a_namespaced_one() {
        let namespaced = || namespaced_component("maven", "org.jetbrains", "annotations", "13.0");
        let purl_less = || plain_component("annotations", "24.0.0");
        let purl_less_maven = || {
            let mut comp = plain_component("annotations", "24.0.0");
            comp.ecosystem = Some("maven".to_string());
            comp
        };
        for (old, new) in [
            (namespaced(), purl_less()),
            (purl_less(), namespaced()),
            (namespaced(), purl_less_maven()),
            (purl_less_maven(), namespaced()),
        ] {
            let diff = Differ::diff(
                sbom_of(vec![old]),
                sbom_of(vec![new]),
                &DiffOptions::default(),
            );
            assert_eq!(diff.changed.len(), 1);
            assert!(diff.added.is_empty());
            assert!(diff.removed.is_empty());
        }
    }

    #[test]
    fn a_version_bump_inside_a_namespace_still_pairs() {
        let old = sbom_of(vec![
            namespaced_component("maven", "org.jetbrains", "annotations", "13.0"),
            namespaced_component("npm", "@types", "react", "18.2.79"),
        ]);
        let new = sbom_of(vec![
            namespaced_component("maven", "org.jetbrains", "annotations", "24.0.0"),
            namespaced_component("npm", "@types", "react", "18.3.12"),
        ]);

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert_eq!(
            version_pairs(&diff),
            expect_pairs(&[("13.0", "24.0.0"), ("18.2.79", "18.3.12")])
        );
        assert!(!diff.changed.iter().any(|c| c.is_downgrade));
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
    }

    #[test]
    fn added_and_removed_come_out_in_id_order() {
        let mut old = Vec::new();
        let mut new = Vec::new();
        for i in 0..64 {
            match i % 4 {
                0 => {
                    old.push(npm_component(&format!("p{i:02}-keep"), "1.0.0"));
                    new.push(npm_component(&format!("p{i:02}-keep"), "1.0.0"));
                }
                2 => {
                    old.push(npm_component(&format!("p{i:02}-bump"), "1.0.0"));
                    new.push(npm_component(&format!("p{i:02}-bump"), "1.1.0"));
                }
                _ => {
                    old.push(npm_component(&format!("p{i:02}-gone"), "1.0.0"));
                    new.push(npm_component(&format!("p{i:02}-new"), "1.0.0"));
                }
            }
        }

        let diff = Differ::diff(sbom_of(old), sbom_of(new), &DiffOptions::default());
        assert_eq!(diff.changed.len(), 16);
        for list in [&diff.added, &diff.removed] {
            let ids: Vec<&ComponentId> = list.iter().map(|c| &c.id).collect();
            assert_eq!(ids.len(), 32);
            assert!(ids.is_sorted(), "{ids:?}");
        }
    }

    fn component_with_purl(name: &str, version: &str, purl: &str) -> Component {
        let mut comp = Component::new(name.to_string(), Some(version.to_string()));
        comp.ecosystem = sbom_model::ecosystem_from_purl(purl);
        comp.id = ComponentId::new(Some(purl), &[]);
        comp.purl = Some(purl.to_string());
        comp
    }

    #[test]
    fn pypi_spellings_of_one_name_pair_as_a_downgrade() {
        for (old, new) in [
            (
                component_with_purl("PyYAML", "6.0.1", "pkg:pypi/PyYAML@6.0.1"),
                component_with_purl("pyyaml", "5.4", "pkg:pypi/pyyaml@5.4"),
            ),
            (
                component_with_purl(
                    "typing_extensions",
                    "4.8.0",
                    "pkg:pypi/typing_extensions@4.8.0",
                ),
                component_with_purl(
                    "typing-extensions",
                    "4.7.1",
                    "pkg:pypi/typing-extensions@4.7.1",
                ),
            ),
        ] {
            let diff = Differ::diff(
                sbom_of(vec![old]),
                sbom_of(vec![new]),
                &DiffOptions::default(),
            );
            assert!(diff.added.is_empty() && diff.removed.is_empty());
            assert_eq!(diff.changed.len(), 1);
            assert!(diff.changed[0].is_downgrade);
        }
    }

    #[test]
    fn an_npm_scope_in_the_group_pairs_with_one_in_the_name() {
        let old = component_with_purl("core", "17.0.0", "pkg:npm/%40angular/core@17.0.0");
        let new = component_with_purl("@angular/core", "16.0.0", "pkg:npm/%40angular/core@16.0.0");

        let diff = Differ::diff(
            sbom_of(vec![old]),
            sbom_of(vec![new]),
            &DiffOptions::default(),
        );
        assert!(diff.added.is_empty() && diff.removed.is_empty());
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0].is_downgrade);
    }

    #[test]
    fn a_cyclonedx_group_pairs_with_an_spdx_scoped_name() {
        let cyclonedx = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
            {"type":"library","bom-ref":"a","group":"@angular","name":"core","version":"17.0.0",
             "purl":"pkg:npm/%40angular/core@17.0.0"}]}"#;
        let spdx = r#"{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
            "name":"x","documentNamespace":"https://example.com/x",
            "creationInfo":{"created":"2024-01-01T00:00:00Z","creators":["Tool: syft-1.0"]},
            "packages":[{"name":"@angular/core","SPDXID":"SPDXRef-a","versionInfo":"16.0.0",
             "downloadLocation":"NOASSERTION","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER",
             "referenceType":"purl","referenceLocator":"pkg:npm/%40angular/core@16.0.0"}]}]}"#;
        let old = sbom_model_cyclonedx::CycloneDxReader::read_json(cyclonedx.as_bytes()).unwrap();
        let new = sbom_model_spdx::SpdxReader::read_json(spdx.as_bytes()).unwrap();

        let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());
        assert!(diff.added.is_empty() && diff.removed.is_empty());
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0].is_downgrade);
    }

    #[test]
    fn both_readers_and_component_new_derive_one_id() {
        use serde_json::json;
        for (purl, version, supplier, id) in [
            (None, Some("1.0"), None, "h:b05b777af564"),
            (None, None, None, "h:9338ead89be5"),
            (None, Some("1.0"), Some("Acme"), "h:fd2ec7ee136f"),
            (None, None, Some("Acme"), "h:492d22b63caa"),
            (Some("pkg:npm/@s/a@1"), None, None, "pkg:npm/%40s/a@1"),
            (Some("not-a-purl"), None, Some("Acme"), "not-a-purl"),
        ] {
            let mut component = json!({"type": "library", "name": "alpha"});
            let mut package =
                json!({"name": "alpha", "SPDXID": "SPDXRef-a", "downloadLocation": "NOASSERTION"});
            if let Some(version) = version {
                component["version"] = json!(version);
                package["versionInfo"] = json!(version);
            }
            if let Some(supplier) = supplier {
                component["supplier"] = json!({ "name": supplier });
                package["supplier"] = json!(format!("Organization: {supplier}"));
            }
            if let Some(purl) = purl {
                component["purl"] = json!(purl);
                package["externalRefs"] = json!([{"referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl", "referenceLocator": purl}]);
            }
            let cyclonedx = json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                "components": [component]});
            let spdx = json!({"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT", "name": "x", "documentNamespace": "https://example.com/x",
                "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: x"]},
                "packages": [package]});
            let cyclonedx =
                sbom_model_cyclonedx::CycloneDxReader::read_json(cyclonedx.to_string().as_bytes())
                    .unwrap();
            let spdx = sbom_model_spdx::SpdxReader::read_json(spdx.to_string().as_bytes()).unwrap();

            let expected = ComponentId::from_parts(purl, "alpha", version, supplier);
            assert!(expected.as_str().starts_with(id), "{expected}");
            for sbom in [&cyclonedx, &spdx] {
                assert_eq!(sbom.components.keys().collect::<Vec<_>>(), [&expected]);
            }
            if purl.is_none() && supplier.is_none() {
                let component = Component::new("alpha".to_string(), version.map(str::to_string));
                assert_eq!(component.id, expected);
            }
        }
    }

    #[test]
    fn a_bump_pairs_across_variants_only_when_the_package_has_one_per_side() {
        // the old and new side of each pair; an added or removed component has an empty one
        for (package, expected) in [
            (
                "pkg:rpm/redhat/glibc",
                &[
                    (
                        "2.34-100?arch=x86_64&distro=rhel-9.4&upstream=glibc-2.34-100.src.rpm",
                        "2.34-90?arch=x86_64&distro=rhel-9.6&upstream=glibc-2.34-90.src.rpm",
                    ),
                    (
                        "2.34-83?arch=i686&distro=rhel-9.4&upstream=glibc-2.34-83.src.rpm",
                        "2.34-125?arch=i686&distro=rhel-9.6&upstream=glibc-2.34-125.src.rpm",
                    ),
                ][..],
            ),
            (
                "pkg:maven/io.netty/netty-tcnative",
                &[
                    ("2.0.61", "2.0.62"),
                    (
                        "2.0.61?classifier=linux-x86_64",
                        "2.0.62?classifier=linux-x86_64",
                    ),
                    ("", "2.0.62?classifier=linux-aarch_64"),
                ],
            ),
            (
                "pkg:maven/net.java.dev.jna/jna",
                &[
                    (
                        "5.13.0?repository_url=https://a.example&type=jar",
                        "5.14.0?repository_url=https://b.example&type=jar",
                    ),
                    ("", "5.14.0?repository_url=https://b.example&type=aar"),
                ],
            ),
            (
                "pkg:gem/nokogiri",
                &[
                    ("1.15.0?platform=java", "1.16.0?platform=java"),
                    ("", "1.16.0?platform=arm64-darwin"),
                ],
            ),
            (
                "pkg:conda/xorg-libx11",
                &[
                    ("1.8.13?subdir=linux-64", "1.8.14?subdir=linux-64"),
                    ("1.8.13?subdir=linux-aarch64", "1.8.14?subdir=linux-aarch64"),
                    ("", "1.8.9?subdir=win-64"),
                ],
            ),
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[
                    ("v1.6.0#sdk/azcore", "v1.12.0#sdk/azcore"),
                    ("v1.3.0#sdk/azidentity", "v1.6.0#sdk/azidentity"),
                    ("", "v0.9.0#sdk/armresourcegraph"),
                ],
            ),
            // a subpath outside go is a variant
            (
                "pkg:cocoapods/GoogleUtilities",
                &[
                    ("7.5.2#Logger", "7.6.0#Logger"),
                    ("7.5.3#Network", ""),
                    ("", "7.5.1#Reachability"),
                ],
            ),
            // versions without an order
            (
                "pkg:oci/app",
                &[
                    ("sha256:b?arch=amd64", "sha256:c?arch=amd64"),
                    ("sha256:a?arch=arm64", "sha256:d?arch=arm64"),
                ],
            ),
            // one x86_64 build more than in the new sbom
            (
                "pkg:rpm/redhat/kernel",
                &[
                    ("5.14.0-70?arch=x86_64", ""),
                    ("", "5.14.0-427?arch=aarch64"),
                    ("5.14.0-162?arch=x86_64", "5.14.0-503?arch=x86_64"),
                    ("5.14.0-427?arch=i686", "5.14.0-428?arch=i686"),
                ],
            ),
            // unrelated variants left over, beside one that was bumped or is unchanged
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[
                    ("v1.0.0#sdk/a", "v2.5.0#sdk/a"),
                    ("v2.0.0#sdk/b", ""),
                    ("", "v1.5.0#sdk/c"),
                ],
            ),
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[
                    ("v2.5.0#sdk/a", "v2.5.0#sdk/a"),
                    ("v2.0.0#sdk/b", ""),
                    ("", "v1.5.0#sdk/c"),
                ],
            ),
            (
                "pkg:rpm/redhat/glibc",
                &[
                    ("1.0?arch=x86_64", "2.5?arch=x86_64"),
                    ("2.0?arch=i686", ""),
                    ("", "1.5?arch=aarch64"),
                ],
            ),
            (
                "pkg:rpm/redhat/glibc",
                &[
                    ("2.5?arch=x86_64", "2.5?arch=x86_64"),
                    ("2.0?arch=i686", ""),
                    ("", "1.5?arch=aarch64"),
                ],
            ),
            // several variants on one side only
            (
                "pkg:rpm/redhat/glibc",
                &[
                    ("2.0?arch=i686", ""),
                    ("", "1.5?arch=aarch64"),
                    ("", "1.5?arch=x86_64"),
                ],
            ),
            (
                "pkg:rpm/redhat/glibc",
                &[
                    ("2.0?arch=i686", ""),
                    ("2.0?arch=x86_64", ""),
                    ("", "1.5?arch=aarch64"),
                ],
            ),
            // a component without a variant pairs with any when the other side has none
            // without one, as a downgrade only from or to every version there
            (
                "pkg:rpm/redhat/y",
                &[("2.0", "1.0?arch=x86_64"), ("", "1.0?arch=i686")],
            ),
            (
                "pkg:rpm/redhat/y",
                &[("2.0?arch=i686", "1.0"), ("2.0?arch=x86_64", "")],
            ),
            (
                "pkg:rpm/redhat/y",
                &[("2.0", "2.5?arch=x86_64"), ("", "1.5?arch=i686")],
            ),
            (
                "pkg:rpm/redhat/y",
                &[("1.5?arch=i686", "2.0"), ("2.5?arch=x86_64", "")],
            ),
            (
                "pkg:rpm/redhat/y",
                &[
                    ("2.0", ""),
                    ("2.4?arch=x86_64", "2.5?arch=x86_64"),
                    ("", "1.5?arch=i686"),
                ],
            ),
            (
                "pkg:rpm/redhat/y",
                &[
                    ("1.9?arch=x86_64", "2.1?arch=x86_64"),
                    ("2.5?arch=i686", ""),
                    ("", "2.0"),
                ],
            ),
            // one for every platform names no variant either
            (
                "pkg:conda/chardet",
                &[
                    ("7.7.0?subdir=linux-64", "7.6.0?subdir=noarch"),
                    ("7.7.0?subdir=win-64", ""),
                ],
            ),
            (
                "pkg:deb/debian/y",
                &[("2.0?arch=all", "2.5?arch=amd64"), ("", "2.5?arch=i386")],
            ),
            (
                "pkg:maven/org.example/y",
                &[
                    ("2.0?classifier=all", ""),
                    ("", "2.5?classifier=linux"),
                    ("", "2.5?classifier=osx"),
                ],
            ),
            // the type of a conda package is the format of its file
            (
                "pkg:conda/lame",
                &[
                    (
                        "4.0?subdir=linux-64&type=conda",
                        "3.100?subdir=linux-64&type=tar.bz2",
                    ),
                    (
                        "4.0?subdir=osx-64&type=conda",
                        "3.100?subdir=osx-64&type=tar.bz2",
                    ),
                ],
            ),
            // a named variant beside it stays apart
            (
                "pkg:rpm/redhat/y",
                &[
                    ("2.0", "2.5?arch=i686"),
                    ("2.4?arch=x86_64", ""),
                    ("", "2.6?arch=aarch64"),
                ],
            ),
            (
                "pkg:rpm/redhat/y",
                &[
                    ("2.5?arch=i686", ""),
                    ("2.6?arch=aarch64", "2.7"),
                    ("", "2.4?arch=x86_64"),
                ],
            ),
            // the main artifact on both sides pairs with itself
            (
                "pkg:maven/io.netty/netty-tcnative",
                &[
                    ("2.0.61", "2.0.62"),
                    ("2.0.61?classifier=linux-x86_64", ""),
                    ("", "2.0.60?classifier=linux-aarch_64"),
                ],
            ),
            (
                "pkg:maven/io.netty/netty-tcnative",
                &[
                    ("2.0.61", "2.0.62"),
                    ("2.0.59", ""),
                    ("", "2.0.63?classifier=linux-aarch_64"),
                ],
            ),
            // the root module of a repository is a module of its own
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[("v2.0.0", ""), ("", "v1.5.0#sdk/b"), ("", "v1.5.0#sdk/c")],
            ),
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[("v2.0.0#sdk/b", ""), ("v2.0.0#sdk/c", ""), ("", "v1.5.0")],
            ),
            // two modules of one repository, each the only one on its side
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[("v2.0.0#sdk/b", ""), ("", "v1.5.0#sdk/c")],
            ),
            // one variant per side, and not the same
            (
                "pkg:deb/debian/linux-image",
                &[
                    ("6.1.9-1", "6.1.10-1?arch=amd64"),
                    ("6.1.55-1", "6.1.56-1?arch=amd64"),
                ],
            ),
            (
                "pkg:apk/alpine/musl",
                &[("1.2.4?arch=x86_64", "1.2.4?arch=aarch64")],
            ),
            (
                "pkg:golang/github.com/google/go-github",
                &[("v53.2.0#v53", "v63.0.0#v63")],
            ),
            (
                "pkg:maven/net.java.dev.jna/jna",
                &[("5.13.0", "5.14.0?type=jar")],
            ),
            (
                "pkg:maven/net.java.dev.jna/jna",
                &[("5.13.0?type=jar", "5.14.0")],
            ),
            // a go major version is part of the version, beside other modules or not
            (
                "pkg:golang/github.com/google/go-github",
                &[
                    ("v53.2.0#v53", "v63.0.0#v63"),
                    ("v1.0.0#scrape", "v1.1.0#scrape"),
                ],
            ),
            (
                "pkg:golang/github.com/google/go-github",
                &[
                    ("v53.2.0#v53", "v63.0.0#v63"),
                    ("v1.0.0#scrape", "v1.0.0#scrape"),
                ],
            ),
            (
                "pkg:golang/github.com/Azure/azure-sdk-for-go",
                &[
                    ("v1.9.0#sdk/storage", "v2.0.0#sdk/storage/v2"),
                    ("v2.1.0#sdk/network/v2", "v3.0.0#sdk/network/v3"),
                ],
            ),
            // one major version pairs with itself before another
            (
                "pkg:golang/github.com/google/go-github",
                &[("v1.0.0", "v3.0.0#v3"), ("v2.5.0#v2", "v2.4.0#v2")],
            ),
        ] {
            // one name for all, so that the match on it could undo what the purls kept apart
            let side = |specs: &[&str]| {
                let component = |spec: &&str| {
                    let version = spec.split(['?', '#']).next().unwrap();
                    component_with_purl(package, version, &format!("{package}@{spec}"))
                };
                let specs = specs.iter().filter(|spec| !spec.is_empty());
                sbom_of(specs.map(component).collect())
            };
            let spec = |c: &Component| c.purl.as_deref().unwrap()[package.len() + 1..].to_string();
            let pairs = |old: &[&str], new: &[&str]| {
                let diff = Differ::diff(side(old), side(new), &DiffOptions::default());
                let mut pairs: Vec<(String, String)> = Vec::new();
                pairs.extend(diff.changed.iter().map(|c| (spec(&c.old), spec(&c.new))));
                pairs.extend(diff.added.iter().map(|c| (String::new(), spec(c))));
                pairs.extend(diff.removed.iter().map(|c| (spec(c), String::new())));
                pairs.sort();
                pairs
            };

            let (mut old, mut new): (Vec<&str>, Vec<&str>) = expected.iter().copied().unzip();
            let forward = pairs(&old, &new);
            old.reverse();
            new.reverse();
            assert_eq!(pairs(&old, &new), forward, "{package} in reverse");

            // an unchanged component is not in the diff
            let expected: Vec<(&str, &str)> = expected
                .iter()
                .copied()
                .filter(|(old, new)| old != new)
                .collect();
            assert_eq!(forward, expect_pairs(&expected), "{package}");
        }
    }

    #[test]
    fn a_go_major_version_ends_the_module_path() {
        for (path, module, major) in [
            ("", None, None),
            ("v2", None, Some("v2")),
            ("sdk/storage/v12", Some("sdk/storage"), Some("v12")),
            ("sdk/storage", Some("sdk/storage"), None),
            ("sdk/v2/storage", Some("sdk/v2/storage"), None),
            // no major versions
            ("v", Some("v"), None),
            ("v0", Some("v0"), None),
            ("v1", Some("v1"), None),
            ("v02", Some("v02"), None),
            ("v2beta1", Some("v2beta1"), None),
        ] {
            let expected = (module.map(str::to_string), major.map(str::to_string));
            assert_eq!(split_go_major(path), expected, "{path}");
        }
    }

    #[test]
    fn a_canonically_equal_purl_is_not_a_change() {
        for (old, new) in [
            (
                component_with_purl("PyYAML", "6.0", "pkg:pypi/PyYAML@6.0"),
                component_with_purl("pyyaml", "6.0", "pkg:pypi/pyyaml@6.0"),
            ),
            (
                component_with_purl("core", "1.0.0", "pkg:npm/%40angular/core@1.0.0"),
                component_with_purl("core", "1.0.0", "pkg:npm/@angular/core@1.0.0"),
            ),
        ] {
            let diff = Differ::diff(
                sbom_of(vec![old]),
                sbom_of(vec![new]),
                &DiffOptions::default(),
            );
            assert!(diff.changed.is_empty(), "{:?}", diff.changed[0].changes);
            assert_eq!(diff.unchanged, 1);
        }
    }
}
