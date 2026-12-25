#![doc = include_str!("../readme.md")]

mod timestamp;
pub mod versions;

pub use timestamp::normalize_timestamp;

use indexmap::IndexMap;
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

/// format-agnostic SBOM (Software Bill of Materials) representation.
///
/// this is the central type that holds all components and their relationships.
/// it abstracts over format-specific details from CycloneDX, SPDX, and other formats.
///
/// # Example
///
/// ```
/// use sbom_model::{Sbom, Component};
///
/// let mut sbom = Sbom::default();
/// let component = Component::new("serde".into(), Some("1.0.0".into()));
/// sbom.components.insert(component.id.clone(), component);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "fields::Sbom")]
pub struct Sbom {
    /// document-level metadata (creation time, tools, authors).
    pub metadata: Metadata,
    /// all components indexed by their stable identifier.
    pub components: IndexMap<ComponentId, Component>,
    /// dependency graph as adjacency list: parent -> (child -> kind).
    pub dependencies: BTreeMap<ComponentId, BTreeMap<ComponentId, DependencyKind>>,
    /// reverse dependency index: child -> set of parents, derived from `dependencies`.
    #[serde(skip)]
    reverse_deps: BTreeMap<ComponentId, BTreeSet<ComponentId>>,
    /// non-fatal warnings produced during parsing (e.g. orphaned dependency refs).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// what deserializing an `Sbom` reads, named `Sbom` for serde's error messages.
mod fields {
    use super::*;

    #[derive(Deserialize)]
    pub(super) struct Sbom {
        pub(super) metadata: Metadata,
        pub(super) components: IndexMap<ComponentId, Component>,
        pub(super) dependencies: BTreeMap<ComponentId, BTreeMap<ComponentId, DependencyKind>>,
        #[serde(default)]
        pub(super) warnings: Vec<String>,
    }
}

impl From<fields::Sbom> for Sbom {
    fn from(fields: fields::Sbom) -> Self {
        let mut sbom = Self {
            metadata: fields.metadata,
            components: fields.components,
            dependencies: fields.dependencies,
            reverse_deps: BTreeMap::new(),
            warnings: fields.warnings,
        };
        sbom.rebuild_reverse_deps();
        sbom
    }
}

impl PartialEq for Sbom {
    fn eq(&self, other: &Self) -> bool {
        self.metadata == other.metadata
            && self.components == other.components
            && self.dependencies == other.dependencies
            && self.warnings == other.warnings
    }
}

impl Eq for Sbom {}

impl Default for Sbom {
    fn default() -> Self {
        Self {
            metadata: Metadata::default(),
            components: IndexMap::new(),
            dependencies: BTreeMap::new(),
            reverse_deps: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }
}

/// SBOM document metadata.
///
/// contains information about when and how the SBOM was created.
/// this data is stripped during normalization since it varies between
/// tool runs and shouldn't affect diff comparisons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Metadata {
    /// ISO 8601 timestamp of document creation.
    pub timestamp: Option<String>,
    /// tools used to generate the SBOM (e.g., "syft", "trivy").
    pub tools: Vec<String>,
    /// document authors or organizations.
    pub authors: Vec<String>,
}

/// the semantic type of a dependency relationship.
///
/// SPDX distinguishes between runtime, dev, build, test, optional, and
/// provided dependencies via typed relationship names. CycloneDX encodes
/// scope on the component itself (`required` / `optional` / `excluded`),
/// which is mapped to the appropriate variant when constructing edges.
///
/// the default is `Runtime`, which also covers generic relationships
/// like `DEPENDS_ON` or `CONTAINS` that don't specify a scope.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum DependencyKind {
    /// runtime or unspecified dependency (the default).
    #[default]
    Runtime,
    /// development-only dependency.
    Dev,
    /// build-time dependency.
    Build,
    /// test-only dependency.
    Test,
    /// optional dependency.
    Optional,
    /// provided by the runtime environment.
    Provided,
}

impl fmt::Display for DependencyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime => write!(f, "runtime"),
            Self::Dev => write!(f, "dev"),
            Self::Build => write!(f, "build"),
            Self::Test => write!(f, "test"),
            Self::Optional => write!(f, "optional"),
            Self::Provided => write!(f, "provided"),
        }
    }
}

/// stable identifier for a component.
///
/// used as a key in the component map and dependency graph. prefers package URLs
/// (purls) when available since they provide globally unique identifiers. falls
/// back to a deterministic SHA-256 hash of component properties when no purl exists.
///
/// # Example
///
/// ```
/// use sbom_model::ComponentId;
///
/// // with a purl (preferred)
/// let id = ComponentId::new(Some("pkg:npm/lodash@4.17.21"), &[]);
/// assert_eq!(id.as_str(), "pkg:npm/lodash@4.17.21");
///
/// // without a purl (hash fallback)
/// let id = ComponentId::new(None, &[("name", "foo"), ("version", "1.0")]);
/// assert!(id.as_str().starts_with("h:"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ComponentId(String);

impl ComponentId {
    /// creates a new identifier from a purl or property hash.
    ///
    /// if a purl is provided, it will be canonicalized, and one that does not parse
    /// is used as it is, unless it starts with `h:`, which only hashed ids do: such a
    /// purl is hashed. otherwise, a deterministic SHA-256 hash is computed from the
    /// provided key-value properties. different properties have different hashes,
    /// whatever text they hold.
    pub fn new(purl: Option<&str>, properties: &[(&str, &str)]) -> Self {
        if let Some(purl) = purl {
            if let Some(parsed) = parse_purl(purl) {
                return ComponentId(parsed.to_string());
            }
            if purl.starts_with("h:") {
                return Self::new(None, &[("purl", purl)]);
            }
            return ComponentId(purl.to_string());
        }

        // deterministic hash fallback
        let mut hasher = Sha256::new();
        for (k, v) in properties {
            hasher.update(escape_delimiters(k, &['\\', '|', ':']).as_bytes());
            hasher.update(b":");
            hasher.update(escape_delimiters(v, &['\\', '|']).as_bytes());
            hasher.update(b"|");
        }
        let hash = hex::encode(hasher.finalize());
        ComponentId(format!("h:{}", hash))
    }

    /// the id a reader gives a component with this purl, name, version and
    /// supplier, as [`new`](Self::new) derives it.
    pub fn from_parts(
        purl: Option<&str>,
        name: &str,
        version: Option<&str>,
        supplier: Option<&str>,
    ) -> Self {
        let mut properties = vec![("name", name)];
        if let Some(version) = version {
            properties.push(("version", version));
        }
        if let Some(supplier) = supplier {
            properties.push(("supplier", supplier));
        }
        Self::new(purl, &properties)
    }

    /// returns the identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// puts a backslash before each of `delimiters` in `text`.
fn escape_delimiters<'a>(text: &'a str, delimiters: &[char]) -> Cow<'a, str> {
    if !text.contains(delimiters) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if delimiters.contains(&c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    Cow::Owned(escaped)
}

impl std::fmt::Display for ComponentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// a software component (package, library, or application).
///
/// represents a single entry in the SBOM with all its metadata.
/// components are identified by their [`ComponentId`] and can have
/// relationships to other components via the dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// stable identifier for this component.
    pub id: ComponentId,
    /// package name (e.g., "serde", "lodash").
    pub name: String,
    /// package version (e.g., "1.0.0", "4.17.21").
    pub version: Option<String>,
    /// package ecosystem (e.g., "cargo", "npm", "pypi").
    pub ecosystem: Option<String>,
    /// package supplier or publisher.
    pub supplier: Option<String>,
    /// human-readable description.
    pub description: Option<String>,
    /// package URL per the [purl spec](https://github.com/package-url/purl-spec).
    pub purl: Option<String>,
    /// SPDX license identifiers (e.g., "MIT", "Apache-2.0").
    pub licenses: BTreeSet<String>,
    /// the SPDX license expression the source document declared, when it
    /// declared one (e.g., "MIT OR Apache-2.0").
    ///
    /// [`licenses`](Self::licenses) holds every identifier of this expression, and
    /// any that applies beside it; policy decisions should go through
    /// [`licensing`](Self::licensing), which keeps the operators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_expression: Option<String>,
    /// checksums keyed by algorithm (e.g., "sha256" -> "abc123...").
    pub hashes: BTreeMap<String, String>,
    /// original identifiers from the source document (e.g., SPDX SPDXRef, CycloneDX bom-ref).
    pub source_ids: Vec<String>,
}

impl Component {
    /// creates a new component with the given name and optional version.
    ///
    /// the component ID is generated from a hash of the name and version; setting
    /// `purl` or `supplier` afterwards does not update it, see [`ComponentId::from_parts`].
    /// use this for simple cases; for full control, construct the struct directly.
    pub fn new(name: String, version: Option<String>) -> Self {
        let id = ComponentId::from_parts(None, &name, version.as_deref(), None);

        Self {
            id,
            name,
            version,
            ecosystem: None,
            supplier: None,
            description: None,
            purl: None,
            licenses: BTreeSet::new(),
            license_expression: None,
            hashes: BTreeMap::new(),
            source_ids: Vec::new(),
        }
    }

    /// the component's purl, parsed; `None` when it has none or it does not parse.
    pub fn parsed_purl(&self) -> Option<PackageUrl<'static>> {
        self.purl.as_deref().and_then(parse_purl)
    }

    /// returns the licensing this component declares, for policy evaluation.
    pub fn licensing(&self) -> Licensing<'_> {
        Licensing {
            expression: self.license_expression.as_deref(),
            ids: &self.licenses,
        }
    }
}

impl Sbom {
    /// normalizes the SBOM for deterministic comparison.
    ///
    /// this method:
    /// - sorts components by ID
    /// - deduplicates and sorts licenses within each component
    /// - lowercases hash algorithms and values
    /// - clears volatile metadata (timestamps, tools, authors)
    ///
    /// call this before comparing two SBOMs to ignore irrelevant differences.
    pub fn normalize(&mut self) {
        // sort components by ID for deterministic output
        self.components.sort_keys();

        // normalize components
        for component in self.components.values_mut() {
            component.normalize();
        }

        // strip volatile metadata
        self.metadata.timestamp = None;
        self.metadata.tools.clear();
        self.metadata.authors.clear();

        self.rebuild_reverse_deps();
    }

    /// rebuilds the reverse dependency index that [`roots`](Self::roots) and
    /// [`rdeps`](Self::rdeps) read from the `dependencies` map.
    ///
    /// [`insert_dependency`](Self::insert_dependency) and deserializing keep the
    /// index up to date; call this after changing `dependencies` directly.
    pub fn rebuild_reverse_deps(&mut self) {
        self.reverse_deps.clear();
        for (parent, children) in &self.dependencies {
            for child in children.keys() {
                self.reverse_deps
                    .entry(child.clone())
                    .or_default()
                    .insert(parent.clone());
            }
        }
    }

    /// inserts a component, replacing any component with the same id.
    ///
    /// the replaced component's [`source_ids`](Component::source_ids) are
    /// merged into the new one's, sorted and deduplicated. returns the
    /// replaced component.
    pub fn insert_component(&mut self, mut component: Component) -> Option<Component> {
        if let Some(existing) = self.components.get(&component.id) {
            component
                .source_ids
                .extend(existing.source_ids.iter().cloned());
            component.source_ids.sort();
            component.source_ids.dedup();
        }
        self.components.insert(component.id.clone(), component)
    }

    /// adds a `parent -> child` dependency edge, which [`roots`](Self::roots) and
    /// [`rdeps`](Self::rdeps) see right away.
    ///
    /// an edge added twice with different kinds keeps the kind declared first
    /// in [`DependencyKind`], so `Runtime` wins over every other kind.
    pub fn insert_dependency(
        &mut self,
        parent: ComponentId,
        child: ComponentId,
        kind: DependencyKind,
    ) {
        self.reverse_deps
            .entry(child.clone())
            .or_default()
            .insert(parent.clone());
        self.dependencies
            .entry(parent)
            .or_default()
            .entry(child)
            .and_modify(|existing| *existing = (*existing).min(kind))
            .or_insert(kind);
    }

    /// returns root components (those not depended on by any other component).
    ///
    /// these are typically the top-level packages or applications in the SBOM.
    /// uses the precomputed `reverse_deps` index.
    pub fn roots(&self) -> Vec<ComponentId> {
        self.components
            .keys()
            .filter(|id| self.reverse_deps.get(*id).is_none_or(BTreeSet::is_empty))
            .cloned()
            .collect()
    }

    /// returns direct dependencies of the given component.
    pub fn deps(&self, id: &ComponentId) -> Vec<ComponentId> {
        self.dependencies
            .get(id)
            .map(|d| d.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// returns reverse dependencies (components that depend on the given component).
    /// uses the precomputed `reverse_deps` index.
    pub fn rdeps(&self, id: &ComponentId) -> Vec<ComponentId> {
        self.reverse_deps
            .get(id)
            .map(|parents| parents.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// returns all transitive dependencies of the given component.
    ///
    /// traverses the dependency graph depth-first and returns all reachable components.
    pub fn transitive_deps(&self, id: &ComponentId) -> BTreeSet<ComponentId> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![id.clone()];
        while let Some(current) = stack.pop() {
            if let Some(children) = self.dependencies.get(&current) {
                for child in children.keys() {
                    if visited.insert(child.clone()) {
                        stack.push(child.clone());
                    }
                }
            }
        }
        visited
    }

    /// returns all unique ecosystems present in the SBOM.
    pub fn ecosystems(&self) -> BTreeSet<String> {
        self.components
            .values()
            .filter_map(|c| c.ecosystem.clone())
            .collect()
    }

    /// returns all unique licenses present across all components.
    pub fn licenses(&self) -> BTreeSet<String> {
        self.components
            .values()
            .flat_map(|c| c.licenses.iter().cloned())
            .collect()
    }

    /// returns components that have no checksums/hashes.
    ///
    /// useful for identifying components that may need integrity verification.
    pub fn missing_hashes(&self) -> Vec<ComponentId> {
        self.components
            .iter()
            .filter(|(_, c)| c.hashes.is_empty())
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// finds a component by its package URL.
    pub fn by_purl(&self, purl: &str) -> Option<&Component> {
        let id = ComponentId::new(Some(purl), &[]);
        self.components.get(&id)
    }

    /// detects dependency cycles in the SBOM's dependency graph.
    ///
    /// uses iterative stack-based depth-first search with three-color marking
    /// (white/gray/black) to find all distinct cycles. each returned vector
    /// contains the component IDs forming a cycle, starting and ending with
    /// the same ID.
    ///
    /// returns an empty vector if the graph is acyclic.
    pub fn detect_cycles(&self) -> Vec<Vec<ComponentId>> {
        enum Frame {
            Enter(ComponentId),
            Exit(ComponentId),
        }

        let mut visited = BTreeSet::new();
        let mut on_stack = BTreeSet::new();
        let mut path = Vec::new();
        let mut cycles = Vec::new();

        let mut stack: Vec<Frame> = self
            .dependencies
            .keys()
            .rev()
            .map(|k| Frame::Enter(k.clone()))
            .collect();

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(node) => {
                    if visited.contains(&node) {
                        continue;
                    }
                    visited.insert(node.clone());
                    on_stack.insert(node.clone());
                    path.push(node.clone());
                    stack.push(Frame::Exit(node.clone()));

                    if let Some(children) = self.dependencies.get(&node) {
                        for child in children.keys().rev() {
                            if !visited.contains(child) {
                                stack.push(Frame::Enter(child.clone()));
                            } else if on_stack.contains(child) {
                                if let Some(start) = path.iter().position(|n| n == child) {
                                    let mut cycle: Vec<_> = path[start..].to_vec();
                                    cycle.push(child.clone());
                                    cycles.push(cycle);
                                }
                            }
                        }
                    }
                }
                Frame::Exit(node) => {
                    path.pop();
                    on_stack.remove(&node);
                }
            }
        }

        cycles
    }
}

impl Component {
    /// normalizes the component for deterministic comparison.
    ///
    /// lowercases hash keys and values. licenses are stored as a BTreeSet
    /// so they're already sorted and deduplicated.
    pub fn normalize(&mut self) {
        let normalized_hashes: BTreeMap<String, String> = self
            .hashes
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
            .collect();
        self.hashes = normalized_hashes;
    }
}

/// extracts the ecosystem (package type) from a purl string.
///
/// returns `None` if the purl is invalid or cannot be parsed.
///
/// # Example
///
/// ```
/// use sbom_model::ecosystem_from_purl;
///
/// assert_eq!(ecosystem_from_purl("pkg:npm/lodash@4.17.21"), Some("npm".to_string()));
/// assert_eq!(ecosystem_from_purl("pkg:cargo/serde@1.0.0"), Some("cargo".to_string()));
/// assert_eq!(ecosystem_from_purl("invalid"), None);
/// ```
pub fn ecosystem_from_purl(purl: &str) -> Option<String> {
    parse_purl(purl).map(|p| p.ty().to_string())
}

/// parses a package URL; `None` when it does not parse.
pub fn parse_purl(purl: &str) -> Option<PackageUrl<'static>> {
    PackageUrl::from_str(purl).ok()
}

/// respells every SPDX license and exception identifier in an expression the
/// way the SPDX license list does.
///
/// SPDX identifiers match case-insensitively, so `mit` and `MIT` name the same
/// license. operators, `LicenseRef-` and `DocumentRef-` references, and terms
/// the list doesn't know are left as written.
///
/// # Example
///
/// ```
/// use sbom_model::canonical_license_case;
///
/// assert_eq!(canonical_license_case("mit OR apache-2.0"), "MIT OR Apache-2.0");
/// assert_eq!(canonical_license_case("LicenseRef-mit"), "LicenseRef-mit");
/// ```
pub fn canonical_license_case(expression: &str) -> String {
    let is_id_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':');
    let mut canonical = String::with_capacity(expression.len());
    for piece in expression.split_inclusive(|c: char| !is_id_char(c)) {
        let id = piece.trim_end_matches(|c: char| !is_id_char(c));
        canonical.push_str(spdx_spelling(id).unwrap_or(id));
        canonical.push_str(&piece[id.len()..]);
    }
    canonical
}

/// finds the SPDX list's spelling of a license or exception identifier, ignoring case.
fn spdx_spelling(id: &str) -> Option<&'static str> {
    static SPELLINGS: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    let spellings = SPELLINGS.get_or_init(|| {
        let licenses = spdx::identifiers::LICENSES.iter().map(|l| l.name);
        let exceptions = spdx::identifiers::EXCEPTIONS.iter().map(|e| e.name);
        licenses
            .chain(exceptions)
            .map(|name| (name.to_ascii_lowercase(), name))
            .collect()
    });
    spellings.get(&id.to_ascii_lowercase()).copied()
}

fn parse_expression(expression: &str) -> Result<spdx::Expression, spdx::ParseError> {
    let mode = spdx::ParseMode {
        allow_deprecated: true,
        allow_postfix_plus_on_gpl: true,
        ..spdx::ParseMode::STRICT
    };
    spdx::Expression::parse_mode(&canonical_license_case(expression), mode)
}

/// extracts individual license IDs from an SPDX expression.
///
/// parses the expression and returns all license IDs found, including
/// `LicenseRef-` identifiers. deprecated identifiers are kept, and a GNU `+`
/// reads as the `-or-later` identifier. if parsing fails, returns the string,
/// respelled by [`canonical_license_case`], as a single-element set.
///
/// # Example
///
/// ```
/// use sbom_model::parse_license_expression;
///
/// let ids = parse_license_expression("MIT OR Apache-2.0");
/// assert!(ids.contains("MIT"));
/// assert!(ids.contains("Apache-2.0"));
///
/// let ids = parse_license_expression("LicenseRef-proprietary AND Apache-2.0");
/// assert!(ids.contains("LicenseRef-proprietary"));
/// assert!(ids.contains("Apache-2.0"));
/// ```
pub fn parse_license_expression(license: &str) -> BTreeSet<String> {
    match parse_expression(license) {
        Ok(expr) => {
            let ids: BTreeSet<String> = expr
                .requirements()
                .map(|r| match &r.req.license {
                    spdx::LicenseItem::Spdx { id, .. } => id.name.to_string(),
                    other => other.to_string(),
                })
                .collect();
            if ids.is_empty() {
                // expression parsed but no IDs found, keep original
                BTreeSet::from([license.to_string()])
            } else {
                ids
            }
        }
        Err(_) => {
            // not a valid SPDX expression, keep it whole
            BTreeSet::from([canonical_license_case(license)])
        }
    }
}

/// reports whether `expression` parses as SPDX, as [`Licensing`] reads it: each
/// term a listed license or exception id, in any case, or a `LicenseRef-`.
///
/// # Example
///
/// ```
/// use sbom_model::is_spdx_expression;
///
/// assert!(is_spdx_expression("mit OR GPL-2.0+"));
/// assert!(!is_spdx_expression("Proprietary"));
/// ```
pub fn is_spdx_expression(expression: &str) -> bool {
    parse_expression(expression).is_ok()
}

/// a single license requirement: one identifier plus the `WITH` exception
/// bound to it, if any.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LicenseRequirement {
    /// the license identifier, e.g. `GPL-2.0-only` or `LicenseRef-proprietary`.
    pub license: String,
    /// whether the identifier carried a `+` suffix.
    pub or_later: bool,
    /// the exception identifier following `WITH`.
    pub exception: Option<String>,
}

impl LicenseRequirement {
    /// builds a bare requirement from a license identifier.
    pub fn new(license: impl Into<String>) -> Self {
        Self {
            license: license.into(),
            or_later: false,
            exception: None,
        }
    }

    /// the requirement with a deprecated GNU id respelled as its current one:
    /// `GPL-3.0` as `GPL-3.0-only`, and `GPL-2.0-with-classpath-exception` as
    /// `GPL-2.0-only WITH Classpath-exception-2.0`. any other is unchanged.
    ///
    /// # Example
    ///
    /// ```
    /// use sbom_model::LicenseRequirement;
    ///
    /// let current = LicenseRequirement::new("GPL-3.0").current_spelling();
    /// assert_eq!(current.to_string(), "GPL-3.0-only");
    /// ```
    pub fn current_spelling(&self) -> Self {
        let exception = GNU_IDS_WITH_EXCEPTION
            .iter()
            .find(|(id, _)| id.eq_ignore_ascii_case(&self.license))
            .map(|(_, exception)| exception.to_string());
        Self {
            license: current_gnu_id(&self.license),
            or_later: self.or_later,
            exception: self.exception.clone().or(exception),
        }
    }
}

/// the deprecated GNU ids that name an exception, with its current id.
const GNU_IDS_WITH_EXCEPTION: &[(&str, &str)] = &[
    ("GPL-2.0-with-autoconf-exception", "Autoconf-exception-2.0"),
    ("GPL-2.0-with-bison-exception", "Bison-exception-2.2"),
    (
        "GPL-2.0-with-classpath-exception",
        "Classpath-exception-2.0",
    ),
    ("GPL-2.0-with-font-exception", "Font-exception-2.0"),
    ("GPL-2.0-with-GCC-exception", "GCC-exception-2.0"),
    ("GPL-3.0-with-autoconf-exception", "Autoconf-exception-3.0"),
    ("GPL-3.0-with-GCC-exception", "GCC-exception-3.1"),
];

impl std::fmt::Display for LicenseRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.license)?;
        if self.or_later {
            f.write_str("+")?;
        }
        if let Some(exception) = &self.exception {
            write!(f, " WITH {exception}")?;
        }
        Ok(())
    }
}

fn to_requirement(req: &spdx::LicenseReq) -> LicenseRequirement {
    let (license, or_later) = match &req.license {
        spdx::LicenseItem::Spdx { id, or_later } => (id.name.to_string(), *or_later),
        other => (other.to_string(), false),
    };
    LicenseRequirement {
        license,
        or_later,
        exception: req.addition.as_ref().map(|a| a.to_string()),
    }
}

/// a deprecated GNU id without `+` as its `-only` id, without the exception it may name.
fn current_gnu_id(id: &str) -> String {
    spdx_spelling(id)
        .and_then(spdx::license_id)
        .filter(|l| l.is_gnu() && l.is_deprecated() && !id.ends_with('+'))
        .and_then(|l| {
            spdx::gnu_license_id(
                l.name.split_once("-with-").map_or(l.name, |(base, _)| base),
                false,
            )
        })
        .map_or(id, |l| l.name)
        .to_string()
}

/// reads a flat identifier as the requirement it is inside an expression.
fn flat_requirement(id: &str) -> LicenseRequirement {
    if let Ok(expr) = parse_expression(id) {
        let mut reqs = expr.requirements();
        if let (Some(req), None) = (reqs.next(), reqs.next()) {
            return to_requirement(&req.req);
        }
    }
    LicenseRequirement::new(id)
}

/// the licensing a component declares.
///
/// carries the SPDX expression when the source document had one, so `AND`/`OR`
/// and `WITH` survive. an identifier the expression does not name, such as free
/// text listed beside it, applies as well; without an expression all of them do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Licensing<'a> {
    /// the declared SPDX expression, if any.
    pub expression: Option<&'a str>,
    /// the flattened license identifiers.
    pub ids: &'a BTreeSet<String>,
}

impl<'a> Licensing<'a> {
    /// builds a licensing view from a flat identifier set.
    pub fn from_ids(ids: &'a BTreeSet<String>) -> Self {
        Self {
            expression: None,
            ids,
        }
    }

    /// reports whether the licensing can be satisfied by taking on only
    /// requirements `acceptable` approves of.
    ///
    /// `OR` lets the consumer pick one side, `AND` demands both. an identifier
    /// the expression does not name is demanded too: every one in the flat set
    /// if the expression is absent or fails to parse.
    ///
    /// # Example
    ///
    /// ```
    /// use sbom_model::Licensing;
    /// use std::collections::BTreeSet;
    ///
    /// let ids: BTreeSet<String> = ["Apache-2.0".into(), "MIT".into()].into();
    /// let choice = Licensing { expression: Some("MIT OR Apache-2.0"), ids: &ids };
    /// assert!(choice.satisfiable(|r| r.license == "MIT"));
    ///
    /// let both = Licensing { expression: Some("MIT AND Apache-2.0"), ids: &ids };
    /// assert!(!both.satisfiable(|r| r.license == "MIT"));
    /// ```
    pub fn satisfiable<F>(&self, mut acceptable: F) -> bool
    where
        F: FnMut(&LicenseRequirement) -> bool,
    {
        let (expression, beside) = self.parts();
        expression.is_none_or(|e| e.evaluate(|req| acceptable(&to_requirement(req))))
            && beside.iter().all(acceptable)
    }

    /// the expression, if it parses, and what the identifiers it does not name require.
    fn parts(&self) -> (Option<spdx::Expression>, BTreeSet<LicenseRequirement>) {
        let expression = self.expression.and_then(|e| parse_expression(e).ok());
        let named: BTreeSet<String> = expression
            .iter()
            .flat_map(|e| e.requirements())
            .map(|r| current_gnu_id(&to_requirement(&r.req).license))
            .collect();
        let is_named = |id: &str| {
            let ids = parse_license_expression(id);
            ids.iter().all(|id| named.contains(&current_gnu_id(id)))
        };
        let beside = self
            .ids
            .iter()
            .filter(|id| named.is_empty() || !is_named(id))
            .map(|id| flat_requirement(id))
            .collect();
        (expression, beside)
    }

    /// returns every requirement the licensing mentions, whether or not a
    /// consumer must accept it.
    pub fn requirements(&self) -> BTreeSet<LicenseRequirement> {
        let (expression, mut requirements) = self.parts();
        requirements.extend(
            expression
                .iter()
                .flat_map(|e| e.requirements())
                .map(|r| to_requirement(&r.req)),
        );
        requirements
    }

    /// returns the minimal requirement sets that satisfy the licensing, in
    /// current spelling, or `None` when the expression expands past `MAX_CHOICES`.
    fn choices(&self) -> Option<Choices> {
        let (expression, beside) = self.parts();
        let choices = match expression {
            Some(expression) => expression_choices(&expression)?,
            None => BTreeSet::from([BTreeSet::new()]),
        };
        let with_beside = |mut choice: BTreeSet<_>| {
            choice.extend(beside.iter().map(LicenseRequirement::current_spelling));
            choice
        };
        Some(minimal_sets(choices.into_iter().map(with_beside).collect()))
    }

    /// returns the copyleft identifiers no satisfying choice can avoid.
    fn mandatory_copyleft(&self) -> BTreeSet<String> {
        self.requirements()
            .into_iter()
            .filter(|r| is_copyleft_license(&r.license))
            .filter(|r| !self.satisfiable(|other| other.license != r.license))
            .map(|r| current_gnu_id(&r.license))
            .collect()
    }

    /// returns the minimal copyleft burdens the licensing's satisfying choices
    /// carry, or `None` when the expression expands past `MAX_CHOICES`.
    fn copyleft_burdens(&self) -> Option<Burdens> {
        let burdens = self
            .choices()?
            .into_iter()
            .map(|choice| {
                choice
                    .into_iter()
                    .filter(|r| is_copyleft_license(&r.license))
                    .map(|r| r.license)
                    .collect()
            })
            .collect();
        Some(minimal_sets(burdens))
    }
}

/// the alternative requirement sets an expression offers a consumer.
type Choices = BTreeSet<BTreeSet<LicenseRequirement>>;

/// the copyleft identifiers each alternative an expression offers carries.
type Burdens = BTreeSet<BTreeSet<String>>;

/// the largest number of alternatives an expression is expanded into before it
/// is compared by spelling instead.
const MAX_CHOICES: usize = 64;

/// drops every set that another set in the collection is a strict subset of.
fn minimal_sets<T: Ord + Clone>(sets: BTreeSet<BTreeSet<T>>) -> BTreeSet<BTreeSet<T>> {
    sets.iter()
        .filter(|set| {
            sets.iter()
                .all(|other| other == *set || !other.is_subset(set))
        })
        .cloned()
        .collect()
}

/// expands a parsed expression into its minimal satisfying requirement sets,
/// in current spelling.
fn expression_choices(expr: &spdx::Expression) -> Option<Choices> {
    let mut stack: Vec<Choices> = Vec::new();

    for node in expr.iter() {
        match node {
            spdx::expression::ExprNode::Req(req) => {
                let req = to_requirement(&req.req).current_spelling();
                stack.push(BTreeSet::from([BTreeSet::from([req])]));
            }
            spdx::expression::ExprNode::Op(op) => {
                let rhs = stack.pop()?;
                let lhs = stack.pop()?;
                let combined: Choices = match op {
                    spdx::expression::Operator::Or => lhs.union(&rhs).cloned().collect(),
                    spdx::expression::Operator::And => lhs
                        .iter()
                        .flat_map(|l| rhs.iter().map(|r| l.union(r).cloned().collect()))
                        .collect(),
                };
                if combined.len() > MAX_CHOICES {
                    return None;
                }
                stack.push(minimal_sets(combined));
            }
        }
    }

    let choices = stack.pop()?;
    stack.is_empty().then_some(choices)
}

/// reports whether two licensings impose the same obligations.
///
/// a licensing without a declared expression is read as a conjunction of its
/// identifiers, so it differs from one with an expression only when that
/// expression means something a bare identifier set cannot. an expression too
/// wide to expand is compared by spelling and never matches a bare set.
///
/// # Example
///
/// ```
/// use sbom_model::{licensings_equivalent, Licensing};
/// use std::collections::BTreeSet;
///
/// let ids: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();
/// let flat = Licensing::from_ids(&ids);
///
/// let both = Licensing { expression: Some("MIT AND GPL-3.0-only"), ids: &ids };
/// assert!(licensings_equivalent(both, flat));
///
/// let choice = Licensing { expression: Some("MIT OR GPL-3.0-only"), ids: &ids };
/// assert!(!licensings_equivalent(choice, flat));
/// ```
pub fn licensings_equivalent(a: Licensing<'_>, b: Licensing<'_>) -> bool {
    match (a.choices(), b.choices()) {
        (Some(x), Some(y)) => x == y,
        _ => match (a.expression, b.expression) {
            (Some(x), Some(y)) => {
                a.parts().1 == b.parts().1 && license_expressions_equivalent(x, y)
            }
            _ => false,
        },
    }
}

/// returns the copyleft licenses `new` can put a consumer under that `old`
/// could not.
///
/// empty when `new` offers a way to satisfy it whose copyleft obligations `old`
/// already offered — so a dual license like `MIT OR GPL-3.0-only` is not an
/// introduction, while `MIT AND GPL-3.0-only` is, and an unchanged
/// `GPL-2.0-only OR GPL-3.0-only` choice is neither. otherwise it is the
/// copyleft carried by `new`'s minimal satisfying choices, minus the copyleft
/// every choice of `old` already carried; those choices need not be comparable,
/// so a consumer may end up under only some of the returned licenses. an
/// expression too wide to expand is measured against the copyleft `old` made
/// individually unavoidable.
///
/// # Example
///
/// ```
/// use sbom_model::{copyleft_obligations_added, Licensing};
/// use std::collections::BTreeSet;
///
/// let old_ids: BTreeSet<String> = ["MIT".into()].into();
/// let new_ids: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();
/// let old = Licensing { expression: Some("MIT"), ids: &old_ids };
///
/// let choice = Licensing { expression: Some("MIT OR GPL-3.0-only"), ids: &new_ids };
/// assert!(copyleft_obligations_added(old, choice).is_empty());
///
/// let both = Licensing { expression: Some("MIT AND GPL-3.0-only"), ids: &new_ids };
/// assert!(copyleft_obligations_added(old, both).contains("GPL-3.0-only"));
/// ```
pub fn copyleft_obligations_added(old: Licensing<'_>, new: Licensing<'_>) -> BTreeSet<String> {
    match (old.copyleft_burdens(), new.copyleft_burdens()) {
        (Some(offered), Some(demanded)) => {
            if demanded
                .iter()
                .any(|burden| offered.iter().any(|had| burden.is_subset(had)))
            {
                return BTreeSet::new();
            }
            let unavoidable = offered
                .into_iter()
                .reduce(|acc, had| acc.intersection(&had).cloned().collect())
                .unwrap_or_default();
            demanded
                .into_iter()
                .flatten()
                .filter(|license| !unavoidable.contains(license))
                .collect()
        }
        _ => {
            let already = old.mandatory_copyleft();
            let carried = |r: &LicenseRequirement| already.contains(&current_gnu_id(&r.license));
            if new.satisfiable(|r| !is_copyleft_license(&r.license) || carried(r)) {
                return BTreeSet::new();
            }
            new.requirements()
                .into_iter()
                .filter(|r| is_copyleft_license(&r.license) && !carried(r))
                .map(|r| current_gnu_id(&r.license))
                .collect()
        }
    }
}

/// reports whether two SPDX license expressions impose the same obligations.
///
/// spelling that does not change which licenses satisfy the expression —
/// redundant parentheses, whitespace, operand order, a deprecated GNU id for its
/// current one — is not a difference; `AND` against `OR`, `WITH` exceptions and
/// `+` are. an expression too wide to expand compares by parse tree, and one that
/// fails to parse as a plain string.
///
/// # Example
///
/// ```
/// use sbom_model::license_expressions_equivalent;
///
/// assert!(license_expressions_equivalent("MIT OR Apache-2.0", "(Apache-2.0 OR MIT)"));
/// assert!(!license_expressions_equivalent("MIT OR Apache-2.0", "MIT AND Apache-2.0"));
/// assert!(!license_expressions_equivalent(
///     "GPL-2.0-only",
///     "GPL-2.0-only WITH Classpath-exception-2.0",
/// ));
/// ```
pub fn license_expressions_equivalent(a: &str, b: &str) -> bool {
    match (parse_expression(a), parse_expression(b)) {
        (Ok(x), Ok(y)) => match (expression_choices(&x), expression_choices(&y)) {
            (Some(cx), Some(cy)) => cx == cy,
            _ => x == y,
        },
        _ => a == b,
    }
}

/// normalizes a hash algorithm name to its canonical form.
///
/// handles variations in casing and hyphenation so that algorithm names
/// from different SBOM formats (SPDX, CycloneDX) compare equal.
///
/// # Example
///
/// ```
/// use sbom_model::canonical_algorithm_name;
///
/// assert_eq!(canonical_algorithm_name("SHA256"), "SHA-256");
/// assert_eq!(canonical_algorithm_name("SHA-256"), "SHA-256");
/// assert_eq!(canonical_algorithm_name("sha256"), "SHA-256");
/// ```
pub fn canonical_algorithm_name(name: &str) -> String {
    match name.replace('-', "").to_uppercase().as_str() {
        "MD2" => "MD2",
        "MD4" => "MD4",
        "MD5" => "MD5",
        "MD6" => "MD6",
        "SHA1" => "SHA-1",
        "SHA224" => "SHA-224",
        "SHA256" => "SHA-256",
        "SHA384" => "SHA-384",
        "SHA512" => "SHA-512",
        "SHA3256" => "SHA3-256",
        "SHA3384" => "SHA3-384",
        "SHA3512" => "SHA3-512",
        "BLAKE2B256" => "BLAKE2b-256",
        "BLAKE2B384" => "BLAKE2b-384",
        "BLAKE2B512" => "BLAKE2b-512",
        "BLAKE3" => "BLAKE3",
        "ADLER32" => "ADLER-32",
        _ => return name.to_string(),
    }
    .to_string()
}

/// returns the strength tier of a hash algorithm, where higher values
/// indicate stronger algorithms.
///
/// returns `None` for unrecognized algorithms. The tiers are:
/// - 0: Non-cryptographic checksums (ADLER-32)
/// - 1: Broken cryptographic hashes (MD2, MD4, MD5)
/// - 2: Weak cryptographic hashes (SHA-1)
/// - 3: 112-bit security (SHA-224)
/// - 4: 128-bit security (SHA-256, SHA3-256, BLAKE2b-256, BLAKE3, MD6)
/// - 5: 192-bit security (SHA-384, SHA3-384, BLAKE2b-384)
/// - 6: 256-bit security (SHA-512, SHA3-512, BLAKE2b-512)
///
/// # Example
///
/// ```
/// use sbom_model::hash_algorithm_strength;
///
/// assert!(hash_algorithm_strength("SHA-256").unwrap() > hash_algorithm_strength("MD5").unwrap());
/// assert!(hash_algorithm_strength("SHA-512").unwrap() > hash_algorithm_strength("SHA-256").unwrap());
/// assert_eq!(hash_algorithm_strength("UNKNOWN"), None);
/// ```
pub fn hash_algorithm_strength(name: &str) -> Option<u8> {
    let canonical = canonical_algorithm_name(name);
    match canonical.as_str() {
        "ADLER-32" => Some(0),
        "MD2" | "MD4" | "MD5" => Some(1),
        "SHA-1" => Some(2),
        "SHA-224" => Some(3),
        "SHA-256" | "SHA3-256" | "BLAKE2b-256" | "BLAKE3" | "MD6" => Some(4),
        "SHA-384" | "SHA3-384" | "BLAKE2b-384" => Some(5),
        "SHA-512" | "SHA3-512" | "BLAKE2b-512" => Some(6),
        _ => None,
    }
}

/// detects whether the hash algorithms in a component were downgraded.
///
/// compares the strongest known algorithm in `old_hashes` against the
/// strongest known algorithm in `new_hashes`. Returns `true` if the new
/// set's strongest algorithm is weaker than the old set's strongest.
///
/// returns `false` when:
/// - either hash set is empty (use `missing-hashes` for that)
/// - neither set contains a recognized algorithm
/// - the new set is at least as strong as the old set
///
/// # Example
///
/// ```
/// use sbom_model::is_hash_algorithm_downgrade;
/// use std::collections::BTreeMap;
///
/// let old: BTreeMap<String, String> = [("sha-256".into(), "abc".into())].into();
/// let new: BTreeMap<String, String> = [("md5".into(), "def".into())].into();
/// assert!(is_hash_algorithm_downgrade(&old, &new));
///
/// let new_strong: BTreeMap<String, String> = [("sha-512".into(), "ghi".into())].into();
/// assert!(!is_hash_algorithm_downgrade(&old, &new_strong));
/// ```
pub fn is_hash_algorithm_downgrade(
    old_hashes: &BTreeMap<String, String>,
    new_hashes: &BTreeMap<String, String>,
) -> bool {
    if old_hashes.is_empty() || new_hashes.is_empty() {
        return false;
    }

    let old_max = old_hashes
        .keys()
        .filter_map(|k| hash_algorithm_strength(k))
        .max();
    let new_max = new_hashes
        .keys()
        .filter_map(|k| hash_algorithm_strength(k))
        .max();

    match (old_max, new_max) {
        (Some(old_strength), Some(new_strength)) => new_strength < old_strength,
        _ => false,
    }
}

fn checksums_by_algorithm(hashes: &BTreeMap<String, String>) -> BTreeMap<String, &str> {
    hashes
        .iter()
        .map(|(algo, value)| (canonical_algorithm_name(algo), value.trim()))
        .collect()
}

/// finds checksums whose value changed under an algorithm both sides carry.
///
/// returns `(algorithm, old value, new value)` triples ordered by canonical
/// algorithm name. an algorithm only one side carries is ignored, so two sets
/// sharing no algorithm yield nothing. values are compared case-insensitively
/// and ignoring surrounding whitespace.
///
/// # Example
///
/// ```
/// use sbom_model::changed_checksums;
/// use std::collections::BTreeMap;
///
/// let old: BTreeMap<String, String> = [("SHA-256".into(), "abc".into())].into();
/// let new: BTreeMap<String, String> = [("sha256".into(), "def".into())].into();
/// assert_eq!(
///     changed_checksums(&old, &new),
///     vec![("SHA-256".to_string(), "abc".to_string(), "def".to_string())]
/// );
///
/// let recased: BTreeMap<String, String> = [("SHA-256".into(), "ABC".into())].into();
/// assert!(changed_checksums(&old, &recased).is_empty());
/// ```
pub fn changed_checksums(
    old_hashes: &BTreeMap<String, String>,
    new_hashes: &BTreeMap<String, String>,
) -> Vec<(String, String, String)> {
    let new_side = checksums_by_algorithm(new_hashes);

    checksums_by_algorithm(old_hashes)
        .into_iter()
        .filter_map(|(algo, old_value)| {
            let new_value = new_side.get(algo.as_str())?;
            (!old_value.eq_ignore_ascii_case(new_value))
                .then(|| (algo, old_value.to_string(), (*new_value).to_string()))
        })
        .collect()
}

/// classifies an SPDX license identifier as copyleft.
///
/// looks the ID up, ignoring case, in the compile-time SPDX license list and
/// returns whether it carries the copyleft flag (the GPL/AGPL/LGPL family, MPL,
/// etc.).
///
/// returns `false` for anything SPDX doesn't recognize — `LicenseRef-`
/// identifiers, full license expressions, and free-text names — a conservative
/// default so unknown terms never trip a copyleft gate.
///
/// # Example
///
/// ```
/// use sbom_model::is_copyleft_license;
///
/// assert!(is_copyleft_license("GPL-3.0-only"));
/// assert!(is_copyleft_license("AGPL-3.0-only"));
/// assert!(!is_copyleft_license("MIT"));
/// assert!(!is_copyleft_license("LicenseRef-proprietary"));
/// ```
pub fn is_copyleft_license(id: &str) -> bool {
    spdx_spelling(id.trim_end_matches('+'))
        .and_then(spdx::license_id)
        .is_some_and(|l| l.is_copyleft())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_component_id_purl() {
        let purl = "pkg:npm/left-pad@1.3.0";
        let id = ComponentId::new(Some(purl), &[]);
        assert_eq!(id.as_str(), purl);
    }

    #[test]
    fn test_component_id_hash_stability() {
        // sha-256 of "name:foo|version:1.0|", pinned so a hasher that varies
        // between runs or releases fails here
        let id = ComponentId::new(None, &[("name", "foo"), ("version", "1.0")]);
        assert_eq!(
            id.as_str(),
            "h:eed73da1effa1cc3ee0960cb8ab57f84e0994c81c8835e9fb5abd82f47f91aa6"
        );
    }

    #[test]
    fn test_component_id_hash_separates_fields_from_text_that_looks_like_them() {
        let id = |name, version, supplier| ComponentId::from_parts(None, name, version, supplier);
        assert_ne!(id("x|supplier:y", None, None), id("x", None, Some("y")));
        assert_ne!(id("x|version:1.0", None, None), id("x", Some("1.0"), None));
        assert_ne!(
            id("x", Some("1|supplier:y"), None),
            id("x", Some("1"), Some("y"))
        );
        // a name that ends in the escape character, or spells out an escape
        assert_ne!(id("x\\|supplier:y", None, None), id("x\\", None, Some("y")));
        assert_ne!(id("x\\|y", None, None), id("x|y", None, None));
    }

    #[test]
    fn test_component_id_hash_separates_a_key_from_its_value() {
        assert_ne!(
            ComponentId::new(None, &[("a:b", "c")]),
            ComponentId::new(None, &[("a", "b:c")])
        );
    }

    #[test]
    fn test_component_id_purl_cannot_name_a_hash_id() {
        let victim = ComponentId::from_parts(None, "victim", Some("1.0"), None);
        let forged = ComponentId::from_parts(Some(victim.as_str()), "other", None, None);
        assert_ne!(forged, victim);
        assert!(forged.as_str().starts_with("h:"));
    }

    #[test]
    fn test_every_deprecated_gnu_id_has_a_current_spelling() {
        let deprecated = spdx::identifiers::LICENSES
            .iter()
            .filter_map(|l| spdx::license_id(l.name))
            .filter(|l| l.is_gnu() && l.is_deprecated() && !l.name.ends_with('+'));
        for id in deprecated {
            let current = LicenseRequirement::new(id.name).current_spelling();
            let license = spdx::license_id(&current.license).unwrap();
            assert!(!license.is_deprecated(), "{} -> {current}", id.name);
            assert_eq!(id.name.contains("-with-"), current.exception.is_some());
            if let Some(exception) = &current.exception {
                assert!(spdx::exception_id(exception).is_some(), "{exception}");
            }
        }
    }

    #[test]
    fn test_component_id_keeps_other_unparseable_purls() {
        let id = ComponentId::new(Some("not a purl"), &[]);
        assert_eq!(id.as_str(), "not a purl");
    }

    #[test]
    fn test_normalization() {
        let mut comp = Component::new("test".to_string(), Some("1.0".to_string()));
        comp.licenses.insert("MIT".to_string());
        comp.licenses.insert("Apache-2.0".to_string());
        comp.hashes.insert("SHA-256".to_string(), "ABC".to_string());

        comp.normalize();

        assert_eq!(
            comp.licenses,
            BTreeSet::from(["Apache-2.0".to_string(), "MIT".to_string()])
        );
        assert_eq!(comp.hashes.get("sha-256").unwrap(), "abc");
    }

    fn licensing<'a>(expression: &'a str, ids: &'a BTreeSet<String>) -> Licensing<'a> {
        Licensing {
            expression: Some(expression),
            ids,
        }
    }

    #[test]
    fn test_licensing_satisfiable_operators() {
        let ids: BTreeSet<String> = ["Apache-2.0".into(), "MIT".into()].into();
        let only_mit = |r: &LicenseRequirement| r.license == "MIT";

        assert!(licensing("MIT OR Apache-2.0", &ids).satisfiable(only_mit));
        assert!(!licensing("MIT AND Apache-2.0", &ids).satisfiable(only_mit));
        assert!(licensing("mit OR Apache-2.0", &ids).satisfiable(only_mit));
        let deprecated: BTreeSet<String> = ["GPL-2.0".into(), "MIT".into()].into();
        assert!(licensing("MIT OR GPL-2.0", &deprecated).satisfiable(only_mit));

        let nested: BTreeSet<String> =
            ["Apache-2.0".into(), "BSD-3-Clause".into(), "MIT".into()].into();
        let allowed: BTreeSet<String> = ["BSD-3-Clause".into(), "MIT".into()].into();
        assert!(licensing("(MIT OR Apache-2.0) AND BSD-3-Clause", &nested)
            .satisfiable(|r| allowed.contains(&r.license)));
        assert!(!licensing("(MIT AND Apache-2.0) AND BSD-3-Clause", &nested)
            .satisfiable(|r| allowed.contains(&r.license)));
    }

    #[test]
    fn test_licensing_without_expression_is_a_conjunction() {
        let ids: BTreeSet<String> = ["Apache-2.0".into(), "MIT".into()].into();
        assert!(!Licensing::from_ids(&ids).satisfiable(|r| r.license == "MIT"));
        assert!(Licensing::from_ids(&ids).satisfiable(|_| true));
    }

    #[test]
    fn test_licensing_requires_an_id_the_expression_does_not_name() {
        let beside = |text: &str| -> BTreeSet<String> {
            ["GPL-3.0-only".into(), "MIT".into(), text.into()].into()
        };
        let (acme, other) = (beside("Acme License"), beside("Other License"));
        let choice = licensing("MIT OR GPL-3.0-only", &acme);

        assert!(choice.satisfiable(|r| r.license != "GPL-3.0-only"));
        assert!(!choice.satisfiable(|r| r.license == "MIT"));
        assert_eq!(choice.requirements().len(), 3);
        for (changed, ids) in [
            ("MIT AND GPL-3.0-only", &acme),
            ("MIT OR GPL-3.0-only", &other),
        ] {
            assert!(!licensings_equivalent(choice, licensing(changed, ids)));
        }
    }

    #[test]
    fn test_licensing_does_not_require_an_id_the_expression_spells_another_way() {
        for (term, id) in [
            ("GPL-2.0+", "GPL-2.0-or-later"),
            ("GPL-2.0", "gpl-2.0-only"),
            ("Apache-2.0+", "Apache-2.0"),
            (
                "GPL-2.0-with-classpath-exception",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            ("GPL-2.0-only WITH AdditionRef-x", "GPL-2.0-only"),
            ("DocumentRef-d:LicenseRef-x", "DocumentRef-d:LicenseRef-x"),
            ("ISC", "MIT OR isc"),
        ] {
            let ids = BTreeSet::from(["MIT".to_string(), id.to_string()]);
            let expression = format!("MIT OR {term}");
            let choice = licensing(&expression, &ids);
            assert!(choice.satisfiable(|r| r.license == "MIT"), "{term}");
        }
    }

    #[test]
    fn test_licensing_falls_back_on_free_text() {
        let ids: BTreeSet<String> = ["Custom License".into()].into();
        let free_text = licensing("Custom License", &ids);
        assert!(free_text.satisfiable(|r| r.license == "Custom License"));
        assert!(!free_text.satisfiable(|_| false));
    }

    #[test]
    fn test_licensing_reads_a_flat_id_as_an_expression_does() {
        for (flat, expression) in [
            ("GPL-2.0+", "GPL-2.0-or-later"),
            ("lgpl-2.1+", "LGPL-2.1-or-later"),
        ] {
            let ids = BTreeSet::from([flat.to_string()]);
            let read = Licensing::from_ids(&ids);
            let expected = licensing(expression, &ids);
            assert_eq!(read.requirements(), expected.requirements(), "{flat}");
            assert!(licensings_equivalent(read, expected), "{flat}");
            assert!(read.satisfiable(|r| r.license == expression), "{flat}");
        }
        // a flat id holding several requirements stays one opaque id
        let compound = BTreeSet::from(["MIT AND GPL-3.0-only".to_string()]);
        assert!(!Licensing::from_ids(&compound).satisfiable(|r| r.license == "MIT"));
    }

    #[test]
    fn test_licensing_requirements_keep_exceptions() {
        let ids: BTreeSet<String> = ["GPL-2.0-only".into()].into();
        let reqs = licensing("GPL-2.0-only WITH Classpath-exception-2.0", &ids).requirements();

        assert_eq!(reqs.len(), 1);
        let req = reqs.iter().next().unwrap();
        assert_eq!(req.license, "GPL-2.0-only");
        assert_eq!(req.exception.as_deref(), Some("Classpath-exception-2.0"));
        assert_eq!(req.to_string(), "GPL-2.0-only WITH Classpath-exception-2.0");
        assert_eq!(
            licensing("gpl-2.0-only WITH classpath-exception-2.0", &ids).requirements(),
            reqs
        );
    }

    #[test]
    fn test_licensing_requirements_keep_or_later() {
        let ids: BTreeSet<String> = ["Apache-2.0".into()].into();
        let req = licensing("Apache-2.0+", &ids)
            .requirements()
            .into_iter()
            .next()
            .unwrap();

        assert_eq!(req.license, "Apache-2.0");
        assert!(req.or_later);
        assert_eq!(req.to_string(), "Apache-2.0+");
    }

    #[test]
    fn test_copyleft_obligations_added_respects_choice() {
        let mit: BTreeSet<String> = ["MIT".into()].into();
        let both: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();
        let old = licensing("MIT", &mit);

        assert!(
            copyleft_obligations_added(old, licensing("MIT OR GPL-3.0-only", &both)).is_empty()
        );
        assert_eq!(
            copyleft_obligations_added(old, licensing("MIT AND GPL-3.0-only", &both)),
            BTreeSet::from(["GPL-3.0-only".to_string()])
        );
    }

    #[test]
    fn test_copyleft_obligations_added_carried_over() {
        let gpl: BTreeSet<String> = ["GPL-3.0-only".into()].into();
        let both: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();

        assert!(copyleft_obligations_added(
            licensing("GPL-3.0-only", &gpl),
            licensing("GPL-3.0-only AND MIT", &both)
        )
        .is_empty());

        // a different copyleft license is still a new obligation
        let agpl: BTreeSet<String> = ["AGPL-3.0-only".into()].into();
        assert_eq!(
            copyleft_obligations_added(
                licensing("GPL-3.0-only", &gpl),
                licensing("AGPL-3.0-only", &agpl)
            ),
            BTreeSet::from(["AGPL-3.0-only".to_string()])
        );
    }

    #[test]
    fn test_copyleft_obligations_added_losing_the_permissive_choice() {
        let both: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();
        let gpl: BTreeSet<String> = ["GPL-3.0-only".into()].into();

        assert_eq!(
            copyleft_obligations_added(
                licensing("MIT OR GPL-3.0-only", &both),
                licensing("GPL-3.0-only", &gpl)
            ),
            BTreeSet::from(["GPL-3.0-only".to_string()])
        );
    }

    fn copyleft_added(old: &str, new: &str) -> BTreeSet<String> {
        let old_ids = parse_license_expression(old);
        let new_ids = parse_license_expression(new);
        copyleft_obligations_added(licensing(old, &old_ids), licensing(new, &new_ids))
    }

    fn licenses(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn test_copyleft_obligations_added_ignores_a_choice_between_copyleft_licenses() {
        for (old, new) in [
            (
                "GPL-2.0-only OR GPL-3.0-only",
                "GPL-2.0-only OR GPL-3.0-only OR LGPL-3.0-only",
            ),
            (
                "MIT AND (GPL-2.0-only OR GPL-3.0-only)",
                "Apache-2.0 AND (GPL-2.0-only OR GPL-3.0-only)",
            ),
            (
                "MPL-2.0 OR GPL-2.0-only OR LGPL-2.1-only",
                "MPL-2.0 OR GPL-2.0-only OR LGPL-2.1-only",
            ),
        ] {
            assert!(
                copyleft_added(old, new).is_empty(),
                "{old} -> {new} forces no copyleft the consumer could not already have taken"
            );
        }
    }

    #[test]
    fn test_copyleft_obligations_added_fires_on_every_tightening() {
        for (old, new, introduced) in [
            (
                "GPL-2.0-only OR GPL-3.0-only",
                "GPL-2.0-only AND GPL-3.0-only",
                &["GPL-2.0-only", "GPL-3.0-only"][..],
            ),
            ("MIT OR GPL-3.0-only", "GPL-3.0-only", &["GPL-3.0-only"]),
            ("GPL-3.0-only", "AGPL-3.0-only", &["AGPL-3.0-only"]),
            ("MIT", "MIT AND GPL-3.0-only", &["GPL-3.0-only"]),
            ("MIT", "MIT AND GPL-2.0", &["GPL-2.0-only"]),
            (
                "MIT",
                "GPL-2.0+ WITH Classpath-exception-2.0",
                &["GPL-2.0-or-later"],
            ),
            (
                "GPL-2.0-only OR GPL-3.0-only",
                "AGPL-3.0-only",
                &["AGPL-3.0-only"],
            ),
        ] {
            assert_eq!(
                copyleft_added(old, new),
                licenses(introduced),
                "{old} -> {new}"
            );
        }
    }

    #[test]
    fn test_copyleft_obligations_added_spans_the_minimal_choices_less_what_old_forced() {
        for (old, new, introduced) in [
            (
                "MIT",
                "GPL-3.0-only AND (MPL-2.0 OR ISC)",
                &["GPL-3.0-only"][..],
            ),
            (
                "GPL-2.0-only",
                "GPL-2.0-only AND GPL-3.0-only",
                &["GPL-3.0-only"],
            ),
            (
                "MIT",
                "GPL-2.0-only OR AGPL-3.0-only",
                &["AGPL-3.0-only", "GPL-2.0-only"],
            ),
            (
                "MIT",
                "(GPL-3.0-only AND MPL-2.0) OR (AGPL-3.0-only AND EPL-2.0)",
                &["AGPL-3.0-only", "GPL-3.0-only", "MPL-2.0"],
            ),
            ("MIT", "(mit OR gpl-3.0-only) AND mpl-2.0", &["MPL-2.0"]),
            ("GPL-2.0+", "gpl-2.0+", &[]),
            ("GPL-3.0+", "GPL-3.0-or-later", &[]),
            ("GPL-2.0-only AND MIT", "MIT AND GPL-2.0", &[]),
            (
                "GPL-2.0-only WITH Classpath-exception-2.0",
                "GPL-2.0 WITH Classpath-exception-2.0",
                &[],
            ),
        ] {
            assert_eq!(
                copyleft_added(old, new),
                licenses(introduced),
                "{old} -> {new}"
            );
        }
    }

    #[test]
    fn test_copyleft_obligations_added_falls_back_past_max_choices() {
        let wide = "(MIT OR Apache-2.0) AND (BSD-2-Clause OR BSD-3-Clause) \
                    AND (ISC OR Zlib) AND (MPL-2.0 OR EPL-2.0) \
                    AND (GPL-2.0-only OR GPL-3.0-only) AND (LGPL-2.1-only OR LGPL-3.0-only) \
                    AND (CC0-1.0 OR Unlicense)";

        assert_eq!(
            copyleft_added("MIT", wide),
            licenses(&[
                "GPL-2.0-only",
                "GPL-3.0-only",
                "LGPL-2.1-only",
                "LGPL-3.0-only",
                "MPL-2.0",
            ])
        );
    }

    #[test]
    fn test_copyleft_obligations_added_matches_flat_sets() {
        let old: BTreeSet<String> = ["MIT".into()].into();
        let new: BTreeSet<String> = ["GPL-3.0-only".into(), "MIT".into()].into();

        assert_eq!(
            copyleft_obligations_added(Licensing::from_ids(&old), Licensing::from_ids(&new)),
            BTreeSet::from(["GPL-3.0-only".to_string()])
        );
        assert!(
            copyleft_obligations_added(Licensing::from_ids(&new), Licensing::from_ids(&new))
                .is_empty()
        );
        let respelled: BTreeSet<String> = ["gpl-3.0-only".into(), "MIT".into()].into();
        assert!(copyleft_obligations_added(
            Licensing::from_ids(&new),
            Licensing::from_ids(&respelled)
        )
        .is_empty());
        let gnu_plus: BTreeSet<String> = ["GPL-2.0+".into()].into();
        let only: BTreeSet<String> = ["GPL-2.0-only".into()].into();
        assert_eq!(
            copyleft_obligations_added(Licensing::from_ids(&gnu_plus), Licensing::from_ids(&only)),
            BTreeSet::from(["GPL-2.0-only".to_string()])
        );
    }

    #[test]
    fn test_license_expressions_equivalent() {
        assert!(license_expressions_equivalent(
            "MIT OR Apache-2.0",
            "( MIT OR (Apache-2.0) )"
        ));
        assert!(!license_expressions_equivalent(
            "MIT OR Apache-2.0",
            "MIT AND Apache-2.0"
        ));
        assert!(!license_expressions_equivalent(
            "GPL-2.0-only",
            "GPL-2.0-only WITH Classpath-exception-2.0"
        ));
        assert!(license_expressions_equivalent(
            "(GPL-3.0 AND MIT) OR GPL-3.0-only",
            "GPL-3.0"
        ));
        assert!(license_expressions_equivalent("Custom Text", "Custom Text"));
        assert!(!license_expressions_equivalent("Custom Text", "Other Text"));
    }

    #[test]
    fn test_license_expressions_equivalent_falls_back_past_max_choices() {
        let wide = "(MIT OR Apache-2.0) AND (BSD-2-Clause OR BSD-3-Clause) \
                    AND (ISC OR Zlib) AND (MPL-2.0 OR EPL-2.0) \
                    AND (GPL-2.0-only OR GPL-3.0-only) AND (LGPL-2.1-only OR LGPL-3.0-only) \
                    AND (CC0-1.0 OR Unlicense)";

        assert!(license_expressions_equivalent(wide, wide));
        assert!(license_expressions_equivalent(
            wide,
            &wide.replace("(MIT OR Apache-2.0)", "((MIT OR Apache-2.0))")
        ));
        assert!(!license_expressions_equivalent(
            wide,
            &wide.replace("MIT OR Apache-2.0", "Apache-2.0 OR MIT")
        ));

        let ids: BTreeSet<String> = wide
            .split_whitespace()
            .map(|word| word.trim_matches(['(', ')']).to_string())
            .filter(|word| word != "AND" && word != "OR")
            .collect();
        assert!(!licensings_equivalent(
            Licensing {
                expression: Some(wide),
                ids: &ids,
            },
            Licensing::from_ids(&ids)
        ));
        let mut beside = ids.clone();
        beside.insert("Acme License".into());
        assert!(!licensings_equivalent(
            licensing(wide, &ids),
            licensing(wide, &beside)
        ));
    }

    #[test]
    fn test_license_expressions_equivalent_ignores_operand_order() {
        assert!(license_expressions_equivalent(
            "MIT OR Apache-2.0",
            "Apache-2.0 OR MIT"
        ));
        assert!(license_expressions_equivalent(
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "(BSD-3-Clause AND Apache-2.0) OR (BSD-3-Clause AND MIT)"
        ));
        assert!(license_expressions_equivalent(
            "MIT",
            "MIT OR (MIT AND Apache-2.0)"
        ));
        assert!(license_expressions_equivalent(
            "mit or apache-2.0",
            "apache-2.0 or mit"
        ));
        assert!(license_expressions_equivalent(
            "MIT AND GPL-2.0",
            "GPL-2.0 AND MIT"
        ));
        assert!(!license_expressions_equivalent(
            "MIT OR Apache-2.0",
            "MIT OR BSD-3-Clause"
        ));
    }

    #[test]
    fn test_licensings_equivalent_reads_a_bare_set_as_a_conjunction() {
        let ids: BTreeSet<String> = ["GPL-3.0-only".to_string(), "MIT".to_string()].into();
        let flat = Licensing::from_ids(&ids);

        assert!(licensings_equivalent(
            Licensing {
                expression: Some("MIT AND GPL-3.0-only"),
                ids: &ids,
            },
            flat
        ));
        assert!(!licensings_equivalent(
            Licensing {
                expression: Some("MIT OR GPL-3.0-only"),
                ids: &ids,
            },
            flat
        ));
        assert!(licensings_equivalent(flat, flat));
    }

    #[test]
    fn test_licensings_equivalent_keeps_decorated_requirements() {
        let gpl: BTreeSet<String> = ["GPL-2.0-only".to_string()].into();
        assert!(!licensings_equivalent(
            Licensing {
                expression: Some("GPL-2.0-only WITH Classpath-exception-2.0"),
                ids: &gpl,
            },
            Licensing::from_ids(&gpl)
        ));
        let apache: BTreeSet<String> = ["Apache-2.0".to_string()].into();
        assert!(!licensings_equivalent(
            Licensing {
                expression: Some("Apache-2.0+"),
                ids: &apache,
            },
            Licensing::from_ids(&apache)
        ));
    }

    #[test]
    fn test_licensings_equivalent_ignores_a_respelled_id() {
        for (a, b, equivalent) in [
            ("GPL-3.0", "GPL-3.0-only", true),
            ("GPL-3.0", "GPL-3.0-or-later", false),
            (
                "GPL-2.0-with-classpath-exception",
                "GPL-2.0-only WITH Classpath-exception-2.0",
                true,
            ),
            ("GPL-2.0-with-classpath-exception", "GPL-2.0-only", false),
            ("mit", "MIT", true),
            ("BSD and mit", "BSD and MIT", false),
        ] {
            let ids = [a, b].map(|id| BTreeSet::from([id.to_string()]));
            assert_eq!(
                licensings_equivalent(Licensing::from_ids(&ids[0]), Licensing::from_ids(&ids[1])),
                equivalent,
                "ids {a} and {b}"
            );
            assert_eq!(
                license_expressions_equivalent(a, b),
                equivalent,
                "expressions {a} and {b}"
            );
        }
    }

    #[test]
    fn test_licensings_equivalent_falls_back_to_the_identifier_set() {
        let ids: BTreeSet<String> = ["Custom Text".to_string()].into();
        assert!(licensings_equivalent(
            Licensing {
                expression: Some("Custom Text"),
                ids: &ids,
            },
            Licensing::from_ids(&ids)
        ));
    }

    #[test]
    fn test_component_licensing_defaults_to_ids() {
        let mut comp = Component::new("demo".into(), None);
        comp.licenses.insert("MIT".into());

        assert_eq!(comp.licensing().expression, None);
        assert_eq!(
            comp.licensing().requirements(),
            BTreeSet::from([LicenseRequirement::new("MIT")])
        );
    }

    #[test]
    fn test_parse_license_expression() {
        for (expr, expected) in [
            ("MIT OR Apache-2.0", &["Apache-2.0", "MIT"][..]),
            ("MIT", &["MIT"]),
            ("MIT AND Apache-2.0", &["Apache-2.0", "MIT"]),
            ("mit OR apache-2.0", &["Apache-2.0", "MIT"]),
            ("MIT AND GPL-2.0", &["GPL-2.0", "MIT"]),
            ("GPL-3.0+", &["GPL-3.0-or-later"]),
            (
                "gpl-2.0+ WITH classpath-exception-2.0",
                &["GPL-2.0-or-later"],
            ),
            // invalid expression kept as-is
            ("Custom License", &["Custom License"]),
            ("LicenseRef-proprietary", &["LicenseRef-proprietary"]),
            // LicenseRef mixed with SPDX ids, and several LicenseRefs
            (
                "LicenseRef-proprietary AND Apache-2.0",
                &["Apache-2.0", "LicenseRef-proprietary"],
            ),
            ("LicenseRef-custom OR MIT", &["LicenseRef-custom", "MIT"]),
            (
                "LicenseRef-a AND LicenseRef-b",
                &["LicenseRef-a", "LicenseRef-b"],
            ),
            (
                "(MIT OR LicenseRef-custom) AND Apache-2.0",
                &["Apache-2.0", "LicenseRef-custom", "MIT"],
            ),
        ] {
            let expected: BTreeSet<String> = expected.iter().map(|s| s.to_string()).collect();
            assert_eq!(parse_license_expression(expr), expected, "{expr}");
        }
    }

    #[test]
    fn test_parse_license_expression_documentref() {
        // DocumentRef-prefixed LicenseRef
        let ids = parse_license_expression("DocumentRef-ext:LicenseRef-custom");
        assert_eq!(
            ids,
            BTreeSet::from(["DocumentRef-ext:LicenseRef-custom".to_string()])
        );
    }

    #[test]
    fn test_query_api() {
        let mut sbom = Sbom::default();
        let c1 = Component::new("a".into(), Some("1".into()));
        let c2 = Component::new("b".into(), Some("1".into()));
        let c3 = Component::new("c".into(), Some("1".into()));

        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        let id3 = c3.id.clone();

        sbom.components.insert(id1.clone(), c1);
        sbom.components.insert(id2.clone(), c2);
        sbom.components.insert(id3.clone(), c3);

        // id1 -> id2 -> id3
        sbom.insert_dependency(id1.clone(), id2.clone(), DependencyKind::Runtime);
        sbom.insert_dependency(id2.clone(), id3.clone(), DependencyKind::Runtime);

        assert_eq!(sbom.roots(), vec![id1.clone()]);
        assert_eq!(sbom.deps(&id1), vec![id2.clone()]);
        assert_eq!(sbom.rdeps(&id2), vec![id1.clone()]);

        let transitive = sbom.transitive_deps(&id1);
        assert!(transitive.contains(&id2));
        assert!(transitive.contains(&id3));
        assert_eq!(transitive.len(), 2);

        assert_eq!(sbom.missing_hashes().len(), 3);

        let json = serde_json::to_string(&sbom).unwrap();
        let sbom: Sbom = serde_json::from_str(&json).unwrap();
        assert_eq!(sbom.roots(), vec![id1.clone()]);
        assert_eq!(sbom.rdeps(&id2), vec![id1.clone()]);
    }

    #[test]
    fn test_ecosystems_query() {
        let mut sbom = Sbom::default();

        let mut c1 = Component::new("lodash".into(), Some("1.0".into()));
        c1.ecosystem = Some("npm".into());
        let mut c2 = Component::new("serde".into(), Some("1.0".into()));
        c2.ecosystem = Some("cargo".into());
        let mut c3 = Component::new("other-npm".into(), Some("1.0".into()));
        c3.ecosystem = Some("npm".into());
        let c4 = Component::new("no-ecosystem".into(), Some("1.0".into()));

        sbom.components.insert(c1.id.clone(), c1);
        sbom.components.insert(c2.id.clone(), c2);
        sbom.components.insert(c3.id.clone(), c3);
        sbom.components.insert(c4.id.clone(), c4);

        let ecosystems = sbom.ecosystems();
        assert_eq!(ecosystems.len(), 2);
        assert!(ecosystems.contains("npm"));
        assert!(ecosystems.contains("cargo"));
    }

    #[test]
    fn test_licenses_query() {
        let mut sbom = Sbom::default();

        let mut c1 = Component::new("a".into(), Some("1.0".into()));
        c1.licenses.insert("MIT".into());
        c1.licenses.insert("Apache-2.0".into());
        let mut c2 = Component::new("b".into(), Some("1.0".into()));
        c2.licenses.insert("MIT".into());
        c2.licenses.insert("GPL-3.0-only".into());
        let c3 = Component::new("c".into(), Some("1.0".into()));

        sbom.components.insert(c1.id.clone(), c1);
        sbom.components.insert(c2.id.clone(), c2);
        sbom.components.insert(c3.id.clone(), c3);

        let licenses = sbom.licenses();
        assert_eq!(licenses.len(), 3);
        assert!(licenses.contains("MIT"));
        assert!(licenses.contains("Apache-2.0"));
        assert!(licenses.contains("GPL-3.0-only"));
    }

    #[test]
    fn test_by_purl() {
        let mut sbom = Sbom::default();

        let mut c1 = Component::new("lodash".into(), Some("4.17.21".into()));
        c1.purl = Some("pkg:npm/lodash@4.17.21".into());
        c1.id = ComponentId::new(c1.purl.as_deref(), &[]);
        let c2 = Component::new("no-purl".into(), Some("1.0".into()));

        sbom.components.insert(c1.id.clone(), c1);
        sbom.components.insert(c2.id.clone(), c2);

        let found = sbom.by_purl("pkg:npm/lodash@4.17.21");
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "lodash");

        assert!(sbom.by_purl("pkg:npm/nonexistent@1.0").is_none());
    }

    #[test]
    fn test_component_id_unparseable_purl() {
        // a purl string that can't be parsed should still be used as-is
        let id = ComponentId::new(Some("not-a-valid-purl-but-still-a-string"), &[]);
        assert_eq!(id.as_str(), "not-a-valid-purl-but-still-a-string");
    }

    #[test]
    fn test_component_id_display() {
        let id = ComponentId::new(Some("pkg:npm/foo@1.0"), &[]);
        assert_eq!(format!("{}", id), "pkg:npm/foo@1.0");
    }

    #[test]
    fn test_sbom_normalize_clears_metadata() {
        let mut sbom = Sbom::default();
        sbom.metadata.timestamp = Some("2024-01-01T00:00:00Z".into());
        sbom.metadata.tools.push("syft".into());
        sbom.metadata.authors.push("alice".into());

        let c = Component::new("a".into(), Some("1".into()));
        sbom.components.insert(c.id.clone(), c);

        sbom.normalize();

        assert!(sbom.metadata.timestamp.is_none());
        assert!(sbom.metadata.tools.is_empty());
        assert!(sbom.metadata.authors.is_empty());
    }

    #[test]
    fn test_missing_hashes_mixed() {
        let mut sbom = Sbom::default();

        let c1 = Component::new("no-hash".into(), Some("1.0".into()));
        let mut c2 = Component::new("has-hash".into(), Some("1.0".into()));
        c2.hashes.insert("sha256".into(), "abc".into());

        sbom.components.insert(c1.id.clone(), c1);
        sbom.components.insert(c2.id.clone(), c2);

        let missing = sbom.missing_hashes();
        assert_eq!(missing.len(), 1);
    }

    #[test]
    fn test_ecosystem_from_purl() {
        use super::ecosystem_from_purl;

        assert_eq!(
            ecosystem_from_purl("pkg:npm/lodash@4.17.21"),
            Some("npm".to_string())
        );
        assert_eq!(
            ecosystem_from_purl("pkg:cargo/serde@1.0.0"),
            Some("cargo".to_string())
        );
        assert_eq!(
            ecosystem_from_purl("pkg:pypi/requests@2.28.0"),
            Some("pypi".to_string())
        );
        assert_eq!(
            ecosystem_from_purl("pkg:maven/org.apache/commons@1.0"),
            Some("maven".to_string())
        );
        assert_eq!(ecosystem_from_purl("invalid-purl"), None);
        assert_eq!(ecosystem_from_purl(""), None);
    }

    #[test]
    fn test_parsed_purl() {
        for (purl, coordinates, canonical) in [
            (None, None, None),
            (Some("not-a-purl"), None, None),
            (
                Some("pkg:cargo/serde@1.0.0"),
                Some(("cargo", None, "serde", Some("1.0.0"))),
                Some("pkg:cargo/serde@1.0.0"),
            ),
            (
                Some("pkg:npm/@angular/core@17.0.0"),
                Some(("npm", Some("@angular"), "core", Some("17.0.0"))),
                Some("pkg:npm/%40angular/core@17.0.0"),
            ),
            (
                Some("pkg:maven/org.apache/commons@1.0?type=jar"),
                Some(("maven", Some("org.apache"), "commons", Some("1.0"))),
                Some("pkg:maven/org.apache/commons@1.0?type=jar"),
            ),
        ] {
            let mut component = Component::new("x".into(), None);
            component.purl = purl.map(str::to_string);
            let parsed = component.parsed_purl();
            assert_eq!(
                parsed
                    .as_ref()
                    .map(|p| (p.ty(), p.namespace(), p.name(), p.version())),
                coordinates
            );
            assert_eq!(parsed.map(|p| p.to_string()).as_deref(), canonical);
        }
    }

    #[test]
    fn test_canonical_algorithm_name() {
        // SHA family without hyphens (SPDX style)
        assert_eq!(canonical_algorithm_name("SHA256"), "SHA-256");
        assert_eq!(canonical_algorithm_name("SHA1"), "SHA-1");
        assert_eq!(canonical_algorithm_name("SHA384"), "SHA-384");
        assert_eq!(canonical_algorithm_name("SHA512"), "SHA-512");
        assert_eq!(canonical_algorithm_name("SHA224"), "SHA-224");

        // SHA family with hyphens (CycloneDX style)
        assert_eq!(canonical_algorithm_name("SHA-256"), "SHA-256");
        assert_eq!(canonical_algorithm_name("SHA-1"), "SHA-1");
        assert_eq!(canonical_algorithm_name("SHA-384"), "SHA-384");

        // case-insensitive
        assert_eq!(canonical_algorithm_name("sha256"), "SHA-256");
        assert_eq!(canonical_algorithm_name("sha-256"), "SHA-256");

        // SHA-3
        assert_eq!(canonical_algorithm_name("SHA3-256"), "SHA3-256");
        assert_eq!(canonical_algorithm_name("SHA3256"), "SHA3-256");

        // MD family
        assert_eq!(canonical_algorithm_name("MD5"), "MD5");
        assert_eq!(canonical_algorithm_name("md5"), "MD5");

        // BLAKE
        assert_eq!(canonical_algorithm_name("BLAKE2b-256"), "BLAKE2b-256");
        assert_eq!(canonical_algorithm_name("BLAKE2B256"), "BLAKE2b-256");
        assert_eq!(canonical_algorithm_name("BLAKE3"), "BLAKE3");

        // ADLER
        assert_eq!(canonical_algorithm_name("ADLER32"), "ADLER-32");
        assert_eq!(canonical_algorithm_name("ADLER-32"), "ADLER-32");

        // unknown algorithm passes through
        assert_eq!(canonical_algorithm_name("TIGER"), "TIGER");
    }

    #[test]
    fn test_hash_algorithm_strength_ordering() {
        // ordering: MD5 < SHA-1 < SHA-224 < SHA-256 < SHA-384 < SHA-512
        let md5 = hash_algorithm_strength("MD5").unwrap();
        let sha1 = hash_algorithm_strength("SHA-1").unwrap();
        let sha224 = hash_algorithm_strength("SHA-224").unwrap();
        let sha256 = hash_algorithm_strength("SHA-256").unwrap();
        let sha384 = hash_algorithm_strength("SHA-384").unwrap();
        let sha512 = hash_algorithm_strength("SHA-512").unwrap();

        assert!(md5 < sha1);
        assert!(sha1 < sha224);
        assert!(sha224 < sha256);
        assert!(sha256 < sha384);
        assert!(sha384 < sha512);
    }

    #[test]
    fn test_hash_algorithm_strength_variants() {
        // case and hyphenation variants resolve to same strength
        assert_eq!(
            hash_algorithm_strength("sha256"),
            hash_algorithm_strength("SHA-256")
        );
        assert_eq!(
            hash_algorithm_strength("sha-1"),
            hash_algorithm_strength("SHA1")
        );

        // SHA-3 at same tier as SHA-2 equivalent
        assert_eq!(
            hash_algorithm_strength("SHA3-256"),
            hash_algorithm_strength("SHA-256")
        );
        assert_eq!(
            hash_algorithm_strength("SHA3-512"),
            hash_algorithm_strength("SHA-512")
        );

        // BLAKE at same tier as SHA-2 equivalent
        assert_eq!(
            hash_algorithm_strength("BLAKE2b-256"),
            hash_algorithm_strength("SHA-256")
        );
        assert_eq!(
            hash_algorithm_strength("BLAKE3"),
            hash_algorithm_strength("SHA-256")
        );

        // unknown returns None
        assert_eq!(hash_algorithm_strength("TIGER"), None);
        assert_eq!(hash_algorithm_strength("UNKNOWN"), None);
    }

    #[test]
    fn test_hash_algorithm_strength_adler() {
        let adler = hash_algorithm_strength("ADLER-32").unwrap();
        let md5 = hash_algorithm_strength("MD5").unwrap();
        assert!(adler < md5);
    }

    #[test]
    fn test_is_hash_algorithm_downgrade() {
        fn hashes(algs: &[&str]) -> BTreeMap<String, String> {
            algs.iter()
                .map(|a| (a.to_string(), "abc".to_string()))
                .collect()
        }
        for (old, new, expected) in [
            (&["sha-256"][..], &["md5"][..], true),
            (&["sha-1"], &["sha-256"], false),
            (&["sha-256"], &["sha-256"], false),
            (&[], &["md5"], false),
            (&["sha-256"], &[], false),
            // the strongest algorithm was dropped
            (&["sha-256", "md5"], &["md5"], true),
            // the strongest algorithm was kept
            (&["sha-256", "md5"], &["sha-256", "sha-1"], false),
            // only unknown algorithms: no ordering
            (&["TIGER"], &["WHIRLPOOL"], false),
        ] {
            assert_eq!(
                is_hash_algorithm_downgrade(&hashes(old), &hashes(new)),
                expected,
                "{old:?} -> {new:?}"
            );
        }
    }

    #[test]
    fn test_detect_cycles_none() {
        let mut sbom = Sbom::default();
        let c1 = Component::new("a".into(), Some("1".into()));
        let c2 = Component::new("b".into(), Some("1".into()));
        let c3 = Component::new("c".into(), Some("1".into()));

        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        let id3 = c3.id.clone();

        sbom.components.insert(id1.clone(), c1);
        sbom.components.insert(id2.clone(), c2);
        sbom.components.insert(id3.clone(), c3);

        // a -> b -> c (no cycle)
        sbom.dependencies
            .entry(id1.clone())
            .or_default()
            .insert(id2.clone(), DependencyKind::Runtime);
        sbom.dependencies
            .entry(id2.clone())
            .or_default()
            .insert(id3.clone(), DependencyKind::Runtime);

        assert!(sbom.detect_cycles().is_empty());
    }

    #[test]
    fn test_detect_cycles_simple() {
        let mut sbom = Sbom::default();
        let c1 = Component::new("a".into(), Some("1".into()));
        let c2 = Component::new("b".into(), Some("1".into()));

        let id1 = c1.id.clone();
        let id2 = c2.id.clone();

        sbom.components.insert(id1.clone(), c1);
        sbom.components.insert(id2.clone(), c2);

        // a -> b -> a (cycle)
        sbom.dependencies
            .entry(id1.clone())
            .or_default()
            .insert(id2.clone(), DependencyKind::Runtime);
        sbom.dependencies
            .entry(id2.clone())
            .or_default()
            .insert(id1.clone(), DependencyKind::Runtime);

        let cycles = sbom.detect_cycles();
        assert_eq!(cycles.len(), 1);
        // cycle should start and end with the same node
        assert_eq!(cycles[0].first(), cycles[0].last());
    }

    #[test]
    fn test_detect_cycles_self_loop() {
        let mut sbom = Sbom::default();
        let c1 = Component::new("a".into(), Some("1".into()));
        let id1 = c1.id.clone();
        sbom.components.insert(id1.clone(), c1);

        // a -> a (self-loop)
        sbom.dependencies
            .entry(id1.clone())
            .or_default()
            .insert(id1.clone(), DependencyKind::Runtime);

        let cycles = sbom.detect_cycles();
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].len(), 2); // [a, a]
    }

    #[test]
    fn test_detect_cycles_empty_graph() {
        let sbom = Sbom::default();
        assert!(sbom.detect_cycles().is_empty());
    }

    #[test]
    fn test_insert_component_keeps_replaced_source_ids() {
        let entry = |name: &str, source_ids: &[&str]| {
            let mut c = Component::new("dup".into(), Some("1".into()));
            c.description = Some(name.into());
            c.source_ids = source_ids.iter().map(|s| s.to_string()).collect();
            c
        };
        let mut sbom = Sbom::default();
        assert!(sbom
            .insert_component(entry("first", &["ref-c", "ref-a"]))
            .is_none());
        let replaced = sbom
            .insert_component(entry("second", &["ref-b", "ref-a"]))
            .unwrap();
        assert_eq!(replaced.description.as_deref(), Some("first"));
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].description.as_deref(), Some("second"));
        assert_eq!(
            sbom.components[0].source_ids,
            vec!["ref-a", "ref-b", "ref-c"]
        );
    }

    #[test]
    fn test_insert_dependency_kind_does_not_depend_on_order() {
        let parent = Component::new("parent".into(), None).id;
        let child = Component::new("child".into(), None).id;
        for kinds in [
            [DependencyKind::Optional, DependencyKind::Runtime],
            [DependencyKind::Runtime, DependencyKind::Optional],
        ] {
            let mut sbom = Sbom::default();
            for kind in kinds {
                sbom.insert_dependency(parent.clone(), child.clone(), kind);
            }
            assert_eq!(
                sbom.dependencies[&parent],
                BTreeMap::from([(child.clone(), DependencyKind::Runtime)])
            );
        }

        let mut sbom = Sbom::default();
        sbom.insert_dependency(parent.clone(), child.clone(), DependencyKind::Test);
        sbom.insert_dependency(parent.clone(), child.clone(), DependencyKind::Dev);
        assert_eq!(sbom.dependencies[&parent][&child], DependencyKind::Dev);
    }

    #[test]
    fn test_detect_cycles_three_node() {
        let mut sbom = Sbom::default();
        let c1 = Component::new("a".into(), Some("1".into()));
        let c2 = Component::new("b".into(), Some("1".into()));
        let c3 = Component::new("c".into(), Some("1".into()));

        let id1 = c1.id.clone();
        let id2 = c2.id.clone();
        let id3 = c3.id.clone();

        sbom.components.insert(id1.clone(), c1);
        sbom.components.insert(id2.clone(), c2);
        sbom.components.insert(id3.clone(), c3);

        // a -> b -> c -> a (three-node cycle)
        sbom.dependencies
            .entry(id1.clone())
            .or_default()
            .insert(id2.clone(), DependencyKind::Runtime);
        sbom.dependencies
            .entry(id2.clone())
            .or_default()
            .insert(id3.clone(), DependencyKind::Runtime);
        sbom.dependencies
            .entry(id3.clone())
            .or_default()
            .insert(id1.clone(), DependencyKind::Runtime);

        let cycles = sbom.detect_cycles();
        assert_eq!(cycles.len(), 1);
        assert_eq!(cycles[0].first(), cycles[0].last());
        assert_eq!(cycles[0].len(), 4); // [a, b, c, a]
    }

    #[test]
    fn test_changed_checksums_same_algorithm_different_value() {
        let old: BTreeMap<String, String> = [("sha-256".into(), "abc".into())].into();
        let new: BTreeMap<String, String> = [("sha-256".into(), "def".into())].into();
        assert_eq!(
            changed_checksums(&old, &new),
            vec![("SHA-256".to_string(), "abc".to_string(), "def".to_string())]
        );
    }

    #[test]
    fn test_changed_checksums_identical_values() {
        let old: BTreeMap<String, String> = [("sha-256".into(), "abc".into())].into();
        assert!(changed_checksums(&old, &old).is_empty());
    }

    #[test]
    fn test_changed_checksums_case_only_difference() {
        let old: BTreeMap<String, String> = [("sha-256".into(), "ABCDEF".into())].into();
        let new: BTreeMap<String, String> = [("sha-256".into(), "abcdef".into())].into();
        assert!(changed_checksums(&old, &new).is_empty());
    }

    #[test]
    fn test_changed_checksums_ignores_surrounding_whitespace() {
        let old: BTreeMap<String, String> = [("sha-256".into(), "abc".into())].into();
        let new: BTreeMap<String, String> = [("sha-256".into(), "  abc\n".into())].into();
        assert!(changed_checksums(&old, &new).is_empty());
    }

    #[test]
    fn test_changed_checksums_disjoint_algorithms() {
        let old: BTreeMap<String, String> = [("sha-1".into(), "abc".into())].into();
        let new: BTreeMap<String, String> = [("sha-256".into(), "def".into())].into();
        assert!(changed_checksums(&old, &new).is_empty());
    }

    #[test]
    fn test_changed_checksums_only_compares_shared_algorithms() {
        let old: BTreeMap<String, String> = [
            ("sha-1".into(), "aaa".into()),
            ("sha-256".into(), "bbb".into()),
        ]
        .into();
        let new: BTreeMap<String, String> = [
            ("sha-256".into(), "ccc".into()),
            ("sha-512".into(), "ddd".into()),
        ]
        .into();
        assert_eq!(
            changed_checksums(&old, &new),
            vec![("SHA-256".to_string(), "bbb".to_string(), "ccc".to_string())]
        );
    }

    #[test]
    fn test_changed_checksums_pairs_across_algorithm_spellings() {
        let old: BTreeMap<String, String> = [("SHA256".into(), "abc".into())].into();
        let new: BTreeMap<String, String> = [("sha-256".into(), "def".into())].into();
        assert_eq!(
            changed_checksums(&old, &new),
            vec![("SHA-256".to_string(), "abc".to_string(), "def".to_string())]
        );
    }

    #[test]
    fn test_changed_checksums_unknown_algorithm_pairs_by_name() {
        let old: BTreeMap<String, String> = [("tiger".into(), "abc".into())].into();
        let new: BTreeMap<String, String> = [("tiger".into(), "def".into())].into();
        assert_eq!(
            changed_checksums(&old, &new),
            vec![("tiger".to_string(), "abc".to_string(), "def".to_string())]
        );
    }

    #[test]
    fn test_changed_checksums_empty_sides() {
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let some: BTreeMap<String, String> = [("sha-256".into(), "abc".into())].into();
        assert!(changed_checksums(&empty, &some).is_empty());
        assert!(changed_checksums(&some, &empty).is_empty());
    }

    #[test]
    fn test_changed_checksums_reports_every_mismatching_algorithm() {
        let old: BTreeMap<String, String> = [
            ("sha-256".into(), "aaa".into()),
            ("sha-512".into(), "bbb".into()),
        ]
        .into();
        let new: BTreeMap<String, String> = [
            ("sha-256".into(), "ccc".into()),
            ("sha-512".into(), "ddd".into()),
        ]
        .into();
        assert_eq!(
            changed_checksums(&old, &new),
            vec![
                ("SHA-256".to_string(), "aaa".to_string(), "ccc".to_string()),
                ("SHA-512".to_string(), "bbb".to_string(), "ddd".to_string()),
            ]
        );
    }

    #[test]
    fn test_is_copyleft_license() {
        // GPL family and its relatives are copyleft
        assert!(is_copyleft_license("GPL-3.0-only"));
        assert!(is_copyleft_license("AGPL-3.0-only"));
        assert!(is_copyleft_license("LGPL-3.0-only"));
        assert!(is_copyleft_license("gpl-3.0-only"));
        assert!(is_copyleft_license("mpl-2.0+"));
        // permissive licenses are not
        assert!(!is_copyleft_license("MIT"));
        assert!(!is_copyleft_license("Apache-2.0"));
        assert!(!is_copyleft_license("BSD-3-Clause"));
        // LicenseRef and unrecognized ids are conservatively not copyleft
        assert!(!is_copyleft_license("LicenseRef-proprietary"));
        assert!(!is_copyleft_license("NOT-A-LICENSE"));
    }

    #[test]
    fn test_copyleft_obligations_added_alongside_existing() {
        // a second, newly added copyleft id counts even when old already had one
        let old: BTreeSet<String> = ["GPL-3.0-only".into()].into();
        let new: BTreeSet<String> = ["GPL-3.0-only".into(), "AGPL-3.0-only".into()].into();
        assert_eq!(
            copyleft_obligations_added(Licensing::from_ids(&old), Licensing::from_ids(&new)),
            BTreeSet::from(["AGPL-3.0-only".to_string()])
        );
    }
}
