#![doc = include_str!("../readme.md")]

use cyclonedx_bom::external_models::spdx::SpdxExpression;
use cyclonedx_bom::models::bom::SpecVersion;
use cyclonedx_bom::models::license::{LicenseAcknowledgement, LicenseChoice, LicenseIdentifier};
use sbom_model::{
    canonical_algorithm_name, canonical_license_case, is_spdx_expression, parse_license_expression,
    Component, ComponentId, DependencyKind, Licensing, Sbom,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use thiserror::Error;

/// errors that can occur when parsing CycloneDX documents.
#[derive(Error, Debug)]
pub enum Error {
    /// the JSON structure doesn't match the CycloneDX schema.
    #[error("CycloneDX JSON parse error: {0}")]
    Parse(#[from] cyclonedx_bom::errors::JsonReadError),
    /// the XML structure doesn't match the CycloneDX schema.
    #[error("CycloneDX XML parse error: {0}")]
    XmlParseAllVersions(String),
    /// the CycloneDX document version is not supported.
    #[error("unsupported CycloneDX specVersion '{version}': only 1.3–1.7 is supported")]
    UnsupportedVersion {
        /// the version string found in the document.
        version: String,
    },
    /// an I/O error occurred while reading the input.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// internal normalization failed.
    #[error("Normalization error: {0}")]
    Normalization(String),
}

/// the CycloneDX XML namespace, without its trailing spec version.
const XML_NS_PREFIX: &str = "http://cyclonedx.org/schema/bom/";

/// JSON members whose values are components.
const COMPONENT_MEMBERS: &[&str] = &[
    "component",
    "components",
    "ancestors",
    "descendants",
    "variants",
];

/// maximum nesting depth for recursive sub-component collection.
///
/// real-world SBOMs rarely nest more than a handful of levels. A limit
/// prevents stack overflow from adversarial or malformed input. Kept
/// below serde_json's own recursion limit so we produce a clear warning
/// instead of a cryptic parse error.
const MAX_COMPONENT_DEPTH: usize = 32;

/// how deep the elements of an XML document may nest.
///
/// `cyclonedx-bom` recurses once per level, so a deeper document could overflow
/// the stack. serde_json holds JSON documents to the same depth.
const MAX_XML_DEPTH: usize = 128;

/// parser for CycloneDX documents.
///
/// converts CycloneDX 1.3-1.7 JSON and XML into the format-agnostic [`Sbom`] type.
pub struct CycloneDxReader;

impl CycloneDxReader {
    /// parses a CycloneDX JSON document from a reader.
    ///
    /// # Example
    ///
    /// ```
    /// use sbom_model_cyclonedx::CycloneDxReader;
    ///
    /// let json = r#"{
    ///     "bomFormat": "CycloneDX",
    ///     "specVersion": "1.4",
    ///     "version": 1,
    ///     "components": []
    /// }"#;
    ///
    /// let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
    /// ```
    pub fn read_json<R: Read>(mut reader: R) -> Result<Sbom, Error> {
        // buffer the input so the specVersion can be checked before full parsing.
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;

        // strip a leading UTF-8 BOM; the JSON parser does not skip it.
        let buf = buf.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&buf);

        let mut value: serde_json::Value =
            serde_json::from_slice(buf).map_err(cyclonedx_bom::errors::JsonReadError::from)?;

        // absent, or not a string — let the parser produce the error.
        if let Some(version) = value.get("specVersion").and_then(|v| v.as_str()) {
            Self::spec_version(version)?;
        }
        if let Some(bom) = value.as_object_mut() {
            bom.entry("version").or_insert(1.into());
            // not in this model, and `cyclonedx-bom` refuses some valid ones.
            bom.remove("declarations");
            bom.remove("definitions");
        }
        Self::normalize(&mut value, false);
        Self::bom_to_sbom(cyclonedx_bom::prelude::Bom::parse_json_value(value)?)
    }

    /// parses a CycloneDX XML document from a byte slice.
    ///
    /// the spec version is read from the root element's namespace.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use sbom_model_cyclonedx::CycloneDxReader;
    ///
    /// let xml = std::fs::read("sbom.xml").unwrap();
    /// let sbom = CycloneDxReader::read_xml(&xml).unwrap();
    /// ```
    pub fn read_xml(data: &[u8]) -> Result<Sbom, Error> {
        let version = match Self::xml_root_namespace(data)
            .as_deref()
            .and_then(|namespace| namespace.strip_prefix(XML_NS_PREFIX))
        {
            Some(version) => Self::spec_version(version)?,
            // not a CycloneDX namespace — let the parser produce the error.
            None => SpecVersion::V1_7,
        };
        Self::check_xml_depth(data)?;
        let bom = cyclonedx_bom::prelude::Bom::parse_from_xml_with_version(data, version)
            .map_err(|e| Error::XmlParseAllVersions(e.to_string()))?;
        Self::bom_to_sbom(bom)
    }

    /// the spec version a document declares, if this crate reads it.
    fn spec_version(version: &str) -> Result<SpecVersion, Error> {
        version.parse().map_err(|_| Error::UnsupportedVersion {
            version: version.to_string(),
        })
    }

    /// fills the schema defaults `cyclonedx-bom` requires a value for, and removes
    /// component `data`, `evidence` and `modelCard`, which it models more narrowly.
    fn normalize(value: &mut serde_json::Value, component: bool) {
        match value {
            serde_json::Value::Object(members) => {
                if component {
                    members.remove("data");
                    members.remove("evidence");
                    members.remove("modelCard");
                }
                for (key, member) in members.iter_mut() {
                    if let serde_json::Value::Array(entries) = member {
                        let entries = entries
                            .iter_mut()
                            .filter_map(serde_json::Value::as_object_mut);
                        match key.as_str() {
                            "properties" | "environmentVars" => entries.for_each(|property| {
                                property.entry("name").or_insert("".into());
                                property.entry("value").or_insert("".into());
                            }),
                            "versions" => entries
                                .filter(|v| v.contains_key("range") || v.contains_key("version"))
                                .for_each(|v| {
                                    v.entry("status").or_insert("affected".into());
                                }),
                            _ => {}
                        }
                    }
                    Self::normalize(member, COMPONENT_MEMBERS.contains(&key.as_str()));
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    Self::normalize(item, component);
                }
            }
            _ => {}
        }
    }

    /// refuses a document whose elements nest deeper than [`MAX_XML_DEPTH`].
    fn check_xml_depth(data: &[u8]) -> Result<(), Error> {
        let mut depth = 0;
        for event in xml::EventReader::new(data) {
            match event {
                Ok(xml::reader::XmlEvent::StartElement { .. }) => depth += 1,
                Ok(xml::reader::XmlEvent::EndElement { .. }) => depth -= 1,
                // not well-formed from here on — let the parser produce the error.
                Err(_) => break,
                Ok(_) => {}
            }
            if depth > MAX_XML_DEPTH {
                return Err(Error::XmlParseAllVersions(format!(
                    "elements are nested more than {MAX_XML_DEPTH} deep"
                )));
            }
        }
        Ok(())
    }

    /// the namespace of the document's root element.
    ///
    /// the default declaration wins; a prefixed root is consulted only when
    /// that leaves no CycloneDX namespace.
    fn xml_root_namespace(data: &[u8]) -> Option<String> {
        let is_cyclonedx = |ns: &String| ns.starts_with(XML_NS_PREFIX);
        for event in xml::EventReader::new(data) {
            match event {
                Ok(xml::reader::XmlEvent::StartElement {
                    name, namespace, ..
                }) => {
                    let default = namespace
                        .get(xml::namespace::NS_NO_PREFIX)
                        .map(str::to_owned);
                    return match default {
                        Some(ns) if is_cyclonedx(&ns) => Some(ns),
                        default => name.namespace.filter(is_cyclonedx).or(default),
                    };
                }
                Err(_) => return None,
                _ => {}
            }
        }
        None
    }

    /// maps a CycloneDX component scope to a [`DependencyKind`].
    ///
    /// - `Required` (or absent) → `Runtime`
    /// - `Optional` → `Optional`
    /// - `Excluded` / unknown → `Runtime`
    fn scope_to_dep_kind(
        scope: Option<&cyclonedx_bom::models::component::Scope>,
    ) -> DependencyKind {
        use cyclonedx_bom::models::component::Scope;
        match scope {
            Some(Scope::Optional) => DependencyKind::Optional,
            _ => DependencyKind::Runtime,
        }
    }

    fn bom_to_sbom(bom: cyclonedx_bom::prelude::Bom) -> Result<Sbom, Error> {
        let mut sbom = Sbom::default();

        // collect bom-ref → DependencyKind derived from each component's scope.
        let mut scope_map = BTreeMap::new();

        if let Some(meta) = bom.metadata {
            if let Some(timestamp) = meta.timestamp {
                sbom.metadata.timestamp = Some(
                    sbom_model::normalize_timestamp(timestamp.as_ref())
                        .unwrap_or_else(|| timestamp.to_string()),
                );
            }
            if let Some(tools) = meta.tools {
                match tools {
                    cyclonedx_bom::models::tool::Tools::List(list) => {
                        for tool in list {
                            let mut s = String::new();
                            if let Some(v) = &tool.vendor {
                                s.push_str(v.as_ref());
                                s.push(' ');
                            }
                            if let Some(n) = &tool.name {
                                s.push_str(n.as_ref());
                            }
                            if let Some(v) = &tool.version {
                                s.push(' ');
                                s.push_str(v.as_ref());
                            }
                            sbom.metadata.tools.push(s.trim().to_string());
                        }
                    }
                    cyclonedx_bom::models::tool::Tools::Object { components, .. } => {
                        for component in components.into_iter().flat_map(|c| c.0) {
                            let mut s = component.name.to_string();
                            if let Some(v) = &component.version {
                                s.push(' ');
                                s.push_str(v.as_ref());
                            }
                            sbom.metadata.tools.push(s);
                        }
                    }
                }
            }
            if let Some(authors) = meta.authors {
                for author in authors {
                    let mut s = String::new();
                    if let Some(n) = &author.name {
                        s.push_str(n.as_ref());
                    }
                    if let Some(e) = &author.email {
                        s.push_str(" <");
                        s.push_str(e.as_ref());
                        s.push('>');
                    }
                    sbom.metadata.authors.push(s.trim().to_string());
                }
            }
            // the BOM's primary/root component (its subject: app, image, or container).
            if let Some(root) = meta.component {
                Self::collect_components(std::slice::from_ref(&root), &mut sbom, &mut scope_map, 0);
            }
        }

        if let Some(components) = bom.components {
            Self::collect_components(&components.0, &mut sbom, &mut scope_map, 0);
        }

        // CDX uses bom-refs for the dependency graph; map them to our ComponentIds.
        let mut ref_map = BTreeMap::new();
        for (id, comp) in &sbom.components {
            for src_id in &comp.source_ids {
                ref_map.insert(src_id.clone(), id.clone());
            }
        }

        let mut service_refs = BTreeSet::new();
        let mut services: Vec<_> = bom.services.iter().flat_map(|s| &s.0).collect();
        while let Some(service) = services.pop() {
            service_refs.extend(service.bom_ref.as_deref());
            services.extend(service.services.iter().flat_map(|s| &s.0));
        }

        if let Some(dependencies) = bom.dependencies {
            for dep in dependencies.0 {
                let parent_ref = dep.dependency_ref;
                let parent_id = ref_map.get(&parent_ref);
                if parent_id.is_none() && !service_refs.contains(parent_ref.as_str()) {
                    sbom.warnings.push(format!(
                        "CycloneDX: dependency bom-ref '{}' does not match any component",
                        parent_ref
                    ));
                    continue;
                }
                for child_ref in dep.dependencies {
                    match (parent_id, ref_map.get(&child_ref)) {
                        (Some(parent_id), Some(child_id)) => {
                            // an edge between two entries of one duplicated component
                            if child_id == parent_id && child_ref != parent_ref {
                                continue;
                            }
                            let kind = scope_map
                                .get(&child_ref)
                                .copied()
                                .unwrap_or(DependencyKind::Runtime);
                            sbom.insert_dependency(parent_id.clone(), child_id.clone(), kind);
                        }
                        (_, None) if !service_refs.contains(child_ref.as_str()) => {
                            sbom.warnings.push(format!(
                                "CycloneDX: dependency bom-ref '{}' (child of '{}') does not match any component",
                                child_ref, parent_ref
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(sbom)
    }

    /// the entry, as an expression if its `name` or `id` holds one of several terms.
    fn lift_expression(entry: &LicenseChoice) -> Cow<'_, LicenseChoice> {
        let LicenseChoice::License(l) = entry else {
            return Cow::Borrowed(entry);
        };
        let license = match &l.license_identifier {
            LicenseIdentifier::Name(n) => n.to_string(),
            LicenseIdentifier::SpdxId(id) => id.to_string(),
        };
        let licensing = Licensing {
            expression: Some(&license),
            ids: &BTreeSet::new(),
        };
        // `satisfiable` visits every term, a repeated one included
        let mut terms = 0;
        licensing.satisfiable(|_| {
            terms += 1;
            true
        });
        if terms < 2 {
            return Cow::Borrowed(entry);
        }
        let mut expression = SpdxExpression::new(&license);
        expression.acknowledgement = l.acknowledgement.clone();
        Cow::Owned(LicenseChoice::Expression(expression))
    }

    /// reads the `concluded` entries, or all if none is or they conclude nothing
    /// (`NOASSERTION`, `NONE`). an expression beside other entries is joined to
    /// those that are SPDX with `AND`; free text stays beside it, in `licenses`.
    fn read_licenses(entries: &[LicenseChoice], comp: &mut Component) {
        let entries: Vec<_> = entries.iter().map(Self::lift_expression).collect();
        let is_concluded = |entry: &&LicenseChoice| {
            let (acknowledgement, license) = match entry {
                LicenseChoice::License(l) => match &l.license_identifier {
                    LicenseIdentifier::Name(n) => (&l.acknowledgement, n.to_string()),
                    LicenseIdentifier::SpdxId(id) => (&l.acknowledgement, id.to_string()),
                },
                LicenseChoice::Expression(e) => (&e.acknowledgement, e.to_string()),
            };
            *acknowledgement == Some(LicenseAcknowledgement::Concluded)
                && !matches!(license.as_str(), "NOASSERTION" | "NONE")
        };
        let mut read: Vec<&LicenseChoice> = entries
            .iter()
            .map(Cow::as_ref)
            .filter(is_concluded)
            .collect();
        if read.is_empty() {
            read = entries.iter().map(Cow::as_ref).collect();
        }

        let mut terms = Vec::new();
        for entry in &read {
            match entry {
                LicenseChoice::License(l) => {
                    let license = match &l.license_identifier {
                        LicenseIdentifier::Name(n) => n.to_string(),
                        LicenseIdentifier::SpdxId(id) => canonical_license_case(&id.to_string()),
                    };
                    terms.push(license.clone());
                    comp.licenses.insert(license);
                }
                LicenseChoice::Expression(e) => {
                    terms.push(e.to_string());
                    comp.licenses
                        .extend(parse_license_expression(&e.to_string()));
                }
            }
        }

        comp.license_expression = match read.as_slice() {
            [LicenseChoice::Expression(e)] => Some(e.to_string()),
            read if read.iter().any(|entry| {
                matches!(entry, LicenseChoice::Expression(e) if is_spdx_expression(&e.to_string()))
            }) =>
            {
                terms.retain(|term| is_spdx_expression(term));
                terms.sort_by_cached_key(|term| canonical_license_case(term));
                terms.dedup_by_key(|term| canonical_license_case(term));
                match terms.as_slice() {
                    [term] => Some(term.clone()),
                    terms => Some(format!("({})", terms.join(") AND ("))),
                }
            }
            _ => None,
        };
    }

    fn collect_components(
        cdx_components: &[cyclonedx_bom::models::component::Component],
        sbom: &mut Sbom,
        scope_map: &mut BTreeMap<String, DependencyKind>,
        depth: usize,
    ) {
        if depth >= MAX_COMPONENT_DEPTH {
            let names: Vec<_> = cdx_components
                .iter()
                .take(3)
                .map(|c| c.name.to_string())
                .collect();
            let suffix = if cdx_components.len() > 3 {
                format!(" and {} more", cdx_components.len() - 3)
            } else {
                String::new()
            };
            sbom.warnings.push(format!(
                "CycloneDX: sub-component nesting exceeds {} levels; \
                 dropped {} component(s) at depth {}: [{}]{}",
                MAX_COMPONENT_DEPTH,
                cdx_components.len(),
                depth,
                names.join(", "),
                suffix,
            ));
            return;
        }

        for cdx_comp in cdx_components {
            let name = cdx_comp.name.to_string();
            let version = cdx_comp.version.as_ref().map(|v| v.to_string());

            let supplier = cdx_comp
                .supplier
                .as_ref()
                .and_then(|s| s.name.as_ref().map(|n| n.trim().to_string()))
                .filter(|s| !s.is_empty());

            let purl = cdx_comp.purl.as_ref().map(|p| p.to_string());
            let purl_str = purl.as_deref();

            let ecosystem = purl_str.and_then(sbom_model::ecosystem_from_purl);

            let id =
                ComponentId::from_parts(purl_str, &name, version.as_deref(), supplier.as_deref());

            let mut comp = Component {
                id: id.clone(),
                name,
                version,
                ecosystem,
                supplier,
                description: cdx_comp.description.as_ref().map(|d| d.to_string()),
                purl,
                licenses: BTreeSet::new(),
                license_expression: None,
                hashes: BTreeMap::new(),
                source_ids: Vec::new(),
            };

            if let Some(bom_ref) = &cdx_comp.bom_ref {
                comp.source_ids.push(bom_ref.to_string());
                scope_map.insert(
                    bom_ref.to_string(),
                    Self::scope_to_dep_kind(cdx_comp.scope.as_ref()),
                );
            }

            if let Some(licenses) = &cdx_comp.licenses {
                Self::read_licenses(&licenses.0, &mut comp);
            }

            if let Some(hashes) = &cdx_comp.hashes {
                for h in &hashes.0 {
                    comp.hashes.insert(
                        canonical_algorithm_name(&h.alg.to_string()),
                        h.content.0.clone(),
                    );
                }
            }

            // one warning per document
            const RANGES: &str = "version ranges are not compared";
            if cdx_comp.version_range.is_some()
                && !sbom.warnings.iter().any(|w| w.ends_with(RANGES))
            {
                sbom.warnings.push(format!(
                    "CycloneDX: component '{}' has a versionRange instead of a version; {RANGES}",
                    comp.name,
                ));
            }

            if let Some(existing) = sbom.components.get(&id) {
                sbom.warnings.push(format!(
                    "CycloneDX: duplicate component id '{}' (name '{}'); \
                     earlier entry '{}' will be overwritten, but its dependencies are kept",
                    id, comp.name, existing.name,
                ));
            }
            sbom.insert_component(comp);

            if let Some(sub) = &cdx_comp.components {
                Self::collect_components(&sub.0, sbom, scope_map, depth + 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xml_nesting_is_bounded() {
        for version in ["1.5", "1.6", "1.7"] {
            let nested = |depth: usize| {
                let (open, close) = ("<a>".repeat(depth - 1), "</a>".repeat(depth - 1));
                format!(r#"<bom xmlns="{XML_NS_PREFIX}{version}">{open}{close}</bom>"#)
            };
            for depth in [MAX_XML_DEPTH + 1, 200_000] {
                let err = CycloneDxReader::read_xml(nested(depth).as_bytes()).unwrap_err();
                assert!(err.to_string().contains("nested more than"), "got {err}");
            }
            // within the bound, the parser decides
            if let Err(err) = CycloneDxReader::read_xml(nested(MAX_XML_DEPTH).as_bytes()) {
                assert!(!err.to_string().contains("nested more than"), "got {err}");
            }
        }
    }

    #[test]
    fn test_tools_list_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "tools": [
                    {"vendor": "CycloneDX", "name": "cargo-cyclonedx", "version": "0.5.0"},
                    {"name": "syft"}
                ]
            },
            "components": []
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(
            sbom.metadata.tools,
            vec!["CycloneDX cargo-cyclonedx 0.5.0", "syft"]
        );
    }

    #[test]
    fn test_tools_object_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "tools": {
                    "components": [
                        {"type": "application", "name": "cargo-cyclonedx", "version": "0.5.0"},
                        {"type": "application", "name": "syft"}
                    ],
                    "services": []
                }
            },
            "components": []
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.metadata.tools, vec!["cargo-cyclonedx 0.5.0", "syft"]);
    }

    #[test]
    fn test_timestamp_read_as_rfc3339_utc() {
        for (written, timestamp) in [
            ("2026-10-23T13:40:35+00:00", "2026-10-23T13:40:35Z"),
            ("2026-10-23T15:40:35+02:00", "2026-10-23T13:40:35Z"),
            ("2026-10-23T13:40:35.5Z", "2026-10-23T13:40:35.500Z"),
            ("yesterday", "yesterday"),
        ] {
            let json = format!(
                r#"{{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "metadata": {{"timestamp": "{written}"}},
                "components": []
            }}"#
            );
            let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
            assert_eq!(
                sbom.metadata.timestamp.as_deref(),
                Some(timestamp),
                "{written}"
            );
        }
    }

    #[test]
    fn test_read_minimal_json() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "pkg-a");
    }

    #[test]
    fn test_read_complex_json() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "timestamp": "2023-01-01T00:00:00Z",
                "authors": [{"name": "alice", "email": "alice@example.com"}]
            },
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "bom-ref": "ref-a",
                    "hashes": [{"alg": "SHA-256", "content": "abc"}],
                    "licenses": [{"license": {"id": "MIT"}}]
                },
                {
                    "type": "library",
                    "name": "pkg-b",
                    "version": "2.0.0",
                    "bom-ref": "ref-b"
                }
            ],
            "dependencies": [
                {
                    "ref": "ref-a",
                    "dependsOn": ["ref-b"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 2);
        let a = &sbom.components[0];
        let b = &sbom.components[1];
        assert_eq!((a.name.as_str(), b.name.as_str()), ("pkg-a", "pkg-b"));
        assert_eq!(
            a.hashes,
            BTreeMap::from([("SHA-256".to_string(), "abc".to_string())])
        );
        assert_eq!(a.licenses, BTreeSet::from(["MIT".to_string()]));
        assert_eq!(
            sbom.dependencies,
            BTreeMap::from([(
                a.id.clone(),
                BTreeMap::from([(b.id.clone(), DependencyKind::Runtime)])
            )])
        );
    }

    #[test]
    fn test_read_xml_v1_4() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <components>
    <component type="library">
      <name>pkg-a</name>
      <version>1.0.0</version>
    </component>
  </components>
</bom>"#;
        let sbom = CycloneDxReader::read_xml(xml.as_slice()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "pkg-a");
    }

    #[test]
    fn test_read_xml_invalid() {
        // a root with no cyclonedx namespace is a parse error, not an unsupported version
        let err = CycloneDxReader::read_xml(b"<not-a-bom/>".as_slice()).unwrap_err();
        assert!(matches!(err, Error::XmlParseAllVersions(_)), "{err}");
    }

    #[test]
    fn test_supplier_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "supplier": {"name": "Acme Corp"}
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components[0].supplier, Some("Acme Corp".to_string()));
    }

    #[test]
    fn test_supplier_without_name_is_none() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "supplier": {"url": ["https://example.com"]}
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components[0].supplier, None);
    }

    #[test]
    fn test_supplier_with_empty_name_is_none() {
        for (name, expected) in [("", None), (" ", None), (" Acme Corp ", Some("Acme Corp"))] {
            let json = serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.4",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": "pkg-a",
                        "version": "1.0.0",
                        "supplier": {"name": name}
                    }
                ]
            });
            let sbom = CycloneDxReader::read_json(json.to_string().as_bytes()).unwrap();
            assert_eq!(sbom.components[0].supplier.as_deref(), expected, "{name:?}");
        }
    }

    #[test]
    fn test_license_name_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "licenses": [{"license": {"name": "Custom License"}}]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert!(sbom.components[0].licenses.contains("Custom License"));
    }

    #[test]
    fn test_license_expression_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "licenses": [{"expression": "MIT OR Apache-2.0"}]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert!(sbom.components[0].licenses.contains("MIT"));
        assert!(sbom.components[0].licenses.contains("Apache-2.0"));
    }

    #[test]
    fn test_dependencies_with_unknown_ref_warned() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "bom-ref": "ref-a"
                }
            ],
            "dependencies": [
                {
                    "ref": "ref-a",
                    "dependsOn": ["ref-unknown"]
                },
                {
                    "ref": "ref-also-unknown",
                    "dependsOn": ["ref-a"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert!(sbom.dependencies.is_empty());
        assert_eq!(sbom.warnings.len(), 2);
        assert!(sbom.warnings[0].contains("ref-unknown"));
        assert!(sbom.warnings[1].contains("ref-also-unknown"));
    }

    #[test]
    fn test_optional_scope_sets_dependency_kind() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "application",
                    "name": "my-app",
                    "version": "1.0.0",
                    "bom-ref": "ref-app"
                },
                {
                    "type": "library",
                    "name": "required-lib",
                    "version": "1.0.0",
                    "bom-ref": "ref-req",
                    "scope": "required"
                },
                {
                    "type": "library",
                    "name": "optional-lib",
                    "version": "2.0.0",
                    "bom-ref": "ref-opt",
                    "scope": "optional"
                },
                {
                    "type": "library",
                    "name": "no-scope-lib",
                    "version": "3.0.0",
                    "bom-ref": "ref-none"
                }
            ],
            "dependencies": [
                {
                    "ref": "ref-app",
                    "dependsOn": ["ref-req", "ref-opt", "ref-none"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();

        let app_id = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .unwrap()
            .id
            .clone();
        let req_id = sbom
            .components
            .values()
            .find(|c| c.name == "required-lib")
            .unwrap()
            .id
            .clone();
        let opt_id = sbom
            .components
            .values()
            .find(|c| c.name == "optional-lib")
            .unwrap()
            .id
            .clone();
        let none_id = sbom
            .components
            .values()
            .find(|c| c.name == "no-scope-lib")
            .unwrap()
            .id
            .clone();

        let deps = &sbom.dependencies[&app_id];
        assert_eq!(deps[&req_id], DependencyKind::Runtime);
        assert_eq!(deps[&opt_id], DependencyKind::Optional);
        assert_eq!(deps[&none_id], DependencyKind::Runtime);
    }

    #[test]
    fn test_excluded_scope_defaults_to_runtime() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "application",
                    "name": "app",
                    "version": "1.0.0",
                    "bom-ref": "ref-app"
                },
                {
                    "type": "library",
                    "name": "excluded-lib",
                    "version": "1.0.0",
                    "bom-ref": "ref-excl",
                    "scope": "excluded"
                }
            ],
            "dependencies": [
                {
                    "ref": "ref-app",
                    "dependsOn": ["ref-excl"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();

        let app_id = sbom
            .components
            .values()
            .find(|c| c.name == "app")
            .unwrap()
            .id
            .clone();
        let excl_id = sbom
            .components
            .values()
            .find(|c| c.name == "excluded-lib")
            .unwrap()
            .id
            .clone();

        // excluded maps to Runtime, see `scope_to_dep_kind`
        assert_eq!(
            sbom.dependencies[&app_id][&excl_id],
            DependencyKind::Runtime
        );
    }

    #[test]
    fn test_ecosystem_extracted_from_purl() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21"
                },
                {
                    "type": "library",
                    "name": "serde",
                    "version": "1.0.0",
                    "purl": "pkg:cargo/serde@1.0.0"
                },
                {
                    "type": "library",
                    "name": "no-purl-pkg",
                    "version": "1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();

        let lodash = sbom
            .components
            .values()
            .find(|c| c.name == "lodash")
            .unwrap();
        assert_eq!(lodash.ecosystem, Some("npm".to_string()));

        let serde = sbom
            .components
            .values()
            .find(|c| c.name == "serde")
            .unwrap();
        assert_eq!(serde.ecosystem, Some("cargo".to_string()));

        let no_purl = sbom
            .components
            .values()
            .find(|c| c.name == "no-purl-pkg")
            .unwrap();
        assert_eq!(no_purl.ecosystem, None);
    }

    #[test]
    fn test_nested_subcomponents_parsed() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "container",
                    "name": "my-image",
                    "version": "1.0.0",
                    "bom-ref": "ref-image",
                    "components": [
                        {
                            "type": "library",
                            "name": "libc",
                            "version": "0.2.0",
                            "bom-ref": "ref-libc",
                            "purl": "pkg:cargo/libc@0.2.0"
                        },
                        {
                            "type": "library",
                            "name": "openssl",
                            "version": "1.1.1",
                            "bom-ref": "ref-openssl"
                        }
                    ]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        // parent + 2 children = 3 components
        assert_eq!(sbom.components.len(), 3);
        assert!(sbom.components.values().any(|c| c.name == "my-image"));
        assert!(sbom.components.values().any(|c| c.name == "libc"));
        assert!(sbom.components.values().any(|c| c.name == "openssl"));
    }

    #[test]
    fn test_deeply_nested_subcomponents() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "container",
                    "name": "root",
                    "version": "1.0.0",
                    "components": [
                        {
                            "type": "application",
                            "name": "mid",
                            "version": "2.0.0",
                            "components": [
                                {
                                    "type": "library",
                                    "name": "leaf",
                                    "version": "3.0.0",
                                    "purl": "pkg:npm/leaf@3.0.0",
                                    "licenses": [{"license": {"id": "MIT"}}]
                                }
                            ]
                        }
                    ]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 3);

        let leaf = sbom.components.values().find(|c| c.name == "leaf").unwrap();
        assert_eq!(leaf.ecosystem, Some("npm".to_string()));
        assert!(leaf.licenses.contains("MIT"));
    }

    #[test]
    fn test_nested_subcomponents_bom_refs_in_dependency_graph() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "container",
                    "name": "image",
                    "version": "1.0.0",
                    "bom-ref": "ref-image",
                    "components": [
                        {
                            "type": "library",
                            "name": "inner-a",
                            "version": "1.0.0",
                            "bom-ref": "ref-inner-a"
                        },
                        {
                            "type": "library",
                            "name": "inner-b",
                            "version": "2.0.0",
                            "bom-ref": "ref-inner-b"
                        }
                    ]
                }
            ],
            "dependencies": [
                {
                    "ref": "ref-image",
                    "dependsOn": ["ref-inner-a"]
                },
                {
                    "ref": "ref-inner-a",
                    "dependsOn": ["ref-inner-b"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 3);

        let image_id = sbom
            .components
            .values()
            .find(|c| c.name == "image")
            .unwrap()
            .id
            .clone();
        let inner_a_id = sbom
            .components
            .values()
            .find(|c| c.name == "inner-a")
            .unwrap()
            .id
            .clone();
        let inner_b_id = sbom
            .components
            .values()
            .find(|c| c.name == "inner-b")
            .unwrap()
            .id
            .clone();

        // image -> inner-a dependency
        assert!(sbom.dependencies[&image_id].contains_key(&inner_a_id));
        // inner-a -> inner-b dependency
        assert!(sbom.dependencies[&inner_a_id].contains_key(&inner_b_id));
    }

    #[test]
    fn test_nested_subcomponents_xml() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <components>
    <component type="container">
      <name>my-image</name>
      <version>1.0.0</version>
      <components>
        <component type="library">
          <name>inner-lib</name>
          <version>0.5.0</version>
        </component>
      </components>
    </component>
  </components>
</bom>"#;
        let sbom = CycloneDxReader::read_xml(xml.as_slice()).unwrap();
        assert_eq!(sbom.components.len(), 2);
        assert!(sbom.components.values().any(|c| c.name == "my-image"));
        assert!(sbom.components.values().any(|c| c.name == "inner-lib"));
    }

    #[test]
    fn test_recursion_depth_limit() {
        // build a CycloneDX JSON with nesting deeper than MAX_COMPONENT_DEPTH.
        // the parser should collect components up to the limit and emit a
        // warning instead of stack-overflowing.
        let depth = super::MAX_COMPONENT_DEPTH + 5;
        let mut json = String::from(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.4","version":1,"components":["#,
        );
        for i in 0..depth {
            if i > 0 {
                // open nested components array inside the previous component
                json.push_str(r#","components":["#);
            }
            json.push_str(&format!(
                r#"{{"type":"library","name":"level-{}","version":"1.0.0""#,
                i
            ));
        }
        // close all the braces: each component + its components array
        for i in (0..depth).rev() {
            json.push('}'); // close component object
            if i > 0 {
                json.push(']'); // close components array
            }
        }
        json.push_str("]}");

        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();

        // should have collected exactly MAX_COMPONENT_DEPTH components
        assert_eq!(sbom.components.len(), super::MAX_COMPONENT_DEPTH);

        // the depth warning names the dropped component, the count and the depth
        let depth_warning = sbom
            .warnings
            .iter()
            .find(|w| w.contains("nesting exceeds"))
            .expect("should have a depth warning");
        assert!(
            depth_warning.contains(&format!("level-{}", super::MAX_COMPONENT_DEPTH)),
            "warning should include dropped component name: {depth_warning}"
        );
        assert!(
            depth_warning.contains("dropped 1 component(s)"),
            "warning should include dropped count: {depth_warning}"
        );
        assert!(
            depth_warning.contains(&format!("at depth {}", super::MAX_COMPONENT_DEPTH)),
            "warning should include depth: {depth_warning}"
        );

        // components at the boundary should be present, those beyond should not
        assert!(sbom.components.values().any(|c| c.name == "level-0"));
        assert!(sbom
            .components
            .values()
            .any(|c| c.name == format!("level-{}", super::MAX_COMPONENT_DEPTH - 1)));
        assert!(!sbom
            .components
            .values()
            .any(|c| c.name == format!("level-{}", super::MAX_COMPONENT_DEPTH)));
    }

    #[test]
    fn test_empty_components_array() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": []
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert!(sbom.components.is_empty());
        assert!(sbom.warnings.is_empty());
    }

    #[test]
    fn test_component_missing_optional_fields() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "bare-minimum"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        let comp = &sbom.components[0];
        assert_eq!(comp.name, "bare-minimum");
        assert!(comp.version.is_none());
        assert!(comp.purl.is_none());
        assert!(comp.supplier.is_none());
        assert!(comp.licenses.is_empty());
        assert!(comp.hashes.is_empty());
    }

    #[test]
    fn test_cyclonedx_13_json_accepted() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.3",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
    }

    #[test]
    fn test_duplicate_purl_warns() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "purl": "pkg:npm/pkg-a@1.0.0"
                },
                {
                    "type": "library",
                    "name": "pkg-a-duplicate",
                    "version": "1.0.0",
                    "purl": "pkg:npm/pkg-a@1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        // second entry overwrites the first
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "pkg-a-duplicate");
        // a warning should be emitted about the duplicate
        assert_eq!(sbom.warnings.len(), 1);
        assert!(
            sbom.warnings[0].contains("duplicate"),
            "expected duplicate warning, got: {}",
            sbom.warnings[0]
        );
        assert!(sbom.warnings[0].contains("pkg-a"));
    }

    #[test]
    fn test_duplicate_hash_id_warns() {
        // components without purls can also collide when their property
        // hash matches (same name + version + supplier).
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "dup",
                    "version": "1.0.0"
                },
                {
                    "type": "library",
                    "name": "dup",
                    "version": "1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.warnings.len(), 1);
        assert!(sbom.warnings[0].contains("duplicate"));
    }

    #[test]
    fn test_no_duplicate_warning_for_unique_components() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "purl": "pkg:npm/pkg-a@1.0.0"
                },
                {
                    "type": "library",
                    "name": "pkg-b",
                    "version": "2.0.0",
                    "purl": "pkg:npm/pkg-b@2.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 2);
        assert!(sbom.warnings.is_empty());
    }

    #[test]
    fn test_read_json_with_bom() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "purl": "pkg:npm/pkg-a@1.0.0"
                }
            ]
        }"#;
        let mut with_bom = vec![0xef, 0xbb, 0xbf]; // UTF-8 BOM
        with_bom.extend_from_slice(json.as_bytes());
        let sbom = CycloneDxReader::read_json(with_bom.as_slice()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "pkg-a");
    }

    #[test]
    fn test_metadata_component_collected() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "my-app",
                    "version": "3.2.1",
                    "bom-ref": "root-ref",
                    "purl": "pkg:cargo/my-app@3.2.1"
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 2);

        let root = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .expect("metadata.component should be collected");
        assert_eq!(root.version, Some("3.2.1".to_string()));
        assert_eq!(root.purl, Some("pkg:cargo/my-app@3.2.1".to_string()));
        assert_eq!(root.ecosystem, Some("cargo".to_string()));

        // the root component is inserted before the component list
        assert_eq!(sbom.components[0].name, "my-app");
    }

    #[test]
    fn test_metadata_component_dependency_resolves() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "my-app",
                    "version": "1.0.0",
                    "bom-ref": "root-ref"
                }
            },
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "bom-ref": "ref-a"
                }
            ],
            "dependencies": [
                {
                    "ref": "root-ref",
                    "dependsOn": ["ref-a"]
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();

        let root_id = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .unwrap()
            .id
            .clone();
        let a_id = sbom
            .components
            .values()
            .find(|c| c.name == "pkg-a")
            .unwrap()
            .id
            .clone();

        assert!(sbom.dependencies[&root_id].contains_key(&a_id));
        assert!(
            !sbom.warnings.iter().any(|w| w.contains("root-ref")),
            "root-ref should resolve, got warnings: {:?}",
            sbom.warnings
        );
    }

    #[test]
    fn test_metadata_component_nested_subcomponents_collected() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "container",
                    "name": "my-image",
                    "version": "1.0.0",
                    "bom-ref": "root-ref",
                    "components": [
                        {
                            "type": "library",
                            "name": "bundled-lib",
                            "version": "0.1.0",
                            "purl": "pkg:npm/bundled-lib@0.1.0"
                        }
                    ]
                }
            },
            "components": []
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 2);
        assert!(sbom.components.values().any(|c| c.name == "my-image"));

        let sub = sbom
            .components
            .values()
            .find(|c| c.name == "bundled-lib")
            .expect("nested sub-component under metadata.component should be collected");
        assert_eq!(sub.ecosystem, Some("npm".to_string()));
    }

    #[test]
    fn test_metadata_component_duplicate_in_component_list_dedups() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "my-app",
                    "version": "1.0.0",
                    "bom-ref": "root-ref",
                    "purl": "pkg:cargo/my-app@1.0.0"
                }
            },
            "components": [
                {
                    "type": "application",
                    "name": "my-app",
                    "version": "1.0.0",
                    "bom-ref": "root-ref",
                    "purl": "pkg:cargo/my-app@1.0.0"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].source_ids, vec!["root-ref"]);
        assert_eq!(sbom.warnings.len(), 1);
        assert!(sbom.warnings[0].contains("duplicate"));
    }

    fn library(bom_ref: &str, name: &str, scope: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "library",
            "name": name,
            "version": "1.0.0",
            "bom-ref": bom_ref,
            "purl": format!("pkg:npm/{name}@1.0.0"),
            "scope": scope,
        })
    }

    fn read_both_orders(mut doc: serde_json::Value, first: usize, second: usize) -> (Sbom, Sbom) {
        let read = |doc: &serde_json::Value| {
            CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap()
        };
        let in_order = read(&doc);
        doc["components"]
            .as_array_mut()
            .unwrap()
            .swap(first, second);
        (in_order, read(&doc))
    }

    #[test]
    fn test_duplicate_entries_keep_every_entrys_dependencies() {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                library("app", "app", "required"),
                library("shared-1", "shared", "required"),
                library("shared-2", "shared", "required"),
                library("left", "left", "required"),
                library("right", "right", "required"),
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": ["shared-1"]},
                {"ref": "shared-1", "dependsOn": ["left"]},
                {"ref": "shared-2", "dependsOn": ["right"]},
            ]
        });
        let (a, b) = read_both_orders(doc, 1, 2);
        assert_eq!(a.components, b.components);
        assert_eq!(a.dependencies, b.dependencies);

        let id = |name: &str| ComponentId::new(Some(&format!("pkg:npm/{name}@1.0.0")), &[]);
        let shared = &a.components[&id("shared")];
        assert_eq!(shared.source_ids, vec!["shared-1", "shared-2"]);
        assert_eq!(a.deps(&id("app")), vec![id("shared")]);
        assert_eq!(a.deps(&id("shared")), vec![id("left"), id("right")]);
        for sbom in [&a, &b] {
            assert_eq!(sbom.warnings.len(), 1, "{:?}", sbom.warnings);
            assert!(sbom.warnings[0].contains("dependencies are kept"));
        }
    }

    #[test]
    fn test_dependency_on_duplicate_with_two_scopes_is_runtime() {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                library("app", "app", "required"),
                library("lib-optional", "lib", "optional"),
                library("lib-required", "lib", "required"),
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": ["lib-optional", "lib-required"]},
            ]
        });
        let (a, b) = read_both_orders(doc.clone(), 1, 2);
        let mut reversed = doc;
        reversed["dependencies"][0]["dependsOn"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let (c, _) = read_both_orders(reversed, 1, 2);

        let app = ComponentId::new(Some("pkg:npm/app@1.0.0"), &[]);
        let lib = ComponentId::new(Some("pkg:npm/lib@1.0.0"), &[]);
        for sbom in [&a, &b, &c] {
            assert_eq!(
                sbom.dependencies[&app],
                BTreeMap::from([(lib.clone(), DependencyKind::Runtime)])
            );
        }
    }

    #[test]
    fn test_dependency_between_duplicate_entries_is_not_a_self_loop() {
        let mut doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                library("lib-1", "lib", "required"),
                library("lib-2", "lib", "required"),
            ],
            "dependencies": [
                {"ref": "lib-1", "dependsOn": ["lib-2"]},
            ]
        });
        let sbom = CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap();
        assert!(sbom.dependencies.is_empty());
        assert!(sbom.detect_cycles().is_empty());
        assert_eq!(sbom.warnings.len(), 1, "{:?}", sbom.warnings);

        // an entry naming its own ref is still a self-loop
        doc["dependencies"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"ref": "lib-2", "dependsOn": ["lib-2"]}));
        let sbom = CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap();
        let lib = ComponentId::new(Some("pkg:npm/lib@1.0.0"), &[]);
        assert_eq!(
            sbom.dependencies,
            BTreeMap::from([(
                lib.clone(),
                BTreeMap::from([(lib.clone(), DependencyKind::Runtime)])
            )])
        );
        assert_eq!(sbom.detect_cycles(), vec![vec![lib.clone(), lib]]);
    }

    #[test]
    fn test_dependency_entries_repeating_a_ref_merge() {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                library("app", "app", "required"),
                library("left", "left", "required"),
                library("right", "right", "required"),
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": ["left"]},
                {"ref": "app", "dependsOn": ["right"]},
            ]
        });
        let sbom = CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap();
        let id = |name: &str| ComponentId::new(Some(&format!("pkg:npm/{name}@1.0.0")), &[]);
        assert_eq!(sbom.deps(&id("app")), vec![id("left"), id("right")]);
    }

    #[test]
    fn test_no_metadata_component_leaves_components_unchanged() {
        let json = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "timestamp": "2023-01-01T00:00:00Z"
            },
            "components": [
                {
                    "type": "library",
                    "name": "pkg-a",
                    "version": "1.0.0",
                    "bom-ref": "ref-a"
                }
            ]
        }"#;
        let sbom = CycloneDxReader::read_json(json.as_bytes()).unwrap();
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.components[0].name, "pkg-a");
        assert!(sbom.warnings.is_empty());
    }

    #[test]
    fn test_license_expression_is_preserved() {
        let json = br#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": "dual",
                    "version": "1.0.0",
                    "licenses": [{ "expression": "MIT OR GPL-3.0-only" }]
                },
                {
                    "type": "library",
                    "name": "listed",
                    "version": "1.0.0",
                    "licenses": [
                        { "license": { "id": "mit" } },
                        { "license": { "id": "Apache-2.0" } }
                    ]
                }
            ]
        }"#;

        let sbom = CycloneDxReader::read_json(&json[..]).unwrap();
        let find = |name: &str| {
            sbom.components
                .values()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} missing"))
        };

        let dual = find("dual");
        assert_eq!(
            dual.license_expression.as_deref(),
            Some("MIT OR GPL-3.0-only")
        );
        assert_eq!(
            dual.licenses,
            BTreeSet::from(["GPL-3.0-only".to_string(), "MIT".to_string()])
        );

        // per-license entries carry no expression, so the flat set stands alone
        assert_eq!(find("listed").license_expression, None);
        assert_eq!(
            find("listed").licenses,
            BTreeSet::from(["Apache-2.0".to_string(), "MIT".to_string()])
        );
    }

    #[test]
    fn test_license_list_entries_combine() {
        // the entries as (kind, value, acknowledgement), then the expression and ids they read to
        type Entry = (&'static str, &'static str, &'static str);
        type Row = (
            &'static [Entry],
            Option<&'static str>,
            &'static [&'static str],
        );
        const DUAL: Entry = ("expression", "MIT OR GPL-3.0-only", "");
        let rows: [Row; 16] = [
            (
                &[DUAL, ("id", "Apache-2.0", "")],
                Some("(Apache-2.0) AND (MIT OR GPL-3.0-only)"),
                &["Apache-2.0", "GPL-3.0-only", "MIT"],
            ),
            (
                &[("id", "Apache-2.0", ""), DUAL, ("name", "apache-2.0", "")],
                Some("(Apache-2.0) AND (MIT OR GPL-3.0-only)"),
                &["Apache-2.0", "GPL-3.0-only", "MIT", "apache-2.0"],
            ),
            (
                &[("name", "ISC", ""), DUAL],
                Some("(ISC) AND (MIT OR GPL-3.0-only)"),
                &["GPL-3.0-only", "ISC", "MIT"],
            ),
            (
                &[DUAL, ("name", "Acme License", "")],
                Some("MIT OR GPL-3.0-only"),
                &["Acme License", "GPL-3.0-only", "MIT"],
            ),
            (
                &[("id", "MIT", ""), ("id", "ISC", "declared")],
                None,
                &["ISC", "MIT"],
            ),
            (
                &[
                    ("id", "GPL-3.0-only", "declared"),
                    ("id", "MIT", "concluded"),
                ],
                None,
                &["MIT"],
            ),
            (
                &[
                    ("id", "GPL-3.0-only", "declared"),
                    ("name", "NOASSERTION", "concluded"),
                ],
                None,
                &["GPL-3.0-only", "NOASSERTION"],
            ),
            (
                &[
                    ("expression", "NONE", "concluded"),
                    ("id", "GPL-3.0-only", "declared"),
                ],
                None,
                &["GPL-3.0-only", "NONE"],
            ),
            (
                &[
                    ("expression", "ISC AND Zlib", "concluded"),
                    ("expression", "MIT OR GPL-3.0-only", "declared"),
                ],
                Some("ISC AND Zlib"),
                &["ISC", "Zlib"],
            ),
            (
                &[
                    ("name", "Acme License", ""),
                    ("expression", "MIT OR ISC", "concluded"),
                    ("id", "Zlib", "concluded"),
                ],
                Some("(MIT OR ISC) AND (Zlib)"),
                &["ISC", "MIT", "Zlib"],
            ),
            (
                &[
                    ("id", "MIT", ""),
                    ("name", "GPL-2.0-only AND BSD-3-Clause", ""),
                ],
                Some("(GPL-2.0-only AND BSD-3-Clause) AND (MIT)"),
                &["BSD-3-Clause", "GPL-2.0-only", "MIT"],
            ),
            (
                &[("id", "mit or isc", "")],
                Some("mit or isc"),
                &["ISC", "MIT"],
            ),
            (
                &[(
                    "name",
                    "GPL-2.0-only OR GPL-2.0-only WITH Classpath-exception-2.0",
                    "",
                )],
                Some("GPL-2.0-only OR GPL-2.0-only WITH Classpath-exception-2.0"),
                &["GPL-2.0-only"],
            ),
            (&[("name", "MIT OR mit", "")], Some("MIT OR mit"), &["MIT"]),
            (
                &[
                    ("name", "MIT OR GPL-3.0-only", ""),
                    ("name", "Acme License", ""),
                ],
                Some("MIT OR GPL-3.0-only"),
                &["Acme License", "GPL-3.0-only", "MIT"],
            ),
            (
                &[
                    ("id", "GPL-3.0-only", "declared"),
                    ("name", "MIT OR ISC", "concluded"),
                ],
                Some("MIT OR ISC"),
                &["ISC", "MIT"],
            ),
        ];
        for (entries, expression, ids) in rows {
            let (mut json, mut xml) = (Vec::new(), String::new());
            for (kind, value, acknowledgement) in entries {
                let mut entry = serde_json::json!({ *kind: value });
                let mut attribute = String::new();
                if !acknowledgement.is_empty() {
                    entry["acknowledgement"] = (*acknowledgement).into();
                    attribute = format!(r#" acknowledgement="{acknowledgement}""#);
                }
                if *kind == "expression" {
                    json.push(entry);
                    xml += &format!("<expression{attribute}>{value}</expression>");
                } else {
                    json.push(serde_json::json!({ "license": entry }));
                    xml += &format!("<license{attribute}><{kind}>{value}</{kind}></license>");
                }
            }
            let json = serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "components": [{"type": "library", "name": "a", "licenses": json}]
            });
            let xml = format!(
                r#"<bom xmlns="{XML_NS_PREFIX}1.7"><components><component type="library">
                <name>a</name><licenses>{xml}</licenses></component></components></bom>"#
            );
            for sbom in [
                CycloneDxReader::read_json(json.to_string().as_bytes()).unwrap(),
                CycloneDxReader::read_xml(xml.as_bytes()).unwrap(),
            ] {
                let a = &sbom.components[0];
                assert_eq!(a.license_expression.as_deref(), expression, "{entries:?}");
                assert!(a.licenses.iter().eq(ids), "{entries:?}: {:?}", a.licenses);
            }
        }
    }

    #[test]
    fn test_version_ranges_warn_once() {
        let external = |name: &str| {
            serde_json::json!({
                "type": "library",
                "name": name,
                "isExternal": true,
                "versionRange": "vers:npm/>=1|<2"
            })
        };
        let json = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [external("a"), external("b")]
        });
        let sbom = CycloneDxReader::read_json(json.to_string().as_bytes()).unwrap();
        assert_eq!(sbom.components[0].version, None);
        assert_eq!(
            sbom.warnings,
            ["CycloneDX: component 'a' has a versionRange instead of a version; version ranges are not compared"]
        );
    }

    #[test]
    fn test_schema_valid_shapes_cyclonedx_bom_refuses_read_as_if_absent() {
        use serde_json::{json, Value};
        const PROPERTY_HOLDERS: [&str; 4] = [
            "/metadata",
            "/metadata/component",
            "/components/0",
            "/services/0",
        ];
        const COMPONENTS: [&str; 5] = [
            "/metadata/component",
            "/components/0",
            "/components/0/pedigree/ancestors/0",
            "/components/0/pedigree/descendants/0",
            "/components/0/pedigree/variants/0",
        ];
        fn set(doc: &mut Value, at: &[&str], member: &str, value: Value) {
            for at in at {
                doc.pointer_mut(at).unwrap()[member] = value.clone();
            }
        }
        type Shape = (&'static str, fn(&mut Value));
        let shapes: [Shape; 10] = [
            ("no top-level version", |d| {
                d.as_object_mut().unwrap().remove("version");
            }),
            ("a property with no name", |d| {
                set(d, &PROPERTY_HOLDERS, "properties", json!([{"value": "x"}]))
            }),
            ("a property with no value", |d| {
                set(d, &PROPERTY_HOLDERS, "properties", json!([{"name": "x"}]))
            }),
            ("a component data array", |d| {
                let data = json!([{"type": "configuration", "name": "app.ini"}]);
                set(d, &COMPONENTS, "data", data)
            }),
            ("component data with sensitiveData", |d| {
                let data = json!([{"type": "dataset", "sensitiveData": ["PII"]}]);
                set(d, &COMPONENTS, "data", data)
            }),
            ("an affected range or version with no status", |d| {
                let versions = json!([{"range": "vers:npm/<1"}, {"version": "1.0"}]);
                d["vulnerabilities"] = json!([{"affects": [{"ref": "a", "versions": versions}]}]);
            }),
            ("evidence with an empty callstack", |d| {
                set(d, &COMPONENTS, "evidence", json!({"callstack": {}}))
            }),
            ("declarations and definitions with several signers", |d| {
                let signature = json!({"signers": [{"algorithm": "HS256", "value": "x"}]});
                d["declarations"] = json!({"signature": signature});
                d["definitions"] = json!({"standards": [{"signature": signature}]});
            }),
            ("model card datasets", |d| {
                let datasets = json!([{"ref": "b"}, {"type": "dataset", "sensitiveData": ["PII"]}]);
                d["components"][0]["modelCard"] =
                    json!({"modelParameters": {"datasets": datasets}});
            }),
            ("an environment variable with no value", |d| {
                let inputs = json!([{"environmentVars": [{"name": "X"}]}]);
                let workflow =
                    json!({"bom-ref": "w", "uid": "w", "taskTypes": ["build"], "inputs": inputs});
                d["formulation"] = json!([{"workflows": [workflow]}]);
            }),
        ];

        let upstream = json!([{"type": "library", "name": "upstream"}]);
        let mut a = library("a", "a", "required");
        a["pedigree"] =
            json!({"ancestors": upstream, "descendants": upstream, "variants": upstream});
        let mut base = json!({
            "bomFormat": "CycloneDX",
            "version": 1,
            "metadata": {"component": library("root", "root", "required")},
            "components": [a, library("b", "b", "required")],
            "services": [{"name": "s"}],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
        });
        let read = |doc: &Value| CycloneDxReader::read_json(doc.to_string().as_bytes());
        for version in ["1.5", "1.6", "1.7"] {
            base["specVersion"] = version.into();
            let expected = read(&base).unwrap();
            let misread: Vec<_> = shapes
                .iter()
                .filter(|(_, add)| {
                    let mut doc = base.clone();
                    add(&mut doc);
                    read(&doc).ok().as_ref() != Some(&expected)
                })
                .map(|(shape, _)| shape)
                .collect();
            assert_eq!(misread, Vec::<&&str>::new(), "{version}");
        }
    }

    type ServicesReader = fn(&[(&str, &[&str])]) -> Sbom;

    fn services_json(dependencies: &[(&str, &[&str])]) -> Sbom {
        let dependencies: Vec<_> = dependencies
            .iter()
            .map(|(parent, children)| serde_json::json!({"ref": parent, "dependsOn": children}))
            .collect();
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                library("app", "app", "required"),
                library("lib", "lib", "required"),
            ],
            "services": [{
                "bom-ref": "svc",
                "name": "api",
                "services": [{"bom-ref": "inner-svc", "name": "inner"}],
            }],
            "dependencies": dependencies,
        });
        CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap()
    }

    fn services_xml(dependencies: &[(&str, &[&str])]) -> Sbom {
        let dependencies: String = dependencies
            .iter()
            .map(|(parent, children)| {
                let children: String = children
                    .iter()
                    .map(|child| format!(r#"<dependency ref="{child}"/>"#))
                    .collect();
                format!(r#"<dependency ref="{parent}">{children}</dependency>"#)
            })
            .collect();
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="app">
      <name>app</name><version>1.0.0</version><scope>required</scope><purl>pkg:npm/app@1.0.0</purl>
    </component>
    <component type="library" bom-ref="lib">
      <name>lib</name><version>1.0.0</version><scope>required</scope><purl>pkg:npm/lib@1.0.0</purl>
    </component>
  </components>
  <services>
    <service bom-ref="svc">
      <name>api</name>
      <services>
        <service bom-ref="inner-svc"><name>inner</name></service>
      </services>
    </service>
  </services>
  <dependencies>{dependencies}</dependencies>
</bom>"#
        );
        CycloneDxReader::read_xml(xml.as_bytes()).unwrap()
    }

    const SERVICES_READERS: [(&str, ServicesReader); 2] =
        [("json", services_json), ("xml", services_xml)];

    /// asserts `extra` leaves app -> lib the only edge, and returns the warnings it adds.
    fn added_warnings(read: ServicesReader, extra: &[(&str, &[&str])]) -> Vec<String> {
        let id = |name: &str| ComponentId::new(Some(&format!("pkg:npm/{name}@1.0.0")), &[]);
        let mut dependencies: Vec<(&str, &[&str])> = vec![("app", &["lib"])];
        let plain = read(&dependencies);
        assert_eq!(plain.deps(&id("app")), vec![id("lib")]);
        assert_eq!(plain.dependencies.len(), 1);
        assert!(plain.warnings.is_empty(), "{:?}", plain.warnings);
        dependencies.extend_from_slice(extra);
        let sbom = read(&dependencies);
        assert_eq!(sbom.dependencies, plain.dependencies);
        sbom.warnings
    }

    #[test]
    fn test_dependency_on_a_service_is_skipped_without_a_warning() {
        for (format, read) in SERVICES_READERS {
            let warnings = added_warnings(read, &[("lib", &["svc", "inner-svc"])]);
            assert_eq!(warnings, Vec::<String>::new(), "{format}");
        }
    }

    #[test]
    fn test_service_with_dependencies_is_skipped_without_a_warning() {
        for (format, read) in SERVICES_READERS {
            let warnings =
                added_warnings(read, &[("svc", &["lib"]), ("inner-svc", &["app", "svc"])]);
            assert_eq!(warnings, Vec::<String>::new(), "{format}");
        }
    }

    #[test]
    fn test_unknown_bom_ref_beside_services_still_warns() {
        for (format, read) in SERVICES_READERS {
            let warnings = added_warnings(read, &[("svc", &["gone"]), ("lost", &["lib"])]);
            assert_eq!(
                warnings,
                [
                    "CycloneDX: dependency bom-ref 'gone' (child of 'svc') does not match any component",
                    "CycloneDX: dependency bom-ref 'lost' does not match any component",
                ],
                "{format}"
            );
        }
    }
}
