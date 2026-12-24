//! the spec versions the reader takes, in JSON and XML.

use sbom_model::Sbom;
use sbom_model_cyclonedx::{CycloneDxReader, Error};
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

fn read(name: &str) -> Sbom {
    let data = fixture(name);
    let sbom = if name.ends_with(".xml") {
        CycloneDxReader::read_xml(&data)
    } else {
        CycloneDxReader::read_json(data.as_slice())
    };
    sbom.unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn every_version_reads_the_same_document_alike() {
    let json = |version: &str| {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "version": 1,
            "metadata": {
                "timestamp": "2024-04-09T00:00:00Z",
                "authors": [{"name": "ada", "email": "ada@example.com"}]
            },
            "components": [
                {
                    "type": "library",
                    "bom-ref": "a",
                    "supplier": {"name": "acme"},
                    "name": "a",
                    "version": "1.0.0",
                    "description": "a library",
                    "hashes": [{"alg": "SHA-1", "content": "9188560f22e0b73070d2efce670c74af2bdf30af"}],
                    "licenses": [{"expression": "MIT OR Apache-2.0"}],
                    "purl": "pkg:npm/a@1.0.0"
                },
                {
                    "type": "library",
                    "bom-ref": "b",
                    "name": "b",
                    "version": "2.0.0",
                    "scope": "optional",
                    "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "Acme License"}}]
                }
            ],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]}]
        });
        CycloneDxReader::read_json(doc.to_string().as_bytes()).unwrap()
    };
    let xml = |version: &str| {
        let doc = format!(
            r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/{version}" version="1">
  <metadata>
    <timestamp>2024-04-09T00:00:00Z</timestamp>
    <authors><author><name>ada</name><email>ada@example.com</email></author></authors>
  </metadata>
  <components>
    <component type="library" bom-ref="a">
      <supplier><name>acme</name></supplier>
      <name>a</name>
      <version>1.0.0</version>
      <description>a library</description>
      <hashes><hash alg="SHA-1">9188560f22e0b73070d2efce670c74af2bdf30af</hash></hashes>
      <licenses><expression>MIT OR Apache-2.0</expression></licenses>
      <purl>pkg:npm/a@1.0.0</purl>
    </component>
    <component type="library" bom-ref="b">
      <name>b</name>
      <version>2.0.0</version>
      <scope>optional</scope>
      <licenses>
        <license><id>MIT</id></license><license><name>Acme License</name></license>
      </licenses>
    </component>
  </components>
  <dependencies><dependency ref="a"><dependency ref="b"/></dependency></dependencies>
</bom>"#
        );
        CycloneDxReader::read_xml(doc.as_bytes()).unwrap()
    };
    let expected = json("1.5");
    assert_eq!(expected.components.len(), 2);
    assert_eq!(expected.warnings, Vec::<String>::new());
    for version in ["1.3", "1.4", "1.5", "1.6", "1.7"] {
        assert_eq!(json(version), expected, "json {version}");
        assert_eq!(xml(version), expected, "xml {version}");
    }
}

#[test]
fn fields_added_since_1_5_leave_the_rest_as_it_was() {
    for (newer, as_1_5) in [
        ("cyclonedx-1.6.json", "cyclonedx-1.6-as-1.5.json"),
        ("cyclonedx-1.6.cdx.xml", "cyclonedx-1.6-as-1.5.cdx.xml"),
        ("cyclonedx-1.7.json", "cyclonedx-1.6-as-1.5.json"),
    ] {
        assert_eq!(read(newer), read(as_1_5), "{newer}");
    }
}

#[test]
fn a_1_6_component_keeps_every_field_the_diff_reads() {
    let sbom = read("cyclonedx-1.6.json");
    let lib_a = sbom
        .components
        .values()
        .find(|c| c.name == "lib-a")
        .expect("lib-a");

    assert_eq!(lib_a.version.as_deref(), Some("1.2.3"));
    assert_eq!(lib_a.supplier.as_deref(), Some("lib-a maintainers"));
    assert_eq!(lib_a.purl.as_deref(), Some("pkg:npm/lib-a@1.2.3"));
    assert_eq!(lib_a.description.as_deref(), Some("a library"));
    assert_eq!(lib_a.ecosystem.as_deref(), Some("npm"));
    assert!(lib_a.licenses.contains("MIT"));
    assert_eq!(
        lib_a.hashes.get("SHA-256").map(String::as_str),
        Some("0000000000000000000000000000000000000000000000000000000000000001")
    );
    assert_eq!(
        sbom.metadata.timestamp.as_deref(),
        Some("2024-04-09T00:00:00Z")
    );
    assert_eq!(sbom.metadata.authors, ["ada <ada@example.com>"]);
    assert_eq!(sbom.metadata.tools, ["cdxgen 10.4.0"]);
    assert_eq!(sbom.dependencies.len(), 2);
}

#[test]
fn unsupported_versions_still_error() {
    for version in ["1.8", "2.0", "0.9", "nonsense"] {
        let json = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"{version}","version":1,"components":[]}}"#
        );
        let err = CycloneDxReader::read_json(json.as_bytes()).unwrap_err();
        assert!(
            matches!(&err, Error::UnsupportedVersion { version: v } if v == version),
            "json {version}: {err}"
        );
        assert!(err.to_string().contains("1.3–1.7"), "json {version}: {err}");

        let xml = format!(
            r#"<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/{version}" version="1"/>"#
        );
        let err = CycloneDxReader::read_xml(xml.as_bytes()).unwrap_err();
        assert!(
            matches!(&err, Error::UnsupportedVersion { version: v } if v == version),
            "xml {version}: {err}"
        );
        assert!(err.to_string().contains("1.3–1.7"), "xml {version}: {err}");
    }
}

#[test]
fn a_namespace_in_text_is_not_the_documents_version() {
    let xml = br#"<?xml version="1.0"?>
<!-- http://cyclonedx.org/schema/bom/2.0 -->
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="a">
      <name>a</name>
      <version>1.0.0</version>
      <description>see http://cyclonedx.org/schema/bom/9.9</description>
    </component>
  </components>
</bom>"#;
    let sbom = CycloneDxReader::read_xml(xml).unwrap();
    assert_eq!(sbom.components.len(), 1);
    assert_eq!(sbom.warnings, Vec::<String>::new());
}

#[test]
fn a_1_6_xml_dependency_that_provides_reads_as_without_it() {
    let xml = |provides: &str| {
        format!(
            r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library" bom-ref="a"><name>a</name><version>1</version></component>
    <component type="library" bom-ref="b"><name>b</name><version>1</version></component>
  </components>
  <dependencies>
    <dependency ref="a">{provides}<dependency ref="b"/></dependency>
  </dependencies>
</bom>"#
        )
    };
    let with = CycloneDxReader::read_xml(xml(r#"<provides ref="b"/>"#).as_bytes()).unwrap();
    let without = CycloneDxReader::read_xml(xml("").as_bytes()).unwrap();
    assert_eq!(with, without);
}

#[test]
fn a_document_that_stops_mid_element_is_a_parse_error() {
    let xml = br#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library"><name>a</name>
"#;
    let err = CycloneDxReader::read_xml(xml).unwrap_err();
    assert!(matches!(err, Error::XmlParseAllVersions(_)), "{err}");
}

#[test]
fn an_unsupported_version_on_a_prefixed_root_is_named() {
    let xml = br#"<?xml version="1.0"?>
<cdx:bom xmlns:cdx="http://cyclonedx.org/schema/bom/2.0" version="1"/>"#;
    let err = CycloneDxReader::read_xml(xml).unwrap_err();
    assert!(
        matches!(&err, Error::UnsupportedVersion { version } if version == "2.0"),
        "{err}"
    );
}
