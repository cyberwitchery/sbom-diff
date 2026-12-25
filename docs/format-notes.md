# format mapping notes

this document explains how cyclonedx and spdx inputs are mapped into `sbom-model`.

## target model

both adapters produce:

- `Sbom.metadata`
- `Sbom.components: IndexMap<ComponentId, Component>`
- `Sbom.dependencies: BTreeMap<ComponentId, BTreeMap<ComponentId, DependencyKind>>`

`ComponentId` prefers purl when present; otherwise it falls back to a deterministic hash over selected component properties.

## cyclonedx -> model

- parser: `sbom-model-cyclonedx` using `cyclonedx-bom`
- input formats: json and xml (1.3, 1.4, 1.5, 1.6, 1.7), each read under its own version's rules
- the xml version is read from the root element's namespace — its default declaration, or the prefix it is bound through when that declaration names no cyclonedx namespace — so the same url in a comment, in element text or in an unrelated attribute is not mistaken for it
- any other version is refused with an unsupported-version error
- `declarations` and `definitions`, and a component's `data`, `evidence` and `modelCard`, are dropped from json before parsing: this model has no field for them, and `cyclonedx-bom` refuses some documents over them that the schema allows
- a component with a `versionRange` (1.7) has no `version`, so a changed range is not a change; one warning per document names the first such component
- purl extraction:
  - source: `component.purl`
  - target: `Component.purl`
  - ecosystem: derived from purl type (for example `pkg:npm/...` -> `ecosystem = "npm"`)
- licences:
  - source: `component.licenses`
  - target: `Component.licenses`
  - when some entries are marked `"acknowledgement": "concluded"` (1.6 and later), only those are read, as spdx's concluded license is, unless they say `NOASSERTION` or `NONE`
  - `license.id` / `license.name` entries are copied, unless one holds an spdx expression of several terms, such as `MIT OR ISC`; it is read as an expression entry
  - an expression entry is kept whole as `Component.license_expression`, which the license gates evaluate, and expanded into its individual license ids in `Component.licenses`
  - an expression beside other entries (1.7, or one in a `license.name`) is joined with them, `(MIT OR ISC) AND (Zlib)`, as every entry applies; an entry that is not valid spdx, such as a free-text `license.name`, stays out of the expression and applies beside it
- hashes:
  - source: `component.hashes`
  - target: `Component.hashes`
  - algorithm and checksum value are stored; later normalization lowercases both
- supplier:
  - source: `component.supplier.name`
  - target: `Component.supplier`
  - surrounding whitespace is trimmed, and an empty name is ignored
- dependency relationships:
  - source: top-level `dependencies` entries (`ref` + `dependsOn`)
  - mapping path:
    1. each component `bom-ref` is stored in `Component.source_ids`; when two entries resolve to the same `ComponentId`, the later entry's fields win and the `bom-ref`s of both are kept
    2. adapter builds `bom-ref -> ComponentId` lookup
    3. each `ref -> dependsOn[]` relationship becomes `parent -> {children...}` in `Sbom.dependencies`; `ref`s that resolve to the same parent merge their children, and a `dependsOn` between two entries of one component is dropped
    4. an edge's kind comes from the child's `scope`: `optional` is `optional`, anything else `runtime`; an edge reached through child entries with different scopes is `runtime` if any of them is
  - a service is not a component, so a `ref` or `dependsOn` naming the `bom-ref` of a service in `services`, nested `services` included, is dropped without a warning
  - a `ref` naming no component and no service drops its whole entry with one warning, and a `dependsOn` naming neither drops that edge with a warning

## spdx -> model

- parser: `sbom-model-spdx`; json and xml are read with `serde_json` into the reader's own types, tag-value into the same types with the reader's own parser
- input formats: json, xml, and tag-value (2.x; 2.3 field names)
- tag-value handling: a line the reader cannot read is skipped and listed in the parser warnings, and the rest of the document is read:
  - a line that is not a `Tag: value` pair, or whose tag is not an SPDX 2.3 tag
  - an unrecognized `ExternalRef` category, checksum algorithm, `Relationship` type, `FileType`, or `AnnotationType`, or a `DocumentRef-` id holding a character other than an ASCII letter or digit, `.`, `-` or `+`
  - an empty or whitespace-only license expression on `PackageLicenseConcluded`, `PackageLicenseDeclared`, `LicenseConcluded`, `LicenseInfoInFile` or `SnippetLicenseConcluded`, whether written on the tag's own line or delivered as a `<text>` block beside or below it
  - whitespace other than a space or a tab at the head of a structured value (`Relationship`, `ExternalRef`, `ExternalDocumentRef`, a checksum) or between its fields
  - a `<text>` block belongs to its tag's value, so its interior is never read as a tag line, and dropping a tag drops its whole block
- a `#` line is a comment that ends with its line
- tag-value errors: a non-empty license expression the SPDX expression parser rejects on one of those five tags, or one that starts with whitespace other than a space or a tab, a `Created` that is not an RFC 3339 timestamp, and a document with no `Created`
- tag-value structure: a `PackageName` opens a package and a `FileName` a file, and an `SPDXID` names the document, package or file it follows; a second `SPDXID` in one of them opens a package with no name. package tags apply to the last package opened, and a tag given twice keeps its last value
- json handling: only the properties the reader maps are read, so the value of any other property is not checked. a property the SPDX 2.3 schema does not define on the document (other than `$schema`) or on a package, a property given twice on either, a missing `spdxVersion`, `SPDXID`, `creationInfo` or package `name` or `SPDXID`, a relationship type or package checksum algorithm the SPDX 2.3 schema does not list, a package license expression the SPDX expression parser rejects, and a `created` that is not a date and time are errors
- xml handling: the xml serialization mirrors the json schema element-for-element, so the document is converted to json and mapped by the json code path
  - root element: `<Document>` or `<SpdxDocument>`
  - repeated sibling elements become a json array; a field the schema types as an array becomes a one-element array even when it occurs once
  - `filesAnalyzed` and the snippet range offsets are re-typed from text to boolean/integer
- purl extraction:
  - source: package `externalRefs` where `referenceType == "purl"`
  - target: `Component.purl`
  - ecosystem: derived from purl type
- licences:
  - source: `package.licenseConcluded`, or `package.licenseDeclared` when the concluded license is absent, `NOASSERTION` or `NONE`
  - target: the whole expression in `Component.license_expression`, which the license gates evaluate, and its individual license ids in `Component.licenses`
  - `NOASSERTION` and `NONE` are ignored
- hashes:
  - source: `package.checksums`
  - target: `Component.hashes`
  - key is checksum algorithm, value is checksum value
- supplier:
  - source: `package.supplier`
  - target: `Component.supplier`
  - the `Organization: ` / `Person: ` prefix is stripped, and so is a trailing `(email)`: a parenthesized group that is empty or contains `@`
  - `NOASSERTION`, `NONE` and an empty name are ignored
- dependency relationships:
  - source: top-level `relationships`
  - these relationship types become dependency edges; every other type is ignored:
    - `spdxElementId -> relatedSpdxElement`, kind `runtime`: `DEPENDS_ON`, `CONTAINS`, `DESCRIBES`, `HAS_PREREQUISITE`
    - `relatedSpdxElement -> spdxElementId`, kind `runtime`: `DEPENDENCY_OF`, `CONTAINED_BY`, `DESCRIBED_BY`, `PREREQUISITE_FOR`, `RUNTIME_DEPENDENCY_OF`
    - `relatedSpdxElement -> spdxElementId`, kind named by the type: `DEV_DEPENDENCY_OF` (`dev`), `BUILD_DEPENDENCY_OF` (`build`), `TEST_DEPENDENCY_OF` (`test`), `OPTIONAL_DEPENDENCY_OF` (`optional`), `PROVIDED_DEPENDENCY_OF` (`provided`)
  - mapping path:
    1. each package `SPDXID` is stored in `Component.source_ids`; when two packages resolve to the same `ComponentId`, the later package's fields win and the `SPDXID`s of both are kept
    2. adapter builds `SPDXID -> ComponentId` lookup
    3. each qualifying relationship between two packages becomes a `parent -> child` edge in `Sbom.dependencies`, in the direction listed above; a relationship between two packages of one component is dropped
    4. an edge read with several kinds keeps the first of `runtime`, `dev`, `build`, `test`, `optional`, `provided`
  - a relationship with the document's own `SPDXID` at either end (`SPDXRef-DOCUMENT DESCRIBES ...`) is dropped without a warning
  - an end that names something the document declares other than a package is not an edge this model can hold, so the relationship is dropped without a warning: a file, a snippet, `NONE` or `NOASSERTION` as the `relatedSpdxElement`, or an element of an external document (`DocumentRef-<id>:SPDXRef-...`) whose `DocumentRef-<id>` the document declares in `externalDocumentRefs` (`ExternalDocumentRef` in tag-value). only the one document is read, so an external element is never looked up
  - an end that names nothing in the document drops the relationship with a warning naming the field (`spdxElementId` or `relatedSpdxElement`) and the relationship: an `SPDXID` no package, file or snippet has, a `DocumentRef-<id>` the document does not declare, or `NONE` or `NOASSERTION` as the `spdxElementId`. each such end gets its own warning

## notes

- the cyclonedx adapter supports json and xml; the spdx adapter supports json, xml, and tag-value. spdx rdf is not supported by either.
- both adapters may leave some source-specific fields unmapped if no stable equivalent exists in the core model.
