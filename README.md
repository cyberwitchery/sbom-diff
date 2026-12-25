# sbom-diff

[![ci](https://github.com/cyberwitchery/sbom-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberwitchery/sbom-diff/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/sbom-diff.svg)](https://crates.io/crates/sbom-diff)
[![docs.rs](https://docs.rs/sbom-diff/badge.svg)](https://docs.rs/sbom-diff)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

fast, format-agnostic sbom comparison tool.

## usage

```bash
# compare two sboms
sbom-diff old.json new.json

# markdown for pr comments
sbom-diff old.json new.json -o markdown

# filter for specific changes
sbom-diff old.json new.json --only version,license

# show only dependency edge changes
sbom-diff old.json new.json --only deps

# license gating (exit code 2 on violation)
sbom-diff old.json new.json --deny-license gpl-3.0-only

# block new dependencies or missing checksums (exit code 3)
sbom-diff old.json new.json --fail-on added-components
sbom-diff old.json new.json --fail-on missing-hashes
sbom-diff old.json new.json --fail-on deps

# block a dependency turning copyleft, e.g. mit -> gpl-3.0-only (exit code 3)
sbom-diff old.json new.json --fail-on copyleft-added

# block a purl or ecosystem change on a changed component, e.g. a purl renamed within its namespace or a new repository_url (exit code 3)
sbom-diff old.json new.json --fail-on purl-changed
sbom-diff old.json new.json --fail-on ecosystem-changed

# a group/scope swap (com.corp:utils -> com.evil:utils, @corp/utils -> utils) is a removed and an added component instead (exit code 3)
sbom-diff old.json new.json --fail-on added-components --fail-on removed-components

# block a re-published artifact: same version, different digest (exit code 3)
sbom-diff old.json new.json --fail-on checksum-changed

# summary only (counts without details)
sbom-diff old.json new.json --summary

# quiet mode (errors only, for ci)
sbom-diff old.json new.json --quiet --fail-on added-components
```

## examples

### text output (default)
```text
Diff Summary
============
Old total:        2 components
New total:        2 components
Unchanged:        0
Added:            1
Removed:          1
Changed:          1
Edge changes:     0
Metadata changed: no

[+] Added
---------
pkg:npm/pkg-c@3.0.0

[-] Removed
-----------
pkg:npm/pkg-b@2.0.0

[~] Changed
-----------
pkg:npm/pkg-a@1.1.0
  Version: 1.0.0 -> 1.1.0
  Purl: pkg:npm/pkg-a@1.0.0 -> pkg:npm/pkg-a@1.1.0
```

## installation

```bash
cargo install sbom-diff
```

or, without compiling, `cargo binstall sbom-diff`.

## use cases

- **pr review**: generate markdown diffs to comment on pull requests
- **ci/cd gating**: block builds that introduce denied licenses
- **compliance**: track dependency changes between releases
- **audit**: compare sboms from different tools or points in time

## features

- supports cyclonedx 1.3-1.7 (json and xml) and spdx 2.x (json, xml, and tag-value)
- deterministic normalization for reproducible diffs
- matches components by purl or identity (name/ecosystem/purl namespace)
- zero network access - fully offline

## license gating

`--deny-license` and `--allow-license` (both repeatable, case-insensitive, exit
code 2) and `--fail-on copyleft-added` (exit code 3) evaluate the SPDX license
expression the sbom declared, so the operators decide the verdict:

- `AND` means every operand applies; `OR` means the consumer picks one.
  `MIT OR GPL-3.0-only` passes `--deny-license gpl-3.0-only` because it can be
  taken under MIT, and passes `--allow-license mit` for the same reason.
  `MIT AND GPL-3.0-only` fails both.
- a deny only fires when no satisfying choice avoids a denied license; an allow
  only fires when no satisfying choice lies inside the allow-list, so
  `(MIT OR Apache-2.0) AND BSD-3-Clause` is allowed by
  `--allow-license mit --allow-license bsd-3-clause`.
- `--fail-on copyleft-added` fires when the new expression offers no way to
  satisfy it whose copyleft obligations the old expression already offered. the
  licenses it names are the copyleft the new side's least burdensome choices
  carry, minus the copyleft every old choice already forced: a license a lighter
  choice avoids is dropped, so `MIT` to `GPL-3.0-only AND (MPL-2.0 OR ISC)`
  names `GPL-3.0-only` alone, but where those choices are incomparable the list
  spans all of them and the consumer ends up under only part of it, so `MIT` to
  `GPL-2.0-only OR AGPL-3.0-only` names both. gaining a copyleft alternative
  (`MIT` to `MIT OR GPL-3.0-only`) is not a violation, and neither is a choice
  between copyleft licenses both sides offer (`GPL-2.0-only OR GPL-3.0-only`);
  losing the permissive alternative (`MIT OR GPL-3.0-only` to `GPL-3.0-only`)
  is.
- a `WITH` exception is part of the license: dropping it is reported as a
  license change even though the identifiers are unchanged, and it is nameable
  in a policy list by its full spelling,
  `--deny-license "GPL-2.0-only WITH Classpath-exception-2.0"`.
- a deprecated GNU id and its current spelling name the same license, in a
  policy list and in the sbom: `--deny-license GPL-3.0` also denies
  `GPL-3.0-only`. it does not deny `GPL-3.0-or-later`, which is another license.

components whose sbom declares no expression — free-text names, `LicenseRef-`
identifiers, or per-license `id`/`name` entries — are gated on their identifier
set, where every identifier applies. a cyclonedx `name` or `id` that holds an
expression itself, such as `GPL-2.0-only AND BSD-3-Clause`, is read as one, and
every other entry of its list applies as well.

a license change is reported when the two sides are satisfied by different sets
of licenses, and only then. reordering operands, adding parentheses and
respelling a GNU id are not changes, and neither is spelling out a conjunction
the other side leaves as a bare identifier set; losing an `OR` alternative is,
including when `MIT OR GPL-3.0-only` collapses into a bare `MIT`/`GPL-3.0-only`
pair that no longer offers the choice.

an expression that expands to more than 64 alternatives is compared by its parse
tree instead: reordering its operands or respelling a GNU id does count as a
change, and `--fail-on copyleft-added` falls back to naming every copyleft
license it mentions that the old side did not already force.

## checksum gating

`--fail-on checksum-changed` (exit code 3) fires when a component's digest
changed under an algorithm both sides record while its version did not — a
release re-published under the same version, or a moved tag.

- a version change is expected to bring a new digest, so a component whose
  version differs is never reported. `--only hashes` does not weaken this: the
  versions are read from the component, not from the diff.
- only algorithms both sides record are compared. an algorithm added or dropped
  is an algorithm change, not a value mismatch, and two sides sharing no
  algorithm have nothing to compare. dropping every checksum is
  `--fail-on missing-hashes`, and replacing the strongest one with a weaker one
  is `--fail-on hash-algorithm-downgrade`.
- digests are compared case-insensitively, so the same digest written in the
  upper case CycloneDX permits and the lower case SPDX mandates is not a
  violation.

## exit codes

| code | meaning |
|------|---------|
| 0 | success |
| 1 | error (invalid input, parse failure, bad command line) |
| 2 | license violation (`--deny-license` or `--allow-license`) |
| 3 | fail-on condition triggered (`--fail-on`) |

a run with both a license violation and a fail-on condition exits 2 and prints
both on stderr.

## limitations

- read-only (no sbom generation or modification)

## docs

- [usage](docs/usage.md): every flag, the `--fail-on` conditions and the exit codes
- [format mapping notes](docs/format-notes.md): cyclonedx/spdx field mapping into the core model

## crate structure

this project is a cargo workspace with four crates:

```
sbom-diff/
├── sbom-model           # format-agnostic data model
├── sbom-model-cyclonedx # cyclonedx json/xml parser
├── sbom-model-spdx      # spdx json/xml/tag-value parser
└── sbom-diff            # diff engine + cli
```

| crate | docs | description |
|-------|------|-------------|
| [`sbom-model`](crates/sbom-model) | [docs.rs](https://docs.rs/sbom-model) | core `Sbom`, `Component`, `ComponentId` types and query api |
| [`sbom-model-cyclonedx`](crates/sbom-model-cyclonedx) | [docs.rs](https://docs.rs/sbom-model-cyclonedx) | parse cyclonedx 1.3-1.7 json and xml into `Sbom` |
| [`sbom-model-spdx`](crates/sbom-model-spdx) | [docs.rs](https://docs.rs/sbom-model-spdx) | parse spdx 2.x json, xml, and tag-value into `Sbom` |
| [`sbom-diff`](crates/sbom-diff) | [docs.rs](https://docs.rs/sbom-diff) | `Differ` engine, renderers, and cli binary |

use the library crates directly if you want to build custom tooling:

```rust
use sbom_model_cyclonedx::CycloneDxReader;
use sbom_model_spdx::SpdxReader;
use sbom_diff::{DiffOptions, Differ};

let old = CycloneDxReader::read_json(old_bytes)?;
let new = SpdxReader::read_json(new_bytes)?;  // formats can differ!
let diff = Differ::diff(old, new, &DiffOptions::default());
```

<hr/>

have fun!
