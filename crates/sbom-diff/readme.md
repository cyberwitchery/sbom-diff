# sbom-diff

diff engine and cli for sbom comparison.

compares two software bills of materials and reports added, removed, and changed components. supports both cyclonedx and spdx formats.

## cli usage

```bash
# compare two sboms (auto-detects format)
sbom-diff old.json new.json

# read old sbom from stdin
cat old.json | sbom-diff - new.json

# markdown output for pr comments
sbom-diff old.json new.json -o markdown

# json output for tooling
sbom-diff old.json new.json -o json

# filter to specific fields
sbom-diff old.json new.json --only version,license

# license gating
sbom-diff old.json new.json --deny-license GPL-3.0-only
sbom-diff old.json new.json --allow-license MIT --allow-license Apache-2.0
```

### exit codes

| code | meaning |
|------|---------|
| 0 | success |
| 1 | error (invalid input, parse failure, bad command line) |
| 2 | license violation (`--deny-license` or `--allow-license`) |
| 3 | fail-on condition triggered (`--fail-on`) |

see the [project readme](https://github.com/cyberwitchery/sbom-diff) for full cli documentation.

## library usage

use the `Differ` struct directly to integrate into your own tools:

```rust
use sbom_diff::{Differ, Diff, DiffOptions, FieldChange, Field};
use sbom_model::Sbom;

fn compare(old: Sbom, new: Sbom) -> Diff {
    // compare all fields
    let diff = Differ::diff(old.clone(), new.clone(), &DiffOptions::default());

    // or filter to specific fields
    let options = DiffOptions {
        only: vec![Field::Version, Field::License],
        ..DiffOptions::default()
    };
    let diff = Differ::diff(old, new, &options);

    println!("added: {}", diff.added.len());
    println!("removed: {}", diff.removed.len());
    println!("changed: {}", diff.changed.len());

    for change in &diff.changed {
        println!("{}:", change.id);
        for field in &change.changes {
            match field {
                FieldChange::Version(old, new) => {
                    println!("  version: {} -> {}",
                        old.as_deref().unwrap_or("<none>"),
                        new.as_deref().unwrap_or("<none>"));
                }
                FieldChange::License(old, new) => {
                    println!("  license: {:?} -> {:?}", old, new);
                }
                _ => {}
            }
        }
    }

    diff
}
```

check a diff against the cli's gates with a `Policy`:

```rust
use sbom_diff::policy::{FailOn, Policy};
use sbom_diff::DiffOptions;
use sbom_model::Sbom;

fn gate(old: Sbom, new: Sbom) -> bool {
    let policy = Policy {
        fail_on: vec![FailOn::VersionDowngrade],
        deny_licenses: vec!["GPL-3.0-only".into()],
        ..Policy::default()
    };
    for issue in policy.entry_issues() {
        if issue.is_error() {
            eprintln!("error: {issue}");
            return false;
        }
        eprintln!("warning: {issue}");
    }
    let (_diff, violations) = policy.check(old, new, &DiffOptions::default());
    for violation in &violations {
        eprintln!("error: {violation}");
    }
    violations.is_empty()
}
```

## renderers

built-in renderers for common output formats:

```rust
use sbom_diff::{Diff, renderer::{Error, Renderer, RenderOptions, TextRenderer, MarkdownRenderer, JsonRenderer}};
use std::io::stdout;

fn render(diff: &Diff) -> Result<(), Error> {
    let mut out = stdout().lock();
    let opts = RenderOptions::default();

    // plain text (default)
    TextRenderer.render(diff, &opts, &mut out)?;

    // markdown with collapsible sections
    MarkdownRenderer.render(diff, &opts, &mut out)?;

    // json for machine consumption
    JsonRenderer.render(diff, &opts, &mut out)?;

    Ok(())
}
```

## how matching works

components are matched in three passes:

1. **by id**: components with the same `ComponentId` (usually purl) are paired
2. **by purl**: unmatched components whose purls parse are paired on the purl's type, namespace and name, in canonical form, so a version bump pairs whatever the `name` field says; a package listed in several variants (architectures, classifiers, platforms) pairs each with itself only, or with one that names no variant when the other side has none without one, while a go module of a repository only ever pairs with itself
3. **by identity**: what is left, other than the variants kept apart in pass 2, is reconciled by name, ecosystem and purl namespace; a component without a purl matches on name alone

this allows detecting version bumps even when the purl changes (e.g., `pkg:npm/foo@1.0` vs `pkg:npm/foo@2.0`).

## related crates

- [`sbom-model`](https://docs.rs/sbom-model) - the core data model
- [`sbom-model-cyclonedx`](https://docs.rs/sbom-model-cyclonedx) - cyclonedx parser
- [`sbom-model-spdx`](https://docs.rs/sbom-model-spdx) - spdx parser
