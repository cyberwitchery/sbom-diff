# normalization

to ensure stable diffs, the model applies:

1. **id generation**:
   - prefers `purl`.
   - falls back to deterministic hash of name, version, and supplier.

2. **field cleanup**:
   - lowercases hash algorithms and values.
   - sorts license lists.
   - strips the timestamp, tools and authors. the differ compares them first,
     so a metadata change is still reported, and `--fail-on metadata-changed`
     gates on it.

3. **reconciliation**:
   - if `purl` matches but internal `id` differs, components are treated as same entity.
   - otherwise components whose purls parse match on the purl's type, namespace and name, in the canonical form their ids use and whatever their `name` field says; the purl carries the version, so this is what pairs every version bump. `PyYAML` and `pyyaml`, `typing_extensions` and `typing-extensions`, and an npm scope written as a CycloneDX `group` or inside the name (`@angular/core`) pair this way.
   - a package listed in several variants on either side pairs each with itself only, by subpath, `arch`, `classifier`, `platform`, `subdir` and `type` (not for conda, where that is the format of the file): a variant that was dropped and another that came in are a removed and an added component. a component that names no variant, or one for every platform (`noarch`, `all` or `any`), pairs with any of them when the other side has none without one, and reads as a downgrade only against every version there. with one variant per side the two pair whatever they are, so a package that only changed its architecture is one change.
   - go modules of one repository (`#sdk/azcore` and `#sdk/azidentity`) are packages of their own and never pair with each other. the major version that ends a module's path belongs to its version, so `v53.2.0#v53` -> `v63.0.0#v63` is one change.
   - what is left, other than the variants and modules kept apart above, matches by name, ecosystem and purl namespace, so a purl renamed under one component name (`pkg:npm/left-pad` -> `pkg:npm/left-pad-fork`) is a purl change.
   - a component without a purl has no ecosystem or namespace to compare and matches on name alone; a purl without a namespace (`pkg:npm/react`) does not match one with (`pkg:npm/%40types/react`).
   - purls are compared in that canonical form, so `pkg:pypi/PyYAML@6.0` -> `pkg:pypi/pyyaml@6.0` is no purl change, while a version bump still lists its purl difference.
