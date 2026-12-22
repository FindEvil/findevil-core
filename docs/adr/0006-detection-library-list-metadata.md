# Detection library list is metadata-only

The Detection library froze when the list API returned every rule body and the page parsed and mounted all of them. The list now uses existing columns only (name, type, category, enabled, description); the rule body loads when a Detection is opened; both catalog rows and the packaged-rule sidebar are windowed. We rejected keeping bodies on the list (even with virtualization) and rejected persisting YAML-derived badges for this pass, so opening the page stays cheap without an import backfill.

## Considered Options

- Slim list + windowed rows (chosen)
- Fetch every rule body and only virtualize the DOM
- Persist title, tags, level, and packaged rule count at import so list rows stay rich
