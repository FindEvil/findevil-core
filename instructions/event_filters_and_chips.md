# Event filters & chips (frontend)

Short guide for adding **field filter chips** next to event data in the **search table Details column** and the **Event Details** sidebar. Read this before touching filter UI.

---

## Concepts (30 seconds)

| Piece | Role |
|--------|------|
| **`FilterableFieldDef`** | Describes one filter: Elasticsearch field name, value extracted from `_source`, label on the chip, and whether the field is a string / number / boolean in ES. |
| **`ARTIFACT_FILTERABLE_FIELDS`** | Map: artifact index key (e.g. `registry`, `evtx`) → array of `FilterableFieldDef`. **This is the single registry** used to build URL filters and ES clauses. |
| **`DETAIL_FIELD_KINDS`** | Built automatically from the registry. Tells the query builder how to build `term` / `wildcard` queries (string vs number vs boolean). |
| **Classic search** | Field filters apply. URL param **`df`** stores rules as JSON: `[{ "f": "field.path", "op": "eq", "v": "value" }]`. |
| **ES\|QL mode** | No `df` filters from chips; chips can still show as **read-only** pills (no filter menu). |

**Rule:** The value you filter on must **exist in Elasticsearch** on that field path. If the index does not map the field, the filter will not match those documents.

---

## Where things live

| What | File |
|------|------|
| Field definitions & `ARTIFACT_FILTERABLE_FIELDS` | `frontend/findevilanalyzer/lib/artifact-filterable-fields.ts` |
| URL `df` + ES clause building | `frontend/findevilanalyzer/lib/field-filters.ts` |
| Search grid **Details** column (chip row) | `frontend/findevilanalyzer/components/SearchResults.tsx` → `renderDetailsColumnCell` |
| Reusable chip row component | `frontend/findevilanalyzer/components/FilterableArtifactChipsRow.tsx` |
| Sidebar row: label + **icon-only** filter + value below | `frontend/findevilanalyzer/components/FilterableSidebarField.tsx` |
| Low-level chip + filter menu | `frontend/findevilanalyzer/components/DetailFieldFilterChip.tsx` |
| Shared **Timestamp** / **System Name** + clock / hostname controls | `frontend/findevilanalyzer/components/EventDetailCommonFields.tsx` |
| Normalize ES index name (streams, aliases) | `frontend/findevilanalyzer/lib/artifacts.tsx` → `resolveArtifactIndexForDetails` |

---

## Two UI patterns (do not mix them up)

### A) Search table — `FilterableArtifactChipsRow`

- Use for the **Details** column when you want **pill label + monospace value + filter** in one horizontal row (may wrap).
- Pass `index="<artifact key>"` (same key as in `ARTIFACT_FILTERABLE_FIELDS`).
- Pass `source={row._source}`, `showFilter={queryLanguageMode === 'classic'}`, `onAddFilter={addFieldFilter}`.

### B) Event Details sidebar — `FilterableSidebarField`

- Use for **one labeled field** (like Registry Type, Key Path, EVTX Event ID).
- **Label row:** field name + small **filter icon** (`iconOnly` chip) when classic mode.
- **Value row:** show the human-readable value **once** in `children` (no duplicate chip text).
- Pass `showFilter={showFieldFilters}` (sidebar already computes this from classic mode + `onAddFieldFilter`).
- Pass `filter={{ esField, filterValue, chipLabel, pillClassName, ariaLabel, onAddFieldFilter: addFieldFilter }}` when the row should be filterable.

**Timestamp / hostname:** use `EventDetailCommonFields`; controls sit **next to the labels** (“Timestamp”, “System Name”), values below.

---

## Adding filters for a **new** artifact (checklist)

1. **Confirm ES mapping** — Know the exact dot-path (e.g. `unmapped.event_id`, `type`, `key_path`).
2. **Add a `FilterableFieldDef[]`** in `artifact-filterable-fields.ts` (copy a similar artifact).
3. **Register** it: `ARTIFACT_FILTERABLE_FIELDS['yourkey'] = YOUR_FILTERABLE_FIELDS`.
4. **Set `esKind`** correctly: `'string'` | `'number'` | `'boolean'` (affects query shape).
5. **Search table:** In `SearchResults.tsx`, `renderDetailsColumnCell` `switch` branch for `yourkey`, return `<FilterableArtifactChipsRow index="yourkey" … />` (plus any icon/layout you need).
6. **Sidebar:** If this artifact has an overview tab, use `FilterableSidebarField` per field **or** one chips row—match existing artifacts (e.g. registry uses sidebar fields; some use a full formatter body).

---

## `FilterableFieldDef` cheat sheet

- **`esField`** — Must match Elasticsearch (e.g. `unmapped.channel`).
- **`filterValue(source)`** — String sent to ES for `term` / wildcard (numbers as string `"4624"` is OK; kind is `'number'`).
- **`chipLabel`** — Short pill text (“Event ID”, “Channel”).
- **`displayValue`** — Optional; shown beside the chip in the **search table** (defaults to `filterValue`).
- **`when`** — Optional; if present and returns `false`, that chip is hidden for that row.
- **`showDisplayBeside: false`** — Chip only, no value beside (e.g. boolean flags).
- **`pillClassName`** — Tailwind classes; **reuse colors** from an existing artifact for consistency (purple/violet/slate/etc.).

---

## Style guide (keep it consistent)

1. **Search Details:** dense row; **chip + value** from `FilterableArtifactChipsRow`.
2. **Sidebar:** **label + filter icon** on first line; **value** alone on second line—**do not** repeat the filterable value as a second full chip row.
3. **Pills:** `text-xs`, light background + contrasting text, dark mode variants (`dark:`) like existing defs.
4. **Accessibility:** Always set a meaningful **`ariaLabel`** that includes the row value for screen readers.

---

## Operators (from `DetailFieldFilterChip`)

Users get: **Equals**, **Not equals**, **Contains**, **Not contains**, **Regex** (same idea as hostname filters). You do not implement these per artifact—they flow through `onAddFieldFilter` → `df` → `fieldFilterRulesToClauses`.

---

## Sanity check before you ship

- [ ] Classic mode: clicking a chip adds a rule and the result set updates.
- [ ] ES\|QL mode: chips are not actionable (or hidden per design)—no broken menus.
- [ ] Filter value matches what is actually indexed (test one document in ES if unsure).

That’s it—extend the registry, wire the artifact key in `SearchResults`, and mirror the sidebar pattern used by **Registry** or **EVTX** for labeled rows.
