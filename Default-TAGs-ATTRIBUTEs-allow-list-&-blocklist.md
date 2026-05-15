# Default TAGs ATTRIBUTEs allow list & blocklist

> **The authoritative current lists live in source.** This page exists to
> orient you, not to enumerate. The static enumeration that used to live here
> referenced DOMPurify v1.0.8 (from 2020) and has not been kept in sync with
> the library.

## Where to look

| What | File on `main` |
| --- | --- |
| HTML allowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `html` |
| SVG allowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `svg` |
| SVG filters allowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `svgFilters` |
| SVG disallowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `svgDisallowed` |
| MathML allowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `mathMl` |
| MathML disallowed tags | [`src/tags.ts`](https://github.com/cure53/DOMPurify/blob/main/src/tags.ts) → `mathMlDisallowed` |
| HTML allowed attributes | [`src/attrs.ts`](https://github.com/cure53/DOMPurify/blob/main/src/attrs.ts) → `html` |
| SVG allowed attributes | [`src/attrs.ts`](https://github.com/cure53/DOMPurify/blob/main/src/attrs.ts) → `svg` |
| MathML allowed attributes | [`src/attrs.ts`](https://github.com/cure53/DOMPurify/blob/main/src/attrs.ts) → `mathMl` |
| XML allowed attributes | [`src/attrs.ts`](https://github.com/cure53/DOMPurify/blob/main/src/attrs.ts) → `xml` |

The arrays are `freeze()`d at module load to prevent mutation by the host
environment.

## How DOMPurify uses these lists

DOMPurify's default behaviour permits the allow-listed tags and attributes
inside the input. Anything not on the allow-list is implicitly removed.

```text
input HTML  →  parse  →  walk DOM  →  for each node:
                                        - if tag not in allow-list → remove
                                        - for each attribute:
                                            - if attr not in allow-list → remove
                                            - if attr value matches a known
                                              dangerous pattern → remove
                                      →  serialize back
```

## Explicit blocklist (`FORBID_TAGS` / `FORBID_ATTR`)

Tags and attributes can be explicitly forbidden via the `FORBID_TAGS` and
`FORBID_ATTR` config options. **These blocklists are empty by default** —
they are additions you make on top of the implicit "anything not on the
allow-list is removed" behaviour.

```js
DOMPurify.sanitize(dirty, {
  FORBID_TAGS: ['style'],
  FORBID_ATTR: ['class', 'id']
});
```

**Blocklists always win over allow-lists.** If a tag or attribute appears in
both, the blocklist wins.

## Data and ARIA attributes

`data-*` and `aria-*` attributes are allowed by default and are controlled
by the `ALLOW_DATA_ATTR` and `ALLOW_ARIA_ATTR` config options
(both default to `true`).

## What's not enumerated on this page (and why)

Earlier versions of this page tried to enumerate the SVG, mathML, svgFilters,
and XML lists in markdown. That enumeration drifted out of sync with the
source within months of being written, and the placeholder `[TBA]` entries
have been there for years. Rather than keep a perpetually-stale duplicate, we
link directly to the source.

If you need a snapshot of these lists for a specific release, the released
tag on GitHub is the authoritative reference:

```
https://github.com/cure53/DOMPurify/blob/<version>/src/tags.ts
https://github.com/cure53/DOMPurify/blob/<version>/src/attrs.ts
```

(For example, [`3.4.3/src/tags.ts`](https://github.com/cure53/DOMPurify/blob/3.4.3/src/tags.ts).)

## Customising the lists at runtime

Most consumers should not need to edit the defaults. If you do:

| Config option | Effect |
| --- | --- |
| `ALLOWED_TAGS: [...]` | **Replace** the allow-list (use sparingly; you take responsibility for the consequences) |
| `ADD_TAGS: [...]` | **Extend** the allow-list with additional tags |
| `FORBID_TAGS: [...]` | Forbid specific tags even if they would otherwise be allowed |
| `ALLOWED_ATTR: [...]` | **Replace** the attribute allow-list |
| `ADD_ATTR: [...]` | **Extend** the attribute allow-list |
| `FORBID_ATTR: [...]` | Forbid specific attributes |
| `ALLOW_DATA_ATTR: false` | Disallow `data-*` attributes |
| `ALLOW_ARIA_ATTR: false` | Disallow `aria-*` attributes |

For the full configuration reference, see the
[main README](https://github.com/cure53/DOMPurify#what-is-supported)
and the [`Config` interface in `src/config.ts`](https://github.com/cure53/DOMPurify/blob/main/src/config.ts).
