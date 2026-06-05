# Attack Classes & Bypass History

This page documents recurring attack classes that DOMPurify and other DOM-based HTML sanitizers have had to withstand: HTML parser mutation, namespace confusion, rawtext breakouts, depth-limit flattening, nesting-based mXSS, DOM clobbering, prototype pollution, template-expression reassembly, engine-deferred DOM mutation, and configuration foot-guns.

The examples below are defensive test vectors. They are drawn from DOMPurify's regression tests, configuration tests, fuzzing work, public advisories, and historical sanitizer research. Not every example is itself a complete historical bypass. Some are reduced representatives of a bug class, some pin expected behavior, and some demonstrate unsafe application use.

The purpose of this page is defensive: to help developers understand why these inputs are dangerous, where they bite, and how to test and configure a sanitizer so the relevant classes stay closed.

> These are historical or representative classes documented for defensive testing and education. Treat payloads as regression inputs for your own pipeline. If you find a working bypass against a supported DOMPurify release, report it privately through the project's security process.

---

## 1. The first rule: sanitized output is context-bound

A sanitizer does not produce safe bytes for every possible sink. It produces output that is safe only for the parsing context it was designed and tested for.

Typical safe contract:

```js
const clean = DOMPurify.sanitize(dirty);
element.innerHTML = clean;
```

Risky contracts:

```js
script.text = clean;                 // JavaScript context, not HTML
element.setAttribute('title', clean); // Attribute context, not HTML
svgElement.innerHTML = clean;         // SVG/XML context mismatch
templateEngine.render(clean);         // Second interpreter after HTML
someLibrary.html(clean);              // Library may mutate or reparse
```

DOMPurify's own tests check multiple reinsertion paths, including native `innerHTML`, jQuery `.html()`, and `document.write()` into an iframe. That is not accidental: XSS bugs often live in the gap between the tree the sanitizer inspected and the tree the final sink builds.

**Rule:** sanitize for the exact sink you use, insert without post-processing, and test the live DOM after insertion, not just the returned string.

---

## 2. Mutation XSS: the browser changes the tree

Mutation XSS, or mXSS, happens when markup is parsed into one DOM tree during sanitization but later serializes and reparses into a different, executable tree.

Representative shape:

```html
<svg></p><style><a id="</style><img src=x onerror=alert(1)>"></svg>
```

The sanitizer may inspect a DOM where the dangerous `<img>` is inert, misplaced, or hidden inside foreign-content parsing. After serialization and reinsertion, the browser's HTML parser may repair the markup differently and materialize an active HTML element.

This is why string comparisons are weak tests:

```js
const clean = DOMPurify.sanitize(payload);

// Weak test: substring checks miss parser mutation and encoding.
console.assert(!clean.includes('onerror'));

// Better test: insert and inspect the resulting DOM.
container.innerHTML = clean;
console.assert(!container.querySelector('[onerror]'));
```

**Defensive invariant:** sanitize, serialize, reparse, and inspect again. That process must not create new active nodes, executable attributes, unsafe URLs, or namespace transitions that the sanitizer did not approve.

---

## 3. Namespace confusion: HTML, SVG, and MathML do not parse the same

HTML, SVG, and MathML use different parsing and namespace rules. An input can move between namespaces through foreign-content boundaries, integration points, and parser error recovery.

Representative payloads:

```html
<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>
```

```html
<svg><p><style><img src=x onerror=alert(1)></style></p></svg>
```

The danger is not that SVG or MathML are inherently unsafe. The danger is that the same bytes can mean different things depending on whether the current node is in the HTML, SVG, or MathML namespace.

Applications that only need HTML should reduce attack surface:

```js
DOMPurify.sanitize(dirty, {
  USE_PROFILES: { html: true }
});
```

**Defensive invariant:** every node must be evaluated with its actual namespace, not just its local tag name.

---

## 4. Integration points: foreign content can re-enter HTML

Some SVG and MathML elements are integration points. They sit inside foreign content but cause descendants to be parsed in an HTML-like way.

Important examples:

```html
<svg><foreignObject>...</foreignObject></svg>
```

```html
<math>
  <annotation-xml encoding="text/html">...</annotation-xml>
</math>
```

Payload shape:

```html
<svg>
  <foreignObject>
    <xmp><img src=x onerror=alert(1)></xmp>
  </foreignObject>
</svg>
```

A sanitizer must not rely on "we are inside SVG/MathML, therefore descendants are foreign and inert". Integration points deliberately switch interpretation.

**Defensive invariant:** integration-point descendants must be walked and filtered as active HTML-capable content.

---

## 5. Rawtext and RCDATA breakouts

Several elements switch the tokenizer into a text-like mode.

Important families:

- RAWTEXT-like: `script`, `style`, `iframe`, `xmp`, `noembed`, `noframes`
- RCDATA-like: `textarea`, `title`
- special-case: `noscript`, whose parsing depends on whether scripting is enabled

The dangerous pattern is a closing tag embedded where the sanitizer or a later wrapper treats it as text, but the final parser treats it as markup.

Examples:

```html
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
```

```html
<textarea><p title="</textarea><img src=x onerror=alert(1)>">
```

```html
<style>
  a[href="</style><img src=x onerror=alert(1)>"] {}
</style>
```

This class is especially sharp when sanitized output is placed into a rawtext or RCDATA wrapper after sanitization. The sanitizer may have produced safe HTML for an HTML sink, but the application changed the sink contract by inserting the result into a text-like parser state.

Server-side parsing adds another wrinkle. In scripting-disabled or server-side DOM environments, `noscript` contents may be parsed differently than in a scripting-enabled browser.

**Defensive invariant:** sanitized HTML must not be treated as safe for arbitrary rawtext or RCDATA wrappers. If an application places sanitized output into such an element, that is a different sink and needs separate tests.

---

## 6. Depth-limit flattening: when source nesting stops meaning ancestry

Deep nesting is not only an availability problem. It can become a security problem when the parser stops preserving the apparent ancestry from the source text.

Browsers and DOM implementations have practical nesting limits. Once such a limit is reached, the parser may continue accepting input, but it no longer keeps adding descendants below the deepest node. Instead, later nodes can be flattened into sibling positions.

Reduced shape:

```html
<svg>
  <svg>
    <svg>
      <!-- repeated until the parser's nesting behavior changes -->
        <style>
          <img src=x onerror=alert(1)>
```

The exact threshold is implementation-dependent and should not be treated as a portable security boundary. Public browser behavior has been discussed around 512 nested nodes, while sanitizer regression suites should also include larger stress thresholds, such as 8192 nested nodes, to catch parser, sanitizer, and runtime differences.

The dangerous property is this:

```text
Source nesting != final DOM ancestry
```

This matters especially for sanitizers because they do not sanitize source text. They sanitize the DOM tree produced by the parser. If extreme nesting causes flattening before, during, or after sanitizer-relevant tree construction, then the sanitizer must still make a safe decision about the resulting tree.

A depth-limit regression test should therefore not merely check that sanitization finishes. It should check that the final inserted DOM is still inert.

```js
function nest(tag, depth, inner) {
  return `<${tag}>`.repeat(depth) + inner + `</${tag}>`.repeat(depth);
}

const payload = nest(
  'svg',
  8192,
  '<style><img src=x onerror=alert(1)></style>'
);

const clean = DOMPurify.sanitize(payload);

const container = document.createElement('div');
container.innerHTML = clean;

console.assert(!container.querySelector('[onerror],[onload],[onclick],[onfocus]'));
console.assert(!container.querySelector('script'));
```

**Defensive invariant:** depth-limit behavior must not create active nodes, executable attributes, unsafe URLs, or namespace surprises in the final inserted DOM. Test both known browser thresholds and deliberately oversized inputs.

---

## 7. Nesting-based mXSS: mutation chains after flattening and repair

Nesting-based mXSS is the exploit class built on top of depth-limit behavior, foreign-content parsing, and parser repair. It is distinct from the depth limit itself.

The relevant pattern is:

1. The browser parses attacker-controlled markup.
2. Deep or malformed nesting causes flattening or repair.
3. Some nodes keep surprising namespace or ancestry properties.
4. DOMPurify walks and sanitizes the DOM it received.
5. The sanitized DOM is serialized back to HTML.
6. The application reparses the sanitized string.
7. The second parse produces a different tree, potentially with active HTML nodes or executable attributes.

Representative shape:

```html
<form>
  <math>
    <mtext>
      <table>
        <mglyph>
          <style>
            <img src=x onerror=alert(1)>
```

The interesting part is not the exact tags. The interesting part is the chain of parser behaviors:

- **depth-limit flattening**, where deeply nested descendants are lifted into shallower positions;
- **namespace-preserving mutation**, where a node is structurally moved but still carries namespace consequences from where it was first parsed;
- **foreign-content interaction**, where SVG or MathML parsing meets HTML parser repair;
- **table, caption, and form repair**, where the stack of open elements is changed in ways that do not match source-text intuition;
- **serialization instability**, where the sanitized DOM stringifies into markup that parses differently the next time;
- **second-order or third-order mutation**, where parse, sanitize, serialize, and parse again still does not expose the final tree soon enough.

Kevin Mizu's DOMPurify research is useful here because it does not treat nesting as a simple "too deep" input. The important observation is that flattening can happen at a time that leaves behind an invalid or surprising DOM tree. Once that tree is serialized and parsed again, the browser may repair it into a new shape.

Bad test:

```js
const clean = DOMPurify.sanitize(payload);
console.assert(!clean.includes('onerror'));
```

Better test:

```js
const clean = DOMPurify.sanitize(payload);

const container = document.createElement('div');
container.innerHTML = clean;

console.assert(!container.querySelector('[onerror],[onload],[onclick],[onfocus]'));
console.assert(!container.querySelector('script'));
```

Better still: test the round trip explicitly.

```js
const clean1 = DOMPurify.sanitize(payload);

const first = document.createElement('div');
first.innerHTML = clean1;

const serialized = first.innerHTML;

const second = document.createElement('div');
second.innerHTML = serialized;

console.assert(!second.querySelector('[onerror],[onload],[onclick],[onfocus]'));
console.assert(!second.querySelector('script'));
```

For this class, single-pass DOM inspection is not enough. The sanitizer must be safe across the lifecycle the application actually uses:

```text
parse -> sanitize -> serialize -> insert -> parse again
```

**Defensive invariant:** sanitized output must remain safe after flattening, parser repair, serialization, and reparsing. Nesting-based mXSS tests should combine deep nesting with SVG/MathML, table/caption/form repair, and at least one full reparse of the sanitized output.

---

## 8. Where DOM-only sanitization is not enough

DOMPurify is a DOM-based sanitizer, but some attack classes cannot be fixed by a DOM walk alone.

That sounds uncomfortable, but it follows from the sanitizer's own trust boundary:

```text
source string -> browser parser -> DOM tree -> sanitizer walk -> serialization
```

The sanitizer does not receive the parser's token stream. It receives the DOM tree after the browser has already applied error recovery, namespace switching, foster parenting, form repair, depth-limit behavior, and other tree-construction rules.

For many attacks, that is exactly what we want: sanitize the tree the browser actually built. But for some mXSS classes, the DOM is already too late. The security-relevant fact may have existed only in the source string or in parser state that the DOM API does not expose.

Examples:

- **Depth-limit flattening:** after extreme nesting, the final DOM no longer proves how deeply nested the source text was.
- **Multi-parse mXSS:** the first DOM tree can serialize into a string that reparses into a different tree.
- **Rawtext/RCDATA breakouts:** dangerous closing tags can be hidden inside attribute values until the output is placed into a different text-like parser state.
- **Comment and attribute smuggling:** markup-like byte sequences inside attributes can become meaningful only after serialization and another parse.

This is where narrow string-level guards are legitimate. They are not a replacement for DOM sanitization, and they are not an attempt to parse HTML with regular expressions. They are pre-parser or pre-serializer tripwires for patterns that the DOM cannot faithfully represent after parsing.

In other words:

```text
DOM walk: remove dangerous nodes and attributes from the tree.
Lexical guard: reject or neutralize source shapes that make the tree unstable.
```

A depth cap implemented only by walking the DOM is useful, but it cannot fully answer the question "how deeply nested was the original source?" once the parser has already flattened the tree. For that class, the sanitizer needs an independent guard before or around parsing, and tests must include deliberately oversized nesting thresholds.

This is the sad but honest lesson:

```text
Do not use regex to sanitize HTML.
Do use narrow lexical checks to reject inputs whose parser state cannot be safely recovered from the DOM.
```

There is no general HTML sanitizer regex. But there may be one very specific regex to rule one very specific parser-mutation class.

**Defensive invariant:** DOM sanitization must be complemented by narrowly scoped source-level or attribute-value guards for parser-state hazards that are lost after parsing. Those guards should be simple, auditable, fail-closed, and covered by regression tests at known parser-depth and multi-parse thresholds.

---

## 9. The SAFE_FOR_XML attribute regex: the regex that admits the boundary

DOMPurify's `SAFE_FOR_XML` handling contains an intentionally narrow regex in attribute sanitization. At the time of writing, the relevant check in `purify.ts` looks like this:

```ts
/* Work around a security issue with comments inside attributes */
if (
  SAFE_FOR_XML &&
  regExpTest(
    /((--!?|])>)|<\/(style|script|title|xmp|textarea|noscript|iframe|noembed|noframes)/i,
    value
  )
) {
  _removeAttribute(name, currentNode);
  continue;
}
```

This is not DOMPurify trying to sanitize HTML with a regex. It is an attribute-value tripwire for sequences that are dangerous precisely because the DOM abstraction is no longer enough.

The regex catches two broad families:

```text
((--!?|])>)
```

This catches comment / declaration / CDATA-ish closers such as `-->`, `--!>`, and `]>`.

```text
<\/(style|script|title|xmp|textarea|noscript|iframe|noembed|noframes)
```

This catches rawtext and RCDATA closing tags inside attribute values.

Those strings are dangerous in attribute values because a later serialization and reparse can move them from "just attribute text" into "parser control syntax". In other words, they are not dangerous because the current DOM attribute executes. They are dangerous because they can become syntax in a later parser state.

Representative shape:

```html
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
```

At the moment the sanitizer sees an attribute, `</noscript>` is only text. But if sanitized output is later inserted into a `noscript` context, the same bytes can terminate that context and let the following `<img>` parse as markup.

The same idea applies to other rawtext and RCDATA wrappers:

```html
<textarea><p title="</textarea><img src=x onerror=alert(1)>">
```

```html
<style>
  a[href="</style><img src=x onerror=alert(1)>"] {}
</style>
```

The regex therefore encodes a pragmatic boundary:

```text
If an attribute value contains parser-control syntax that can break out of a later text-like context, remove the attribute.
```

That is not elegant, but it is honest. The DOM cannot tell us enough about all future parser states. A small lexical guard is the right tool for this specific edge.

Security consequences:

- `SAFE_FOR_XML: true` keeps this guard enabled.
- `SAFE_FOR_XML: false` disables this family of protection.
- Disabling it is only reasonable for tightly constrained HTML-only use where SVG, MathML, XML-like parsing, and rawtext/RCDATA reinsertion hazards are out of scope.
- If sanitized output is ever reinserted into `style`, `title`, `textarea`, `xmp`, `noscript`, `iframe`, `noembed`, or `noframes`-like contexts, this guard matters.

**Defensive invariant:** attribute values must not be allowed to carry parser-control syntax that can become active only after serialization and reinsertion. This is a legitimate lexical check, not a general regex-based sanitizer.

---

## 10. Foster parenting and parser repair

Foster parenting is a specific HTML parser repair rule, mostly relevant around tables. It overlaps with nesting-based mXSS, but it should not be merged with depth-limit flattening.

Representative shape:

```html
<table><script>alert(1)</script></table>
```

The parser may move misplaced content outside the table structure. A DOM-based sanitizer sees the repaired tree, not the literal source string. That is usually a strength, but bugs appear when sanitizer logic assumes ancestry, ownership, or context based on where markup appeared in the original string.

This is related to nesting-based mXSS because both involve parser repair, but the mechanisms are different:

```text
Depth-limit flattening: too much nesting changes ancestry.
Nesting-based mXSS: flattening/repair plus serialization creates a new tree.
Foster parenting: table insertion rules relocate misplaced nodes.
```

**Defensive invariant:** sanitizer traversal must operate on the parser-produced tree, not on source-text intuition. Misnested table, form, SVG, and MathML content must be tested after insertion into the real sink.

---

## 11. DOM clobbering: markup changes object lookups

DOM clobbering abuses named elements to shadow properties on `document`, `window`, forms, or other host objects.

Classic primitive:

```html
<form>
  <input name=nodeName>
</form>
```

If sanitizer internals read security-sensitive properties through instance lookups, attacker-created nodes can interfere with assumptions:

```js
node.nodeName
node.parentNode
node.attributes
node.removeChild
```

A clobbered property is usually a node reference, not an arbitrary string, but that can still confuse logic, cause exceptions, or skip cleanup.

DOMPurify has specific controls for this family:

```js
DOMPurify.sanitize(dirty, {
  SANITIZE_DOM: true
});
```

For stronger isolation of user-controlled `id` and `name` attributes:

```js
DOMPurify.sanitize(dirty, {
  SANITIZE_NAMED_PROPS: true
});
```

`SANITIZE_NAMED_PROPS` prefixes named properties, for example by turning user-supplied names into a safer `user-content-*` form.

**Defensive invariant:** sanitizer internals must use cached, realm-safe prototype accessors for security-critical DOM properties and must not trust named properties on live instances.

---

## 12. Cross-realm DOM input and IN_PLACE

String input and DOM-node input have different risk profiles.

With string input:

```js
DOMPurify.sanitize(dirty);
```

DOMPurify controls parsing.

With DOM input:

```js
DOMPurify.sanitize(node, {
  IN_PLACE: true
});
```

The caller supplies live nodes. Those nodes may come from another realm, such as an iframe, where constructors and prototypes differ:

```js
const iframeNode = iframe.contentDocument.createElement('a');
iframeNode.href = 'javascript:alert(1)';

DOMPurify.sanitize(iframeNode, {
  IN_PLACE: true
});
```

Naive checks such as `node instanceof Element` can fail across realms. Live nodes may also contain shadow roots, clobbered names, or unexpected getters installed by hostile application code.

**Defensive invariant:** classify nodes by DOM capability and safe accessors, not by same-realm constructors. Walk attached shadow roots and reject disallowed root nodes such as `script` or `iframe`.

---

## 13. Template-expression reassembly: SAFE_FOR_TEMPLATES

`SAFE_FOR_TEMPLATES` is meant to strip template syntax such as:

```text
{{ ... }}
${ ... }
<% ... %>
```

This mode exists for applications that feed sanitized HTML into a client-side template engine, but it should be treated as a last resort. The safer design is to avoid passing user-controlled HTML through a second template interpreter at all.

The subtle bug class is that a template expression can be split across multiple text nodes, then reassembled after disallowed elements are removed or after `normalize()` merges adjacent text nodes.

Representative shape:

```html
<div id=app>{<foo></foo>{constructor.constructor("alert(1)")()}<foo></foo>}</div>
```

Before removal, no single text node contains `{{...}}`. After `<foo>` is removed, adjacent text nodes can join into:

```html
{{constructor.constructor("alert(1)")()}}
```

A related pitfall is return mode. Scrubbing that only runs on the final serialized string can miss `RETURN_DOM`, `RETURN_DOM_FRAGMENT`, or `IN_PLACE` flows.

**Defensive invariant:** template scrubbing must happen after node removal and text-node merging for every return path: string, DOM, fragment, and in-place.

---

## 14. Custom elements and permissive configuration

By default, unknown custom elements should not be allowed. DOMPurify's `CUSTOM_ELEMENT_HANDLING` option is deliberately restrictive unless the application opts in with `tagNameCheck`, `attributeNameCheck`, and optional customized built-in handling.

Risky shape:

```js
DOMPurify.sanitize(dirty, {
  CUSTOM_ELEMENT_HANDLING: {
    tagNameCheck: /.*/,
    attributeNameCheck: /.*/,
    allowCustomizedBuiltInElements: true
  }
});
```

That kind of configuration turns custom elements into a broad escape hatch. Even if the custom element itself is inert, arbitrary attributes, lifecycle behavior, framework hydration, or later application logic may make it dangerous.

Safer shape:

```js
DOMPurify.sanitize(dirty, {
  CUSTOM_ELEMENT_HANDLING: {
    tagNameCheck: /^my-widget$/,
    attributeNameCheck: (attr, tag) =>
      tag === 'my-widget' && ['data-id', 'aria-label'].includes(attr),
    allowCustomizedBuiltInElements: false
  }
});
```

**Defensive invariant:** custom-element allow-lists should be narrow, tag-specific, and must not bypass URI, event-handler, namespace, or forbidden-tag checks.

---

## 15. Prototype pollution as sanitizer downgrade

A sanitizer must assume the surrounding JavaScript environment may already be compromised by prototype pollution.

Prototype pollution can turn an application bug elsewhere into a sanitizer downgrade if internal config objects inherit attacker-controlled properties.

Representative shape:

```js
// Pollution happens elsewhere in the application.
Object.prototype.tagNameCheck = /.*/;
Object.prototype.attributeNameCheck = /.*/;

// Later:
const clean = DOMPurify.sanitize(
  '<x-x autofocus tabindex=0 onfocus=alert(1)>'
);
```

The exact exploitability depends on the sanitizer version and internal config handling. The general class is clear: security decisions must not read inherited values from polluted prototypes.

Related prototype-pollution classes can affect custom-element handling, profile handling, depth checks, and other internal defaults.

**Defensive invariant:** internal config objects must use null prototypes or own-property checks. Security decisions must never read inherited properties from attacker-controllable prototypes.

---

## 16. Allow-list and block-list precedence

Configuration flags are part of the attack surface.

A particularly sharp class is predicate-based allow-listing:

```js
DOMPurify.sanitize('<iframe src="https://evil.example"></iframe>', {
  ADD_TAGS: () => true,
  FORBID_TAGS: ['iframe']
});
```

The defensive rule is simple:

```text
FORBID_* must always win over ADD_*.
```

This applies even when `ADD_TAGS` or `ADD_ATTR` are functions.

Bad design:

```js
if (config.ADD_TAGS(tagName)) {
  allowNode(node);
}
```

Better design:

```js
if (isForbidden(tagName)) {
  removeNode(node);
} else if (isDefaultAllowed(tagName) || isExplicitlyAdded(tagName)) {
  allowNode(node);
}
```

**Defensive invariant:** user-supplied predicates may add only after all hard block-lists, namespace checks, URI checks, and event-handler checks have run.

---

## 17. URI scheme confusion

URI-bearing attributes are dangerous because execution may be hidden in a value, not in a tag name.

Examples:

```html
<a href="javascript:alert(1)">click</a>
```

```html
<math><mi xlink:href="data:x,<script>alert(1)</script>"></mi></math>
```

Sensitive URI-related configuration includes:

```js
ALLOW_UNKNOWN_PROTOCOLS
ADD_URI_SAFE_ATTR
ALLOWED_URI_REGEXP
ADD_DATA_URI_TAGS
```

Risky shape:

```js
DOMPurify.sanitize(dirty, {
  ALLOW_UNKNOWN_PROTOCOLS: true
});
```

Risky shape:

```js
DOMPurify.sanitize(dirty, {
  ADD_URI_SAFE_ATTR: ['data-target']
});
```

If an application later reads `data-target` as a URL and navigates to it, the sanitizer cannot know that this custom attribute has become a URL sink.

**Defensive invariant:** adding an attribute to an allow-list must not skip URI validation. URI checks must run after entity, whitespace, control-character, and template normalization.

---

## 18. Engine-deferred mutation: selectedcontent

Some browser features create or refresh DOM subtrees after the sanitizer has already walked them.

The `selectedcontent` class is a clean example. In affected browser behavior, the element can clone content from the selected `<option>`. A sanitizer may inspect and clean the clone, but the browser can later refresh that clone from the original option after the sanitizer has already passed that subtree.

Representative shape:

```html
<select>
  <button><selectedcontent></selectedcontent></button>
  <option selected=javascript:1>
    <img src=x onerror=alert(1)>x
  </option>
</select>
```

The key bug is not "this tag is dangerous" in isolation. The key bug is **post-walk re-cloning**: a browser feature can repopulate a subtree after the sanitizer considers it done.

**Defensive invariant:** any element that clones, projects, hydrates, imports, or lazily populates content must either be forbidden by default or followed by a second inspection after the engine settles.

---

## 19. Server-side DOMs: jsdom is part of the TCB

When DOMPurify runs server-side, the DOM implementation is part of the trusted computing base.

A server-side sanitizer is only as accurate as the DOM implementation it uses. Bugs or parser differences in jsdom or any alternative DOM can become sanitizer bypasses even when the sanitizer's own logic is otherwise correct.

This matters because server-side parsing can differ from browser parsing. `noscript` is a common example: in some server-side or scripting-disabled contexts, its contents may parse as HTML rather than inert text.

Bad assumption:

```text
It passed in Chrome, so the server-side sanitizer is safe.
```

Better assumption:

```text
The exact deployed DOM implementation must be tested.
```

**Defensive invariant:** test the same DOM implementation you deploy. Browser tests do not automatically prove jsdom safety, and jsdom tests do not automatically prove browser safety.

---

## 20. Configuration foot-guns checklist

Before accepting a non-default configuration, require a reason for every one of these:

```js
SAFE_FOR_XML: false
SAFE_FOR_TEMPLATES: true
ALLOW_UNKNOWN_PROTOCOLS: true
ADD_URI_SAFE_ATTR: [...]
ADD_DATA_URI_TAGS: [...]
ALLOWED_URI_REGEXP: /.../
ADD_TAGS: [...]
ADD_TAGS: () => ...
ADD_ATTR: [...]
ADD_ATTR: () => ...
CUSTOM_ELEMENT_HANDLING: {...}
SANITIZE_DOM: false
SANITIZE_NAMED_PROPS: false
WHOLE_DOCUMENT: true
RETURN_DOM: true
RETURN_DOM_FRAGMENT: true
IN_PLACE: true
NAMESPACE: '...'
PARSER_MEDIA_TYPE: '...'
```

General review questions:

1. Does this flag widen the tag allow-list?
2. Does it widen the attribute allow-list?
3. Does it affect URI validation?
4. Does it change the output type?
5. Does it change the parsing namespace or media type?
6. Does it disable DOM clobbering protection?
7. Does it make sanitized output flow into another interpreter?
8. Does it rely on a framework-specific assumption?
9. Does it disable lexical guards that compensate for DOM parser information loss?

**Rule:** secure defaults are the product. Configuration is where many application-specific bypasses are born.

---

## How to test sanitizer safety

For each payload class, test behavior through the actual sinks your product uses.

Minimum harness:

```js
function assertNoActiveContent(root) {
  console.assert(!root.querySelector('script'));
  console.assert(!root.querySelector('[onerror],[onload],[onclick],[onfocus]'));
  console.assert(!root.querySelector('a[href^="javascript:" i]'));
  console.assert(!root.querySelector('iframe, object, embed'));
}
```

String-output test:

```js
const clean = DOMPurify.sanitize(dirty);

const container = document.createElement('div');
container.innerHTML = clean;

assertNoActiveContent(container);
```

Multi-sink test:

```js
const clean = DOMPurify.sanitize(dirty);

const sinks = [
  html => {
    const d = document.createElement('div');
    d.innerHTML = html;
    return d;
  },

  html => {
    const t = document.createElement('template');
    t.innerHTML = html;
    return t.content;
  },

  html => {
    const iframe = document.createElement('iframe');
    document.body.appendChild(iframe);
    iframe.contentDocument.write(html);
    return iframe.contentDocument;
  }
];

for (const sink of sinks) {
  const dom = sink(clean);
  assertNoActiveContent(dom);
}
```

Test these invariants:

1. **No executable attributes** after insertion.
2. **No unsafe URLs** after URL normalization.
3. **No disallowed tags** after parser repair.
4. **No namespace surprise** after serialization and reparsing.
5. **No template expressions** after text-node merging.
6. **No clobbering names** when named-property isolation is expected.
7. **No prototype-pollution downgrade** when `Object.prototype` is polluted.
8. **No deferred clone resurrection** after engine features settle.
9. **No depth-limit flattening bypass** at implementation thresholds such as 512 and 8192 nested nodes.
10. **No rawtext/RCDATA attribute breakout** through values containing parser-control syntax.
11. **No timeout or stack blow-up** on adversarial nesting.

---

## Final lesson

Most sanitizer bypasses are not "forgot to remove `<script>`". They happen at boundaries:

- between one parser and another;
- between HTML, SVG, MathML, XML, and template syntax;
- between string output and DOM output;
- between default config and application-specific config;
- between a clean JavaScript realm and a polluted one;
- between the tree the sanitizer walked and the tree the browser later mutates;
- between what the DOM can represent and what the source string made the parser do.

That is the real regression target: not a list of scary tags, but a set of parser, DOM, configuration, lexical-guard, and runtime invariants that must remain true across browsers and across time.