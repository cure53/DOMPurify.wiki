# Attack Classes & Bypass History

This page documents recurring attack classes that DOMPurify and other DOM-based HTML sanitizers have had to withstand: HTML parser mutation, namespace confusion, rawtext breakouts, DOM clobbering, prototype pollution, template-expression reassembly, engine-deferred DOM mutation, and configuration foot-guns.

The examples below are defensive test vectors. They are drawn from DOMPurify’s regression tests, configuration tests, fuzzing work, public advisories, and historical sanitizer research. Not every example is itself a complete historical bypass; some are reduced representatives of a bug class, some pin expected behavior, and some demonstrate unsafe application use.

The purpose of this page is defensive: to help developers understand why these inputs are dangerous, where they bite, and how to test and configure a sanitizer so the relevant classes stay closed.

> These are historical or representative classes documented for defensive testing and education. Treat payloads as regression inputs for your own pipeline. If you find a working bypass against a supported DOMPurify release, report it privately through the project’s security process.

---

## 1. The first rule: sanitized output is context-bound

A sanitizer does not produce “safe bytes” for every possible sink. It produces output that is safe only for the parsing context it was designed and tested for.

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

DOMPurify’s own tests check multiple reinsertion paths, including native `innerHTML`, jQuery `.html()`, and `document.write()` into an iframe. That is not accidental: XSS bugs often live in the gap between the tree the sanitizer inspected and the tree the final sink builds.

**Rule:** sanitize for the exact sink you use, insert without post-processing, and test the live DOM after insertion, not just the returned string.

---

## 2. Mutation XSS: the browser changes the tree

Mutation XSS, or mXSS, happens when markup is parsed into one DOM tree during sanitization but later serializes and reparses into a different, executable tree.

Representative shape:

```html
<svg></p><style><a id="</style><img src=x onerror=alert(1)>"></svg>
```

The sanitizer may inspect a DOM where the dangerous `<img>` is inert, misplaced, or hidden inside foreign-content parsing. After serialization and reinsertion, the browser’s HTML parser may repair the markup differently and materialize an active HTML element.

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

A sanitizer must not rely on “we are inside SVG/MathML, therefore descendants are foreign and inert”. Integration points deliberately switch interpretation.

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

## 6. Foster parenting, nesting, and parser repair

The HTML parser repairs invalid structures. In table contexts, misplaced content can be “foster-parented” outside the location where the source text appeared.

Representative shape:

```html
<table><script>alert(1)</script></table>
```

A DOM-based sanitizer sees the parser-repaired tree, not the literal string. That is usually a strength. But bugs appear when sanitizer logic assumes ancestry, depth, or ownership based on source-order intuition rather than the actual DOM.

Deep nesting also matters:

```html
<table><table><table><table>...
```

This class has two risks:

1. **Security:** nodes may be relocated into places the sanitizer did not expect.
2. **Availability:** adversarial nesting can trigger excessive work unless traversal and depth handling are bounded.

**Defensive invariant:** traversal must operate on the parser-produced tree, enforce depth limits, and remain robust under malformed nesting.

---

## 7. DOM clobbering: markup changes object lookups

DOM clobbering abuses named elements to shadow properties on `document`, `window`, forms, or other host objects.

Classic primitive:

```html
<form id=f>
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

## 8. Cross-realm DOM input and `IN_PLACE`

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

## 9. Template-expression reassembly: `SAFE_FOR_TEMPLATES`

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

## 10. Custom elements and permissive configuration

By default, unknown custom elements should not be allowed. DOMPurify’s `CUSTOM_ELEMENT_HANDLING` option is deliberately restrictive unless the application opts in with `tagNameCheck`, `attributeNameCheck`, and optional customized built-in handling.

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

## 11. Prototype pollution as sanitizer downgrade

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

## 12. Allow-list and block-list precedence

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

## 13. URI scheme confusion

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

## 14. Engine-deferred mutation: `<selectedcontent>`

Some browser features create or refresh DOM subtrees after the sanitizer has already walked them.

The `<selectedcontent>` class is a clean example. In affected browser behavior, the element can clone content from the selected `<option>`. A sanitizer may inspect and clean the clone, but the browser can later refresh that clone from the original option after the sanitizer has already passed that subtree.

Representative shape:

```html
<select>
  <button><selectedcontent></selectedcontent></button>
  <option selected=javascript:1>
    <img src=x onerror=alert(1)>x
  </option>
</select>
```

The key bug is not “this tag is dangerous” in isolation. The key bug is **post-walk re-cloning**: a browser feature can repopulate a subtree after the sanitizer considers it done.

**Defensive invariant:** any element that clones, projects, hydrates, imports, or lazily populates content must either be forbidden by default or followed by a second inspection after the engine settles.

---

## 15. Server-side DOMs: jsdom is part of the TCB

When DOMPurify runs server-side, the DOM implementation is part of the trusted computing base.

A server-side sanitizer is only as accurate as the DOM implementation it uses. Bugs or parser differences in jsdom or any alternative DOM can become sanitizer bypasses even when the sanitizer’s own logic is otherwise correct.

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

## 16. Configuration foot-guns checklist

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
9. **No timeout or stack blow-up** on deep nesting.

---

## Final lesson

Most sanitizer bypasses are not “forgot to remove `<script>`”. They happen at boundaries:

- between one parser and another;
- between HTML, SVG, MathML, XML, and template syntax;
- between string output and DOM output;
- between default config and application-specific config;
- between a clean JavaScript realm and a polluted one;
- between the tree the sanitizer walked and the tree the browser later mutates.

That is the real regression target: not a list of scary tags, but a set of parser, DOM, configuration, and runtime invariants that must remain true across browsers and across time.