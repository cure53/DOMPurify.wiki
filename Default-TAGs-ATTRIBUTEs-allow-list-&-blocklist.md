(**Note:** the following information refer to the [version 1.0.8](https://github.com/cure53/DOMPurify/tree/1.0.8) of the library)

# Default allow-lists/blocklists

DOMPurify default behavior will permit an allow-list of *tags* and *attributes* inside the input.
* check the lists in [*src/tags.js*](https://github.com/cure53/DOMPurify/blob/1.0.8/src/tags.js) and [*src/attrs.js*](https://github.com/cure53/DOMPurify/blob/1.0.8/src/attrs.js)
* what's not in the allow-list is implicitly removed

## Explicit blocklist

If desired, *tag* or *attribute* can be explicitly blocklisted specifying `FORBID_TAGS`/`FORBIT_ATTR` in the sanitizing config. [By default they are empty](https://github.com/cure53/DOMPurify/blob/1.0.8/src/purify.js#L238 "v1.0.8"), hence not considered.

**Note:** [blocklists always win over allow-lists. What's not specified in the allow-lists is being removed by default](https://github.com/cure53/DOMPurify/blob/1.0.8/src/purify.js#L541).

## Implicit blocklist
The following are the lists of defaults that will **not be allowed** by DOMPurify sanitizing:

### HTML Tags

(compare [HTML5 tutorials - All HTML5 Tags](https://www.html-5-tutorial.com/all-html-tags.htm) with [TAGS](https://github.com/cure53/DOMPurify/blob/1.0.8/src/tags.js))

* `applet`
* `base`
* `basefont`
* `command`
* `embed`
* `frame`
* `frameset`
* `iframe`
* `keygen`
* `link`
* `meta`
* `noframes`
* `noscript`
* `object`
* `param`
* `script`
* `title`
* *[this list may be incomplete]*

### HTML Attributes

(compare [MDN HTML attribute reference](https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes) with [ATTRS](https://github.com/cure53/DOMPurify/blob/1.0.8/src/attrs.js))

* `accept-charset`
* `accesskey`
* `allow`
* `async`
* `autocapitalize`
* `autofocus`
* `autoplay`
* `buffered`
* `challenge`
* `charset`
* `code`
* `codebase`
* `content`
* `contenteditable`
* `contextmenu`
* `codebase`
* `content`
* `contenteditable`
* `contextmenu`
* `controls`
* `data`
* `decoding`
* `defer`
* `dirname`
* `draggable`
* `dropzone`
* `form`
* `formaction`
* `http-equiv`
* `icon`
* `importance`
* `itemprop`
* `keytype`
* `kind`
* `language`
* `lazyload`
* `manifest`
* `minlength`
* `muted`
* `ping`
* `sandbox`
* `scoped`
* `slot`
* `spellcheck`
* `srcdoc`
* `srclang`
* `start`
* `target`
* `translate`
* `wrap`
* *[this list may be incomplete]*

**Note:** attributes are blocklisted regardless of their value.

**Note:** `data-*`/`aria-*` attributes [are allowed by default](https://github.com/cure53/DOMPurify/blob/1.0.8/src/purify.js#L242) and controlled by specifying `ALLOW_DATA_ATTR`/`ALLOW_ARIA_ATTR`

### SVG Tags
* *[TBA]*

### SVG Attributes
* *[TBA]*

**Note:** attributes are blocklisted regardless of their value.

### svgFilters Attributes
* *[TBA]*

**Note:** attributes are blocklisted regardless of their value.

### mathMl Tags
* *[TBA]*

### mathMl Attributes
* *[TBA]*

**Note:** attributes are blocklisted regardless of their value.

### XML Attributes
* *[TBA]*

**Note:** attributes are blocklisted regardless of their value.
