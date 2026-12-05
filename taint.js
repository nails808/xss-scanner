// DOM source-to-sink taint shim (round 5, v1).
//
// Injected with page.add_init_script before the page loads. Hooks DOM
// sources and dangerous sinks, and records every event whose value
// contains the probe token in window.__taint_flows. Recording only:
// values are passed through unchanged, nothing is blocked or
// rewritten. Every hook is try/catch-guarded, so a hooking failure
// can never break the page.
//
//   __TAINT_TOKEN__ is replaced by the scanner with the probe token
//   (the fragment marker, or the query probe value) before injection.
//   The check is done on the raw value and on its decodeURIComponent
//   form, so a percent-encoded reflection still correlates.
//
// Chromium quirk (found by testing): location.hash, location.search
// and location.href are own properties of the window.location
// instance and are NON-CONFIGURABLE, so they cannot be hooked at
// all, and location.assign/replace are non-writable. Those two
// sources are therefore attributed lazily: when a sink fires with
// the token, the shim checks whether location.hash / location.search
// currently contain the token and records them as sources first.
// That is sound for this scanner because the probe token exists
// nowhere except the URL — a sink can only receive it from a URL
// source. window.name is an own (configurable) property of window
// itself, so it is hooked on window, not on Window.prototype.
//
// v1 scope: correlation is by token + timing on one page load. There
// is NO propagation tracking through string operations: a source
// read and a later sink call carrying the same token is the flow.
// Known limits: wrapping eval turns direct eval into indirect eval
// (global scope); location.href / assign / replace cannot be hooked
// (see above); localStorage/sessionStorage property access
// (localStorage.foo) is not hooked, only getItem(); window.onmessage
// is not hooked, only addEventListener("message", ...).
(function () {
  try {
    if (window.__taint_flows) return; // already installed
    var TOKEN = "__TAINT_TOKEN__";
    var flows = [];
    window.__taint_flows = flows;
    var seenSources = {};

    function hasToken(v) {
      try {
        if (typeof v !== "string") return false;
        if (v.indexOf(TOKEN) !== -1) return true;
        try {
          if (decodeURIComponent(v).indexOf(TOKEN) !== -1) return true;
        } catch (e) {}
        return false;
      } catch (e) { return false; }
    }

    // value is stored as a prefix only (first 200 chars), so the
    // report stays small and page content is not exfiltrated.
    function rec(kind, name, value) {
      try {
        flows.push({kind: kind, name: name,
                    value: String(value).slice(0, 200)});
      } catch (e) {}
    }

    function src(name, value) {
      try {
        if (hasToken(value)) {
          seenSources[name] = true;
          rec("source", name, value);
        }
      } catch (e) {}
    }

    // location.hash / location.search are non-configurable in
    // Chromium and cannot be hooked: when a sink fires with the
    // token, attribute the URL sources that currently contain it
    // (recorded before the sink event, so ordering is preserved).
    // The recorded value is the decoded form when decoding works,
    // so it matches the token the same way the sink value does.
    function noteUrlSources() {
      try {
        var h = null, s = null;
        try { h = window.location.hash; } catch (e) {}
        try { s = window.location.search; } catch (e) {}
        if (typeof h === "string" && hasToken(h) &&
            !seenSources["location.hash"]) {
          seenSources["location.hash"] = true;
          var hv = h;
          try { hv = decodeURIComponent(h); } catch (e) {}
          rec("source", "location.hash", hv);
        }
        if (typeof s === "string" && hasToken(s) &&
            !seenSources["location.search"]) {
          seenSources["location.search"] = true;
          var sv = s;
          try { sv = decodeURIComponent(s); } catch (e) {}
          rec("source", "location.search", sv);
        }
      } catch (e) {}
    }

    function sink(name, value) {
      try {
        if (!hasToken(value)) return;
        noteUrlSources();
        rec("sink", name, value);
      } catch (e) {}
    }

    // Walk the prototype chain from root to find where the accessor
    // actually lives (e.g. window.name is an own property of window,
    // document.URL lives on Document.prototype). Non-configurable
    // accessors are skipped, not forced.
    function findAccessor(root, prop) {
      var o = root, depth = 0;
      while (o && depth < 10) {
        var d = Object.getOwnPropertyDescriptor(o, prop);
        if (d) return {holder: o, desc: d};
        o = Object.getPrototypeOf(o); depth++;
      }
      return null;
    }

    function hookGetter(root, prop, name) {
      try {
        var found = findAccessor(root, prop);
        if (!found) return;
        var desc = found.desc;
        if (typeof desc.get !== "function" || !desc.configurable) return;
        var origGet = desc.get;
        Object.defineProperty(found.holder, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get: function () {
            var v;
            try { v = origGet.call(this); } catch (e) { return undefined; }
            src(name, v);
            return v;
          },
          set: desc.set
        });
      } catch (e) {}
    }

    function hookSetter(root, prop, name) {
      try {
        var found = findAccessor(root, prop);
        if (!found) return;
        var desc = found.desc;
        if (typeof desc.set !== "function" || !desc.configurable) return;
        var origSet = desc.set;
        Object.defineProperty(found.holder, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get: desc.get,
          set: function (v) {
            sink(name, v);
            return origSet.call(this, v);
          }
        });
      } catch (e) {}
    }

    function hookMethod(root, name, sinkName, argIndex) {
      try {
        var o = root, depth = 0, holder = null;
        while (o && depth < 10) {
          var d = Object.getOwnPropertyDescriptor(o, name);
          if (d && typeof d.value === "function") { holder = o; break; }
          o = Object.getPrototypeOf(o); depth++;
        }
        if (!holder) return;
        var desc = Object.getOwnPropertyDescriptor(holder, name);
        if (!desc || desc.writable === false) return;
        var orig = desc.value;
        holder[name] = function () {
          try {
            var a = arguments[argIndex];
            if (typeof a === "string") sink(sinkName, a);
          } catch (e) {}
          return orig.apply(this, arguments);
        };
      } catch (e) {}
    }

    // --- sources ---
    // location.hash / location.search are attempted here but are
    // non-configurable in Chromium, so the hook is skipped and the
    // lazy attribution in sink() covers them instead.
    hookGetter(window.location, "hash", "location.hash");
    hookGetter(window.location, "search", "location.search");
    hookGetter(document, "URL", "document.URL");
    hookGetter(document, "referrer", "document.referrer");
    hookGetter(document, "cookie", "document.cookie");
    hookGetter(window, "name", "window.name");

    try {
      var origGetItem = Storage.prototype.getItem;
      Storage.prototype.getItem = function (key) {
        var v;
        try { v = origGetItem.call(this, key); } catch (e) { return null; }
        try {
          var label = this === window.localStorage ? "localStorage"
            : this === window.sessionStorage ? "sessionStorage" : "storage";
          src(label, v);
        } catch (e) {}
        return v;
      };
    } catch (e) {}

    try {
      var origAddEL = window.addEventListener;
      window.addEventListener = function (type, listener, options) {
        if (type === "message" && typeof listener === "function") {
          var wrapped = function (ev) {
            try {
              if (ev && typeof ev.data === "string") src("postMessage", ev.data);
            } catch (e) {}
            return listener.call(this, ev);
          };
          return origAddEL.call(this, type, wrapped, options);
        }
        return origAddEL.apply(this, arguments);
      };
    } catch (e) {}

    // --- sinks ---
    hookSetter(Element.prototype, "innerHTML", "innerHTML");
    hookSetter(Element.prototype, "outerHTML", "outerHTML");
    hookSetter(HTMLScriptElement.prototype, "src", "script.src");
    // location.href is non-configurable in Chromium: skipped, and
    // noted as a limit (see header).
    hookSetter(window.location, "href", "location.href");

    try {
      var origWrite = Document.prototype.write;
      Document.prototype.write = function () {
        try {
          for (var i = 0; i < arguments.length; i++) {
            if (typeof arguments[i] === "string") sink("document.write", arguments[i]);
          }
        } catch (e) {}
        return origWrite.apply(this, arguments);
      };
    } catch (e) {}
    try {
      var origWriteln = Document.prototype.writeln;
      Document.prototype.writeln = function () {
        try {
          for (var i = 0; i < arguments.length; i++) {
            if (typeof arguments[i] === "string") sink("document.writeln", arguments[i]);
          }
        } catch (e) {}
        return origWriteln.apply(this, arguments);
      };
    } catch (e) {}

    hookMethod(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
    // location.assign / replace are non-writable in Chromium: the
    // hook is skipped when the descriptor says so.
    hookMethod(window.location, "assign", "location.assign", 0);
    hookMethod(window.location, "replace", "location.replace", 0);

    try {
      var origEval = window.eval;
      window.eval = function (code) {
        try { if (typeof code === "string") sink("eval", code); } catch (e) {}
        return origEval.call(window, code);
      };
    } catch (e) {}

    try {
      var OrigFunction = window.Function;
      window.Function = function () {
        try {
          for (var i = 0; i < arguments.length; i++) {
            if (typeof arguments[i] === "string") sink("Function", arguments[i]);
          }
        } catch (e) {}
        return OrigFunction.apply(null, arguments);
      };
    } catch (e) {}

    try {
      var origSetTimeout = window.setTimeout;
      window.setTimeout = function (fn, delay) {
        try { if (typeof fn === "string") sink("setTimeout", fn); } catch (e) {}
        return origSetTimeout.apply(this, arguments);
      };
    } catch (e) {}
    try {
      var origSetInterval = window.setInterval;
      window.setInterval = function (fn, delay) {
        try { if (typeof fn === "string") sink("setInterval", fn); } catch (e) {}
        return origSetInterval.apply(this, arguments);
      };
    } catch (e) {}
  } catch (e) {}
})();
