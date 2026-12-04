"""The JS layer of the DOM engine: init script, carrier shapes, knobs.

Split out of ``dom_engine.py`` (Phase 417) so the engine file describes
behaviour instead of hosting 600 lines of JavaScript.  Nothing here has
a patched call site: these are strings and numbers the analyzer reads.
"""
from __future__ import annotations

import json
import re


def _init_script(marker: str) -> str:
    """JS instrumented before page scripts: wraps sinks, records marker hits.

    Phase 226: ``hit()`` no longer fires its own ``alert(MARKER)``.  That
    self-alert was the "hard proof" the whole engine's execution claim
    rested on -- the instrumentation proving its own observation.  It made
    a sanitized page (marker arrives as inert text) indistinguishable from
    a page where attacker code ran.  Execution is now measured by the
    page's OWN dialogs during the carrier wave (see ``analyze`` and
    ``_try_carriers``); this script only records delivery.
    """
    return r"""
(function(){
  var MARKER = "__MARKER__";
  window.__xss_dom_hits = [];
  function hit(sink, snippet){
    var row = {sink: sink, snippet: String(snippet||'').slice(0,200),
               via: window.__xss_pm_dispatching ? 'postmsg'
                    : (window.__xss_dispatching ? 'interaction' : 'auto')};
    window.__xss_dom_hits.push(row);
    // Phase 317: navigation sinks (Object.assign(location,{href}) etc.) kill
    // the document the moment they fire -- the in-window array dies with it.
    // Mirror to sessionStorage: same-origin navigation survives, and the
    // reader slices by what it already consumed.
    try {
      var prev = [];
      try { prev = JSON.parse(sessionStorage.getItem('__xss_dom_hits') || '[]'); } catch(e){}
      prev.push(row);
      sessionStorage.setItem('__xss_dom_hits', JSON.stringify(prev));
    } catch(e){}
  }
  // Phase 144: do NOT require a primitive string.  Angular (Trusted Types)
  // hands the innerHTML setter a TrustedHTML wrapper -- typeof is 'object',
  // not 'string' -- so the old check answered "no marker" while the marker
  // was sitting in String(v) all along.  On such a page EVERY innerHTML
  // assignment is an object, so this silently disabled the sink for the
  // whole DOM engine.  Found on OWASP Juice Shop: the hash-routed marker
  // demonstrably reached <span id="searchValue">, the hook demonstrably
  // worked on a manual assignment, and the hit log still read zero.
  // Coercing via String() is what the browser itself does before parsing the
  // value, so a toString() match is a genuine match.
  function has(v){
    if (v == null) return false;
    if (typeof v === 'string') return v.indexOf(MARKER) !== -1;
    try { return String(v).indexOf(MARKER) !== -1; } catch(e) { return false; }
  }

  // innerHTML / outerHTML setters
  ['innerHTML','outerHTML'].forEach(function(prop){
    try {
      var d = Object.getOwnPropertyDescriptor(Element.prototype, prop);
      if (d && d.set){
        var o = d.set;
        Object.defineProperty(Element.prototype, prop, {
          configurable: true, get: d.get,
          set: function(v){ if (has(v)) hit('Element.'+prop, v); return o.call(this, v); }
        });
      }
    } catch(e){}
  });

  // insertAdjacentHTML
  if (Element.prototype.insertAdjacentHTML){
    var oIAH = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function(p, t){
      if (has(t)) hit('insertAdjacentHTML', t);
      return oIAH.call(this, p, t);
    };
  }

  // Phase 163: URL property sinks.  Phase 167 CORRECTED the list by MEASURING
  // executability instead of assuming it (benchmark/sink_execution.py, headless
  // Chromium; the sentinel is document.title and every shape below runs in the
  // SAME document, so a silent sentinel is real evidence):
  //
  //   iframe.src = 'javascript:...'    -> EXECUTES
  //   iframe.src = 'data:text/html,...'-> inconclusive (opaque origin cannot
  //                                       report), so not claimed here
  //   embed.src / object.data, javascript: or data:text/html -> does NOT
  //                                       execute
  //   a.href = 'javascript:...'        -> does NOT execute, not even on a
  //                                       trusted click in this harness
  //
  // Phase 163 shipped embed/object in this list labelled "executes with no
  // activation", having measured only iframe.src; the engine then reported
  // "(marker executed)" for shapes that execute nothing.  Guarded by URL scheme
  // as well: a plain http src carrying the marker is not a vulnerability.
  var URL_SINKS = [
    [window.HTMLIFrameElement, 'src', 'iframe.src']
  ];
  URL_SINKS.forEach(function(pair){
    var Ctor = pair[0], prop = pair[1], label = pair[2];
    try {
      if (!Ctor || !Ctor.prototype) return;
      var d = Object.getOwnPropertyDescriptor(Ctor.prototype, prop);
      if (!d || !d.set) return;
      var o = d.set;
      Object.defineProperty(Ctor.prototype, prop, {
        configurable: true, enumerable: d.enumerable, get: d.get,
        set: function(v){
          try {
            var s = String(v);
            var m = /^\s*(javascript|data:text\/html)/i.exec(s);
            if (m && has(s)) hit(label + '(' + m[1].toLowerCase() + ')', s);
          } catch(e){}
          return o.call(this, v);
        }
      });
    } catch(e) { /* leave the native accessor alone rather than break the page */ }
  });

  // Phase 162: Range.createContextualFragment.  The static analyzer lists it
  // as a HIGH sink, but the engine never hooked it -- measured with
  // benchmark/sink_matrix.py: a page that parses attacker HTML through a
  // Range was MISS before this hook and HIT after.  Wrapped on the prototype
  // so every Range instance is covered.
  try {
    if (window.Range && Range.prototype.createContextualFragment){
      var oCCF = Range.prototype.createContextualFragment;
      Range.prototype.createContextualFragment = function(html){
        try { if (has(html)) hit('Range.createContextualFragment', html); }
        catch(e){}
        return oCCF.call(this, html);
      };
    }
  } catch(e) { /* leave the native method alone rather than break the page */ }

  // ------------------------------------------------------------------
  // Phase 185: DOMParser 重建链。
  //
  // 这是真实世界里绕过 DOMPurify 类净化的主流写法：先把 HTML 交给
  // DOMParser.parseFromString 解析，再用 importNode / adoptNode 把节点转移
  // 进主文档并插入。此前整条链在引擎里 **零覆盖** —— 既没钩子，也没矩阵形状。
  //
  // 它不能按"参数字符串含标记"来判，理由是被测出来的：
  // benchmark/sink_execution.py 实测 `appendChild(createTextNode(<img
  // onerror=...>))` **不执行**，而 DOMParser 链的 9 个形状全部执行。
  // 只看字符串会把前者也报成 "marker executed"，那是实打实的误报。
  //
  // 所以这里做的是**污点传播 + 插入时复查**：
  //   1. parseFromString 的输入含标记 -> 产出的 document 记为污点源；
  //   2. importNode / adoptNode / cloneNode 把污点传给结果节点；
  //   3. 插入点只在"污点节点"上判定，且要求它**当下**仍含标记——
  //      净化器若已把 onerror 摘掉，outerHTML 里就没有标记，不会命中。
  //
  // 性能：只有污点节点才会走到 outerHTML 序列化（O(1) 的 WeakSet 命中之后），
  // 普通 appendChild 调用几乎零开销。
  // ------------------------------------------------------------------
  var __taintedDocs = new WeakSet();
  var __taintedNodes = new WeakSet();
  function markNode(n){ try { if (n) __taintedNodes.add(n); } catch(e){} }
  function isTainted(n){
    try {
      if (!n) return false;
      if (__taintedNodes.has(n)) return true;
      var doc = (n.nodeType === 9) ? n : n.ownerDocument;
      return doc ? __taintedDocs.has(doc) : false;
    } catch(e) { return false; }
  }
  function serialize(n){
    var t = n.nodeType;
    if (t === 1) return n.outerHTML;
    if (t === 9) return n.documentElement ? n.documentElement.outerHTML : '';
    if (t === 11){
      var tmp = document.createElement('div');
      tmp.appendChild(n.cloneNode(true));
      return tmp.innerHTML;
    }
    return '';
  }
  // 只有能承载可执行结构的节点类型才算命中：Element(1) / Document(9) /
  // DocumentFragment(11)。Text(3) 一律排除 —— 它是那个实测不执行的对照形状。
  function taintedHit(label, n){
    try {
      if (!n || typeof n !== 'object') return;
      if (!isTainted(n)) return;
      var s = serialize(n);
      if (s && s.indexOf(MARKER) !== -1) hit(label, s);
    } catch(e){ /* a node we cannot read is not evidence of anything */ }
  }

  try {
    if (window.DOMParser && DOMParser.prototype.parseFromString){
      var oPFS = DOMParser.prototype.parseFromString;
      DOMParser.prototype.parseFromString = function(str){
        var res = oPFS.apply(this, arguments);
        try { if (has(str)) __taintedDocs.add(res); } catch(e){}
        return res;
      };
    }
  } catch(e) { /* leave the native method alone rather than break the page */ }

  [['importNode','Document.importNode'],
   ['adoptNode','Document.adoptNode']].forEach(function(pair){
    var meth = pair[0];
    try {
      if (!Document.prototype[meth]) return;
      var oT = Document.prototype[meth];
      Document.prototype[meth] = function(node){
        // 污点必须在调用原生方法 **之前** 判定。adoptNode 会把节点迁出原
        // 文档：调用一返回，node.ownerDocument 就已经是主文档了，那时再查
        // 永远是 false —— 整条 adoptNode 链因此静默漏报。importNode 不移动
        // 源节点，所以踩不到这个坑，两种写法在这里统一成"先判后调"。
        // （由 dev/_p185_repro.py 抓到：importNode 命中、adoptNode 静默。）
        var wasTainted = false;
        try { wasTainted = isTainted(node); } catch(e){}
        var res = oT.apply(this, arguments);
        try { if (wasTainted) markNode(res); } catch(e){}
        return res;
      };
    } catch(e){}
  });

  try {
    var oClone = Node.prototype.cloneNode;
    Node.prototype.cloneNode = function(){
      var res = oClone.apply(this, arguments);
      try { if (isTainted(this)) markNode(res); } catch(e){}
      return res;
    };
  } catch(e){}

  ['appendChild','insertBefore','replaceChild'].forEach(function(meth){
    try {
      var oIns = Node.prototype[meth];
      if (!oIns) return;
      Node.prototype[meth] = function(){
        for (var i=0;i<arguments.length;i++) taintedHit('Node.'+meth, arguments[i]);
        return oIns.apply(this, arguments);
      };
    } catch(e){}
  });

  // append / prepend / after / before / replaceWith：字符串参数会被转成
  // **文本节点**（不执行），所以只检查节点参数——又一处"只看字符串就误报"。
  ['append','prepend','after','before','replaceWith'].forEach(function(meth){
    [window.Element, window.CharacterData].forEach(function(Ctor){
      try {
        if (!Ctor || !Ctor.prototype || !Ctor.prototype[meth]) return;
        var oM = Ctor.prototype[meth];
        Ctor.prototype[meth] = function(){
          for (var i=0;i<arguments.length;i++){
            var a = arguments[i];
            if (a && typeof a === 'object') taintedHit(Ctor.name+'.'+meth, a);
          }
          return oM.apply(this, arguments);
        };
      } catch(e){}
    });
  });

  // iframe.srcdoc (property assignment parses the value as a document)
  try {
    var dSD = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
    if (dSD && dSD.set){
      var oSD = dSD.set;
      Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {
        configurable: true, get: dSD.get,
        set: function(v){ if (has(v)) hit('iframe.srcdoc', v); return oSD.call(this, v); }
      });
    }
  } catch(e){}

  // document.write / writeln
  ['write','writeln'].forEach(function(m){
    if (document[m]){
      var o = document[m];
      document[m] = function(){
        for (var i=0;i<arguments.length;i++) if (has(arguments[i])) hit('document.'+m, arguments[i]);
        return o.apply(document, arguments);
      };
    }
  });

  // Phase 317: the three HOOKABLE sinks from the 314 attribution's
  // DOM-channel list.  Execution is still claimed only by the page's own
  // dialogs -- these record DELIVERY so the carrier wave gets paid (no hit
  // -> no wave -> the FN shape measured on XSSMaze dom-30 / dom-9 /
  // domsink-6).
  //
  //   document.execCommand('insertHTML', false, marker)   -> dom-30
  //   scriptTag.innerText / textContent = marker          -> dom-9
  //   Object.assign(location, {href: marker})             -> domsink-6
  //
  // location.assign / location.href are [LegacyUnforgeable] instance
  // members -- defining a property on them throws, so navsink-3 and the
  // direct href-setter path CANNOT be hooked here; their Chromium-session
  // verdict is recorded in the 317 notes.  Object.assign is Proxy-wrapped
  // (Phase 141's identity lesson: a plain replacement drops nativeness).
  if (document.execCommand){
    var oEC = document.execCommand;
    document.execCommand = function(cmd){
      try {
        if (String(cmd).toLowerCase() === 'inserthtml')
          for (var i=1;i<arguments.length;i++)
            if (has(arguments[i])) hit('document.execCommand', arguments[i]);
      } catch(e){}
      return oEC.apply(document, arguments);
    };
  }
  ['innerText','textContent'].forEach(function(prop){
    // Phase 317: the accessor may live on ANY level of the prototype chain.
    // Measured: Chromium puts an innerText accessor on
    // HTMLScriptElement.prototype that SHADOWS HTMLElement.prototype's --
    // hooking the latter silently misses every script element (the load-time
    // assignment never reaches it; a post-load manual assignment through the
    // descriptor does, which is why the first probe run read as "installed
    // but never called").  Hook the level that OWNS the accessor, discovered
    // from a live probe element.
    var probe = document.createElement('script');
    var o = Object.getPrototypeOf(probe);
    while (o){
      var d = Object.getOwnPropertyDescriptor(o, prop);
      if (d && d.set){
        Object.defineProperty(o, prop, {
          configurable: true, get: d.get,
          set: function(v){
            try {
              if (this.tagName === 'SCRIPT' && has(v)) hit('script.'+prop, v);
            } catch(e){}
            return d.set.call(this, v);
          }
        });
        break;
      }
      o = Object.getPrototypeOf(o);
    }
  });
  try {
    var oAssign = Object.assign;
    Object.assign = new Proxy(oAssign, {
      apply: function(t, thisArg, args){
        try {
          if (args[0] === window.location)
            for (var i=1;i<args.length;i++){
              var src = args[i];
              if (src && typeof src === 'object' && 'href' in src && has(src.href))
                hit('Object.assign(location.href)', src.href);
            }
        } catch(e){}
        return Reflect.apply(t, thisArg, args);
      }
    });
  } catch(e){}

  // Function constructor (covers eval-like dynamic code).
  //
  // Phase 141: a plain ``window.Function = function(){...}`` replacement is
  // NOT transparent -- it drops the constructor's own prototype/identity and,
  // critically, breaks frameworks that build their dependency-injection
  // closures with ``new Function(...)``.  Angular does exactly that, and the
  // observable symptom was brutal: the SPA never finished bootstrapping, the
  // marker never reached the page, and every probe silently "found nothing"
  // (confirmed on OWASP Juice Shop: with the override in place the marker was
  // absent from the DOM; with it removed the marker rendered normally).
  // A Proxy forwards apply/construct to the native function, so the marker is
  // still observed while page behaviour stays intact.
  try {
    var OrigFn = window.Function;
    var fnHook = function(args){
      try {
        var code = Array.prototype.map.call(args, String).join(',');
        if (has(code)) hit('Function', code);
      } catch(e){}
    };
    window.Function = new Proxy(OrigFn, {
      apply: function(t, thisArg, args){
        fnHook(args);
        return Reflect.apply(t, thisArg, args);
      },
      construct: function(t, args, newTarget){
        fnHook(args);
        return Reflect.construct(t, args, newTarget);
      }
    });
  } catch(e) { /* leave the native Function alone rather than break the page */ }

  // Phase 161: a direct ``eval(code)`` is NOT covered by the Function hook
  // above -- eval is its own global, it never routes through the Function
  // constructor.  The comment there said "covers eval-like dynamic code",
  // which was an assumption, not a measurement: it is false for eval.
  // Measured cost: the benchmark vector dom_search_eval
  // (``eval(new URLSearchParams(location.search).get('x'))``) never produced
  // a dom_dynamic finding, while its setTimeout twin dom_hash_settimeout
  // did -- same page shape, same marker, same probe.  So a page whose only
  // sink is eval() was unverifiable by the browser engine.
  //
  // The marker check runs BEFORE the call so the hit is recorded even when
  // the evaluated marker is not valid JavaScript (it usually is not: the
  // marker is a bare identifier, so eval throws a ReferenceError -- which is
  // precisely why the payload's *value* must be observed, not its result).
  // Phase 162: the engine's OWN probe code is compiled through this global
  // eval -- page.evaluate() sends a source string -- so a probe that carries
  // the marker (the window_name probe's ``window.name = 'xssentinel_dom_..'``)
  // was indistinguishable from the page evaling attacker data.  Measured
  // cost: two SAFE cases scored as "DOM XSS CONFIRMED" (their payload field
  // was the probe's own source, which is how it was diagnosed).  The harness
  // raises __xss_dom_harness around its own evaluations, synchronously, so
  // page code can never be inside that window.
  try {
    var origEval = window.eval;
    window.eval = function(code){
      try {
        if (!window.__xss_dom_harness && has(code)) {
          hit('eval', String(code));
        }
      } catch(e){}
      return origEval.call(window, code);
    };
  } catch(e) { /* leave the native eval alone rather than break the page */ }

  // setTimeout / setInterval with string body
  ['setTimeout','setInterval'].forEach(function(m){
    var o = window[m];
    window[m] = function(fn, t){
      if (typeof fn === 'string' && has(fn)) hit(m, fn);
      return o.apply(this, arguments);
    };
  });

  // location.assign / replace / href / search / hash / pathname
  //
  // Phase 141: ``location`` is [Unforgeable] -- assigning to its members
  // throws a TypeError in Chrome.  Without this ``try`` the whole IIFE died
  // here, so every hook BELOW this point (window.open, setAttribute, the
  // jQuery wrappers, addEventListener/postMessage) was never installed at
  // all.  Verified with an end-of-script sentinel: before the fix the IIFE
  // never reached its last statement.
  ['assign','replace'].forEach(function(m){
    try {
      if (location[m]){
        var o = location[m];
        location[m] = function(u){ if (has(u)) hit('location.'+m, u); return o.call(location, u); };
      }
    } catch(e){}
  });
  ['href','search','hash','pathname'].forEach(function(p){
    try {
      var d = Object.getOwnPropertyDescriptor(Location.prototype, p);
      if (d && d.set){
        var o = d.set;
        Object.defineProperty(Location.prototype, p, {
          configurable: true, get: d.get,
          set: function(v){ if (has(v)) hit('location.'+p, v); return o.call(this, v); }
        });
      }
    } catch(e){}
  });

  // window.open
  var oOpen = window.open;
  window.open = function(){
    for (var i=0;i<arguments.length;i++) if (has(arguments[i])) hit('window.open', arguments[i]);
    return oOpen.apply(window, arguments);
  };

  // setAttribute with on* handler value
  var oSA = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, val){
    if (typeof name === 'string' && name.toLowerCase().indexOf('on') === 0 && has(val))
      hit('setAttribute('+name+')', val);
    return oSA.call(this, name, val);
  };

  // Phase 197: setAttributeNS delivers an on* handler exactly the same way,
  // and it executes (measured in Chromium: setAttributeNS(null,'onclick',
  // <attacker string>) runs on the next click).  Hooking only setAttribute
  // left the namespaced call invisible to the DOM channel -- a sink we could
  // not see even though the browser honored it.
  var oSAN = Element.prototype.setAttributeNS;
  Element.prototype.setAttributeNS = function(ns, name, val){
    if (typeof name === 'string' && name.toLowerCase().indexOf('on') === 0 && has(val))
      hit('setAttributeNS('+name+')', val);
    return oSAN.apply(this, arguments);
  };

  // setHTMLUnsafe parses attacker HTML with no sanitizer, on the element or a
  // shadow root (XSSMaze `htmlunsafe/level1|5` deliver through the fragment and
  // decodeURIComponent into it).  Chromium fires <img onerror> inserted this
  // way.  Document.parseHTMLUnsafe is the detached-tree form: it is delivery
  // evidence only -- the tree executes when the caller appends it (level4/6).
  ['Element','ShadowRoot'].forEach(function(ctor){
    var C = window[ctor];
    if (C && C.prototype && C.prototype.setHTMLUnsafe){
      var oSU = C.prototype.setHTMLUnsafe;
      C.prototype.setHTMLUnsafe = function(html){
        if (has(html)) hit(ctor + '.setHTMLUnsafe', html);
        return oSU.apply(this, arguments);
      };
    }
  });
  if (window.Document && Document.parseHTMLUnsafe){
    var oDPU = Document.parseHTMLUnsafe;
    Document.parseHTMLUnsafe = function(html){
      if (has(html)) hit('Document.parseHTMLUnsafe', html);
      return oDPU.apply(this, arguments);
    };
  }

  // jQuery sinks (may load after this script)
  function wrapJQ(){
    if (window.jQuery && window.jQuery.fn){
      // Phase 186: 移除了 'text' 与 'val'。benchmark/sink_execution.py 实测
      // （Chromium，sentinel 是 document.title）：
      //   jQuery.text('<img onerror=...>')  -> 不执行（只写文本，HTML 被转义）
      //   jQuery.val('<img onerror=...>')   -> 不执行（只写表单值，不解析）
      // 而这里判的是"参数字符串含标记"，两条都会命中 —— 纯粹的误报，
      // 而且这是本批形状第一次被真正量过：此前这 11 个方法一个都没测过。
      //
      // attr / prop / load 保留：属性值可以是可执行载体（srcdoc、带 javascript:
      // 的 src/href 等），与 setAttribute(on*) 的既有口径一致——on* 需要点击才
      // 触发，但"标记流入事件处理器属性"本身就是漏洞形态，sink_matrix 里
      // setAttribute('onclick') 是 confirm 契约，所以这里不跟着收紧。
      ['html','append','prepend','after','before','replaceWith','attr','prop','load']
        .forEach(function(m){
          if (window.jQuery.fn[m]){
            var o = window.jQuery.fn[m];
            window.jQuery.fn[m] = function(){
              for (var i=0;i<arguments.length;i++) if (has(arguments[i])) hit('jQuery.'+m, arguments[i]);
              return o.apply(this, arguments);
            };
          }
        });
    }
  }
  // 何时包装 jQuery：只在 init 时包一次、再等 DOMContentLoaded 补一次是**不够的**。
  // 页面里同步执行的脚本（内联 script、或直接调用）会在 DOMContentLoaded 之前
  // 就用到 $.append()，那时 fn 还没被包装 —— benchmark/sink_matrix.py 的 jQuery
  // 形状正是这样整批漏掉的（jQuery.html 之所以命中，只是因为它内部走 innerHTML
  // setter，那条路早就 hook 了，跟 wrapJQ 无关）。
  // 所以改成拦截 window.jQuery 的赋值：jQuery 一被挂上来就立刻包装。
  // 下面两行调用保留作兜底（拦截不了的环境、或 jQuery 在 init 前就已存在）。
  var _jqVal = window.jQuery;
  try {
    Object.defineProperty(window, 'jQuery', {
      configurable: true,
      get: function(){ return _jqVal; },
      set: function(v){ _jqVal = v; try { wrapJQ(); } catch(e){} }
    });
  } catch(e) { /* 拦不住就只剩 DOMContentLoaded 那条兜底 */ }
  wrapJQ();
  document.addEventListener('DOMContentLoaded', wrapJQ);

  // postMessage handlers: deliver the marker the way a real attacker can.
  // A cross-origin attacker's postMessage ALWAYS carries the SENDER's origin
  // (or "null" out of a sandboxed iframe) -- the browser forbids forging it
  // to the victim's own origin.  The old harness dispatched the marker with
  // origin = location.origin, so a handler that VALIDATES origin still fired
  // the sink and the engine confirmed a cross-origin XSS no attacker could
  // reach.  Both dispatches below use attacker-reachable origins only; a
  // handler with effective origin validation stays silent, and that silence
  // is the measured verdict (DOM Invader's origin-spoof mode, in-harness).
  var PM_ORIGINS = ["https://attacker.example", "null"];
  function pmFire(handler){
    setTimeout(function(){
      for (var i = 0; i < PM_ORIGINS.length; i++){
        try { window.__xss_pm_dispatching = 1;
              handler({ data: MARKER, origin: PM_ORIGINS[i],
                        source: null, isTrusted: true }); }
        catch(e){}
        finally { window.__xss_pm_dispatching = 0; }
      }
    }, 50);
  }
  // Phase 226: keep the handlers so the carrier wave can re-dispatch them
  // with an executable payload (data = carrier) on the same page, instead
  // of baking one fixed message into the closure.  The initial pmFire
  // above is unchanged: wave 0 still delivers the bare marker.
  window.__xss_dom_pm = [];
  var oAE = window.addEventListener;
  window.addEventListener = function(type, handler, opts){
    if (type === 'message' && typeof handler === 'function'){
      window.__xss_dom_pm.push(handler);
      pmFire(handler);
    }
    return oAE.call(window, type, handler, opts);
  };
  // Handlers registered by property instead of addEventListener reach the
  // same dispatch: wrap the onmessage setter (init script runs before any
  // page script, so the property is still a plain slot when we get here).
  try {
    var _omVal;
    Object.defineProperty(window, 'onmessage', {
      configurable: true,
      set: function(fn){ _omVal = fn;
                         if (typeof fn === 'function') {
                           window.__xss_dom_pm.push(fn); pmFire(fn);
                         } },
      get: function(){ return _omVal; }
    });
  } catch(e){}
})();
""".replace("__MARKER__", marker)


def interaction_dispatch_js(needle: str) -> str:
    """Phase 193: JS that dispatches synthetic interaction events on every
    element carrying ``needle`` (the probe token / DOM marker).

    Requires-interaction handlers (``onpointerdown``/``onclick``/... from
    the ``interaction_events`` corpus) are live attributes the moment they
    reflect -- the only thing missing is the interaction, which an
    attacker performs and a scanner must simulate.  DOM Invader clicks;
    we dispatch the bounded event set below on each marker-bearing
    element.  Untrusted dispatch (``isTrusted=false``) means handlers that
    check it under-fire -- an under-measurement, never an over-claim.

    Events are bounded (first 30 matching elements among the first 500)
    and the whole loop is one ``page.evaluate`` call.  While dispatching,
    ``window.__xss_dispatching`` is set so the sink harness can attribute
    hits to an interaction.
    """
    return r"""
(function(){
  var NEEDLE = __NEEDLE__;
  var EVTS = [["pointerdown","PointerEvent"],["pointerup","PointerEvent"],
    ["pointermove","PointerEvent"],["pointerover","PointerEvent"],
    ["pointerout","PointerEvent"],["pointerenter","PointerEvent"],
    ["gotpointercapture","PointerEvent"],["lostpointercapture","PointerEvent"],
    ["mousedown","MouseEvent"],["mouseup","MouseEvent"],
    ["mousemove","MouseEvent"],["mouseover","MouseEvent"],
    ["mouseout","MouseEvent"],["mouseenter","MouseEvent"],
    ["dblclick","MouseEvent"],["wheel","WheelEvent"],["click","MouseEvent"],
    ["copy","ClipboardEvent"],["paste","ClipboardEvent"],
    ["dragstart","DragEvent"],["dragover","DragEvent"],["drop","DragEvent"],
    ["dragend","DragEvent"],["dragleave","DragEvent"],
    ["touchstart","Event"],["touchmove","Event"],["touchend","Event"],
    ["touchcancel","Event"],
    ["keydown","KeyboardEvent"],["keyup","KeyboardEvent"],
    ["keypress","KeyboardEvent"],
    ["submit","Event"],["invalid","Event"],["select","Event"],
    ["input","Event"],["beforeinput","Event"],["reset","Event"],
    ["search","Event"],["cut","Event"],["selectstart","Event"],
    ["toggle","Event"],["beforetoggle","Event"],
    ["fullscreenchange","Event"],["scroll","Event"],
    ["mouseleave","MouseEvent"],["pointerleave","PointerEvent"],
    ["focusout","FocusEvent"],["focusin","FocusEvent"],
    ["selectionchange","Event"],["cancel","Event"],["afterprint","Event"],
    ["pause","Event"],["play","Event"],["volumechange","Event"],
    ["ratechange","Event"],["seeking","Event"],["seeked","Event"],
    ["ended","Event"],["waiting","Event"],["canplay","Event"],
    ["loadedmetadata","Event"],["durationchange","Event"],
    ["progress","Event"],["suspend","Event"]];
  window.__xss_dispatching = 1;
  var n = 0;
  try {
    var all = document.body ? document.body.querySelectorAll("*") : [];
    var els = [];
    for (var i = 0; i < all.length && els.length < 30; i++){
      if (i >= 500) break;
      try {
        if ((all[i].outerHTML || "").indexOf(NEEDLE) !== -1) els.push(all[i]);
      } catch(e){}
    }
    for (var k = 0; k < els.length; k++){
      var el = els[k];
      for (var j = 0; j < EVTS.length; j++){
        try {
          var C = window[EVTS[j][1]] || Event;
          el.dispatchEvent(new C(EVTS[j][0], {bubbles: true, cancelable: true}));
          n++;
        } catch(e){
          try { el.dispatchEvent(new Event(EVTS[j][0], {bubbles: true})); n++; }
          catch(e2){}
        }
      }
      try { if (el.focus) el.focus(); } catch(e){}
    }
  } catch(e) {}
  window.__xss_dispatching = 0;
  return n;
})()
""".replace("__NEEDLE__", json.dumps(needle))


# The request log: installed on the page after load and BEFORE any click,
# so it captures the requests the interaction causes.  Read once, discarded
# with the page.
_WRITE_FACE_LOGGER_JS = r"""
(function(){
  if (window.__wf_log) { return; }
  window.__wf_log = [];
  var push = function(kind, method, url, body, ct){
    try {
      window.__wf_log.push({kind: kind, method: String(method||'GET').toUpperCase(),
        url: String(url||''), body: String(body||'').slice(0, 400),
        ct: String(ct||'')});
    } catch(e){}
  };
  var of = window.fetch;
  window.fetch = function(input, init){
    try {
      var u = (typeof input === 'string') ? input : (input && input.url);
      var b = (init && init.body !== undefined && init.body !== null)
        ? (typeof init.body === 'string' ? init.body : '[nonstring]')
        : '';
      var h = (init && init.headers) ? init.headers : null;
      var ct = (h && (h.get ? h.get('content-type') : h['Content-Type'])) || '';
      push('fetch', (init && init.method) || 'GET', u, b, ct);
    } catch(e){}
    return of.apply(this, arguments);
  };
  var oo = XMLHttpRequest.prototype.open;
  var os = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(m, u){ this.__wf_m = m; this.__wf_u = u; return oo.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(b){
    try {
      var ct = '';
      try { ct = this.getResponseHeader('content-type') || ''; } catch(e){}
      push('xhr', this.__wf_m, this.__wf_u,
           (typeof b === 'string' ? b : ''), ct);
    } catch(e){}
    return os.apply(this, arguments);
  };
})();
"""


# Fills every named text control with a marker derived from its field name,
# so a body can be attributed to the field that carried it.  The harness
# flag mirrors Phase 193's interaction dispatch: our own writes must not be
# recorded as page-initiated script execution.
_WRITE_FACE_FILL_JS = r"""
(function(mark){
  var out = [];
  var ctrls = document.querySelectorAll(
    "input:not([type=hidden]):not([type=checkbox]):not([type=radio]),textarea");
  ctrls.forEach(function(el){
    var id = el.getAttribute('name') || el.getAttribute('formcontrolname')
             || el.id || '';
    if (!id) return;
    var v = mark + String(id).replace(/[^A-Za-z0-9]/g, '');
    try { el.value = v; el.dispatchEvent(new Event('input', {bubbles:true})); } catch(e){}
    out.push(String(id));
  });
  try { window.__xss_dom_harness = 1; } catch(e){}
  return out;
})(%s)
"""


# Picks and clicks ONE button -- the most submit-like one outside the
# navigation chrome.  Phase 241: clicking several in a loop was measured to
# be wrong twice over: the first six buttons on a Material page are the nav
# bar (so the submit button was never reached), and an SPA navigates away
# after the first click anyway.  One click, best candidate, is both safer
# and sufficient -- the log is read after it.
_WRITE_FACE_PICK_JS = r"""
(function(deny){
  var btns = Array.from(document.querySelectorAll(
    "button, [role=button], input[type=submit]"));
  var SUBMIT = ['send', 'submit', 'save', 'post', 'apply', 'confirm',
                'create', 'add', 'register', 'sign up', 'update'];
  var MIN_SCORE = 5;   // submit-like text, type=submit, or inside a form
  var best = null, bestScore = MIN_SCORE - 1;
  btns.forEach(function(b){
    if (b.disabled) return;
    if (b.closest('nav, header, mat-toolbar, mat-drawer, .navbar, footer')) return;
    var txt = ((b.textContent || '') + ' ' +
               (b.getAttribute('aria-label') || '') + ' ' +
               (b.getAttribute('title') || '')).toLowerCase();
    for (var d = 0; d < deny.length; d++) {
      if (txt.indexOf(deny[d]) >= 0) return;      // deny-listed: never
    }
    var score = 0;
    for (var s = 0; s < SUBMIT.length; s++) {
      if (txt.indexOf(SUBMIT[s]) >= 0) { score += 10; break; }
    }
    var isSubmit = (b.getAttribute('type') || '') === 'submit';
    if (isSubmit) score += 5;
    if (b.closest('form')) score += 3;
    if (b.tagName === 'MAT-FLAT-BUTTON' || b.tagName === 'MAT-RAISED-BUTTON'
        || b.tagName === 'MAT-BUTTON' || b.tagName === 'BUTTON') score += 1;
    // Phase 242: an icon-only control with no accessible name is never the
    // write action -- clicking it is useless at best and a destructive icon
    // at worst.  It must ALSO be a submit: an empty-text button inside a
    // form is plausible; an empty-text button outside one is not.
    if (!txt.trim() && !(isSubmit && b.closest('form'))) score = 0;
    if (score > bestScore) { bestScore = score; best = b; }
  });
  if (!best) return '';
  try { window.__xss_dom_harness = 1; best.click(); } catch(e){}
  try { window.__xss_dom_harness = 0; } catch(e){}
  return ((best.textContent || '').trim().slice(0, 40) || '(icon)');
})(%s)
"""


# Phase 241: write-face reaping.  A modern SPA has no <form action> -- its
# write requests are emitted by component code when the operator clicks
# something.  So the face is OBSERVED, not inferred: fill the page's named
# inputs with a marker, click a bounded set of buttons, and keep the
# requests whose body carries the marker.  Measured on OWASP Juice Shop
# (Phase 240): 60 endpoints, L4_stored ran 0 times because every form had
# no action; this probe recovered POST /api/Complaints/ + field
# "message" from the page's own fetch call.
#
# Clicking is a REAL side effect (an admin session's "delete user" button
# is destructive), so this is opt-in and the button set is deny-listed.
_WRITE_FACE_MARK = "wf7k"


_WRITE_FACE_DENY = (
    "delete", "remove", "logout", "log out", "sign out", "signout",
    "reset", "clear", "cancel", "close", "discard", "revoke",
)


_WRITE_FACE_SETTLE_MS = 900


_WRITE_FACE_MAX_FACES = 20


# Upper bound on "swap a real query parameter for the marker" probes, so a
# URL with dozens of parameters cannot multiply the browser cost.
_MAX_SEARCH_PARAM_PROBES = 4


# Phase 141: how long to let a page settle after navigation before reading
# the sink log.  ``page.goto()`` returns once the load event fires, but an
# SPA renders its route *after* that -- reading immediately returns an empty
# hit log, so every probe on a client-rendered page looked like a miss.  A
# page that renders synchronously pays this once per goto probe; the default
# probe set has ~8, so the cost is bounded and only paid when the DOM engine
# is actually enabled.
_DOM_SETTLE_MS = 700


# Phase 353: synchronous fixture pages (no external script, no timers, no
# fetch/promise) render on the load event; 700ms is pure wait.  The longer
# settle stays for anything that can render after load.
_DOM_SETTLE_QUICK_MS = 200


# Inline async code needs less than an external bundle's network+parse.
_DOM_SETTLE_ASYNC_MS = 350


_ASYNC_PAGE_RE = re.compile(
    r"setTimeout|setInterval|requestAnimationFrame|"
    r"fetch\s*\(|XMLHttpRequest|\bPromise\b|\.then\s*\(|\basync\b|\bawait\b|"
    r"addEventListener", re.I)


# Phase 147: total wall-clock budget for probing ONE url.
#
# Each goto probe waits up to ``timeout`` seconds for its own navigation, so
# a page that pulls a slow or unreachable third-party resource makes every
# probe pay that timeout in turn -- eight probes times twenty seconds is far
# past any scan-level cap, and the whole scan dies with it.  Measured on
# benchmark pos-sri-01 and pos-importmap-01 (pages referencing
# cdn.example): both hit the 90s scan timeout with zero requests recorded,
# and both do so identically on the pre-Phase-144 code, so this is not a
# regression from that work -- it is the DOM engine waiting without bound.
#
# Same reasoning as _DOM_SETTLE_MS: the engine's job is to observe the
# page's own behaviour, and it must do so within a fixed cost.  Once the
# budget is gone we stop probing and return whatever was already found --
# findings are collected per-probe, so a slow tail never costs the head.
# 30s (not more): the benchmark's per-case cap is 45s, and the scan also
# spends time on the baseline and its own layers -- a DOM budget that eats
# most of a case's wall clock turns "slow page" into "case timeout", which
# reads as an error rather than a result.
_DOM_PROBE_BUDGET_S = 30.0


# Phase 226: cap on carrier-wave navigations per analyze() call.  Wave 1 is
# only paid when a hit exists without a dialog, and one dialog proves the
# channel; the cap keeps a page with many reachable channels from turning
# its probe budget into carrier replays.
_DOM_CARRIER_WAVE_MAX = 4


_CLIENT_JS_RE = re.compile(
    r"<script\b|on\w+\s*=|javascript:|addEventListener\(\s*['\"]message|"
    r"ng-app|v-html|dangerouslySetInnerHTML", re.I)


# Phase 154 (as written) / Phase 159 (inverted).  A browser pass costs ~5.6s
# (9 probes x ~700ms settle); 41 of the 57 slow benchmark cases paid it
# without needing it (~25% of the run, see benchmark/speed_profile.py).
#
# Phase 154 implemented the filter as a SINK WHITELIST: "run the browser only
# if we can see a sink pattern in the inline script".  That is backwards --
# every sink the regex does not name becomes unverifiable.  Measured cost
# (this session, full regression 20260918-011159):
#   * tests/test_async_dom_live.py went red -- its page is
#     ``document.getElementById('f').srcdoc = decodeURIComponent(...)``.
#     ``srcdoc`` is a real sink (an attacker-controlled srcdoc executes
#     script) and it matches nothing in the Phase 154 pattern list.
#   * tests/test_async_deep.py went red the same way.
# The Phase 154 commit also claimed "conservative by construction: anything
# the regexes cannot parse is let through by the caller keeping the old
# page_has_client_js check".  That is false: the caller ANDs the two checks,
# so combining them can only ever be NARROWER than either alone.
#
# Phase 159 inverts the question.  Instead of "is there evidence of a sink?"
# it asks "can we PROVE this page cannot execute anything?"  Only provably
# inert pages (literal/JSON declarations, no call, no member write, no DOM
# global) are skipped.  Unknown constructs now get the browser, which is the
# direction a recall-first scanner must err on.
_CAN_EXEC_RE = re.compile(
    # any call or grouping -- a sink is almost always a call
    r"\(|\)"
    # function bodies / dynamic code
    r"|=>|\bfunction\b|\bclass\b|\bnew\b|\beval\b|\bFunction\b|\batob\b|"
    r"\bimport\b|\brequire\b|\bsetTimeout\b|\bsetInterval\b"
    # a DOM/BOM global -- the page can reach the document, so it can sink
    r"|\b(?:document|window|location|navigator|history|screen|self|top|"
    r"parent|frames|globalThis|localStorage|sessionStorage|alert|fetch|"
    r"XMLHttpRequest|URLSearchParams|URL|postMessage|open|cookie|referrer|"
    r"innerHTML|outerHTML|srcdoc|javascript)\b"
    # member assignment:  a.b = c
    r"|\.[A-Za-z_$][\w$]*\s*=[^=]", re.I)


_EXT_SCRIPT_RE = re.compile(r"<script[^>]*\ssrc\s*=", re.I)


_INLINE_SCRIPT_RE = re.compile(
    r"<script(?![^>]*\ssrc\s*=)[^>]*>(.*?)</script>", re.I | re.S)


# Execution that lives in markup, not in a <script> block: inline event
# handlers, javascript: URLs, an attacker-settable srcdoc/data attribute.
_HTML_EXEC_RE = re.compile(
    r"\son[a-z]+\s*=|:javascript|javascript:|\ssrcdoc\s*=|data:text/html",
    re.I)
