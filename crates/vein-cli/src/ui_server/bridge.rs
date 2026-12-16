//! Browser Bridge script (`/bridge.js`) and FE origin ingest/query APIs.

use crate::daemon::ApiState;
use crate::workspace::random_hex;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, CONTENT_TYPE, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use vein_core::event::FeOrigin;
use vein_core::redact::redact_fe_origin;

const DEFAULT_FE_ORIGINS_LIMIT: usize = 100;

const BRIDGE_JS: &str = r#"(function(){
if(window.__veinBridgeInstalled)return;
window.__veinBridgeInstalled=true;
var cs=document.currentScript;
var su=cs&&cs.src?new URL(cs.src,location.href):null;
var base=su?su.origin:location.origin;
var tok=su?su.searchParams.get("token"):"";
var proxy=(cs&&cs.getAttribute("data-proxy"))||(su&&su.searchParams.get("proxy"))||window.__VEIN_PROXY_ORIGIN__||"";
var ep=base+"/api/bridge/events"+(tok?"?token="+encodeURIComponent(tok):"");
var origFetch=window.fetch?window.fetch.bind(window):null;
var activeTrace=null;
var mutStats={add:0,rem:0,attr:""};
function hex(n){
  var b=new Uint8Array(n);
  crypto.getRandomValues(b);
  var s="";
  for(var i=0;i<b.length;i++)s+=b[i].toString(16).padStart(2,"0");
  return s;
}
function nextTp(tid){return "00-"+tid+"-"+hex(8)+"-01";}
function getTrace(){
  var now=Date.now();
  if(activeTrace&&now-activeTrace.ts<3000)return activeTrace.id;
  return hex(16);
}
function shouldTrace(raw){
  try{
    var u=new URL(raw,location.href);
    if(u.pathname==="/api/bridge/events"&&u.origin===base)return false;
    return u.origin===location.origin||(proxy&&u.origin===proxy);
  }catch(_){return false;}
}
function scrub(s,max){
  var v=String(s||"").replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]+/g,"[email]").replace(/[0-9]{8,}/g,"[digits]").trim();
  return max&&v.length>max?v.slice(0,max):v;
}
function inspectFramework(el){
  var cur=el,comp="",site="";
  for(var d=0;cur&&d<12;d++,cur=cur.parentElement){
    var keys=Object.keys(cur);
    for(var i=0;i<keys.length;i++){
      var k=keys[i];
      if(k.indexOf("__reactFiber$")===0||k.indexOf("__reactInternalInstance$")===0){
        var f=cur[k];
        for(var s=0;f&&s<15;s++,f=f.return){
          if(f.type&&(typeof f.type==="function"||typeof f.type==="object")){
            comp=comp||(f.type.displayName||f.type.name||"");
          }
          if(!site&&f._debugSource)site=f._debugSource.fileName+":"+f._debugSource.lineNumber;
          if(comp&&site)break;
        }
      }
    }
    if(cur.__vueParentComponent){
      var vc=cur.__vueParentComponent;
      if(vc.type){comp=comp||(vc.type.name||vc.type.__name||"");site=site||(vc.type.__file||"");}
    }
    if(cur.__svelte_meta&&cur.__svelte_meta.loc){
      var loc=cur.__svelte_meta.loc;
      site=site||(loc.file+":"+loc.line);
      if(!comp&&loc.file)comp=loc.file.split(/[\\/]/).pop().replace(/\.svelte$/,"");
    }
    if(comp||site)break;
  }
  return{component:comp||null,call_site:site||null};
}
function describeEl(el){
  if(!el||!el.tagName)return "window";
  var tag=el.tagName.toLowerCase();
  var txt=(el.getAttribute("aria-label")||el.innerText||el.name||el.id||"").replace(/\s+/g," ").trim();
  return scrub(txt?tag+" "+txt:tag,40);
}
if(window.MutationObserver&&document.documentElement){
  new MutationObserver(function(list){
    for(var i=0;i<list.length;i++){
      mutStats.add+=list[i].addedNodes?list[i].addedNodes.length:0;
      mutStats.rem+=list[i].removedNodes?list[i].removedNodes.length:0;
      if(list[i].type==="attributes"&&list[i].attributeName)mutStats.attr=list[i].attributeName;
    }
  }).observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:["disabled","aria-busy","class"]});
}
if(origFetch){
  window.fetch=function(input,init){
    var url=typeof input==="string"?input:(input&&input.url)||"";
    if(shouldTrace(url)){
      var tp=nextTp(getTrace());
      var opts=init?Object.assign({},init):{};
      var hdrs=new Headers(opts.headers||(input&&input.headers)||undefined);
      if(!hdrs.has("traceparent"))hdrs.set("traceparent",tp);
      opts.headers=hdrs;
      return origFetch(input,opts);
    }
    return origFetch(input,init);
  };
}
if(window.XMLHttpRequest){
  var xo=XMLHttpRequest.prototype.open,xs=XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open=function(m,u){this._veinUrl=u;return xo.apply(this,arguments);};
  XMLHttpRequest.prototype.send=function(){
    if(this._veinUrl&&shouldTrace(this._veinUrl)){
      try{this.setRequestHeader("traceparent",nextTp(getTrace()));}catch(_){}
    }
    return xs.apply(this,arguments);
  };
}
var pendingClick=null;
function emitOrigin(action,target){
  if(action==="submit"&&pendingClick&&Date.now()-pendingClick.ts<80){
    clearTimeout(pendingClick.timer);
    pendingClick=null;
  }
  var tid=hex(16);
  activeTrace={id:tid,ts:Date.now()};
  mutStats={add:0,rem:0,attr:""};
  var fw=inspectFramework(target);
  var elLabel=describeEl(target);
  var page=scrub(location.pathname||"/",200);
  var ts=Date.now();
  var timer=setTimeout(function(){
    if(pendingClick&&pendingClick.timer===timer)pendingClick=null;
    var eff="";
    if(mutStats.add||mutStats.rem)eff="+"+mutStats.add+"/-"+mutStats.rem+" nodes";
    else if(mutStats.attr)eff="attr:"+mutStats.attr;
    var payload={
      trace_id:tid,
      page:page,
      action:action,
      element:elLabel,
      component:fw.component,
      call_site:fw.call_site,
      dom_effect:eff?scrub(eff,40):null,
      ts_ms:ts
    };
    if(origFetch){
      origFetch(ep,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(payload),keepalive:true}).catch(function(){});
    }
  },40);
  if(action==="click")pendingClick={timer:timer,ts:ts};
}
document.addEventListener("click",function(e){var t=(e.target&&e.target.closest)?(e.target.closest("button,a,[role='button'],input,form")||e.target):e.target;emitOrigin("click",t);},true);
document.addEventListener("submit",function(e){emitOrigin("submit",e.target);},true);
window.addEventListener("popstate",function(){emitOrigin("popstate",document.body);});
})();
"#;

#[derive(Debug, Deserialize)]
pub(crate) struct BridgeEventPayload {
    pub id: Option<String>,
    pub trace_id: String,
    pub capture_id: Option<String>,
    pub page: String,
    pub action: String,
    pub element: String,
    pub component: Option<String>,
    pub call_site: Option<String>,
    pub dom_effect: Option<String>,
    pub ts_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct FeOriginsQuery {
    pub capture_id: Option<String>,
    pub trace_id: Option<String>,
    pub limit: Option<usize>,
}

/// Serves the compact zero-dependency Vein Browser Bridge script (`GET /bridge.js`).
pub(crate) async fn handle_bridge_js() -> Response {
    let mut resp = (StatusCode::OK, BRIDGE_JS).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    resp
}

/// Handles CORS preflight (`OPTIONS /api/bridge/events`) for loopback frontend origins.
pub(crate) async fn handle_options_bridge_event(headers: HeaderMap) -> Response {
    let Some(origin) = extract_loopback_origin(&headers) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(origin_val) = HeaderValue::from_str(origin) {
        let h = resp.headers_mut();
        h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
        h.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("POST, OPTIONS"),
        );
        h.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, authorization, x-vein-token"),
        );
        h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        h.insert(VARY, HeaderValue::from_static("Origin"));
    }
    resp
}

/// Ingests a frontend origin event (`POST /api/bridge/events`), redacts it, and persists to SQLite.
pub(crate) async fn handle_post_bridge_event(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<BridgeEventPayload>,
) -> Response {
    let trace_id = payload.trace_id.trim();
    if trace_id.is_empty() {
        let mut resp = bad_request("trace_id must not be empty");
        apply_bridge_cors(&headers, &mut resp);
        return resp;
    }
    let action = payload.action.trim();
    if action.is_empty() {
        let mut resp = bad_request("action must not be empty");
        apply_bridge_cors(&headers, &mut resp);
        return resp;
    }

    let id = payload
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("fe_{}", random_hex(12)), ToOwned::to_owned);

    let capture_id = match payload
        .capture_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cid) => Some(cid.to_owned()),
        None => state
            .captures
            .active_capture()
            .await
            .ok()
            .flatten()
            .map(|c| c.id),
    };

    let ts_ms = payload
        .ts_ms
        .unwrap_or_else(|| Utc::now().timestamp_millis());

    let origin = FeOrigin {
        id,
        trace_id: trace_id.to_owned(),
        capture_id,
        page: payload.page,
        action: action.to_owned(),
        element: payload.element,
        component: payload.component,
        call_site: payload.call_site,
        dom_effect: payload.dom_effect,
        ts_ms,
    };

    let redacted = redact_fe_origin(origin);
    let to_store = redacted.clone();
    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || store.insert_fe_origin(&to_store)).await;

    let mut resp = match res {
        Ok(Ok(())) => (StatusCode::CREATED, Json(redacted)).into_response(),
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    };
    apply_bridge_cors(&headers, &mut resp);
    resp
}

/// Lists persisted frontend origin events (`GET /api/fe-origins`).
pub(crate) async fn handle_list_fe_origins(
    State(state): State<ApiState>,
    Query(q): Query<FeOriginsQuery>,
) -> Response {
    let capture_id = q
        .capture_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let trace_id = q
        .trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let limit = q.limit.unwrap_or(DEFAULT_FE_ORIGINS_LIMIT);

    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || {
        store.list_fe_origins(capture_id.as_deref(), trace_id.as_deref(), limit)
    })
    .await;

    match res {
        Ok(Ok(items)) => Json(items).into_response(),
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    }
}

fn bad_request(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

fn is_loopback_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\\'])
        || authority.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    match authority.split_once(':') {
        Some((host, port)) => (host == "127.0.0.1" || host == "localhost") && is_valid_port(port),
        None => authority == "127.0.0.1" || authority == "localhost",
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn extract_loopback_origin(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|o| is_loopback_origin(o))
}

fn apply_bridge_cors(headers: &HeaderMap, resp: &mut Response) {
    let Some(origin) = extract_loopback_origin(headers) else {
        return;
    };
    if let Ok(origin_val) = HeaderValue::from_str(origin) {
        let h = resp.headers_mut();
        h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
        h.insert(VARY, HeaderValue::from_static("Origin"));
    }
}
