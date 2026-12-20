pub const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>NetPulse — لوحة تحكم الشبكة</title>
<style>
:root{--bg:#0b1120;--card:#111b2e;--border:#1e293b;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--danger:#ef4444;--txt:#e2e8f0;--muted:#94a3b8}
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Arabic","Segoe UI",sans-serif}
body{margin:0;background:var(--bg);color:var(--txt);padding:14px;padding-bottom:70px}
header{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
h1{margin:0;font-size:20px;color:#fff}
.badge{padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#1e293b;color:var(--accent)}
.badge.ok{background:rgba(34,197,94,.16);color:var(--ok)}
.badge.warn{background:rgba(245,158,11,.16);color:var(--warn)}
.badge.danger{background:rgba(239,68,68,.16);color:var(--danger)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:14px}
.card h2{margin:0 0 10px 0;font-size:15px;color:#fff;display:flex;justify-content:space-between;align-items:center}
.row{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.05)}
.row:last-child{border-bottom:none}
label{font-size:13px;color:var(--txt)}
.sub{font-size:11px;color:var(--muted)}
input[type=number],input[type=text],input[type=password],select{background:#0b1324;border:1px solid #334155;color:#fff;border-radius:8px;padding:6px 8px;font-size:13px}
input[type=checkbox]{width:20px;height:20px;accent-color:var(--accent)}
button{background:var(--accent);color:#04111d;border:none;border-radius:10px;padding:8px 13px;font-weight:700;cursor:pointer;font-size:13px}
button.sec{background:#1e293b;color:#e2e8f0}
button.ok{background:var(--ok);color:#031a0b}
button.warn{background:var(--warn);color:#1f1300}
button.danger{background:var(--danger);color:#fff}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.alert{padding:10px 12px;border-radius:12px;margin-bottom:10px;font-size:13px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.alert.warn{background:rgba(245,158,11,.15);border:1px solid var(--warn);color:#fde68a}
.alert.danger{background:rgba(239,68,68,.15);border:1px solid var(--danger);color:#fecaca}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:6px;border-bottom:1px solid rgba(255,255,255,.06);text-align:right}
th{color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;direction:ltr;unicode-bidi:embed}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:12px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:10px;text-align:center}
.stat .v{font-size:17px;font-weight:800;color:#fff}
.stat .k{font-size:11px;color:var(--muted)}
@media(max-width:600px){.stats{grid-template-columns:repeat(2,1fr)}}
</style>
</head>
<body>
<header>
  <div>
    <h1>NetPulse v1.0 — نواة التحكم بالشبكة</h1>
    <div class="sub" id="sysInfo">جارٍ الاتصال بالمحرك المحلي...</div>
  </div>
  <div id="statusBadge" class="badge">جاري التحميل</div>
</header>

<div id="deadmanBar" class="alert warn" style="display:none">
  <span id="deadmanText">بانتظار تأكيد الإعدادات...</span>
  <button class="ok" onclick="confirmDeadman()">تأكيد الاحتفاظ بالتعديلات</button>
</div>
<div id="lintBox"></div>

<div class="toolbar">
  <button class="ok" onclick="applyConfig()">حفظ وتطبيق (مع مؤقت أمان)</button>
  <button class="warn" onclick="bypass(60)">تجاوز مؤقت 60 ثانية</button>
  <button class="sec" onclick="runSpeedTest()">⚡ اختبار وتنشيط السرعة (Trigger)</button>
  <button class="danger" onclick="emergencyReset()">استعادة الطوارئ (Reset)</button>
</div>

<div class="stats">
  <div class="stat"><div class="v" id="stActive">0</div><div class="k">اتصالات نشطة</div></div>
  <div class="stat"><div class="v" id="stDown">0 B</div><div class="k">التحميل الكلي</div></div>
  <div class="stat"><div class="v" id="stUp">0 B</div><div class="k">الرفع الكلي</div></div>
  <div class="stat"><div class="v" id="stUplink">-</div><div class="k">منفذ الإنترنت</div></div>
</div>

<div class="grid">
  <div class="card">
    <h2>1) الوضع العام والبروكسي الإجباري (Strict Proxy)</h2>
    <div class="row"><label>وضع الاستعداد الآمن (Safe-Standby)<div class="sub">عطّله لتفعيل قواعد PF و TTL</div></label><input type="checkbox" id="safe_standby"></div>
    <div class="row"><label>مؤقت الأمان Dead-Man (ثانية)</label><input type="number" id="deadman_secs" min="0" max="120" style="width:85px"></div>
    <div class="row"><label>تفعيل البروكسي الإجباري للعملاء (PF Redirect)<div class="sub">يجبر أجهزة نقطة الاتصال على المرور عبر NetPulse</div></label><input type="checkbox" id="strict_proxy_enabled"></div>
    <div class="row"><label>واجهة Hotspot / Uplink</label><div style="display:flex;gap:6px"><input type="text" id="hotspot_if" style="width:95px"><input type="text" id="uplink_if" style="width:85px"></div></div>
    <div class="row"><label>عزل أجهزة نقطة الاتصال (Client Isolation)</label><input type="checkbox" id="client_isolation"></div>
    <div class="row"><label>حظر QUIC (UDP 443) لإجبار TCP/Anti-DPI</label><input type="checkbox" id="block_quic_udp443"></div>
    <div class="row"><label>حظر تحديثات النظام والألعاب (Metered Mode)</label><input type="checkbox" id="block_metered_updates"></div>
    <div class="row"><label>منافذ البروكسي الصريح</label><span class="mono sub" id="proxyPorts">HTTP:10808 | SOCKS5:10809</span></div>
  </div>

  <div class="card">
    <h2>2) تخطي الفحص العميق (Anti-DPI)</h2>
    <div class="row"><label>تفعيل Anti-DPI للآيفون</label><input type="checkbox" id="dpi_iphone"></div>
    <div class="row"><label>تفعيل Anti-DPI للأجهزة المتصلة</label><input type="checkbox" id="dpi_clients"></div>
    <div class="row">
      <label>أسلوب التجزئة</label>
      <select id="dpi_mode">
        <option value="off">إيقاف (Off)</option>
        <option value="tls_record_split">TLS Record Split (الأنسب)</option>
        <option value="tls_multi_split">TLS Multi-Split</option>
        <option value="tcp_fragment">TCP Fragment</option>
        <option value="aggressive">Aggressive</option>
      </select>
    </div>
    <div class="row"><label>موضع التجزئة (Bytes)</label><input type="number" id="dpi_split_pos" min="1" max="64" style="width:85px"></div>
    <div class="row"><label>تأخير بين الأجزاء (ms)</label><input type="number" id="dpi_delay" min="0" max="500" style="width:85px"></div>
    <div class="row"><label>تجزئة ترويسة HTTP Host</label><input type="checkbox" id="dpi_http_split"></div>
    <div class="row"><label>Fake TTL لأول جزء</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="dpi_fake_ttl_en"><input type="number" id="dpi_fake_ttl_val" min="1" max="64" style="width:70px"></div></div>
  </div>

  <div class="card">
    <h2>3) تعديل TTL و IPv6 والأداء</h2>
    <div class="row"><label>TTL مخصص للآيفون</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_iphone_en"><input type="number" id="ttl_iphone" min="1" max="255" style="width:70px"></div></div>
    <div class="row"><label>TTL مخصص للعملاء (توحيد Hotspot)</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_clients_en"><input type="number" id="ttl_clients" min="1" max="255" style="width:70px"></div></div>
    <div class="row"><label>Split-TTL لأول حزمة فقط</label><div style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="ttl_split_en"><input type="number" id="ttl_split_val" min="1" max="255" style="width:70px"></div></div>
    <div class="row"><label>IPv6 للآيفون / حماية NAT64 Guard</label><div style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="ipv6_iphone"><input type="checkbox" id="nat64_guard" title="NAT64 Guard"></div></div>
    <div class="row"><label>IPv6 للعملاء / رفض سريع (Fast Reject)</label><div style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="ipv6_clients"><input type="checkbox" id="fast_reject" title="Fast Reject"></div></div>
    <div class="row"><label>حذف سجلات AAAA عالمياً (تفضيل IPv4)</label><input type="checkbox" id="strip_aaaa_globally"></div>
    <div class="row"><label>منع تباطؤ قفل الشاشة (Keep-Awake IOKit)</label><input type="checkbox" id="anti_lock"></div>
    <div class="row"><label>أولوية QoS / TCP_NODELAY / أولوية ACK</label><div style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="priority_qos" title="QoS"><input type="checkbox" id="tcp_nodelay" title="TCP_NODELAY"><input type="checkbox" id="ack_priority" title="ACK Priority"></div></div>
  </div>

  <div class="card">
    <h2>4) Smart DNS ولوحة الشبكة المحلية (LAN)</h2>
    <div class="row"><label>تفعيل Smart DNS المحلي</label><input type="checkbox" id="dns_enabled"></div>
    <div class="row"><label>DNS الأساسي</label><input type="text" id="dns_primary" style="width:140px" class="mono"></div>
    <div class="row"><label>DNS الاحتياطي</label><input type="text" id="dns_secondary" style="width:140px" class="mono"></div>
    <div class="row"><label>الاحتفاظ المؤقت عند الانقطاع (Serve Stale)</label><input type="checkbox" id="dns_stale"></div>
    <div class="row"><label>حظر DoH/DoT المدمج (Google/Cloudflare)</label><input type="checkbox" id="dns_block_doh"></div>
    <div class="row"><label>فتح اللوحة عبر الشبكة المحلية (LAN)</label><input type="checkbox" id="ui_allow_lan"></div>
    <div class="row"><label>كلمة مرور LAN (HTTP Basic)</label><input type="password" id="ui_lan_pass" placeholder="اختياري" style="width:140px"></div>
  </div>

  <div class="card">
    <h2>5) قواعد السرعة والـ Jitter والحظر لكل موقع/IP</h2>
    <div class="row"><input type="text" id="r_target" placeholder="مثال: youtube.com أو 1.1.1.1" style="width:100%"></div>
    <div class="row">
      <label>تحميل (B/s)</label><input type="number" id="r_dl" placeholder="50..52428800" style="width:115px">
      <label>رفع (B/s)</label><input type="number" id="r_ul" placeholder="50..52428800" style="width:115px">
    </div>
    <div class="row">
      <label>Jitter تحميل (ms)</label><input type="number" id="r_dj" value="0" min="0" max="2000" style="width:80px">
      <label>Jitter رفع (ms)</label><input type="number" id="r_uj" value="0" min="0" max="2000" style="width:80px">
    </div>
    <div class="row"><input type="text" id="r_pin" placeholder="Pinned IP اختياري (مثال: 1.1.1.1)" style="width:100%" class="mono"></div>
    <div class="row" style="flex-wrap:wrap">
      <select id="r_jmode"><option value="uniform">Uniform</option><option value="gaussian">Gaussian</option><option value="burst">Burst</option></select>
      <label><input type="checkbox" id="r_block"> حظر</label>
      <label><input type="checkbox" id="r_keep"> إبقاء صارم</label>
      <label><input type="checkbox" id="r_aaaa"> حذف AAAA</label>
      <label><input type="checkbox" id="r_nodpi"> استثناء DPI</label>
    </div>
    <div class="row"><button class="ok" style="width:100%" onclick="saveRule()">إضافة / تحديث القاعدة</button></div>
    <div id="rulesList" style="margin-top:8px"></div>
  </div>
</div>

<div class="card" style="margin-top:12px">
  <h2>⚡ نتيجة اختبار وتنشيط السرعة (Trigger Speed Test)</h2>
  <div id="speedResult" class="sub">اضغط زر «اختبار وتنشيط السرعة» لتنشيط الراديو وفحص الاختناق.</div>
</div>

<div class="card" style="margin-top:12px">
  <h2>🌐 الاتصالات الحية والـ GeoIP (تحديث تلقائي)</h2>
  <div style="overflow-x:auto">
    <table>
      <thead><tr><th>العميل</th><th>الوجهة</th><th>الدولة / الشبكة</th><th>تحميل</th><th>رفع</th><th>RTT</th><th>تحكم</th></tr></thead>
      <tbody id="connBody"></tbody>
    </table>
  </div>
</div>

<script>
let currentCfg = null;
function esc(s){return String(s||'').replace(/[&<>"']/g,m=>({'&':'&','<':'<','>':'>','"':'"',"'":'''}[m]));}
function fmtBytes(b){if(b<1024)return b+' B';if(b<1048576)return(b/1024).toFixed(1)+' KB';if(b<1073741824)return(b/1048576).toFixed(2)+' MB';return(b/1073741824).toFixed(2)+' GB';}
async function api(path,method='GET',body=null){const opts={method,headers:{'Content-Type':'application/json'}};if(body!==null)opts.body=JSON.stringify(body);const r=await fetch(path,opts);return await r.json();}
function hydrateForm(cfg){
  document.getElementById('safe_standby').checked=!!cfg.safe_standby;
  document.getElementById('deadman_secs').value=cfg.deadman_switch_secs;
  document.getElementById('strict_proxy_enabled').checked=!!cfg.proxy.strict_proxy_enabled;
  document.getElementById('hotspot_if').value=cfg.proxy.hotspot_interface||'bridge100';
  document.getElementById('uplink_if').value=cfg.proxy.uplink_interface||'auto';
  document.getElementById('client_isolation').checked=!!cfg.proxy.client_isolation;
  document.getElementById('block_quic_udp443').checked=!!cfg.proxy.block_quic_udp443;
  document.getElementById('block_metered_updates').checked=!!cfg.proxy.block_metered_updates;
  document.getElementById('proxyPorts').textContent=`HTTP:${cfg.proxy.http_proxy_port} | SOCKS5:${cfg.proxy.socks5_port} | DNS:${cfg.dns.listen_port}`;
  document.getElementById('dpi_iphone').checked=!!cfg.antidpi.enabled_iphone;
  document.getElementById('dpi_clients').checked=!!cfg.antidpi.enabled_clients;
  document.getElementById('dpi_mode').value=cfg.antidpi.mode;
  document.getElementById('dpi_split_pos').value=cfg.antidpi.split_pos;
  document.getElementById('dpi_delay').value=cfg.antidpi.split_delay_ms;
  document.getElementById('dpi_http_split').checked=!!cfg.antidpi.http_host_split;
  document.getElementById('dpi_fake_ttl_en').checked=!!cfg.antidpi.fake_ttl_enabled;
  document.getElementById('dpi_fake_ttl_val').value=cfg.antidpi.fake_ttl_value;
  document.getElementById('ttl_iphone_en').checked=!!cfg.ttl.custom_iphone_ttl_enabled;
  document.getElementById('ttl_iphone').value=cfg.ttl.iphone_ttl;
  document.getElementById('ttl_clients_en').checked=!!cfg.ttl.custom_clients_ttl_enabled;
  document.getElementById('ttl_clients').value=cfg.ttl.clients_ttl;
  document.getElementById('ttl_split_en').checked=!!cfg.ttl.split_ttl_enabled;
  document.getElementById('ttl_split_val').value=cfg.ttl.split_ttl_first_packet;
  document.getElementById('ipv6_iphone').checked=!!cfg.ipv6.iphone_ipv6_enabled;
  document.getElementById('nat64_guard').checked=!!cfg.ipv6.nat64_safety_guard;
  document.getElementById('ipv6_clients').checked=!!cfg.ipv6.clients_ipv6_enabled;
  document.getElementById('fast_reject').checked=!!cfg.ipv6.fast_reject;
  document.getElementById('strip_aaaa_globally').checked=!!cfg.ipv6.strip_aaaa_globally;
  document.getElementById('anti_lock').checked=!!cfg.performance.anti_lockscreen_throttle;
  document.getElementById('priority_qos').checked=!!cfg.performance.priority_qos;
  document.getElementById('tcp_nodelay').checked=!!cfg.performance.tcp_nodelay;
  document.getElementById('ack_priority').checked=!!cfg.performance.ack_priority;
  document.getElementById('dns_enabled').checked=!!cfg.dns.enabled;
  document.getElementById('dns_primary').value=cfg.dns.upstream_primary||'1.1.1.1:53';
  document.getElementById('dns_secondary').value=cfg.dns.upstream_secondary||'8.8.8.8:53';
  document.getElementById('dns_stale').checked=!!cfg.dns.serve_stale;
  document.getElementById('dns_block_doh').checked=!!cfg.dns.block_hardcoded_doh;
  document.getElementById('ui_allow_lan').checked=!!cfg.ui.allow_lan_dashboard;
  document.getElementById('ui_lan_pass').value=cfg.ui.lan_password||'';
  renderRules(cfg.rules||{});
}
function renderRules(rules){
  const el=document.getElementById('rulesList');const keys=Object.keys(rules).sort();
  if(!keys.length){el.innerHTML='<div class="sub">لا توجد قواعد مخصصة حالياً.</div>';return;}
  el.innerHTML=keys.map(k=>{
    const r=rules[k];const tags=[];
    if(r.blocked)tags.push('محظور');
    if(r.download_bps)tags.push('⬇ '+fmtBytes(r.download_bps)+'/s');
    if(r.upload_bps)tags.push('⬆ '+fmtBytes(r.upload_bps)+'/s');
    if(r.download_jitter_ms)tags.push('J⬇ '+r.download_jitter_ms+'ms');
    if(r.upload_jitter_ms)tags.push('J⬆ '+r.upload_jitter_ms+'ms');
    if(r.pinned_ip)tags.push('IP: '+r.pinned_ip);
    if(r.strict_keep_alive)tags.push('KeepAlive');
    if(r.strip_aaaa)tags.push('No-AAAA');
    if(r.bypass_antidpi)tags.push('No-DPI');
    return `<div class="row"><div><strong class="mono">${esc(k)}</strong><div class="sub">${esc(tags.join(' • ')||'قاعدة مراقبة')}</div></div><button class="danger" data-target="${encodeURIComponent(k)}" onclick="delRule(decodeURIComponent(this.dataset.target))">حذف</button></div>`;
  }).join('');
}
async function refresh(syncForm=false){
  try{
    const d=await api('/api/status');
    if(!currentCfg||syncForm){currentCfg=d.config;hydrateForm(currentCfg);}
    document.getElementById('sysInfo').textContent=`${d.capabilities.hw_machine||d.capabilities.target_os} • Uplink: ${d.capabilities.detected_uplink} • ${d.last_pf_message}`;
    const b=document.getElementById('statusBadge');
    if(d.config.safe_standby){b.className='badge warn';b.textContent='Safe-Standby';}else{b.className='badge ok';b.textContent='نشط (Active)';}
    document.getElementById('stActive').textContent=d.active_connections;
    document.getElementById('stDown').textContent=fmtBytes(d.total_bytes_down);
    document.getElementById('stUp').textContent=fmtBytes(d.total_bytes_up);
    document.getElementById('stUplink').textContent=d.capabilities.detected_uplink;
    const dm=document.getElementById('deadmanBar');
    if(d.deadman&&d.deadman.pending){dm.style.display='flex';document.getElementById('deadmanText').textContent=`مؤقت الأمان نشط: سيتم التراجع تلقائياً خلال ${d.deadman.remaining_secs} ثانية ما لم تؤكد.`;}else{dm.style.display='none';}
    document.getElementById('lintBox').innerHTML=(d.lint_warnings||[]).map(w=>`<div class="alert ${w.severity==='critical'?'danger':'warn'}"><span>⚠ ${esc(w.message)}</span></div>`).join('');
    if(d.last_speedtest){
      const s=d.last_speedtest;
      const rows=s.probes.map(p=>`<div><strong>${esc(p.label)}</strong>: ${p.ok?(p.throughput_mbps.toFixed(2)+' Mbps — RTT '+p.connect_ms.toFixed(0)+'ms'):('فشل: '+esc(p.error||''))}</div>`).join('');
      document.getElementById('speedResult').innerHTML=`<div>تنشيط الراديو: ${s.radio_warmup_streams} مسارات (${s.radio_warmup_ms.toFixed(0)}ms) • سقف محرك NetPulse المحلي: <strong>${s.loopback_engine_mbps.toFixed(0)} Mbps</strong></div>${rows}<div style="color:#38bdf8;margin-top:4px">${esc(s.throttle_hint_ar)}</div>`;
    }
    document.getElementById('connBody').innerHTML=(d.connections||[]).slice(0,40).map(c=>`<tr><td class="mono">${esc(c.client_ip)}</td><td class="mono">${esc(c.target_host||c.target_ip)}:${c.target_port}</td><td>${esc(c.geo.country_ar)} <span class="sub">(${esc(c.geo.org)})</span></td><td>${fmtBytes(c.bytes_down)}</td><td>${fmtBytes(c.bytes_up)}</td><td>${c.srtt_ms?c.srtt_ms+'ms':'-'}</td><td>${c.active?`<button class="sec" onclick="connAct(${c.id},'freeze')">${c.frozen?'إلغاء تجميد':'تجميد'}</button> <button class="danger" onclick="connAct(${c.id},'kill')">قطع</button>`:'<span class="sub">مغلق</span>'}</td></tr>`).join('');
  }catch(e){document.getElementById('statusBadge').textContent='غير متصل';}
}
async function applyConfig(){
  if(!currentCfg)return;
  currentCfg.safe_standby=document.getElementById('safe_standby').checked;
  currentCfg.deadman_switch_secs=parseInt(document.getElementById('deadman_secs').value||'15',10);
  currentCfg.proxy.strict_proxy_enabled=document.getElementById('strict_proxy_enabled').checked;
  currentCfg.proxy.hotspot_interface=document.getElementById('hotspot_if').value.trim()||'bridge100';
  currentCfg.proxy.uplink_interface=document.getElementById('uplink_if').value.trim()||'auto';
  currentCfg.proxy.client_isolation=document.getElementById('client_isolation').checked;
  currentCfg.proxy.block_quic_udp443=document.getElementById('block_quic_udp443').checked;
  currentCfg.proxy.block_metered_updates=document.getElementById('block_metered_updates').checked;
  currentCfg.antidpi.enabled_iphone=document.getElementById('dpi_iphone').checked;
  currentCfg.antidpi.enabled_clients=document.getElementById('dpi_clients').checked;
  currentCfg.antidpi.mode=document.getElementById('dpi_mode').value;
  currentCfg.antidpi.split_pos=parseInt(document.getElementById('dpi_split_pos').value||'2',10);
  currentCfg.antidpi.split_delay_ms=parseInt(document.getElementById('dpi_delay').value||'0',10);
  currentCfg.antidpi.http_host_split=document.getElementById('dpi_http_split').checked;
  currentCfg.antidpi.fake_ttl_enabled=document.getElementById('dpi_fake_ttl_en').checked;
  currentCfg.antidpi.fake_ttl_value=parseInt(document.getElementById('dpi_fake_ttl_val').value||'3',10);
  currentCfg.ttl.custom_iphone_ttl_enabled=document.getElementById('ttl_iphone_en').checked;
  currentCfg.ttl.iphone_ttl=parseInt(document.getElementById('ttl_iphone').value||'64',10);
  currentCfg.ttl.custom_clients_ttl_enabled=document.getElementById('ttl_clients_en').checked;
  currentCfg.ttl.clients_ttl=parseInt(document.getElementById('ttl_clients').value||'64',10);
  currentCfg.ttl.split_ttl_enabled=document.getElementById('ttl_split_en').checked;
  currentCfg.ttl.split_ttl_first_packet=parseInt(document.getElementById('ttl_split_val').value||'65',10);
  currentCfg.ipv6.iphone_ipv6_enabled=document.getElementById('ipv6_iphone').checked;
  currentCfg.ipv6.nat64_safety_guard=document.getElementById('nat64_guard').checked;
  currentCfg.ipv6.clients_ipv6_enabled=document.getElementById('ipv6_clients').checked;
  currentCfg.ipv6.fast_reject=document.getElementById('fast_reject').checked;
  currentCfg.ipv6.strip_aaaa_globally=document.getElementById('strip_aaaa_globally').checked;
  currentCfg.performance.anti_lockscreen_throttle=document.getElementById('anti_lock').checked;
  currentCfg.performance.priority_qos=document.getElementById('priority_qos').checked;
  currentCfg.performance.tcp_nodelay=document.getElementById('tcp_nodelay').checked;
  currentCfg.performance.ack_priority=document.getElementById('ack_priority').checked;
  currentCfg.dns.enabled=document.getElementById('dns_enabled').checked;
  currentCfg.dns.upstream_primary=document.getElementById('dns_primary').value.trim()||'1.1.1.1:53';
  currentCfg.dns.upstream_secondary=document.getElementById('dns_secondary').value.trim()||'8.8.8.8:53';
  currentCfg.dns.serve_stale=document.getElementById('dns_stale').checked;
  currentCfg.dns.block_hardcoded_doh=document.getElementById('dns_block_doh').checked;
  currentCfg.ui.allow_lan_dashboard=document.getElementById('ui_allow_lan').checked;
  currentCfg.ui.lan_password=document.getElementById('ui_lan_pass').value;
  await api('/api/config','POST',currentCfg);await refresh(true);
}
async function saveRule(){
  const target=document.getElementById('r_target').value.trim().toLowerCase();
  if(!target)return alert('أدخل النطاق أو IP');
  const dl=document.getElementById('r_dl').value.trim();
  const ul=document.getElementById('r_ul').value.trim();
  const pin=document.getElementById('r_pin').value.trim();
  await api('/api/rule','POST',{
    target,
    blocked:document.getElementById('r_block').checked,
    download_bps:dl?parseInt(dl,10):null,
    upload_bps:ul?parseInt(ul,10):null,
    download_jitter_ms:parseInt(document.getElementById('r_dj').value||'0',10),
    upload_jitter_ms:parseInt(document.getElementById('r_uj').value||'0',10),
    jitter_mode:document.getElementById('r_jmode').value,
    strict_keep_alive:document.getElementById('r_keep').checked,
    pinned_ip:pin?pin:null,
    strip_aaaa:document.getElementById('r_aaaa').checked,
    bypass_antidpi:document.getElementById('r_nodpi').checked
  });
  document.getElementById('r_target').value='';
  document.getElementById('r_pin').value='';
  await refresh(true);
}
async function delRule(target){await api('/api/rule/delete','POST',{target});await refresh(true);}
async function confirmDeadman(){await api('/api/confirm','POST',{});await refresh(false);}
async function bypass(secs){await api('/api/bypass','POST',{seconds:secs});await refresh(false);}
async function emergencyReset(){await api('/api/reset','POST',{});await refresh(true);}
async function connAct(id,action){await api('/api/conn','POST',{id,action});await refresh(false);}
async function runSpeedTest(){document.getElementById('speedResult').textContent='جارٍ تنشيط الراديو وقياس السرعة...';await api('/api/speedtest','POST',{streams:4});await refresh(false);}
refresh(true);setInterval(()=>refresh(false),2000);
</script>
</body>
</html>
"#;
