/* ==== Devs-Vpn Linux · Exact Android Cyber-Dragon Geny UI over Electron window.devsVpn ==== */
(function(){
  "use strict";
  const $ = (id) => document.getElementById(id);
  const LS = {
    get(k, d){ try{ const v = localStorage.getItem(k); return v === null ? d : v; }catch(_){ return d; } },
    set(k, v){ try{ localStorage.setItem(k, v); }catch(_){} }
  };
  const B = window.devsVpn || {};

  const IC = {
    home:'<svg viewBox="0 0 24 24"><path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20h5v-6h4v6h5V9.5"/></svg>',
    act:'<svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>',
    play:'<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m10 9 5 3-5 3z"/></svg>',
    set:'<svg viewBox="0 0 24 24"><path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/></svg>',
    opt:'<svg viewBox="0 0 24 24"><rect x="4" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.6"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.6"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.6"/></svg>',
    bell:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 8a6 6 0 1 1 12 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10.3 20a1.9 1.9 0 0 0 3.4 0"/></svg>',
    power:'<svg viewBox="0 0 24 24"><path d="M12 3v9"/><path d="M17.7 6.8a8 8 0 1 1-11.4 0"/></svg>',
    key:'<svg viewBox="0 0 24 24"><circle cx="7.5" cy="16.5" r="3.5"/><path d="m10 14 9-9M16 8l2 2M14 10l2 2"/></svg>',
    copy:'<svg viewBox="0 0 24 24"><rect x="8" y="8" width="12" height="12" rx="2.5"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>',
    down:'<svg viewBox="0 0 24 24"><path d="M12 4v16M6 14l6 6 6-6"/></svg>',
    up:'<svg viewBox="0 0 24 24"><path d="M12 20V4M6 10l6-6 6 6"/></svg>',
    card:'<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M3 10h18M7 15h4"/></svg>',
    info:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>',
    clock:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    chev:'<svg class="g-chev" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>',
    share:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="1.6"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/></svg>',
    dl:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v8M8.5 11.5 12 15l3.5-3.5"/></svg>',
    globe:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
    sun:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    shield:'<svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v6c0 4.6 3.2 8.2 7.5 9 4.3-.8 7.5-4.4 7.5-9V6z"/><path d="m9 12 2 2 4-4"/></svg>',
    reset:'<svg viewBox="0 0 24 24"><path d="M4 12a8 8 0 1 0 2.4-5.7L4 8.5"/><path d="M4 4v4.5h4.5"/></svg>',
    check:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8.5 12 2.5 2.5 4.5-5"/></svg>',
    mega:'<svg viewBox="0 0 24 24"><path d="M4 10v4h3l7 4V6L7 10z"/><path d="M18 9a4 4 0 0 1 0 6"/></svg>',
    list:'<svg viewBox="0 0 24 24"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></svg>',
    cpu:'<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>',
    term:'<svg viewBox="0 0 24 24"><path d="m5 7 5 5-5 5M12 18h7"/></svg>',
    plus:'<svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>'
  };
  const ico = (k, cls) => `<div class="g-ico ${cls||""}">${IC[k]}</div>`;
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));

  const P = {
    unit: LS.get("g_unit_v2", "auto"),
    light: LS.get("g_light", "0") === "1",
    tun: LS.get("g_tun_v2", "1") === "1",
    autoRec: LS.get("g_autorec", "1") === "1",
    wa: LS.get("g_wa", "")
  };

  const nf1 = (v) => v.toLocaleString("fr-FR", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const nf2 = (v) => v.toLocaleString("fr-FR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  function fBytes(b){
    b = Math.max(0, Number(b) || 0);
    if (b >= 1073741824) return nf2(b / 1073741824) + " Go";
    if (b >= 1048576) return nf2(b / 1048576) + " Mo";
    if (b >= 1024) return Math.round(b / 1024) + " Ko";
    return Math.round(b) + " o";
  }
  function fRate(bps){
    bps = Math.max(0, Number(bps) || 0);
    if (P.unit === "Mbps") return { v: nf2(bps * 8 / 1000000), u: "Mb/s" };
    if (P.unit === "KBs") return { v: nf1(bps / 1024), u: "Ko/s" };
    if (P.unit === "MBs") return { v: nf2(bps / 1048576), u: "Mo/s" };
    if (bps >= 1048576) return { v: nf2(bps / 1048576), u: "Mo/s" };
    if (bps >= 1024) return { v: nf1(bps / 1024), u: "Ko/s" };
    return { v: String(Math.round(bps)), u: "o/s" };
  }
  function fRateShort(bps){
    const r = fRate(bps);
    return `${r.v} ${r.u}`;
  }
  const UNIT_LABEL = {
    auto: "Automatique · o/s, Ko/s, Mo/s",
    MBs: "Mégaoctets par seconde · Mo/s",
    Mbps: "Mégabits par seconde · Mb/s",
    KBs: "Kilooctets par seconde · Ko/s"
  };
  const fDur = (ms) => { const s = Math.max(0, Math.floor(ms / 1000)); return [Math.floor(s/3600), Math.floor(s%3600/60), s%60].map(v => String(v).padStart(2, "0")).join(":"); };
  const fDate = (sec) => sec ? new Date(sec * 1000).toLocaleString("fr-FR", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";

  const L = { connected: false, connectedAt: 0, rx: 0, tx: 0, down: 0, up: 0, hRx: [], hTx: [], obsStart: 0, busy: false, lastSync: 0, ver: "", hwid: "", shareEnabled: false, lastDiag: "", ads: [], adPlans: [], adIdx: 0, viewedAds: {} };
  const SOC_IC = {
    wa: '<svg viewBox="0 0 24 24"><path d="M20.5 11.7a8.5 8.5 0 0 1-12.5 7.5L3.5 20.5l1.3-4.3a8.5 8.5 0 1 1 15.7-4.5z"/><path d="M9.4 8.9c-.2-.5-.5-.5-.8-.5h-.6c-.2 0-.6.1-.9.4-.3.3-1.1 1.1-1.1 2.6s1.1 3 1.3 3.2c.2.2 2.2 3.4 5.4 4.6 2.6 1 3.2.8 3.7.7.6-.1 1.8-.7 2.1-1.5.3-.7.3-1.3.2-1.5-.1-.1-.3-.2-.6-.4l-1.9-.9c-.3-.1-.5-.2-.7.2l-.9 1.1c-.2.2-.3.2-.6.1-.3-.1-1.2-.5-2.3-1.4-.9-.8-1.4-1.7-1.6-2-.2-.3 0-.4.1-.6l.5-.6c.2-.2.2-.3.3-.5.1-.2 0-.4 0-.5l-.9-2z"/></svg>',
    tg: '<svg viewBox="0 0 24 24"><path d="M21 4.5 3.3 11.4c-.9.3-.8 1.6.1 1.8l4.4 1.3 1.7 5.2c.2.7 1.1.8 1.6.3l2.4-2.4 4.5 3.3c.7.5 1.7.1 1.9-.7L22 6c.2-.9-.6-1.7-1-1.5z"/><path d="M8 14.5 19.2 6.8"/></svg>',
    fb: '<svg viewBox="0 0 24 24"><path d="M15 3h-2.5A4.5 4.5 0 0 0 8 7.5V10H5.5v4H8v7h4v-7h3l.8-4H12V7.5c0-.6.4-1 1-1H15V3z"/></svg>'
  };
  const S = () => (typeof state !== "undefined" ? state : { configs: [], connected: false, socials: {}, logs: [] });
  function activeCfg(){
    const st = S();
    return (st.configs || []).find(c => String(c.cid) === String(st.activeCid)) || (st.configs || [])[0] || null;
  }
  function planInfo(c){
    if (!c) return null;
    const st = S();
    const tot = c.gb ? c.gb * 1073741824 : 0;
    const live = st.connected ? Math.max(0, (st.liveSessionBytes || 0) - (st.syncedSessionBytes || 0)) : 0;
    const used = (c.used || 0) + live;
    const left = tot > 0 ? Math.max(0, tot - used) : Infinity;
    const now = Date.now() / 1000;
    const expired = (c.exp && c.exp > 0 && c.exp <= now);
    const quota = tot > 0 && used >= tot;
    const blocked = ["revoque", "srvdel", "deleted", "suspendu", "bloque"].includes(String(c.state || "").toLowerCase());
    const pct = tot > 0 ? Math.min(100, used / tot * 100) : 0;
    return { tot, used, left, expired, quota, blocked, pct, dead: expired || quota || blocked || ["quota", "expire"].includes(String(c.state || "").toLowerCase()) };
  }
  function remainTxt(exp){
    if (!exp || exp <= 0) return "Sans date de fin";
    const d = exp - Math.floor(Date.now() / 1000);
    if (d <= 0) return "Terminé";
    const j = Math.floor(d / 86400), h = Math.floor(d % 86400 / 3600), m = Math.floor(d % 3600 / 60);
    return "Expire dans " + (j > 0 ? `${j} j ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`);
  }

  let notifs = [];
  try{ notifs = JSON.parse(LS.get("g_notifs", "[]")) || []; }catch(_){ notifs = []; }
  function pushNotif(id, title, body){
    if (!title && !body) return;
    if (notifs.some(n => n.id === id)) return;
    notifs.unshift({ id, title: title || "", body: body || "", ts: Date.now(), unread: true });
    notifs = notifs.slice(0, 40);
    LS.set("g_notifs", JSON.stringify(notifs));
    renderBell();
  }
  function renderBell(){
    const n = notifs.filter(x => x.unread).length;
    const b = $("g-bell-n");
    if (b){ b.textContent = n > 99 ? "99+" : n; b.style.display = n ? "grid" : "none"; }
  }
  if (!notifs.length) pushNotif("welcome", "Bienvenue sur Devs-Vpn Linux", "Mode VPN Global (TUN IPv4 + IPv6), anti-QUIC, partage LAN et diagnostic réel sont actifs.");

  function modal(o){
    const m = $("g-mod");
    m.innerHTML = `<div class="box">${o.icon ? ico(o.icon, o.iconCls) : ""}<h3>${esc(o.title || "")}</h3><div class="body">${o.html || ""}</div>
      <div class="acts">${(o.actions || [{ label: "Compris", cls: "main", close: true }]).map((a, i) => `<button class="g-b ${a.cls || "ghost"}" data-i="${i}">${esc(a.label)}</button>`).join("")}</div></div>`;
    m.querySelectorAll(".acts button").forEach(btn => {
      btn.onclick = () => {
        const a = (o.actions || [{ close: true }])[Number(btn.dataset.i)];
        if (a && a.fn){ const r = a.fn(m); if (r === false) return; }
        if (!a || a.close !== false) closeModal();
      };
    });
    m.classList.add("on");
    if (o.onOpen) o.onOpen(m);
  }
  function closeModal(){ $("g-mod").classList.remove("on"); }
  let toastT = 0;
  function toast(t){ const el = $("g-toast"); el.textContent = t; el.classList.add("on"); clearTimeout(toastT); toastT = setTimeout(() => el.classList.remove("on"), 2200); }

  function build(){
    document.body.classList.add("geny");
    if (P.light) document.body.classList.add("g-light");
    const root = document.createElement("div");
    root.id = "geny";
    root.innerHTML = `
    <div class="g-hdr">
      <div class="g-hdr-in">
        <div class="g-brand"><div class="g-logo"><img src="dragon-logo.png" alt="Devs-Vpn"></div><span class="g-name">Devs-Vpn</span></div>
        <div class="g-hdr-r">
          <div class="g-st" id="g-st"><i></i><span id="g-st-t">Déconnecté</span></div>
          <button class="g-sync" id="g-sync" title="Synchroniser">${IC.reset}</button>
          <button class="g-bell" id="g-bell">${IC.bell}<span id="g-bell-n">0</span></button>
        </div>
      </div>
    </div>
    <div id="g-scroll">

      <!-- ACCUEIL -->
      <div class="g-view on" id="g-v-home">
        <div class="g-h1">Votre connexion.<br>Sécurisée &amp; <span class="g-bs">Haute Vitesse</span>.</div>
        <div class="g-bann" id="g-bann"></div>
        <div class="g-pwr-wrap">
          <div class="g-orbit" id="g-orbit">
            <div class="g-dragon-track" aria-hidden="true"><img class="g-dragon-svg" src="dragon-orb.png" alt=""></div>
            <button class="g-pwr" id="g-pwr"><div class="core">${IC.power}</div></button>
          </div>
        </div>
        <div class="g-st-title" id="g-hs-t">Prêt</div>
        <div class="g-st-desc" id="g-hs-d">Cliquez sur le bouton pour protéger toutes vos applications.</div>
        <button class="g-st-cta" id="g-hs-cta">Cliquez pour vous connecter</button>
        <div class="g-key">${ico("key")}<b id="g-key">—</b><button class="g-pill-btn" id="g-key-cp">${IC.copy}Copier</button></div>
        <div class="g-grid2">
          <div class="g-mini"><div class="g-mini-h">${ico("down")}Réception</div><div class="g-mini-v" id="g-h-rx">0 o</div><div class="g-mini-s">Cumulé · cette session</div><div class="g-dash"></div></div>
          <div class="g-mini"><div class="g-mini-h">${ico("up","green")}Envoi</div><div class="g-mini-v" id="g-h-tx">0 o</div><div class="g-mini-s">Cumulé · cette session</div><div class="g-dash green"></div></div>
        </div>
        <div class="g-card" id="g-plan">
          <div class="g-plan-top">${ico("card")}<div><small>Mon forfait</small><b id="g-p-name">Aucun forfait</b></div><span class="g-badge" id="g-p-pct">—</span></div>
          <div class="g-plan-left" id="g-p-left">—</div>
          <div class="g-bar" id="g-p-bar"><i style="width:0%"></i></div>
          <div class="g-plan-meta" id="g-p-meta">—</div>
          <div class="g-btn2"><button class="g-b vio" id="g-p-det">Détail</button><button class="g-b grn" id="g-p-com">Communauté</button></div>
        </div>
        <div id="g-ad-slot"></div>
      </div>

      <!-- ACTIVITÉ -->
      <div class="g-view" id="g-v-act">
        <div class="g-h1">Votre activité</div>
        <div class="g-sub">Votre connexion, en un coup d'œil.</div>
        <div class="g-card">
          <div class="g-live-h"><b>Trafic en direct</b><span class="g-obs off" id="g-obs"><i></i>OBSERVÉ</span></div>
          <div class="g-leg"><span class="rx"><i></i>Réception <b id="g-leg-rx">0 o/s</b></span><span class="tx"><i></i>Envoi <b id="g-leg-tx">0 o/s</b></span></div>
          <div class="g-chart"><canvas id="g-cv"></canvas><div class="g-wait" id="g-wait">En attente de mesures</div></div>
          <div class="g-foot" id="g-foot">Pic : 0 o/s · 60 dernières secondes</div>
        </div>
        <div class="g-grid2">
          <div class="g-mini"><div class="g-mini-h">${ico("down")}Réception</div><div class="g-mini-v" id="g-a-dn">0</div><div class="g-mini-s"><span id="g-a-dnu">o/s</span> · en direct</div><div class="g-dash"></div></div>
          <div class="g-mini"><div class="g-mini-h">${ico("up","green")}Envoi</div><div class="g-mini-v" id="g-a-up">0</div><div class="g-mini-s"><span id="g-a-upu">o/s</span> · en direct</div><div class="g-dash green"></div></div>
        </div>
        <div class="g-card">
          <b style="font-size:20px;font-weight:400;display:block;margin-bottom:6px">Cette session</b>
          <div class="g-rows">
            <div class="g-r">${IC.down}<span>Données reçues</span><b id="g-s-rx">0 o</b></div>
            <div class="g-r">${IC.up}<span>Données envoyées</span><b id="g-s-tx">0 o</b></div>
            <div class="g-r">${IC.clock}<span>Durée observée</span><b id="g-s-dur">00:00:00</b></div>
          </div>
        </div>
        <div class="g-note">${IC.info}<div>Les débits correspondent au trafic réel de l'interface tunnel devsvpn0 (IPv4 + IPv6), actualisé chaque seconde.</div></div>
      </div>

      <!-- PLAY / HUB SERVICES (Forfaits, Commandes & Parrainage) -->
      <div class="g-view" id="g-v-play">
        <div class="g-h1">Services</div>
        <div class="g-sub">Forfaits, commandes Mobile Money &amp; parrainage.</div>
        <div class="g-hub-tabs" id="g-hub-tabs">
          <button type="button" class="g-hub-tab on" data-ht="space">👤 Mon Espace</button>
          <button type="button" class="g-hub-tab" data-ht="dlcfg">📥 Download configs</button>
          <button type="button" class="g-hub-tab" data-ht="plans">💎 Forfaits</button>
          <button type="button" class="g-hub-tab" data-ht="orders">🧾 Commandes</button>
          <button type="button" class="g-hub-tab" data-ht="ref">🎁 Parrainage</button>
          <button type="button" class="g-hub-tab" data-ht="redeem">🔑 Code</button>
          <button type="button" class="g-hub-tab" data-ht="ads">📣 Pub</button>
          <button type="button" class="g-hub-tab" data-ht="reseller">🤝 Revendeur</button>
          <button type="button" class="g-hub-tab" data-ht="speed">🌐 Speedtest</button>
          <button type="button" class="g-hub-tab" data-ht="support">🎧 Support</button>
        </div>
                <div id="g-space-pane">
          <div class="g-card">
            <div class="g-card-h">${ico("shield")}<div><b id="g-sp-name">Mon Espace PC</b><small id="g-sp-meta" style="display:block;font-size:12px;color:#a3a1ad">Synchronisé avec votre téléphone Android</small></div></div>
            <div id="g-sp-link-info" style="font-size:12.5px;color:#c4b5fd;margin-bottom:10px;line-height:1.5"></div>
            <div class="g-btn2" style="margin-top:0">
              <button type="button" class="g-b main" id="g-sp-sync">↻ Synchroniser</button>
              <button type="button" class="g-b vio" id="g-sp-buy">💎 Acheter forfait</button>
            </div>
          </div>
          <div class="g-card">
            <div class="g-card-h">${ico("list")}<b>Mes configs &amp; consommation</b></div>
            <div id="g-sp-cfgs" style="font-size:13px;color:#a3a1ad">Aucune configuration active. Cliquez sur Synchroniser.</div>
          </div>
          <div class="g-card">
            <div class="g-card-h">${ico("mega","amber")}<b>Écrire à un Admin / Revendeur</b></div>
            <select id="g-sp-rec" class="g-hub-in"></select>
            <textarea id="g-sp-msg" class="g-hub-in" rows="3" placeholder="Écrivez votre requête (support, réabonnement, question…)" maxlength="500"></textarea>
            <button type="button" class="g-b main" id="g-sp-send">📨 Envoyer la requête</button>
            <div id="g-sp-reqs" style="margin-top:12px"></div>
          </div>
        </div>
        <div id="g-dlcfg-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("dl","green")}<b>Download configs (Réinitialiser &amp; Télécharger)</b></div>
            <p style="margin-bottom:12px">Si la synchronisation normale dérange, ce bouton <b>réinitialise proprement le cache VPN</b> (sans perdre votre compte) et retélécharge toutes vos configurations actives directement depuis le serveur.<br><br>⚠️ Assurez-vous d'avoir un accès Internet actif.</p>
            <button type="button" class="g-b main" id="g-dlcfg-go">📥 Download configs</button>
            <div id="g-dlcfg-status" style="margin-top:10px;font-size:13px;color:#a3a1ad;text-align:center"></div>
          </div>
        </div>
        <div id="g-play-slot" style="display:none"></div>
        <div id="g-ref-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("spark")}<b>Inviter &amp; gagner de la connexion</b></div>
            <p id="g-ref-desc" style="margin-bottom:10px">Partagez votre lien vers le site officiel (Android, Linux, Windows). Votre invité saisit votre code promo lors de l'installation : dès son paiement validé dans l'app, vous recevez automatiquement votre bonus de connexion !</p>
            <div style="font-size:12px;color:#a3a1ad">Votre code promo parrain :</div>
            <div class="g-ref-code-box">
              <span class="g-ref-code-val" id="g-ref-mycode">•••••</span>
              <button type="button" class="g-pill-btn" id="g-ref-cp-code">${IC.copy}Copier</button>
            </div>
            <div style="font-size:12px;color:#a3a1ad;margin-bottom:6px">Lien officiel d'invitation (toutes versions) :</div>
            <div class="g-ref-link" id="g-ref-link">Chargement…</div>
            <div class="g-btn2" style="margin-top:0">
              <button type="button" class="g-b vio" id="g-ref-cp-link">🔗 Copier le lien</button>
              <button type="button" class="g-b main" id="g-ref-share">📤 Copier invitation</button>
            </div>
          </div>
          <div class="g-ref-stats">
            <div class="g-ref-stat"><b id="g-ref-cnt">0</b><small>Filleuls</small></div>
            <div class="g-ref-stat"><b id="g-ref-paid">0</b><small>Paiements</small></div>
            <div class="g-ref-stat"><b id="g-ref-gb">0 Go</b><small>Bonus gagné</small></div>
          </div>
          <div class="g-card">
            <div class="g-card-h">${ico("key","green")}<b>Code promo d'un parrain</b></div>
            <div id="g-ref-applied-box" style="display:none" class="g-ref-ok"></div>
            <div id="g-ref-form-box">
              <p style="margin-bottom:10px">Vous avez été invité par un ami ? Saisissez son code promo ci-dessous avant votre paiement.</p>
              <input id="g-ref-in" placeholder="Ex: A7K9P" maxlength="12" style="width:100%;padding:13px 15px;border-radius:14px;background:#221f2e;border:1px solid #2f2b3e;color:#f4f4f6;font-size:16px;text-transform:uppercase;letter-spacing:2px;box-sizing:border-box;margin-bottom:10px">
              <button type="button" class="g-b main" id="g-ref-submit">✅ Valider le code parrain</button>
            </div>
          </div>
        </div>
        <div id="g-redeem-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("key")}<b>Activer un code ou une recharge</b></div>
            <p>Collez un code forfait (<span class="mono">BLK-USER-…</span>), une recharge data (<span class="mono">DATA-…</span>) ou un lien <span class="mono">devsvpn://…</span>.</p>
            <input id="g-hub-code-in" class="g-hub-in" placeholder="BLK-USER-..., DATA-... ou devsvpn://..." autocomplete="off">
            <button type="button" class="g-b main" id="g-hub-code-go">✅ Activer maintenant</button>
            <div class="g-btn2">
              <button type="button" class="g-b vio" id="g-hub-code-paste">📋 Coller</button>
              <button type="button" class="g-b grn" id="g-hub-code-file">📁 Fichier .devsvpn</button>
            </div>
          </div>
        </div>
        <div id="g-ads-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("mega","amber")}<b>Faites connaître votre commerce</b></div>
            <p>Affichez votre publicité auprès de tous les utilisateurs actifs de Devs-Vpn. Choisissez la durée, payez par Mobile Money (OM / MoMo), et nous diffusons votre annonce.</p>
            <div class="g-btn2" style="margin-top:0">
              <button type="button" class="g-b main" id="g-hub-ad-new">📣 Faire ma pub</button>
              <button type="button" class="g-b vio" id="g-hub-ad-mine">📋 Mes pubs</button>
            </div>
          </div>
        </div>
        <div id="g-reseller-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("spark","green")}<b>Devenir Revendeur Devs-Vpn</b></div>
            <p>Gagnez des revenus en vendant des forfaits Orange &amp; MTN avec votre propre portail revendeur dédié.</p>
            <input id="g-res-name" class="g-hub-in" placeholder="Votre nom ou nom de boutique *" maxlength="80">
            <input id="g-res-wa" class="g-hub-in" type="tel" placeholder="Numéro WhatsApp * (ex: +237 6XX XX XX XX)" maxlength="40">
            <input id="g-res-city" class="g-hub-in" placeholder="Ville (ex: Douala, Yaoundé…)" maxlength="60">
            <textarea id="g-res-note" class="g-hub-in" rows="2" placeholder="Volume souhaité ou message (optionnel)" maxlength="240"></textarea>
            <button type="button" class="g-b main" id="g-res-submit">🚀 Envoyer ma demande</button>
          </div>
        </div>
        <div id="g-speed-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("act")}<b>Test de débit en direct</b></div>
            <div class="g-spd-big" id="g-spd-mbps">—</div>
            <div class="g-spd-sub" id="g-spd-sub">Appuyez ci-dessous pour mesurer votre débit réel</div>
            <div class="g-ref-stats" style="margin-bottom:14px">
              <div class="g-ref-stat"><b id="g-spd-ping">—</b><small>Ping (ms)</small></div>
              <div class="g-ref-stat"><b id="g-spd-mbs">—</b><small>Débit (Mo/s)</small></div>
              <div class="g-ref-stat"><b id="g-spd-st">—</b><small>État tunnel</small></div>
            </div>
            <button type="button" class="g-b main" id="g-spd-run">⚡ Lancer le test de débit</button>
          </div>
        </div>
        <div id="g-support-pane" style="display:none">
          <div class="g-card">
            <div class="g-card-h">${ico("info")}<b>Support &amp; Assistance Devs-Vpn</b></div>
            <p>Besoin d'aide pour un paiement Mobile Money, un forfait ou une connexion ? Contactez directement notre équipe officielle.</p>
            <div class="g-btn2" style="margin-top:0">
              <button type="button" class="g-b vio" id="g-hub-sup-com">💬 Communauté</button>
              <button type="button" class="g-b grn" id="g-hub-sup-sum">📄 Résumé app</button>
            </div>
          </div>
          <div class="g-card">
            <div class="g-card-h">${ico("shield")}<b>Questions fréquentes paiements</b></div>
            <p style="margin-bottom:6px">• <b>Paiement OM / MoMo :</b> transférez le montant exact puis envoyez la capture dans <i>Forfaits</i>. Activation rapide après vérification.</p>
            <p style="margin-bottom:0">• <b>Parrainage :</b> partagez votre lien dans <i>Parrainage</i>. Dès que votre filleul paie un forfait, votre bonus Go est crédité automatiquement.</p>
          </div>
        </div>
      </div>

      <!-- RÉGLAGES -->
      <div class="g-view" id="g-v-set">
        <div class="g-h1">À votre façon</div>
        <div class="g-sub">Les réglages qui vous sont utiles.</div>
        <div class="g-sec">Connexion</div>
        <div class="g-list">
          <div class="g-item" id="g-i-act">${ico("key")}<div class="tx"><b>Activation</b><small>Activer un nouveau forfait</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-sync">${ico("reset")}<div class="tx"><b>Synchroniser</b><small id="g-i-sync-s">Mettre à jour mes serveurs et forfaits</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-cfg">${ico("list")}<div class="tx"><b>Mes configurations</b><small id="g-i-cfg-s">—</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-eng">${ico("cpu")}<div class="tx"><b>Moteur de connexion</b><small id="g-i-eng-s">Automatique</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-tun">${ico("shield")}<div class="tx"><b>Mode VPN Global (TUN)</b><small>Forcer TOUTES les apps Linux (IPv4 + IPv6 + DNS)</small></div><button class="g-tog" id="g-tun-tog"></button></div>
          <div class="g-item" id="g-i-rec">${ico("reset")}<div class="tx"><b>Auto-reconnexion</b><small>Reprendre automatiquement en cas de coupure</small></div><button class="g-tog" id="g-rec-tog"></button></div>
        </div>
        <div class="g-sec">Partage de connexion (LAN)</div>
        <div class="g-list">
          <div class="g-item" id="g-i-sh">${ico("share")}<div class="tx"><b>Activer le partage LAN</b><small>Partagez votre VPN avec les appareils sur votre Wi-Fi (HTTP :8282 / SOCKS5 :10808)</small></div><button class="g-tog" id="g-sh-tog"></button></div>
        </div>
        <div class="g-sec">Application</div>
        <div class="g-list">
          <div class="g-item" id="g-i-upd">${ico("dl")}<div class="tx"><b>Mettre à jour l'application</b><small id="g-i-upd-s">Vérification…</small></div>${IC.chev}</div>
        </div>
        <div class="g-sec">Apparence et confort</div>
        <div class="g-list">
          <div class="g-item" id="g-i-lang">${ico("globe")}<div class="tx"><b>Langue</b><small id="g-i-lang-s">Français</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-app">${ico("sun")}<div class="tx"><b>Apparence</b><small id="g-i-app-s">Sombre</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-unit">${ico("act")}<div class="tx"><b>Unité des débits</b><small id="g-i-unit-s">—</small></div>${IC.chev}</div>
        </div>
        <div class="g-sec">Vos informations</div>
        <div class="g-list">
          <div class="g-item" id="g-i-inf">${ico("shield")}<div class="tx"><b>Informations de connexion</b><small>Comprendre ce qui est affiché</small></div>${IC.chev}</div>
          <div class="g-item" id="g-i-clr">${ico("reset")}<div class="tx"><b>Effacer le suivi en direct</b><small>Réinitialiser la courbe et la durée observée</small></div>${IC.chev}</div>
        </div>
        <div class="g-ver" id="g-ver">Devs-Vpn Linux · Version —</div>
      </div>

      <!-- OPTIONS -->
      <div class="g-view" id="g-v-opt">
        <div class="g-h1">Options</div>
        <div class="g-sub">Aide, diagnostic et publicité, au même endroit.</div>
        <div class="g-card">
          <div class="g-card-h">${ico("mega","amber")}<b>Faites connaître votre commerce</b></div>
          <p>Votre pub vue par les utilisateurs de Devs-Vpn. Vous choisissez la durée, vous payez par Mobile Money, nous vérifions et diffusons.</p>
          <div class="g-btn2" style="margin-top:0"><button class="g-b main" id="g-ad-new">Faire ma pub</button><button class="g-b vio" id="g-ad-mine">Mes pubs</button></div>
        </div>
        <div class="g-sec">Diagnostic du réseau</div>
        <div class="g-card">
          <div class="g-card-h">${ico("check")}<b>Vérifier ma connexion</b></div>
          <p id="g-dg-t">Connectez Devs-Vpn pour vérifier l'accès à Internet et votre IP de sortie.</p>
          <button class="g-b main" id="g-dg-b">Lancer la vérification</button>
        </div>
        <div class="g-sec">Authenticité</div>
        <div class="g-card">
          <div class="g-card-h">${ico("shield")}<b>Vérifier que mon app est la vraie Devs-Vpn</b></div>
          <p>Consultez l'empreinte cryptographique SHA-256 réelle de votre application Linux.</p>
          <button class="g-b main" id="g-au-b">Obtenir l'empreinte de vérification</button>
        </div>
        <div class="g-sec">Les questions fréquentes</div>
        <div class="g-list g-faq" id="g-faq"></div>
        <div class="g-card" style="margin-top:12px">
          <div class="g-card-h">${ico("info")}<b>Un problème persiste ?</b></div>
          <p>Préparez un résumé de l'état de l'application à communiquer à l'assistance.</p>
          <button class="g-b soft" id="g-sum-b">Prévisualiser le résumé</button>
        </div>
        <div class="g-list" style="margin-top:12px">
          <div class="g-item" id="g-i-logs">${ico("term")}<div class="tx"><b>Journal technique</b><small>Détails de connexion pour l'assistance</small></div>${IC.chev}</div>
        </div>
        <div id="g-logs-slot" style="display:none;margin-top:12px"></div>
        <button class="g-link" id="g-about">À propos de Devs-Vpn</button>
        <div class="g-opt-socials" id="g-opt-socials" style="display:none"></div>
      </div>
    </div>

    <nav class="g-nav">
      <div class="g-nav-in">
        <button class="on" data-v="home"><span class="i">${IC.home}</span>Accueil</button>
        <button data-v="act"><span class="i">${IC.act}</span>Activité</button>
        <button class="g-play" data-v="play"><span class="i"><span style="width:100%;height:100%;padding:3px;border-radius:50%;overflow:hidden;display:block"><img src="dragon-logo.png" alt="Services" style="width:100%;height:100%;border-radius:50%;object-fit:cover;display:block"></span></span>Services</button>
        <button data-v="set"><span class="i">${IC.set}</span>Réglages</button>
        <button data-v="opt"><span class="i">${IC.opt}</span>Options</button>
      </div>
    </nav>
    <div class="g-mod" id="g-mod"></div>
    <div class="g-toast" id="g-toast"></div>`;
    document.body.appendChild(root);

    ["ban-ann", "ban-msg", "ban-upd"].forEach(id => { const el = $(id); if (el) $("g-bann").appendChild(el); });
    const plans = $("tab-plans"); if (plans){ plans.classList.add("on"); $("g-play-slot").appendChild(plans); }
    const logs = $("tab-logs"); if (logs){ logs.classList.add("on"); $("g-logs-slot").appendChild(logs); }

    wire();
  }

  let curView = "home", hubTab = "space", _accData = null, _refData = null, _refPrompted = false;
  async function loadReferral(promptIfEmpty){
    if (!B.getReferral) return;
    try {
      const d = await B.getReferral();
      if (d && d.ok){
        _refData = d;
        renderReferral();
        if (promptIfEmpty && !d.referred_by && !_refPrompted && LS.get("g_ref_prompted", "") !== "1"){
          _refPrompted = true;
          LS.set("g_ref_prompted", "1");
          modal({
            icon: "spark", title: "Code promo parrain",
            html: `Vous avez été invité sur Devs-Vpn par un ami ? Saisissez son code promo ci-dessous.<br><small style="color:#a3a1ad">Dès que vous validez un paiement dans l'app, votre parrain reçoit automatiquement son bonus de connexion (+${d.bonus_gb || 1} Go).</small>
              <input id="g-ref-modal-in" placeholder="Code promo (ex: A7K9P)" maxlength="12" autocomplete="off" style="text-transform:uppercase;letter-spacing:2px">`,
            actions: [
              { label: "Passer", cls: "ghost" },
              { label: "Valider", cls: "main", close: false, fn: async () => {
                const val = ($("g-ref-modal-in").value || "").trim().toUpperCase();
                if (!val || val.length < 3){ toast("Saisissez un code promo valide"); return false; }
                const r = await B.applyReferral(val);
                if (r && r.ok){ closeModal(); toast(r.message || "Code parrain validé ✓"); loadReferral(false); }
                else toast((r && r.error) || "Code parrain invalide");
                return false;
              } }
            ]
          });
        }
      }
    } catch(_){}
  }
  function renderReferral(){
    const r = _refData || {};
    const code = r.promo || "—";
    const link = r.invite_url || "https://devs-vpn-panel.vercel.app/telecharger";
    const bonus = r.bonus_gb || 1;
    if ($("g-ref-mycode")) $("g-ref-mycode").textContent = code;
    if ($("g-ref-link")) $("g-ref-link").textContent = link;
    if ($("g-ref-desc")) $("g-ref-desc").textContent = `Partagez votre lien vers le site officiel (Android, Linux, Windows). Votre invité saisit votre code promo (${code}) lors de l'installation : dès son paiement validé dans l'app, vous recevez automatiquement +${bonus} Go de connexion !`;
    if ($("g-ref-cnt")) $("g-ref-cnt").textContent = String(r.referrals_count || 0);
    if ($("g-ref-paid")) $("g-ref-paid").textContent = String(r.paid_referrals_count || 0);
    if ($("g-ref-gb")) $("g-ref-gb").textContent = (r.total_bonus_gb || 0) + " Go";
    const appBox = $("g-ref-applied-box"), formBox = $("g-ref-form-box");
    if (r.referred_by_promo){
      if (appBox){ appBox.style.display = "block"; appBox.innerHTML = `✅ Code parrain <b>${esc(r.referred_by_promo)}</b> validé ! Dès que vous payez un forfait dans l'app, votre parrain reçoit <b>+${bonus} Go</b> de connexion.`; }
      if (formBox) formBox.style.display = "none";
    } else {
      if (appBox) appBox.style.display = "none";
      if (formBox) formBox.style.display = "block";
    }
  }
  async function loadAccount(){
    if (!B.getAccount) return;
    try {
      const d = await B.getAccount();
      if (d && d.ok){ _accData = d; renderSpace(); }
    } catch(_){}
  }
  function renderSpace(){
    const d = _accData || {};
    const acc = d.account || null;
    const hw = L.hwid || S().hwid || "—";
    if ($("g-sp-name")) $("g-sp-name").textContent = acc ? ("👤 " + acc.full_name) : "Mon Espace PC";
    if ($("g-sp-meta")) $("g-sp-meta").textContent = acc ? ("Lié au téléphone · " + (acc.phone || "") + " · HWID PC: " + hw) : ("Non lié à un téléphone · HWID PC: " + hw);
    const info = $("g-sp-link-info");
    if (info){
      if (acc) info.innerHTML = "✅ Connecté à l'espace de votre téléphone Android (<b>" + esc(acc.android_hwid) + "</b>). Cliquez sur <b>Synchroniser</b> pour actualiser vos configs partagées.";
      else info.innerHTML = "💡 Pour partager vos forfaits Android sur cet ordinateur, copiez ce HWID PC (<b class='mono'>" + esc(hw) + "</b>) et ajoutez-le dans <b>Mon Espace</b> sur votre téléphone Android, puis cliquez sur <b>Synchroniser</b>.";
    }
    const sel = $("g-sp-rec");
    if (sel && Array.isArray(d.recipients) && d.recipients.length){
      const prev = sel.value;
      sel.innerHTML = d.recipients.map(r => `<option value="${esc(r.type)}:${Number(r.id || 0)}">${esc(r.name)}</option>`).join("");
      if (prev) sel.value = prev;
    }
    const reqBox = $("g-sp-reqs");
    if (reqBox){
      const rl = Array.isArray(d.my_requests) ? d.my_requests : [];
      reqBox.innerHTML = rl.length ? rl.slice(0, 5).map(r => `<div class="g-ad-row"><b>${r.req_type === "renewal" ? "🔄 Réabonnement" : "💬 Requête"} → ${esc(r.target_name)}</b><small>${esc(r.message)}<br>${esc(r.created)}</small></div>`).join("") : "";
    }
    const box = $("g-sp-cfgs");
    if (!box) return;
    const st = S();
    const cfgs = (st.configs || []).filter(c => !c.isLocal && Number(c.cid || 0) > 0);
    if (!cfgs.length){ box.innerHTML = '<div style="color:#a3a1ad;font-size:13px">Aucune configuration disponible. Liez cet ordinateur dans votre téléphone Android puis cliquez sur Synchroniser.</div>'; return; }
    box.innerHTML = cfgs.map(c => {
      const pi = planInfo(c) || { tot: 0, used: 0, left: 0, pct: 0 };
      const isAct = String(c.cid) === String(st.activeCid);
      const pct = pi.tot > 0 ? Math.min(100, Math.round(pi.pct)) : 0;
      return `<div class="g-sp-cfg ${isAct ? "on" : ""}">
        <div class="g-sp-cfg-top"><b>${esc(c.plan && c.plan !== "Standard" ? c.plan : c.name)}</b><span style="font-size:11.5px;color:${isAct ? "#4ade80" : "#c4b5fd"}">${isAct ? "● Active" : (pi.tot > 0 ? pct + " %" : "∞")}</span></div>
        <div style="font-size:12px;color:#a3a1ad;margin-bottom:6px">${pi.tot > 0 ? (fBytes(pi.used) + " / " + fBytes(pi.tot) + " (" + fBytes(pi.left) + " restants)") : (fBytes(pi.used) + " utilisés · Illimité")} · ${esc(remainTxt(c.exp))}</div>
        <div class="g-bar"><i style="width:${pi.tot > 0 ? Math.max(2, pct) : 100}%"></i></div>
        <div class="g-sp-cfg-acts">
          <button type="button" class="g-b ${isAct ? "grn" : "main"}" style="padding:10px;font-size:13px" data-sp-use="${c.cid}">${isAct ? "✓ Sélectionnée" : "⚡ Utiliser"}</button>
          <button type="button" class="g-b vio" style="padding:10px;font-size:13px" data-sp-ren="${c.cid}" data-sp-nm="${esc(c.name)}">🔄 Réabonner</button>
        </div>
      </div>`;
    }).join("");
    box.querySelectorAll("[data-sp-use]").forEach(b => b.onclick = async () => {
      if (S().connected) { toast("Déconnectez-vous pour changer de configuration", "err"); return; }
      const cid = Number(b.dataset.spUse);
      S().activeCid = cid;
      if (typeof selectConfig === "function") selectConfig(cid); else await B.setActiveCid(cid);
      renderAll();
      toast("Configuration sélectionnée ✓");
      go("home");
    });
    box.querySelectorAll("[data-sp-ren]").forEach(b => b.onclick = () => {
      const cid = Number(b.dataset.spRen), nm = b.dataset.spNm || ("#" + cid);
      modal({
        icon: "reset", title: "Demander un réabonnement",
        html: `Demander le réabonnement de <b>${esc(nm)}</b>.<input id="g-ren-msg" placeholder="Précisez le forfait souhaité">`,
        actions: [
          { label: "Annuler", cls: "ghost" },
          { label: "Envoyer", cls: "main", fn: async () => {
            const m = ($("g-ren-msg").value || "").trim() || ("Demande de réabonnement pour " + nm);
            const recVal = ($("g-sp-rec") && $("g-sp-rec").value) ? $("g-sp-rec").value.split(":") : ["superadmin", "0"];
            const r = await B.sendAccountRequest({ target_type: recVal[0], target_id: Number(recVal[1] || 0), req_type: "renewal", config_id: cid, message: m });
            toast((r && r.ok) ? (r.message || "Demande envoyée ✓") : ((r && r.error) || "Erreur"));
            loadAccount();
          } }
        ]
      });
    });
  }
  function setHubTab(t){
    hubTab = t || "space";
    document.querySelectorAll("#g-hub-tabs .g-hub-tab").forEach(b => b.classList.toggle("on", b.dataset.ht === hubTab));
    const slot = $("g-play-slot");
    const extraPanes = {
      space: $("g-space-pane"),
      dlcfg: $("g-dlcfg-pane"),
      ref: $("g-ref-pane"),
      redeem: $("g-redeem-pane"),
      ads: $("g-ads-pane"),
      reseller: $("g-reseller-pane"),
      speed: $("g-speed-pane"),
      support: $("g-support-pane")
    };
    Object.keys(extraPanes).forEach(k => { if (extraPanes[k]) extraPanes[k].style.display = (hubTab === k) ? "block" : "none"; });
    const plansCard = $("plans-card"), ordersCard = $("orders-card"), payView = $("plan-pay-view"), listView = $("plans-list-view");
    if (hubTab === "plans" || hubTab === "orders"){
      if (slot) slot.style.display = "block";
      if (hubTab === "orders"){
        if (payView) payView.style.display = "none";
        if (listView) listView.style.display = "flex";
        if (plansCard) plansCard.style.display = "none";
        if (ordersCard) ordersCard.style.display = "block";
        if (typeof loadMyOrders === "function") loadMyOrders();
      } else {
        if (plansCard) plansCard.style.display = "block";
        if (ordersCard) ordersCard.style.display = "none";
      }
    } else {
      if (slot) slot.style.display = "none";
      if (hubTab === "space"){ loadAccount(); renderSpace(); }
      if (hubTab === "ref") loadReferral(false);
      if (hubTab === "speed"){ if ($("g-spd-st")) $("g-spd-st").textContent = (L.connected || S().connected) ? "VPN ON" : "Direct"; }
    }
  }
  function go(v){
    curView = v;
    document.querySelectorAll(".g-nav button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
    document.querySelectorAll(".g-view").forEach(x => x.classList.toggle("on", x.id === "g-v-" + v));
    $("g-st").style.display = v === "home" ? "none" : "inline-flex";
    $("g-scroll").scrollTop = 0;
    if (v === "play"){
      if (typeof loadPlans === "function") loadPlans();
      loadReferral(false);
      setHubTab(hubTab);
    }
    if (v === "act") drawChart();
  }
  window.switchTab = function(t){
    if (t === "plans") go("play");
    else if (t === "usage") go("act");
    else if (t === "info" || t === "updates") go("set");
    else if (t === "logs"){ go("opt"); toggleLogs(true); }
    else go("home");
  };

  async function connectToggle(){
    if (L.busy) return;
    const st = S();
    if (L.connected || st.connected){
      L.busy = true;
      renderAll();
      try { await B.disconnect(); } finally {
        L.busy = false;
        L.connected = false;
        st.connected = false;
        L.obsStart = 0; L.rx = 0; L.tx = 0; L.down = 0; L.up = 0;
        renderAll();
      }
      return;
    }
    const c = activeCfg();
    if (!c){ openActivation(); return; }
    const pi = planInfo(c);
    if (pi && pi.dead){ openActivation(); return; }
    L.busy = true;
    renderAll();
    try {
      const res = await B.connect(c.cid);
      if (res && res.ok){
        L.connected = true;
        st.connected = true;
        if (!L.connectedAt) L.connectedAt = Date.now();
        if (!L.obsStart) L.obsStart = L.connectedAt;
      } else {
        L.connected = false;
        st.connected = false;
        if (res && res.error) toast(res.error);
      }
    } catch (e) {
      L.connected = false;
      st.connected = false;
      toast(e.message || "Erreur de connexion");
    } finally {
      L.busy = false;
      renderAll();
    }
  }

  async function doSyncNow(){
    const b = $("g-sync"); if (b) b.classList.add("spin");
    const s = $("g-i-sync-s"); if (s) s.textContent = "Synchronisation en cours…";
    toast("Synchronisation…");
    try{
      if (B.syncNow) await B.syncNow();
      const r = await B.hello();
      L.lastSync = Date.now();
      const st = S();
      if (r && Array.isArray(r.configs)){
        st.configs = r.configs;
        if (!st.activeCid && st.configs.length) st.activeCid = st.configs[0].cid;
      }
      if (typeof applyPanelStatus === "function" && r) applyPanelStatus(r);
      if (typeof renderConfigs === "function") renderConfigs();
      if (s) s.textContent = "Synchronisé à " + new Date().toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
      toast("Synchronisé ✓");
    }catch(_){
      if (s) s.textContent = "Hors ligne — réessayez";
      toast("Hors ligne");
    }
    if (b) b.classList.remove("spin");
    renderAll();
  }

  function copyKey(){
    const st = S();
    if (B.copyText) B.copyText(st.hwid || L.hwid || "");
    toast("Identifiant copié");
  }
  function openCommunity(){
    const so = (S().socials) || {};
    const url = so.whatsapp || so.telegram || so.facebook;
    if (url && B.openUrl) B.openUrl(url); else toast("Aucun lien communauté configuré");
  }
  function openPlanDetail(){
    const c = activeCfg();
    if (!c){ modal({ icon: "info", title: "Mon forfait", html: "Aucun forfait actif. Activez un code depuis Réglages › Activation." }); return; }
    const pi = planInfo(c);
    const stateTxt = pi.dead ? (pi.quota ? "Volume épuisé" : pi.expired ? "Forfait expiré" : "Forfait indisponible") : "Forfait actif";
    modal({ icon: "info", title: "Mon forfait", html: `
      ${esc(c.plan || "Standard")}<br>${stateTxt}<br><br>
      Volume inclus : ${pi.tot > 0 ? fBytes(pi.tot) : "Illimité"}<br>
      Utilisé : ${fBytes(pi.used)}<br>
      Restant : ${pi.tot > 0 ? fBytes(pi.left) : "Illimité"}<br>
      Reçu (session) : ${fBytes(L.rx)}<br>
      Envoyé (session) : ${fBytes(L.tx)}<br><br>
      Configuration : ${esc(c.name)}<br>
      Fin du forfait : ${c.exp ? fDate(c.exp) : "Sans date de fin"}<br>
      ${esc(remainTxt(c.exp))}<br><br>
      Actualisé le : ${L.lastSync ? new Date(L.lastSync).toLocaleString("fr-FR", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "—"}<br><br>
      Les données envoyées et reçues sont additionnées (1 Go = 1 024 Mo) et synchronisées avec le serveur.` });
  }
  async function openActivation(){
    let clip = "";
    try{ clip = await B.readClipboard(); }catch(_){}
    const pre = clip && /^(BLK-|DATA-|devsvpn:\/\/)/i.test(clip.trim()) ? clip.trim() : "";
    modal({
      icon: "key", title: "Activer Devs-Vpn",
      html: `Collez le code fourni par votre revendeur (BLK-USER-…, DATA-… ou devsvpn://…), puis indiquez votre numéro WhatsApp.
        <input id="g-ac-code" placeholder="Collez le code fourni par votre revendeur" value="${esc(pre)}" autocomplete="off">
        <input id="g-ac-wa" type="tel" placeholder="+237 6 XX XX XX XX" value="${esc(P.wa)}">`,
      actions: [
        { label: "Annuler", cls: "ghost" },
        { label: "Activer", cls: "main", fn: async () => {
          const code = ($("g-ac-code").value || "").trim();
          const wa = ($("g-ac-wa").value || "").trim();
          if (!code){ toast("Collez votre code d'activation"); return false; }
          P.wa = wa; LS.set("g_wa", wa);
          toast("Activation en cours…");
          const r = await B.redeem(code);
          if (r && r.ok){
            const st = S();
            if (r.configs){ st.configs = r.configs; if (r.entry) st.activeCid = r.entry.cid; }
            if (typeof renderConfigs === "function") renderConfigs();
            toast("Forfait activé ✓");
            renderAll();
          } else {
            toast((r && r.error) || "Code invalide");
          }
        } }
      ]
    });
  }
  const CARRIER_META = {
    all: {
      label: "Tous",
      logo: '<span class="g-c-logo" style="background:linear-gradient(135deg,#7c3aed,#c084fc);color:#fff;font-size:11px">🌐</span>'
    },
    mtn: {
      label: "MTN",
      logo: '<span class="g-c-logo" style="background:#ffcc00"><svg viewBox="0 0 24 24" width="20" height="20"><rect width="24" height="24" rx="5" fill="#ffcc00"/><ellipse cx="12" cy="12" rx="9.5" ry="6" fill="none" stroke="#111" stroke-width="1.6"/><text x="12" y="14.5" text-anchor="middle" font-size="7.2" font-weight="900" font-family="system-ui,sans-serif" fill="#111">MTN</text></svg></span>'
    },
    orange: {
      label: "Orange",
      logo: '<span class="g-c-logo" style="background:#ff6600"><svg viewBox="0 0 24 24" width="20" height="20"><rect width="24" height="24" rx="4" fill="#ff6600"/><text x="12" y="18.5" text-anchor="middle" font-size="6.4" font-weight="800" font-family="system-ui,sans-serif" fill="#fff">orange</text></svg></span>'
    },
    camtel: {
      label: "Camtel",
      logo: '<span class="g-c-logo" style="background:#0ea5e9"><svg viewBox="0 0 24 24" width="20" height="20"><rect width="24" height="24" rx="5" fill="#0ea5e9"/><text x="12" y="14.8" text-anchor="middle" font-size="7" font-weight="900" font-family="system-ui,sans-serif" fill="#fff">CAM</text></svg></span>'
    },
    local: {
      label: "Locales",
      logo: '<span class="g-c-logo" style="background:#2a2240;color:#c084fc;font-size:11px">⚙️</span>'
    }
  };
  function cfgCategories(c){
    const cats = new Set();
    if (c && c.plan === "Locale") cats.add("local");
    const raw = [];
    if (c && c.carrier) raw.push(String(c.carrier));
    if (c && Array.isArray(c.carriers)) c.carriers.forEach(x => raw.push(String(x)));
    if (c && c.group_name) raw.push(String(c.group_name));
    const txt = ((c && c.name) || "") + " " + ((c && c.plan) || "");
    if (/\bmtn\b/i.test(txt)) cats.add("mtn");
    if (/\borange\b/i.test(txt)) cats.add("orange");
    if (/\bcamtel\b/i.test(txt)) cats.add("camtel");
    raw.forEach(r => {
      const k = r.trim().toLowerCase();
      if (!k || k === "all" || k === "tous") return;
      cats.add(k);
    });
    return Array.from(cats);
  }
  function buildCarrierTabs(list){
    const keys = ["all", "mtn", "orange"];
    const extra = new Set();
    list.forEach(c => cfgCategories(c).forEach(k => { if (!keys.includes(k)) extra.add(k); }));
    extra.forEach(k => keys.push(k));
    return keys.map(k => {
      const m = CARRIER_META[k] || {
        label: k.charAt(0).toUpperCase() + k.slice(1),
        logo: `<span class="g-c-logo" style="background:#2a2240;color:#c4b5fd;font-size:10px;font-weight:800">${esc(k.slice(0,2).toUpperCase())}</span>`
      };
      const count = k === "all" ? list.length : list.filter(c => cfgCategories(c).includes(k)).length;
      return { key: k, label: m.label, logo: m.logo, count };
    });
  }
  let activeCfgTab = "all";
  const linuxPings = {};
  function openConfigs(tabKey){
    const st = S();
    const list = st.configs || [];
    const tabs = buildCarrierTabs(list);
    if (tabKey) activeCfgTab = tabKey;
    if (!tabs.some(t => t.key === activeCfgTab)) activeCfgTab = "all";
    const filtered = activeCfgTab === "all" ? list : list.filter(c => cfgCategories(c).includes(activeCfgTab));
    const tabsHtml = `<div class="g-ctabs">${tabs.map(t => `<button type="button" class="g-ctab ${t.key === activeCfgTab ? "on" : ""}" data-tab="${esc(t.key)}">${t.logo}<span>${esc(t.label)}</span><span class="cnt">${t.count}</span></button>`).join("")}</div>`;
    const curLabel = (tabs.find(t => t.key === activeCfgTab) || { label: "" }).label;
    const html = tabsHtml + `<div class="g-cfgs">${filtered.length ? filtered.map(c => {
      const p = linuxPings[c.cid];
      const pi = planInfo(c);
      const tags = cfgCategories(c);
      const tagHtml = tags.length ? `<div class="g-c-tags">${tags.map(k => `<span class="g-c-tag ${esc(k)}">${esc((CARRIER_META[k] && CARRIER_META[k].label) || k.toUpperCase())}</span>`).join("")}</div>` : `<div class="g-c-tags"><span class="g-c-tag">Multi-opérateurs</span></div>`;
      return `<div class="g-c ${String(c.cid) === String(st.activeCid) ? "on" : ""}" data-cid="${esc(c.cid)}"><div><b>${esc(c.name)}</b><small>${esc(c.plan || "Standard")} · ${c.gb ? fBytes(pi.used) + " / " + c.gb + " Go" : "Illimité"} · ${esc(remainTxt(c.exp))}</small>${tagHtml}</div>
        ${p ? `<span class="p ${p.ok ? "" : "bad"}">${p.ok ? p.ms + " ms" : "HS"}</span>` : ""}<button type="button" class="x" data-del="${esc(c.cid)}">✕</button></div>`;
    }).join("") : `<div style="color:#a3a1ad;padding:16px 4px;text-align:center">Aucune configuration <b>${esc(curLabel)}</b> disponible.${activeCfgTab !== "all" && list.length ? '<br><small>Consultez l\'onglet <b>Tous</b> ou activez un code ' + esc(curLabel) + '.</small>' : ''}</div>`}</div>`;
    modal({
      icon: "list", title: "Mes configurations", html,
      actions: [
        { label: "Tester", cls: "vio", close: false, fn: async () => {
          toast("Test des serveurs…");
          await Promise.all(filtered.map(async (c) => {
            try { linuxPings[c.cid] = await B.pingServer(c.cid); } catch (_) { linuxPings[c.cid] = { ok: false }; }
          }));
          if ($("g-mod").classList.contains("on")) openConfigs(activeCfgTab);
        } },
        { label: "Ajouter", cls: "main", close: false, fn: () => openAddConfig() }
      ],
      onOpen: (m) => {
        m.querySelectorAll(".g-ctab").forEach(tb => tb.onclick = () => openConfigs(tb.dataset.tab));
        m.querySelectorAll(".g-c").forEach(el => el.onclick = async (e) => {
          const delBtn = e.target.closest("[data-del]");
          if (delBtn){
            e.stopPropagation();
            const rawDel = delBtn.dataset.del;
            const foundDel = (st.configs || []).find(x => String(x.cid) === String(rawDel));
            const targetCid = foundDel ? foundDel.cid : rawDel;
            const r = await B.deleteConfig(targetCid);
            if (r && r.ok){
              st.configs = r.configs || [];
              st.activeCid = r.activeCid;
              if (typeof renderConfigs === "function") renderConfigs();
              toast("Configuration supprimée ✓");
            }
            openConfigs(activeCfgTab);
            renderAll();
            return;
          }
          if (st.connected){ toast("Déconnectez-vous pour changer de configuration"); return; }
          const rawCid = el.dataset.cid;
          const picked = (st.configs || []).find(x => String(x.cid) === String(rawCid));
          if (!picked) return;
          st.activeCid = picked.cid;
          if (B.setActiveCid) await B.setActiveCid(picked.cid);
          if (typeof renderConfigs === "function") renderConfigs();
          closeModal(); renderAll(); toast("Sélectionné : " + picked.name);
        });
      }
    });
  }
  function openAddConfig(){
    modal({
      icon: "plus", title: "Ajouter une configuration",
      html: `<div class="g-opt" id="g-ad-code"><div><b>Code d'activation</b><small>BLK-USER-…, DATA-… ou devsvpn://</small></div></div>
        <div class="g-opt" id="g-ad-file"><div><b>Fichier .devsvpn</b><small>Importer depuis votre ordinateur</small></div></div>
        <div class="g-opt" id="g-ad-loc"><div><b>Configuration locale</b><small>SSH, VLESS, VMess, Trojan, WireGuard, OpenVPN…</small></div></div>`,
      actions: [{ label: "Fermer", cls: "soft" }],
      onOpen: () => {
        $("g-ad-code").onclick = () => { closeModal(); openActivation(); };
        $("g-ad-file").onclick = async () => {
          closeModal();
          const r = await B.importFile();
          if (r && r.ok){ const st = S(); st.configs = r.configs || st.configs; if (r.entry) st.activeCid = r.entry.cid; if (typeof renderConfigs === "function") renderConfigs(); toast("Config importée ✓"); renderAll(); }
        };
        $("g-ad-loc").onclick = () => { closeModal(); if (typeof openLocalCfgModal === "function") openLocalCfgModal(); };
      }
    });
  }
  function choose(title, icon, opts, cur, onPick){
    modal({
      icon, title,
      html: opts.map(o => `<div class="g-opt ${o.v === cur ? "on" : ""}" data-v="${esc(o.v)}"><div><b>${esc(o.t)}</b>${o.s ? `<small>${esc(o.s)}</small>` : ""}</div><span class="g-radio"></span></div>`).join(""),
      actions: [{ label: "Fermer", cls: "soft" }],
      onOpen: (m) => m.querySelectorAll(".g-opt").forEach(el => el.onclick = () => {
        m.querySelectorAll(".g-opt").forEach(x => x.classList.toggle("on", x === el));
        onPick(el.dataset.v);
        setTimeout(closeModal, 180);
      })
    });
  }
  function engineCur(){ return LS.get("devs_engine", "auto"); }
  const ENG = { auto: "Automatique (recommandé)", ssh: "SSH uniquement", vless: "Xray-core uniquement" };
  function openEngine(){
    choose("Moteur de connexion", "cpu", [
      { v: "auto", t: "Automatique (recommandé)", s: "Devs-Vpn choisit le meilleur protocole." },
      { v: "ssh", t: "SSH", s: "Tunnels SSH / Payload / SNI." },
      { v: "vless", t: "Xray-core", s: "VLESS, VMess, Trojan, Hysteria…" }
    ], engineCur(), (v) => { LS.set("devs_engine", v); B.setEngineMode(v); renderSettings(); });
  }
  async function toggleShare(){
    const next = !L.shareEnabled;
    const r = await B.setShareEnabled(next);
    L.shareEnabled = Boolean(r && r.enabled);
    renderSettings();
    if (L.shareEnabled){
      const info = await B.getShareInfo();
      const ip = (info.ips && info.ips[0] && info.ips[0].ip) || "IP-DE-CE-PC";
      modal({
        icon: "share", title: "Partage LAN activé",
        html: `Les autres appareils sur votre Wi-Fi peuvent utiliser ce VPN via proxy manuel :<br><br>
          <div class="g-code" style="font-size:18px;letter-spacing:1px">${esc(ip)} : ${info.httpPort || 8282}</div>
          Proxy SOCKS5 : <b>${esc(ip)}:${info.socksPort || 10808}</b><br><br>
          ${S().connected ? "Reconnectez le VPN pour activer l'écoute sur le réseau local." : "Connectez Devs-Vpn pour démarrer le partage."}`
      });
    } else toast("Partage LAN désactivé");
  }
  let updInfo = null;
  function openUpdate(){
    const has = updInfo && (updInfo.update_available || updInfo.must_update || updInfo.warning_update);
    if (has){
      modal({ icon: "dl", title: "Mise à jour disponible", html: `Version ${esc(updInfo.latest_version)} prête à installer.<br><br>${esc(updInfo.changelog || "")}`,
        actions: [{ label: "Plus tard", cls: "ghost" }, { label: "Mettre à jour", cls: "main", fn: () => { B.installUpdate(updInfo.download_url); toast("Téléchargement…"); } }] });
    } else {
      doSyncNow();
    }
  }
  function openNotifs(){
    const html = notifs.length ? notifs.map(n => `<div class="g-notif"><b>${n.unread ? "<i></i>" : ""}${esc(n.title)}</b><p>${esc(n.body)}</p><small>${new Date(n.ts).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" })}</small></div>`).join("")
      : '<div style="color:#a3a1ad;text-align:center;padding:20px 0">Aucune notification</div>';
    modal({ icon: "bell", title: "Notifications", html,
      actions: [{ label: "Fermer", cls: "ghost" }, { label: "Tout effacer", cls: "main", fn: () => { notifs = []; LS.set("g_notifs", "[]"); renderBell(); } }] });
    notifs.forEach(n => n.unread = false); LS.set("g_notifs", JSON.stringify(notifs)); renderBell();
  }
  function clearLive(){
    L.hRx = []; L.hTx = []; L.obsStart = S().connected ? Date.now() : 0;
    const st = S();
    if (Array.isArray(st.chartDown)) st.chartDown.fill(0);
    if (Array.isArray(st.chartUp)) st.chartUp.fill(0);
    drawChart(); renderAct(); toast("Suivi en direct réinitialisé");
  }
  async function runDiag(){
    const st = S();
    if (!st.connected) return;
    const b = $("g-dg-b"), t = $("g-dg-t");
    b.disabled = true; b.textContent = "Vérification…"; t.textContent = "Test réel via le tunnel SOCKS5 (HTTP 204 + IP de sortie)…";
    try{
      const d = await B.runDiagnostic();
      b.disabled = false; b.textContent = "Relancer la vérification";
      if (d && d.ok){
        const ipTxt = d.ip ? ` · IP sortie <b>${esc(d.ip)}</b>` : "";
        t.innerHTML = `<span style="color:#4ade80">✓ Tunnel réel opérationnel (HTTP ${d.http || 204})</span> · latence <b>${d.ms} ms</b>${ipTxt}`;
        L.lastDiag = `OK HTTP ${d.http || 204} · ${d.ms} ms` + (d.ip ? ` · IP ${d.ip}` : "");
      } else {
        t.innerHTML = `<span style="color:#f87171">✕ Échec tunnel : ${esc((d && d.error) || "Injoignable")}</span>`;
        L.lastDiag = "Échec : " + ((d && d.error) || "Injoignable");
      }
    }catch(e){
      b.disabled = false; b.textContent = "Relancer la vérification";
      t.innerHTML = `<span style="color:#f87171">✕ Erreur : ${esc(e.message)}</span>`;
    }
  }
  async function authCode(){
    const st = S();
    const sig = await B.getAppSignature();
    const sha = (sig && sig.sha256) || "";
    const code = (sig && sig.shortCode) || "000000";
    const shaFmt = sha ? sha.match(/.{1,8}/g).slice(0, 4).join(" ") + "…" : "Indisponible";
    modal({ icon: "shield", title: "Empreinte officielle Linux",
      html: `Empreinte cryptographique SHA-256 réelle de votre application Linux.
        <div class="g-code">${code.slice(0,3)} ${code.slice(3)}</div>
        <b>Package :</b> ${esc((sig && sig.pkg) || "com.devsdylan.devsvpn.linux")}<br>
        <b>Version :</b> ${esc((sig && sig.version) || L.ver || "—")}<br>
        <b>SHA-256 :</b> <span style="font-family:ui-monospace,monospace;font-size:12px;word-break:break-all">${esc(shaFmt)}</span><br>
        <b>Identifiant :</b> ${esc(st.hwid || L.hwid || "—")}`,
      actions: [{ label: "Copier", cls: "vio", close: false, fn: () => { B.copyText(`Devs-Vpn Linux v${L.ver}\nCode : ${code}\nSHA-256 : ${sha}\nHWID : ${st.hwid || L.hwid}`); toast("Empreinte copiée"); } },
                { label: "Canal officiel", cls: "main", fn: openCommunity }] });
  }
  const FAQ = [
    ["Comment me connecter ?", "Activez votre forfait (Réglages › Activation) puis cliquez sur le grand bouton central. Le mode VPN Global (TUN) redirige automatiquement toutes vos applications Linux (navigateur, terminal, IDE, IPv4 + IPv6 + DNS)."],
    ["La connexion ne démarre pas", "Cliquez sur ↻ Synchroniser en haut à droite pour récupérer la dernière config serveur, puis réessayez. Si besoin, utilisez Options › Vérifier ma connexion."],
    ["Que représentent les compteurs de l'accueil ?", "Réception et Envoi lisent le volume réel transféré sur l'interface tunnel noyau devsvpn0 pendant la session."],
    ["Pourquoi le débit varie-t-il ?", "Le débit dépend de votre réseau local, de la charge du serveur relais et du site consulté."],
    ["Puis-je minimiser l'application ?", "Oui : minimisée, l'interface coupe les rafraîchissements UI (0 % CPU) pendant que le tunnel reste actif."]
  ];
  function summaryText(){
    const st = S(); const c = activeCfg(); const pi = planInfo(c);
    return [
      "Résumé Devs-Vpn Linux",
      "Date : " + new Date().toLocaleString("fr-FR"),
      "Version : " + (L.ver || "—"),
      "Identifiant : " + (st.hwid || L.hwid || "—"),
      "État : " + (st.connected ? "Connecté" : "Déconnecté"),
      "Mode TUN Global : " + (P.tun ? "Activé (IPv4 + IPv6)" : "Désactivé (Proxy GNOME)"),
      "Configuration : " + (c ? c.name + " (" + (c.state || "—") + ")" : "Aucune"),
      "Volume : " + (pi ? (pi.tot > 0 ? fBytes(pi.used) + " / " + fBytes(pi.tot) : "Illimité") : "—"),
      "Moteur : " + (ENG[engineCur()] || engineCur()),
      "Session : ↓ " + fBytes(L.rx) + " · ↑ " + fBytes(L.tx),
      "Diagnostic : " + (L.lastDiag || "Non lancé")
    ].join("\n");
  }
  function openSummary(){
    const txt = summaryText();
    modal({ icon: "info", title: "Résumé pour l'assistance",
      html: `<pre style="white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:12px;background:#221f2e;border-radius:16px;padding:14px;margin:0;color:#e4e1ee">${esc(txt)}</pre>`,
      actions: [{ label: "Copier", cls: "main", close: false, fn: () => { B.copyText(txt); toast("Résumé copié"); } }, { label: "Fermer", cls: "ghost" }] });
  }
  function toggleLogs(force){
    const s = $("g-logs-slot");
    const show = force === true ? true : s.style.display === "none";
    s.style.display = show ? "block" : "none";
    if (show) setTimeout(() => s.scrollIntoView({ behavior: "smooth" }), 50);
  }

  function wire(){
    document.querySelectorAll(".g-nav button").forEach(b => b.onclick = () => go(b.dataset.v));
    document.querySelectorAll("#g-hub-tabs .g-hub-tab").forEach(b => b.onclick = () => setHubTab(b.dataset.ht));
    if ($("g-ref-cp-code")) $("g-ref-cp-code").onclick = () => { const c = (_refData && _refData.promo) || ""; if (c){ B.copyText(c); toast("Code promo copié : " + c); } };
    if ($("g-ref-cp-link")) $("g-ref-cp-link").onclick = () => { const u = (_refData && _refData.invite_url) || ""; if (u){ B.copyText(u); toast("Lien d'invitation copié !"); } };
    if ($("g-ref-share")) $("g-ref-share").onclick = () => {
      const r = _refData || {}; if (!r.invite_url) return;
      B.copyText(`🚀 Rejoins-moi sur Devs-Vpn (Android, Linux & Windows) !\n1️⃣ Télécharge ici : ${r.invite_url}\n2️⃣ Entre mon code promo parrain : ${r.promo}`);
      toast("Invitation copiée !");
    };
    if ($("g-ref-submit")) $("g-ref-submit").onclick = async () => {
      const val = ($("g-ref-in").value || "").trim().toUpperCase();
      if (!val || val.length < 3){ toast("Saisissez un code promo valide"); return; }
      const r = await B.applyReferral(val);
      if (r && r.ok){ toast(r.message || "Code parrain validé ✓"); loadReferral(false); }
      else toast((r && r.error) || "Code parrain invalide");
    };
    if ($("g-hub-code-go")) $("g-hub-code-go").onclick = async () => {
      const val = ($("g-hub-code-in").value || "").trim();
      if (!val){ toast("Collez votre code d'activation"); return; }
      const r = await B.redeem(val);
      if (r && r.ok){ toast("Forfait activé ✓"); $("g-hub-code-in").value = ""; go("home"); }
      else toast((r && r.error) || "Code invalide");
    };
    if ($("g-hub-code-paste")) $("g-hub-code-paste").onclick = async () => {
      const clip = await B.readClipboard();
      if (clip){ $("g-hub-code-in").value = String(clip).trim(); toast("Code collé"); }
      else toast("Presse-papiers vide");
    };
    if ($("g-hub-code-file")) $("g-hub-code-file").onclick = () => B.importFile();
    if ($("g-hub-ad-new")) $("g-hub-ad-new").onclick = () => { if ($("g-ad-new")) $("g-ad-new").click(); };
    if ($("g-hub-ad-mine")) $("g-hub-ad-mine").onclick = () => { if ($("g-ad-mine")) $("g-ad-mine").click(); };
    if ($("g-res-submit")) $("g-res-submit").onclick = async () => {
      const name = ($("g-res-name").value || "").trim();
      const whatsapp = ($("g-res-wa").value || "").trim();
      const city = ($("g-res-city").value || "").trim();
      const note = ($("g-res-note").value || "").trim();
      if (name.length < 2 || whatsapp.length < 6){ toast("Indiquez votre nom et numéro WhatsApp"); return; }
      const btn = $("g-res-submit"); btn.disabled = true; btn.textContent = "Envoi en cours…";
      const r = await B.submitResellerRequest({ name, whatsapp, city, note });
      btn.disabled = false; btn.textContent = "🚀 Envoyer ma demande";
      if (r && r.ok){ toast(r.message || "Demande envoyée ✓"); ["g-res-name","g-res-wa","g-res-city","g-res-note"].forEach(id => { if ($(id)) $(id).value = ""; }); }
      else toast((r && r.error) || "Erreur d'envoi");
    };
    if ($("g-spd-run")) $("g-spd-run").onclick = async () => {
      const btn = $("g-spd-run"); btn.disabled = true; btn.textContent = "⏳ Mesure en cours…";
      $("g-spd-mbps").textContent = "…";
      $("g-spd-sub").textContent = "Test du ping et téléchargement (1,5 Mo)…";
      $("g-spd-st").textContent = (L.connected || S().connected) ? "VPN ON" : "Direct";
      const d = await B.runSpeedtest();
      btn.disabled = false; btn.textContent = "⚡ Relancer le test";
      if (d && d.ok){
        $("g-spd-mbps").textContent = (d.downMbps || 0) + " Mbps";
        $("g-spd-ping").textContent = (d.pingMs || 0) + " ms";
        $("g-spd-mbs").textContent = (d.downMBs || 0) + " Mo/s";
        $("g-spd-sub").textContent = "Test réussi (" + Math.round((d.bytes || 0) / 1024) + " Ko en " + (d.ms || 0) + " ms)";
      } else {
        $("g-spd-mbps").textContent = "Échec";
        $("g-spd-sub").textContent = (d && d.error) || "Impossible de mesurer le débit";
      }
    };
    if ($("g-hub-sup-com")) $("g-hub-sup-com").onclick = openCommunity;
    if ($("g-hub-sup-sum")) $("g-hub-sup-sum").onclick = openSummary;
    if ($("g-sp-sync")) $("g-sp-sync").onclick = async () => { toast("Synchronisation…"); await B.syncNow(); await loadAccount(); renderSpace(); toast("Synchronisé ✓"); };
    if ($("g-dlcfg-go")) $("g-dlcfg-go").onclick = async () => {
      const btn = $("g-dlcfg-go"), st = $("g-dlcfg-status");
      if (btn){ btn.disabled = true; btn.textContent = "⏳ Réinitialisation & téléchargement…"; }
      if (st) st.textContent = "Connexion au serveur et récupération de vos configs…";
      if (window._dlcfgTimer) clearTimeout(window._dlcfgTimer);
      window._dlcfgTimer = setTimeout(() => {
        if (btn && btn.disabled){
          btn.disabled = false; btn.textContent = "📥 Download configs";
          if (st) st.innerHTML = '<span style="color:#f87171">✕ Délai dépassé — vérifiez votre connexion Internet et réessayez.</span>';
        }
      }, 35000);
      try {
        const d = await B.downloadConfigs();
        if (window._dlcfgTimer){ clearTimeout(window._dlcfgTimer); window._dlcfgTimer = null; }
        if (d && d.ok){
          const n = Number(d.count || 0);
          if (Array.isArray(d.configs) && S()){ S().configs = d.configs; S().activeCid = d.activeCid || (d.configs[0] && d.configs[0].cid) || null; }
          if (st) st.innerHTML = `<span style="color:#4ade80">✅ ${n} configuration(s) téléchargée(s) avec succès !</span>`;
          toast(`✅ ${n} config(s) téléchargée(s)`);
          await loadAccount(); renderSpace();
          if (n > 0) setTimeout(() => go("home"), 700);
        } else {
          if (st) st.innerHTML = `<span style="color:#f87171">✕ ${esc((d && d.error) || "Erreur réseau")}</span>`;
          toast((d && d.error) || "Erreur de téléchargement");
        }
      } catch (e) {
        if (window._dlcfgTimer){ clearTimeout(window._dlcfgTimer); window._dlcfgTimer = null; }
        if (st) st.innerHTML = `<span style="color:#f87171">✕ ${esc((e && e.message) || "Erreur réseau")}</span>`;
      } finally {
        if (btn){ btn.disabled = false; btn.textContent = "📥 Download configs"; }
      }
    };
    if ($("g-sp-buy")) $("g-sp-buy").onclick = () => setHubTab("plans");
    if ($("g-sp-send")) $("g-sp-send").onclick = async () => {
      const msg = ($("g-sp-msg").value || "").trim();
      if (msg.length < 3){ toast("Écrivez un message"); return; }
      const recVal = ($("g-sp-rec") && $("g-sp-rec").value) ? $("g-sp-rec").value.split(":") : ["superadmin", "0"];
      const btn = $("g-sp-send"); btn.disabled = true; btn.textContent = "Envoi…";
      const r = await B.sendAccountRequest({ target_type: recVal[0], target_id: Number(recVal[1] || 0), req_type: "message", config_id: 0, message: msg });
      btn.disabled = false; btn.textContent = "📨 Envoyer la requête";
      if (r && r.ok){ toast(r.message || "Requête envoyée ✓"); $("g-sp-msg").value = ""; loadAccount(); }
      else toast((r && r.error) || "Erreur d'envoi");
    };
    $("g-sync").onclick = doSyncNow;
    $("g-bell").onclick = openNotifs;
    $("g-pwr").onclick = connectToggle;
    $("g-hs-cta").onclick = () => { const c = activeCfg(), pi = planInfo(c); if (!c || (pi && pi.dead)) openActivation(); else connectToggle(); };
    $("g-key-cp").onclick = copyKey;
    $("g-p-det").onclick = openPlanDetail;
    $("g-p-com").onclick = openCommunity;
    $("g-i-act").onclick = openActivation;
    $("g-i-sync").onclick = doSyncNow;
    $("g-i-cfg").onclick = openConfigs;
    $("g-i-eng").onclick = openEngine;
    $("g-tun-tog").onclick = (e) => { e.stopPropagation(); P.tun = !P.tun; LS.set("g_tun_v2", P.tun ? "1" : "0"); B.setTunMode(P.tun); renderSettings(); toast(P.tun ? "Mode VPN Global (TUN) activé" : "Mode Proxy GNOME"); };
    $("g-i-tun").onclick = () => $("g-tun-tog").click();
    $("g-rec-tog").onclick = (e) => { e.stopPropagation(); P.autoRec = !P.autoRec; LS.set("g_autorec", P.autoRec ? "1" : "0"); B.setAutoReconnect(P.autoRec); renderSettings(); };
    $("g-i-rec").onclick = () => $("g-rec-tog").click();
    $("g-sh-tog").onclick = (e) => { e.stopPropagation(); toggleShare(); };
    $("g-i-sh").onclick = () => toggleShare();
    $("g-i-upd").onclick = openUpdate;
    $("g-i-lang-s").textContent = "Français (" + (navigator.language || "fr") + ")";
    $("g-i-lang").onclick = () => choose("Langue", "globe", [{ v: "sys", t: "Français (" + (navigator.language || "fr") + ")", s: "Langue active de l'interface" }], "sys", () => {});
    $("g-i-app").onclick = () => choose("Apparence", "sun", [{ v: "0", t: "Sombre" }, { v: "1", t: "Clair" }], P.light ? "1" : "0", (v) => {
      P.light = v === "1"; LS.set("g_light", v); document.body.classList.toggle("g-light", P.light); renderSettings(); drawChart();
    });
    $("g-i-unit").onclick = () => choose("Unité des débits", "act", [
      { v: "auto", t: "Automatique (recommandé)", s: "o/s · Ko/s · Mo/s selon le débit" },
      { v: "MBs", t: "Mégaoctets par seconde", s: "Mo/s" },
      { v: "Mbps", t: "Mégabits par seconde", s: "Mb/s" },
      { v: "KBs", t: "Kilooctets par seconde", s: "Ko/s" }
    ], P.unit, (v) => { P.unit = v; LS.set("g_unit_v2", v); renderSettings(); renderAct(); drawChart(); });
    $("g-i-inf").onclick = () => modal({ icon: "shield", title: "Informations de connexion", html:
      "<b>Réception / Envoi</b> : trafic noyau mesuré en direct sur <code>devsvpn0</code>.<br><br><b>Mode VPN Global (TUN)</b> : route 100 % des applications Linux (IPv4 + IPv6 + DNS) sans proxy manuel et bloque QUIC UDP:443 pour un chargement rapide des médias.<br><br><b>Mon forfait</b> : quota réel synchronisé avec le serveur (1 Go = 1 024 Mo)." });
    $("g-i-clr").onclick = clearLive;
    function renderOptSocials(){
      const box = $("g-opt-socials"); if (!box) return;
      const so = (S().socials) || {};
      const items = [];
      if (so.whatsapp) items.push(`<button type="button" class="g-soc-btn wa" title="WhatsApp" data-u="${esc(so.whatsapp)}">${SOC_IC.wa}</button>`);
      if (so.telegram) items.push(`<button type="button" class="g-soc-btn tg" title="Telegram" data-u="${esc(so.telegram)}">${SOC_IC.tg}</button>`);
      if (so.facebook) items.push(`<button type="button" class="g-soc-btn fb" title="Facebook" data-u="${esc(so.facebook)}">${SOC_IC.fb}</button>`);
      box.innerHTML = items.join("");
      box.style.display = items.length ? "flex" : "none";
      box.querySelectorAll("button[data-u]").forEach(b => b.onclick = () => { if (B.openUrl) B.openUrl(b.dataset.u); });
    }
    function renderHomeAd(){
      const slot = $("g-ad-slot"); if (!slot) return;
      const list = Array.isArray(L.ads) ? L.ads : [];
      if (!list.length){ slot.innerHTML = ""; return; }
      const ad = list[L.adIdx % list.length];
      if (ad && ad.id && !L.viewedAds[ad.id]){ L.viewedAds[ad.id] = 1; if (B.trackAdEvent) B.trackAdEvent(Number(ad.id), "view"); }
      slot.innerHTML = `<div class="g-ad-card">
        <div class="g-ad-top"><span class="g-ad-pill">📣 Sponsorisé</span>${list.length > 1 ? `<span style="font-size:11.5px;color:#a3a1ad">${(L.adIdx % list.length) + 1}/${list.length}</span>` : ""}</div>
        <div class="g-ad-body">${ad.image_b64 ? `<img class="g-ad-img" src="${esc(ad.image_b64)}" alt="">` : ""}<div class="g-ad-txt"><b>${esc(ad.title || "")}</b><p>${esc(ad.body || "")}</p></div></div>
        ${ad.cta_url ? `<button type="button" class="g-ad-cta" id="g-ad-go">${esc(ad.cta_label || "Voir l'offre")}</button>` : ""}
      </div>`;
      const goBtn = $("g-ad-go");
      if (goBtn) goBtn.onclick = () => { if (B.trackAdEvent) B.trackAdEvent(Number(ad.id), "click"); if (B.openUrl) B.openUrl(ad.cta_url); };
    }
    setInterval(() => { if (!document.hidden && curView === "home" && L.ads.length > 1){ L.adIdx = (L.adIdx + 1) % L.ads.length; renderHomeAd(); } }, 12000);
    window._renderAdsAndSocials = function(){ renderHomeAd(); renderOptSocials(); };
    async function openAdSubmit(){
      toast("Chargement des tarifs…");
      const d = B.getMyAds ? await B.getMyAds().catch(() => ({})) : {};
      const plans = (d && Array.isArray(d.ad_plans) && d.ad_plans.length) ? d.ad_plans : (L.adPlans.length ? L.adPlans : [{days:1,label:"1 jour",price:"500 FCFA"},{days:3,label:"3 jours",price:"1 200 FCFA"},{days:7,label:"7 jours",price:"2 500 FCFA"},{days:30,label:"30 jours",price:"8 000 FCFA"}]);
      const pay = (d && d.payment) || {};
      const payTxt = (m) => m === "MOMO"
        ? `🟡 <b>MTN MoMo :</b> ${esc(pay.momo_number || "Voir avec l'admin")}${pay.momo_name ? " (" + esc(pay.momo_name) + ")" : ""}`
        : `🟠 <b>Orange Money :</b> ${esc(pay.om_number || "Voir avec l'admin")}${pay.om_name ? " (" + esc(pay.om_name) + ")" : ""}`;
      modal({
        icon: "mega", iconCls: "amber", title: "Faire ma pub",
        html: `Diffusez votre commerce auprès des utilisateurs Devs-Vpn.
          <input id="g-ad-t" placeholder="Nom du commerce / Titre" maxlength="90">
          <textarea id="g-ad-b" rows="3" placeholder="Message / Offre (ex: -20% sur tous les articles…)" maxlength="320"></textarea>
          <input id="g-ad-u" placeholder="Lien WhatsApp, Telegram ou site (ex: wa.me/2376…)">
          <select id="g-ad-d">${plans.map(p => `<option value="${Number(p.days)}">${esc(p.label || (p.days + " jours"))} · ${esc(p.price || "")}</option>`).join("")}</select>
          <select id="g-ad-pm"><option value="OM">🟠 Orange Money</option><option value="MOMO">🟡 MTN MoMo</option></select>
          <div class="g-ad-pay" id="g-ad-payinfo">${payTxt("OM")}</div>
          <input id="g-ad-ph" type="tel" placeholder="Votre numéro OM / MoMo (expéditeur)">`,
        actions: [
          { label: "Annuler", cls: "ghost" },
          { label: "Envoyer", cls: "main", close: false, fn: async () => {
            const title = ($("g-ad-t").value || "").trim();
            const body = ($("g-ad-b").value || "").trim();
            const cta_url = ($("g-ad-u").value || "").trim();
            const duration_days = Number($("g-ad-d").value || 7);
            const payment_method = $("g-ad-pm").value || "OM";
            const sender_phone = ($("g-ad-ph").value || "").trim();
            if (!title || !body){ toast("Indiquez le titre et le message"); return false; }
            toast("Envoi de votre demande…");
            const r = await B.submitAd({ title, body, cta_label: "Voir l'offre", cta_url, duration_days, payment_method, sender_phone });
            if (r && r.ok){ closeModal(); toast("Publicité envoyée pour validation ✓"); pushNotif("ad-" + Date.now(), "Demande de publicité envoyée", "L'administrateur vérifie votre paiement puis diffuse votre annonce."); }
            else toast((r && r.error) || "Erreur d'envoi");
            return false;
          } }
        ],
        onOpen: () => {
          const pm = $("g-ad-pm"), pi = $("g-ad-payinfo");
          if (pm && pi) pm.onchange = () => { pi.innerHTML = payTxt(pm.value); };
        }
      });
    }
    async function openMyAds(){
      toast("Chargement de vos pubs…");
      const d = B.getMyAds ? await B.getMyAds().catch(() => ({})) : {};
      const rows = (d && Array.isArray(d.ads)) ? d.ads : [];
      const stLbl = { pending: "⏳ En attente", active: "✅ Diffusée", paused: "⏸️ En pause", rejected: "❌ Refusée", expired: "⌛ Expirée" };
      const html = rows.length ? rows.map(a => `<div class="g-ad-row"><b>${esc(a.title)}</b><small>${esc(a.body)}<br>${stLbl[a.status] || esc(a.status)} · ${a.duration_days || 7} j · 👁 ${a.views || 0} · 👆 ${a.clicks || 0}${a.admin_note ? "<br>💬 " + esc(a.admin_note) : ""}</small></div>`).join("")
        : '<div style="color:#a3a1ad;text-align:center;padding:18px 0">Vous n\'avez pas encore soumis de publicité.</div>';
      modal({ icon: "mega", iconCls: "amber", title: "Mes pubs", html, actions: [{ label: "Fermer", cls: "ghost" }, { label: "Créer une pub", cls: "main", close: false, fn: () => openAdSubmit() }] });
    }
    $("g-ad-new").onclick = openAdSubmit;
    $("g-ad-mine").onclick = openMyAds;
    $("g-dg-b").onclick = runDiag;
    $("g-au-b").onclick = authCode;
    $("g-sum-b").onclick = openSummary;
    $("g-i-logs").onclick = () => toggleLogs();
    $("g-about").onclick = () => modal({ icon: "info", title: "À propos de Devs-Vpn Linux", html:
      `Devs-Vpn Linux · Version ${esc(L.ver || "—")}<br>Tunnel Global TUN (IPv4 + IPv6) · Xray-core &amp; SSH · Anti-QUIC.<br><br>Conçu par Devs-Dylan.<br>Identifiant : ${esc(S().hwid || L.hwid || "—")}`,
      actions: [{ label: "Communauté", cls: "vio", fn: openCommunity }, { label: "Fermer", cls: "main" }] });
    $("g-faq").innerHTML = FAQ.map((f, i) => `<div class="g-item" data-i="${i}"><div class="tx"><b>${esc(f[0])}</b></div>${IC.chev}</div>`).join("");
    $("g-faq").querySelectorAll(".g-item").forEach(el => el.onclick = () => { const f = FAQ[Number(el.dataset.i)]; modal({ icon: "info", title: f[0], html: esc(f[1]) }); });
    $("g-mod").onclick = (e) => { if (e.target.id === "g-mod") closeModal(); };
    window.addEventListener("resize", drawChart);
  }

  function renderHome(){
    const st = S(); const c = activeCfg(); const pi = planInfo(c);
    const pwr = $("g-pwr"), orb = $("g-orbit");
    const isOn = Boolean(L.connected || st.connected), isBusy = !isOn && L.busy, isExp = !isOn && !isBusy && !!(pi && pi.dead);
    pwr.classList.toggle("on", isOn); pwr.classList.toggle("busy", isBusy); pwr.classList.toggle("exp", isExp);
    if (orb){ orb.classList.toggle("on", isOn); orb.classList.toggle("busy", isBusy); orb.classList.toggle("exp", isExp); }
    let t, d, cta;
    if (isOn){ t = "Connecté · " + (c ? c.name : "VPN"); d = P.tun ? "VPN Global (TUN) actif · Toutes vos applications Linux passent par Devs-Vpn." : "Proxy GNOME actif (activez TUN dans Réglages pour forcer toutes les apps)."; cta = "Durée " + fDur(Date.now() - (L.connectedAt || st.connectedAt || Date.now())); }
    else if (isBusy){ t = "Connexion…"; d = "Vérification du serveur optimal et activation du tunnel Global TUN."; cta = "Patientez quelques secondes"; }
    else if (!c){ t = "Aucun forfait"; d = "Activez le code fourni par votre revendeur pour profiter de Devs-Vpn."; cta = "Cliquez pour activer un forfait"; }
    else if (pi.dead){ t = pi.quota ? "Volume épuisé" : pi.expired ? "Forfait expiré" : "Forfait indisponible"; d = "Activez un nouveau forfait pour vous reconnecter."; cta = "Renouveler votre forfait"; }
    else { t = "Prêt · " + c.name; d = "Cliquez sur le bouton pour protéger toutes vos applications."; cta = "Cliquez pour vous connecter"; }
    $("g-hs-t").textContent = t; $("g-hs-d").textContent = d; $("g-hs-cta").textContent = cta;
    const hw = st.hwid || L.hwid || "";
    $("g-key").textContent = hw ? (hw.length > 12 ? hw.slice(0, 6) + "••••••" + hw.slice(-4) : hw) : "—";
    $("g-h-rx").textContent = fBytes(L.rx); $("g-h-tx").textContent = fBytes(L.tx);
    if (!c){
      $("g-p-name").textContent = "Aucun forfait"; $("g-p-pct").textContent = "—"; $("g-p-left").textContent = "Activez un forfait";
      $("g-p-bar").firstElementChild.style.width = "0%"; $("g-p-meta").textContent = "Réglages › Activation";
    } else {
      $("g-p-name").textContent = c.name + (c.plan && c.plan !== "Standard" && c.plan !== c.name ? " · " + c.plan : "");
      $("g-p-pct").textContent = pi.tot > 0 ? (pi.pct > 0 && pi.pct < 1 ? "<1 %" : Math.round(pi.pct) + " %") : "∞";
      $("g-p-left").textContent = pi.tot > 0 ? fBytes(pi.left) + " restants" : "Volume illimité";
      const bar = $("g-p-bar"); bar.className = "g-bar " + (pi.pct >= 95 ? "bad" : pi.pct >= 80 ? "warn" : "");
      bar.firstElementChild.style.width = (pi.tot > 0 ? Math.max(1, pi.pct) : 100) + "%";
      const stt = pi.dead ? (pi.quota ? "Volume épuisé · Terminé" : "Forfait expiré · Terminé") : "Forfait actif · " + remainTxt(c.exp);
      $("g-p-meta").innerHTML = `${pi.tot > 0 ? fBytes(pi.used) + " utilisés sur " + fBytes(pi.tot) : fBytes(pi.used) + " utilisés"}<br>${esc(stt)}`;
    }
    const sb = $("g-st"); sb.classList.toggle("on", isOn); sb.classList.toggle("busy", isBusy);
    $("g-st-t").textContent = isOn ? "Connecté" : isBusy ? "Connexion…" : "Déconnecté";
  }
  function renderAct(){
    const st = S();
    const isOn = Boolean(L.connected || st.connected);
    const dn = fRate(L.down), up = fRate(L.up);
    $("g-a-dn").textContent = dn.v; $("g-a-dnu").textContent = dn.u;
    $("g-a-up").textContent = up.v; $("g-a-upu").textContent = up.u;
    const lrx = $("g-leg-rx"), ltx = $("g-leg-tx");
    if (lrx) lrx.textContent = `${dn.v} ${dn.u}`;
    if (ltx) ltx.textContent = `${up.v} ${up.u}`;
    $("g-s-rx").textContent = fBytes(L.rx); $("g-s-tx").textContent = fBytes(L.tx);
    $("g-s-dur").textContent = isOn && L.obsStart ? fDur(Date.now() - L.obsStart) : "00:00:00";
    $("g-obs").classList.toggle("off", !isOn);
    const dg = $("g-dg-b");
    if (dg && !dg.textContent.includes("…")){
      dg.disabled = !isOn;
      if (!isOn){ $("g-dg-t").textContent = "Connectez Devs-Vpn pour vérifier l'accès à Internet et votre IP de sortie."; dg.textContent = "Lancer la vérification"; }
      else if ($("g-dg-t").textContent.startsWith("Connectez")) $("g-dg-t").textContent = "Vérifiez l'accès à Internet (HTTP 204) et votre IP de sortie via le tunnel.";
    }
  }
  function renderSettings(){
    const st = S(); const c = activeCfg();
    const n = (st.configs || []).length;
    $("g-i-cfg-s").textContent = n ? `${n} configuration${n > 1 ? "s" : ""} · ${c ? c.name : ""}` : "Aucune configuration";
    $("g-i-eng-s").textContent = ENG[engineCur()] || "Automatique";
    $("g-tun-tog").classList.toggle("on", P.tun);
    $("g-rec-tog").classList.toggle("on", P.autoRec);
    $("g-sh-tog").classList.toggle("on", L.shareEnabled);
    $("g-i-app-s").textContent = P.light ? "Clair" : "Sombre";
    $("g-i-unit-s").textContent = UNIT_LABEL[P.unit] || UNIT_LABEL.auto;
    const has = updInfo && (updInfo.update_available || updInfo.must_update || updInfo.warning_update);
    $("g-i-upd-s").textContent = has ? `Version ${updInfo.latest_version} disponible` : `Devs-Vpn est à jour · Version ${L.ver || "—"}`;
    $("g-ver").textContent = `Devs-Vpn Linux · Version ${L.ver || "—"}`;
  }
  function renderAll(){ try{ renderHome(); renderAct(); renderSettings(); if (window._renderAdsAndSocials) window._renderAdsAndSocials(); }catch(e){ console.error(e); } }

  let lastCvW = 0, lastCvH = 0;
  function drawChart(){
    const cv = $("g-cv"); if (!cv || document.hidden) return;
    const r = cv.getBoundingClientRect(); if (r.width < 10) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const tw = Math.round(r.width * dpr), th = Math.round(r.height * dpr);
    if (tw !== lastCvW || th !== lastCvH){ cv.width = tw; cv.height = th; lastCvW = tw; lastCvH = th; }
    const ctx = cv.getContext("2d"); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = r.width, h = r.height;
    ctx.clearRect(0, 0, w, h);

    const padL = 62, padR = 8, padT = 14, padB = 12;
    const plotW = Math.max(40, w - padL - padR);
    const plotH = Math.max(40, h - padT - padB);
    const baseY = padT + plotH;

    const has = L.hRx.length > 0;
    $("g-wait").style.display = has ? "none" : "grid";

    const peak = has ? Math.max(0, ...L.hRx, ...L.hTx) : 0;
    const max = Math.max(4096, peak * 1.18);
    const ft = $("g-foot");
    if (ft) ft.textContent = `Pic : ${fRateShort(peak)} · ${L.hRx.length}/60 s`;

    ctx.font = "500 11px system-ui, -apple-system, sans-serif";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i < 4; i++){
      const frac = 1 - i / 3;
      const y = padT + (i / 3) * plotH;
      ctx.setLineDash([4, 5]);
      ctx.strokeStyle = P.light ? "rgba(60,50,90,.16)" : "rgba(255,255,255,.10)";
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = P.light ? "rgba(60,50,90,.65)" : "rgba(185,183,195,.72)";
      ctx.fillText(i === 3 ? "0" : fRateShort(max * frac), padL - 8, y);
    }
    if (!has) return;

    const N = 60;
    const padArr = (arr) => {
      const slice = arr.slice(-N);
      return slice.length < N ? new Array(N - slice.length).fill(0).concat(slice) : slice;
    };
    const rxSeries = padArr(L.hRx);
    const txSeries = padArr(L.hTx);
    const step = plotW / (N - 1);

    const plot = (arr, col, fillTop) => {
      const pts = arr.map((v, i) => {
        const clamped = Math.max(0, Math.min(max, Number(v) || 0));
        return [padL + i * step, baseY - (clamped / max) * plotH];
      });
      ctx.beginPath();
      pts.forEach((p, i) => {
        if (!i) ctx.moveTo(p[0], p[1]);
        else {
          const q = pts[i - 1];
          const mx = (q[0] + p[0]) / 2;
          ctx.bezierCurveTo(mx, q[1], mx, p[1], p[0], p[1]);
        }
      });
      ctx.strokeStyle = col;
      ctx.lineWidth = 2.2;
      ctx.stroke();

      ctx.lineTo(pts[pts.length - 1][0], baseY);
      ctx.lineTo(pts[0][0], baseY);
      ctx.closePath();
      const g = ctx.createLinearGradient(0, padT, 0, baseY);
      g.addColorStop(0, fillTop);
      g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g;
      ctx.fill();

      const last = pts[pts.length - 1];
      ctx.beginPath();
      ctx.arc(last[0], last[1], 3.2, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.fill();
    };
    plot(rxSeries, "#a78bfa", "rgba(167,139,250,.32)");
    plot(txSeries, "#22c55e", "rgba(34,197,94,.24)");
  }

  async function boot(){
    build();
    // Keep Geny UI synced whenever legacy index.html updates configs (e.g. saveLocalConfigForm, init, applyPanelStatus)
    if (typeof window.renderConfigs === "function") {
      const _origRC = window.renderConfigs;
      window.renderConfigs = function(){
        const r = _origRC.apply(this, arguments);
        renderAll();
        return r;
      };
    }
    try{
      const init = await B.getInit();
      const st = S();
      L.ver = init.version || ""; L.hwid = init.hwid || "";
      if (Array.isArray(init.ads)) L.ads = init.ads;
      if (Array.isArray(init.ad_plans)) L.adPlans = init.ad_plans;
      if (init.socials) st.socials = init.socials;
      if (Array.isArray(init.configs) && !st.configs.length) st.configs = init.configs;
      if (init.activeCid && !st.activeCid) st.activeCid = init.activeCid;
      if (init.connected){
        L.connected = true;
        st.connected = true;
        L.connectedAt = init.connectedAt || Date.now();
        L.obsStart = L.connectedAt;
        L.rx = init.rxBytes || 0;
        L.tx = init.txBytes || 0;
        if (Array.isArray(init.histRx)) L.hRx = init.histRx.slice(-60);
        if (Array.isArray(init.histTx)) L.hTx = init.histTx.slice(-60);
      }
    }catch(_){}
    try{ const si = await B.getShareInfo(); L.shareEnabled = Boolean(si && si.enabled); }catch(_){}
    setTimeout(() => { loadAccount(); loadReferral(true); }, 1000);
    B.setEngineMode(engineCur());
    B.setTunMode(P.tun);
    B.setAutoReconnect(P.autoRec);
    if (B.onState) B.onState((d) => {
      const st = S();
      if (d && d.connected){
        L.busy = false;
        L.connected = true;
        st.connected = true;
        L.connectedAt = d.connectedAt || Date.now();
        if (!L.obsStart) L.obsStart = L.connectedAt;
      } else {
        // Ignore transient cleanupTunnel(false) state while actively connecting
        if (L.busy) return;
        L.connected = false;
        st.connected = false;
        L.connectedAt = 0;
        L.obsStart = 0; L.rx = 0; L.tx = 0; L.down = 0; L.up = 0;
        L.hRx = []; L.hTx = [];
        if (curView === "act") drawChart();
      }
      renderAll();
    });
    if (B.onSpeed) B.onSpeed((d) => {
      if (!L.connected && !S().connected) return;
      L.rx = d.rxBytes || 0; L.tx = d.txBytes || 0; L.down = d.downBps || 0; L.up = d.upBps || 0;
      if (d.connectedAt) L.connectedAt = d.connectedAt;
      if (Array.isArray(d.histRx) && Array.isArray(d.histTx)) {
        L.hRx = d.histRx.slice(-60);
        L.hTx = d.histTx.slice(-60);
      } else {
        L.hRx.push(L.down); L.hTx.push(L.up);
        if (L.hRx.length > 60){ L.hRx.shift(); L.hTx.shift(); }
      }
      if (curView === "act") drawChart();
      renderHome(); renderAct();
    });
    if (B.onPanelStatus) B.onPanelStatus((d) => {
      L.lastSync = Date.now();
      if (d && d.update){
        updInfo = d.update;
        if (updInfo.update_available || updInfo.must_update) pushNotif("upd-" + updInfo.latest_version, "Mise à jour Devs-Vpn disponible", `Version ${updInfo.latest_version} prête à installer.`);
      }
      if (d && d.announcement){
        const txt = String(d.announcement).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
        if (txt) pushNotif("ann-" + txt.slice(0, 60), "Annonce", txt);
      }
      if (d && Array.isArray(d.ads)) L.ads = d.ads;
      if (d && Array.isArray(d.ad_plans)) L.adPlans = d.ad_plans;
      if (d && d.socials) S().socials = d.socials;
      if (d && d.device_message) pushNotif("msg-" + String(d.device_message).slice(0, 60), "Message de votre revendeur", d.device_message);
      renderAll();
    });
    renderBell(); renderAll();
    setTimeout(renderAll, 600);
    setInterval(() => {
      if (document.hidden || (!L.connected && !S().connected)) return;
      const t0 = L.connectedAt || S().connectedAt || Date.now();
      if (curView === "home") $("g-hs-cta").textContent = "Durée " + fDur(Date.now() - t0);
      else if (curView === "act" && L.obsStart) $("g-s-dur").textContent = fDur(Date.now() - L.obsStart);
    }, 1000);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
