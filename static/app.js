let currentReport = null;
let activeSevFilter = "FAILURES";
let currentLang = localStorage.getItem("openscan_lang") || "he";

const I18N = {
  he: {
    lang_btn: "English",
    brand_sub: "סורק קבצים 100% אופליין ושקוף — לדעת בדיוק על מה הקובץ נפל",
    nav_scanner: "סורק קבצים",
    nav_history: "היסטוריית סריקות",
    nav_rules: "חוקי YARA",
    offline_badge: "100% אופליין",
    offline_tip: "אפס קריאות לרשת. הכל רץ מקומית על המחשב שלך.",
    drop_title: "גרור לכאן כל קובץ או לחץ לבחירה לסריקה מלאה אופליין",
    drop_desc: "מריץ 12 מנועי סריקה מקומיים ללא חיבור לאינטרנט. על כל התראה תקבל הסבר ברור, מיקום מדויק בבייטים (Offset), תצוגת Hex, מספרי שורות וחישוב ניקוד שקוף לחלוטין.",
    browse_btn: "בחר קובץ לסריקה",
    defender_toggle: "כלול גם סריקת Windows Defender מקומית (אופליין)",
    scanning: "מריץ מנועי סריקה מקומיים...",
    risk_label: "סיכון / 100",
    export_json: "ייצוא דוח JSON",
    scan_another: "סרוק קובץ נוסף",
    card_identity: "זהות הקובץ, Hashes ומפת אנטרופיה",
    entropy_map_lbl: "מפת אנטרופיה לפי מקטעים (אדום >= 7.2 = דחוס / מוצפן / ארוז)",
    card_score_math: "חישוב ניקוד שקוף (על מה ירד ציון?)",
    card_findings: "פירוט מדויק של כל הממצאים וההוכחות (Glass-Box)",
    flt_failures: "כשלונות והתראות בלבד",
    flt_all: "כל הבדיקות",
    flt_pass: "עבר / מידע",
    sev_CRITICAL: "קריטי",
    sev_HIGH: "גבוה",
    sev_MEDIUM: "בינוני",
    sev_LOW: "נמוך",
    sev_INFO: "מידע",
    sev_PASS: "עבר",
    verdict_MALICIOUS: "זדוני (MALICIOUS)",
    verdict_SUSPICIOUS: "חשוד (SUSPICIOUS)",
    verdict_LOW: "סיכון נמוך (LOW RISK)",
    verdict_CLEAN: "נקי (CLEAN)",
    search_ph: "חפש לפי חוק, מחרוזת, מנוע...",
    card_engines: "סיכום 12 מנועי הסריקה",
    th_engine: "מנוע",
    th_status: "סטטוס",
    th_time: "זמן",
    th_summary: "סיכום",
    card_pe: "מבנה Sections של קובץ PE",
    card_archive: "תוכן הארכיון",
    history_title: "היסטוריית סריקות מקומית (SQLite)",
    refresh_btn: "רענן",
    th_date: "תאריך",
    th_filename: "שם קובץ",
    th_type: "סוג אמיתי",
    th_verdict: "פסק דין",
    th_score: "ציון",
    th_actions: "פעולות",
    add_rule_title: "הוספת חוק YARA מותאם אישית (מאומת בזמן אמת)",
    save_rule_btn: "אמת ושמור חוק YARA",
    kv_true_type: "סוג אמיתי",
    kv_ext: "סיומת",
    kv_size: "גודל",
    kv_header: "Header (16B)",
    copy: "העתק",
    copied: "הועתק!",
    no_risk_pts: "לא נוספו נקודות סיכון — כל הבדיקות עברו בהצלחה!",
    no_findings_filter: "אין ממצאים התואמים לסינון הנוכחי.",
    show_hex: "הצג Hex Dump סביב הממצא",
    hide_hex: "הסתר Hex Dump",
    recommendation: "המלצה:",
    engine_lbl: "מנוע:",
    category_lbl: "קטגוריה:",
    check_id_lbl: "מזהה בדיקה:",
    view_report: "צפה בדוח",
    delete_btn: "מחק",
    no_history: "עדיין לא נסרקו קבצים.",
    qs_MALICIOUS: (n) => `הקובץ נכשל ב-${n} בדיקות אבטחה ודורג כזדוני. אל תפתח או תריץ את הקובץ — עיין למטה בפירוט המדויק של כל כשל וההוכחה שלו.`,
    qs_SUSPICIOUS: (n) => `נמצאו ${n} ממצאים חשודים בקובץ. בדוק את ההוכחות המדויקות למטה לפני שתסמוך על הקובץ.`,
    qs_LOW: (n) => `נמצאו ${n} התראות ברמת סיכון נמוכה בלבד (למשל סוג קובץ או אינדיקטור מידעי).`,
    qs_CLEAN: () => `הקובץ עבר את כל מנועי הסריקה האופליין בצורה נקייה ללא ממצאים חשודים.`,
    showing_checks: (a, b) => `מציג ${a} מתוך ${b} בדיקות`,
    scanning_file: (name, sz) => `סורק את "${name}" (${sz}) עם 12 מנועי האופליין...`,
    rule_saved: (name) => `החוק "${name}" אומת ונשמר בהצלחה!`,
  },
  en: {
    lang_btn: "עברית",
    brand_sub: "100% Offline, Open-Source Transparent File Scanner — Know Exactly What Failed",
    nav_scanner: "Scanner",
    nav_history: "Scan History",
    nav_rules: "YARA Rules",
    offline_badge: "100% OFFLINE",
    offline_tip: "Zero external API calls. Everything runs locally on your machine.",
    drop_title: "Drop any file here or click to run full Offline Glass-Box Analysis",
    drop_desc: "Runs 12 local offline engines with zero internet required. Every alert shows exact byte offsets, Hex dumps, script line numbers, and transparent score math.",
    browse_btn: "Choose File to Scan",
    defender_toggle: "Include Local Windows Defender (Offline CLI)",
    scanning: "Running offline engines...",
    risk_label: "Risk / 100",
    export_json: "Export JSON Report",
    scan_another: "Scan Another File",
    card_identity: "File Identity, Hashes & Entropy Profile",
    entropy_map_lbl: "Chunked Entropy Map (Red >= 7.2 = Packed / Encrypted)",
    card_score_math: "Transparent Score Breakdown (Why this score?)",
    card_findings: "Exact Findings & Failure Evidence (Glass-Box Breakdown)",
    flt_failures: "Failures Only",
    flt_all: "All Checks",
    flt_pass: "PASS / INFO",
    sev_CRITICAL: "CRITICAL",
    sev_HIGH: "HIGH",
    sev_MEDIUM: "MEDIUM",
    sev_LOW: "LOW",
    sev_INFO: "INFO",
    sev_PASS: "PASS",
    verdict_MALICIOUS: "MALICIOUS",
    verdict_SUSPICIOUS: "SUSPICIOUS",
    verdict_LOW: "LOW RISK",
    verdict_CLEAN: "CLEAN",
    search_ph: "Filter by rule, string, engine...",
    card_engines: "12 Offline Engines Summary",
    th_engine: "Engine",
    th_status: "Status",
    th_time: "Time",
    th_summary: "Summary",
    card_pe: "PE Sections Breakdown",
    card_archive: "Archive Contents Manifest",
    history_title: "Local Scan History (SQLite)",
    refresh_btn: "Refresh",
    th_date: "Time",
    th_filename: "Filename",
    th_type: "True Type",
    th_verdict: "Verdict",
    th_score: "Score",
    th_actions: "Actions",
    add_rule_title: "Add Custom YARA Rule (Validated Live)",
    save_rule_btn: "Validate & Save YARA Rule",
    kv_true_type: "True Type",
    kv_ext: "Extension",
    kv_size: "Size",
    kv_header: "Header (16B)",
    copy: "Copy",
    copied: "Copied!",
    no_risk_pts: "No risk points added — all checks passed cleanly!",
    no_findings_filter: "No findings match the current filter.",
    show_hex: "Show Hex Dump Context",
    hide_hex: "Hide Hex Dump Context",
    recommendation: "Recommendation:",
    engine_lbl: "Engine:",
    category_lbl: "Category:",
    check_id_lbl: "Check ID:",
    view_report: "View Report",
    delete_btn: "Delete",
    no_history: "No scans recorded yet.",
    qs_MALICIOUS: (n) => `File failed ${n} security check(s) and is classified as MALICIOUS. Do not open or execute — inspect the exact evidence below.`,
    qs_SUSPICIOUS: (n) => `Detected ${n} suspicious finding(s). Review the exact evidence below before trusting this file.`,
    qs_LOW: (n) => `Only ${n} low-risk/policy notice(s) found.`,
    qs_CLEAN: () => `File passed all offline scanning engines cleanly with no suspicious indicators.`,
    showing_checks: (a, b) => `Showing ${a} of ${b} checks`,
    scanning_file: (name, sz) => `Scanning "${name}" (${sz}) with 12 offline engines...`,
    rule_saved: (name) => `Saved and compiled "${name}" successfully!`,
  },
};

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
}

function applyLanguage() {
  const html = document.documentElement;
  html.lang = currentLang;
  html.dir = currentLang === "he" ? "rtl" : "ltr";
  document.getElementById("lang-toggle-btn").textContent = t("lang_btn");

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.getAttribute("data-i18n");
    if (typeof t(k) === "string") el.textContent = t(k);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = t(el.getAttribute("data-i18n-placeholder"));
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    el.title = t(el.getAttribute("data-i18n-title"));
  });

  if (currentReport) renderReport(currentReport);
  if (document.getElementById("view-history").classList.contains("active")) loadHistory();
}

document.getElementById("lang-toggle-btn").addEventListener("click", () => {
  currentLang = currentLang === "he" ? "en" : "he";
  localStorage.setItem("openscan_lang", currentLang);
  applyLanguage();
});

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return (bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 2) + " " + sizes[i];
}

function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const old = btn.textContent;
    btn.textContent = t("copied");
    setTimeout(() => (btn.textContent = old), 1200);
  });
}

// Navigation tabs
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

function switchView(view) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll(".view-section").forEach((s) => s.classList.toggle("active", s.id === `view-${view}`));
  if (view === "history") loadHistory();
  if (view === "rules") loadRules();
}

// Upload & Drag/Drop
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("file-input");
const browseBtn = document.getElementById("browse-btn");
const loader = document.getElementById("loader");
const errorBanner = document.getElementById("error-banner");

browseBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  fileInput.click();
});
dropzone.addEventListener("click", (e) => {
  if (e.target.closest(".toggle-label")) return;
  fileInput.click();
});
dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
    uploadAndScan(e.dataTransfer.files[0]);
  }
});
fileInput.addEventListener("change", () => {
  if (fileInput.files && fileInput.files.length > 0) {
    uploadAndScan(fileInput.files[0]);
    fileInput.value = "";
  }
});
document.getElementById("scan-another-btn").addEventListener("click", () => {
  window.scrollTo({ top: 0, behavior: "smooth" });
  fileInput.click();
});

async function uploadAndScan(file) {
  errorBanner.style.display = "none";
  loader.classList.add("active");
  document.getElementById("loader-text").textContent = I18N[currentLang].scanning_file(file.name, fmtBytes(file.size));

  const fd = new FormData();
  fd.append("file", file);
  fd.append("enable_defender", document.getElementById("enable-defender").checked ? "true" : "false");

  try {
    const res = await fetch("/api/scan", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan request failed");
    renderReport(data);
  } catch (err) {
    errorBanner.textContent = "Error: " + err.message;
    errorBanner.style.display = "block";
  } finally {
    loader.classList.remove("active");
  }
}

function renderReport(report) {
  currentReport = report;
  const wrap = document.getElementById("report-wrap");
  wrap.classList.add("active");

  const vKey = report.verdict.split(" ")[0];
  const counts = report.severity_counts || {};
  const failCount = (counts.CRITICAL || 0) + (counts.HIGH || 0) + (counts.MEDIUM || 0) + (counts.LOW || 0);

  // Quick Summary Banner
  const qs = document.getElementById("quick-summary");
  qs.className = `quick-summary qs-${vKey}`;
  const qsFn = I18N[currentLang][`qs_${vKey}`] || I18N[currentLang].qs_CLEAN;
  qs.innerHTML = `<strong>${esc(t("verdict_" + vKey))}:</strong> ${esc(qsFn(failCount))}`;

  // Verdict Banner
  const banner = document.getElementById("verdict-banner");
  banner.className = `verdict-banner v-${vKey}`;

  const badge = document.getElementById("verdict-badge");
  badge.className = `verdict-badge vb-${vKey}`;
  badge.textContent = t("verdict_" + vKey);

  const fi = report.file_info || {};
  document.getElementById("report-filename").textContent = fi.filename || "Unknown";
  document.getElementById("report-subtitle").textContent =
    `${fi.true_description || fi.true_type} • ${fmtBytes(fi.size_bytes || 0)} • ${report.total_duration_ms} ms • ID: ${report.scan_id}`;

  document.getElementById("export-json-btn").href = `/api/scan/${encodeURIComponent(report.scan_id)}/export`;

  // Score Ring
  const score = report.risk_score || 0;
  document.getElementById("score-num").textContent = score;
  const circ = 2 * Math.PI * 42;
  const offset = circ - (score / 100) * circ;
  const arc = document.getElementById("score-arc");
  arc.style.strokeDashoffset = offset;
  arc.style.stroke = score >= 60 ? "#ef4444" : score >= 25 ? "#f97316" : score > 0 ? "#eab308" : "#22c55e";

  // Severity Pills
  const sevOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"];
  document.getElementById("sev-pills").innerHTML = sevOrder
    .map((s) => `<span class="sev-pill sev-${s}">${esc(t("sev_" + s))}: ${counts[s] || 0}</span>`)
    .join("");

  // Identity KV
  const copyLbl = esc(t("copy"));
  const kvRows = [
    [t("kv_true_type"), `<strong class="ltr-block">${esc(fi.true_description || fi.true_type)}</strong>`],
    [t("kv_ext"), `<span class="mono ltr-block">${esc(fi.extension || "(none)")}</span>`],
    [t("kv_size"), `<span class="ltr-block">${(fi.size_bytes || 0).toLocaleString()} B (${fmtBytes(fi.size_bytes || 0)})</span>`],
    [t("kv_header"), `<span class="mono ltr-block">${esc(fi.header_hex)}</span>`],
    ["MD5", `<span class="mono ltr-block">${esc(fi.md5)}</span> <button class="copy-btn" onclick="copyText('${esc(fi.md5)}', this)">${copyLbl}</button>`],
    ["SHA1", `<span class="mono ltr-block">${esc(fi.sha1)}</span> <button class="copy-btn" onclick="copyText('${esc(fi.sha1)}', this)">${copyLbl}</button>`],
    ["SHA256", `<span class="mono ltr-block">${esc(fi.sha256)}</span> <button class="copy-btn" onclick="copyText('${esc(fi.sha256)}', this)">${copyLbl}</button>`],
  ];
  document.getElementById("identity-kv").innerHTML = kvRows
    .map(([k, v]) => `<div class="kv-key">${esc(k)}</div><div class="kv-val">${v}</div>`)
    .join("");

  // Entropy profile
  const ent = report.entropy || { overall: 0, profile: [] };
  const entBadge = document.getElementById("entropy-badge");
  entBadge.textContent = `Entropy: ${Number(ent.overall).toFixed(2)} / 8.00`;
  entBadge.className = "sev-pill ltr-block " + (ent.overall >= 7.2 ? "sev-HIGH" : ent.overall >= 6.0 ? "sev-MEDIUM" : "sev-PASS");

  document.getElementById("entropy-bars").innerHTML = (ent.profile || [])
    .map((b) => {
      const pct = Math.max(4, Math.round((b.entropy / 8) * 100));
      const color = b.entropy >= 7.2 ? "#ef4444" : b.entropy >= 6.2 ? "#f97316" : "#38bdf8";
      return `<div class="e-bar" style="height:${pct}%; background:${color};" title="Offset ${b.offset_hex}: Entropy ${b.entropy.toFixed(2)}"></div>`;
    })
    .join("");

  // Transparent Score Breakdown
  const bd = report.score_breakdown || [];
  document.getElementById("score-math-total").textContent = `${report.raw_score} → ${report.risk_score}/100`;
  const bdEl = document.getElementById("score-breakdown");
  if (bd.length === 0) {
    bdEl.innerHTML = `<li class="breakdown-item" style="color:var(--pass);">${esc(t("no_risk_pts"))}</li>`;
  } else {
    bdEl.innerHTML = bd
      .map(
        (item) => `
        <li class="breakdown-item">
          <div>
            <span class="sev-pill sev-${esc(item.severity)}" style="font-size:10px; padding:1px 6px;">${esc(t("sev_" + item.severity))}</span>
            <strong class="ltr-block">${esc(item.title)}</strong>
            <div style="font-size:11px; color:var(--text-muted);" class="ltr-block">${esc(item.engine)} • ${esc(item.check_id)}</div>
          </div>
          <span class="pts-badge ltr-block">+${item.points} pts</span>
        </li>`
      )
      .join("");
  }

  activeSevFilter = failCount > 0 ? "FAILURES" : "ALL";
  document.querySelectorAll(".filter-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.sev === activeSevFilter)
  );
  renderFindings();

  // Engines Matrix
  document.getElementById("engines-tbody").innerHTML = (report.engines || [])
    .map((e) => {
      const stClass = e.status === "completed" ? "sev-PASS" : e.status === "error" ? "sev-CRITICAL" : "sev-INFO";
      return `
        <tr>
          <td class="ltr-block"><strong>${esc(e.engine)}</strong></td>
          <td><span class="sev-pill ${stClass}" style="font-size:11px;">${esc(e.status.toUpperCase())}</span></td>
          <td class="mono ltr-block">${e.duration_ms} ms</td>
          <td style="color:var(--text-muted);" class="ltr-block">${esc(e.summary)}</td>
        </tr>`;
    })
    .join("");

  // PE Card
  const peCard = document.getElementById("pe-card");
  if (report.pe_info && report.pe_info.sections) {
    peCard.style.display = "block";
    document.getElementById("pe-meta-summary").textContent =
      `${report.pe_info.arch} | Compiled: ${report.pe_info.compile_time} | Signed: ${report.pe_info.signed ? "Yes" : "No"} | Imphash: ${report.pe_info.imphash || "N/A"}`;
    document.getElementById("pe-tbody").innerHTML = report.pe_info.sections
      .map((s) => {
        const entColor = s.entropy >= 7.2 ? "var(--crit)" : "var(--text)";
        const permColor = s.permissions === "RWX" ? "var(--crit)" : "var(--text)";
        return `
          <tr>
            <td class="mono"><strong>${esc(s.name)}</strong></td>
            <td class="mono">${esc(s.virtual_address)}</td>
            <td class="mono">${s.raw_size.toLocaleString()} B</td>
            <td class="mono">${s.virtual_size.toLocaleString()} B</td>
            <td class="mono" style="color:${permColor}; font-weight:700;">${esc(s.permissions)}</td>
            <td class="mono" style="color:${entColor}; font-weight:700;">${s.entropy.toFixed(4)}</td>
          </tr>`;
      })
      .join("");
  } else {
    peCard.style.display = "none";
  }

  // Archive Card
  const arcCard = document.getElementById("archive-card");
  if (report.archive_info && report.archive_info.entries) {
    arcCard.style.display = "block";
    document.getElementById("archive-meta-summary").textContent =
      `${report.archive_info.entry_count} entries | Uncompressed: ${fmtBytes(report.archive_info.total_uncompressed)} | Ratio: ${report.archive_info.expansion_ratio}x`;
    document.getElementById("archive-tbody").innerHTML = report.archive_info.entries
      .map(
        (e) => `
        <tr>
          <td class="mono">${esc(e.name)}</td>
          <td class="mono">${fmtBytes(e.compressed_size)}</td>
          <td class="mono">${fmtBytes(e.uncompressed_size)}</td>
          <td class="mono">${e.ratio}x</td>
          <td>${e.encrypted ? '<span class="sev-pill sev-MEDIUM">Encrypted</span>' : "No"}</td>
        </tr>`
      )
      .join("");
  } else {
    arcCard.style.display = "none";
  }
}

// Findings Filter & Render
document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeSevFilter = btn.dataset.sev;
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderFindings();
  });
});
document.getElementById("finding-search").addEventListener("input", renderFindings);

function renderFindings() {
  if (!currentReport) return;
  const q = (document.getElementById("finding-search").value || "").toLowerCase().trim();
  const list = (currentReport.findings || []).filter((f) => {
    if (activeSevFilter === "FAILURES" && (f.severity === "PASS" || f.severity === "INFO")) return false;
    if (activeSevFilter === "PASS" && f.severity !== "PASS" && f.severity !== "INFO") return false;
    if (!["ALL", "FAILURES", "PASS"].includes(activeSevFilter) && f.severity !== activeSevFilter) return false;
    if (q) {
      const hay = JSON.stringify(f).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("findings-count-label").textContent =
    I18N[currentLang].showing_checks(list.length, (currentReport.findings || []).length);

  const container = document.getElementById("findings-list");
  if (list.length === 0) {
    container.innerHTML = `<div style="padding:24px; text-align:center; color:var(--text-muted);">${esc(t("no_findings_filter"))}</div>`;
    return;
  }

  container.innerHTML = list
    .map((f, idx) => {
      const evHtml = (f.evidence || [])
        .map((ev, eIdx) => {
          const locParts = [];
          if (ev.offset_hex) locParts.push(`Offset ${ev.offset_hex}`);
          if (ev.line) locParts.push(`Line ${ev.line}`);
          const locBadge = locParts.length ? `<span class="ev-loc mono ltr-block">${esc(locParts.join(" • "))}</span>` : "";
          const hexId = `hex-${idx}-${eIdx}`;
          const hexBlock = ev.hex_context
            ? `<button class="hex-toggle" type="button" onclick="toggleHex('${hexId}', this)">${esc(t("show_hex"))}</button>
               <pre id="${hexId}" class="hex-pre mono ltr-block">${esc(ev.hex_context)}</pre>`
            : "";
          return `
            <div class="evidence-item">
              <div class="ev-row">
                <span class="ev-label ltr-block">${esc(ev.label)}</span>
                ${locBadge}
              </div>
              <div class="ev-val mono ltr-block">${esc(ev.value)}</div>
              ${hexBlock}
            </div>`;
        })
        .join("");

      const ptsHtml = f.score_impact > 0 ? `<span class="pts-badge ltr-block">+${f.score_impact} pts</span>` : "";
      const recHtml = f.recommendation
        ? `<div class="finding-rec"><strong>${esc(t("recommendation"))}</strong> <span class="ltr-block">${esc(f.recommendation)}</span></div>`
        : "";

      return `
        <div class="finding-card f-${esc(f.severity)}">
          <div class="finding-head">
            <div>
              <div class="finding-title">
                <span class="sev-pill sev-${esc(f.severity)}" style="font-size:11px;">${esc(t("sev_" + f.severity))}</span>
                <span class="ltr-block">${esc(f.title)}</span>
              </div>
              <div class="finding-meta">
                <span>${esc(t("engine_lbl"))} <strong class="ltr-block">${esc(f.engine)}</strong></span>
                <span>•</span>
                <span>${esc(t("category_lbl"))} <strong class="ltr-block">${esc(f.category)}</strong></span>
                <span>•</span>
                <span class="mono ltr-block">${esc(t("check_id_lbl"))} ${esc(f.check_id)}</span>
              </div>
            </div>
            ${ptsHtml}
          </div>
          <div class="finding-desc ltr-block">${esc(f.description)}</div>
          ${evHtml ? `<div class="evidence-list">${evHtml}</div>` : ""}
          ${recHtml}
        </div>`;
    })
    .join("");
}

function toggleHex(id, btn) {
  const el = document.getElementById(id);
  const open = el.classList.toggle("open");
  btn.textContent = open ? t("hide_hex") : t("show_hex");
}

// ==================== HISTORY ====================
document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);

async function loadHistory() {
  const res = await fetch("/api/history");
  const rows = await res.json();
  const tbody = document.getElementById("history-tbody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:var(--text-muted); padding:24px;">${esc(t("no_history"))}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((r) => {
      const vKey = r.verdict.split(" ")[0];
      return `
        <tr>
          <td class="mono ltr-block" style="font-size:12px;">${esc(r.timestamp)}</td>
          <td class="ltr-block"><strong>${esc(r.filename)}</strong><div style="font-size:11px; color:var(--text-muted);">${fmtBytes(r.size_bytes)}</div></td>
          <td style="font-size:12px;" class="ltr-block">${esc(r.true_type)}</td>
          <td><span class="verdict-badge vb-${vKey}" style="font-size:11px;">${esc(t("verdict_" + vKey))}</span></td>
          <td class="mono ltr-block"><strong>${r.risk_score}/100</strong></td>
          <td class="mono ltr-block" style="font-size:11px;" title="${esc(r.sha256)}">${esc(r.sha256.slice(0, 14))}...</td>
          <td>
            <button class="copy-btn" onclick="openHistoryScan('${esc(r.scan_id)}')">${esc(t("view_report"))}</button>
            <button class="copy-btn" style="color:var(--crit);" onclick="deleteHistoryScan('${esc(r.scan_id)}')">${esc(t("delete_btn"))}</button>
          </td>
        </tr>`;
    })
    .join("");
}

async function openHistoryScan(scanId) {
  const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}`);
  if (!res.ok) return;
  const report = await res.json();
  switchView("scanner");
  renderReport(report);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function deleteHistoryScan(scanId) {
  await fetch(`/api/scan/${encodeURIComponent(scanId)}`, { method: "DELETE" });
  loadHistory();
}

// ==================== YARA RULES ====================
async function loadRules() {
  const res = await fetch("/api/rules");
  const files = await res.json();
  const container = document.getElementById("rules-list-container");
  container.innerHTML = files
    .map(
      (f) => `
      <div class="card">
        <div class="card-header">
          <div class="card-title mono ltr-block">&#128220; ${esc(f.filename)}</div>
          <span class="sev-pill sev-INFO">${f.rule_count || 0} rule(s)</span>
        </div>
        <pre class="rule-code mono ltr-block">${esc(f.content || f.error || "")}</pre>
      </div>`
    )
    .join("");
}

document.getElementById("save-rule-btn").addEventListener("click", async () => {
  const msg = document.getElementById("rule-status-msg");
  const filename = document.getElementById("new-rule-name").value.trim();
  const content = document.getElementById("new-rule-content").value;
  msg.className = "status-msg";

  const res = await fetch("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ filename, content }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.textContent = data.error || "Failed to save rule.";
    msg.className = "status-msg err";
  } else {
    msg.textContent = I18N[currentLang].rule_saved(data.saved);
    msg.className = "status-msg ok";
    document.getElementById("new-rule-name").value = "";
    document.getElementById("new-rule-content").value = "";
    loadRules();
  }
});

// Init language & check backend status
applyLanguage();
fetch("/api/status")
  .then((r) => r.json())
  .then((st) => {
    if (!st.engines.windows_defender) {
      document.getElementById("defender-toggle-wrap").style.display = "none";
    }
  })
  .catch(() => {});
