let currentReport = null;
let batchReports = [];
let selectedSanitizeIds = new Set();
let activeSevFilter = "FAILURES";
let currentLang = localStorage.getItem("openscan_lang") || "he";
let currentTheme = localStorage.getItem("openscan_theme") || "dark";

function applyTheme() {
  document.documentElement.setAttribute("data-theme", currentTheme);
  const btn = document.getElementById("theme-toggle-btn");
  if (btn) {
    if (currentTheme === "light") {
      btn.textContent = currentLang === "he" ? "🌙 כהה" : "🌙 Dark";
    } else {
      btn.textContent = currentLang === "he" ? "☀ בהיר" : "☀ Light";
    }
  }
}

document.getElementById("theme-toggle-btn").addEventListener("click", () => {
  currentTheme = currentTheme === "light" ? "dark" : "light";
  localStorage.setItem("openscan_theme", currentTheme);
  applyTheme();
});

const I18N = {
  he: {
    lang_btn: "English",
    brand_sub: "סורק קבצים 100% אופליין ושקוף — לדעת בדיוק על מה הקובץ נפל",
    nav_scanner: "סורק קבצים",
    nav_history: "היסטוריה",
    nav_hashes: "Whitelist / Blacklist",
    nav_rules: "חוקי YARA",
    offline_badge: "100% אופליין",
    offline_tip: "אפס קריאות לרשת. הכל רץ מקומית על המחשב שלך.",
    drop_title: "גרור לכאן קובץ אחד, מספר קבצים או תיקייה שלמה לסריקה אופליין",
    drop_desc: "מריץ 12 מנועי סריקה מקומיים + סריקה רקורסיבית בטוחה בזיכרון בתוך ארכיונים (ללא הרצת קוד!). על כל התראה תקבל הסבר ברור, מיקום מדויק בבייטים (Offset), תצוגת Hex וחישוב ניקוד שקוף.",
    browse_btn: "בחר קבצים",
    folder_btn: "בחר תיקייה שלמה",
    pwd_ph: "סיסמה ל-ZIP מוצפן (אופציונלי)",
    defender_toggle: "כלול Windows Defender (אופליין)",
    scanning: "מריץ מנועי סריקה מקומיים...",
    batch_title: "סיכום סריקה מרובה (Batch)",
    risk_label: "סיכון / 100",
    export_html: "ייצוא דוח HTML להדפסה / PDF",
    export_json: "ייצוא דוח JSON",
    card_identity: "זהות הקובץ, Hashes ומפת אנטרופיה",
    btn_add_allow: "+ הוסף ל-Whitelist",
    btn_add_block: "+ הוסף ל-Blacklist",
    btn_remove_policy: "✖ הסר מ-Whitelist / Blacklist",
    btn_vary_hash: "🔀 צור עותק עם תו רנדומלי (שינוי Hash)...",
    san_bar_title: "🧹 הלבנת קובץ סלקטיבית (הסרת חלקים זדוניים):",
    san_select_all: "בחר הכל",
    san_clear: "נקה בחירה",
    san_run_btn: "💾 הוצא ממצאים נבחרים ושמור קובץ חדש...",
    san_ablation_btn: "📂 צור קובץ נפרד לכל ממצא + שינוי Hash בתיקייה...",
    hash_file_drop: "📄 או גרור לכאן / לחץ לבחירת קובץ — המערכת תחשב את ה-SHA256 ותוסיף אותו אוטומטית לרשימה שבחרת למעלה (Whitelist / Blacklist)",
    entropy_map_lbl: "מפת אנטרופיה לפי מקטעים (אדום >= 7.2 = דחוס / מוצפן / ארוז)",
    card_score_math: "חישוב ניקוד שקוף (על מה ירד ציון?)",
    card_tree: "עץ סריקה רקורסיבית בתוך הארכיון (בזיכרון בלבד)",
    th_inner_path: "נתיב פנימי (עץ)",
    card_findings: "פירוט מדויק של כל הממצאים וההוכחות (Glass-Box)",
    card_strings: "סייר מחרוזות (Strings Explorer — ASCII & UTF-16)",
    strings_ph: "סנן מחרוזות (למשל http, cmd, dll)...",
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
    th_top_fail: "כשל עיקרי",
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
    hash_add_title: "הוספת SHA256 לרשימת Allowlist / Blocklist מקומית",
    save_hash_btn: "שמור",
    hash_list_title: "רשימת Hashes שמורים",
    th_list_type: "סוג רשימה",
    th_label: "תיאור",
    community_title: "חבילת חוקי YARA קהילתיים (Neo23x0/signature-base)",
    update_community_btn: "עדכן חוקים קהילתיים (דורש אינטרנט)",
    community_desc: "המערכת כוללת כברירת מחדל מעל 95 חוקי YARA קהילתיים מאומתים בתיקיית rules/community/. בעמדה מנותקת (Air-Gap), עדכן במחשב מחובר והעתק את תיקיית rules/community/ ליד ה-EXE (ראה UPDATING_RULES.md).",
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
    no_hashes: "אין עדיין Hashes ב-Allowlist או ב-Blocklist.",
    qs_MALICIOUS: (n) => `הקובץ נכשל ב-${n} בדיקות אבטחה ודורג כזדוני. אל תפתח או תריץ את הקובץ — עיין למטה בפירוט המדויק של כל כשל וההוכחה שלו.`,
    qs_SUSPICIOUS: (n) => `נמצאו ${n} ממצאים חשודים בקובץ. בדוק את ההוכחות המדויקות למטה לפני שתסמוך על הקובץ.`,
    qs_LOW: (n) => `נמצאו ${n} התראות ברמת סיכון נמוכה בלבד (למשל סוג קובץ או אינדיקטור מידעי).`,
    qs_CLEAN: () => `הקובץ עבר את כל מנועי הסריקה האופליין בצורה נקייה ללא ממצאים חשודים.`,
    showing_checks: (a, b) => `מציג ${a} מתוך ${b} בדיקות`,
    scanning_file: (name, sz, idx, tot) => tot > 1 ? `סורק קובץ ${idx}/${tot}: "${name}" (${sz})...` : `סורק את "${name}" (${sz}) עם 12 מנועי האופליין...`,
    rule_saved: (name) => `החוק "${name}" אומת ונשמר בהצלחה!`,
  },
  en: {
    lang_btn: "עברית",
    brand_sub: "100% Offline, Open-Source Transparent File Scanner — Know Exactly What Failed",
    nav_scanner: "Scanner",
    nav_history: "History",
    nav_hashes: "Allowlist / Blocklist",
    nav_rules: "YARA Rules",
    offline_badge: "100% OFFLINE",
    offline_tip: "Zero external API calls. Everything runs locally on your machine.",
    drop_title: "Drop one file, multiple files, or an entire folder for Offline Glass-Box Analysis",
    drop_desc: "Runs 12 local offline engines + safe in-memory recursive archive scanning (never executes code!). Every alert shows exact byte offsets, Hex dumps, script lines, and transparent score math.",
    browse_btn: "Choose Files",
    folder_btn: "Choose Folder",
    pwd_ph: "Encrypted ZIP password (optional)",
    defender_toggle: "Include Windows Defender (Offline)",
    scanning: "Running offline engines...",
    batch_title: "Batch Scan Summary",
    risk_label: "Risk / 100",
    export_html: "Export Printable HTML / PDF",
    export_json: "Export JSON Report",
    card_identity: "File Identity, Hashes & Entropy Profile",
    btn_add_allow: "+ Add to Whitelist",
    btn_add_block: "+ Add to Blacklist",
    btn_remove_policy: "✖ Remove from Whitelist / Blacklist",
    btn_vary_hash: "🔀 Save Copy With 1 Random Char (New Hash)...",
    san_bar_title: "🧹 Selective File Sanitization (Remove Malicious Parts):",
    san_select_all: "Select All",
    san_clear: "Clear",
    san_run_btn: "💾 Remove Selected & Save Clean File...",
    san_ablation_btn: "📂 Save 1 File Per Finding + New Hash to Folder...",
    hash_file_drop: "📄 Or drop / click to choose a file — SHA256 will be calculated and added automatically to the list selected above (Whitelist / Blacklist)",
    entropy_map_lbl: "Chunked Entropy Map (Red >= 7.2 = Packed / Encrypted)",
    card_score_math: "Transparent Score Breakdown (Why this score?)",
    card_tree: "Recursive Archive Scan Tree (In-Memory Only)",
    th_inner_path: "Inner Path (Tree)",
    card_findings: "Exact Findings & Failure Evidence (Glass-Box Breakdown)",
    card_strings: "Strings Explorer (ASCII & UTF-16LE)",
    strings_ph: "Filter strings (e.g. http, cmd, dll)...",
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
    th_top_fail: "Top Alert",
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
    hash_add_title: "Add SHA256 to Local Allowlist / Blocklist",
    save_hash_btn: "Save",
    hash_list_title: "Saved SHA256 Entries",
    th_list_type: "List Type",
    th_label: "Label",
    community_title: "Community YARA Ruleset (Neo23x0/signature-base)",
    update_community_btn: "Update Community Rules (Needs Internet)",
    community_desc: "Includes 95+ verified community YARA rules by default in rules/community/. On air-gapped machines, update on an online PC and copy rules/community/ next to the EXE (see UPDATING_RULES.md).",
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
    no_hashes: "No Allowlist or Blocklist hashes saved yet.",
    qs_MALICIOUS: (n) => `File failed ${n} security check(s) and is classified as MALICIOUS. Do not open or execute — inspect the exact evidence below.`,
    qs_SUSPICIOUS: (n) => `Detected ${n} suspicious finding(s). Review the exact evidence below before trusting this file.`,
    qs_LOW: (n) => `Only ${n} low-risk/policy notice(s) found.`,
    qs_CLEAN: () => `File passed all offline scanning engines cleanly with no suspicious indicators.`,
    showing_checks: (a, b) => `Showing ${a} of ${b} checks`,
    scanning_file: (name, sz, idx, tot) => tot > 1 ? `Scanning file ${idx}/${tot}: "${name}" (${sz})...` : `Scanning "${name}" (${sz}) with 12 offline engines...`,
    rule_saved: (name) => `Saved and compiled "${name}" successfully!`,
  },
};

// Plain-Hebrew explanations for findings by check_id so non-technical users understand WHY a file failed
const HE_FINDINGS = {
  "ID-001": { desc: "שם הקובץ מכיל תו Unicode נסתר (RLO) שמטעה את העין והופך את סיומת הקובץ כדי להסתיר קובץ הרצה.", rec: "אל תפתח את הקובץ. העבר לבידוד או מחק מיד." },
  "ID-002": { desc: "לקובץ יש סיומת כפולה (למשל .pdf.exe) — טריק נפוץ להטעיית משתמשים ב-Windows כשהסיומות מוסתרות.", rec: "חשד גבוה להנדסה חברתית / נוזקה. אל תריץ." },
  "ID-003": { desc: "אי-התאמה בין הסיומת של הקובץ לבין הבייטים האמיתיים בתחילת הקובץ (Magic Bytes) — הקובץ מתחזה לסוג אחר!", rec: "בדוק מדוע סוג הקובץ האמיתי שונה מהסיומת שלו." },
  "ID-004": { desc: "סיומת הקובץ שייכת לקובץ הרצה, סקריפט או חבילה פעילה שמסוגלת להריץ קוד במערכת.", rec: "הרץ רק קבצים ממקור מוכר ומאומת." },
  "ID-005": { desc: "נמצא מידע נוסף מודבק אחרי סוף הקובץ (Polyglot) המכיל חתימה של ארכיון או קובץ הרצה מוסתר.", rec: "חלץ ובדוק בנפרד את התוכן המודבק בסוף הקובץ." },
  "ENT-001": { desc: "האנטרופיה של הקובץ גבוהה מאוד (מעל 7.2) — סימן מובהק לקובץ ארוז (Packed) או מוצפן כדי להקשות על זיהוי.", rec: "בדוק אם הקובץ ארוז בכלי כמו UPX/Themida או מכיל מטען מוצפן." },
  "IOC-001": { desc: "נמצאו כתובות אינטרנט (URL) מקודדות בתוך הקובץ.", rec: "וודא שהדומיינים לגיטימיים וצפויים." },
  "IOC-002": { desc: "נמצאו כתובות IP קבועות בתוך הקובץ — נוזקות משתמשות לעיתים קרובות ב-IP קשיח לתקשורת C2.", rec: "בדוק למי שייכות כתובות ה-IP." },
  "IOC-003": { desc: "הקובץ מתייחס למפתחות Registry של הפעלה אוטומטית ב-Windows (Persistence) כדי לשרוד אתחול.", rec: "וודא מדוע הקובץ ניגש למפתחות Startup ב-Registry." },
  "IOC-004": { desc: "הקובץ מזכיר כלי מערכת של Windows (כגון PowerShell, cmd, certutil, mshta) המנוצלים לעיתים קרובות להרצת נוזקות.", rec: "בדוק את ההקשר סביב הפקודות בממצא." },
  "IOC-005": { desc: "נמצא מטען מקודד ב-Base64 שפוענח בהצלחה לפקודות קריאות או לקובץ הרצה מוסתר.", rec: "בחן את התוכן המפוענח בזהירות לפני שימוש." },
  "PE-001": { desc: "לקובץ ה-EXE/DLL יש שמות Sections של כלי אריזה/הסתרה (Packers כמו UPX, Themida, VMProtect).", rec: "פרוס (Unpack) בסביבה מבודדת וסרוק מחדש." },
  "PE-002": { desc: "נמצא מקטע זיכרון שהוא גם ניתן לכתיבה וגם להרצה (RWX) — דפוס נפוץ ב-Shellcode ובקוד שמשנה את עצמו.", rec: "חשוד מאוד — נתח בסביבה מבודדת." },
  "PE-003": { desc: "מקטע אחד או יותר ב-PE הוא בעל אנטרופיה גבוהה מאוד (קוד מוצפן או דחוס).", rec: "בדוק האם הקובץ ארוז." },
  "PE-004": { desc: "קובץ ההרצה אינו חתום דיגיטלית (ללא חתימת Authenticode).", rec: "אמת את מקור הקובץ לפני הרצה." },
  "PE-SIGN": { desc: "חולצה תעודת החתימה הדיגיטלית (Authenticode) מתוך הקובץ — ניתן לראות למטה את שם החותם, המנפיק והתוקף." },
  "PE-SIGN-EXP": { desc: "קיימת חתימה דיגיטלית אך תעודת החותם פגת תוקף.", rec: "אמת שהקובץ עדכני וממקור מהימן." },
  "OFF-001": { desc: "מסמך ה-Office מכיל מאקרו VBA מוטמע (כולל טריגרים אוטומטיים או פקודות הרצה).", rec: "אל תאפשר מאקרו במסמך זה לפני בדיקת הקוד." },
  "OFF-101": { desc: "מסמך ה-OOXML מכיל קובץ מאקרו (vbaProject.bin) שמסוגל להריץ קוד בפתיחה.", rec: "בדוק את קוד המאקרו בסביבה מבודדת." },
  "OFF-102": { desc: "המסמך מפנה לתבנית מרוחקת או פרוטוקול מסוכן (כמו Remote Template Injection / Follina) שיכול להוריד נוזקה אוטומטית.", rec: "חסום והעבר לבידוד מיד." },
  "OFF-106": { desc: "נמצאה פקודת DDE / DDEAUTO המאפשרת להריץ פקודות מערכת מתוך מסמך Office גם ללא מאקרו.", rec: "חסום את המסמך." },
  "MSI-001": { desc: "חבילת ההתקנה (.msi) מכילה הפניות להרצת PowerShell / cmd / VBScript בתוך CustomAction.", rec: "בדוק את טבלת ה-CustomAction לפני התקנה." },
  "PDF-001": { desc: "קובץ ה-PDF מכיל קוד JavaScript מוטמע — וקטור נפוץ לניצול חולשות ופישינג.", rec: "בדוק את אובייקט ה-JavaScript ב-Offset המצוין." },
  "PDF-002": { desc: "קובץ ה-PDF מכיל פעולת /Launch המנסה להפעיל תוכנית חיצונית במחשב.", rec: "אל תפתח — חסום מיד." },
  "PDF-003": { desc: "קובץ ה-PDF מוגדר להריץ פעולה אוטומטית (/OpenAction) מיד בעת הפתיחה.", rec: "בדוק מה הפעולה האוטומטית עושה לפני פתיחה." },
  "PDF-OBF": { desc: "ה-PDF משתמש בקידוד Hex מכוון בתוך מילות מפתח (כמו /J#61vaScript) כדי לחמוק מסורקי אבטחה.", rec: "סימן מובהק להסתרה זדונית — חסום." },
  "ARC-001": { desc: "הארכיון מכיל נתיבי קבצים זדוניים עם '../' (מתקפת Zip-Slip) שיכולים לדרוס קבצי מערכת בחילוץ.", rec: "אל תחלץ את הארכיון בשום אופן!" },
  "ARC-002": { desc: "יחס הדחיסה של הארכיון חריג מאוד (חשד לפצצת ZIP שעלולה למלא את הדיסק או הזיכרון).", rec: "חסום ואל תחלץ." },
  "ARC-003": { desc: "הארכיון מכיל קבצים מוצפנים בסיסמה. הזן סיסמה בשדה למעלה כדי לסרוק גם את תוכנם.", rec: "הזן סיסמה וסרוק מחדש, או חסום ארכיון מוצפן ממקור לא מוכר." },
  "ARC-004": { desc: "בתוך הארכיון נמצאים קבצי הרצה או סקריפטים (ראה גם את עץ הסריקה הרקורסיבית למעלה).", rec: "בדוק כל קובץ פנימי לפני חילוץ." },
  "SCR-001": { desc: "הסקריפט מריץ פקודת PowerShell מקודדת ב-Base64 כדי להסתיר את הפעולה האמיתית.", rec: "פענח ובדוק את הפקודה לפני הרצה." },
  "SCR-002": { desc: "הסקריפט מבצע הרצת קוד דינמית בזיכרון (Invoke-Expression / IEX / eval).", rec: "בדוק את הקוד המורץ בשורות המסומנות." },
  "SCR-003": { desc: "הסקריפט מוריד קבצים או קוד משרת מרוחק (Download Cradle).", rec: "וודא את מקור ההורדה לפני הרצה." },
  "SCR-004": { desc: "הסקריפט מנסה לעקוף את מנגנון ההגנה AMSI או להשבית את Windows Defender!", rec: "זדוני — חסום מיד." },
  "SCR-007": { desc: "פקודות למחיקת גיבויי Shadow Copies — התנהגות קלאסית של תוכנת כופר (Ransomware)!", rec: "חסום ובודד מיד!" },
  "SCR-008": { desc: "זוהתה תבנית של Reverse Shell או הרצה ישירה של קוד מהרשת לתוך Shell.", rec: "זדוני — חסום מיד." },
  "SCR-OBF": { desc: "שימוש חריג בתווי בריחה (^ ב-Batch או ` ב-PowerShell) — טכניקה קלאסית לשבירת מילים כדי לחמוק מזיהוי אנטי-וירוס.", rec: "בדוק את הסקריפט לאחר הסרת תווי הבריחה כדי לראות מה הוא מריץ בפועל." },
  "SCR-WEB-001": { desc: "קובץ HTML או תמונת SVG מכילים קוד JavaScript פעיל / תגיות script (סכנת XSS ופישינג).", rec: "אל תפתח בדפדפן עם הרשאות רגישות." },
  "SCR-JSP-001": { desc: "קובץ ה-JSP מריץ פקודות מערכת הפעלה בצד השרת — דפוס קלאסי של Webshell!", rec: "חשד חמור לפריצה — בודד מיד." },
  "SCR-YAML-001": { desc: "קובץ ה-YAML מכיל תגיות Deserialization מסוכנות שמאפשרות הרצת קוד מרוחקת (RCE).", rec: "אל תטען קובץ זה עם yaml.load לא בטוח." },
  "KEY-001": { desc: "נמצא מפתח קריפטוגרפי פרטי חשוף בתוך הקובץ! כל מי שמחזיק בקובץ יכול להתחזות או לפענח תעבורה.", rec: "אל תשתף קובץ זה והחלף (Rotate) את המפתח מיד." },
  "PCAP-001": { desc: "בקובץ הקלטת הרשת (PCAP) נמצאו סיסמאות או הרשאות Basic Auth לא מוצפנות (Cleartext).", rec: "החלף את הסיסמאות החשופות ועבור לפרוטוקולים מוצפנים." },
  "PYC-001": { desc: "בניתוח סטטי של קובץ ה-Bytecode (.pyc, ללא הרצה) נמצאו קריאות לפקודות מערכת או eval/exec.", rec: "בדוק את קוד המקור המקורי לפני ייבוא המודול." },
  "CHM-001": { desc: "קובץ העזרה (.chm) מכיל הפניות ל-ShortCut/ActiveX להרצת cmd או PowerShell בפתיחה.", rec: "אל תפתח קבצי CHM ממקור לא מהימן." },
  "ISO-001": { desc: "קובץ ה-ISO מכיל הפניות לקבצי הרצה או קיצורי דרך (.lnk/.exe/AUTORUN) — שיטה נפוצה לעקיפת Mark-of-the-Web.", rec: "אל תעגון (Mount) קובץ זה מחוץ לסביבה מבודדת." },
  "HASH-BLOCK": { desc: "ה-SHA256 של הקובץ מופיע ברשימת החסימה המקומית שלך (Blocklist).", rec: "חסום בהתאם למדיניות הארגונית." },
  "HASH-ALLOW": { desc: "ה-SHA256 של הקובץ מופיע ברשימת ההיתרים המקומית שלך (Allowlist). הציון אופס ל-0 אך כל הממצאים הטכניים עדיין מוצגים בשקיפות." },
};

function getHeOverride(f) {
  if (currentLang !== "he") return null;
  if (HE_FINDINGS[f.check_id]) return HE_FINDINGS[f.check_id];
  if (f.check_id && f.check_id.startsWith("YARA-")) {
    return {
      desc: `הקובץ תאם לחוק YARA בשם "${f.check_id.slice(5)}". ראה למטה את המחרוזות המדויקות, ה-Offset וה-Hex Dump שגרמו להתאמה.`,
      rec: "בדוק את המחרוזות שהותאמו ואת ה-Hex Dump כדי לאמת אם מדובר בזיהוי אמיתי.",
    };
  }
  if (f.check_id && f.check_id.startsWith("PE-IMP-")) {
    return {
      desc: "קובץ ההרצה מייבא פונקציות Windows API רגישות המשמשות לעיתים קרובות בנוזקות (כגון הזרקת קוד, גניבת סיסמאות או Anti-Debug).",
      rec: "וודא שזהו כלי לגיטימי שזקוק לפונקציות אלה.",
    };
  }
  return null;
}

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
}

function applyLanguage() {
  const html = document.documentElement;
  html.lang = currentLang;
  html.dir = currentLang === "he" ? "rtl" : "ltr";
  document.getElementById("lang-toggle-btn").textContent = t("lang_btn");
  applyTheme();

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

  if (batchReports.length > 1) renderBatchTable();
  if (currentReport) renderReport(currentReport);
  if (document.getElementById("view-history").classList.contains("active")) loadHistory();
  if (document.getElementById("view-hashes").classList.contains("active")) loadHashes();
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
  if (!bytes) return "0 B";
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
  if (view === "hashes") loadHashes();
  if (view === "rules") loadRules();
}

// Upload, Multi-File, Folder & Drag/Drop
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("file-input");
const folderInput = document.getElementById("folder-input");
const loader = document.getElementById("loader");
const errorBanner = document.getElementById("error-banner");

document.getElementById("browse-btn").addEventListener("click", (e) => {
  e.stopPropagation();
  fileInput.click();
});
document.getElementById("folder-btn").addEventListener("click", (e) => {
  e.stopPropagation();
  folderInput.click();
});
dropzone.addEventListener("click", (e) => {
  if (e.target.closest(".toggle-label") || e.target.closest("input") || e.target.closest("button")) return;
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
    uploadAndScanBatch(Array.from(e.dataTransfer.files));
  }
});
fileInput.addEventListener("change", () => {
  if (fileInput.files && fileInput.files.length > 0) {
    uploadAndScanBatch(Array.from(fileInput.files));
    fileInput.value = "";
  }
});
folderInput.addEventListener("change", () => {
  if (folderInput.files && folderInput.files.length > 0) {
    uploadAndScanBatch(Array.from(folderInput.files));
    folderInput.value = "";
  }
});

async function uploadAndScanBatch(files) {
  errorBanner.style.display = "none";
  loader.classList.add("active");
  batchReports = [];
  const progWrap = document.getElementById("batch-progress-wrap");
  const progBar = document.getElementById("batch-progress-bar");
  progWrap.style.display = files.length > 1 ? "block" : "none";
  progBar.style.width = "0%";

  const pwd = document.getElementById("archive-password").value || "";
  const defEnabled = document.getElementById("enable-defender").checked ? "true" : "false";

  try {
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      document.getElementById("loader-text").textContent =
        I18N[currentLang].scanning_file(f.webkitRelativePath || f.name, fmtBytes(f.size), i + 1, files.length);
      progBar.style.width = `${Math.round(((i) / files.length) * 100)}%`;

      const fd = new FormData();
      fd.append("file", f);
      fd.append("enable_defender", defEnabled);
      if (pwd) fd.append("archive_password", pwd);

      const res = await fetch("/api/scan", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(`${f.name}: ${data.error || "Scan failed"}`);
      batchReports.push(data);
    }
    progBar.style.width = "100%";

    if (batchReports.length > 1) {
      document.getElementById("batch-card").style.display = "block";
      renderBatchTable();
      // Auto-select the highest-risk file to display below
      const worst = [...batchReports].sort((a, b) => b.risk_score - a.risk_score)[0];
      renderReport(worst);
    } else if (batchReports.length === 1) {
      document.getElementById("batch-card").style.display = "none";
      renderReport(batchReports[0]);
    }
  } catch (err) {
    errorBanner.textContent = "Error: " + err.message;
    errorBanner.style.display = "block";
  } finally {
    loader.classList.remove("active");
  }
}

function renderBatchTable() {
  const mal = batchReports.filter((r) => r.verdict === "MALICIOUS").length;
  const susp = batchReports.filter((r) => r.verdict === "SUSPICIOUS").length;
  const clean = batchReports.length - mal - susp;
  document.getElementById("batch-stats").textContent =
    `${batchReports.length} files | MALICIOUS: ${mal} | SUSPICIOUS: ${susp} | CLEAN/LOW: ${clean}`;

  document.getElementById("batch-tbody").innerHTML = batchReports
    .map((r, i) => {
      const vKey = r.verdict.split(" ")[0];
      const fi = r.file_info || {};
      const topFail = (r.findings || []).find((f) => f.severity !== "PASS" && f.severity !== "INFO");
      return `
        <tr>
          <td class="ltr-block"><strong>${esc(fi.filename)}</strong></td>
          <td style="font-size:12px;" class="ltr-block">${esc(fi.true_description || fi.true_type)}</td>
          <td><span class="verdict-badge vb-${vKey}" style="font-size:11px;">${esc(t("verdict_" + vKey))}</span></td>
          <td class="mono ltr-block"><strong>${r.risk_score}/100</strong></td>
          <td style="font-size:12px; color:var(--text-muted);" class="ltr-block">${topFail ? esc(topFail.title) : "—"}</td>
          <td><button class="copy-btn" onclick="selectBatchReport(${i})">${esc(t("view_report"))}</button></td>
        </tr>`;
    })
    .join("");
}

function selectBatchReport(idx) {
  if (batchReports[idx]) {
    renderReport(batchReports[idx]);
    document.getElementById("report-wrap").scrollIntoView({ behavior: "smooth" });
  }
}

function renderReport(report) {
  currentReport = report;
  selectedSanitizeIds = new Set();
  const wrap = document.getElementById("report-wrap");
  wrap.classList.add("active");
  const sanMsg = document.getElementById("sanitize-result-msg");
  if (sanMsg) { sanMsg.className = "status-msg"; sanMsg.textContent = ""; }

  const vKey = report.verdict.split(" ")[0];
  const counts = report.severity_counts || {};
  const failCount = (counts.CRITICAL || 0) + (counts.HIGH || 0) + (counts.MEDIUM || 0) + (counts.LOW || 0);

  // Prominent Whitelist / Blacklist Banner Pill & Remove Button
  const polPill = document.getElementById("policy-banner-pill");
  const rmPolBtn = document.getElementById("quick-remove-policy-btn");
  const polLabel = (report.hash_policy && report.hash_policy.label) ? ` (${report.hash_policy.label})` : "";

  if (report.allowlisted) {
    polPill.style.display = "inline-flex";
    polPill.className = "policy-pill wl";
    polPill.textContent = currentLang === "he" ? `✓ ברשימה לבנה (WHITELISTED)${polLabel}` : `✓ WHITELISTED${polLabel}`;
    rmPolBtn.style.display = "inline-block";
  } else if (report.blocklisted) {
    polPill.style.display = "inline-flex";
    polPill.className = "policy-pill bl";
    polPill.textContent = currentLang === "he" ? `⛔ ברשימה שחורה (BLACKLISTED)${polLabel}` : `⛔ BLACKLISTED${polLabel}`;
    rmPolBtn.style.display = "inline-block";
  } else {
    polPill.style.display = "none";
    rmPolBtn.style.display = "none";
  }

  // Quick Summary
  const qs = document.getElementById("quick-summary");
  qs.className = `quick-summary qs-${vKey}`;
  if (report.allowlisted) {
    qs.innerHTML = currentLang === "he"
      ? `<strong>✓ הקובץ נמצא ב-Whitelist (רשימה לבנה)${esc(polLabel)}:</strong> הקובץ מאושר לשימוש והציון אופס ל-0. כל הממצאים הטכניים עדיין מוצגים למטה בשקיפות מלאה.`
      : `<strong>✓ File is WHITELISTED${esc(polLabel)}:</strong> Explicitly trusted in your local Whitelist (score overridden to 0). All technical checks remain visible below.`;
  } else if (report.blocklisted) {
    qs.innerHTML = currentLang === "he"
      ? `<strong>⛔ הקובץ נמצא ב-Blacklist (רשימה שחורה)${esc(polLabel)}:</strong> קובץ זה חסום במפורש לפי רשימת ה-SHA256 המקומית שלך — אל תפתח או תריץ.`
      : `<strong>⛔ File is BLACKLISTED${esc(polLabel)}:</strong> Explicitly blocked by your local SHA256 Blacklist — do not open or execute.`;
  } else {
    const qsFn = I18N[currentLang][`qs_${vKey}`] || I18N[currentLang].qs_CLEAN;
    qs.innerHTML = `<strong>${esc(t("verdict_" + vKey))}:</strong> ${esc(qsFn(failCount))}`;
  }

  // Show/hide Selective Sanitize Bar & Vary-Hash button
  const sanBar = document.getElementById("sanitize-bar");
  const selectable = (report.findings || []).filter((f) => !["PASS", "INFO", "HASH-ALLOW", "HASH-BLOCK"].includes(f.severity) && !["HASH-ALLOW", "HASH-BLOCK"].includes(f.check_id));
  if (sanBar) {
    sanBar.style.display = (report.can_sanitize && selectable.length > 0) ? "flex" : "none";
    updateSanitizeCount();
  }
  const vhBtn = document.getElementById("vary-hash-btn");
  const vhMsg = document.getElementById("vary-hash-msg");
  if (vhBtn) vhBtn.style.display = report.can_sanitize ? "inline-block" : "none";
  if (vhMsg) { vhMsg.className = "status-msg"; vhMsg.textContent = ""; }

  // Verdict Banner
  document.getElementById("verdict-banner").className = `verdict-banner v-${vKey}`;
  const badge = document.getElementById("verdict-badge");
  badge.className = `verdict-badge vb-${vKey}`;
  badge.textContent = t("verdict_" + vKey);

  const fi = report.file_info || {};
  document.getElementById("report-filename").textContent = fi.filename || "Unknown";
  document.getElementById("report-subtitle").textContent =
    `${fi.true_description || fi.true_type} • ${fmtBytes(fi.size_bytes || 0)} • ${report.total_duration_ms} ms • ID: ${report.scan_id}`;

  document.getElementById("export-json-btn").href = `/api/scan/${encodeURIComponent(report.scan_id)}/export`;
  document.getElementById("export-html-btn").href = `/api/scan/${encodeURIComponent(report.scan_id)}/export-html`;

  // Score Ring
  const score = report.risk_score || 0;
  document.getElementById("score-num").textContent = score;
  const circ = 2 * Math.PI * 42;
  const arc = document.getElementById("score-arc");
  arc.style.strokeDashoffset = circ - (score / 100) * circ;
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

  // Entropy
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

  // Score Breakdown (clickable -> jumps straight to the exact finding card!)
  const bd = report.score_breakdown || [];
  document.getElementById("score-math-total").textContent = `${report.raw_score} → ${report.risk_score}/100`;
  const bdEl = document.getElementById("score-breakdown");
  bdEl.innerHTML = bd.length === 0
    ? `<li class="breakdown-item" style="color:var(--pass); cursor:default;">${esc(t("no_risk_pts"))}</li>`
    : bd.map((item, idx) => `
        <li class="breakdown-item" onclick="jumpToBreakdown(${idx})" title="${currentLang === "he" ? "לחץ כדי לקפוץ לפירוט המלא" : "Click to jump to full evidence"}">
          <div>
            <span class="sev-pill sev-${esc(item.severity)}" style="font-size:10px; padding:1px 6px;">${esc(t("sev_" + item.severity))}</span>
            <strong class="ltr-block">${esc(item.title)}</strong>
            <div style="font-size:11px; color:var(--text-muted);" class="ltr-block">${esc(item.engine)} • ${esc(item.check_id)}</div>
          </div>
          <span class="pts-badge ltr-block">+${item.points} pts &#8628;</span>
        </li>`).join("");

  // Recursive Archive Tree
  const treeCard = document.getElementById("tree-card");
  const tree = report.archive_tree || [];
  if (tree.length > 0) {
    treeCard.style.display = "block";
    document.getElementById("tree-summary").textContent = `${tree.length} inner file(s) scanned safely in memory`;
    document.getElementById("tree-tbody").innerHTML = tree
      .map((n) => {
        const nv = n.verdict.split(" ")[0];
        const indent = "&nbsp;&nbsp;".repeat(Math.max(0, (n.depth || 1) - 1));
        return `
          <tr>
            <td class="mono ltr-block" style="font-size:12px;">${indent}&#8627; <strong>${esc(n.path)}</strong> <span style="color:var(--text-muted);">(${fmtBytes(n.size_bytes)})</span></td>
            <td style="font-size:12px;" class="ltr-block">${esc(n.true_type)}</td>
            <td><span class="verdict-badge vb-${nv}" style="font-size:11px;">${esc(t("verdict_" + nv))}</span></td>
            <td class="mono ltr-block"><strong>${n.risk_score}/100</strong></td>
            <td style="font-size:12px; color:var(--text-muted);" class="ltr-block">${(n.top_alerts || []).map(esc).join(" | ") || "—"}</td>
          </tr>`;
      })
      .join("");
  } else {
    treeCard.style.display = "none";
  }

  // Findings
  activeSevFilter = failCount > 0 ? "FAILURES" : "ALL";
  document.querySelectorAll(".filter-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.sev === activeSevFilter)
  );
  renderFindings();

  // Strings Explorer
  const strCard = document.getElementById("strings-card");
  const strs = report.strings || [];
  if (strs.length > 0) {
    strCard.style.display = "block";
    document.getElementById("strings-search").value = "";
    renderStrings();
  } else {
    strCard.style.display = "none";
  }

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
    const sigStr = report.pe_info.signature_info && report.pe_info.signature_info.subject
      ? `Signed by: ${report.pe_info.signature_info.subject}`
      : (report.pe_info.signed ? "Signed" : "Unsigned");
    document.getElementById("pe-meta-summary").textContent =
      `${report.pe_info.arch} | ${sigStr} | Imphash: ${report.pe_info.imphash || "N/A"}`;
    document.getElementById("pe-tbody").innerHTML = report.pe_info.sections
      .map((s) => `
        <tr>
          <td class="mono"><strong>${esc(s.name)}</strong></td>
          <td class="mono">${esc(s.virtual_address)}</td>
          <td class="mono">${s.raw_size.toLocaleString()} B</td>
          <td class="mono">${s.virtual_size.toLocaleString()} B</td>
          <td class="mono" style="color:${s.permissions === "RWX" ? "var(--crit)" : "var(--text)"}; font-weight:700;">${esc(s.permissions)}</td>
          <td class="mono" style="color:${s.entropy >= 7.2 ? "var(--crit)" : "var(--text)"}; font-weight:700;">${s.entropy.toFixed(4)}</td>
        </tr>`)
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
      .map((e) => `
        <tr>
          <td class="mono">${esc(e.name)}</td>
          <td class="mono">${fmtBytes(e.compressed_size)}</td>
          <td class="mono">${fmtBytes(e.uncompressed_size)}</td>
          <td class="mono">${e.ratio}x</td>
          <td>${e.encrypted ? '<span class="sev-pill sev-MEDIUM">Encrypted</span>' : "No"}</td>
        </tr>`)
      .join("");
  } else {
    arcCard.style.display = "none";
  }
}

// Strings Explorer filter
document.getElementById("strings-search").addEventListener("input", renderStrings);
function renderStrings() {
  if (!currentReport || !currentReport.strings) return;
  const q = (document.getElementById("strings-search").value || "").toLowerCase().trim();
  const rows = currentReport.strings.filter((s) => !q || s.value.toLowerCase().includes(q) || s.offset_hex.toLowerCase().includes(q));
  document.getElementById("strings-tbody").innerHTML = rows.slice(0, 250)
    .map((s) => `
      <tr>
        <td class="mono" style="color:var(--med); font-size:12px;">${esc(s.offset_hex)}</td>
        <td><span class="sev-pill sev-INFO" style="font-size:10px;">${esc(s.encoding)}</span></td>
        <td class="mono" style="font-size:12px; word-break:break-all;">${esc(s.value)}</td>
      </tr>`)
    .join("");
}

// Quick Whitelist / Blacklist / Remove Policy buttons (instant live UI refresh!)
document.getElementById("quick-allow-btn").addEventListener("click", () => quickAddHash("allow"));
document.getElementById("quick-block-btn").addEventListener("click", () => quickAddHash("block"));
document.getElementById("quick-remove-policy-btn").addEventListener("click", quickRemoveHashPolicy);

async function quickAddHash(listType) {
  if (!currentReport || !currentReport.file_info || !currentReport.file_info.sha256) return;
  const sha = currentReport.file_info.sha256;
  const label = currentReport.file_info.filename || "Manual";
  await fetch("/api/hashes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sha256: sha, list_type: listType, label }),
  });
  // Immediately refresh current report with the new Whitelist/Blacklist status!
  const ref = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/refresh-policy`, { method: "POST" });
  if (ref.ok) {
    const updated = await ref.json();
    renderReport(updated);
  }
}

async function quickRemoveHashPolicy() {
  if (!currentReport || !currentReport.file_info || !currentReport.file_info.sha256) return;
  const sha = currentReport.file_info.sha256;
  await fetch(`/api/hashes/${encodeURIComponent(sha)}`, { method: "DELETE" });
  const ref = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/refresh-policy`, { method: "POST" });
  if (ref.ok) {
    const updated = await ref.json();
    renderReport(updated);
  }
}

// ==================== SELECTIVE SANITIZE (CDR) ====================
function updateSanitizeCount() {
  const el = document.getElementById("san-selected-count");
  if (!el) return;
  const n = selectedSanitizeIds.size;
  el.textContent = currentLang === "he" ? `${n} ממצאים נבחרו להסרה` : `${n} selected to remove`;
}

function toggleSanitizeFinding(checkId, checked) {
  if (checked) selectedSanitizeIds.add(checkId);
  else selectedSanitizeIds.delete(checkId);
  updateSanitizeCount();
}

document.getElementById("san-select-all-btn").addEventListener("click", () => {
  if (!currentReport) return;
  (currentReport.findings || []).forEach((f) => {
    if (f.severity !== "PASS" && f.severity !== "INFO" && !["HASH-ALLOW", "HASH-BLOCK"].includes(f.check_id)) {
      selectedSanitizeIds.add(f.check_id);
    }
  });
  renderFindings();
  updateSanitizeCount();
});

document.getElementById("san-clear-btn").addEventListener("click", () => {
  selectedSanitizeIds.clear();
  renderFindings();
  updateSanitizeCount();
});

document.getElementById("san-run-btn").addEventListener("click", async () => {
  const msg = document.getElementById("sanitize-result-msg");
  msg.className = "status-msg";
  if (!currentReport || selectedSanitizeIds.size === 0) {
    msg.textContent = currentLang === "he"
      ? "סמן לפחות ממצא חשוד אחד (תיבת הסימון ליד כל ממצא) כדי להוציא אותו מהקובץ."
      : "Select at least one suspicious finding checkbox first.";
    msg.className = "status-msg err";
    return;
  }

  try {
    const res = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/sanitize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ selected_check_ids: Array.from(selectedSanitizeIds) }),
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || "Sanitization failed");
    }

    const blob = await res.blob();
    const cleanName = decodeURIComponent(res.headers.get("X-Sanitized-Filename") || "sanitized_file");
    let actions = [];
    try {
      actions = JSON.parse(decodeURIComponent(res.headers.get("X-Sanitized-Actions") || "[]"));
    } catch (_) {}

    // Ask the user EXACTLY where to save the new clean file via File System Access API ("Save As" dialog)
    let savedWhere = cleanName;
    if (window.showSaveFilePicker) {
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: cleanName });
        const writable = await handle.createWritable();
        await writable.write(blob);
        await writable.close();
        savedWhere = handle.name || cleanName;
      } catch (pickerErr) {
        if (pickerErr && pickerErr.name === "AbortError") {
          msg.textContent = currentLang === "he" ? "השמירה בוטלה על ידי המשתמש." : "Save cancelled by user.";
          msg.className = "status-msg err";
          return;
        }
        // Fallback to standard browser download
        triggerBlobDownload(blob, cleanName);
      }
    } else {
      triggerBlobDownload(blob, cleanName);
    }

    const actText = actions.length ? " | " + actions.join(" • ") : "";
    msg.textContent = currentLang === "he"
      ? `✓ הקובץ הנקי נשמר בהצלחה (${savedWhere})! פעולות שבוצעו:${actText}`
      : `✓ Clean file saved (${savedWhere})! Actions taken:${actText}`;
    msg.className = "status-msg ok";
  } catch (err) {
    msg.textContent = "Error: " + err.message;
    msg.className = "status-msg err";
  }
});

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

// ==================== ABLATION / ISOLATION SET (1 FILE PER FINDING + NEW HASH -> FOLDER) ====================
document.getElementById("san-ablation-btn").addEventListener("click", async () => {
  const msg = document.getElementById("sanitize-result-msg");
  msg.className = "status-msg";
  if (!currentReport) return;

  const chosenIds = Array.from(selectedSanitizeIds); // empty = backend automatically uses ALL suspicious findings!

  try {
    // Prefer modern Folder Picker (asks user to pick a target folder and writes all files directly there!)
    if (window.showDirectoryPicker) {
      let dirHandle;
      try {
        dirHandle = await window.showDirectoryPicker({ mode: "readwrite" });
      } catch (dirErr) {
        if (dirErr && dirErr.name === "AbortError") {
          msg.textContent = currentLang === "he" ? "בחירת התיקייה בוטלה." : "Folder selection cancelled.";
          msg.className = "status-msg err";
          return;
        }
        throw dirErr;
      }

      msg.textContent = currentLang === "he" ? "מייצר ושומר קובץ נפרד לכל ממצא + שינוי Hash..." : "Generating & saving 1 file per finding + new-hash copy...";
      msg.className = "status-msg ok";

      const res = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/ablation-set`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ selected_check_ids: chosenIds }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Ablation set generation failed");

      const writtenNames = [];
      for (const item of data.files || []) {
        const binStr = atob(item.content_b64);
        const bytes = new Uint8Array(binStr.length);
        for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
        const fh = await dirHandle.getFileHandle(item.filename, { create: true });
        const wr = await fh.createWritable();
        await wr.write(bytes);
        await wr.close();
        writtenNames.push(item.filename);
      }

      msg.textContent = currentLang === "he"
        ? `✓ נשמרו ${writtenNames.length} קבצים לתיקייה "${dirHandle.name}": ${writtenNames.join(" • ")}`
        : `✓ Saved ${writtenNames.length} files to folder "${dirHandle.name}": ${writtenNames.join(" • ")}`;
      msg.className = "status-msg ok";
    } else {
      // Fallback for browsers without showDirectoryPicker: download all files bundled as a single ZIP
      const res = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/ablation-set?format=zip`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ selected_check_ids: chosenIds }),
      });
      if (!res.ok) throw new Error("Ablation ZIP generation failed");
      const blob = await res.blob();
      const zipName = decodeURIComponent(res.headers.get("X-Sanitized-Filename") || "isolation_set.zip");
      triggerBlobDownload(blob, zipName);
      msg.textContent = currentLang === "he"
        ? `✓ הורד קובץ ZIP עם כל קבצי הבידוד (${zipName}).`
        : `✓ Downloaded isolation set ZIP (${zipName}).`;
      msg.className = "status-msg ok";
    }
  } catch (err) {
    msg.textContent = "Error: " + err.message;
    msg.className = "status-msg err";
  }
});

// ==================== VARY HASH (1 RANDOM BENIGN CHAR) ====================
document.getElementById("vary-hash-btn").addEventListener("click", async () => {
  const msg = document.getElementById("vary-hash-msg");
  msg.className = "status-msg";
  if (!currentReport) return;

  try {
    const res = await fetch(`/api/scan/${encodeURIComponent(currentReport.scan_id)}/vary-hash`, { method: "POST" });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || "Failed to generate new-hash copy");
    }

    const blob = await res.blob();
    const outName = decodeURIComponent(res.headers.get("X-Sanitized-Filename") || "newhash_file");
    const oldSha = res.headers.get("X-Old-Sha256") || "";
    const newSha = res.headers.get("X-New-Sha256") || "";
    const action = decodeURIComponent(res.headers.get("X-Sanitized-Actions") || "");

    let savedWhere = outName;
    if (window.showSaveFilePicker) {
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: outName });
        const writable = await handle.createWritable();
        await writable.write(blob);
        await writable.close();
        savedWhere = handle.name || outName;
      } catch (pickerErr) {
        if (pickerErr && pickerErr.name === "AbortError") {
          msg.textContent = currentLang === "he" ? "השמירה בוטלה." : "Save cancelled.";
          msg.className = "status-msg err";
          return;
        }
        triggerBlobDownload(blob, outName);
      }
    } else {
      triggerBlobDownload(blob, outName);
    }

    msg.textContent = currentLang === "he"
      ? `✓ נשמר (${savedWhere})! ${action} | SHA256 חדש: ${newSha.slice(0, 16)}... (ישן: ${oldSha.slice(0, 16)}...)`
      : `✓ Saved (${savedWhere})! ${action} | New SHA256: ${newSha.slice(0, 16)}... (Old: ${oldSha.slice(0, 16)}...)`;
    msg.className = "status-msg ok";
  } catch (err) {
    msg.textContent = "Error: " + err.message;
    msg.className = "status-msg err";
  }
});

// Findings Filter & Render
document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeSevFilter = btn.dataset.sev;
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderFindings();
  });
});
document.getElementById("finding-search").addEventListener("input", renderFindings);

function renderCodeContext(ctxLines) {
  if (!ctxLines || !ctxLines.length) return "";
  return `<div class="code-ctx mono ltr-block">${ctxLines.map((row) => {
    let textHtml = esc(row.text);
    if (row.is_match && row.highlight) {
      const hlEsc = esc(row.highlight);
      // Highlight all occurrences of the offending token/character (case-insensitive for keywords)
      const re = new RegExp(hlEsc.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      textHtml = textHtml.replace(re, (m) => `<mark class="code-hl">${m}</mark>`);
    }
    return `<div class="code-ctx-line ${row.is_match ? "is-match" : ""}">
      <span class="code-ctx-ln">${row.line}</span>
      <span class="code-ctx-txt">${textHtml || " "}</span>
    </div>`;
  }).join("")}</div>`;
}

function renderFindings() {
  if (!currentReport) return;
  const q = (document.getElementById("finding-search").value || "").toLowerCase().trim();
  const list = (currentReport.findings || []).filter((f) => {
    if (activeSevFilter === "FAILURES" && (f.severity === "PASS" || f.severity === "INFO")) return false;
    if (activeSevFilter === "PASS" && f.severity !== "PASS" && f.severity !== "INFO") return false;
    if (!["ALL", "FAILURES", "PASS"].includes(activeSevFilter) && f.severity !== activeSevFilter) return false;
    if (q && !JSON.stringify(f).toLowerCase().includes(q)) return false;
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
      const heOv = getHeOverride(f);
      const descText = heOv && heOv.desc ? heOv.desc : f.description;
      const recText = heOv && heOv.rec ? heOv.rec : f.recommendation;
      const descDirClass = heOv && heOv.desc ? "" : "ltr-block";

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
          const codeBlock = ev.code_context ? renderCodeContext(ev.code_context) : "";
          return `
            <div class="evidence-item">
              <div class="ev-row">
                <span class="ev-label ltr-block">${esc(ev.label)}</span>
                ${locBadge}
              </div>
              <div class="ev-val mono ltr-block">${esc(ev.value)}</div>
              ${codeBlock}
              ${hexBlock}
            </div>`;
        })
        .join("");

      const ptsHtml = f.score_impact > 0 ? `<span class="pts-badge ltr-block">+${f.score_impact} pts</span>` : "";
      const canSelect = currentReport.can_sanitize && f.severity !== "PASS" && f.severity !== "INFO" && !["HASH-ALLOW", "HASH-BLOCK"].includes(f.check_id);
      const chkHtml = canSelect
        ? `<label class="sanitize-check"><input type="checkbox" ${selectedSanitizeIds.has(f.check_id) ? "checked" : ""} onchange="toggleSanitizeFinding('${esc(f.check_id)}', this.checked)" /><span>${currentLang === "he" ? "הסר/נקה" : "Remove"}</span></label>`
        : "";
      const srcHtml = f.source_path ? `<div><span class="src-path-badge mono ltr-block">&#128230; ${esc(f.source_path)}</span></div>` : "";
      const recHtml = recText ? `<div class="finding-rec"><strong>${esc(t("recommendation"))}</strong> <span>${esc(recText)}</span></div>` : "";

      return `
        <div class="finding-card f-${esc(f.severity)}" data-check-id="${esc(f.check_id)}" data-finding-title="${esc(f.source_path ? f.title + " [" + f.source_path + "]" : f.title)}">
          <div class="finding-head">
            <div>
              <div class="finding-title">
                <span class="sev-pill sev-${esc(f.severity)}" style="font-size:11px;">${esc(t("sev_" + f.severity))}</span>
                <span class="ltr-block">${esc(f.title)}</span>
              </div>
              ${srcHtml}
              <div class="finding-meta">
                <span>${esc(t("engine_lbl"))} <strong class="ltr-block">${esc(f.engine)}</strong></span>
                <span>•</span>
                <span>${esc(t("category_lbl"))} <strong class="ltr-block">${esc(f.category)}</strong></span>
                <span>•</span>
                <span class="mono ltr-block">${esc(t("check_id_lbl"))} ${esc(f.check_id)}</span>
              </div>
            </div>
            <div style="display:flex; align-items:center; gap:8px; flex-shrink:0;">
              ${chkHtml}
              ${ptsHtml}
            </div>
          </div>
          <div class="finding-desc ${descDirClass}">${esc(descText)}</div>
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

function jumpToBreakdown(idx) {
  if (!currentReport || !currentReport.score_breakdown || !currentReport.score_breakdown[idx]) return;
  const item = currentReport.score_breakdown[idx];
  jumpToFinding(item.check_id, item.title);
}

function jumpToFinding(checkId, fullTitle) {
  // Ensure the target finding isn't hidden by an active severity filter or search query
  const searchEl = document.getElementById("finding-search");
  let target = findCardElement(checkId, fullTitle);
  if (!target) {
    activeSevFilter = "ALL";
    if (searchEl) searchEl.value = "";
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b.dataset.sev === "ALL"));
    renderFindings();
    target = findCardElement(checkId, fullTitle);
  }
  if (!target) return;

  target.scrollIntoView({ behavior: "smooth", block: "center" });
  target.classList.remove("jump-highlight");
  void target.offsetWidth; // restart CSS animation
  target.classList.add("jump-highlight");

  // Auto-open the first Hex Dump inside the jumped card if present so user sees full evidence immediately
  const hexBtn = target.querySelector(".hex-toggle");
  const hexPre = target.querySelector(".hex-pre");
  if (hexBtn && hexPre && !hexPre.classList.contains("open")) {
    hexPre.classList.add("open");
    hexBtn.textContent = t("hide_hex");
  }
}

function findCardElement(checkId, fullTitle) {
  const cards = Array.from(document.querySelectorAll("#findings-list .finding-card"));
  return (
    cards.find((c) => c.dataset.checkId === checkId && c.dataset.findingTitle === fullTitle) ||
    cards.find((c) => c.dataset.checkId === checkId)
  );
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
  document.getElementById("batch-card").style.display = "none";
  renderReport(report);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function deleteHistoryScan(scanId) {
  await fetch(`/api/scan/${encodeURIComponent(scanId)}`, { method: "DELETE" });
  loadHistory();
}

// ==================== HASH ALLOWLIST / BLOCKLIST ====================
async function loadHashes() {
  const res = await fetch("/api/hashes");
  const rows = await res.json();
  const tbody = document.getElementById("hashes-tbody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:24px;">${esc(t("no_hashes"))}</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((r) => `
      <tr>
        <td class="mono ltr-block" style="font-size:12px;">${esc(r.sha256)}</td>
        <td><span class="sev-pill ${r.list_type === "block" ? "sev-CRITICAL" : "sev-PASS"}">${r.list_type === "block" ? "BLACKLIST" : "WHITELIST"}</span></td>
        <td>${esc(r.label)}</td>
        <td class="mono ltr-block" style="font-size:12px;">${esc(r.added_at)}</td>
        <td><button class="copy-btn" style="color:var(--crit);" onclick="deleteHash('${esc(r.sha256)}')">${esc(t("delete_btn"))}</button></td>
      </tr>`)
    .join("");
}

// Drag & Drop or click file directly in Whitelist/Blacklist tab
const hashDrop = document.getElementById("hash-file-drop");
const hashFileInput = document.getElementById("hash-file-input");
if (hashDrop && hashFileInput) {
  hashDrop.addEventListener("click", () => hashFileInput.click());
  hashDrop.addEventListener("dragover", (e) => { e.preventDefault(); hashDrop.classList.add("dragover"); });
  hashDrop.addEventListener("dragleave", () => hashDrop.classList.remove("dragover"));
  hashDrop.addEventListener("drop", (e) => {
    e.preventDefault();
    hashDrop.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) uploadFileToHashList(e.dataTransfer.files[0]);
  });
  hashFileInput.addEventListener("change", () => {
    if (hashFileInput.files && hashFileInput.files[0]) {
      uploadFileToHashList(hashFileInput.files[0]);
      hashFileInput.value = "";
    }
  });
}

async function uploadFileToHashList(file) {
  const msg = document.getElementById("hash-status-msg");
  const list_type = document.getElementById("hash-type-select").value;
  const label = document.getElementById("hash-label-input").value.trim() || file.name;
  const fd = new FormData();
  fd.append("file", file);
  fd.append("list_type", list_type);
  fd.append("label", label);
  const res = await fetch("/api/hashes/from-file", { method: "POST", body: fd });
  const data = await res.json();
  if (!res.ok) {
    msg.textContent = data.error || "Failed";
    msg.className = "status-msg err";
  } else {
    msg.textContent = `✓ ${data.label} (${data.saved.slice(0, 16)}...) -> ${list_type === "block" ? "BLACKLIST" : "WHITELIST"}`;
    msg.className = "status-msg ok";
    document.getElementById("hash-label-input").value = "";
    loadHashes();
  }
}

document.getElementById("save-hash-btn").addEventListener("click", async () => {
  const msg = document.getElementById("hash-status-msg");
  const sha256 = document.getElementById("hash-sha-input").value.trim();
  const list_type = document.getElementById("hash-type-select").value;
  const label = document.getElementById("hash-label-input").value.trim() || "Manual Entry";
  msg.className = "status-msg";

  const res = await fetch("/api/hashes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sha256, list_type, label }),
  });
  const data = await res.json();
  if (!res.ok) {
    msg.textContent = data.error || "Error saving hash";
    msg.className = "status-msg err";
  } else {
    msg.textContent = `Saved ${data.sha256 || sha256} (${list_type})`;
    msg.className = "status-msg ok";
    document.getElementById("hash-sha-input").value = "";
    document.getElementById("hash-label-input").value = "";
    loadHashes();
  }
});

async function deleteHash(sha) {
  await fetch(`/api/hashes/${encodeURIComponent(sha)}`, { method: "DELETE" });
  loadHashes();
}

// ==================== YARA RULES ====================
async function loadRules() {
  const res = await fetch("/api/rules");
  const files = await res.json();
  const container = document.getElementById("rules-list-container");
  container.innerHTML = files
    .map((f) => `
      <div class="card">
        <div class="card-header">
          <div class="card-title mono ltr-block">&#128220; ${esc(f.filename)} ${f.is_community ? '<span class="sev-pill sev-PASS" style="font-size:10px;">Community</span>' : ""}</div>
          <span class="sev-pill sev-INFO">${f.rule_count || 0} rule(s)</span>
        </div>
        <pre class="rule-code mono ltr-block">${esc(f.content || f.error || "")}</pre>
      </div>`)
    .join("");
}

document.getElementById("update-community-btn").addEventListener("click", async () => {
  const msg = document.getElementById("community-status-msg");
  msg.className = "status-msg ok";
  msg.textContent = currentLang === "he" ? "מוריד ומאמת חוקי YARA קהילתיים..." : "Downloading & validating community YARA rules...";
  try {
    const res = await fetch("/api/rules/update-community", { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Update failed");
    const total = (data.updated || []).reduce((acc, x) => acc + (x.rules || 0), 0);
    msg.textContent = currentLang === "he"
      ? `עודכנו ${(data.updated || []).length} קבצי חוקים (${total} חוקי YARA מאומתים)!`
      : `Updated ${(data.updated || []).length} rule files (${total} validated YARA rules)!`;
    loadRules();
  } catch (err) {
    msg.className = "status-msg err";
    msg.textContent = err.message;
  }
});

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

// Init
applyLanguage();
fetch("/api/status")
  .then((r) => r.json())
  .then((st) => {
    if (!st.engines.windows_defender) {
      document.getElementById("defender-toggle-wrap").style.display = "none";
    }
  })
  .catch(() => {});
