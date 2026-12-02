# נוהל עדכון חוקי YARA ורשימות Hashes (OpenScan Glass-Box)

המערכת מגיעה מראש (ברירת מחדל) עם:
- חוקי הליבה של **OpenScan Glass-Box** בתיקיית `rules/`
- חבילת חוקים קהילתיים מאומתים מתוך **Neo23x0/signature-base** בתיקיית `rules/community/` (מעל 95 חוקי YARA לזיהוי Webshells, Mimikatz, Loaders, סקריפטים זדוניים, PowerShell ומסמכי Office זדוניים).

---

## אפשרות א': עדכון במחשב מחובר לאינטרנט (אוטומטי)

### דרך הממשק (Web UI):
1. פתח את לשונית **חוקי YARA (YARA Rules)**.
2. לחץ על הכפתור **עדכן חוקים קהילתיים (Update Community Rules)**.
3. המערכת תוריד את החוקים העדכניים מ-`Neo23x0/signature-base`, תאמת את התחביר של כל קובץ עם `yara-python` ותשמור אותם ל-`rules/community/`.

### דרך שורת הפקודה (CLI):
```powershell
python update_rules.py
```

---

## אפשרות ב': נוהל עדכון לעמדה מנותקת אינטרנט (Air-Gapped / Offline)

1. **במחשב בעל גישה לאינטרנט (תחנת הורדה):**
   - הרץ `python update_rules.py` (או הורד קבצי `.yar` ממקורות אמינים כמו [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) או [Yara-Rules/rules](https://github.com/Yara-Rules/rules)).
   - אמת שהקבצים תקינים (הסקריפט `update_rules.py` מוודא שכל קובץ מתקמפל ללא שגיאה).
2. **העברה לעמדה המנותקת:**
   - העתק את תיקיית `rules/community/` (או קבצי `.yar` בודדים) דרך מדיה מאושרת / מנגנון העברה ארגוני.
3. **התקנה בעמדה המנותקת:**
   - הדבק את קבצי ה-`.yar` לתוך תיקיית `rules/` או `rules/community/` שנמצאת **ליד קובץ ה-`OpenScan-GlassBox.exe`** (או העלה דרך כפתור הוספת החוקים ב-Web UI).
   - **אין צורך לבנות מחדש את ה-EXE או להפעיל מחדש את השרת** — המערכת מזהה שינויים בתיקיית `rules/` ומקמפלת מחדש אוטומטית בסריקה הבאה!

---

## ניהול רשימות Allowlist / Blocklist (SHA256)
- פתח את לשונית **רשימות Hashes (Allowlist / Blocklist)** ב-Web UI.
- **Blocklist**: כל קובץ שה-SHA256 שלו מופיע כאן יוכרז מיד כ-`CRITICAL / MALICIOUS` עם התיאור שהזנת.
- **Allowlist**: כל קובץ פנימי מאושר שה-SHA256 שלו מופיע כאן יקבל ציון `0` (`CLEAN`) ועדיין תוכל לראות בשקיפות מלאה את כל הממצאים הטכניים שלו.
- כל הרשימות נשמרות מקומית ב-SQLite (`scans.db`) ליד ה-EXE.
