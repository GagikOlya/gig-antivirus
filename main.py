"""
USB AV v3.0
- Одиночный экземпляр (IPC через TCP-сокет)
- Автозапуск clamd при старте
- Умное сканирование: VT (если интернет + файл <5MB) -> ClamAV fallback
- Popup окно хода проверки, автозакрытие если чисто
- ПКМ не открывает дублирующий экземпляр
"""
import zipfile
import random
import string
import sys, os, subprocess, time, threading, hashlib, stat, socket, json
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
import winreg, ctypes
from pathlib import Path
from datetime import datetime, timedelta

try:
    import pyclamd
    HAS_PYCLAMD = True
except ImportError:
    HAS_PYCLAMD = False

try:
    import pyzipper
    HAS_PYZIPPER = True
except ImportError:
    HAS_PYZIPPER = False

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QProgressBar, QTreeWidget, QTreeWidgetItem,
    QSystemTrayIcon, QMenu, QDialog, QTextEdit, QFrame, QStackedWidget,
    QMessageBox, QFileDialog, QCheckBox, QLineEdit, QInputDialog
)
import webbrowser
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer, QObject
from PyQt6.QtGui import QIcon, QColor, QPalette, QPixmap, QPainter, QPen, QBrush, QFont

# ── Пути и настройки ──────────────────────────────────────────────────────────
# 1. Сначала определяем BASE_DIR (самое важное!)
if getattr(sys, 'frozen', False):
    BASE_DIR = Path(sys.executable).parent
else:
    BASE_DIR = Path(__file__).resolve().parent

APP_NAME     = "USB AV"
APP_VERSION  = "3.0.0"
APP_DIR      = Path.home() / ".usbav"
LOG_FILE     = APP_DIR / "scan.log"
UPDATE_FILE  = APP_DIR / "last_update.txt"
VT_KEY_FILE  = APP_DIR / "vt_key.txt"
WHITELIST_FILE   = APP_DIR / "whitelist.json"
CLEAN_CACHE_FILE = APP_DIR / "clean_cache.json"
AUTORUN_DISABLED = APP_DIR / "autorun_disabled.flag"
SETUP_DONE_FILE  = APP_DIR / "setup_done.flag"

# 2. Теперь QUARANTINE будет работать, так как BASE_DIR уже создана
QUARANTINE   = BASE_DIR / "Quarantine"

SCAN_WORKERS     = 4
VT_MAX_SIZE      = 5 * 1024 * 1024   # 5 MB - порог для VT проверки
LOG_MAX_SIZE     = 5 * 1024 * 1024   # 5 MB - ротация лога
CLEAN_CACHE_DAYS = 30                # сколько дней кешировать «чистые» хеши

CLAM_DIR     = r"C:\Program Files\ClamAV"
CLAMD_EXE    = os.path.join(CLAM_DIR, "clamd.exe")
CLAMDSCAN    = os.path.join(CLAM_DIR, "clamdscan.exe")
CLAMSCAN     = os.path.join(CLAM_DIR, "clamscan.exe")
FRESHCLAM    = os.path.join(CLAM_DIR, "freshclam.exe")
CLAMD_CONF   = os.path.join(CLAM_DIR, "clamd.conf")

VT_API_KEY   = ""  # встроенный ключ удалён; пользователь вводит свой через wizard первого запуска (VT_KEY_FILE)
VT_URL_RPT   = "https://www.virustotal.com/api/v3/files/{}"
VT_URL_SCAN  = "https://www.virustotal.com/api/v3/files"

# 3. Создаем необходимые папки один раз
for d in (APP_DIR, QUARANTINE):
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"Ошибка создания папки {d}: {e}")

# ── Настройка контекстного меню (Универсальная) ────────────────────────────────
def get_app_command():
    """Определяет правильную команду запуска для реестра"""
    if getattr(sys, 'frozen', False):
        return f'"{sys.executable}"'
    return f'"{sys.executable}" "{Path(__file__).resolve()}"'

# Сама команда: путь_к_программе + "путь_к_файлу" (в кавычках для пробелов в путях)
CTX_CMD = lambda arg: f'{get_app_command()} "{arg}"'

# ── Цвета / стиль ─────────────────────────────────────────────────────────────
C = {"bg":"#0a0c10","bg2":"#0f1218","bg3":"#141820","surface":"#1a2030","border":"#1e2840",
     "accent":"#00d4ff","ok":"#00e676","warn":"#ffab00","danger":"#ff1744",
     "text":"#e8f0fe","dim":"#8090a8","muted":"#4a5568"}
BG=C["bg"]; BG2=C["bg2"]; BG3=C["bg3"]; SUR=C["surface"]; BOR=C["border"]
ACC=C["accent"]; OK=C["ok"]; WRN=C["warn"]; DNG=C["danger"]
TXT=C["text"]; DIM=C["dim"]; MUT=C["muted"]

STYLE = (
    "QWidget{background:"+BG+";color:"+TXT+";font-family:'Consolas','Courier New',monospace;}"
    "QScrollBar:vertical{background:"+BG2+";width:6px;border-radius:3px;}"
    "QScrollBar::handle:vertical{background:"+BOR+";border-radius:3px;min-height:30px;}"
    "QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}"
    "QTreeWidget{background:"+BG2+";border:1px solid "+BOR+";border-radius:8px;outline:none;font-size:12px;}"
    "QTreeWidget::item{padding:5px 8px;border-bottom:1px solid "+BG3+";}"
    "QTreeWidget::item:selected{background:"+SUR+";color:"+ACC+";}"
    "QTreeWidget QHeaderView::section{background:"+BG3+";color:"+DIM+";padding:8px;border:none;border-bottom:1px solid "+BOR+";font-size:11px;}"
    "QProgressBar{background:"+BG3+";border:none;border-radius:4px;height:6px;font-size:0px;}"
    "QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0099cc,stop:1 "+ACC+");border-radius:4px;}"
    "QTextEdit{background:"+BG2+";border:1px solid "+BOR+";border-radius:8px;color:"+DIM+";font-size:11px;padding:8px;}"
    "QLineEdit{background:"+BG2+";border:1px solid "+BOR+";border-radius:6px;color:"+TXT+";font-size:12px;padding:6px 10px;}"
    "QLineEdit:focus{border:1px solid "+ACC+";}"
    "QCheckBox{color:"+DIM+";font-size:12px;spacing:8px;}"
    "QCheckBox::indicator{width:16px;height:16px;border:1px solid "+BOR+";border-radius:3px;background:"+BG2+";}"
    "QCheckBox::indicator:checked{background:"+ACC+";border:1px solid "+ACC+";}"
    "QMenu{background:"+SUR+";border:1px solid "+BOR+";border-radius:8px;padding:4px;}"
    "QMenu::item{padding:8px 20px;border-radius:4px;font-size:12px;}"
    "QMenu::item:selected{background:"+BG3+";color:"+ACC+";}"
    "QMenu::separator{height:1px;background:"+BOR+";margin:4px 8px;}"
)

def glow_btn(text, c=None, small=False):
    c = c or ACC; btn = QPushButton(text); btn.setMinimumHeight(34 if small else 44)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    p = "5px 14px" if small else "10px 24px"; fs = "12px" if small else "13px"
    btn.setStyleSheet(
        "QPushButton{background:transparent;color:"+c+";border:1px solid "+c+"40;"
        "border-radius:6px;padding:"+p+";font-size:"+fs+";font-weight:bold;letter-spacing:1px;}"
        "QPushButton:hover{background:"+c+"15;border:1px solid "+c+"80;}"
        "QPushButton:pressed{background:"+c+"25;}"
        "QPushButton:disabled{color:"+MUT+";border-color:"+MUT+"40;}"
    )
    return btn

def make_badge(text, color):
    lbl = QLabel(text)
    lbl.setStyleSheet(
        "QLabel{background:"+color+"20;color:"+color+";border:1px solid "+color+"40;"
        "border-radius:12px;padding:3px 12px;font-size:11px;font-weight:bold;letter-spacing:1px;}"
    )
    return lbl

def make_icon(color_hex):
    px = QPixmap(32, 32); px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QBrush(QColor(color_hex))); p.setPen(Qt.PenStyle.NoPen)
    p.drawEllipse(2, 2, 28, 28); p.setPen(QPen(QColor("#0a0c10"), 2))
    p.setFont(QFont("Arial", 13, QFont.Weight.Bold))
    p.drawText(px.rect(), Qt.AlignmentFlag.AlignCenter, "U"); p.end()
    return QIcon(px)

# ── Whitelist + кеш чистых хешей ─────────────────────────────────────────────
def load_whitelist():
    try:
        if WHITELIST_FILE.exists():
            return set(json.loads(WHITELIST_FILE.read_text(encoding='utf-8')))
    except: pass
    return set()

def add_to_whitelist(sha256):
    if not sha256: return
    wl = load_whitelist(); wl.add(sha256)
    try: WHITELIST_FILE.write_text(json.dumps(sorted(wl)), encoding='utf-8')
    except: pass

def load_clean_cache():
    try:
        if CLEAN_CACHE_FILE.exists():
            data = json.loads(CLEAN_CACHE_FILE.read_text(encoding='utf-8'))
            cutoff = (datetime.now() - timedelta(days=CLEAN_CACHE_DAYS)).isoformat()
            return {k: v for k, v in data.items() if v >= cutoff}
    except: pass
    return {}

def save_clean_cache(cache):
    try:
        CLEAN_CACHE_FILE.write_text(json.dumps(cache), encoding='utf-8')
    except: pass

# ── Сетевые утилиты ───────────────────────────────────────────────────────────
def has_internet(timeout=3):
    """Быстрая проверка интернета - DNS lookup"""
    try:
        socket.setdefaulttimeout(timeout)
        socket.getaddrinfo("www.virustotal.com", 443)
        return True
    except: return False

def vt_key():
    if VT_KEY_FILE.exists():
        k = VT_KEY_FILE.read_text().strip()
        if k: return k
    return VT_API_KEY

def vt_sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
        return h.hexdigest()
    except: return None

def vt_check_hash(sha256):
    """Проверка по хешу - мгновенно, не тратит лимит загрузки"""
    if not HAS_REQUESTS: raise RuntimeError("pip install requests")
    headers = {"x-apikey": vt_key()}
    r = requests.get(VT_URL_RPT.format(sha256), headers=headers, timeout=15)
    if r.status_code == 404: return None  # not found
    r.raise_for_status()
    d = r.json().get("data", {}).get("attributes", {})
    stats = d.get("last_analysis_stats", {})
    mal = stats.get("malicious", 0); sus = stats.get("suspicious", 0)
    total = sum(stats.values())
    engines = [n for n,v in d.get("last_analysis_results",{}).items()
               if v.get("category") in ("malicious","suspicious")][:5]
    if mal > 0:  return {"status":"malicious",  "pos":mal,  "total":total, "engines":engines}
    if sus > 0:  return {"status":"suspicious", "pos":sus,  "total":total, "engines":engines}
    return {"status":"clean", "pos":0, "total":total, "engines":[]}

def vt_upload_scan(path):
    """Загрузка файла и ожидание результата"""
    if not HAS_REQUESTS: raise RuntimeError("pip install requests")
    headers = {"x-apikey": vt_key()}
    with open(path, "rb") as f:
        r = requests.post(VT_URL_SCAN, headers=headers, files={"file": f}, timeout=60)
    r.raise_for_status()
    aid = r.json().get("data", {}).get("id", "")
    url = "https://www.virustotal.com/api/v3/analyses/" + aid
    for _ in range(25):
        time.sleep(6)
        r2 = requests.get(url, headers=headers, timeout=15); r2.raise_for_status()
        d = r2.json().get("data", {}).get("attributes", {})
        if d.get("status") == "completed":
            stats = d.get("stats", {})
            mal = stats.get("malicious",0); sus = stats.get("suspicious",0)
            total = sum(stats.values())
            if mal > 0: return {"status":"malicious","pos":mal,"total":total,"engines":[]}
            if sus > 0: return {"status":"suspicious","pos":sus,"total":total,"engines":[]}
            return {"status":"clean","pos":0,"total":total,"engines":[]}
    return {"status":"timeout","pos":0,"total":0,"engines":[]}

# ── БЛОК 1: ClamAV Helpers ──────────────────────────────────────────────────

_scanner_cache = None
SCAN_STREAM_TIMEOUT = 30

# --- БЛОК 1: Функции подключения к ClamAV ---

def get_scanner():
    """Возвращает объект сканера, если clamd запущен, иначе None"""
    if not HAS_PYCLAMD:
        return None
    try:
        cd = pyclamd.ClamdNetworkSocket('127.0.0.1', 3310)
        if cd.ping():
            return cd
    except:
        pass
    return None

def clamd_running():
    """Синоним для совместимости с разными частями кода"""
    return get_scanner()

def start_clamd_daemon():
    if not os.path.exists(CLAMD_EXE):
        return False
    try:
        if not os.path.exists(CLAMD_CONF):
            return False
        proc = subprocess.Popen(
            [CLAMD_EXE, "--config-file=" + CLAMD_CONF],
            creationflags=0x08000000,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=os.path.dirname(CLAMD_EXE)
        )
        time.sleep(1)
        if proc.poll() is not None:
            return False
        return True
    except:
        return False

def get_scanner_with_restart():
    global _scanner_cache
    scanner = get_scanner()
    if scanner:
        return scanner
    _scanner_cache = None
    if start_clamd_daemon():
        start_time = time.time()
        for i in range(1, 31):
            scanner = clamd_running()
            if scanner:
                _scanner_cache = scanner
                return _scanner_cache
            time.sleep(1)
    for exe in [CLAMDSCAN, CLAMSCAN]:
        if os.path.exists(exe):
            _scanner_cache = exe
            return _scanner_cache
    return None

def invalidate_scanner_cache():
    global _scanner_cache
    _scanner_cache = None

def clam_db_info():
    for d in [CLAM_DIR, os.path.join(CLAM_DIR,"database"), r"C:\ProgramData\ClamAV"]:
        for fname in ("daily.cvd","daily.cld","main.cvd","main.cld"):
            fp = os.path.join(d, fname)
            if os.path.exists(fp):
                try: return datetime.fromtimestamp(os.path.getmtime(fp)).strftime("%d.%m.%Y %H:%M")
                except: pass
    return "не найдено"

def parse_clam_line(line):
    """Парсит строку clamscan/clamdscan. Возвращает (path, threat) или None."""
    if "FOUND" not in line: return None
    idx = line.rfind(": ")
    if idx < 0: return None
    threat = line[idx+2:].replace(" FOUND","").strip()
    fpath  = line[:idx].strip()
    return fpath, threat

# ── Registry ──────────────────────────────────────────────────────────────────
def disable_autorun():
    kp = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    for h in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            k = winreg.OpenKey(h, kp, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
            winreg.SetValueEx(k, "NoDriveTypeAutoRun", 0, winreg.REG_DWORD, 0xFF)
            winreg.CloseKey(k); return True
        except: continue
    return False

def install_autostart():
    cmd = get_app_command()
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, cmd)
        winreg.CloseKey(k); return True
    except: return False

def remove_autostart():
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(k, APP_NAME); winreg.CloseKey(k)
    except: pass

def autostart_enabled():
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_READ)
        winreg.QueryValueEx(k, APP_NAME); winreg.CloseKey(k); return True
    except: return False

def install_context_menu():
    """Регистрирует программу в реестре Windows для работы через ПКМ"""
    mt = "Сканировать в " + APP_NAME
    
    # Подготавливаем цели для реестра
    # %1 — для файлов и папок, %V — для фона директории
    targets = [
        (r"*\shell\USBAV",                    mt, CTX_CMD('"%1"')),
        (r"Directory\shell\USBAV",             mt, CTX_CMD('"%1"')),
        (r"Directory\Background\shell\USBAV",  mt, CTX_CMD('"%V"')),
    ]
    
    # Путь к иконке (берем из самого EXE)
    icon_path = sys.executable if getattr(sys, "frozen", False) else sys.executable
    
    all_ok = True
    for path, label, cmd in targets:
        ok = False
        # Пытаемся записать сначала в HKCR (для всех), если нет прав — в HKCU (для текущего)
        for rk in (winreg.HKEY_CLASSES_ROOT, winreg.HKEY_CURRENT_USER):
            actual = path if rk == winreg.HKEY_CLASSES_ROOT else "Software\\Classes\\" + path
            try:
                # Создаем основной раздел пункта меню
                with winreg.CreateKey(rk, actual) as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, label)
                    winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_path)
                
                # Создаем раздел команды запуска
                with winreg.CreateKey(rk, actual + r"\command") as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)
                ok = True
                break
            except Exception as e:
                continue
        if not ok:
            all_ok = False
            
    if all_ok:
        print("[+] Контекстное меню успешно привязано к текущему EXE")
    return all_ok

def remove_context_menu():
    for path in [r"*\shell\USBAV",r"Directory\shell\USBAV",r"Directory\Background\shell\USBAV"]:
        for rk in (winreg.HKEY_CLASSES_ROOT, winreg.HKEY_CURRENT_USER):
            actual = path if rk==winreg.HKEY_CLASSES_ROOT else "Software\\Classes\\"+path
            for sub in (actual+r"\command", actual):
                try: winreg.DeleteKey(rk, sub)
                except: pass

def get_removable_drives():
    drives = set()
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            if bitmask & 1:
                d = letter + ":\\"
                if ctypes.windll.kernel32.GetDriveTypeW(d) == 2: drives.add(d)
            bitmask >>= 1
    except: pass
    return drives

def get_drive_label(drive):
    buf = ctypes.create_unicode_buffer(256)
    try:
        ctypes.windll.kernel32.GetVolumeInformationW(drive, buf, 256, None, None, None, None, 0)
        return buf.value or drive.rstrip("\\")
    except: return drive.rstrip("\\")

# ── USB Monitor ───────────────────────────────────────────────────────────────
class USBMonitor(QThread):
    connected    = pyqtSignal(str, str)
    disconnected = pyqtSignal(str)
    def __init__(self):
        super().__init__(); self._stop=False; self._known={}
    def stop(self): self._stop = True
    def run(self):
        self._known = {d: get_drive_label(d) for d in get_removable_drives()}
        while not self._stop:
            time.sleep(2)
            cur_set = get_removable_drives()
            cur = {d: get_drive_label(d) for d in cur_set}
            for d in cur_set - set(self._known): self.connected.emit(d, cur[d])
            for d in set(self._known) - cur_set: self.disconnected.emit(d)
            self._known = cur

# ── Умный сканер (VT + ClamAV) ────────────────────────────────────────────────
class SmartScanWorker(QThread):
    status    = pyqtSignal(str)
    progress  = pyqtSignal(int, int)
    file_done = pyqtSignal(str, str, dict)
    threat    = pyqtSignal(str, str, str, dict)
    finished  = pyqtSignal(dict)
    ask_vt    = pyqtSignal(int)   # сигнал: спросить про VT, передаём кол-во файлов

    def __init__(self, path, force_vt=False, skip_vt=False, force=False):
        super().__init__()
        self.path        = path
        self.force_vt    = force_vt
        self.skip_vt     = skip_vt
        self.force       = force       # True = игнорировать кеш чистых, всегда сканировать заново
        self._abort      = False
        self._abort_event = threading.Event()
        self._internet   = None
        self._vt_answer  = None        # None = ещё не ответили, True/False = ответ
        self._vt_event   = threading.Event()
        self._sha_cache  = {}
        self._whitelist  = load_whitelist()
        self._clean_cache = {} if force else load_clean_cache()
        self._threats_set = set()

    def stop(self):
        self._abort = True
        self._abort_event.set()
        self._vt_event.set()       # разблокировать ожидание ответа на VT

    def set_vt_answer(self, yes: bool):
        """Вызывается из главного потока когда пользователь ответил на вопрос про VT."""
        self._vt_answer = yes
        self._vt_event.set()

    def _inet(self):
        if self._internet is None:
            self._internet = has_internet()
        return self._internet

    def _collect(self):
        """Собирает файлы и убирает дубликаты по SHA256."""
        raw = []
        if os.path.isfile(self.path):
            raw = [self.path]
        else:
            try:
                for root, _, fs in os.walk(self.path):
                    for f in fs:
                        raw.append(os.path.join(root, f))
            except: pass

        seen = {}
        unique = []
        for fp in raw:
            try:
                sz = os.path.getsize(fp)
                quick_key = (sz, os.path.basename(fp))
                if quick_key not in seen:
                    seen[quick_key] = fp
                    unique.append(fp)
                else:
                    sha = vt_sha256(fp)
                    if sha is None:
                        unique.append(fp)
                        continue
                    existing_sha = vt_sha256(seen[quick_key])
                    if sha != existing_sha:
                        unique.append(fp)
            except:
                unique.append(fp)

        skipped = len(raw) - len(unique)
        if skipped > 0:
            self.status.emit(f"Пропущено дублей: {skipped} файлов")
        return unique

    def _scan_clam_all(self, files, scanner):
        """Сканирует все файлы. Прогресс эмитится по ходу скана."""
        total = len(files)
        results = {fp: None for fp in files}

        if not scanner or total == 0:
            return results

        try:
            if not isinstance(scanner, str):
                # pyclamd: scan_stream по одному файлу — прогресс per-file
                for idx, fp in enumerate(files):
                    if self._abort_event.is_set(): break
                    try:
                        with open(fp, 'rb') as f:
                            data = f.read()
                        result_box = [None]
                        error_box  = [None]

                        def do_scan(d=data):
                            try:
                                result_box[0] = scanner.scan_stream(d)
                            except Exception as e:
                                error_box[0] = e

                        t = threading.Thread(target=do_scan, daemon=True)
                        t.start()
                        t.join(timeout=SCAN_STREAM_TIMEOUT)

                        if t.is_alive():
                            continue
                        if error_box[0]:
                            raise error_box[0]
                        res = result_box[0]
                        if res:
                            rd = res.get('stream')
                            if rd and rd[0] == 'FOUND':
                                results[fp] = rd[1]
                    except Exception:
                        pass
                    self.progress.emit(idx + 1, total)
                    if (idx + 1) % 5 == 0 or idx + 1 == total:
                        self.status.emit(f"ClamAV: {idx+1}/{total}")
            else:
                # CLI: батчи по 50 — ради плавного прогресса
                batch_size = 50
                done = 0
                for i in range(0, total, batch_size):
                    if self._abort_event.is_set(): break
                    batch = files[i:i+batch_size]
                    try:
                        cmd = [scanner, "--no-summary", "--infected"] + batch
                        proc = subprocess.Popen(
                            cmd,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            creationflags=subprocess.CREATE_NO_WINDOW
                        )
                        try:
                            out, _ = proc.communicate(
                                timeout=SCAN_STREAM_TIMEOUT * len(batch))
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            done += len(batch)
                            self.progress.emit(done, total)
                            continue
                        for line in out.splitlines():
                            parsed = parse_clam_line(line.strip())
                            if parsed:
                                fpath, threat = parsed
                                if fpath in results:
                                    results[fpath] = threat
                    except Exception:
                        pass
                    done += len(batch)
                    self.progress.emit(done, total)
                    self.status.emit(f"ClamAV: {done}/{total}")
        except Exception:
            pass

        return results

    def run(self):
        stats = {"scanned": 0, "threats": 0, "vt": 0, "clam": 0,
                 "cached": 0, "whitelisted": 0, "start": datetime.now()}
        files = self._collect()
        total = len(files)
        self.status.emit("Начато: " + str(total) + " файлов")

        if total == 0:
            stats["end"] = datetime.now()
            self.finished.emit(stats)
            return

        # ── Фаза 0: хеши + whitelist + кеш чистых ─────────────────────────
        self.status.emit(f"Хеширование {total} файлов...")
        to_scan = []
        for idx, fp in enumerate(files):
            if self._abort_event.is_set(): break
            sha = vt_sha256(fp)
            if sha:
                self._sha_cache[fp] = sha
                if sha in self._whitelist:
                    stats["scanned"] += 1
                    stats["whitelisted"] += 1
                    self.file_done.emit(fp, "Whitelist", {"status": "clean"})
                    continue
                if sha in self._clean_cache:
                    stats["scanned"] += 1
                    stats["cached"] += 1
                    self.file_done.emit(fp, "Cache", {"status": "clean"})
                    continue
            to_scan.append(fp)

        if self._abort_event.is_set() or not to_scan:
            stats["end"] = datetime.now()
            self.finished.emit(stats)
            return

        # ── Фаза 1: ClamAV ────────────────────────────────────────────────
        self.status.emit("Инициализация ClamAV...")
        scanner = get_scanner_with_restart()
        if not scanner:
            self.status.emit("ОШИБКА: ClamAV не найден!")
            stats["end"] = datetime.now()
            self.finished.emit(stats)
            return

        self.status.emit(f"ClamAV: сканирование {len(to_scan)} файлов...")
        clam_results = self._scan_clam_all(to_scan, scanner)

        threats_found = 0
        clean_for_vt  = []

        for fp in to_scan:
            if self._abort_event.is_set(): break
            th = clam_results.get(fp)
            stats["scanned"] += 1
            stats["clam"]    += 1
            if th:
                stats["threats"] += 1
                threats_found    += 1
                self._threats_set.add(fp)
                self.threat.emit(fp, th, "ClamAV", {})
                self.file_done.emit(fp, "ClamAV", {"status": "malicious", "name": th})
            else:
                try:
                    sz = os.path.getsize(fp)
                except:
                    sz = 0
                if sz <= VT_MAX_SIZE:
                    clean_for_vt.append(fp)
                self.file_done.emit(fp, "ClamAV", {"status": "clean"})

        if self._abort_event.is_set():
            stats["end"] = datetime.now()
            self.finished.emit(stats)
            return

        # ── Фаза 2: VirusTotal (опционально) ──────────────────────────────
        use_vt = (
            not self.skip_vt
            and threats_found == 0
            and clean_for_vt
            and self._inet()
            and HAS_REQUESTS
        )

        if use_vt:
            self._vt_event.clear()
            self.ask_vt.emit(len(clean_for_vt))
            self._vt_event.wait(timeout=60)

            if self._vt_answer and not self._abort_event.is_set():
                vt_total = len(clean_for_vt)
                vt_done  = 0
                self.status.emit(f"VirusTotal: проверка {vt_total} файлов...")

                for fp in clean_for_vt:
                    if self._abort_event.is_set(): break
                    sha = self._sha_cache.get(fp) or vt_sha256(fp)
                    if not sha:
                        vt_done += 1
                        continue
                    try:
                        res = vt_check_hash(sha)
                        stats["vt"] += 1
                        vt_done += 1
                        self.status.emit(f"VT: {vt_done}/{vt_total} - {os.path.basename(fp)}")

                        if res is None:
                            pass
                        elif res["status"] in ("malicious", "suspicious"):
                            stats["threats"] += 1
                            self._threats_set.add(fp)
                            self.threat.emit(
                                fp,
                                "VT:" + str(res["pos"]) + "/" + str(res["total"]),
                                "VirusTotal",
                                res
                            )
                            self.file_done.emit(fp, "VT", res)
                        else:
                            self.file_done.emit(fp, "VT", res)

                        # abort-aware пауза вместо time.sleep(15)
                        if self._abort_event.wait(15):
                            break
                    except Exception:
                        vt_done += 1
                        continue

        # ── Сохраняем кеш чистых хешей ────────────────────────────────────
        try:
            updated = dict(self._clean_cache)
            today   = datetime.now().isoformat()
            for fp in to_scan:
                if fp in self._threats_set: continue
                sha = self._sha_cache.get(fp)
                if sha: updated[sha] = today
            save_clean_cache(updated)
        except: pass

        stats["end"] = datetime.now()
        self.finished.emit(stats)


# ── Сканер для нескольких путей сразу ─────────────────────────────────────────
class SmartScanWorkerMulti(SmartScanWorker):
    """Multi-path scanner - accepts list of paths instead of one."""

    def __init__(self, paths, skip_vt=False, force=False):
        super().__init__(paths[0] if paths else "", skip_vt=skip_vt, force=force)
        self._paths = paths

    def _collect(self):
        raw = []
        for path in self._paths:
            if os.path.isfile(path):
                raw.append(path)
            elif os.path.isdir(path):
                try:
                    for root, _, fs in os.walk(path):
                        for f in fs:
                            raw.append(os.path.join(root, f))
                except: pass

        seen = {}
        unique = []
        for fp in raw:
            try:
                sz = os.path.getsize(fp)
                quick_key = (sz, os.path.basename(fp))
                if quick_key not in seen:
                    seen[quick_key] = fp
                    unique.append(fp)
                else:
                    sha = vt_sha256(fp)
                    if sha is None:
                        unique.append(fp)
                        continue
                    if sha != vt_sha256(seen[quick_key]):
                        unique.append(fp)
            except:
                unique.append(fp)

        skipped = len(raw) - len(unique)
        if skipped > 0:
            self.status.emit(f"Пропущено дублей: {skipped} файлов")
        return unique


# ── UpdateWorker ──────────────────────────────────────────────────────────────
class UpdateWorker(QThread):
    line = pyqtSignal(str); finished = pyqtSignal(bool, str)
    def run(self):
        if not os.path.exists(FRESHCLAM):
            self.finished.emit(False, "ClamAV не найден"); return
        try:
            proc = subprocess.Popen([FRESHCLAM, "--no-warnings"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
                creationflags=subprocess.CREATE_NO_WINDOW)
            for ln in proc.stdout:
                ln = ln.strip()
                if ln: self.line.emit(ln)
            proc.wait()
            if proc.returncode in (0,1):
                UPDATE_FILE.write_text(datetime.now().isoformat())
                self.finished.emit(True, "Базы обновлены. БД: "+clam_db_info())
            else:
                self.finished.emit(False, "freshclam код "+str(proc.returncode))
        except Exception as e:
            self.finished.emit(False, str(e))

# ── ClamdStartWorker ──────────────────────────────────────────────────────────
class ClamdStartWorker(QThread):
    done = pyqtSignal(bool, str)
    def run(self):
        if clamd_running(): self.done.emit(True, "clamd уже запущен"); return
        if not os.path.exists(CLAMD_EXE): self.done.emit(False, "clamd.exe не найден"); return
        ok = start_clamd_daemon()
        self.done.emit(ok, "clamd запущен" if ok else "clamd не запустился - используется clamscan")

# ── Popup окно хода проверки ──────────────────────────────────────────────────
class ScanPopup(QWidget):
    def __init__(self, title, parent=None):
        super().__init__(parent, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint |
                         Qt.WindowType.WindowStaysOnTopHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self._threats = 0; self._files = 0; self._done = False
        self._build(title); self._position()
        self.setWindowOpacity(0.0)
        self._anim_timer = QTimer(self)
        self._anim_timer.timeout.connect(self._fade_in)
        self._anim_timer.start(16)

    def _fade_in(self):
        opacity = self.windowOpacity()
        if opacity >= 1.0:
            self._anim_timer.stop()
            return
        self.setWindowOpacity(min(1.0, opacity + 0.07))

    def _build(self, title):
        self.setFixedWidth(360)
        outer = QVBoxLayout(self); outer.setContentsMargins(0,0,0,10); outer.setSpacing(0)
        self.card = QFrame()
        self.card.setStyleSheet(
            "QFrame{background:#0e1218;border:1px solid #1e2840;border-radius:14px;}")
        cl = QVBoxLayout(self.card); cl.setSpacing(10); cl.setContentsMargins(16,14,16,14)

        # Header
        hr = QHBoxLayout()
        self.ico = QLabel("⚡")
        self.ico.setStyleSheet("font-size:20px;background:transparent;border:none;")
        self.lbl_title = QLabel(title)
        self.lbl_title.setStyleSheet(
            "font-size:12px;font-weight:bold;color:"+ACC+";background:transparent;border:none;")
        bc = QPushButton("✕"); bc.setFixedSize(22,22)
        bc.setCursor(Qt.CursorShape.PointingHandCursor)
        bc.setStyleSheet(
            "QPushButton{background:transparent;color:"+MUT+";border:none;font-size:11px;}"
            "QPushButton:hover{color:"+TXT+";}")
        bc.clicked.connect(self.close)
        hr.addWidget(self.ico); hr.addWidget(self.lbl_title,1); hr.addWidget(bc)
        cl.addLayout(hr)

        # Engine badge
        self.lbl_engine = QLabel("Инициализация...")
        self.lbl_engine.setStyleSheet(
            "font-size:10px;color:"+MUT+";background:transparent;border:none;")
        cl.addWidget(self.lbl_engine)

        # Текущий файл
        self.lbl_file = QLabel("")
        self.lbl_file.setStyleSheet(
            "font-size:11px;color:"+DIM+";background:transparent;border:none;")
        self.lbl_file.setWordWrap(True)
        cl.addWidget(self.lbl_file)

        # Крупный счётчик: "45 / 200 файлов  22%"
        pr_row = QHBoxLayout(); pr_row.setSpacing(6)

        self.lbl_progress_done = QLabel("0")
        self.lbl_progress_done.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+ACC+";background:transparent;border:none;")
        self.lbl_progress_done.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        self.lbl_progress_sep = QLabel("/ 0 файлов")
        self.lbl_progress_sep.setStyleSheet(
            "font-size:12px;color:"+DIM+";background:transparent;border:none;")
        self.lbl_progress_sep.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.lbl_progress_pct = QLabel("")
        self.lbl_progress_pct.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+MUT+";background:transparent;border:none;")
        self.lbl_progress_pct.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        pr_row.addStretch()
        pr_row.addWidget(self.lbl_progress_done)
        pr_row.addWidget(self.lbl_progress_sep)
        pr_row.addSpacing(8)
        pr_row.addWidget(self.lbl_progress_pct)
        pr_row.addStretch()
        cl.addLayout(pr_row)

        # Прогресс бар - без цифр справа
        self.pb = QProgressBar()
        self.pb.setFixedHeight(6)
        self.pb.setMaximum(0)
        self.pb.setTextVisible(False)
        cl.addWidget(self.pb)

        # Статус внизу
        self.lbl_stats = QLabel("Подготовка...")
        self.lbl_stats.setStyleSheet(
            "font-size:10px;color:"+MUT+";background:transparent;border:none;")
        cl.addWidget(self.lbl_stats)

        outer.addWidget(self.card); self.adjustSize()

    def _position(self):
        sc = QApplication.primaryScreen().availableGeometry()
        self.move(sc.right()-self.width()-14, sc.bottom()-self.height()-14)

    def set_engine(self, engine):
        color = WRN if "VT" in engine or "VirusTotal" in engine else ACC
        self.lbl_engine.setText("Движок: " + engine)
        self.lbl_engine.setStyleSheet(
            "font-size:10px;color:"+color+";background:transparent;border:none;")

    def update_status(self, msg):
        short = os.path.basename(msg) if os.sep in msg else msg
        display = short[:50]+"…" if len(short)>50 else short
        self.lbl_file.setText(display)
        self.lbl_file.setToolTip(msg)
        self.lbl_stats.setText(msg[:60] if len(msg)>20 else msg)
        self.adjustSize(); self._position()

    def set_progress(self, done, total):
        self.lbl_progress_done.setText(str(done))
        if total > 0:
            self.lbl_progress_sep.setText(f"/ {total} файлов")
            pct = int(done * 100 / total)
            self.lbl_progress_pct.setText(f"{pct}%")
            self.pb.setMaximum(total)
            self.pb.setValue(done)
        else:
            self.lbl_progress_sep.setText("файлов")
            self.lbl_progress_pct.setText("")
        self._files = done
        self.adjustSize(); self._position()

    def mark_threat(self, fname, threat):
        self._threats += 1
        self.ico.setText("⚠")
        self.lbl_title.setStyleSheet(
            "font-size:12px;font-weight:bold;color:"+DNG+";background:transparent;border:none;")
        self.card.setStyleSheet(
            "QFrame{background:#0e1218;border:1px solid "+DNG+"40;border-radius:14px;}")
        self.lbl_progress_done.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+DNG+";background:transparent;border:none;")
        self.lbl_progress_pct.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+DNG+";background:transparent;border:none;")
        self.lbl_file.setText("УГРОЗА: " + fname)
        self.lbl_file.setStyleSheet(
            "font-size:11px;color:"+DNG+";background:transparent;border:none;")
        self.adjustSize(); self._position()

    def finish(self, stats):
        self._done = True
        th = stats.get("threats",0); sc = stats.get("scanned",0)
        vt_cnt = stats.get("vt",0); clam_cnt = stats.get("clam",0)
        dur = int((stats.get("end",datetime.now())-stats.get("start",datetime.now())).total_seconds())
        engines = []
        if vt_cnt > 0: engines.append("VT:"+str(vt_cnt))
        if clam_cnt > 0: engines.append("ClamAV:"+str(clam_cnt))
        self.pb.setMaximum(100); self.pb.setValue(100)
        self.lbl_progress_done.setText(str(sc))
        self.lbl_progress_sep.setText("файлов")
        self.lbl_progress_pct.setText("100%")

        if th == 0:
            self.ico.setText("✓")
            color = OK
            self.lbl_title.setStyleSheet(
                "font-size:12px;font-weight:bold;color:"+OK+";background:transparent;border:none;")
            self.lbl_engine.setText("Чисто - " + (", ".join(engines) if engines else "demo"))
            self.lbl_engine.setStyleSheet(
                "font-size:10px;color:"+OK+";background:transparent;border:none;")
            self.lbl_file.setText("Время: "+str(dur)+"с")
            self.lbl_file.setStyleSheet(
                "font-size:11px;color:"+OK+";background:transparent;border:none;")
            self.lbl_stats.setText("")
            self.card.setStyleSheet(
                "QFrame{background:#0e1218;border:1px solid "+OK+"30;border-radius:14px;}")
        else:
            color = DNG
            self.lbl_engine.setText(", ".join(engines)+" | "+str(dur)+"с")
            self.lbl_stats.setText("Откройте USB AV -> Угрозы")

        self.lbl_progress_done.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+color+";background:transparent;border:none;")
        self.lbl_progress_pct.setStyleSheet(
            "font-size:28px;font-weight:bold;color:"+color+";background:transparent;border:none;")
        self.adjustSize(); self._position()
        QTimer.singleShot(3000, self.close)

# ── Диалог угрозы ─────────────────────────────────────────────────────────────
class ThreatDialog(QDialog):
    def __init__(self, filepath, threat_name, engine="ClamAV", vt=None, parent=None):
        super().__init__(parent)
        self.filepath = filepath; self.threat_name = threat_name; self.action = None
        self.setWindowTitle("Угроза обнаружена"); self.setFixedSize(560, 370)
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint)
        self.setStyleSheet(STYLE+"QDialog{border:1px solid "+DNG+"40;border-radius:12px;}"); self._build(engine, vt)

    def _build(self, engine, vt):
        lay = QVBoxLayout(self); lay.setSpacing(14); lay.setContentsMargins(28,28,28,28)
        hdr = QHBoxLayout()
        ico = QLabel("⚠"); ico.setStyleSheet("font-size:36px;color:"+DNG+";"); hdr.addWidget(ico)
        tc = QVBoxLayout()
        t1 = QLabel("УГРОЗА ОБНАРУЖЕНА"); t1.setStyleSheet("font-size:15px;font-weight:bold;color:"+DNG+";letter-spacing:2px;")
        t2 = QLabel("Движок: "+engine); t2.setStyleSheet("font-size:11px;color:"+DIM+";")
        tc.addWidget(t1); tc.addWidget(t2); hdr.addLayout(tc); hdr.addStretch(); lay.addLayout(hdr)
        div = QFrame(); div.setFrameShape(QFrame.Shape.HLine); div.setStyleSheet("color:"+DNG+"30;"); lay.addWidget(div)
        card = QFrame(); card.setStyleSheet("QFrame{background:"+DNG+"08;border:1px solid "+DNG+"20;border-radius:8px;}")
        cl = QVBoxLayout(card); cl.setSpacing(8); cl.setContentsMargins(16,12,16,12)
        def row(k, v, vc=None):
            r = QHBoxLayout(); lk=QLabel(k); lk.setStyleSheet("color:"+MUT+";font-size:11px;min-width:100px;")
            lv=QLabel(v); lv.setWordWrap(True); lv.setStyleSheet("color:"+(vc or TXT)+";font-size:12px;")
            r.addWidget(lk); r.addWidget(lv,1); return r
        cl.addLayout(row("УГРОЗА:", self.threat_name, DNG))
        cl.addLayout(row("ФАЙЛ:", os.path.basename(self.filepath)))
        cl.addLayout(row("ПУТЬ:", os.path.dirname(self.filepath), DIM))
        try: cl.addLayout(row("РАЗМЕР:", f"{os.path.getsize(self.filepath):,} байт", DIM))
        except: pass
        if vt:
            pos=vt.get("pos",0); tot=vt.get("total",0); s=vt.get("status","")
            vc = DNG if s in ("malicious","suspicious") else OK
            cl.addLayout(row("VIRUSTOTAL:", f"{pos}/{tot} - {s}", vc))
            engs = ", ".join(vt.get("engines",[])[:3])
            if engs: cl.addLayout(row("ДВИЖКИ:", engs, DIM))
        lay.addWidget(card); lay.addStretch()
        br = QHBoxLayout(); br.setSpacing(12)
        bi = glow_btn("ИГНОРИРОВАТЬ", MUT)
        bw = glow_btn("В WHITELIST", OK)
        bd = glow_btn("УДАЛИТЬ ФАЙЛ", DNG)
        bi.clicked.connect(self._ignore)
        bw.clicked.connect(self._whitelist)
        bd.clicked.connect(self._delete)
        br.addWidget(bi); br.addWidget(bw); br.addWidget(bd); lay.addLayout(br)

    def _ignore(self): self.action="ignore"; self.accept()
    def _whitelist(self): self.action="whitelist"; self.accept()
    def _delete(self): self.action="delete"; self.accept()

# ── Главное окно ───────────────────────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.scan_worker = self.update_worker = None
        self.usb_mon = USBMonitor(); self._popups = {}
        self._threat_count = 0
        self._scan_total = 0
        self._scan_queue = []   # очередь путей для сканирования

        self.setWindowTitle(APP_NAME+" "+APP_VERSION)
        self.setMinimumSize(960,660); self.resize(1060,720); self.setStyleSheet(STYLE)
        self._build_ui(); self._build_tray()

        self._start_usb_mon()
        self._start_clamd()
        self._check_env()
        self._schedule_daily_update()
        # autorun отключается только по команде из настроек (см. AUTORUN_DISABLED флаг)
        if AUTORUN_DISABLED.exists():
            disable_autorun()

        self._clamd_timer = QTimer(self)
        self._clamd_timer.timeout.connect(self._refresh_info)
        self._clamd_timer.start(30_000)

    def force_delete(self, file_path):
        """Упаковывает файл в AES-зашифрованный ZIP в папку Quarantine и удаляет оригинал."""
        log = getattr(self, "_log", lambda m: print(m))
        if not HAS_PYZIPPER:
            log("Карантин недоступен: pip install pyzipper")
            return False
        try:
            p = Path(file_path).resolve()
            if not p.exists():
                log(f"Файл не найден: {file_path}")
                return False

            if not QUARANTINE.exists():
                try:
                    QUARANTINE.mkdir(parents=True, exist_ok=True)
                except Exception as e:
                    log(f"Не могу создать карантин {QUARANTINE}: {e}")
                    return False

            password = ''.join(random.choices(string.ascii_letters + string.digits, k=12))
            archive_name = f"{p.name}_{password}.zip"
            dest = QUARANTINE / archive_name

            try:
                with pyzipper.AESZipFile(
                    str(dest), 'w',
                    compression=pyzipper.ZIP_DEFLATED,
                    encryption=pyzipper.WZ_AES
                ) as zf:
                    zf.setpassword(password.encode())
                    zf.write(str(p), p.name)
            except PermissionError:
                log(f"Нет прав на запись в {QUARANTINE} — запусти от админа")
                return False
            except Exception as e:
                log(f"Ошибка архивации: {e}")
                return False

            if not (dest.exists() and dest.stat().st_size > 0):
                log("Архив пуст или не создан")
                return False

            try:
                os.chmod(str(p), stat.S_IWRITE)
                os.remove(str(p))
            except Exception as e:
                log(f"Не удалось удалить оригинал: {e}")
                # архив есть, но оригинал жив — откатим архив, чтобы не было двух копий
                try: dest.unlink()
                except: pass
                return False

            if hasattr(self, '_refresh_quarantine'):
                self._refresh_quarantine()
            return True

        except Exception as e:
            log(f"force_delete: {e}")
            return False

    # ── Clamd autostart ───────────────────────────────────────────────────────
    def _start_clamd(self):
        try:
            self.clamd_worker = ClamdStartWorker()
            self.clamd_worker.done.connect(self._on_clamd_start)
            self.clamd_worker.start()
        except Exception as e:
            print(f"Ошибка запуска ClamAV воркера: {e}")

    def _on_clamd_start(self, ok, msg):
        self._log("clamd: " + msg)
        QTimer.singleShot(500, self._refresh_info)

    # ── Build UI ──────────────────────────────────────────────────────────────
    def _build_ui(self):
        c = QWidget(); self.setCentralWidget(c)
        root = QHBoxLayout(c); root.setSpacing(0); root.setContentsMargins(0,0,0,0)
        root.addWidget(self._mk_sidebar())
        main = QWidget(); main.setStyleSheet("background:"+BG+";")
        ml = QVBoxLayout(main); ml.setSpacing(0); ml.setContentsMargins(0,0,0,0)
        ml.addWidget(self._mk_header())
        self.stack = QStackedWidget()
        self.stack.addWidget(self._mk_dashboard())
        self.stack.addWidget(self._mk_scan_page())
        self.stack.addWidget(self._mk_threats_page())
        self.stack.addWidget(self._mk_log_page())
        self.stack.addWidget(self._mk_settings_page())
        self.stack.addWidget(self._mk_quarantine_page())
        ml.addWidget(self.stack, 1); root.addWidget(main, 1)

    def _mk_sidebar(self):
        # Перед этой строкой должно быть 8 пробелов!
        sb = QWidget()
        sb.setFixedWidth(225)
        sb.setStyleSheet(f"background:{BG2};border-right:1px solid {BOR};")
        
        lay = QVBoxLayout(sb)
        lay.setSpacing(0)
        lay.setContentsMargins(0, 0, 0, 0)
        
        # Логотип
        logo = QWidget()
        logo.setFixedHeight(80)
        logo.setStyleSheet(f"background:{BG2};border-bottom:1px solid {BOR};")
        ll = QHBoxLayout(logo)
        ll.setContentsMargins(20, 0, 20, 0)
        ic = QLabel("🛡")
        ic.setStyleSheet("font-size:26px;background:transparent;border:none;")
        nm = QLabel(APP_NAME)
        nm.setStyleSheet(f"font-size:18px;font-weight:bold;color:{ACC};letter-spacing:3px;background:transparent;border:none;")
        ll.addWidget(ic)
        ll.addWidget(nm)
        ll.addStretch()
        lay.addWidget(logo)
        lay.addSpacing(12)

        # ВОТ ЭТА ЧАСТЬ ИЗ ПРОШЛОГО ОТВЕТА (проверьте отступы здесь):
        self.nav_btns = {} 
        menu_items = [
            ("◈  Главная", 0, ACC),
            ("◉  Сканирование", 1, ACC),
            ("⚠  Угрозы", 2, DNG),
            ("≡  Журнал", 3, DIM),
            ("🗃  Карантин", 5, WRN),
            ("⚙  Настройки", 4, WRN)
        ]

        for text, idx, color in menu_items:
            btn = self._nav_btn(text, idx, color)
            self.nav_btns[idx] = btn 
            lay.addWidget(btn)
        
        lay.addStretch()
        
        # Статус clamd
        self.lbl_clamd = QLabel("clamd: ...")
        self.lbl_clamd.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_clamd.setStyleSheet(f"color:{MUT};font-size:10px;padding:8px 16px;background:transparent;border:none;")
        lay.addWidget(self.lbl_clamd)
        
        ver = QLabel("v" + APP_VERSION)
        ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ver.setStyleSheet(f"color:{MUT};font-size:10px;padding:0 16px 16px;background:transparent;border:none;")
        lay.addWidget(ver)
        
        return sb

    def _nav_btn(self, text, idx, color):
        btn = QPushButton(text)
        btn.setCheckable(True)
        btn.setAutoExclusive(True) # Это заставит кнопки работать как радио-кнопки (одна активна)
        btn.setFocusPolicy(Qt.FocusPolicy.NoFocus) # Убираем рамку фокуса, мешающую кликам
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setFixedHeight(48)
        
        btn.setStyleSheet(
            f"QPushButton{{background:transparent;color:{DIM};border:none;text-align:left;padding:0 24px;font-size:13px;border-left:3px solid transparent;}}"
            f"QPushButton:hover{{background:{BG3};color:{TXT};}}"
            f"QPushButton:checked{{background:{color}10;color:{color};border-left:3px solid {color};font-weight:bold;}}"
        )
        
        # Фиксируем i=idx, чтобы кнопка знала свой номер
        btn.clicked.connect(lambda checked, i=idx: self._nav(i))
        
        if idx == 0: 
            btn.setChecked(True)
        return btn

    def _nav(self, idx):
        # 1. Переключаем страницу
        self.stack.setCurrentIndex(idx)
        
        # 2. Обновляем визуальное состояние кнопок (на всякий случай)
        for i, btn in self.nav_btns.items():
            btn.setChecked(i == idx)
            
        # 3. Обновляем заголовок в Header
        titles = {
            0: "Главная", 1: "Сканирование", 2: "Угрозы", 
            3: "Журнал событий", 4: "Настройки", 5: "Карантин"
        }
        self.hdr_title.setText(titles.get(idx, "Антивирус"))

    def _mk_header(self):
        hdr = QWidget(); hdr.setFixedHeight(64)
        hdr.setStyleSheet("background:"+BG2+";border-bottom:1px solid "+BOR+";")
        lay = QHBoxLayout(hdr); lay.setContentsMargins(24,0,24,0)
        self.hdr_title = QLabel("Главная")
        self.hdr_title.setStyleSheet("font-size:15px;font-weight:bold;color:"+TXT+";letter-spacing:1px;")
        lay.addWidget(self.hdr_title); lay.addStretch()
        self.status_badge = make_badge("● ЗАЩИТА АКТИВНА", OK); lay.addWidget(self.status_badge)
        return hdr

    def _mk_dashboard(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(20); lay.setContentsMargins(24,24,24,24)
        sr = QHBoxLayout(); sr.setSpacing(16)
        self.stat_scanned = self._stat_card("0","ФАЙЛОВ ПРОВЕРЕНО",ACC)
        self.stat_threats  = self._stat_card("0","УГРОЗ НАЙДЕНО",DNG)
        self.stat_status   = self._stat_card("OK","СТАТУС",OK)
        sr.addWidget(self.stat_scanned); sr.addWidget(self.stat_threats); sr.addWidget(self.stat_status)
        lay.addLayout(sr)

        # Последнее сканирование (пункт H)
        self.lbl_last_scan = QLabel("Последнее сканирование: -")
        self.lbl_last_scan.setStyleSheet("color:"+DIM+";font-size:11px;")
        lay.addWidget(self.lbl_last_scan)

        al = QLabel("БЫСТРЫЕ ДЕЙСТВИЯ"); al.setStyleSheet("color:"+MUT+";font-size:11px;letter-spacing:2px;"); lay.addWidget(al)
        ar = QHBoxLayout(); ar.setSpacing(12)
        b1=glow_btn("⚡  СКАНИРОВАТЬ",ACC); b2=glow_btn("↺  ОБНОВИТЬ БАЗЫ",OK)
        b3=glow_btn("🗃  КАРАНТИН",WRN)
        b1.clicked.connect(self._pick_and_scan); b2.clicked.connect(self._update_db)
        b3.clicked.connect(lambda: self._nav(5))
        ar.addWidget(b1); ar.addWidget(b2); ar.addWidget(b3); ar.addStretch(); lay.addLayout(ar)
        ir = QHBoxLayout(); ir.setSpacing(20)
        self.lbl_db = QLabel("ClamAV: …"); self.lbl_db.setStyleSheet("color:"+DIM+";font-size:11px;")
        self.lbl_inet = QLabel("Интернет: …"); self.lbl_inet.setStyleSheet("color:"+DIM+";font-size:11px;")
        ir.addWidget(self.lbl_db); ir.addWidget(self.lbl_inet); ir.addStretch(); lay.addLayout(ir)
        ll = QLabel("ПОСЛЕДНИЕ СОБЫТИЯ"); ll.setStyleSheet("color:"+MUT+";font-size:11px;letter-spacing:2px;"); lay.addWidget(ll)
        self.dash_log = QTextEdit(); self.dash_log.setReadOnly(True); self.dash_log.setFixedHeight(210)
        self.dash_log.setPlaceholderText("Нет событий..."); lay.addWidget(self.dash_log); lay.addStretch()
        QTimer.singleShot(800, self._refresh_info)
        return pg

    def _refresh_info(self):
        # Только clamd_running() - быстрая проверка без subprocess
        clamd_ok = clamd_running()
        scanner_exists = os.path.exists(CLAMDSCAN) or os.path.exists(CLAMSCAN)
        if clamd_ok:
            self.lbl_db.setText("ClamAV: clamdscan (быстрый) | БД: "+clam_db_info())
            self.lbl_db.setStyleSheet("color:"+OK+";font-size:11px;")
            self.lbl_clamd.setText("clamd ● онлайн")
            self.lbl_clamd.setStyleSheet("color:"+OK+";font-size:10px;padding:8px 16px;background:transparent;border:none;")
        elif scanner_exists:
            self.lbl_db.setText("ClamAV: clamscan | БД: "+clam_db_info())
            self.lbl_db.setStyleSheet("color:"+WRN+";font-size:11px;")
            self.lbl_clamd.setText("clamd ○ не запущен")
            self.lbl_clamd.setStyleSheet("color:"+WRN+";font-size:10px;padding:8px 16px;background:transparent;border:none;")
        else:
            self.lbl_db.setText("ClamAV: не найден - демо")
            self.lbl_db.setStyleSheet("color:"+DNG+";font-size:11px;")
            self.lbl_clamd.setText("clamd ○ нет")
            self.lbl_clamd.setStyleSheet("color:"+DNG+";font-size:10px;padding:8px 16px;background:transparent;border:none;")
        if HAS_REQUESTS:
            inet = has_internet()
            self.lbl_inet.setText("Интернет: " + ("✓ VT доступен" if inet else "✗ нет VT"))
            self.lbl_inet.setStyleSheet("color:"+(OK if inet else WRN)+";font-size:11px;")

    def _stat_card(self, val, label, color):
        card = QFrame(); card.setStyleSheet("QFrame{background:"+BG2+";border:1px solid "+color+"30;border-radius:12px;}")
        cl = QVBoxLayout(card); cl.setSpacing(4); cl.setContentsMargins(20,16,20,16)
        vl = QLabel(val); vl.setStyleSheet("font-size:34px;font-weight:bold;color:"+color+";")
        lb = QLabel(label); lb.setStyleSheet("font-size:10px;color:"+MUT+";letter-spacing:1px;")
        cl.addWidget(vl); cl.addWidget(lb); card._vl = vl; return card

    def _mk_scan_page(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(12); lay.setContentsMargins(24,24,24,24)
        pr = QHBoxLayout(); pr.setSpacing(8)
        self.scan_path = QLineEdit(); self.scan_path.setPlaceholderText("Файл или папка...")
        bf = glow_btn("Файл",ACC,small=True); bd = glow_btn("Папка",ACC,small=True)
        bf.clicked.connect(lambda: self.scan_path.setText(QFileDialog.getOpenFileName(self,"Файл")[0] or self.scan_path.text()))
        bd.clicked.connect(lambda: self.scan_path.setText(QFileDialog.getExistingDirectory(self,"Папка") or self.scan_path.text()))
        pr.addWidget(self.scan_path,1); pr.addWidget(bf); pr.addWidget(bd); lay.addLayout(pr)
        self.scan_out = QTextEdit(); self.scan_out.setReadOnly(True); lay.addWidget(self.scan_out, 1)
        br = QHBoxLayout()
        self.btn_scan_start = glow_btn("▶  НАЧАТЬ",OK); self.btn_scan_start.clicked.connect(self._manual_scan)
        self.btn_scan_stop  = glow_btn("◼  СТОП",DNG,small=True); self.btn_scan_stop.setEnabled(False)
        self.btn_scan_stop.clicked.connect(self._stop_scan)
        br.addWidget(self.btn_scan_start); br.addWidget(self.btn_scan_stop); br.addStretch()
        lay.addLayout(br); return pg

    def _mk_threats_page(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(14); lay.setContentsMargins(24,24,24,24)
        self.threats_tree = QTreeWidget()
        self.threats_tree.setHeaderLabels(["ФАЙЛ","УГРОЗА","ДВИЖОК","ДЕЙСТВИЕ","ВРЕМЯ","ПУТЬ"])
        self.threats_tree.setColumnWidth(0,200); self.threats_tree.setColumnWidth(1,160)
        self.threats_tree.setColumnWidth(2,90); self.threats_tree.setColumnWidth(3,90)
        self.threats_tree.setColumnWidth(4,70); self.threats_tree.setColumnWidth(5,250)
        # Пункт D: двойной клик -> открыть папку в проводнике
        self.threats_tree.itemDoubleClicked.connect(self._open_threat_folder)
        lay.addWidget(self.threats_tree, 1)
        br = QHBoxLayout(); bc = glow_btn("ОЧИСТИТЬ",MUT); bc.clicked.connect(self._clear_threats)
        br.addStretch(); br.addWidget(bc); lay.addLayout(br); return pg

    def _mk_log_page(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(14); lay.setContentsMargins(24,24,24,24)
        self.log_view = QTextEdit(); self.log_view.setReadOnly(True); lay.addWidget(self.log_view, 1)
        br = QHBoxLayout(); bc=glow_btn("ОЧИСТИТЬ",MUT); bc.clicked.connect(self.log_view.clear)
        br.addStretch(); br.addWidget(bc); lay.addLayout(br); return pg

    def _mk_quarantine_page(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(14); lay.setContentsMargins(24,24,24,24)
        lbl = QLabel("КАРАНТИН"); lbl.setStyleSheet("color:"+MUT+";font-size:11px;letter-spacing:2px;")
        lay.addWidget(lbl)
        self.quarantine_tree = QTreeWidget()
        self.quarantine_tree.setHeaderLabels(["ФАЙЛ","ДАТА","РАЗМЕР","ПУТЬ В КАРАНТИНЕ"])
        self.quarantine_tree.setColumnWidth(0,220); self.quarantine_tree.setColumnWidth(1,130)
        self.quarantine_tree.setColumnWidth(2,80); self.quarantine_tree.setColumnWidth(3,300)
        lay.addWidget(self.quarantine_tree, 1)
        br = QHBoxLayout(); br.setSpacing(12)
        b_refresh = glow_btn("↺  ОБНОВИТЬ",ACC,small=True)
        b_restore  = glow_btn("↩  ВОССТАНОВИТЬ",WRN,small=True)
        b_del      = glow_btn("✕  УДАЛИТЬ НАВСЕГДА",DNG,small=True)
        b_refresh.clicked.connect(self._refresh_quarantine)
        b_restore.clicked.connect(self._restore_quarantine)
        b_del.clicked.connect(self._delete_quarantine)
        br.addWidget(b_refresh); br.addWidget(b_restore); br.addWidget(b_del); br.addStretch()
        lay.addLayout(br); return pg

    def _refresh_quarantine(self):
        """Обновляет список карантина, считывая ZIP-архивы из папки."""
        self.quarantine_tree.clear()
        
        # 1. Проверка существования папки
        if not QUARANTINE.exists():
            return

        # 2. Основной блок логики
        try:
            # Получаем список всех .zip файлов
            files = list(QUARANTINE.glob("*.zip"))
            
            for f in files:
                try:
                    stat_info = f.stat()
                    sz = stat_info.st_size
                    # Форматируем размер
                    sz_str = f"{sz/1024:.1f} KB" if sz < 1024*1024 else f"{sz/1024/1024:.1f} MB"
                    # Форматируем дату
                    dt = datetime.fromtimestamp(stat_info.st_mtime).strftime("%d.%m.%Y %H:%M")
                    
                    # Добавляем строку в дерево: [Имя, Дата, Размер, Путь]
                    item = QTreeWidgetItem([f.name, dt, sz_str, str(f.absolute())])
                    item.setForeground(0, QColor("#ff9900"))  # Оранжевый цвет
                    
                    self.quarantine_tree.addTopLevelItem(item)
                except Exception as file_err:
                    print(f"Ошибка файла {f.name}: {file_err}")
                    continue

        except Exception as e:
            # Тот самый except, на котором была ошибка
            print(f"Общая ошибка обновления карантина: {e}")

    def _restore_quarantine(self):
        """Распаковывает AES-ZIP обратно на рабочий стол."""
        item = self.quarantine_tree.currentItem()
        if not item: return

        src = Path(item.text(3))
        if not src.exists(): return

        try:
            name_parts = src.stem.split("_")
            password = name_parts[-1] if len(name_parts) > 1 else ""
            dst_folder = Path.home() / "Desktop"

            ZipCls = pyzipper.AESZipFile if HAS_PYZIPPER else zipfile.ZipFile
            with ZipCls(str(src)) as zf:
                if password:
                    zf.setpassword(password.encode())
                zf.extractall(str(dst_folder))

            src.unlink()
            self._log(f"Восстановлен на рабочий стол: {src.name}")
            self._refresh_quarantine()
            QMessageBox.information(self, APP_NAME, "Файл успешно возвращён на Рабочий стол!")
        except Exception as e:
            QMessageBox.warning(self, APP_NAME, f"Ошибка восстановления: {e}")

    def _delete_quarantine(self):
        """Окончательное удаление из карантина"""
        item = self.quarantine_tree.currentItem()
        if not item: return
        
        src = Path(item.text(3))
        reply = QMessageBox.question(self, APP_NAME,
            f"Удалить этот объект навсегда?\n{src.name}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        
        if reply == QMessageBox.StandardButton.Yes:
            try:
                if src.exists():
                    src.unlink()
                self._log(f"Удалён из карантина: {src.name}")
                self._refresh_quarantine()
            except Exception as e:
                QMessageBox.warning(self, APP_NAME, f"Ошибка удаления: {e}")

    def _mk_settings_page(self):
        pg = QWidget(); lay = QVBoxLayout(pg); lay.setSpacing(14); lay.setContentsMargins(24,24,24,24)
        def sec(t): l=QLabel(t); l.setStyleSheet("color:"+MUT+";font-size:11px;letter-spacing:2px;margin-top:8px;"); return l

        lay.addWidget(sec("АВТОЗАПУСК С WINDOWS"))
        self.btn_as = glow_btn("",OK); self._ref_as_btn(); self.btn_as.clicked.connect(self._toggle_as); lay.addWidget(self.btn_as)

        lay.addWidget(sec("КОНТЕКСТНОЕ МЕНЮ (ПКМ)"))
        bcr = QHBoxLayout(); bcr.setSpacing(12)
        bi=glow_btn("УСТАНОВИТЬ ПКМ",OK); brm=glow_btn("УДАЛИТЬ ПКМ",DNG)
        bi.clicked.connect(self._install_ctx); brm.clicked.connect(self._remove_ctx)
        bcr.addWidget(bi); bcr.addWidget(brm); bcr.addStretch(); lay.addLayout(bcr)
        cn=QLabel("ПКМ на файле/папке -> Сканировать USB AV\nНе открывает новое окно - отправляет в уже запущенный экземпляр")
        cn.setStyleSheet("color:"+DIM+";font-size:11px;"); lay.addWidget(cn)

        lay.addWidget(sec("AUTORUN С USB"))
        bar=glow_btn("ОТКЛЮЧИТЬ AUTORUN",WRN); bar.clicked.connect(self._do_ar); lay.addWidget(bar)

        lay.addWidget(sec("VIRUSTOTAL API"))
        vtr=QHBoxLayout(); vtr.setSpacing(8)
        self.vt_key_edit=QLineEdit(); self.vt_key_edit.setText(vt_key())
        bvts=glow_btn("СОХРАНИТЬ",OK,small=True); bvts.clicked.connect(self._save_vt)
        vtr.addWidget(self.vt_key_edit,1); vtr.addWidget(bvts); lay.addLayout(vtr)
        vtn=QLabel("https://www.virustotal.com/gui/my-apikey | Файлы до 5 MB, 4 req/min бесплатно")
        vtn.setStyleSheet("color:"+DIM+";font-size:11px;"); lay.addWidget(vtn)

        lay.addWidget(sec("ОБНОВЛЕНИЕ БАЗ"))
        self.lbl_upd=QLabel(); self.lbl_upd.setStyleSheet("color:"+DIM+";font-size:12px;")
        self._ref_upd(); lay.addWidget(self.lbl_upd)
        bu=glow_btn("ОБНОВИТЬ СЕЙЧАС",OK); bu.clicked.connect(self._update_db); lay.addWidget(bu)

        lay.addWidget(sec("CLAMAV"))
        ci=QLabel("Скачать: https://www.clamav.net/downloads\nПуть: "+CLAM_DIR+"\nclamd.exe - запускается автоматически при старте")
        ci.setStyleSheet("color:"+DIM+";font-size:11px;")
        ci.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse); lay.addWidget(ci)
        lay.addStretch(); return pg

    # ── Tray ──────────────────────────────────────────────────────────────────
    def _build_tray(self):
        self.tray = QSystemTrayIcon(self); self.tray.setToolTip(APP_NAME); self._set_tray_ok(True)
        menu = QMenu()
        menu.addAction("Открыть", self.show)
        menu.addAction("Выбрать файл/папку", self._pick_and_scan)
        menu.addAction("Обновить базы", self._update_db)
        menu.addSeparator(); menu.addAction("Выход", self._quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda r: (self.show(),self.raise_()) if r==QSystemTrayIcon.ActivationReason.DoubleClick else None)
        self.tray.show()

    def _set_tray_ok(self, ok):
        self._tray_ok = ok
        # Останавливаем анимацию в любом случае
        if hasattr(self, '_tray_anim_timer'):
            self._tray_anim_timer.stop()
        color = OK if ok else DNG
        icon = make_icon(color)
        self.tray.setIcon(icon); self.setWindowIcon(icon)
        self.status_badge.setText("● ЗАЩИТА АКТИВНА" if ok else "⚠ УГРОЗЫ")
        self.status_badge.setStyleSheet(
            "QLabel{background:"+color+"20;color:"+color+";border:1px solid "+color+"40;"
            "border-radius:12px;padding:3px 12px;font-size:11px;font-weight:bold;letter-spacing:1px;}")
        self.stat_status._vl.setText("OK" if ok else "!")
        self.stat_status._vl.setStyleSheet("font-size:34px;font-weight:bold;color:"+color+";")

    def _start_tray_anim(self):
        """Pulsing tray icon during scan."""
        self._tray_anim_step = 0
        if not hasattr(self, '_tray_anim_timer'):
            self._tray_anim_timer = QTimer(self)
            self._tray_anim_timer.timeout.connect(self._update_tray_icon)
        self._tray_anim_timer.start(500)

    def _update_tray_icon(self):
        if not (self.scan_worker and self.scan_worker.isRunning()):
            self._tray_anim_timer.stop()
            self._set_tray_ok(getattr(self, '_tray_ok', True))
            return
        colors = [ACC, "#007799"]
        color = colors[self._tray_anim_step % 2]
        self._tray_anim_step += 1
        icon = make_icon(color)
        self.tray.setIcon(icon)

        done = int(self.stat_scanned._vl.text() or "0")
        total = self._scan_total

        px = QPixmap(32, 32); px.fill(Qt.GlobalColor.transparent)
        p = QPainter(px); p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QBrush(QColor(color))); p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(2, 2, 28, 28)
        p.setPen(QPen(QColor("#0a0c10"), 1))

        if total > 0:
            pct = int(done * 100 / total)
            # Пункт F: крупный процент, хорошо читается
            p.setFont(QFont("Arial", 10, QFont.Weight.Bold))
            rect = px.rect().adjusted(0, 2, 0, 2)
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, f"{pct}%")
        else:
            p.setFont(QFont("Arial", 13, QFont.Weight.Bold))
            p.drawText(px.rect(), Qt.AlignmentFlag.AlignCenter, "U")
        p.end()
        self.tray.setIcon(QIcon(px))

    # ── USB ───────────────────────────────────────────────────────────────────
    def _start_usb_mon(self):
        self.usb_mon.connected.connect(self._on_usb_in)
        self.usb_mon.disconnected.connect(self._on_usb_out)
        self.usb_mon.start()

    def _on_usb_in(self, drive, label):
        self._log("USB подключён: "+drive+" "+label)
        self._start_scan(drive, title="USB: "+label, skip_vt=True)

    def _on_usb_out(self, drive):
        self._log("USB отключён: "+drive)
        if drive in self._popups:
            self._popups[drive].close(); del self._popups[drive]

    # ── Scanning ──────────────────────────────────────────────────────────────
    def _pick_and_scan(self):
        d = QFileDialog.getExistingDirectory(self, "Выберите папку или USB")
        if d: self._start_scan(d, force=True)

    def _manual_scan(self):
        path = self.scan_path.text().strip()
        if not path: QMessageBox.warning(self, APP_NAME, "Укажите файл или папку"); return
        if not os.path.exists(path): QMessageBox.warning(self, APP_NAME, "Путь не найден"); return
        self._start_scan(path, title="Ручное: "+os.path.basename(path), force=True)

    def _start_scan(self, path, title=None, from_ctx_menu=False, skip_vt=False, force=False):
        if self.scan_worker and self.scan_worker.isRunning():
            if path not in [p for p,t,c,s,f in self._scan_queue]:
                self._scan_queue.append((path, title, from_ctx_menu, skip_vt, force))
                self._log(f"В очередь: {os.path.basename(path)}")
            return

        # Добавляем путь в буфер
        if path not in [p for p,t,c,s,f in self._scan_queue]:
            self._scan_queue.append((path, title, from_ctx_menu, skip_vt, force))

        # ПКМ из проводника — даём 800мс на накопление всех файлов из батча.
        # Ручной/USB/выбор папки — стартуем сразу, без задержки.
        if from_ctx_menu:
            if hasattr(self, '_batch_timer') and self._batch_timer.isActive():
                return
            self._batch_timer = QTimer(self)
            self._batch_timer.setSingleShot(True)
            self._batch_timer.timeout.connect(self._flush_scan_queue)
            self._batch_timer.start(800)
        else:
            if hasattr(self, '_batch_timer') and self._batch_timer.isActive():
                self._batch_timer.stop()
            self._flush_scan_queue()

    def _flush_scan_queue(self):
        """Run one scan for all accumulated files."""
        if not self._scan_queue:
            return
        if self.scan_worker and self.scan_worker.isRunning():
            # Воркер ещё активен — _on_scan_done подхватит очередь;
            # но на случай рассогласования сигналов перезапускаем таймер.
            self._batch_timer = QTimer(self)
            self._batch_timer.setSingleShot(True)
            self._batch_timer.timeout.connect(self._flush_scan_queue)
            self._batch_timer.start(500)
            return

        paths = [p for p,t,c,s,f in self._scan_queue]
        skip_vt = any(s for p,t,c,s,f in self._scan_queue)
        force = any(f for p,t,c,s,f in self._scan_queue)
        self._scan_queue.clear()

        if len(paths) == 1:
            # Один файл - обычный скан
            path = paths[0]
            title = os.path.basename(path)
        else:
            # Несколько файлов - объединяем
            title = f"{len(paths)} файлов"
            self._log(f"Объединено в одно сканирование: {len(paths)} файлов")

        popup_key = "batch_" + str(time.time())
        popup = ScanPopup(title)
        self._popups[popup_key] = popup
        popup.show()

        self.scan_out.clear()
        self.btn_scan_start.setEnabled(False); self.btn_scan_stop.setEnabled(True)
        self._log("Начато: " + ", ".join(os.path.basename(p) for p in paths[:3]) +
                  (f" и ещё {len(paths)-3}" if len(paths) > 3 else ""))
        self._scan_total = 0

        self.scan_worker = SmartScanWorkerMulti(paths, skip_vt=skip_vt, force=force)
        self.scan_worker.status.connect(lambda msg: self._on_scan_status(msg, popup))
        self.scan_worker.progress.connect(lambda d,t: self._on_scan_progress(d, t, popup))
        self.scan_worker.file_done.connect(lambda p,e,r: self._on_file_done(p,e,r,popup))
        self.scan_worker.threat.connect(lambda p,n,e,vt: self._on_threat(p,n,e,vt,popup))
        self.scan_worker.finished.connect(lambda s: self._on_scan_done(s, popup, popup_key))
        self.scan_worker.ask_vt.connect(self._on_ask_vt)
        self.scan_worker.start()
        self._start_tray_anim()

    def _start_scan_multi(self, paths, title, skip_vt=False):
        """Scan list of files/folders as one job."""
        popup_key = "multi_" + str(time.time())
        popup = ScanPopup(title)
        self._popups[popup_key] = popup
        popup.show()

        self.scan_out.clear()
        self.btn_scan_start.setEnabled(False); self.btn_scan_stop.setEnabled(True)
        self._log(f"Начато: {len(paths)} файлов/папок")
        self._scan_total = 0

        self.scan_worker = SmartScanWorkerMulti(paths, skip_vt=skip_vt)
        self.scan_worker.status.connect(lambda msg: self._on_scan_status(msg, popup))
        self.scan_worker.progress.connect(lambda d,t: self._on_scan_progress(d, t, popup))
        self.scan_worker.file_done.connect(lambda p,e,r: self._on_file_done(p,e,r,popup))
        self.scan_worker.threat.connect(lambda p,n,e,vt: self._on_threat(p,n,e,vt,popup))
        self.scan_worker.finished.connect(lambda s: self._on_scan_done(s, popup, popup_key))
        self.scan_worker.ask_vt.connect(self._on_ask_vt)
        self.scan_worker.start()
        self._start_tray_anim()
        
    def _on_ask_vt(self, count):
        reply = QMessageBox.question(
            self, APP_NAME,
            f"ClamAV проверил все файлы - угроз не найдено.\n\n"
            f"Проверить {count} файлов через VirusTotal?\n"
            f"(займёт ~{count * 15 // 60} мин {count * 15 % 60} сек)",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if self.scan_worker:
            self.scan_worker.set_vt_answer(
                reply == QMessageBox.StandardButton.Yes
            )   

    def _stop_scan(self):
        if self.scan_worker: self.scan_worker.stop()
        self.btn_scan_stop.setEnabled(False); self.btn_scan_start.setEnabled(True)

    def _on_scan_status(self, msg, popup):
        if msg.startswith("Начато:"):
            try:
                self._scan_total = int(msg.split(":")[1].strip().split(" ")[0])
            except: pass
        if "VT" in msg or "VirusTotal" in msg:
            popup.set_engine("VirusTotal")
        elif "ClamAV" in msg or "clamd" in msg:
            popup.set_engine("ClamAV")
        popup.update_status(msg)
        self.scan_out.append("<span style='color:"+MUT+"'>"+msg+"</span>")

    def _on_scan_progress(self, done, total, popup):
        actual_total = total if total > 0 else self._scan_total
        popup.set_progress(done, actual_total)
        self.stat_scanned._vl.setText(str(done))

    def _on_file_done(self, path, engine, result, popup):
        pass

    def _on_threat(self, filepath, n, e, vt, popup): 
        """Обработка обнаруженной угрозы"""
        # 1. Уведомление
        if popup:
            try: popup.mark_threat(os.path.basename(filepath), n)
            except: pass
        
        self._log(f"УГРОЗА [{e}]: {os.path.basename(filepath)} - {n}")
        self._set_tray_ok(False) # Пока красим в красный
        
        # 2. Показываем диалог
        dlg = ThreatDialog(filepath, n, e, vt if vt else None, parent=self)
        dlg.exec() 
        
        action = dlg.action or "ignore"
        ts = datetime.now().strftime("%H:%M:%S")
        
        # Принудительно закрываем диалог для системы
        dlg.deleteLater()

        # 3. Выполняем действие
        if action == "delete":
            ok = self.force_delete(filepath)
            self._log(("Удалён/В карантине: " if ok else "Ошибка удаления: ") + filepath)
            act = "Удалён" if ok else "Ошибка"
        elif action == "whitelist":
            sha = vt_sha256(filepath)
            if sha:
                add_to_whitelist(sha)
                self._log(f"В whitelist: {os.path.basename(filepath)} ({sha[:12]}…)")
                act = "Whitelist"
            else:
                act = "Ошибка"
        else:
            act = "Игнорирован"

        # 4. Обновляем таблицу (TreeWidget)
        item = QTreeWidgetItem([os.path.basename(filepath), n, e, act, ts, filepath])
        item.setToolTip(5, filepath)
        
        # Цвета в таблице
        item.setForeground(0, QColor(TXT)); item.setForeground(1, QColor(DNG))
        item.setForeground(2, QColor(WRN if "VT" in e else ACC))
        item.setForeground(3, QColor(OK if act == "Удалён" else WRN))
        item.setForeground(4, QColor(MUT)); item.setForeground(5, QColor(MUT))

        if hasattr(self, 'threats_tree'):
            self.threats_tree.addTopLevelItem(item)

        # 5. КРИТИЧЕСКАЯ ЛОГИКА СЧЕТЧИКА
        # Увеличиваем счетчик, только если угроза НЕ удалена (т.е. осталась в системе)
        if act not in ["Удалён", "Игнорирован", "Whitelist"]:
            self._threat_count += 1
        
        # Проверка: остались ли вообще активные угрозы?
        if self._threat_count <= 0:
            self._threat_count = 0
            self._set_tray_ok(True) # ВОТ ЗДЕСЬ иконка становится зеленой
        else:
            self._set_tray_ok(False)

        # 6. Обновление цифры на панели
        if hasattr(self, 'stat_threats'):
            label = self.stat_threats.findChild(QLabel)
            if not label and hasattr(self.stat_threats, '_vl'):
                label = self.stat_threats._vl
            
            if label:
                label.setText(str(self._threat_count))

        # Принудительно перерисовываем интерфейс
        QApplication.processEvents()

    def _open_threat_folder(self, item, column):
        """Открыть папку с угрозой в проводнике."""
        path = item.text(5)
        if path:
            folder = os.path.dirname(path)
            if os.path.exists(folder):
                import subprocess
                subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])

    def _on_scan_done(self, stats, popup, popup_key):
        """Действия по завершении сканирования"""
        self.btn_scan_stop.setEnabled(False)
        self.btn_scan_start.setEnabled(True)

        if hasattr(self, '_tray_anim_timer'):
            self._tray_anim_timer.stop()
        
        # Если сканирование кончилось и активных угроз 0 — щит зеленый
        if self._threat_count == 0:
            self._set_tray_ok(True)

        dur = int((stats.get("end",datetime.now())-stats.get("start",datetime.now())).total_seconds())
        sc = stats.get("scanned",0); th = stats.get("threats",0)
        msg = "Готово: "+str(sc)+" файлов | "+str(th)+" угроз | "+str(dur)+"с"
        self._log(msg)
        self.lbl_last_scan.setText("Последнее сканирование: " +
            datetime.now().strftime("%d.%m.%Y %H:%M") +
            f" | {sc} файлов | {th} угроз | {dur}с")
        popup.finish(stats)
        if popup_key in self._popups: del self._popups[popup_key]

        if th == 0:
            self._set_tray_ok(True)
        else:
            self._set_tray_ok(False)

        # Явно убиваем воркер
        self.scan_worker = None

        # Запускаем следующий из очереди
        if self._scan_queue:
            next_path, next_title, next_ctx, next_skip_vt, next_force = self._scan_queue.pop(0)
            self._log(f"Очередь: следующий - {os.path.basename(next_path)} (осталось {len(self._scan_queue)})")
            QTimer.singleShot(300, lambda p=next_path, t=next_title, c=next_ctx, s=next_skip_vt, f=next_force: self._start_scan(p, t, c, s, f))

    # ── Update DB ─────────────────────────────────────────────────────────────
    def _update_db(self):
        if self.update_worker and self.update_worker.isRunning(): return
        self._log("Обновление ClamAV баз (freshclam)...")
        self.update_worker = UpdateWorker(); self.update_worker.line.connect(self._log)
        self.update_worker.finished.connect(self._on_upd_done); self.update_worker.start()

    def _on_upd_done(self, ok, msg):
        self._log(msg); self._ref_upd(); self._refresh_info()
        self.tray.showMessage(APP_NAME, msg,
            QSystemTrayIcon.MessageIcon.Information if ok else QSystemTrayIcon.MessageIcon.Critical, 3000)

    def _schedule_daily_update(self):
        self._chk_upd()
        self._upd_timer = QTimer(self); self._upd_timer.timeout.connect(self._chk_upd)
        self._upd_timer.start(3_600_000)

    def _chk_upd(self):
        if UPDATE_FILE.exists():
            try:
                if datetime.now()-datetime.fromisoformat(UPDATE_FILE.read_text().strip()) < timedelta(hours=24): return
            except: pass
        self._log("Автообновление баз..."); self._update_db()

    def _ref_upd(self):
        if UPDATE_FILE.exists():
            try:
                ts = datetime.fromisoformat(UPDATE_FILE.read_text().strip())
                self.lbl_upd.setText("Обновлено: "+ts.strftime("%d.%m.%Y %H:%M")); return
            except: pass
        self.lbl_upd.setText("Базы не обновлялись")

    # ── Settings actions ──────────────────────────────────────────────────────
    def _ref_as_btn(self):
        if autostart_enabled(): self.btn_as.setText("АВТОЗАПУСК ВКЛЮЧЁН - нажать для отключения")
        else: self.btn_as.setText("ВКЛЮЧИТЬ АВТОЗАПУСК С WINDOWS")

    def _toggle_as(self):
        if autostart_enabled(): remove_autostart(); self._log("Автозапуск отключён")
        else: install_autostart(); self._log("Автозапуск включён")
        self._ref_as_btn()

    def _install_ctx(self):
        ok = install_context_menu()
        msg = ("Пункт ПКМ установлен.\nПКМ на файле -> Сканировать USB AV.\n"
               "Не открывает новое окно - путь отправляется в запущенный экземпляр.")
        if not ok: msg = "Ошибка. Попробуйте запустить от имени администратора."
        self._log(msg.splitlines()[0]); QMessageBox.information(self, APP_NAME, msg)

    def _remove_ctx(self):
        remove_context_menu(); self._log("ПКМ удалён"); QMessageBox.information(self, APP_NAME, "Удалено")

    def _do_ar(self):
        ok = disable_autorun()
        if ok:
            try: AUTORUN_DISABLED.touch()
            except: pass
            msg = "Autorun отключён (теперь будет применяться при каждом запуске)"
        else:
            msg = "Ошибка — запустите от администратора"
        self._log(msg); QMessageBox.information(self, APP_NAME, msg)

    def _save_vt(self):
        k = self.vt_key_edit.text().strip()
        if len(k) == 64: VT_KEY_FILE.write_text(k); self._log("VT ключ сохранён")
        else: QMessageBox.warning(self, APP_NAME, "Ключ должен быть 64 символа")

    def _clear_threats(self):
        self.threats_tree.clear(); self._threat_count=0
        self.stat_threats._vl.setText("0"); self._set_tray_ok(True)

    def _check_env(self):
        self._log("USB AV v"+APP_VERSION+" запущен")
        if not (os.path.exists(CLAMSCAN) or os.path.exists(CLAMDSCAN)):
            self._log("ClamAV не найден — демо-режим. https://www.clamav.net/downloads")
        if not HAS_REQUESTS: self._log("VirusTotal: pip install requests")

    def _log(self, msg):
        if not msg: return
        ts = datetime.now().strftime("%H:%M:%S")
        html = "<span style='color:"+MUT+"'>["+ts+"]</span> "+msg
        self.log_view.append(html); self.dash_log.append(html)
        try:
            # Ротация при превышении LOG_MAX_SIZE
            if LOG_FILE.exists() and LOG_FILE.stat().st_size > LOG_MAX_SIZE:
                backup = LOG_FILE.with_name("scan.log.old")
                try:
                    if backup.exists(): backup.unlink()
                    LOG_FILE.rename(backup)
                except: pass
            with open(LOG_FILE,"a",encoding="utf-8") as f:
                f.write("["+ts+"] "+msg+"\n")
        except: pass

    def closeEvent(self, event):
        event.ignore(); self.hide()

    def _quit(self):
        if self.scan_worker: self.scan_worker.stop()
        if self.update_worker and self.update_worker.isRunning():
            self.update_worker.terminate()
        self.usb_mon.stop()
        QApplication.quit()


# ── КОНСТАНТА (Вставляем ВНЕ функций, между классом и main) ──────────────────
SERVER_NAME = "ClamAV_Scanner_Unique_Socket"


# ── Wizard первого запуска ────────────────────────────────────────────────────
def first_run_setup():
    """Проверяет наличие ClamAV и токена VirusTotal; при отсутствии — помогает настроить.
    Вызывать после QApplication() и до создания MainWindow.
    """
    # ── ClamAV ────────────────────────────────────────────────────────────────
    while not (os.path.exists(CLAMSCAN) or os.path.exists(CLAMD_EXE)):
        msg = QMessageBox()
        msg.setWindowTitle(APP_NAME + " — Первый запуск")
        msg.setIcon(QMessageBox.Icon.Warning)
        msg.setText("ClamAV не обнаружен")
        msg.setInformativeText(
            "Для сканирования файлов требуется ClamAV.\n\n"
            f"Ожидаемое расположение: {CLAM_DIR}\n\n"
            "Нажмите «Открыть сайт» — откроется страница загрузки в браузере. "
            "После установки нажмите «Я установил» для повторной проверки."
        )
        btn_open = msg.addButton("Открыть сайт", QMessageBox.ButtonRole.ActionRole)
        btn_done = msg.addButton("Я установил", QMessageBox.ButtonRole.AcceptRole)
        btn_skip = msg.addButton("Пропустить", QMessageBox.ButtonRole.RejectRole)
        msg.setDefaultButton(btn_open)
        msg.exec()
        clicked = msg.clickedButton()

        if clicked is btn_open:
            try:
                webbrowser.open("https://www.clamav.net/downloads")
            except Exception:
                pass
            continue  # после открытия сайта снова покажем диалог
        elif clicked is btn_done:
            if os.path.exists(CLAMSCAN) or os.path.exists(CLAMD_EXE):
                QMessageBox.information(None, APP_NAME, "ClamAV найден.")
                break
            QMessageBox.warning(
                None, APP_NAME,
                f"ClamAV всё ещё не найден в {CLAM_DIR}.\n"
                "Убедитесь, что установка завершена, или нажмите «Пропустить»."
            )
            continue
        else:  # Пропустить или закрыть окно
            QMessageBox.warning(
                None, APP_NAME,
                "Без ClamAV сканирование работать не будет.\n"
                "Установите его позже и перезапустите программу."
            )
            break

    # ── VirusTotal API ключ ──────────────────────────────────────────────────
    if not VT_KEY_FILE.exists():
        text, ok = QInputDialog.getText(
            None,
            APP_NAME + " — VirusTotal API",
            "Вставьте свой ключ VirusTotal API (64 символа).\n"
            "Получить: https://www.virustotal.com/gui/my-apikey\n\n"
            "Оставьте пустым — будет использован встроенный (ограниченный) ключ."
        )
        if ok and text.strip():
            k = text.strip()
            if len(k) == 64:
                try:
                    VT_KEY_FILE.write_text(k, encoding="utf-8")
                except Exception:
                    pass
            else:
                QMessageBox.warning(
                    None, APP_NAME,
                    "Ключ должен быть ровно 64 символа. Будет использован встроенный."
                )

    # Отметка о пройденной настройке (даже если что-то пропущено — не дёргаем повторно)
    try:
        SETUP_DONE_FILE.write_text("1", encoding="utf-8")
    except Exception:
        pass


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    # Без этого приложение умрёт когда закроется ScanPopup (главного окна не показываем)
    app.setQuitOnLastWindowClosed(False)

    # 1. Получаем путь к файлу из аргументов (если запуск через ПКМ)
    scan_path = None
    args = sys.argv[1:]
    if "--scan" in args:
        idx = args.index("--scan")
        scan_path = args[idx + 1] if idx + 1 < len(args) else None
    elif args and not args[0].startswith("--"):
        scan_path = args[0]

    # 2. Механизм "Одного окна" через QLocalSocket
    qsock = QLocalSocket()
    qsock.connectToServer(SERVER_NAME)

    # Если подключились успешно - значит, одна копия уже работает
    if qsock.waitForConnected(500):
        if scan_path:
            qsock.write(scan_path.encode('utf-8'))
            qsock.waitForBytesWritten(1000)
        qsock.disconnectFromServer()
        sys.exit(0)

    # 3. Если мы здесь - это ПЕРВАЯ копия. Создаем сервер для приема путей.
    QLocalServer.removeServer(SERVER_NAME)
    server = QLocalServer()
    server.listen(SERVER_NAME)

    # 3a. Wizard первого запуска (один раз — пока не создан setup_done.flag)
    if not SETUP_DONE_FILE.exists():
        first_run_setup()

    # 4. Настройка темы (твоя палитра)
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(BG))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(TXT))
    pal.setColor(QPalette.ColorRole.Base, QColor(BG2))
    pal.setColor(QPalette.ColorRole.Text, QColor(TXT))
    app.setPalette(pal)

    # 5. Инициализация главного окна
    win = MainWindow()

    # 6. Обработчик "сообщений" от новых копий (когда кликают ПКМ по другим файлам)
    def handle_new_connection():
        client_socket = server.nextPendingConnection()
        if client_socket.waitForReadyRead(2000):
            new_path = client_socket.readAll().data().decode('utf-8').strip()
            if new_path and new_path not in [p for p,t,c,s,f in win._scan_queue]:
                win._scan_queue.append((new_path, None, True, False, True))
        client_socket.disconnectFromServer()
        # Перезапускаем таймер накопления
        if not hasattr(win, '_batch_timer') or not win._batch_timer.isActive():
            win._batch_timer = QTimer()
            win._batch_timer.setSingleShot(True)
            win._batch_timer.timeout.connect(win._flush_scan_queue)
            win._batch_timer.start(800)

    server.newConnection.connect(handle_new_connection)

    # 7. Логика первого запуска — стартуем в трей, окно не показываем
    if scan_path:
        win._start_scan(scan_path, from_ctx_menu=True, force=True)

    sys.exit(app.exec())

if __name__ == "__main__":
    main()