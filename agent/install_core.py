"""Install / uninstall steps of EC - Echo Kiddo, kept apart from the Tk installer window so
they can be tested and reused by the `cleanup` command.

Everything that touches the real machine (icacls, schtasks, registry, shortcuts, killing
processes, deleting the install folder) goes through `system_changes_allowed()`, so the
test suite (OGK_TESTING=1) never changes the PC it runs on, even from an admin shell.
"""
import logging
import os
import shutil
import stat
import subprocess
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from agent.platform.network_guard import system_changes_allowed

logger = logging.getLogger("OGK.Install")

EXE_NAME = "EchoKiddo.exe"
DEFAULT_INSTALL_DIR = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "EchoKiddo")
INSTALL_MARKER = ".echokiddo-install"   # written by the installer: proves a folder is ours
TASK_NAME = "EchoKiddoAgent"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\EchoKiddo"
SHORTCUT_NAMES = ("Echo Kiddo.lnk", "Echo Kiddo - Cài đặt & Kết nối.lnk")
# Shortcuts of older versions: removed on upgrade and on uninstall ("Gỡ Echo Kiddo" ran the
# uninstaller straight away, and parents could not find the pairing window again)
LEGACY_SHORTCUT_NAMES = ("Gỡ Echo Kiddo.lnk",)
START_MENU_FOLDER = "Echo Kiddo"
MAX_INSTALL_PATH_LEN = 150               # schtasks /TR is limited to 261 characters
TRAY_QUIT_EVENT_NAME = "Local\\EchoKiddoTrayQuit"   # same name as agent/ui/tray_app.py

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

ProgressFn = Callable[[float], None]


# ------------------------------------------------------------------ install path
def normalize_install_dir(raw: str) -> str:
    """User input -> absolute folder. A folder picked with Browse that is not itself named
    EchoKiddo gets \\EchoKiddo appended, so choosing D:\\Apps never fills D:\\Apps itself."""
    path = (raw or "").strip().strip('"').strip()
    if not path:
        return ""
    path = os.path.expandvars(path)
    path = os.path.normpath(os.path.abspath(path))
    if os.path.basename(path).lower() != "echokiddo":
        path = os.path.join(path, "EchoKiddo")
    return path


def _user_writable_roots() -> List[str]:
    """Folders a standard (child) account can write to. The agent runs elevated from the
    install folder, so installing under one of these would let the child swap the exe."""
    roots = []
    for var in ("USERPROFILE", "PUBLIC", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA",
                "ProgramData", "SystemRoot"):
        value = os.environ.get(var)
        if value:
            roots.append(os.path.normcase(os.path.normpath(value)))
    users = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
    roots.append(os.path.normcase(users))
    return roots


def _is_under(path: str, root: str) -> bool:
    path, root = os.path.normcase(path), os.path.normcase(root).rstrip("\\/")
    return path == root or path.startswith(root + os.sep)


def _is_reparse_point(path: str) -> bool:
    try:
        if os.path.islink(path):
            return True
        attrs = getattr(os.lstat(path), "st_file_attributes", 0)
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def _drive_is_fixed(path: str) -> bool:
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        drive = os.path.splitdrive(path)[0] + "\\"
        return ctypes.windll.kernel32.GetDriveTypeW(drive) == 3  # DRIVE_FIXED
    except Exception:
        return True


# Accounts a child's standard account belongs to: Everyone, Authenticated Users,
# INTERACTIVE, BUILTIN\Users
_LOW_PRIV_SIDS = {"S-1-1-0", "S-1-5-11", "S-1-5-4", "S-1-5-32-545"}
_DELETE, _WRITE_DAC, _WRITE_OWNER = 0x10000, 0x40000, 0x80000
_FILE_DELETE_CHILD, _GENERIC_ALL, _GENERIC_WRITE = 0x40, 0x10000000, 0x40000000


def _risky_ancestor(path: str) -> Optional[str]:
    """First existing ancestor of `path` that a standard account may delete, rename or
    re-permission (or whose children it may delete). Such an account could move the
    install folder away and put its own EchoKiddo.exe in its place, which the LocalSystem
    task would then run. None when every ancestor is safe or the ACL cannot be read."""
    if sys.platform != "win32":
        return None
    try:
        import win32security
    except ImportError:
        return None
    probe = os.path.dirname(path)
    while True:
        if os.path.isdir(probe):
            is_root = os.path.dirname(probe) == probe
            dangerous = _FILE_DELETE_CHILD | _WRITE_DAC | _WRITE_OWNER | _GENERIC_ALL | _GENERIC_WRITE
            if not is_root:
                dangerous |= _DELETE  # a drive root cannot be renamed
            try:
                sd = win32security.GetNamedSecurityInfo(
                    probe, win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION)
                dacl = sd.GetSecurityDescriptorDacl()
            except Exception:
                return None
            if dacl is None:
                return probe  # NULL DACL: everyone has full control
            for i in range(dacl.GetAceCount()):
                (ace_type, ace_flags), mask, sid = dacl.GetAce(i)[:3]
                if ace_type != 0 or ace_flags & 0x8:  # allow ACEs that apply to the folder itself
                    continue
                if win32security.ConvertSidToStringSid(sid) in _LOW_PRIV_SIDS and mask & dangerous:
                    return probe
        parent = os.path.dirname(probe)
        if parent == probe:
            return None
        probe = parent


def validate_install_dir(path: str, forbidden_roots: Optional[Sequence[str]] = None,
                         check_drive: bool = True) -> Optional[str]:
    """`check_drive` also covers the checks that read the real machine (drive type and the
    ancestors' ACLs); tests working in temporary folders turn it off."""
    """Returns a Vietnamese error message, or None when `path` is a safe install folder."""
    if not path:
        return "Hãy chọn thư mục cài đặt."
    if path.startswith("\\\\"):
        return "Không cài lên ổ mạng (đường dẫn \\\\...). Hãy chọn một ổ cứng trên máy này."
    drive, rest = os.path.splitdrive(path)
    if sys.platform == "win32" and (len(drive) != 2 or drive[1] != ":"):
        return "Đường dẫn phải bắt đầu bằng ký tự ổ đĩa, ví dụ C:\\Program Files\\EchoKiddo."
    if not os.path.isabs(path):
        return "Đường dẫn cài đặt phải là đường dẫn đầy đủ."
    if len(path) > MAX_INSTALL_PATH_LEN:
        return f"Đường dẫn quá dài (tối đa {MAX_INSTALL_PATH_LEN} ký tự)."
    if rest.strip("\\/") == "":
        return "Không cài thẳng vào gốc ổ đĩa. Hãy chọn một thư mục con."
    if check_drive and not _drive_is_fixed(path):
        return "Chỉ cài lên ổ cứng gắn trong máy (không dùng USB hay ổ mạng)."
    roots = _user_writable_roots() if forbidden_roots is None else list(forbidden_roots)
    for root in roots:
        if root and _is_under(path, root):
            return ("Thư mục này nằm trong vùng tài khoản thường ghi được (hồ sơ người dùng, "
                    "Temp, ProgramData...). Agent chạy với quyền cao nên phải cài ở nơi chỉ "
                    "Administrator sửa được, ví dụ C:\\Program Files\\EchoKiddo.")
    # No junction / symlink anywhere on the way: it could point the install somewhere else
    probe = path
    while True:
        if os.path.lexists(probe) and _is_reparse_point(probe):
            return "Đường dẫn đi qua một liên kết (symlink/junction). Hãy chọn thư mục thật."
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    if check_drive:
        risky = _risky_ancestor(path)
        if risky:
            return (f"Tài khoản thường có quyền xoá hoặc đổi tên thư mục {risky}, nên có thể "
                    "tráo Echo Kiddo bằng chương trình khác. Hãy cài vào C:\\Program Files "
                    "hoặc ngay dưới gốc ổ đĩa (ví dụ D:\\EchoKiddo).")
    if os.path.exists(path):
        if not os.path.isdir(path):
            return "Đường dẫn đã tồn tại nhưng không phải thư mục."
        try:
            entries = os.listdir(path)
        except OSError:
            return "Không đọc được thư mục đã chọn."
        lowered = {e.lower() for e in entries}
        if entries and INSTALL_MARKER not in lowered and EXE_NAME.lower() not in lowered:
            return ("Thư mục đã có tệp khác. Hãy chọn thư mục trống hoặc thư mục Echo Kiddo "
                    "đã cài trước đó.")
    return None


def is_our_install_dir(path: str, forbidden_roots: Optional[Sequence[str]] = None) -> bool:
    """Only a folder carrying our marker (or our exe, for installs older than the marker)
    may ever be deleted by uninstall."""
    if not path or not os.path.isdir(path) or validate_install_dir(
            path, forbidden_roots=forbidden_roots, check_drive=False):
        return False
    return (os.path.exists(os.path.join(path, INSTALL_MARKER))
            or os.path.exists(os.path.join(path, EXE_NAME)))


# ------------------------------------------------------------------ payload
def payload_source() -> Tuple[Optional[str], bool]:
    """(source, is_folder) of the application to install.

    * EchoKiddoSetup.exe carries the onedir build as payload/EchoKiddo.
    * An installed onedir EchoKiddo.exe reinstalls from its own folder.
    * A dev run (python agent/app_launcher.py) has nothing to copy: (None, False).
    """
    if not getattr(sys, "frozen", False):
        return None, False
    meipass = getattr(sys, "_MEIPASS", "")
    bundled = os.path.join(meipass, "payload", "EchoKiddo")
    if meipass and os.path.exists(os.path.join(bundled, EXE_NAME)):
        return bundled, True
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    if os.path.isdir(os.path.join(exe_dir, "_internal")):
        return exe_dir, True
    return os.path.abspath(sys.executable), False


def _payload_files(src: str, is_folder: bool) -> List[Tuple[str, str, int]]:
    if not is_folder:
        return [(src, EXE_NAME, os.path.getsize(src))]
    files = []
    for dirpath, _dirs, names in os.walk(src):
        for name in names:
            full = os.path.join(dirpath, name)
            files.append((full, os.path.relpath(full, src), os.path.getsize(full)))
    return files


def copy_payload(src: str, is_folder: bool, dest: str, on_progress: Optional[ProgressFn] = None) -> int:
    """Copies the application into `dest` file by file, reporting 0..1 progress by bytes.
    Returns the number of files copied (0 when source and destination are the same)."""
    if is_folder and os.path.normcase(os.path.abspath(src)) == os.path.normcase(os.path.abspath(dest)):
        if on_progress:
            on_progress(1.0)
        return 0
    files = _payload_files(src, is_folder)
    total = sum(size for _, _, size in files) or 1
    os.makedirs(dest, exist_ok=True)
    # A previous version's runtime must not mix with the new one
    old_internal = os.path.join(dest, "_internal")
    if is_folder and os.path.isdir(old_internal) and not _is_reparse_point(old_internal):
        shutil.rmtree(old_internal, ignore_errors=True)
    done = 0
    for full, rel, size in files:
        target = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy2(full, target)
        done += size
        if on_progress:
            on_progress(done / total)
    with open(os.path.join(dest, INSTALL_MARKER), "w", encoding="utf-8") as fh:
        fh.write("EC - Echo Kiddo install folder. Removed by uninstall.\n")
    return len(files)


def _rmtree_force(path: str) -> None:
    """Removes a staging/backup tree even if copied payload files carry read-only flags."""
    def _on_rm_error(func, fpath, _exc_info):
        try:
            os.chmod(fpath, stat.S_IWRITE)
            func(fpath)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_rm_error)


def install_payload(src: str, is_folder: bool, dest: str,
                    on_progress: Optional[ProgressFn] = None) -> int:
    """Upgrade-safe copy. The new version goes to a sibling staging folder (ACL hardened
    before any file lands there) and is swapped in only when it is complete; a failed
    copy or failed ACL hardening leaves the installed version and its task untouched."""
    if is_folder and os.path.normcase(os.path.abspath(src)) == os.path.normcase(os.path.abspath(dest)):
        if system_changes_allowed() and not harden_install_dir_acl(dest):
            raise RuntimeError("Không thiết lập được quyền bảo vệ thư mục cài đặt (ACL).")
        return copy_payload(src, is_folder, dest, on_progress)  # reinstall from itself: no-op
    staging, backup = dest + ".new", dest + ".old"
    for leftover in (staging, backup):
        if os.path.isdir(leftover) and not _is_reparse_point(leftover):
            _rmtree_force(leftover)
    os.makedirs(staging)
    try:
        if system_changes_allowed() and not harden_install_dir_acl(staging):
            raise RuntimeError("Không thiết lập được quyền bảo vệ thư mục cài đặt (ACL).")
        count = copy_payload(src, is_folder, staging, on_progress)
        if not os.path.exists(os.path.join(staging, EXE_NAME)):
            raise RuntimeError("Bản sao mới thiếu EchoKiddo.exe.")
    except BaseException:
        _rmtree_force(staging)
        raise
    had_old = os.path.exists(dest)
    try:
        if had_old:
            os.rename(dest, backup)
    except OSError as e:
        _rmtree_force(staging)
        raise RuntimeError(f"Không thay được bản đang cài (tệp đang được dùng?): {e}") from e
    try:
        os.rename(staging, dest)
    except OSError as e:
        if had_old:
            os.rename(backup, dest)  # put the working version back
        _rmtree_force(staging)
        raise RuntimeError(f"Không hoàn tất được việc thay bản cài: {e}") from e
    if had_old:
        _rmtree_force(backup)
    return count


def harden_install_dir_acl(dest: str) -> bool:
    """SYSTEM + Administrators full control, Users read/execute only, nothing inherited:
    the agent runs elevated from here, so the child must not be able to replace the exe.
    Applied before the files are copied (no window where they sit there writable)."""
    if sys.platform != "win32" or not system_changes_allowed():
        return False
    base = ["icacls", dest, "/inheritance:r",
            "/grant:r", "*S-1-5-18:(OI)(CI)F",
            "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r", "*S-1-5-32-545:(OI)(CI)RX", "/Q"]
    try:
        ok = subprocess.run(base, capture_output=True, creationflags=_NO_WINDOW).returncode == 0
        if ok and os.listdir(dest):
            # Files left by an earlier install follow the folder's new ACL
            ok = subprocess.run(
                ["icacls", os.path.join(dest, "*"), "/reset", "/T", "/Q"],
                capture_output=True, creationflags=_NO_WINDOW,
            ).returncode == 0
    except OSError as e:
        logger.error("icacls failed on %s: %s", dest, e)
        return False
    if not ok:
        logger.error("icacls failed on %s", dest)
    return ok


# ------------------------------------------------------------------ registry record
def record_install(dest: str, exe: str, version: str = "1.0") -> bool:
    """Apps & features entry: the parent sees Echo Kiddo is installed (no stealth) and the
    uninstaller finds the folder that was chosen with Browse."""
    if sys.platform != "win32" or not system_changes_allowed():
        return False
    try:
        import winreg
        from branding import APP_NAME
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0,
                                winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as key:
            values = {
                "DisplayName": APP_NAME,
                "DisplayIcon": exe,
                "DisplayVersion": version,
                "Publisher": "OGK - Open Guardian for Kids",
                "InstallLocation": dest,
                "UninstallString": f'"{exe}" cleanup',
                # "Modify" in Apps & features reopens the Setup & connection window
                "ModifyPath": f'"{exe}" setup',
            }
            for name, value in values.items():
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
            winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
        return True
    except OSError as e:
        logger.error("Could not record the install in the registry: %s", e)
        return False


def recorded_install_dir() -> Optional[str]:
    if sys.platform != "win32" or not system_changes_allowed():
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, "InstallLocation")
            return str(value) or None
    except OSError:
        return None


def remove_install_record() -> None:
    if sys.platform != "win32" or not system_changes_allowed():
        return
    try:
        import winreg
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, winreg.KEY_WOW64_64KEY, 0)
    except OSError:
        pass


# ------------------------------------------------------------------ autostart & shortcuts
def build_task_xml(exe: str) -> str:
    """Task Scheduler definition of the agent.

    * LocalSystem (Session 0), like the Windows service the design describes: it protects
      every account on the PC, the child's standard account included, and it starts the
      tray in whichever session is active. The old ONLOGON task ran as the administrator
      who installed it, so on a child's own account the agent never started.
    * Boot + logon triggers, one instance (the agent also holds a global mutex).
    * No 72-hour execution limit (the schtasks default stopped the agent after 3 days),
      restart on failure, normal priority (the default 7 is below normal), not hidden.
    """
    from xml.sax.saxutils import escape
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>EC - Echo Kiddo: agent bảo vệ minh bạch (luôn hiện biểu tượng ở khay hệ thống).</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(exe)}</Command>
      <Arguments>agent</Arguments>
      <WorkingDirectory>{escape(os.path.dirname(exe))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, creationflags=_NO_WINDOW)


def setup_scheduled_task(exe: str) -> None:
    """Registers the agent task (see build_task_xml). It starts the tray itself."""
    if not system_changes_allowed():
        return
    import tempfile
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="echokiddo-task-")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as fh:
            fh.write(build_task_xml(exe))
        result = _schtasks("/Create", "/F", "/TN", TASK_NAME, "/XML", xml_path)
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or b"").decode("mbcs", "replace").strip()
        raise RuntimeError(f"Không tạo được tác vụ tự khởi động: {detail}")


def end_scheduled_task() -> None:
    """Stops the agent the task started (as LocalSystem) before files are replaced."""
    if system_changes_allowed():
        _schtasks("/End", "/TN", TASK_NAME)


def remove_scheduled_task() -> None:
    """Deleted FIRST on uninstall: a task left in place would restart the agent (restart
    on failure, logon trigger) after the network settings were already restored."""
    if not system_changes_allowed():
        return
    _schtasks("/End", "/TN", TASK_NAME)
    _schtasks("/Delete", "/F", "/TN", TASK_NAME)


def _desktop_dirs() -> List[str]:
    """Public desktop first (seen by every account, also when UAC was approved with another
    administrator's password), then the current user's desktop (OneDrive-aware)."""
    dirs = []
    if sys.platform == "win32":
        import ctypes
        for csidl in (0x0019, 0x0010):  # COMMON_DESKTOPDIRECTORY, DESKTOPDIRECTORY
            buf = ctypes.create_unicode_buffer(260)
            try:
                if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) == 0 and buf.value:
                    dirs.append(buf.value)
            except Exception:
                pass
    if not dirs:
        dirs.append(os.path.join(os.path.expanduser("~"), "Desktop"))
    return dirs


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _start_menu_dir() -> Optional[str]:
    """All users' Start Menu > Programs > Echo Kiddo."""
    if sys.platform != "win32":
        return None
    import ctypes
    buf = ctypes.create_unicode_buffer(260)
    try:
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x0017, None, 0, buf) == 0 and buf.value:
            return os.path.join(buf.value, START_MENU_FOLDER)  # CSIDL_COMMON_PROGRAMS
    except Exception:
        pass
    return None


def shortcut_plan(exe: str, desktop: str, start_menu: Optional[str]) -> List[Tuple[str, str, str]]:
    """(arguments, .lnk path, description) of every shortcut: the tray and the Setup &
    connection window (pairing, connection status, uninstall), on the desktop and in Start."""
    from branding import APP_NAME
    items = []
    for folder in [desktop] + ([start_menu] if start_menu else []):
        items.append(("tray", os.path.join(folder, SHORTCUT_NAMES[0]), f"Mở {APP_NAME} ở khay hệ thống"))
        items.append(("setup", os.path.join(folder, SHORTCUT_NAMES[1]),
                      "Xem trạng thái kết nối, ghép đôi lại hoặc gỡ cài đặt"))
    return items


def create_shortcuts(exe: str) -> None:
    """Desktop + Start Menu shortcuts to open the tray and the Setup & connection window.
    In-process COM (instant); PowerShell only as a fallback (seconds on a VM)."""
    if not system_changes_allowed():
        return
    start_menu = _start_menu_dir()
    if start_menu:
        try:
            os.makedirs(start_menu, exist_ok=True)
        except OSError:
            start_menu = None
    items = shortcut_plan(exe, _desktop_dirs()[0], start_menu)
    _remove_links(LEGACY_SHORTCUT_NAMES)
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        try:
            shell = win32com.client.Dispatch("WScript.Shell")
            for args, path, desc in items:
                lnk = shell.CreateShortcut(path)
                lnk.TargetPath = exe
                lnk.Arguments = args
                lnk.WorkingDirectory = os.path.dirname(exe)
                lnk.IconLocation = exe
                lnk.Description = desc
                lnk.Save()
            return
        finally:
            pythoncom.CoUninitialize()
    except Exception as e:
        logger.debug("COM shortcut creation unavailable (%s); using PowerShell", e)
    parts = ["$w=New-Object -COM WScript.Shell"]
    for args, path, desc in items:
        parts.append(
            f"$s=$w.CreateShortcut({_ps_single_quote(path)});"
            f"$s.TargetPath={_ps_single_quote(exe)};"
            f"$s.Arguments={_ps_single_quote(args)};"
            f"$s.WorkingDirectory={_ps_single_quote(os.path.dirname(exe))};"
            f"$s.Description={_ps_single_quote(desc)};$s.Save()")
    subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ";".join(parts)],
                   creationflags=_NO_WINDOW, check=False)


def _remove_links(names: Sequence[str]) -> None:
    folders = list(_desktop_dirs())
    start_menu = _start_menu_dir()
    if start_menu:
        folders.append(start_menu)
    for folder in folders:
        for name in names:
            path = os.path.join(folder, name)
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass


def remove_shortcuts() -> None:
    """Every shortcut this or an older version created (desktop and Start Menu)."""
    if not system_changes_allowed():
        return
    _remove_links(SHORTCUT_NAMES + LEGACY_SHORTCUT_NAMES)
    start_menu = _start_menu_dir()
    if start_menu and os.path.isdir(start_menu):
        try:
            os.rmdir(start_menu)  # only when empty: never deletes anything else
        except OSError:
            pass


# ------------------------------------------------------------------ running processes
def _signal_tray_quit() -> bool:
    """Asks the tray of this session to remove its own icon (see tray_app.watch_quit_event)."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenEventW.restype = ctypes.c_void_p
        handle = kernel32.OpenEventW(0x0002, False, TRAY_QUIT_EVENT_NAME)  # EVENT_MODIFY_STATE
        if not handle:
            return False
        try:
            return bool(kernel32.SetEvent(ctypes.c_void_p(handle)))
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        return False


def _is_tray_process(proc) -> bool:
    try:
        return any(str(a).lower() == "tray" for a in proc.cmdline()[1:])
    except Exception:
        return False


def _own_process_ids() -> set:
    """This process and the launchers above it (the non-elevated copy that asked for UAC).
    A tray is never one of them: the Setup window opened from the tray menu has the tray
    as its parent, and an uninstall that spared it would leave its icon and files behind."""
    import psutil
    own = {os.getpid()}
    try:
        own.update(p.pid for p in psutil.Process().parents() if not _is_tray_process(p))
    except psutil.Error:
        pass
    return own


def _is_agent_process(proc) -> bool:
    try:
        return any(str(a).lower() == "agent" for a in proc.cmdline()[1:])
    except Exception:
        return False


def stop_agent(timeout_sec: float = 5.0) -> bool:
    """Stops only the agent: the tray keeps its icon and reconnects to the next agent by
    itself. True once no old agent is left (start_agent() then reads a new pairing)."""
    if sys.platform != "win32" or not system_changes_allowed():
        return False
    import psutil
    end_scheduled_task()
    own = _own_process_ids()
    agents = [p for p in psutil.process_iter(["pid", "name"])
              if p.info["pid"] not in own and (p.info["name"] or "").lower() == EXE_NAME.lower()
              and _is_agent_process(p)]
    for proc in agents:
        try:
            proc.kill()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(agents, timeout=timeout_sec)
    return not alive


def stop_running_processes(tray_grace_sec: float = 3.0) -> int:
    """Stops installed Echo Kiddo processes. Agents go first, so none of them relaunches
    the tray; the tray is then asked to close itself so its icon is removed properly
    (a killed tray leaves a ghost icon next to the new one). Returns processes stopped."""
    if sys.platform != "win32" or not system_changes_allowed():
        return 0
    import psutil

    end_scheduled_task()  # the LocalSystem agent is the task's own process
    own = _own_process_ids()
    ours = []
    for proc in psutil.process_iter(["pid", "name"]):
        if proc.info["pid"] not in own and (proc.info["name"] or "").lower() == EXE_NAME.lower():
            ours.append(proc)
    trays = [p for p in ours if _is_tray_process(p)]
    others = [p for p in ours if p not in trays]

    for proc in others:
        try:
            proc.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(others, timeout=3)

    if trays and _signal_tray_quit():
        _gone, trays = psutil.wait_procs(trays, timeout=tray_grace_sec)
    for proc in trays:
        try:
            proc.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(trays, timeout=3)
    return len(ours)


def agent_processes_alive() -> bool:
    """True while an Echo Kiddo agent (not a tray, not this process) is still running.
    Uninstall must not restore the network while one could lock it again."""
    if sys.platform != "win32" or not system_changes_allowed():
        return False
    import psutil
    own = _own_process_ids()
    for proc in psutil.process_iter(["pid", "name"]):
        if proc.info["pid"] in own or (proc.info["name"] or "").lower() != EXE_NAME.lower():
            continue
        try:
            if any(str(a).lower() == "agent" for a in proc.cmdline()[1:]):
                return True
        except psutil.Error:
            return True  # cannot inspect it: assume the worst
    return False


def start_agent(exe: str) -> None:
    """Runs the agent through its task, i.e. as LocalSystem exactly as after a reboot.
    Falls back to a direct start (elevated, this session) if the task cannot run."""
    if not system_changes_allowed():
        return
    if _schtasks("/Run", "/TN", TASK_NAME).returncode == 0:
        return
    logger.warning("Task %s could not be started; launching the agent directly", TASK_NAME)
    subprocess.Popen([exe, "agent"], cwd=os.path.dirname(exe), creationflags=_NO_WINDOW)


def restart_registered_agent() -> bool:
    """Restart the existing task after a failed upgrade and confirm local protection."""
    if sys.platform != "win32" or not system_changes_allowed():
        return False
    if _schtasks("/Run", "/TN", TASK_NAME).returncode != 0:
        return False
    health = wait_for_agent(timeout_sec=8, on_update=lambda _: None, need_server=False)
    return bool(health.get("tray_registered") and health.get("dns_proxy_running")
                and not health.get("unprotected_halt"))


def wait_for_agent(timeout_sec: float, on_update: Callable[[Dict], None],
                   need_server: bool = True) -> Dict:
    """Polls the agent's read-only GET_AGENT_HEALTH until the tray icon is confirmed and,
    for a paired device, the first heartbeat reached the dashboard. Returns the last state."""
    from agent.ipc.pipe_protocol import IpcClient, IpcEnvelope
    client = IpcClient()
    deadline = time.monotonic() + timeout_sec
    last: Dict = {}
    while time.monotonic() < deadline:
        try:
            resp = client.send_request(IpcEnvelope(msg_type="GET_AGENT_HEALTH"), timeout=0.5)
        except Exception:
            resp = None
        payload = getattr(resp, "payload", None)
        if isinstance(payload, dict):
            last = dict(payload, agent_running=True)
            on_update(last)
            if last.get("tray_registered") and (last.get("server_online") or not need_server
                                                or not last.get("enrolled")):
                return last
        time.sleep(0.5)
    return last


# ------------------------------------------------------------------ parent PIN for uninstall
def uninstall_pin_hash(db_path: Optional[str] = None) -> Optional[str]:
    """Argon2id hash of the parent PIN this PC received from the server, or None when the
    device is not paired or the parent has not set a PIN yet (F4: uninstalling needs the
    parent's PIN, not only an administrator account)."""
    from agent.core.agent_db import AgentDatabase, DEFAULT_AGENT_DB_PATH
    from agent.core.pin_auth import load_offline_pin_hash
    if db_path is None:
        if os.getenv("OGK_TESTING") == "1":
            return None  # the suite never reads the real machine's agent.db
        db_path = str(DEFAULT_AGENT_DB_PATH)
    if not os.path.exists(db_path):
        return None
    try:
        db = AgentDatabase(db_path)
        pin_hash = load_offline_pin_hash(db)
        if not pin_hash:
            cached = db.get_cached_policy() or {}
            policy = cached.get("policy") if isinstance(cached, dict) else None
            if isinstance(policy, dict):
                pin_hash = policy.get("offline_pin_hash")
        return pin_hash or None
    except Exception as e:
        logger.warning("Could not read the parent PIN hash: %s", e)
        return None


parent_pin_hash = uninstall_pin_hash  # the same PIN guards re-pairing (F4)


def check_uninstall_pin(pin: str, pin_hash: Optional[str]) -> bool:
    from agent.core.pin_auth import verify_pin_hash
    return bool(pin and pin_hash) and verify_pin_hash(pin.strip(), pin_hash)


# ------------------------------------------------------------------ pairing / connection status
def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return urlsplit(url or "").hostname or ""
    except ValueError:
        return ""


def saved_pairing(db_path: Optional[str] = None) -> Dict:
    """What the Setup & connection window shows about this PC's pairing. Never tokens,
    secrets or the PIN hash: only the server address and the end of the device id."""
    info = {"paired": False, "revoked": False, "server_url": "", "server_host": "", "device_short": ""}
    if db_path is None:
        if os.getenv("OGK_TESTING") == "1":
            return info  # the suite never reads the real machine's agent.db
        from agent.core.agent_db import DEFAULT_AGENT_DB_PATH
        db_path = str(DEFAULT_AGENT_DB_PATH)
    if not os.path.exists(db_path):
        return info
    try:
        from agent.core.agent_db import AgentDatabase
        creds = AgentDatabase(db_path).get_device_credentials() or {}
    except Exception as e:
        logger.warning("Could not read the pairing: %s", e)
        return info
    device_id = str(creds.get("device_id") or "")
    url = str(creds.get("server_url") or "")
    info.update(paired=bool(device_id), revoked=bool(creds.get("revoked_at_utc")) and not device_id,
                server_url=url, server_host=_host_of(url), device_short=device_id[-6:])
    return info


def pairing_change(saved: Dict, server_url: str, pairing_code: str) -> str:
    """'none' (keep the pairing), 'pair' (new pairing code) or 'url_without_code' (a paired
    PC pointed at another server without a new code: refused, the old tokens and policy
    secret must never be sent to a different server)."""
    if pairing_code:
        return "pair"
    if saved.get("paired") and server_url.rstrip("/") != str(saved.get("server_url") or "").rstrip("/"):
        return "url_without_code"
    return "none"


def commit_pairing(client, db_path: Optional[str] = None) -> None:
    """Writes the new identity again once the old agent is stopped: a token refresh the old
    agent saved while the new pairing was being made cannot leave a mix of both."""
    if not getattr(client, "device_id", ""):
        return
    from agent.core.agent_db import AgentDatabase, DEFAULT_AGENT_DB_PATH
    db = AgentDatabase(db_path or DEFAULT_AGENT_DB_PATH)
    db.save_device_credentials(
        device_id=client.device_id, child_id=client.child_id, access_token=client.access_token,
        refresh_token=client.refresh_token, server_url=client.server_url,
        policy_hmac_secret=client.device_secret,
        pinned_cert_fingerprint=client.pinned_cert_fingerprint or "")


def query_agent_health(timeout: float = 0.8) -> Optional[Dict]:
    """One read-only GET_AGENT_HEALTH round trip, or None when no agent answers."""
    from agent.ipc.pipe_protocol import IpcClient, IpcEnvelope
    try:
        resp = IpcClient().send_request(IpcEnvelope(msg_type="GET_AGENT_HEALTH"), timeout=timeout)
    except Exception:
        return None
    payload = getattr(resp, "payload", None)
    return dict(payload) if isinstance(payload, dict) else None


def describe_connection(saved: Dict, health: Optional[Dict], now: Optional[float] = None) -> Tuple[str, str, str]:
    """(tone, headline, detail) in Vietnamese for the status card and the tray dialog.
    tone: ok / warn / danger / idle. The text never relies on colour alone."""
    health = health or {}
    paired = bool(saved.get("paired") or health.get("enrolled"))
    host = saved.get("server_host") or health.get("server_host") or ""
    short = saved.get("device_short") or health.get("device_short") or ""
    parts = []
    if host:
        parts.append(f"Máy chủ: {host}")
    if short:
        parts.append(f"Mã thiết bị: …{short}")
    last = float(health.get("last_heartbeat_at") or 0)
    if last:
        ago = max(0, int((now or time.time()) - last))
        parts.append("Đồng bộ lần cuối: " + ("vừa xong" if ago < 60 else f"{ago // 60} phút trước"))
    detail = " · ".join(parts)
    if not health:
        if not paired:
            return "idle", "Chưa ghép đôi, Echo Kiddo chưa chạy", detail or "Nhập mã ghép đôi lấy ở Dashboard → Thiết bị."
        return "danger", "Echo Kiddo chưa chạy trên máy này", detail
    if health.get("unprotected_halt"):
        return "danger", "Tạm dừng bảo vệ: biểu tượng khay không hiện được", detail
    if not paired:
        if saved.get("revoked"):
            return "idle", "Bố mẹ đã gỡ thiết bị này khỏi Dashboard", "Nhập mã ghép đôi mới để kết nối lại."
        return "idle", "Chưa ghép đôi với Dashboard", "Nhập mã ghép đôi lấy ở Dashboard → Thiết bị."
    if health.get("server_online"):
        return "ok", "Đã kết nối với Dashboard", detail
    return "warn", "Đang chạy nhưng chưa kết nối được máy chủ", detail or "Agent sẽ tự thử lại."


def record_uninstall(db_path: Optional[str] = None) -> None:
    """Tells the parent's server that Echo Kiddo is being removed. Called while the agent
    (and its DNS proxy) still runs, so the server name still resolves."""
    if not system_changes_allowed():
        return
    try:
        from agent.core.agent_db import AgentDatabase, DEFAULT_AGENT_DB_PATH
        from agent.cleanup.ogk_cleanup import record_uninstall_event
        path = db_path or str(DEFAULT_AGENT_DB_PATH)
        if os.path.exists(path):
            record_uninstall_event(AgentDatabase(path))
    except Exception as e:
        logger.warning("Could not record the uninstall event: %s", e)


# ------------------------------------------------------------------ install folder removal
def remove_install_dir(path: str) -> bool:
    """Deletes our install folder. If this very process runs from it, a detached helper
    waits for this PID to exit first. Refuses any folder without our marker / exe."""
    if not system_changes_allowed() or not is_our_install_dir(path):
        return False
    running_inside = _is_under(os.path.abspath(sys.executable), path)
    if not running_inside:
        shutil.rmtree(path, ignore_errors=True)
        return not os.path.exists(path)
    script = (f"Wait-Process -Id {os.getpid()} -ErrorAction SilentlyContinue;"
              f"Start-Sleep -Milliseconds 500;"
              f"Remove-Item -LiteralPath {_ps_single_quote(path)} -Recurse -Force -ErrorAction SilentlyContinue")
    subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
                     creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                     cwd=os.environ.get("SystemRoot", "C:\\Windows"))
    return True
