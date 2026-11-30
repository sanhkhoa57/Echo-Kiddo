"""Unified Windows executable entry point & GUI installer for EC - Echo Kiddo."""
import ctypes
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from branding import APP_NAME

INSTALL_DIR = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "EchoKiddo")
INSTALLED_EXE = os.path.join(INSTALL_DIR, "EchoKiddo.exe")
TASK_NAME = "EchoKiddoAgent"
DEFAULT_SERVER_URL = "https://127.0.0.1:8000"


def is_admin() -> bool:
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Request UAC elevation on Windows. Returns True if elevated launch was triggered."""
    if sys.platform != "win32":
        return False
    params = subprocess.list2cmdline(sys.argv[1:])
    if not getattr(sys, "frozen", False):
        params = f'"{os.path.abspath(__file__)}" {params}'.strip()
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return int(rc) > 32


def _ps_single_quote(value: str) -> str:
    """Escapes a string safely for PowerShell single-quoted literals."""
    return "'" + value.replace("'", "''") + "'"


def _get_desktop_dir() -> str:
    """Returns the user's real Desktop folder (handles OneDrive folder redirection)."""
    if sys.platform == "win32":
        try:
            buf = ctypes.create_unicode_buffer(260)
            # CSIDL_DESKTOPDIRECTORY = 0x0010
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x0010, None, 0, buf) == 0 and buf.value:
                return buf.value
        except Exception:
            pass
    return os.path.join(os.path.expanduser("~"), "Desktop")


def _create_shortcut(target_exe: str, arguments: str, shortcut_path: str, description: str) -> None:
    """Create a Windows .lnk shortcut via PowerShell WScript.Shell."""
    ps_script = (
        f"$s=(New-Object -COM WScript.Shell).CreateShortcut({_ps_single_quote(shortcut_path)});"
        f"$s.TargetPath={_ps_single_quote(target_exe)};"
        f"$s.Arguments={_ps_single_quote(arguments)};"
        f"$s.WorkingDirectory={_ps_single_quote(os.path.dirname(target_exe))};"
        f"$s.Description={_ps_single_quote(description)};"
        f"$s.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=False,
    )


def _remove_desktop_shortcuts() -> None:
    desktop = _get_desktop_dir()
    for name in ("Echo Kiddo.lnk", "Gỡ Echo Kiddo.lnk"):
        path = os.path.join(desktop, name)
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass


def _setup_scheduled_task(exe_path: str) -> None:
    """Register EchoKiddoAgent to start automatically at user logon with highest privileges."""
    subprocess.run(
        [
            "schtasks", "/Create", "/F",
            "/TN", TASK_NAME,
            "/TR", f'"{exe_path}" agent',
            "/SC", "ONLOGON",
            "/RL", "HIGHEST",
        ],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        capture_output=True,
        check=True,
    )


def _remove_scheduled_task() -> None:
    subprocess.run(
        ["schtasks", "/Delete", "/F", "/TN", TASK_NAME],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        capture_output=True,
        check=False,
    )


def _stop_running_processes() -> None:
    """Best-effort stop of previously installed EchoKiddo.exe background processes."""
    if sys.platform != "win32":
        return
    current_pid = os.getpid()
    ps_cmd = (
        f'Get-Process -Name "EchoKiddo" -ErrorAction SilentlyContinue '
        f'| Where-Object {{ $_.Id -ne {current_pid} }} '
        f'| Stop-Process -Force -ErrorAction SilentlyContinue'
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_cmd],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        check=False,
    )


def _show_standalone_message(kind: str, text: str) -> None:
    root = tk.Tk()
    root.withdraw()
    try:
        if kind == "error":
            messagebox.showerror(APP_NAME, text, parent=root)
        else:
            messagebox.showinfo(APP_NAME, text, parent=root)
    finally:
        root.destroy()


def run_installer_gui() -> int:
    if sys.platform == "win32" and not is_admin():
        if relaunch_as_admin():
            return 0
        _show_standalone_message("error", "Vui lòng chạy trình cài đặt với quyền Administrator.")
        return 1

    root = tk.Tk()
    root.title(f"Cài đặt {APP_NAME}")
    root.geometry("500x450")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=20)
    frame.pack(fill="both", expand=True)

    ttk.Label(frame, text=f"Cài đặt {APP_NAME}", font=("Segoe UI", 14, "bold")).pack(anchor="w")
    ttk.Label(
        frame,
        text="Cài đặt Agent bảo vệ & Khay hệ thống minh bạch cho Windows.",
        foreground="#555555",
    ).pack(anchor="w", pady=(2, 14))

    ttk.Label(frame, text="Địa chỉ Server (URL Cloudflare Tunnel hoặc LAN):", font=("Segoe UI", 9, "bold")).pack(anchor="w")
    server_var = tk.StringVar(value=os.getenv("OGK_SERVER_URL", DEFAULT_SERVER_URL))
    ttk.Entry(frame, textvariable=server_var, width=56).pack(fill="x", pady=(4, 12))
    ttk.Label(frame, text="127.0.0.1 chỉ dùng khi server chạy ngay trên máy này.").pack(anchor="w")

    ttk.Label(frame, text="SHA-256 khi ghép đôi với server lab (certs/pinned_cert.sha256):").pack(anchor="w")
    pin_var = tk.StringVar()
    ttk.Entry(frame, textvariable=pin_var).pack(fill="x", pady=(4, 12))

    ttk.Label(frame, text="Mã ghép đôi 8 ký tự (lấy từ Dashboard -> Thiết bị, có thể để trống):", font=("Segoe UI", 9, "bold")).pack(anchor="w")
    code_var = tk.StringVar()
    ttk.Entry(frame, textvariable=code_var, width=30).pack(fill="x", pady=(4, 14))

    status_var = tk.StringVar(value="Sẵn sàng cài đặt.")
    ttk.Label(frame, textvariable=status_var, foreground="#1e40af", wraplength=430).pack(anchor="w", pady=(0, 14))

    btn_frame = ttk.Frame(frame)
    btn_frame.pack(fill="x", pady=(4, 0))

    install_btn = ttk.Button(btn_frame, text="Cài đặt & Khởi chạy")
    uninstall_btn = ttk.Button(btn_frame, text="Gỡ cài đặt / Khôi phục mạng")
    install_btn.pack(side="left", padx=(0, 8))
    uninstall_btn.pack(side="left")

    def set_busy(busy: bool) -> None:
        state = "disabled" if busy else "normal"
        install_btn.config(state=state)
        uninstall_btn.config(state=state)

    def do_install() -> None:
        server_url = server_var.get().strip().rstrip("/")
        pairing_code = code_var.get().strip().upper()
        pin = pin_var.get().strip()
        if pin and not pairing_code:
            messagebox.showwarning(APP_NAME, "Nhập mã ghép đôi để lưu dấu vân tay của server.")
            return
        if not server_url.startswith(("http://", "https://")):
            messagebox.showwarning(APP_NAME, "URL Server phải bắt đầu bằng http:// hoặc https://")
            return

        set_busy(True)
        status_var.set("Đang dừng tiến trình cũ và sao chép file cài đặt...")

        def _worker() -> None:
            try:
                if pairing_code:
                    root.after(0, lambda: status_var.set("Đang ghép đôi thiết bị với Server..."))
                    from agent.service.win_service import pair_device
                    pair_device(code=pairing_code, server_url=server_url, pinned_cert_fingerprint=pin)

                _stop_running_processes()
                time.sleep(0.5)
                os.makedirs(INSTALL_DIR, exist_ok=True)
                target_exe = INSTALLED_EXE
                if getattr(sys, "frozen", False):
                    if os.path.abspath(sys.executable).lower() != os.path.abspath(target_exe).lower():
                        shutil.copy2(sys.executable, target_exe)
                else:
                    target_exe = os.path.abspath(__file__)

                if not pairing_code:
                    # Persist updated server_url even when re-installing an already-paired device
                    from agent.core.agent_db import AgentDatabase
                    AgentDatabase().save_device_credentials(server_url=server_url)

                root.after(0, lambda: status_var.set("Đang cấu hình tự khởi động cùng Windows..."))
                if getattr(sys, "frozen", False):
                    _setup_scheduled_task(target_exe)
                    desktop = _get_desktop_dir()
                    _create_shortcut(target_exe, "tray", os.path.join(desktop, "Echo Kiddo.lnk"), f"Mở {APP_NAME}")
                    _create_shortcut(target_exe, "cleanup", os.path.join(desktop, "Gỡ Echo Kiddo.lnk"), "Khôi phục mạng & gỡ cài đặt")

                    subprocess.Popen(
                        [target_exe, "agent"],
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    time.sleep(0.5)
                    subprocess.Popen(
                        [target_exe, "tray"],
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )

                def _done() -> None:
                    set_busy(False)
                    status_var.set(f"Hoàn tất! Đã cài vào {INSTALL_DIR} và khởi chạy.")
                    messagebox.showinfo(APP_NAME, f"Cài đặt thành công!\n\nỨng dụng đã được cài tại:\n{INSTALL_DIR}\n\nBiểu tượng Echo Kiddo sẽ xuất hiện ở khay hệ thống (góc dưới bên phải).")

                root.after(0, _done)
            except Exception as exc:
                err_msg = str(exc)

                def _err() -> None:
                    set_busy(False)
                    status_var.set(f"Lỗi: {err_msg}")
                    messagebox.showerror(APP_NAME, err_msg)

                root.after(0, _err)

        threading.Thread(target=_worker, daemon=True).start()

    def do_uninstall() -> None:
        if not messagebox.askyesno(APP_NAME, "Bạn có chắc muốn gỡ Echo Kiddo và khôi phục nguyên trạng mạng/DNS?"):
            return
        set_busy(True)
        status_var.set("Đang dừng Agent và khôi phục cài đặt mạng...")

        def _worker() -> None:
            try:
                _stop_running_processes()
                _remove_scheduled_task()
                _remove_desktop_shortcuts()
                from agent.cleanup.ogk_cleanup import perform_clean_rollback
                perform_clean_rollback(force=True, remove_service=True, delete_data_dir=True)

                def _done() -> None:
                    set_busy(False)
                    status_var.set("Đã gỡ cài đặt và khôi phục sạch sẽ 100%.")
                    messagebox.showinfo(APP_NAME, "Đã khôi phục DNS, trình duyệt và dọn sạch dữ liệu Echo Kiddo.")
                root.after(0, _done)
            except Exception as exc:
                err_msg = str(exc)

                def _err() -> None:
                    set_busy(False)
                    status_var.set(f"Lỗi khi gỡ: {err_msg}")
                    messagebox.showerror(APP_NAME, err_msg)

                root.after(0, _err)

        threading.Thread(target=_worker, daemon=True).start()

    install_btn.config(command=do_install)
    uninstall_btn.config(command=do_uninstall)
    root.mainloop()
    return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = sys.argv[1:]
    if not args:
        return run_installer_gui()

    cmd = args[0].lower()
    if cmd == "agent":
        from agent.service.win_service import main as service_main
        return service_main(["run"] + args[1:])
    if cmd == "enroll":
        from agent.service.win_service import main as service_main
        return service_main(["enroll"] + args[1:])
    if cmd == "tray":
        from agent.ui.tray_app import main as tray_main
        return tray_main()
    if cmd == "cleanup":
        if sys.platform == "win32" and not is_admin():
            if relaunch_as_admin():
                return 0
            if getattr(sys, "frozen", False):
                _show_standalone_message("error", "Vui lòng chạy công cụ gỡ cài đặt với quyền Administrator.")
            return 1
        _stop_running_processes()
        _remove_scheduled_task()
        _remove_desktop_shortcuts()
        from agent.cleanup.ogk_cleanup import perform_clean_rollback
        ok = perform_clean_rollback(force=True, remove_service=True, delete_data_dir=True)
        if getattr(sys, "frozen", False):
            _show_standalone_message(
                "info" if ok else "error",
                "Đã khôi phục DNS & dọn dẹp Echo Kiddo!" if ok else "Quá trình dọn dẹp gặp lỗi, vui lòng chạy với quyền Admin.",
            )
        return 0 if ok else 1

    from agent.service.win_service import main as service_main
    return service_main(args)


if __name__ == "__main__":
    sys.exit(main())
