"""Unified Windows executable entry point & GUI installer for EC - Echo Kiddo.

EchoKiddoSetup.exe (one file, asks for UAC once) shows the installer. The installed
EchoKiddo.exe (onedir build, starts instantly) is the same program with a command:
`agent`, `tray`, `cleanup`, `enroll`. The install steps live in agent/install_core.py.
"""
import ctypes
import logging
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from branding import APP_NAME
from agent import install_core as core
from agent.install_core import _ps_single_quote  # noqa: F401  (kept for older imports/tests)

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


def _apply_icon(win) -> None:
    from agent.ui.theme import apply_app_icon
    apply_app_icon(win)


def _show_standalone_message(kind: str, text: str) -> None:
    root = tk.Tk()
    root.withdraw()
    _apply_icon(root)
    try:
        if kind == "error":
            messagebox.showerror(APP_NAME, text, parent=root)
        else:
            messagebox.showinfo(APP_NAME, text, parent=root)
    finally:
        root.destroy()


def _saved_server_url() -> str:
    """Server URL of an existing pairing, so a reinstall without a pairing code keeps it
    (and its certificate pin) instead of falling back to 127.0.0.1."""
    if os.getenv("OGK_TESTING") == "1":
        return ""
    try:
        from agent.core.agent_db import AgentDatabase, DEFAULT_AGENT_DB_PATH
        if not os.path.exists(DEFAULT_AGENT_DB_PATH):
            return ""
        creds = AgentDatabase().get_device_credentials() or {}
        return str(creds.get("server_url") or "")
    except Exception:
        return ""


def _default_install_dir() -> str:
    """The folder of an existing install (registry), the folder this installed exe runs
    from, or C:\\Program Files\\EchoKiddo."""
    recorded = core.recorded_install_dir()
    if recorded:
        return recorded
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        if os.path.exists(os.path.join(exe_dir, core.INSTALL_MARKER)):
            return exe_dir  # the installed EchoKiddo.exe, not the setup's temp folder
    return core.DEFAULT_INSTALL_DIR


# ---------------------------------------------------------------------- installer window
INSTALL_STEPS = [
    ("check", "Kiểm tra thư mục cài đặt", 2),
    ("pair", "Ghép đôi với Dashboard", 10),
    ("stop", "Dừng phiên bản đang chạy", 6),
    ("copy", "Sao chép tệp ứng dụng", 47),
    ("register", "Phân quyền, lối tắt, tự khởi động", 10),
    ("launch", "Khởi chạy agent và biểu tượng khay", 15),
    ("online", "Kết nối Dashboard", 10),
]
UNINSTALL_STEPS = [
    ("stop", "Dừng Echo Kiddo", 25),
    ("restore", "Khôi phục DNS và trình duyệt", 45),
    ("unregister", "Xoá tác vụ và lối tắt", 15),
    ("files", "Xoá thư mục cài đặt", 15),
]


class StepList:
    """One row per step: a small dot (grey = waiting, blue = running, navy = done,
    amber = needs attention, red = failed). No emoji, same tokens as the dashboard."""

    def __init__(self, parent, theme):
        self.t = theme
        self.frame = tk.Frame(parent, bg=theme.PAPER)
        self.rows = {}

    def reset(self, steps) -> None:
        for child in self.frame.winfo_children():
            child.destroy()
        self.rows = {}
        t = self.t
        half = (len(steps) + 1) // 2
        for col in (0, 1):
            self.frame.grid_columnconfigure(col, weight=1, uniform="steps")
        for i, (key, label, _w) in enumerate(steps):
            row = tk.Frame(self.frame, bg=t.PAPER)
            row.grid(row=i % half, column=i // half, sticky="ew", pady=1, padx=(0, 10))
            dot = tk.Canvas(row, width=10, height=10, bg=t.PAPER, highlightthickness=0, bd=0)
            dot.pack(side="left", padx=(0, 8))
            name = tk.Label(row, text=label, font=t.ui_font(row, 9), fg=t.INK_3, bg=t.PAPER, anchor="w")
            name.pack(side="left")
            self.rows[key] = (dot, name)
            self.set(key, "wait")

    def set(self, key: str, state: str, note: str = "") -> None:
        if key not in self.rows:
            return
        t = self.t
        dot, name = self.rows[key]
        color, fg, weight = {
            "wait": (t.RULE_STRONG, t.INK_3, "normal"),
            "run": (t.ACCENT, t.INK, "bold"),
            "done": (t.INK, t.INK_2, "normal"),
            "skip": (t.RULE_STRONG, t.INK_3, "normal"),
            "warn": (t.AMBER, t.AMBER_INK, "normal"),
            "fail": (t.RED, t.RED_DEEP, "bold"),
        }[state]
        dot.delete("all")
        dot.create_oval(1, 1, 9, 9, fill=color, outline=color)
        name.configure(fg=fg, font=t.ui_font(name, 9, weight))


def run_installer_gui() -> int:
    if sys.platform == "win32" and not is_admin():
        if relaunch_as_admin():
            return 0
        _show_standalone_message("error", "Vui lòng chạy trình cài đặt với quyền Administrator.")
        return 1

    from agent.ui import theme as t

    root, body = t.make_window(
        f"Cài đặt {APP_NAME}", f"Cài đặt {APP_NAME}", topmost=False, width=580,
        subtitle="Agent bảo vệ minh bạch cho Windows. Biểu tượng Echo Kiddo luôn hiện ở khay "
                 "hệ thống để em biết ứng dụng đang chạy.")

    def field(label: str, var: tk.StringVar, hint: str = "", width: int = 0, parent=None):
        host = parent if parent is not None else body
        tk.Label(host, text=label, font=t.ui_font(host, 9, "bold"), fg=t.INK, bg=t.PAPER,
                 anchor="w").pack(fill="x")
        row = tk.Frame(host, bg=t.PAPER)
        row.pack(fill="x", pady=(3, 1))
        entry = tk.Entry(row, textvariable=var, font=t.ui_font(row, 10), relief="flat", bd=0,
                         bg=t.PAPER, fg=t.INK, insertbackground=t.INK, highlightthickness=1,
                         highlightbackground=t.RULE_STRONG, highlightcolor=t.ACCENT,
                         disabledbackground=t.LOCKED)
        if width:
            entry.configure(width=width)
            entry.pack(side="left", ipady=6)
        else:
            entry.pack(side="left", fill="x", expand=True, ipady=6)
        if hint:
            tk.Label(host, text=hint, font=t.ui_font(host, 8), fg=t.INK_3, bg=t.PAPER, anchor="w",
                     justify="left", wraplength=520).pack(fill="x")
        tk.Frame(host, height=6, bg=t.PAPER).pack()
        return row, entry

    dir_var = tk.StringVar(value=_default_install_dir())
    dir_row, dir_entry = field(
        "Thư mục cài đặt", dir_var,
        "Mặc định C:\\Program Files\\EchoKiddo. Chọn thư mục khác thì Echo Kiddo tạo thư mục "
        "con EchoKiddo bên trong; chỉ Administrator sửa được thư mục này.")

    def browse() -> None:
        current = core.normalize_install_dir(dir_var.get()) or core.DEFAULT_INSTALL_DIR
        start = os.path.dirname(current) if not os.path.isdir(current) else current
        picked = filedialog.askdirectory(parent=root, title="Chọn thư mục cài đặt Echo Kiddo",
                                         initialdir=start if os.path.isdir(start) else None,
                                         mustexist=False)
        if picked:
            dir_var.set(core.normalize_install_dir(picked))

    browse_btn = t.PillButton(dir_row, "Duyệt…", browse, style="quiet", height=34, pad_x=14)
    browse_btn.pack(side="left", padx=(8, 0))

    saved_server_url = _saved_server_url()
    server_var = tk.StringVar(value=saved_server_url or os.getenv("OGK_SERVER_URL", DEFAULT_SERVER_URL))
    _r, server_entry = field("Địa chỉ Server (URL Cloudflare Tunnel hoặc LAN)", server_var,
                             "127.0.0.1 chỉ dùng khi server chạy ngay trên máy này.")
    # Pairing code and certificate pin share one row (keeps the window under 768 px tall)
    pair_row = tk.Frame(body, bg=t.PAPER)
    pair_row.pack(fill="x")
    code_col = tk.Frame(pair_row, bg=t.PAPER)
    code_col.pack(side="left", anchor="n")
    pin_col = tk.Frame(pair_row, bg=t.PAPER)
    pin_col.pack(side="left", fill="x", expand=True, padx=(12, 0), anchor="n")
    code_var = tk.StringVar()
    _r, code_entry = field("Mã ghép đôi (8 ký tự)", code_var, width=14, parent=code_col)
    pin_var = tk.StringVar()
    _r, pin_entry = field("SHA-256 server lab (có thể để trống)", pin_var, parent=pin_col)
    tk.Label(body, text="Mã ghép đôi lấy ở Dashboard → Thiết bị; để trống nếu máy đã ghép đôi. "
             "SHA-256 nằm trong certs/pinned_cert.sha256 của server lab.",
             font=t.ui_font(body, 8), fg=t.INK_3, bg=t.PAPER, anchor="w", justify="left",
             wraplength=520).pack(fill="x", pady=(0, 8))

    # ---- progress panel
    panel = tk.Frame(body, bg=t.PAPER, highlightbackground=t.RULE, highlightthickness=1)
    panel.pack(fill="x", pady=(2, 12))
    inner = tk.Frame(panel, bg=t.PAPER)
    inner.pack(fill="x", padx=14, pady=10)
    head = tk.Frame(inner, bg=t.PAPER)
    head.pack(fill="x")
    status_var = tk.StringVar(value="Sẵn sàng cài đặt.")
    tk.Label(head, textvariable=status_var, font=t.ui_font(head, 9, "bold"), fg=t.INK, bg=t.PAPER,
             anchor="w", justify="left", wraplength=440).pack(side="left", fill="x", expand=True)
    pct_var = tk.StringVar(value="0%")
    tk.Label(head, textvariable=pct_var, font=t.ui_font(head, 9, "bold"), fg=t.ACCENT_DEEP,
             bg=t.PAPER).pack(side="right")
    bar = t.ProgressBar(inner, width=200, height=8)  # stretched by fill="x"
    bar.pack(fill="x", pady=(6, 8))
    steps_view = StepList(inner, t)
    steps_view.frame.pack(fill="x")
    steps_view.reset(INSTALL_STEPS)

    buttons = tk.Frame(body, bg=t.PAPER)
    buttons.pack(fill="x")
    install_btn = t.PillButton(buttons, "Cài đặt & khởi chạy", lambda: do_install())
    install_btn.pack(side="left")
    uninstall_btn = t.PillButton(buttons, "Gỡ cài đặt / khôi phục mạng", lambda: do_uninstall(), style="quiet")
    uninstall_btn.pack(side="left", padx=(8, 0))
    close_btn = t.PillButton(buttons, "Đóng", lambda: on_close(), style="quiet")
    close_btn.pack(side="right")

    state = {"busy": False, "steps": INSTALL_STEPS, "done": set(), "partial": {}}
    events: "queue.Queue" = queue.Queue()

    # ---- worker -> UI: only the Tk thread touches widgets (events are drained every 50 ms)
    def post(kind: str, *args) -> None:
        events.put((kind, args))

    def overall() -> float:
        total = sum(w for _k, _l, w in state["steps"]) or 1
        acc = 0.0
        for key, _label, w in state["steps"]:
            if key in state["done"]:
                acc += w
            else:
                acc += w * state["partial"].get(key, 0.0)
        return acc / total

    def refresh_bar(color=None) -> None:
        ratio = overall()
        bar.set(ratio, color)
        pct_var.set(f"{int(ratio * 100)}%")

    def drain() -> None:
        try:
            while True:
                kind, args = events.get_nowait()
                if kind == "step":
                    key, st, note = args
                    steps_view.set(key, st, note)
                    if st in ("done", "skip", "warn"):
                        state["done"].add(key)
                    label = dict((k, l) for k, l, _ in state["steps"]).get(key, "")
                    if st == "run":
                        status_var.set(f"{label}…")
                    elif note:
                        status_var.set(f"{label}: {note}.")
                    refresh_bar()
                elif kind == "partial":
                    key, ratio = args
                    state["partial"][key] = ratio
                    refresh_bar()
                elif kind == "status":
                    status_var.set(args[0])
                elif kind == "finish":
                    ok, message, title_text = args
                    set_busy(False)
                    status_var.set(title_text)
                    if ok:
                        refresh_bar()
                        messagebox.showinfo(APP_NAME, message, parent=root)
                    else:
                        bar.set(overall(), t.RED)
                        messagebox.showerror(APP_NAME, message, parent=root)
        except queue.Empty:
            pass
        root.after(50, drain)

    def set_busy(busy: bool) -> None:
        state["busy"] = busy
        for btn in (install_btn, uninstall_btn, close_btn, browse_btn):
            btn.set_enabled(not busy)
        for entry in (dir_entry, server_entry, pin_entry, code_entry):
            entry.configure(state="disabled" if busy else "normal")

    def begin(steps) -> None:
        state.update(steps=steps, done=set(), partial={})
        steps_view.reset(steps)
        bar.set(0.0)
        pct_var.set("0%")
        set_busy(True)

    def on_close() -> None:
        if state["busy"]:
            messagebox.showinfo(APP_NAME, "Echo Kiddo đang cài đặt, vui lòng đợi hoàn tất.", parent=root)
            return
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.bind("<Escape>", lambda e: on_close())

    # ---- install
    def do_install() -> None:
        if state["busy"]:
            return
        install_dir = core.normalize_install_dir(dir_var.get())
        server_url = server_var.get().strip().rstrip("/")
        pairing_code = code_var.get().strip().upper()
        pin = pin_var.get().strip()
        problem = core.validate_install_dir(install_dir)
        if problem:
            messagebox.showwarning(APP_NAME, problem, parent=root)
            return
        if pin and not pairing_code:
            messagebox.showwarning(APP_NAME, "Nhập mã ghép đôi để lưu dấu vân tay của server.", parent=root)
            return
        if not server_url.startswith(("http://", "https://")):
            messagebox.showwarning(APP_NAME, "URL Server phải bắt đầu bằng http:// hoặc https://", parent=root)
            return
        dir_var.set(install_dir)
        begin(INSTALL_STEPS)
        threading.Thread(target=_install_worker, args=(install_dir, server_url, pairing_code, pin),
                         daemon=True, name="installer").start()

    def _install_worker(install_dir: str, server_url: str, pairing_code: str, pin: str) -> None:
        current = "check"
        try:
            post("step", "check", "run", "")
            src, is_folder = core.payload_source()
            previous_dir = core.recorded_install_dir()
            post("step", "check", "done", "")

            current = "pair"
            if pairing_code:
                post("step", "pair", "run", "")
                from agent.service.win_service import pair_device
                pair_device(code=pairing_code, server_url=server_url, pinned_cert_fingerprint=pin)
                post("step", "pair", "done", "đã ghép đôi")
            else:
                # Re-install of a paired device: keep its identity. The URL is written only
                # when it was really changed, because a new URL also drops the saved pin.
                if server_url.rstrip("/") != saved_server_url.rstrip("/"):
                    from agent.core.agent_db import AgentDatabase
                    AgentDatabase().save_device_credentials(server_url=server_url)
                post("step", "pair", "skip", "giữ ghép đôi cũ")

            current = "stop"
            post("step", "stop", "run", "")
            stopped = core.stop_running_processes()
            post("step", "stop", "done", f"{stopped} tiến trình" if stopped else "không có")

            current = "copy"
            post("step", "copy", "run", "")
            if src:
                # Staged: the running install is replaced only once the new copy is complete
                count = core.install_payload(src, is_folder, install_dir,
                                             on_progress=lambda r: post("partial", "copy", r))
                post("step", "copy", "done", f"{count} tệp" if count else "đã có sẵn")
                target_exe = os.path.join(install_dir, core.EXE_NAME)
            else:
                target_exe = None
                post("step", "copy", "skip", "chế độ phát triển")

            current = "register"
            post("step", "register", "run", "")
            if target_exe:
                core.setup_scheduled_task(target_exe)
                core.create_shortcuts(target_exe)
                core.record_install(install_dir, target_exe)
                if previous_dir and os.path.normcase(previous_dir) != os.path.normcase(install_dir):
                    core.remove_install_dir(previous_dir)  # moved with Browse: no copy left behind
                post("step", "register", "done", "")
            else:
                post("step", "register", "skip", "chế độ phát triển")

            current = "launch"
            if not target_exe:
                post("step", "launch", "skip", "")
                post("step", "online", "skip", "")
                post("finish", True, "Đã kiểm tra cấu hình (chế độ phát triển, không cài file).",
                     "Hoàn tất.")
                return
            post("step", "launch", "run", "")
            core.start_agent(target_exe)

            seen = {"tray": False, "online": False}

            def on_health(h: dict) -> None:
                if h.get("agent_running"):
                    post("partial", "launch", 0.5)
                if h.get("tray_registered") and not seen["tray"]:
                    seen["tray"] = True
                    post("step", "launch", "done", "biểu tượng đã hiện")
                    post("step", "online", "run", "")
                if h.get("server_online") and not seen["online"]:
                    seen["online"] = True
                    post("step", "online", "done", "trực tuyến")

            health = core.wait_for_agent(45.0, on_health)
            if not seen["tray"]:
                if health.get("unprotected_halt"):
                    raise RuntimeError("Biểu tượng khay hệ thống không hiển thị được nên Echo Kiddo "
                                       "đã tạm dừng bảo vệ (không chạy ẩn).")
                post("step", "launch", "warn", "chưa xác nhận")
            current = "online"
            if not seen["online"]:
                if not health.get("enrolled"):
                    post("step", "online", "warn", "chưa ghép đôi")
                else:
                    post("step", "online", "warn", "sẽ tự thử lại")

            if seen["tray"] and seen["online"]:
                message = (f"Cài đặt thành công!\n\nĐã cài tại:\n{install_dir}\n\n"
                           "Biểu tượng Echo Kiddo đã hiện ở khay hệ thống và thiết bị đã "
                           "trực tuyến trên Dashboard.")
            else:
                message = (f"Đã cài tại:\n{install_dir}\n\n"
                           + ("Biểu tượng Echo Kiddo đã hiện ở khay hệ thống.\n" if seen["tray"] else
                              "Biểu tượng khay chưa xác nhận kịp; agent sẽ tiếp tục thử.\n")
                           + ("Thiết bị chưa ghép đôi: nhập mã ghép đôi để quản lý từ Dashboard."
                              if not health.get("enrolled") else
                              "Chưa kết nối được Dashboard; agent tự thử lại sau vài giây."))
            post("finish", True, message, "Hoàn tất.")
        except Exception as exc:
            post("step", current, "fail", "lỗi")
            post("finish", False, str(exc), f"Lỗi: {exc}")

    # ---- uninstall
    def do_uninstall() -> None:
        if state["busy"]:
            return
        if not messagebox.askyesno(APP_NAME, "Bạn có chắc muốn gỡ Echo Kiddo và khôi phục nguyên "
                                   "trạng mạng/DNS?", parent=root):
            return
        target = core.recorded_install_dir() or core.normalize_install_dir(dir_var.get())
        begin(UNINSTALL_STEPS)
        threading.Thread(target=_uninstall_worker, args=(target,), daemon=True, name="uninstaller").start()

    def _uninstall_worker(install_dir: str) -> None:
        current = "stop"
        try:
            post("step", "stop", "run", "")
            core.remove_scheduled_task()   # first: nothing may restart the agent after this
            core.stop_running_processes()
            post("step", "stop", "done", "")
            current = "restore"
            post("step", "restore", "run", "")
            from agent.cleanup.ogk_cleanup import perform_clean_rollback
            ok = perform_clean_rollback(force=True, remove_service=True, delete_data_dir=True)
            post("step", "restore", "done" if ok else "warn", "" if ok else "xem nhật ký")
            current = "unregister"
            post("step", "unregister", "run", "")
            if ok:
                core.remove_shortcuts()
                core.remove_install_record()
                post("step", "unregister", "done", "")
            else:
                # Keep the uninstall shortcut / Apps & features entry for a second attempt
                post("step", "unregister", "warn", "giữ để thử lại")
            current = "files"
            post("step", "files", "run", "")
            removed = ok and core.remove_install_dir(install_dir)
            post("step", "files", "done" if removed else "skip", "" if removed else "giữ lại")
            post("finish", ok, "Đã khôi phục DNS, trình duyệt và dọn sạch dữ liệu Echo Kiddo." if ok else
                 "Đã gỡ Echo Kiddo nhưng khôi phục mạng gặp lỗi. Chạy lại Gỡ cài đặt với quyền Administrator.",
                 "Đã gỡ cài đặt." if ok else "Gỡ cài đặt chưa trọn vẹn.")
        except Exception as exc:
            post("step", current, "fail", "lỗi")
            post("finish", False, str(exc), f"Lỗi khi gỡ: {exc}")

    t.center(root)
    # Fixed size from the first layout: notes appearing next to steps must not make the
    # window jump wider halfway through an install
    root.update_idletasks()
    root.geometry(f"{root.winfo_width()}x{root.winfo_height()}")
    root.after(50, drain)
    root.mainloop()
    return 0


def run_cleanup_cli() -> int:
    if sys.platform == "win32" and not is_admin():
        if relaunch_as_admin():
            return 0
        if getattr(sys, "frozen", False):
            _show_standalone_message("error", "Vui lòng chạy công cụ gỡ cài đặt với quyền Administrator.")
        return 1
    install_dir = core.recorded_install_dir()
    if not install_dir and getattr(sys, "frozen", False):
        install_dir = os.path.dirname(os.path.abspath(sys.executable))
    core.remove_scheduled_task()   # first: nothing may restart the agent after this
    core.stop_running_processes()
    from agent.cleanup.ogk_cleanup import perform_clean_rollback
    ok = perform_clean_rollback(force=True, remove_service=True, delete_data_dir=True)
    if ok:
        # Only once the network is back: otherwise keep the tools for a second attempt
        core.remove_shortcuts()
        core.remove_install_record()
        if install_dir:
            core.remove_install_dir(install_dir)  # waits for this process to exit if needed
    if getattr(sys, "frozen", False):
        _show_standalone_message(
            "info" if ok else "error",
            "Đã khôi phục DNS & dọn dẹp Echo Kiddo!" if ok else "Quá trình dọn dẹp gặp lỗi, vui lòng chạy với quyền Admin.",
        )
    return 0 if ok else 1


def _log_file_for(cmd: str) -> str:
    """The windowed build has no console, so without a file nothing could be debugged on
    the child's PC. INFO level only: exe names and server state, never visited domains."""
    if cmd == "agent":
        return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "OGK", "logs", "agent.log")
    if cmd == "tray":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "EchoKiddo", "tray.log")
    return os.path.join(os.environ.get("TEMP", "."), "EchoKiddoSetup.log")


def _setup_logging(cmd: str) -> None:
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    handlers = []
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler())
    if getattr(sys, "frozen", False):
        try:
            from logging.handlers import RotatingFileHandler
            path = _log_file_for(cmd)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            handlers.append(RotatingFileHandler(path, maxBytes=1_000_000, backupCount=2, encoding="utf-8"))
        except OSError:
            pass  # logging must never stop the agent or the tray from starting
    logging.basicConfig(level=logging.INFO, format=fmt, handlers=handlers or None)


def main() -> int:
    args = sys.argv[1:]
    _setup_logging(args[0].lower() if args else "setup")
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
        return run_cleanup_cli()

    from agent.service.win_service import main as service_main
    return service_main(args)


if __name__ == "__main__":
    sys.exit(main())
