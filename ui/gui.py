"""Graphical interface for the Secure Communication Suite (Member 6).

The window has three tabs: Account (register, password login, RSA key
enrollment and challenge-response login), Chat (talk to the server through
SecureClient) and Crypto Demos (the same demos as the command-line menu).

The logic lives in ``Controller`` and has no widgets, so it is tested without a
display. ``App`` only reads the form fields, calls the controller and shows the
result. Slow work (RSA key generation, demos, network calls) runs on a worker
thread so the window never freezes.

Passwords are typed into masked fields and never shown or logged. RSA private
keys stay in memory and are never displayed or saved.
"""

import contextlib
import os
import queue
import socket
import threading
import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from ui import demos
from ui.session import Controller, Result

# Colors and fonts -----------------------------------------------------------

BG = "#f3f5fa"
CARD = "#ffffff"
HEADER = "#1b2540"
ACCENT = "#3b6df0"
ACCENT_DARK = "#2a54c4"
TEXT = "#1d2433"
MUTED = "#6b7490"
GOOD = "#1a8a4a"
BAD = "#c93636"
WARN_BG = "#fff4d6"
WARN_FG = "#7a5600"

FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_MONO = ("Consolas", 10)

NOTICE = "Verified connections use encrypted TCP. Standalone demos use temporary keys."


# Window ----------------------------------------------------------------------

AsyncRunner = Callable[[Callable[[], object], Callable[[object], None]], None]


class App(tk.Tk):
    """The main window."""

    def __init__(self, controller: Controller, run_async: AsyncRunner | None = None):
        super().__init__()
        self.controller = controller
        self._run_async = run_async or self._thread_async
        self._results: queue.Queue = queue.Queue()
        self._busy = 0
        self._closing = False
        self._interrupt_pending = False

        self.title("Secure Communication Suite")
        self.geometry("980x800")
        self.minsize(900, 760)
        self.configure(bg=BG)

        self._build_style()
        self._build_header()
        trust = ttk.Frame(self)
        trust.pack(fill="x", padx=18, pady=6)
        ttk.Label(trust, text=f"{controller.host}:{controller.port}    Trusted fingerprint").pack(side="left")
        self.pin = ttk.Entry(trust)
        self.pin.pack(side="left", fill="x", expand=True, padx=8)
        self.pin.insert(0, controller.fingerprint or os.getenv("SCS_SERVER_FINGERPRINT", ""))
        ttk.Button(trust, text="Disconnect", command=self.disconnect).pack(side="right")
        self._build_footer()  # packed before the notebook so it is never squeezed out
        self._build_notebook()

        self.protocol("WM_DELETE_WINDOW", self._close)
        self._poll_id = self.after(50, self._poll_results)
        self._refresh_state()
        self.reconnect()

    # Background work

    def _thread_async(self, work, done) -> None:
        def target():
            try:
                outcome = (work(), None)
            except Exception:  # Report on Tk thread without reflecting sensitive values.
                outcome = (None, True)
            self._results.put((done, outcome))

        threading.Thread(target=target, daemon=True).start()

    def _poll_results(self) -> None:
        try:
            while True:
                done, (value, error) = self._results.get_nowait()
                if error is not None:
                    self._set_status("Operation failed. Check connection and input.", ok=False)
                    self._refresh_state()
                    self._set_busy(-1)
                    for button in (self.reconnect_button, self.send_button, self.run_button):
                        button.state(["!disabled"])
                else:
                    done(value)
        except queue.Empty:
            pass
        if self._closing and not self._busy:
            self._finish_close()
            return
        if self._interrupt_pending:
            self._interrupt()
        self._poll_id = self.after(50, self._poll_results)

    def _async(self, work, done) -> None:
        if self._busy or self._closing:
            return
        self._set_busy(+1)

        def finish(value):
            self._set_busy(-1)
            done(value)
            self._refresh_state()

        self._run_async(work, finish)

    def _set_busy(self, delta: int) -> None:
        self._busy = max(0, self._busy + delta)
        self.config(cursor="watch" if self._busy else "")

    # Styling

    def _build_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", font=FONT, background=BG, foreground=TEXT)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT)
        style.configure("Muted.TLabel", background=CARD, foreground=MUTED)
        style.configure("Heading.TLabel", background=CARD, font=FONT_BOLD)
        style.configure("TLabel", background=BG)
        style.configure(
            "TEntry", fieldbackground="#ffffff", padding=6, bordercolor="#c9d0e4"
        )
        style.configure(
            "Accent.TButton",
            background=ACCENT, foreground="#ffffff", padding=(14, 7),
            font=FONT_BOLD, borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("active", ACCENT_DARK), ("disabled", "#9db3ee")],
        )
        style.configure(
            "Plain.TButton",
            background="#e4e9f6", foreground=TEXT, padding=(14, 7), borderwidth=0,
        )
        style.map("Plain.TButton", background=[("active", "#d3dbf0")])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(20, 9), font=FONT_BOLD)
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD), ("!selected", "#dfe5f4")],
            foreground=[("selected", ACCENT), ("!selected", MUTED)],
        )

    def _build_header(self) -> None:
        bar = tk.Frame(self, bg=HEADER)
        bar.pack(fill="x")

        left = tk.Frame(bar, bg=HEADER)
        left.pack(side="left", padx=20, pady=14)
        tk.Label(
            left, text="Secure Communication Suite", bg=HEADER, fg="#ffffff",
            font=FONT_TITLE,
        ).pack(anchor="w")
        tk.Label(
            left, text="CSE461 Cryptography and Security", bg=HEADER, fg="#9fb0d8",
            font=("Segoe UI", 9),
        ).pack(anchor="w")

        right = tk.Frame(bar, bg=HEADER)
        right.pack(side="right", padx=20, pady=(10, 14))
        self.connection_label = tk.Label(right, bg=HEADER, font=FONT_BOLD)
        self.connection_label.pack(anchor="e")
        self.user_label = tk.Label(right, bg=HEADER, fg="#c9d4f2", font=FONT)
        self.user_label.pack(anchor="e")

        buttons = tk.Frame(right, bg=HEADER)
        buttons.pack(anchor="e", pady=(4, 0))
        self.reconnect_button = ttk.Button(
            buttons, text="Reconnect", style="Plain.TButton", command=self.reconnect
        )
        self.reconnect_button.pack(side="left", padx=(0, 6))
        self.signout_button = ttk.Button(
            buttons, text="Sign out", style="Plain.TButton", command=self.sign_out
        )
        self.signout_button.pack(side="left")

    def _build_footer(self) -> None:
        tk.Label(
            self, text=NOTICE, bg=WARN_BG, fg=WARN_FG, font=("Segoe UI", 9),
            pady=6,
        ).pack(fill="x", side="bottom")
        # Status line for every tab, just above the warning.
        self.status_label = tk.Label(
            self, text="", bg=BG, fg=MUTED, font=FONT_BOLD, anchor="w",
            wraplength=900, justify="left", padx=18, pady=6,
        )
        self.status_label.pack(fill="x", side="bottom")

    def _build_notebook(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(14, 10))
        self.account_tab = ttk.Frame(self.notebook)
        self.chat_tab = ttk.Frame(self.notebook)
        self.demo_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.account_tab, text="Account")
        self.notebook.add(self.chat_tab, text="Chat")
        self.notebook.add(self.demo_tab, text="Crypto Demos")
        self._build_account_tab()
        self._build_chat_tab()
        self._build_demo_tab()

    # Account tab

    def _card(self, parent, title: str, subtitle: str) -> ttk.Frame:
        card = ttk.Frame(parent, style="Card.TFrame", padding=(18, 14))
        ttk.Label(card, text=title, style="Heading.TLabel", font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(card, text=subtitle, style="Muted.TLabel", wraplength=340).pack(
            anchor="w", pady=(2, 12)
        )
        return card

    def _field(self, parent, label: str, variable: tk.StringVar, secret=False):
        ttk.Label(parent, text=label, style="Card.TLabel").pack(anchor="w")
        entry = ttk.Entry(parent, textvariable=variable, show="\u2022" if secret else "")
        entry.pack(fill="x", pady=(2, 8))
        return entry

    def _build_account_tab(self) -> None:
        tab = self.account_tab
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)

        self.login_user = tk.StringVar()
        self.login_pass = tk.StringVar()
        self.reg_user = tk.StringVar()
        self.reg_pass = tk.StringVar()
        self.reg_confirm = tk.StringVar()

        signin = self._card(
            tab, "Sign in",
            "Use your password, or the RSA key you enrolled for this account.",
        )
        signin.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=12)
        self._field(signin, "Username", self.login_user)
        password_entry = self._field(signin, "Password", self.login_pass, secret=True)
        password_entry.bind("<Return>", lambda event: self.do_login_password())
        self.signin_button = ttk.Button(
            signin, text="Sign in with password", style="Accent.TButton",
            command=self.do_login_password,
        )
        self.signin_button.pack(fill="x", pady=(4, 6))
        ttk.Button(
            signin, text="Sign in with RSA key", style="Plain.TButton",
            command=self.do_login_challenge,
        ).pack(fill="x", pady=(0, 6))
        ttk.Separator(signin).pack(fill="x", pady=6)
        ttk.Label(
            signin,
            text="New key? Fill in username and password, then enroll.",
            style="Muted.TLabel", wraplength=340,
        ).pack(anchor="w", pady=(0, 6))
        ttk.Button(
            signin, text="Enroll RSA key", style="Plain.TButton",
            command=self.do_enroll_key,
        ).pack(fill="x")

        create = self._card(
            tab, "Create account",
            "Passwords are stored as salted PBKDF2 hashes, never in plain form.",
        )
        create.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=12)
        self._field(create, "Choose a username", self.reg_user)
        self._field(create, "Choose a password", self.reg_pass, secret=True)
        confirm_entry = self._field(create, "Confirm password", self.reg_confirm, secret=True)
        confirm_entry.bind("<Return>", lambda event: self.do_register())
        ttk.Button(
            create, text="Create account", style="Accent.TButton",
            command=self.do_register,
        ).pack(fill="x", pady=(4, 0))

    # Chat tab

    def _build_chat_tab(self) -> None:
        tab = self.chat_tab
        tab.rowconfigure(0, weight=1)
        tab.columnconfigure(0, weight=1)

        holder = ttk.Frame(tab, style="Card.TFrame", padding=10)
        holder.grid(row=0, column=0, sticky="nsew", padx=12, pady=(12, 6))
        holder.rowconfigure(0, weight=1)
        holder.columnconfigure(0, weight=1)

        self.chat_log = tk.Text(
            holder, wrap="word", state="disabled", bg=CARD, fg=TEXT, relief="flat",
            font=FONT, padx=8, pady=6, borderwidth=0,
        )
        scroll = ttk.Scrollbar(holder, command=self.chat_log.yview)
        self.chat_log.configure(yscrollcommand=scroll.set)
        self.chat_log.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.chat_log.tag_configure("me", foreground=ACCENT, font=FONT_BOLD)
        self.chat_log.tag_configure("server", foreground=GOOD, font=FONT_BOLD)
        self.chat_log.tag_configure("system", foreground=MUTED, font=("Segoe UI", 9, "italic"))
        self.chat_log.tag_configure("error", foreground=BAD)

        row = ttk.Frame(tab)
        row.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 12))
        row.columnconfigure(0, weight=1)
        self.chat_text = tk.StringVar()
        entry = ttk.Entry(row, textvariable=self.chat_text)
        entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        entry.bind("<Return>", lambda event: self.do_send())
        self.send_button = ttk.Button(
            row, text="Send", style="Accent.TButton", command=self.do_send
        )
        self.send_button.grid(row=0, column=1)
        self._chat_note("Sign in on the Account tab to start chatting.")

    def _chat_note(self, text: str, tag: str = "system") -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", text + "\n", tag)
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

    def _chat_line(self, who: str, text: str, tag: str) -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", f"{who}: ", tag)
        self.chat_log.insert("end", text + "\n")
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

    # Demo tab

    def _build_demo_tab(self) -> None:
        tab = self.demo_tab
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(0, weight=1)

        side = ttk.Frame(tab, style="Card.TFrame", padding=14)
        side.grid(row=0, column=0, sticky="ns", padx=(12, 6), pady=12)
        ttk.Label(side, text="Pick a demo", style="Heading.TLabel").pack(anchor="w", pady=(0, 8))

        self.demo_list = tk.Listbox(
            side, activestyle="none", exportselection=False, font=FONT,
            relief="flat", highlightthickness=1, highlightbackground="#c9d0e4",
            selectbackground=ACCENT, selectforeground="#ffffff", width=42, height=7,
        )
        for title, _ in demos.DEMOS:
            self.demo_list.insert("end", title)
        self.demo_list.selection_set(0)
        self.demo_list.pack(fill="x")

        ttk.Label(side, text="Text to use (optional)", style="Card.TLabel").pack(
            anchor="w", pady=(14, 0)
        )
        self.demo_text = tk.StringVar()
        ttk.Entry(side, textvariable=self.demo_text).pack(fill="x", pady=(2, 12))
        self.run_button = ttk.Button(
            side, text="Run demo", style="Accent.TButton", command=self.do_run_demo
        )
        self.run_button.pack(fill="x", pady=(0, 6))
        ttk.Button(
            side, text="Clear output", style="Plain.TButton", command=self.clear_demo_output
        ).pack(fill="x")

        out = ttk.Frame(tab, style="Card.TFrame", padding=10)
        out.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=12)
        out.rowconfigure(0, weight=1)
        out.columnconfigure(0, weight=1)
        self.demo_output = tk.Text(
            out, wrap="word", state="disabled", bg="#101728", fg="#dbe4ff",
            font=FONT_MONO, relief="flat", padx=12, pady=10, borderwidth=0,
        )
        scroll = ttk.Scrollbar(out, command=self.demo_output.yview)
        self.demo_output.configure(yscrollcommand=scroll.set)
        self.demo_output.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.demo_output.tag_configure("ok", foreground="#6be39a")
        self.demo_output.tag_configure("bad", foreground="#ff7b7b")
        self.demo_output.tag_configure("head", foreground="#8fb2ff", font=("Consolas", 10, "bold"))
        self._show_demo_output("Choose a demo on the left and press Run demo.\n")

    def _show_demo_output(self, text: str) -> None:
        self.demo_output.configure(state="normal")
        for line in text.splitlines():
            tag = ()
            if "[UNEXPECTED]" in line or line.startswith("[ERROR]"):
                tag = ("bad",)
            elif "[ok]" in line:
                tag = ("ok",)
            elif line.strip().startswith("---"):
                tag = ("head",)
            self.demo_output.insert("end", line + "\n", tag)
        self.demo_output.configure(state="disabled")
        self.demo_output.see("end")

    def clear_demo_output(self) -> None:
        self.demo_output.configure(state="normal")
        self.demo_output.delete("1.0", "end")
        self.demo_output.configure(state="disabled")

    # State

    def _set_status(self, text: str, ok: bool | None = None) -> None:
        color = MUTED if ok is None else (GOOD if ok else BAD)
        self.status_label.configure(text=text, fg=color)

    def _show(self, result: Result) -> None:
        self._set_status(result.message, ok=result.ok)

    def _refresh_state(self) -> None:
        if self.controller.connected:
            self.connection_label.configure(text="\u25cf Server verified", fg="#5fe08f")
        else:
            self.connection_label.configure(text="\u25cf Offline", fg="#ff8a8a")

        if self.controller.logged_in:
            self.user_label.configure(text=f"Signed in as {self.controller.username}")
            self.signout_button.state(["!disabled"])
        else:
            if self.user_label.cget("text").startswith("Signed in as "):
                self.chat_log.configure(state="normal")
                self.chat_log.delete("1.0", "end")
                self.chat_log.configure(state="disabled")
                self.chat_text.set("")
            self.user_label.configure(text="Not signed in")
            self.signout_button.state(["disabled"])

    # Actions

    def reconnect(self) -> None:
        if self._busy or self._closing:
            return
        self.controller.fingerprint = self.pin.get().strip()
        self.login_pass.set("")
        self.reg_pass.set("")
        self.reg_confirm.set("")
        self._set_status("Connecting to the server...")
        self.reconnect_button.state(["disabled"])

        def done(result: Result) -> None:
            self.reconnect_button.state(["!disabled"])
            self._refresh_state()
            if result.ok:
                self._set_status(result.message, ok=True)
            else:
                self._set_status(
                    f"{result.message}. Only standalone demos work offline.",
                    ok=False,
                )

        self._async(self.controller.connect, done)

    def do_register(self) -> None:
        if self._busy or self._closing:
            return
        name = self.reg_user.get().strip()
        password, confirm = self.reg_pass.get(), self.reg_confirm.get()
        self.reg_pass.set("")
        self.reg_confirm.set("")

        def done(result):
            self._show(result)
            if result.ok:
                self.login_user.set(name)

        self._async(lambda: self.controller.register(name, password, confirm), done)

    def _after_login(self, result: Result) -> None:
        self._show(result)
        self.login_pass.set("")
        self._refresh_state()
        if result.ok:
            self._chat_note(f"Signed in as {self.controller.username}.")
            self.notebook.select(self.chat_tab)

    def do_login_password(self) -> None:
        if self._busy or self._closing:
            return
        name, password = self.login_user.get().strip(), self.login_pass.get()
        self.login_pass.set("")
        self._async(lambda: self.controller.login_password(name, password), self._after_login)

    def do_enroll_key(self) -> None:
        if self._busy or self._closing:
            return
        self._set_status("Generating a 2048-bit RSA key pair...")
        username = self.login_user.get().strip()
        password = self.login_pass.get()
        self.login_pass.set("")

        def done(result: Result) -> None:
            self._show(result)
            self.login_pass.set("")

        self._async(lambda: self.controller.enroll_key(username, password), done)

    def do_login_challenge(self) -> None:
        if self._busy or self._closing:
            return
        self.login_pass.set("")
        self._set_status("Signing the server challenge...")
        username = self.login_user.get().strip()
        self._async(lambda: self.controller.login_challenge(username), self._after_login)

    def sign_out(self) -> None:
        self._async(self.controller.logout, self._signed_out)

    def _signed_out(self, result):
        self.login_pass.set("")
        self.reg_pass.set("")
        self.reg_confirm.set("")
        self._show(result)
        self.notebook.select(self.account_tab)

    def disconnect(self):
        self._async(self.controller.disconnect, self._signed_out)

    def do_send(self) -> None:
        if self._busy or self._closing:
            return
        text = self.chat_text.get().strip()
        if not text:
            return
        if not self.controller.logged_in:
            self._chat_note("Your session ended. Please sign in again.", "error")
            self._refresh_state()
            self.notebook.select(self.account_tab)
            return

        self.chat_text.set("")
        self._chat_line("You", text, "me")
        self.send_button.state(["disabled"])

        def done(result: Result) -> None:
            self.send_button.state(["!disabled"])
            if result.ok:
                self._chat_line("Server", result.message, "server")
            else:
                self._chat_note(result.message, "error")
                self._set_status(result.message, ok=False)
            self._refresh_state()

        self._async(lambda: self.controller.send(text), done)

    def do_run_demo(self) -> None:
        if self._busy or self._closing:
            return
        selection = self.demo_list.curselection()
        if not selection:
            return
        index = selection[0]
        title = demos.DEMOS[index][0]
        text = self.demo_text.get()
        self.run_button.state(["disabled"])
        self._show_demo_output(f"Running: {title}...\n")

        def done(output: str) -> None:
            self.run_button.state(["!disabled"])
            self._show_demo_output(output)

        self._async(lambda: self.controller.run_demo(index, text), done)

    def _close(self) -> None:
        if self._closing:
            return
        busy = self._busy
        if not busy:
            self.disconnect()
        self._closing = True
        self.withdraw()
        if busy:
            self._interrupt_pending = True
            self._interrupt()
        if not self._busy:
            self.after_cancel(self._poll_id)
            self._finish_close()

    def _interrupt(self):
        sock = getattr(self.controller.client, "sock", None)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

    def _finish_close(self):
        if self.controller.connected:
            # A connection may have completed while the close request was queued.
            self._interrupt_pending = False
            self._set_busy(+1)
            self._thread_async(self.controller.disconnect, lambda _: self._set_busy(-1))
            self._poll_id = self.after(50, self._poll_results)
            return
        self.destroy()


def run(host: str = "127.0.0.1", port: int = 5000) -> None:
    """Open the window and run until it is closed."""
    App(Controller(host=host, port=port)).mainloop()


if __name__ == "__main__":
    run()
