"""Tkinter desktop front-end for the Secure Communication Suite."""

import functools
import hmac
import queue
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from ..auth import AuthError, UserStore, password_problems
from ..config import data_dir
from ..crypto import block_cipher, hashing, public_key
from ..crypto.block_cipher import DecryptionError
from ..key_management import KeyStore, KeyStoreError
from ..net.client import ChatClient, KnownHosts
from ..net.secure_channel import ProtocolError
from ..utils import b64d, b64e

APP_TITLE = "Secure Communication Suite"
PAD = {"padx": 4, "pady": 4}


def keystore_path(username: str) -> Path:
    return data_dir() / "keystores" / f"{username}.json"


def get_text(widget) -> str:
    return widget.get("1.0", "end-1c")


def set_text(widget, value: str) -> None:
    widget.delete("1.0", "end")
    widget.insert("1.0", value)


def guarded(fn):
    """Show expected errors in a dialog instead of crashing the GUI."""
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        try:
            return fn(self, *args, **kwargs)
        except (KeyStoreError, DecryptionError, AuthError, ProtocolError, ValueError, OSError) as exc:
            messagebox.showerror("Error", str(exc), parent=self)
    return wrapper


# ======================================================================
# Login screen
# ======================================================================

class LoginFrame(ttk.Frame):
    def __init__(self, master, users: UserStore, on_success):
        super().__init__(master, padding=30)
        self.users = users
        self.on_success = on_success

        ttk.Label(self, text=APP_TITLE, font=("Segoe UI", 18, "bold")).grid(row=0, column=0, columnspan=2, pady=(0, 4))
        ttk.Label(self, text="Sign in to unlock your encrypted keystore").grid(row=1, column=0, columnspan=2, pady=(0, 16))
        ttk.Label(self, text="Username").grid(row=2, column=0, sticky="e", **PAD)
        self.username = ttk.Entry(self, width=28)
        self.username.grid(row=2, column=1, **PAD)
        ttk.Label(self, text="Password").grid(row=3, column=0, sticky="e", **PAD)
        self.password = ttk.Entry(self, width=28, show="•")
        self.password.grid(row=3, column=1, **PAD)
        buttons = ttk.Frame(self)
        buttons.grid(row=4, column=0, columnspan=2, pady=12)
        ttk.Button(buttons, text="Log in", command=self.login).pack(side="left", padx=4)
        ttk.Button(buttons, text="Create account", command=self.register).pack(side="left", padx=4)
        self.status = ttk.Label(self, foreground="#b00020", wraplength=320)
        self.status.grid(row=5, column=0, columnspan=2)

        self.username.focus_set()
        self.password.bind("<Return>", lambda _e: self.login())

    def _creds(self) -> tuple[str, str]:
        return self.username.get().strip(), self.password.get()

    def login(self) -> None:
        username, password = self._creds()
        try:
            self.users.authenticate(username, password)
            keystore = KeyStore.open(keystore_path(username), password)
        except (AuthError, KeyStoreError) as exc:
            self.status["text"] = str(exc)
            self.password.delete(0, "end")
            return
        self.on_success(username, keystore)

    def register(self) -> None:
        username, password = self._creds()
        problems = password_problems(password)
        if problems:
            self.status["text"] = "Password needs " + ", ".join(problems)
            return
        confirm = simpledialog.askstring("Confirm password", "Re-enter the password:", show="•", parent=self)
        if confirm is None:
            return
        if confirm != password:
            self.status["text"] = "Passwords do not match"
            return
        if keystore_path(username).exists():
            self.status["text"] = "A keystore for this username already exists"
            return
        self.configure(cursor="watch")
        self.update_idletasks()
        try:
            self.users.register(username, password)
            keystore = KeyStore.create(keystore_path(username), password)
            keystore.generate_rsa_keypair("my-identity")
            keystore.generate_aes_key("default-aes")
        except (AuthError, KeyStoreError) as exc:
            self.status["text"] = str(exc)
            return
        finally:
            self.configure(cursor="")
        messagebox.showinfo("Account created",
                            "Your account and encrypted keystore were created.\n\n"
                            "Starter keys: RSA key pair 'my-identity' and AES-256 key 'default-aes'.",
                            parent=self)
        self.on_success(username, keystore)


# ======================================================================
# Main window
# ======================================================================

class SuiteApp(ttk.Frame):
    def __init__(self, master, username: str, users: UserStore, keystore: KeyStore):
        super().__init__(master, padding=8)
        self.username = username
        self.users = users
        self.ks = keystore
        self._combos: list[tuple[ttk.Combobox, tuple[str, ...]]] = []
        self.events: queue.Queue = queue.Queue()
        self.client: ChatClient | None = None

        header = ttk.Frame(self)
        header.pack(fill="x")
        ttk.Label(header, text=APP_TITLE, font=("Segoe UI", 13, "bold")).pack(side="left")
        ttk.Label(header, text=f"Signed in as {username}  •  keystore unlocked").pack(side="right")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, pady=(8, 0))
        for title, build in [("Symmetric (AES)", self._build_aes_tab),
                             ("Public Key (RSA)", self._build_rsa_tab),
                             ("Hashing (SHA-256)", self._build_hash_tab),
                             ("Key Manager", self._build_keys_tab),
                             ("Secure Chat", self._build_chat_tab)]:
            frame = ttk.Frame(notebook, padding=10)
            build(frame)
            notebook.add(frame, text=title)

        self.refresh_keys()
        self.after(100, self._poll_events)

    # ---------- shared helpers ----------

    def _key_combo(self, parent, *types: str) -> ttk.Combobox:
        combo = ttk.Combobox(parent, state="readonly", width=28)
        self._combos.append((combo, types))
        return combo

    def refresh_keys(self) -> None:
        for combo, types in self._combos:
            names = self.ks.names(*types)
            combo["values"] = names
            if combo.get() not in names:
                combo.set(names[0] if names else "")
        self.key_tree.delete(*self.key_tree.get_children())
        for e in self.ks.list_entries():
            label = {"aes": "AES secret key", "rsa": "RSA key pair", "rsa-public": "RSA public (contact)"}[e["type"]]
            if e["archived"]:
                label += " (archived)"
            self.key_tree.insert("", "end", iid=e["name"], text=e["name"],
                                 values=(label, f"{e['size']} bit", e["created"].replace("T", " ")[:16], e["fingerprint"]))

    @staticmethod
    def _selected(combo: ttk.Combobox, what: str) -> str:
        name = combo.get()
        if not name:
            raise ValueError(f"Select {what} first (create one in the Key Manager tab)")
        return name

    def _status(self, label: ttk.Label, text: str, ok: bool = True) -> None:
        label.configure(text=text, foreground="#1b7f3b" if ok else "#b00020")

    # ---------- AES tab ----------

    def _build_aes_tab(self, f) -> None:
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="AES-GCM key:").pack(side="left")
        self.aes_key = self._key_combo(top, "aes")
        self.aes_key.pack(side="left", padx=6)
        ttk.Button(top, text="New key…", command=self._new_aes_key).pack(side="left")

        ttk.Label(f, text="Plaintext").pack(anchor="w", pady=(10, 0))
        self.aes_plain = ScrolledText(f, height=8, wrap="word")
        self.aes_plain.pack(fill="both", expand=True)

        buttons = ttk.Frame(f)
        buttons.pack(fill="x", pady=6)
        ttk.Button(buttons, text="Encrypt ↓", command=self._aes_encrypt).pack(side="left")
        ttk.Button(buttons, text="Decrypt ↑", command=self._aes_decrypt).pack(side="left", padx=6)
        ttk.Button(buttons, text="Decrypt file…", command=self._aes_decrypt_file).pack(side="right")
        ttk.Button(buttons, text="Encrypt file…", command=self._aes_encrypt_file).pack(side="right", padx=6)

        ttk.Label(f, text="Ciphertext — Base64 of nonce ‖ ciphertext ‖ authentication tag").pack(anchor="w")
        self.aes_cipher = ScrolledText(f, height=8, wrap="char")
        self.aes_cipher.pack(fill="both", expand=True)
        self.aes_status = ttk.Label(f, text="")
        self.aes_status.pack(anchor="w", pady=(6, 0))

    @guarded
    def _new_aes_key(self) -> None:
        name = simpledialog.askstring("New AES key", "Key name:", parent=self)
        if not name:
            return
        bits = simpledialog.askinteger("New AES key", "Key size in bits (128, 192 or 256):",
                                       initialvalue=256, parent=self)
        if bits is None:
            return
        if bits not in (128, 192, 256):
            raise ValueError("Key size must be 128, 192 or 256 bits")
        self.ks.generate_aes_key(name.strip(), bits // 8)
        self.refresh_keys()
        self.aes_key.set(name.strip())

    @guarded
    def _aes_encrypt(self) -> None:
        key = self.ks.get_aes_key(self._selected(self.aes_key, "an AES key"))
        set_text(self.aes_cipher, block_cipher.encrypt_text(key, get_text(self.aes_plain)))
        self._status(self.aes_status, f"Encrypted with AES-{len(key) * 8}-GCM (fresh random nonce each time).")

    @guarded
    def _aes_decrypt(self) -> None:
        key = self.ks.get_aes_key(self._selected(self.aes_key, "an AES key"))
        try:
            set_text(self.aes_plain, block_cipher.decrypt_text(key, get_text(self.aes_cipher)))
        except DecryptionError as exc:
            self._status(self.aes_status, f"✗ {exc}", ok=False)
            return
        self._status(self.aes_status, "✓ Decrypted, and the authentication tag verified (data not modified).")

    @guarded
    def _aes_encrypt_file(self) -> None:
        key = self.ks.get_aes_key(self._selected(self.aes_key, "an AES key"))
        src = filedialog.askopenfilename(parent=self, title="File to encrypt")
        if not src:
            return
        dst = filedialog.asksaveasfilename(parent=self, title="Save encrypted file as",
                                           initialfile=Path(src).name + ".enc")
        if not dst:
            return
        block_cipher.encrypt_file(key, src, dst)
        self._status(self.aes_status, f"Encrypted file saved to {dst}")

    @guarded
    def _aes_decrypt_file(self) -> None:
        key = self.ks.get_aes_key(self._selected(self.aes_key, "an AES key"))
        src = filedialog.askopenfilename(parent=self, title="File to decrypt")
        if not src:
            return
        name = Path(src).name
        dst = filedialog.asksaveasfilename(parent=self, title="Save decrypted file as",
                                           initialfile=name[:-4] if name.endswith(".enc") else name + ".dec")
        if not dst:
            return
        block_cipher.decrypt_file(key, src, dst)
        self._status(self.aes_status, f"✓ Decrypted and verified. Saved to {dst}")

    # ---------- RSA tab ----------

    def _build_rsa_tab(self, f) -> None:
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="My key pair:").grid(row=0, column=0, sticky="w")
        self.rsa_mine = self._key_combo(top, "rsa")
        self.rsa_mine.grid(row=0, column=1, **PAD)
        ttk.Label(top, text="Recipient / signer public key:").grid(row=0, column=2, sticky="w", padx=(16, 0))
        self.rsa_peer = self._key_combo(top, "rsa", "rsa-public")
        self.rsa_peer.grid(row=0, column=3, **PAD)

        ttk.Label(f, text="Input (message, or ciphertext / wrapped key to decrypt)").pack(anchor="w", pady=(8, 0))
        self.rsa_in = ScrolledText(f, height=7, wrap="word")
        self.rsa_in.pack(fill="both", expand=True)

        row1 = ttk.Frame(f)
        row1.pack(fill="x", pady=(6, 0))
        ttk.Button(row1, text="Encrypt for recipient", command=self._rsa_encrypt).pack(side="left")
        ttk.Button(row1, text="Decrypt with my key", command=self._rsa_decrypt).pack(side="left", padx=6)
        ttk.Button(row1, text="Sign with my key", command=self._rsa_sign).pack(side="left")
        ttk.Button(row1, text="Verify signature (in output box)", command=self._rsa_verify).pack(side="left", padx=6)
        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=6)
        ttk.Label(row2, text="Key sharing:").pack(side="left")
        self.rsa_share_key = self._key_combo(row2, "aes")
        self.rsa_share_key.pack(side="left", padx=6)
        ttk.Button(row2, text="Wrap this AES key for recipient", command=self._rsa_wrap).pack(side="left")
        ttk.Button(row2, text="Unwrap received key (from input)", command=self._rsa_unwrap).pack(side="left", padx=6)

        ttk.Label(f, text="Output (Base64)").pack(anchor="w")
        self.rsa_out = ScrolledText(f, height=7, wrap="char")
        self.rsa_out.pack(fill="both", expand=True)
        self.rsa_status = ttk.Label(f, text="")
        self.rsa_status.pack(anchor="w", pady=(6, 0))

    @guarded
    def _rsa_encrypt(self) -> None:
        name = self._selected(self.rsa_peer, "a recipient public key")
        blob = public_key.hybrid_encrypt(self.ks.get_public_key(name), get_text(self.rsa_in))
        set_text(self.rsa_out, b64e(blob))
        self._status(self.rsa_status, f"Hybrid-encrypted for '{name}': RSA-OAEP wraps a one-time AES-256-GCM key.")

    @guarded
    def _rsa_decrypt(self) -> None:
        name = self._selected(self.rsa_mine, "your key pair")
        try:
            plain = public_key.hybrid_decrypt(self.ks.get_private_key(name), b64d(get_text(self.rsa_in)))
            set_text(self.rsa_out, plain.decode("utf-8"))
        except (DecryptionError, ValueError) as exc:
            self._status(self.rsa_status, f"✗ Decryption failed: {exc}", ok=False)
            return
        self._status(self.rsa_status, f"✓ Decrypted with private key '{name}'.")

    @guarded
    def _rsa_sign(self) -> None:
        name = self._selected(self.rsa_mine, "your key pair")
        set_text(self.rsa_out, b64e(public_key.sign(self.ks.get_private_key(name), get_text(self.rsa_in))))
        self._status(self.rsa_status, f"RSA-PSS/SHA-256 signature made with '{name}'. Send it along with the message.")

    @guarded
    def _rsa_verify(self) -> None:
        name = self._selected(self.rsa_peer, "the signer's public key")
        ok = public_key.verify(self.ks.get_public_key(name), get_text(self.rsa_in), b64d(get_text(self.rsa_out)))
        if ok:
            self._status(self.rsa_status, f"✓ Valid signature: the message is authentic and was signed by '{name}'.")
        else:
            self._status(self.rsa_status, "✗ INVALID signature: wrong signer, or the message was altered.", ok=False)

    @guarded
    def _rsa_wrap(self) -> None:
        aes = self._selected(self.rsa_share_key, "an AES key to share")
        peer = self._selected(self.rsa_peer, "a recipient public key")
        set_text(self.rsa_out, b64e(self.ks.wrap_key_for(aes, peer)))
        self._status(self.rsa_status, f"AES key '{aes}' wrapped for '{peer}'. Only their private key can unwrap it.")

    @guarded
    def _rsa_unwrap(self) -> None:
        mine = self._selected(self.rsa_mine, "your key pair")
        wrapped = b64d(get_text(self.rsa_in))
        name = simpledialog.askstring("Save received key", "Name for the received AES key:", parent=self)
        if not name:
            return
        self.ks.unwrap_key(wrapped, mine, name.strip())
        self.refresh_keys()
        self._status(self.rsa_status, f"✓ Received AES key stored as '{name.strip()}'.")

    # ---------- Hashing tab ----------

    def _build_hash_tab(self, f) -> None:
        ttk.Label(f, text="Data to hash").pack(anchor="w")
        self.hash_in = ScrolledText(f, height=9, wrap="word")
        self.hash_in.pack(fill="both", expand=True)

        row = ttk.Frame(f)
        row.pack(fill="x", pady=6)
        ttk.Button(row, text="SHA-256 of text", command=self._hash_text).pack(side="left")
        ttk.Button(row, text="SHA-256 of file…", command=self._hash_file).pack(side="left", padx=6)
        ttk.Button(row, text="HMAC-SHA256 of text with key:", command=self._hmac_text).pack(side="left", padx=(16, 4))
        self.hmac_key = self._key_combo(row, "aes")
        self.hmac_key.pack(side="left")

        grid = ttk.Frame(f)
        grid.pack(fill="x", pady=6)
        grid.columnconfigure(1, weight=1)
        ttk.Label(grid, text="Computed:").grid(row=0, column=0, sticky="w")
        self.hash_value = tk.StringVar()
        ttk.Entry(grid, textvariable=self.hash_value, state="readonly", font=("Consolas", 10)).grid(
            row=0, column=1, sticky="ew", **PAD)
        ttk.Label(grid, text="Expected:").grid(row=1, column=0, sticky="w")
        self.hash_expected = ttk.Entry(grid, font=("Consolas", 10))
        self.hash_expected.grid(row=1, column=1, sticky="ew", **PAD)
        ttk.Button(grid, text="Verify integrity", command=self._hash_verify).grid(row=1, column=2, **PAD)
        self.hash_status = ttk.Label(f, text="Hash something, paste the digest you were given into 'Expected', "
                                              "then verify. Verification recomputes from the current data.")
        self.hash_status.pack(anchor="w")
        self._hash_recompute = None

    def _run_hash(self, describe: str, compute) -> None:
        self._hash_recompute = compute
        self.hash_value.set(compute())
        self._status(self.hash_status, describe)

    @guarded
    def _hash_text(self) -> None:
        self._run_hash("SHA-256 of the text above.", lambda: hashing.sha256_hex(get_text(self.hash_in)))

    @guarded
    def _hash_file(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="File to hash")
        if path:
            self._run_hash(f"SHA-256 of file {path}", lambda: hashing.sha256_file(path))

    @guarded
    def _hmac_text(self) -> None:
        key = self.ks.get_aes_key(self._selected(self.hmac_key, "a key"))
        self._run_hash("HMAC-SHA256 of the text (only holders of the key can produce or check this).",
                       lambda: hashing.hmac_sha256(key, get_text(self.hash_in)).hex())

    @guarded
    def _hash_verify(self) -> None:
        if self._hash_recompute is None:
            raise ValueError("Compute a hash first")
        expected = self.hash_expected.get().strip().lower()
        if not expected:
            raise ValueError("Paste the expected digest first")
        actual = self._hash_recompute()
        self.hash_value.set(actual)
        if hmac.compare_digest(actual, expected):
            self._status(self.hash_status, "✓ MATCH: the data is intact.")
        else:
            self._status(self.hash_status, "✗ MISMATCH: the data was modified or corrupted.", ok=False)

    # ---------- Key manager tab ----------

    def _build_keys_tab(self, f) -> None:
        ttk.Label(f, wraplength=820, text=(
            "All secrets are stored in your keystore file encrypted with AES-256-GCM, under a master key "
            "derived from your password with scrypt. Public keys of contacts are stored so you can "
            "encrypt to them and verify their signatures. Always compare fingerprints with the owner.")
        ).pack(anchor="w", pady=(0, 8))

        columns = ("type", "size", "created", "fingerprint")
        self.key_tree = ttk.Treeview(f, columns=columns, height=12)
        self.key_tree.heading("#0", text="Name")
        self.key_tree.column("#0", width=170)
        for col, width in zip(columns, (170, 70, 120, 420)):
            self.key_tree.heading(col, text=col.capitalize())
            self.key_tree.column(col, width=width, stretch=col == "fingerprint")
        self.key_tree.pack(fill="both", expand=True)

        row = ttk.Frame(f)
        row.pack(fill="x", pady=8)
        for text, cmd in [("New AES key", self._new_aes_key), ("New RSA key pair", self._new_rsa_key),
                          ("Import public key…", self._import_public), ("Export public key…", self._export_public),
                          ("Rotate", self._rotate_key), ("Delete", self._delete_key)]:
            ttk.Button(row, text=text, command=cmd).pack(side="left", padx=(0, 6))
        ttk.Button(row, text="Change password…", command=self._change_password).pack(side="right")

    def _tree_selection(self) -> str:
        sel = self.key_tree.selection()
        if not sel:
            raise ValueError("Select a key in the list first")
        return sel[0]

    @guarded
    def _new_rsa_key(self) -> None:
        name = simpledialog.askstring("New RSA key pair", "Key name:", parent=self)
        if not name:
            return
        bits = simpledialog.askinteger("New RSA key pair", "Modulus size in bits (2048-4096):",
                                       initialvalue=2048, minvalue=2048, maxvalue=4096, parent=self)
        if bits is None:
            return
        self.configure(cursor="watch")
        self.update_idletasks()
        try:
            self.ks.generate_rsa_keypair(name.strip(), bits)
        finally:
            self.configure(cursor="")
        self.refresh_keys()

    @guarded
    def _import_public(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Contact's public key",
                                          filetypes=[("PEM files", "*.pem"), ("All files", "*.*")])
        if not path:
            return
        default = Path(path).name.split(".")[0]
        name = simpledialog.askstring("Import public key", "Contact name for this key:", initialvalue=default, parent=self)
        if not name:
            return
        fp = self.ks.import_public_key(name.strip(), Path(path).read_text("utf-8"))
        self.refresh_keys()
        messagebox.showinfo("Public key imported",
                            f"Fingerprint:\n{fp}\n\nConfirm this with the key's owner (in person or by phone) "
                            "before trusting it.", parent=self)

    @guarded
    def _export_public(self) -> None:
        name = self._tree_selection()
        pem = self.ks.export_public_key(name)
        path = filedialog.asksaveasfilename(parent=self, title="Export public key",
                                            initialfile=f"{name}.pub.pem", defaultextension=".pem")
        if path:
            Path(path).write_text(pem, encoding="utf-8")
            messagebox.showinfo("Exported", f"Public key saved to {path}.\nIt is safe to share.", parent=self)

    @guarded
    def _rotate_key(self) -> None:
        name = self._tree_selection()
        if not messagebox.askyesno("Rotate key", f"Replace '{name}' with a new key?\n"
                                   "The old key is kept as an archived entry so old data stays readable.",
                                   parent=self):
            return
        archived = self.ks.rotate(name)
        self.refresh_keys()
        messagebox.showinfo("Rotated", f"New key in '{name}'. Old key archived as '{archived}'.", parent=self)

    @guarded
    def _delete_key(self) -> None:
        name = self._tree_selection()
        if messagebox.askyesno("Delete key", f"Permanently delete '{name}'?\n"
                               "Anything encrypted only with it can no longer be decrypted.",
                               icon="warning", parent=self):
            self.ks.delete(name)
            self.refresh_keys()

    @guarded
    def _change_password(self) -> None:
        old = simpledialog.askstring("Change password", "Current password:", show="•", parent=self)
        if old is None:
            return
        new = simpledialog.askstring("Change password", "New password:", show="•", parent=self)
        if new is None:
            return
        problems = password_problems(new)
        if problems:
            raise ValueError("Password needs " + ", ".join(problems))
        if simpledialog.askstring("Change password", "Repeat new password:", show="•", parent=self) != new:
            raise ValueError("Passwords do not match")
        self.users.authenticate(self.username, old)
        self.ks.change_password(old, new)        # re-encrypts every secret
        self.users.set_password(self.username, new)
        messagebox.showinfo("Password changed", "Login password changed and keystore re-encrypted.", parent=self)

    # ---------- Secure chat tab ----------

    def _build_chat_tab(self, f) -> None:
        conn = ttk.LabelFrame(f, text="1. Connect to server", padding=6)
        conn.pack(fill="x")
        ttk.Label(conn, text="Host").pack(side="left")
        self.chat_host = ttk.Entry(conn, width=16)
        self.chat_host.insert(0, "127.0.0.1")
        self.chat_host.pack(side="left", padx=4)
        ttk.Label(conn, text="Port").pack(side="left")
        self.chat_port = ttk.Entry(conn, width=7)
        self.chat_port.insert(0, "5050")
        self.chat_port.pack(side="left", padx=4)
        ttk.Button(conn, text="Connect", command=self._chat_connect).pack(side="left", padx=4)
        ttk.Button(conn, text="Disconnect", command=self._chat_disconnect).pack(side="left")
        self.chat_fp = ttk.Label(conn, text="Not connected", font=("Consolas", 8))
        self.chat_fp.pack(side="left", padx=10)

        acct = ttk.LabelFrame(f, text="2. Authenticate to server", padding=6)
        acct.pack(fill="x", pady=6)
        ttk.Label(acct, text="Username").pack(side="left")
        self.chat_user = ttk.Entry(acct, width=16)
        self.chat_user.insert(0, self.username)
        self.chat_user.pack(side="left", padx=4)
        ttk.Label(acct, text="Password").pack(side="left")
        self.chat_pass = ttk.Entry(acct, width=16, show="•")
        self.chat_pass.pack(side="left", padx=4)
        ttk.Button(acct, text="Log in", command=self._chat_login).pack(side="left", padx=4)
        ttk.Button(acct, text="Register on server", command=self._chat_register).pack(side="left")

        self.chat_log = ScrolledText(f, height=14, wrap="word", state="disabled")
        self.chat_log.pack(fill="both", expand=True)
        self.chat_log.tag_configure("system", foreground="#666666")
        self.chat_log.tag_configure("me", foreground="#0b57d0")
        self.chat_log.tag_configure("bad", foreground="#b00020")
        self.chat_log.tag_configure("meta", foreground="#1b7f3b", font=("Consolas", 8))

        send = ttk.Frame(f)
        send.pack(fill="x", pady=(6, 0))
        ttk.Label(send, text="To (blank = everyone)").pack(side="left")
        self.chat_to = ttk.Entry(send, width=12)
        self.chat_to.pack(side="left", padx=4)
        self.chat_msg = ttk.Entry(send)
        self.chat_msg.pack(side="left", fill="x", expand=True, padx=4)
        self.chat_msg.bind("<Return>", lambda _e: self._chat_send())
        ttk.Button(send, text="Send", command=self._chat_send).pack(side="left")

    def _log(self, text: str, tag: str = "") -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", text + "\n", tag)
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

    def _confirm_host(self, host_id: str, fingerprint: str) -> bool:
        return messagebox.askyesno(
            "New server",
            f"First connection to {host_id}.\n\nServer key fingerprint:\n{fingerprint}\n\n"
            "Compare it with the fingerprint printed by the server. Trust it?", parent=self)

    @guarded
    def _chat_connect(self) -> None:
        if self.client and self.client.connected:
            raise ValueError("Already connected")
        host, port = self.chat_host.get().strip(), int(self.chat_port.get())
        known = KnownHosts(data_dir() / "known_hosts" / f"{self.username}.json")
        self.client = ChatClient(self.events.put, known, self._confirm_host)
        fp = self.client.connect(host, port)
        self.chat_fp["text"] = f"Server key {fp[:39]}…"
        self._log(f"Secure channel to {host}:{port} established "
                  "(RSA-authenticated server, AES-256-GCM session keys).", "system")

    @guarded
    def _chat_register(self) -> None:
        self._require_connection()
        ok, info = self.client.register(self.chat_user.get().strip(), self.chat_pass.get())
        self._log(("✓ " if ok else "✗ ") + info, "system" if ok else "bad")

    @guarded
    def _chat_login(self) -> None:
        self._require_connection()
        ok, info = self.client.login(self.chat_user.get().strip(), self.chat_pass.get())
        self.chat_pass.delete(0, "end")
        self._log(("✓ Logged in. " if ok else "✗ ") + info, "system" if ok else "bad")

    @guarded
    def _chat_send(self) -> None:
        self._require_connection()
        text = self.chat_msg.get().strip()
        if text:
            self.client.send_chat(text, self.chat_to.get().strip() or None)
            self.chat_msg.delete(0, "end")

    def _require_connection(self) -> None:
        if not self.client or not self.client.connected:
            raise ValueError("Connect to a server first")

    def _chat_disconnect(self) -> None:
        if self.client:
            self.client.close()
            self.client = None
            self.chat_fp["text"] = "Not connected"
            self._log("Disconnected.", "system")

    def _poll_events(self) -> None:
        # Network events arrive on a background thread; Tk must only be touched from this one.
        try:
            while True:
                self._handle_event(self.events.get_nowait())
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _handle_event(self, evt: dict) -> None:
        kind = evt.get("type")
        if kind == "chat":
            stamp = time.strftime("%H:%M", time.localtime(evt.get("ts", time.time())))
            sender = evt.get("from", "?")
            private = f" → {evt['to']}" if evt.get("to") else ""
            text, digest = evt.get("text", ""), evt.get("sha256", "")
            mine = self.client is not None and sender == self.client.username
            self._log(f"[{stamp}] {sender}{private}: {text}", "me" if mine else "")
            if hashing.verify_digest(text, digest):
                self._log(f"    ✓ SHA-256 verified {digest[:16]}…", "meta")
            else:
                self._log("    ✗ SHA-256 MISMATCH: message was altered", "bad")
        elif kind == "system":
            self._log(f"• {evt.get('text', '')}", "system")
        elif kind == "error":
            self._log(f"✗ {evt.get('text', '')}", "bad")
        elif kind == "disconnected":
            self.chat_fp["text"] = "Not connected"
            self._log(f"✗ Disconnected: {evt.get('reason', '')}", "bad")

    def shutdown(self) -> None:
        if self.client:
            self.client.close()


def main() -> None:
    root = tk.Tk()
    root.title(APP_TITLE)
    root.geometry("960x700")
    root.minsize(860, 600)
    style = ttk.Style(root)
    if "vista" in style.theme_names():
        style.theme_use("vista")

    users = UserStore(data_dir() / "users.json")

    def on_success(username: str, keystore: KeyStore) -> None:
        login.destroy()
        app = SuiteApp(root, username, users, keystore)
        app.pack(fill="both", expand=True)
        root.title(f"{APP_TITLE} — {username}")
        root.protocol("WM_DELETE_WINDOW", lambda: (app.shutdown(), root.destroy()))

    login = LoginFrame(root, users, on_success)
    login.pack(expand=True)
    root.mainloop()


if __name__ == "__main__":
    main()
