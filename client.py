import base64
import hashlib
import queue
import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog, ttk

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes

    AES_AVAILABLE = True
except Exception:
    AES_AVAILABLE = False

HOST = "127.0.0.1"
PORT = 12345
USERLIST_PREFIX = "__USERLIST__:"
USERNAME_PREFIX = "__USERNAME__:"
SHARED_SECRET = "change-this-secret-key"


def derive_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_payload(key: bytes, plaintext: str) -> str:
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def decrypt_payload(key: bytes, payload: str) -> str:
    raw = base64.b64decode(payload.encode("ascii"), validate=True)
    if len(raw) < 28:
        raise ValueError("Payload AES invalide.")
    nonce = raw[:12]
    tag = raw[12:28]
    ciphertext = raw[28:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plain = cipher.decrypt_and_verify(ciphertext, tag)
    return plain.decode("utf-8")


class ChatClientGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Client Chat - Eliejean")
        self.root.geometry("760x560")
        self.root.configure(bg="#0B1220")

        self.socket: socket.socket | None = None
        self.receive_thread: threading.Thread | None = None
        self.running = False
        self.inbox = queue.Queue()
        self.username = "Utilisateur"
        self.recipient_var = tk.StringVar(value="Broadcast")
        self.key = derive_key(SHARED_SECRET)
        self.status_var = tk.StringVar(value="Non connecte")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.process_inbox)

        self.connect_to_server()

    def _build_ui(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Modern.TCombobox",
            fieldbackground="#1F2937",
            background="#1F2937",
            foreground="#E5E7EB",
            bordercolor="#1F2937",
            lightcolor="#1F2937",
            darkcolor="#1F2937",
            arrowcolor="#E5E7EB",
        )

        header = tk.Frame(self.root, bg="#111827", highlightthickness=1, highlightbackground="#1F2937")
        header.pack(fill=tk.X, padx=16, pady=(14, 10))
        tk.Label(
            header,
            text="Messagerie Securisee",
            bg="#111827",
            fg="#E5E7EB",
            font=("Segoe UI", 16, "bold"),
        ).pack(side=tk.LEFT, padx=12, pady=10)
        tk.Label(
            header,
            textvariable=self.status_var,
            bg="#1F2937",
            fg="#93C5FD",
            font=("Segoe UI", 10, "bold"),
            padx=12,
            pady=5,
        ).pack(side=tk.RIGHT, padx=12)

        chat_panel = tk.Frame(self.root, bg="#111827", highlightthickness=1, highlightbackground="#1F2937")
        chat_panel.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 10))

        self.chat_area = scrolledtext.ScrolledText(
            chat_panel,
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg="#0F172A",
            fg="#D1D5DB",
            insertbackground="#D1D5DB",
            relief=tk.FLAT,
            font=("Consolas", 10),
        )
        self.chat_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        dest_frame = tk.Frame(self.root, bg="#0B1220")
        dest_frame.pack(fill=tk.X, padx=16, pady=(0, 8))

        tk.Label(
            dest_frame, text="Destinataire", bg="#0B1220", fg="#9CA3AF", font=("Segoe UI", 10, "bold")
        ).pack(side=tk.LEFT)
        self.recipient_combo = ttk.Combobox(
            dest_frame,
            textvariable=self.recipient_var,
            values=["Broadcast"],
            state="readonly",
            width=30,
            style="Modern.TCombobox",
        )
        self.recipient_combo.current(0)
        self.recipient_combo.pack(side=tk.LEFT, padx=(10, 0), ipady=4)

        input_frame = tk.Frame(self.root, bg="#0B1220")
        input_frame.pack(fill=tk.X, padx=16, pady=(0, 14))

        self.msg_entry = tk.Entry(
            input_frame,
            bg="#1F2937",
            fg="#E5E7EB",
            insertbackground="#E5E7EB",
            relief=tk.FLAT,
            font=("Segoe UI", 11),
        )
        self.msg_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.msg_entry.bind("<Return>", self.send_message_event)

        self.send_btn = tk.Button(
            input_frame,
            text="Envoyer",
            command=self.send_message,
            bg="#2563EB",
            fg="#EFF6FF",
            activebackground="#3B82F6",
            activeforeground="#EFF6FF",
            relief=tk.FLAT,
            padx=18,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.send_btn.pack(side=tk.LEFT, padx=(10, 0))

    def connect_to_server(self) -> None:
        try:
            if not AES_AVAILABLE:
                raise RuntimeError("Installez pycryptodome: pip install pycryptodome")

            username = simpledialog.askstring("Pseudo", "Entrez votre pseudo :", parent=self.root)
            if not username:
                username = "Utilisateur"
            self.username = username.strip() or "Utilisateur"

            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((HOST, PORT))
            self.send_encrypted_message(f"@HELLO@|{self.username}")
            self.status_var.set("Connecte")

            self.running = True
            self.receive_thread = threading.Thread(target=self.receive_messages, daemon=True)
            self.receive_thread.start()
        except Exception as exc:
            messagebox.showerror("Erreur", f"Connexion impossible: {exc}")
            self.root.destroy()

    def receive_messages(self) -> None:
        assert self.socket is not None
        buffer = ""
        try:
            while self.running:
                data = self.socket.recv(1024)
                if not data:
                    break
                buffer += data.decode("utf-8")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        decrypted = decrypt_payload(self.key, line)
                    except Exception:
                        continue

                    if decrypted.startswith(USERNAME_PREFIX):
                        self.inbox.put(("username", decrypted[len(USERNAME_PREFIX) :].strip()))
                    elif decrypted.startswith(USERLIST_PREFIX):
                        raw_users = decrypted[len(USERLIST_PREFIX) :]
                        users = [u for u in raw_users.split(",") if u]
                        self.inbox.put(("userlist", users))
                    else:
                        self.inbox.put(("message", decrypted))
        except Exception:
            pass
        finally:
            if self.running:
                self.inbox.put(("message", "[SYSTEME] Déconnecté du serveur."))
            self.running = False
            self.inbox.put(("status", "Deconnecte"))

    def process_inbox(self) -> None:
        while not self.inbox.empty():
            kind, payload = self.inbox.get_nowait()
            if kind == "username":
                self.username = payload or self.username
                self.add_message(f"[SYSTEME] Votre pseudo: {self.username}")
            elif kind == "status":
                self.status_var.set(payload)
            elif kind == "userlist":
                self.update_recipient_list(payload)
            else:
                self.add_message(payload)
        self.root.after(100, self.process_inbox)

    def add_message(self, message: str) -> None:
        self.chat_area.config(state=tk.NORMAL)
        self.chat_area.insert(tk.END, message + "\n")
        self.chat_area.see(tk.END)
        self.chat_area.config(state=tk.DISABLED)

    def send_message_event(self, _event) -> None:
        self.send_message()

    def send_message(self) -> None:
        msg = self.msg_entry.get().strip()
        if not msg or not self.socket:
            return
        try:
            recipient = self.recipient_var.get().strip()
            if recipient == "Broadcast":
                wire_msg = f"@BROADCAST@|{msg}"
                self.add_message(f"Moi -> Tous: {msg}")
            else:
                wire_msg = f"@PRIVATE@|{recipient}|{msg}"
                self.add_message(f"Moi -> {recipient} (privé): {msg}")
            self.send_encrypted_message(wire_msg)
        except Exception:
            self.add_message("[SYSTEME] Message non envoyé.")
        finally:
            self.msg_entry.delete(0, tk.END)

    def send_encrypted_message(self, message: str) -> None:
        if not self.socket:
            return
        encrypted = encrypt_payload(self.key, message)
        self.socket.sendall((encrypted + "\n").encode("utf-8"))

    def update_recipient_list(self, users: list[str]) -> None:
        recipients = ["Broadcast"] + [u for u in users if u != self.username]
        current = self.recipient_var.get()
        self.recipient_combo["values"] = recipients
        if current in recipients:
            self.recipient_var.set(current)
        else:
            self.recipient_var.set("Broadcast")

    def on_close(self) -> None:
        self.running = False
        try:
            if self.socket:
                self.socket.close()
        except Exception:
            pass
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    ChatClientGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
