import base64
import hashlib
import queue
import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes

    AES_AVAILABLE = True
except Exception:
    AES_AVAILABLE = False

try:
    import mysql.connector

    MYSQL_AVAILABLE = True
except Exception:
    MYSQL_AVAILABLE = False

HOST = "0.0.0.0"
PORT = 12345
USERLIST_PREFIX = "__USERLIST__:"
USERNAME_PREFIX = "__USERNAME__:"
SHARED_SECRET = "change-this-secret-key"
MYSQL_HOST = "127.0.0.1"
MYSQL_PORT = 3306
MYSQL_USER = "root"
MYSQL_PASSWORD = ""
MYSQL_DATABASE = "eliejean"
HISTORY_TABLE = "historique_communication"
CREATE_DATABASE_QUERY = f"CREATE DATABASE IF NOT EXISTS `{MYSQL_DATABASE}`"
CREATE_HISTORY_TABLE_QUERY = f"""
CREATE TABLE IF NOT EXISTS {HISTORY_TABLE} (
    id INT AUTO_INCREMENT PRIMARY KEY,
    sender VARCHAR(255) NOT NULL,
    recipient VARCHAR(255) NOT NULL,
    message_type VARCHAR(50) NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
"""
HISTORY_LIMIT = 200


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


class ChatServerGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Serveur Chat - Eliejean")
        self.root.geometry("980x620")
        self.root.configure(bg="#0B1220")

        self.server_socket: socket.socket | None = None
        self.server_thread: threading.Thread | None = None
        self.running = False
        self.key = derive_key(SHARED_SECRET)

        self.clients: dict[socket.socket, str] = {}
        self.lock = threading.Lock()
        self.log_queue: queue.Queue[str] = queue.Queue()
        self.db_lock = threading.Lock()
        self.status_var = tk.StringVar(value="Hors ligne")

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.process_log_queue)

    def _build_ui(self) -> None:
        title = tk.Label(
            self.root,
            text="Centre de Controle Serveur",
            bg="#0B1220",
            fg="#E5E7EB",
            font=("Segoe UI", 19, "bold"),
        )
        title.pack(anchor=tk.W, padx=18, pady=(16, 8))

        top = tk.Frame(self.root, bg="#111827", bd=0, highlightthickness=1, highlightbackground="#1F2937")
        top.pack(fill=tk.X, padx=16, pady=(0, 10))

        tk.Label(top, text="Host", bg="#111827", fg="#9CA3AF", font=("Segoe UI", 10, "bold")).pack(
            side=tk.LEFT, padx=(14, 4), pady=12
        )
        self.host_entry = tk.Entry(
            top,
            width=16,
            bg="#1F2937",
            fg="#E5E7EB",
            insertbackground="#E5E7EB",
            relief=tk.FLAT,
            font=("Consolas", 11),
        )
        self.host_entry.insert(0, HOST)
        self.host_entry.pack(side=tk.LEFT, padx=(0, 12), ipady=6)

        tk.Label(top, text="Port", bg="#111827", fg="#9CA3AF", font=("Segoe UI", 10, "bold")).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        self.port_entry = tk.Entry(
            top,
            width=8,
            bg="#1F2937",
            fg="#E5E7EB",
            insertbackground="#E5E7EB",
            relief=tk.FLAT,
            font=("Consolas", 11),
        )
        self.port_entry.insert(0, str(PORT))
        self.port_entry.pack(side=tk.LEFT, padx=(0, 16), ipady=6)

        self.start_btn = tk.Button(
            top,
            text="Demarrer",
            command=self.start_server,
            bg="#10B981",
            fg="#06291F",
            activebackground="#34D399",
            activeforeground="#06291F",
            relief=tk.FLAT,
            padx=16,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.start_btn.pack(side=tk.LEFT)

        self.stop_btn = tk.Button(
            top,
            text="Arreter",
            command=self.stop_server,
            state=tk.DISABLED,
            bg="#EF4444",
            fg="#FFE4E6",
            activebackground="#F87171",
            activeforeground="#FFE4E6",
            disabledforeground="#FCA5A5",
            relief=tk.FLAT,
            padx=16,
            pady=8,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(10, 0))

        status_badge = tk.Label(
            top,
            textvariable=self.status_var,
            bg="#1F2937",
            fg="#FBBF24",
            font=("Segoe UI", 10, "bold"),
            padx=12,
            pady=6,
        )
        status_badge.pack(side=tk.RIGHT, padx=14)

        body = tk.Frame(self.root, bg="#0B1220")
        body.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 14))

        logs_panel = tk.Frame(body, bg="#111827", highlightthickness=1, highlightbackground="#1F2937")
        logs_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tk.Label(
            logs_panel,
            text="Journal Serveur",
            bg="#111827",
            fg="#E5E7EB",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor=tk.W, padx=12, pady=(10, 6))

        self.log_area = scrolledtext.ScrolledText(
            logs_panel,
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg="#0F172A",
            fg="#D1D5DB",
            insertbackground="#D1D5DB",
            relief=tk.FLAT,
            font=("Consolas", 10),
        )
        self.log_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        side = tk.Frame(body, width=260, bg="#111827", highlightthickness=1, highlightbackground="#1F2937")
        side.pack(side=tk.LEFT, fill=tk.Y, padx=(10, 0))
        side.pack_propagate(False)

        tk.Label(
            side,
            text="Clients Connectes",
            bg="#111827",
            fg="#E5E7EB",
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor=tk.W, padx=12, pady=(10, 6))
        self.clients_list = tk.Listbox(
            side,
            bg="#0F172A",
            fg="#D1D5DB",
            selectbackground="#2563EB",
            selectforeground="#FFFFFF",
            relief=tk.FLAT,
            font=("Segoe UI", 10),
        )
        self.clients_list.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

    def start_server(self) -> None:
        if self.running:
            return

        host = self.host_entry.get().strip() or HOST
        port_text = self.port_entry.get().strip()
        try:
            port = int(port_text)
        except ValueError:
            messagebox.showerror("Erreur", "Le port doit être un entier.")
            return

        try:
            if not AES_AVAILABLE:
                messagebox.showerror(
                    "Dépendance manquante",
                    "Installez pycryptodome: pip install pycryptodome",
                )
                return
            if not MYSQL_AVAILABLE:
                messagebox.showerror(
                    "Dépendance manquante",
                    "Installez mysql-connector-python: pip install mysql-connector-python",
                )
                return
            if not self.init_database():
                messagebox.showerror(
                    "MySQL inaccessible",
                    "Connexion MySQL impossible. Vérifiez les paramètres MYSQL_* dans serveur.py.",
                )
                return

            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((host, port))
            self.server_socket.listen()
        except Exception as exc:
            messagebox.showerror("Erreur", f"Impossible de démarrer le serveur: {exc}")
            if self.server_socket:
                self.server_socket.close()
                self.server_socket = None
            return

        self.running = True
        self.status_var.set("En ligne")
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.host_entry.config(state=tk.DISABLED)
        self.port_entry.config(state=tk.DISABLED)

        self.server_thread = threading.Thread(target=self.accept_loop, daemon=True)
        self.server_thread.start()
        self.log(f"[SYSTEME] Serveur en écoute sur {host}:{port}")

    def stop_server(self) -> None:
        if not self.running:
            return

        self.running = False
        self.status_var.set("Hors ligne")
        self.log("[SYSTEME] Arrêt du serveur...")

        with self.lock:
            sockets = list(self.clients.keys())
            self.clients.clear()

        for sock in sockets:
            try:
                sock.close()
            except Exception:
                pass

        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass
            self.server_socket = None

        self.refresh_clients_list()
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.host_entry.config(state=tk.NORMAL)
        self.port_entry.config(state=tk.NORMAL)

    def accept_loop(self) -> None:
        assert self.server_socket is not None
        while self.running:
            try:
                client_socket, address = self.server_socket.accept()
                thread = threading.Thread(
                    target=self.handle_client, args=(client_socket, address), daemon=True
                )
                thread.start()
            except OSError:
                break
            except Exception as exc:
                self.log(f"[ERREUR] accept() a échoué: {exc}")
                break

    def handle_client(self, client_socket: socket.socket, address: tuple[str, int]) -> None:
        username = None
        buffer = ""
        try:
            hello_msg, buffer = self.recv_encrypted_message(client_socket, buffer)
            if hello_msg is None:
                return

            if hello_msg.startswith("@HELLO@|"):
                username = hello_msg.split("|", 1)[1].strip()
            else:
                username = ""
            if not username:
                username = f"{address[0]}:{address[1]}"
            requested_username = username
            username = self.make_username_unique(username)

            with self.lock:
                self.clients[client_socket] = username
            self.refresh_clients_list()
            self.send_userlist_to_all()
            self.send_to_socket(client_socket, USERNAME_PREFIX + username)
            self.send_history_to_client(client_socket, username, requested_username)

            self.log(f"[SYSTEME] {username} connecté depuis {address[0]}:{address[1]}")
            self.broadcast(f"[SYSTEME] {username} a rejoint le chat.", sender_socket=client_socket)
            self.send_to_socket(client_socket, "[SYSTEME] Connecté au serveur.")

            while self.running:
                message, buffer = self.recv_encrypted_message(client_socket, buffer)
                if message is None:
                    break
                if not message:
                    continue
                self.route_message(username, message, client_socket)

        except Exception:
            pass
        finally:
            with self.lock:
                old_name = self.clients.pop(client_socket, None)
            self.refresh_clients_list()
            self.send_userlist_to_all()
            try:
                client_socket.close()
            except Exception:
                pass

            if old_name:
                self.log(f"[SYSTEME] {old_name} déconnecté.")
                self.broadcast(f"[SYSTEME] {old_name} a quitté le chat.")

    def broadcast(self, message: str, sender_socket: socket.socket | None = None) -> None:
        with self.lock:
            client_sockets = list(self.clients.keys())

        dead_clients: list[tuple[socket.socket, str]] = []
        for client_sock in client_sockets:
            if sender_socket is not None and client_sock == sender_socket:
                continue
            if not self.send_to_socket(client_sock, message):
                dead_clients.append((client_sock, self.clients.get(client_sock, "Inconnu")))

        if dead_clients:
            with self.lock:
                for dead_sock, username in dead_clients:
                    self.clients.pop(dead_sock, None)
                    try:
                        dead_sock.close()
                    except Exception:
                        pass
                    self.log(f"[SYSTEME] {username} est déconnecté.")
            self.refresh_clients_list()
            self.send_userlist_to_all()

    def route_message(self, sender_name: str, raw_message: str, sender_socket: socket.socket) -> None:
        if raw_message.startswith("@PRIVATE@|"):
            parts = raw_message.split("|", 2)
            if len(parts) != 3:
                self.send_to_socket(sender_socket, "[SYSTEME] Format privé invalide.")
                return
            recipient, msg = parts[1].strip(), parts[2].strip()
            if not recipient or not msg:
                self.send_to_socket(sender_socket, "[SYSTEME] Message privé incomplet.")
                return
            self.send_private_message(sender_name, recipient, msg, sender_socket)
            return

        if raw_message.startswith("@BROADCAST@|"):
            msg = raw_message.split("|", 1)[1].strip()
            if not msg:
                return
        else:
            msg = raw_message

        formatted = f"{sender_name}: {msg}"
        self.broadcast(formatted, sender_socket=sender_socket)
        self.save_history(
            sender=sender_name,
            recipient="BROADCAST",
            message_type="broadcast",
            content=msg,
        )

    def send_private_message(
        self, sender_name: str, recipient_name: str, msg: str, sender_socket: socket.socket
    ) -> None:
        target_socket = None
        with self.lock:
            for sock, username in self.clients.items():
                if username == recipient_name:
                    target_socket = sock
                    break

        if target_socket is None:
            self.send_to_socket(sender_socket, f"[SYSTEME] Destinataire introuvable: {recipient_name}")
            return

        to_recipient = f"[PRIVE] {sender_name}: {msg}"
        to_sender = f"[PRIVE] {sender_name} -> {recipient_name}: {msg}"
        self.send_to_socket(target_socket, to_recipient)
        if target_socket != sender_socket:
            self.send_to_socket(sender_socket, to_sender)
        self.save_history(
            sender=sender_name,
            recipient=recipient_name,
            message_type="private",
            content=msg,
        )

    def send_to_socket(self, client_socket: socket.socket, message: str) -> bool:
        try:
            encrypted = encrypt_payload(self.key, message)
            client_socket.sendall((encrypted + "\n").encode("utf-8"))
            return True
        except Exception:
            return False

    def recv_encrypted_message(
        self, client_socket: socket.socket, buffer: str
    ) -> tuple[str | None, str]:
        while True:
            while "\n" not in buffer:
                data = client_socket.recv(1024)
                if not data:
                    return None, buffer
                buffer += data.decode("utf-8", errors="ignore")

            line, buffer = buffer.split("\n", 1)
            line = line.strip()
            if not line:
                continue
            try:
                return decrypt_payload(self.key, line), buffer
            except Exception:
                continue

    def make_username_unique(self, requested_name: str) -> str:
        base = requested_name
        suffix = 1
        with self.lock:
            used = set(self.clients.values())
        candidate = base
        while candidate in used:
            suffix += 1
            candidate = f"{base}_{suffix}"
        return candidate

    def send_userlist_to_all(self) -> None:
        with self.lock:
            users = sorted(self.clients.values())
            sockets = list(self.clients.keys())
        payload = USERLIST_PREFIX + ",".join(users)
        for sock in sockets:
            self.send_to_socket(sock, payload)

    def init_database(self) -> bool:
        if not MYSQL_AVAILABLE:
            return False
        with self.db_lock:
            connection = None
            try:
                connection = mysql.connector.connect(
                    host=MYSQL_HOST,
                    port=MYSQL_PORT,
                    user=MYSQL_USER,
                    password=MYSQL_PASSWORD,
                )
                cursor = connection.cursor()
                cursor.execute(CREATE_DATABASE_QUERY)
                cursor.close()
                connection.close()

                connection = mysql.connector.connect(
                    host=MYSQL_HOST,
                    port=MYSQL_PORT,
                    user=MYSQL_USER,
                    password=MYSQL_PASSWORD,
                    database=MYSQL_DATABASE,
                )
                cursor = connection.cursor()
                cursor.execute(CREATE_HISTORY_TABLE_QUERY)
                connection.commit()
                cursor.close()
                return True
            except Exception as exc:
                self.log(f"[ERREUR] Initialisation MySQL échouée: {exc}")
                return False
            finally:
                if connection is not None and connection.is_connected():
                    connection.close()

    def save_history(self, sender: str, recipient: str, message_type: str, content: str) -> None:
        if not MYSQL_AVAILABLE:
            return
        with self.db_lock:
            connection = None
            try:
                connection = mysql.connector.connect(
                    host=MYSQL_HOST,
                    port=MYSQL_PORT,
                    user=MYSQL_USER,
                    password=MYSQL_PASSWORD,
                    database=MYSQL_DATABASE,
                )
                cursor = connection.cursor()
                # Garantit la présence de la table avant chaque insertion.
                cursor.execute(CREATE_HISTORY_TABLE_QUERY)
                cursor.execute(
                    f"""
                    INSERT INTO {HISTORY_TABLE} (sender, recipient, message_type, content)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (sender, recipient, message_type, content),
                )
                connection.commit()
                cursor.close()
            except Exception as exc:
                self.log(f"[ERREUR] Sauvegarde historique échouée: {exc}")
            finally:
                if connection is not None and connection.is_connected():
                    connection.close()

    def load_history_for_user(self, usernames: list[str], limit: int = HISTORY_LIMIT) -> list[str]:
        if not MYSQL_AVAILABLE:
            return []
        unique_names = [u for u in dict.fromkeys(usernames) if u]
        if not unique_names:
            return []
        with self.db_lock:
            connection = None
            try:
                connection = mysql.connector.connect(
                    host=MYSQL_HOST,
                    port=MYSQL_PORT,
                    user=MYSQL_USER,
                    password=MYSQL_PASSWORD,
                    database=MYSQL_DATABASE,
                )
                cursor = connection.cursor()
                cursor.execute(CREATE_HISTORY_TABLE_QUERY)
                placeholders = ", ".join(["%s"] * len(unique_names))
                query = f"""
                    SELECT sender, recipient, message_type, content, created_at
                    FROM {HISTORY_TABLE}
                    WHERE message_type = 'broadcast'
                    OR sender IN ({placeholders})
                    OR recipient IN ({placeholders})
                    ORDER BY id DESC
                    LIMIT {int(limit)}
                """
                params = tuple(unique_names + unique_names)
                cursor.execute(query, params)
                rows = cursor.fetchall()
                cursor.close()

                history_lines: list[str] = []
                for sender, recipient, message_type, content, created_at in reversed(rows):
                    ts = created_at.strftime("%Y-%m-%d %H:%M:%S") if created_at else ""
                    if message_type == "broadcast":
                        history_lines.append(f"[HIST {ts}] {sender}: {content}")
                    elif recipient in unique_names:
                        history_lines.append(f"[HIST {ts}] [PRIVE] {sender}: {content}")
                    else:
                        history_lines.append(f"[HIST {ts}] [PRIVE] {sender} -> {recipient}: {content}")
                return history_lines
            except Exception as exc:
                self.log(f"[ERREUR] Chargement historique échoué: {exc}")
                return []
            finally:
                if connection is not None and connection.is_connected():
                    connection.close()

    def send_history_to_client(
        self, client_socket: socket.socket, username: str, requested_username: str
    ) -> None:
        history_lines = self.load_history_for_user([username, requested_username])
        if not history_lines:
            self.send_to_socket(client_socket, "[SYSTEME] Aucun historique disponible.")
            return
        self.send_to_socket(client_socket, f"[SYSTEME] Historique ({len(history_lines)} messages):")
        for line in history_lines:
            self.send_to_socket(client_socket, line)

    def log(self, message: str) -> None:
        self.log_queue.put(message)

    def process_log_queue(self) -> None:
        while not self.log_queue.empty():
            message = self.log_queue.get_nowait()
            self.log_area.config(state=tk.NORMAL)
            self.log_area.insert(tk.END, message + "\n")
            self.log_area.see(tk.END)
            self.log_area.config(state=tk.DISABLED)
        self.root.after(100, self.process_log_queue)

    def refresh_clients_list(self) -> None:
        with self.lock:
            usernames = sorted(self.clients.values())

        def update_ui() -> None:
            self.clients_list.delete(0, tk.END)
            for name in usernames:
                self.clients_list.insert(tk.END, name)

        self.root.after(0, update_ui)

    def on_close(self) -> None:
        self.stop_server()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    ChatServerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
