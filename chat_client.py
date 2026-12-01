import argparse
import getpass
import json
import os
import socket
import threading
from datetime import datetime, timedelta, timezone

from crypto_utils import (
    encrypt_and_sign, key_fingerprint, load_or_create_keys,
    load_public_key, public_key_pem, verify_then_decrypt,
)


class ChatClient:
    def __init__(self, name, host, port, data_dir):
        self.name = name
        self.host = host
        self.port = port
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(data_dir, exist_ok=True)
        self.trust_path = os.path.join(self.data_dir, "trusted_keys.json")
        self.trusted = self.read_json(self.trust_path, {})
        self.key_cache = {}
        self.key_waiters = {}
        self.waiters_lock = threading.Lock()
        self.console_lock = threading.RLock()
        self.write_lock = threading.Lock()
        self.registered = threading.Event()
        self.stop = threading.Event()
        self.next_number = 1
        self.last_number = {}

    @staticmethod
    def read_json(path, default):
        try:
            with open(path, "r", encoding="utf-8") as file:
                return json.load(file)
        except FileNotFoundError:
            return default

    def say(self, message=""):
        with self.console_lock:
            print(message, flush=True)

    def send_packet(self, packet):
        line = json.dumps(packet, separators=(",", ":")) + "\n"
        with self.write_lock:
            self.writer.write(line)
            self.writer.flush()

    def pin_key(self, username, pem):
        try:
            public_key = load_public_key(pem)
            fingerprint = key_fingerprint(public_key)
        except (ValueError, TypeError):
            self.say(f"[reject] Could not parse {username}'s public key.")
            return None
        pinned = self.trusted.get(username)
        if pinned and pinned != fingerprint:
            self.say(f"[reject] {username}'s key changed. Expected {pinned}; received {fingerprint}.")
            return None
        if not pinned:
            with self.console_lock:
                print(f"\nFirst use of {username}. Public-key SHA-256 fingerprint:\n{fingerprint}")
                print("Compare this fingerprint with the other user through a separate trusted channel.")
                answer = input("Trust and save this key? [y/N] ").strip().lower()
            if answer != "y":
                self.say(f"[reject] You did not trust {username}'s key.")
                return None
            self.trusted[username] = fingerprint
            temp_path = self.trust_path + ".tmp"
            with open(temp_path, "w", encoding="utf-8") as file:
                json.dump(self.trusted, file, indent=2)
            os.replace(temp_path, self.trust_path)
        self.key_cache[username] = public_key
        return public_key

    def request_key(self, username, timeout=10):
        if username in self.key_cache:
            return self.key_cache[username]
        event = threading.Event()
        with self.waiters_lock:
            self.key_waiters[username] = {"event": event, "pem": None}
        self.send_packet({"type": "KEY_REQUEST", "username": username})
        if not event.wait(timeout):
            with self.waiters_lock:
                self.key_waiters.pop(username, None)
            raise TimeoutError(f"No public key response for {username}.")
        with self.waiters_lock:
            waiter = self.key_waiters.pop(username, None)
        if not waiter or not waiter["pem"]:
            return None
        return self.pin_key(username, waiter["pem"])

    def handle_chat(self, packet):
        sender = packet.get("sender", "?")
        try:
            sender_key = self.pin_key(sender, packet["sender_public_key"])
            if sender_key is None:
                return
            message_number = int(packet["message_number"])
            previous = self.last_number.get(sender, 0)
            if message_number <= previous:
                self.say(f"[reject] Replay/out-of-order message from {sender}: "
                         f"number {message_number}, last accepted {previous}.")
                return
            stamp = datetime.fromisoformat(packet["timestamp"])
            now = datetime.now(timezone.utc)
            if stamp.tzinfo is None or abs(now - stamp) > timedelta(minutes=5):
                self.say(f"[reject] Message from {sender} has a stale or invalid timestamp.")
                return
            text = verify_then_decrypt(packet, self.name, self.private_key, sender_key)
        except (KeyError, TypeError, ValueError, TimeoutError) as error:
            self.say(f"[reject] Message from {sender}: {error}")
            return
        self.last_number[sender] = message_number
        self.say(f"\n[{sender} → you, verified] {text}")

    def receive_loop(self):
        try:
            for line in self.reader:
                if self.stop.is_set():
                    break
                try:
                    packet = json.loads(line)
                except json.JSONDecodeError:
                    self.say("[error] Server sent malformed JSON.")
                    continue
                kind = packet.get("type")
                if kind == "REGISTERED":
                    self.registered.set()
                    self.say(f"Connected as {self.name}. Online: {', '.join(packet.get('users', []))}")
                elif kind == "USERS":
                    self.say("Online users: " + (", ".join(packet.get("users", [])) or "(none)"))
                elif kind == "KEY_RESPONSE":
                    username = packet.get("username")
                    with self.waiters_lock:
                        waiter = self.key_waiters.get(username)
                        if waiter:
                            waiter["pem"] = packet.get("public_key")
                            waiter["event"].set()
                elif kind == "CHAT":
                    self.handle_chat(packet)
                elif kind == "ERROR":
                    self.say("[server] " + packet.get("message", "Unknown error"))
                else:
                    self.say(f"[error] Unexpected server packet: {kind!r}")
        except (OSError, UnicodeError):
            if not self.stop.is_set():
                self.say("[connection] Lost connection to the relay.")
        finally:
            self.stop.set()
            self.registered.set()

    def run(self, password):
        os.chdir(self.data_dir)
        self.private_key, self.public_key = load_or_create_keys(self.name, password)
        self.say(f"Your key fingerprint (share/compare this out of band): {key_fingerprint(self.public_key)}")
        self.sock = socket.create_connection((self.host, self.port), timeout=10)
        self.sock.settimeout(None)
        self.reader = self.sock.makefile("r", encoding="utf-8")
        self.writer = self.sock.makefile("w", encoding="utf-8")
        threading.Thread(target=self.receive_loop, daemon=True).start()
        self.send_packet({"type": "REGISTER", "username": self.name,
                          "public_key": public_key_pem(self.public_key)})
        if not self.registered.wait(10) or self.stop.is_set():
            raise ConnectionError("Registration did not complete.")
        self.say("Type: USERNAME message | /users | /key USERNAME | /quit")
        try:
            while not self.stop.is_set():
                with self.console_lock:
                    line = input("> ").strip()
                if not line:
                    continue
                if line == "/quit":
                    self.send_packet({"type": "QUIT"})
                    break
                if line == "/users":
                    self.say("Online list is sent by the server when users connect or leave.")
                    continue
                if line.startswith("/key "):
                    name = line.split(maxsplit=1)[1]
                    try:
                        self.request_key(name)
                        self.say(f"Pinned public key for {name}.")
                    except (TimeoutError, OSError) as error:
                        self.say(str(error))
                    continue
                parts = line.split(maxsplit=1)
                if len(parts) != 2:
                    self.say("Use USERNAME message, /key USERNAME, /users, or /quit.")
                    continue
                recipient, message = parts
                try:
                    recipient_key = self.request_key(recipient)
                    if recipient_key is None:
                        continue
                    packet = encrypt_and_sign(message, self.name, recipient,
                                              self.next_number, recipient_key,
                                              self.private_key)
                    self.send_packet(packet)
                    self.say(f"[sent] Encrypted and signed message #{self.next_number} to {recipient}.")
                    self.next_number += 1
                except (TimeoutError, OSError, ValueError) as error:
                    self.say(f"[send failed] {error}")
        except (EOFError, KeyboardInterrupt):
            self.say("\nClosing client.")
        finally:
            self.stop.set()
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()


def main():
    parser = argparse.ArgumentParser(description="Encrypted-chat assignment client")
    parser.add_argument("--name", required=True, help="username (letters/numbers/underscore)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--data-dir", help="where to store this user's PEM keys and key pins")
    args = parser.parse_args()
    if not args.name.replace("_", "").isalnum() or len(args.name) > 32:
        parser.error("username must be 1-32 letters, numbers, or underscores")
    data_dir = args.data_dir or os.path.join("client_data", args.name)
    password = getpass.getpass(f"Password for {args.name}'s private key: ").encode("utf-8")
    if len(password) < 8:
        parser.error("choose a private-key password of at least 8 characters")
    try:
        ChatClient(args.name, args.host, args.port, data_dir).run(password)
    except (OSError, ConnectionError, ValueError) as error:
        print(f"Client error: {error}")


if __name__ == "__main__":
    main()
