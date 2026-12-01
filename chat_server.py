import argparse
import base64
import json
import socket
import threading

class Relay:
    def __init__(self, host: str, port: int, malicious: bool):
        self.host = host
        self.port = port
        self.malicious = malicious
        self.clients = {}  # username -> {socket, writer, public_key, lock}
        self.clients_lock = threading.RLock()
        self.attack_lock = threading.Lock()
        self.pending_attack = None
        self.last_packet = None
        self.stopped = threading.Event()

    def send(self, client, packet):
        try:
            with client["lock"]:
                client["writer"].write(json.dumps(packet, separators=(",", ":")) + "\n")
                client["writer"].flush()
            return True
        except (OSError, BrokenPipeError):
            return False

    def online_packet(self):
        with self.clients_lock:
            return {"type": "USERS", "users": sorted(self.clients)}

    def broadcast_users(self):
        packet = self.online_packet()
        with self.clients_lock:
            clients = list(self.clients.values())
        for client in clients:
            self.send(client, packet)

    def process(self, packet, username, current):
        kind = packet.get("type")
        if kind == "REGISTER":
            name = packet.get("username", "")
            public_key = packet.get("public_key", "")
            if not isinstance(name, str) or not name or len(name) > 32 or not name.replace("_", "").isalnum():
                self.send(current, {"type": "ERROR", "message": "Use a username of 1-32 letters, numbers, or underscores."})
                return username
            if not isinstance(public_key, str) or "BEGIN PUBLIC KEY" not in public_key:
                self.send(current, {"type": "ERROR", "message": "Registration needs a PEM public key."})
                return username
            with self.clients_lock:
                if name in self.clients and self.clients[name]["socket"] is not current["socket"]:
                    self.send(current, {"type": "ERROR", "message": "That username is already online."})
                    return username
                current["public_key"] = public_key
                self.clients[name] = current
                username = name
            self.send(current, {"type": "REGISTERED", "username": name,
                                "users": self.online_packet()["users"]})
            self.broadcast_users()
            print(f"[register] {name} connected (public key only)")
            return username

        if not username:
            self.send(current, {"type": "ERROR", "message": "Register before sending requests."})
            return username
        if kind == "KEY_REQUEST":
            target = packet.get("username")
            with self.clients_lock:
                target_client = self.clients.get(target)
            if target_client:
                self.send(current, {"type": "KEY_RESPONSE", "username": target,
                                         "public_key": target_client["public_key"]})
            else:
                self.send(current, {"type": "ERROR", "message": f"User {target!r} is not online."})
            return username
        if kind == "CHAT":
            recipient = packet.get("recipient")
            with self.clients_lock:
                target = self.clients.get(recipient)
            if not target:
                self.send(current, {"type": "ERROR", "message": f"Recipient {recipient!r} is not online."})
                return username

            outgoing = dict(packet)
            # This is public directory data; the receiver checks fingerprint against the locally pinned key before accepting the signature
            with self.clients_lock:
                sender_client = self.clients.get(username)
            if sender_client:
                outgoing["sender_public_key"] = sender_client["public_key"]
            last_valid_packet = dict(outgoing)
            route_name = recipient
            if self.malicious:
                with self.attack_lock:
                    attack = self.pending_attack
                    self.pending_attack = None
                if attack:
                    mode, argument = attack
                    if mode == "flip":
                        data = bytearray(base64.b64decode(outgoing["ciphertext"]))
                        if data:
                            data[0] ^= 1
                        outgoing["ciphertext"] = base64.b64encode(data).decode("ascii")
                    elif mode == "number":
                        outgoing["message_number"] = int(outgoing["message_number"]) + 1
                    elif mode == "recipient":
                        outgoing["recipient"] = argument
                        route_name = argument
                    elif mode == "redirect":
                        route_name = argument
                    elif mode == "replay":
                        if self.last_packet:
                            old = dict(self.last_packet)
                            with self.clients_lock:
                                old_target = self.clients.get(old.get("recipient"))
                            if old_target:
                                print("[attack] replaying the previous signed packet")
                                self.send(old_target, old)
                    print(f"[attack] applied {mode} to next message")
            with self.clients_lock:
                target = self.clients.get(route_name)
            if not target:
                self.send(current, {"type": "ERROR", "message": f"Attack target {route_name!r} is not online."})
                return username
            # Evidence log: route metadata and encoded ciphertext, never plaintext or an AES key
            print(f"[relay] {outgoing.get('sender')} -> {route_name}; type=CHAT; "
                  f"ciphertext(base64)={outgoing.get('ciphertext', '')}")
            self.last_packet = last_valid_packet
            self.send(target, outgoing)
            return username

        if kind == "QUIT":
            return username
        self.send(current, {"type": "ERROR", "message": f"Unknown message type: {kind!r}"})
        return username

    def handle(self, sock, address):
        reader = sock.makefile("r", encoding="utf-8")
        writer = sock.makefile("w", encoding="utf-8")
        current = {"socket": sock, "reader": reader, "writer": writer,
                   "lock": threading.Lock(), "public_key": ""}
        username = None
        try:
            for line in reader:
                try:
                    packet = json.loads(line)
                    if not isinstance(packet, dict):
                        raise ValueError("packet is not an object")
                except (json.JSONDecodeError, ValueError):
                    self.send(current, {"type": "ERROR", "message": "Malformed JSON packet."})
                    continue
                username = self.process(packet, username, current)
                if packet.get("type") == "QUIT":
                    break
        except (OSError, UnicodeError):
            pass
        finally:
            with self.clients_lock:
                if username and self.clients.get(username) is current:
                    del self.clients[username]
            try:
                reader.close()
                writer.close()
                sock.close()
            except OSError:
                pass
            if username:
                print(f"[disconnect] {username}")
                self.broadcast_users()

    def schedule_attack(self, text):
        parts = text.strip().split()
        if not self.malicious:
            print("Start with --malicious to enable attack demonstrations.")
            return
        if len(parts) == 1 and parts[0] == "replay":
            value = ("replay", "")
        elif len(parts) == 1 and parts[0] in {"flip", "number"}:
            value = (parts[0], "")
        elif len(parts) == 2 and parts[0] in {"recipient", "redirect"}:
            value = (parts[0], parts[1])
        elif parts == ["off"]:
            with self.attack_lock:
                self.pending_attack = None
            print("No one-shot attack queued.")
            return
        else:
            print("Use: flip | number | recipient USER | redirect USER | replay | off")
            return
        with self.attack_lock:
            self.pending_attack = value
        print(f"Queued one-shot attack: {value[0]} {value[1]}".rstrip())

    def run(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen()
        server.settimeout(1.0)
        print(f"Relay listening on {self.host}:{self.port}")
        print("Server commands: users, quit" + (", attack ..." if self.malicious else ""))
        threading.Thread(target=self.admin_loop, daemon=True).start()
        try:
            while not self.stopped.is_set():
                try:
                    sock, address = server.accept()
                except socket.timeout:
                    continue
                print(f"[connection] {address[0]}:{address[1]}")
                threading.Thread(target=self.handle, args=(sock, address), daemon=True).start()
        except KeyboardInterrupt:
            print("\nStopping relay...")
        finally:
            server.close()

    def admin_loop(self):
        while True:
            try:
                command = input("server> ").strip()
            except EOFError:
                return
            if command == "quit":
                self.stopped.set()
                return
            if command == "users":
                with self.clients_lock:
                    print("Online:", ", ".join(sorted(self.clients)) or "(none)")
            elif command.startswith("attack"):
                self.schedule_attack(command[len("attack"):].strip())
            elif command:
                print("Commands: users, quit, attack flip|number|recipient USER|redirect USER|replay|off")


def main():
    parser = argparse.ArgumentParser(description="Encrypted-chat assignment relay")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: localhost only)")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--malicious", action="store_true", help="enable one-shot tampering commands")
    args = parser.parse_args()
    Relay(args.host, args.port, args.malicious).run()


if __name__ == "__main__":
    main()
