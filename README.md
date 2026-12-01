CSC154 SECURE CHAT APP PROJECT
Winni Wu
11/30/2026

BEFORE YOU START
1. Extract the project ZIP.
2. Open Command Prompt in the folder that contains chat_server.py, chat_client.py, crypto_utils.py, and requirements.txt.
3. Keep all clients and the server on the same computer.

ONE-TIME SETUP
Run these commands once from the project folder:

    py -m venv .venv
    .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt

If .venv already exists, do not create it again. In each new Command Prompt,
go to the project folder and activate the existing environment:

    .venv\Scripts\activate.bat

START THE SERVER
Open one Command Prompt, activate .venv, and run:

    python chat_server.py --malicious

Leave the server window open. It accepts commands such as users, attack flip,
attack number, attack recipient Carol, attack redirect Carol, attack replay,
and quit.

START THREE CLIENTS
Open three more Command Prompts. In each one, go to the project folder and
activate the same .venv. Run one command in each window:

    python chat_client.py --name Alice --data-dir client_data/Alice
    python chat_client.py --name Bob --data-dir client_data/Bob
    python chat_client.py --name Carol --data-dir client_data/Carol

Each client asks for a password of at least 8 characters. Remember each
password; it protects that user's private key. The first run creates the key.

SEND A MESSAGE
At Alice's client prompt, type:

    Bob Hi Bob, this is a test.

The format is: recipient name, a space, then the message.
Bob should see the decrypted message marked "verified" in Bob's window.

FIRST-TIME KEY APPROVAL
The first time Bob receives a message from Alice, Bob may be asked to trust
Alice's public-key fingerprint. Compare it with Alice's fingerprint through
a separate trusted channel, then type y. If Bob's window is waiting at the >
prompt and no question appears, press Enter once to let the prompt show.

SHOW AN ATTACK
In the server window, queue an attack before Alice sends another message.
For example:

    attack flip

Then send a message from Alice to Bob. Bob should reject the modified packet.
For replay: first send a normal message, enter attack replay in the server
window, then send another message. Bob should reject the repeated one.

EXIT
Type /quit in each client window. Type quit in the server window.
