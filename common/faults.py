"""Fault switches: change ONE line to make a real-world failure happen.

Everything is off by default. The comment on each switch says what you
should then see. Edit the line and restart the program.
"""

import time

_STARTED = time.monotonic()  # when this program started, for NETWORK_SILENT_AFTER_S

# --- Step 2: TCP connect + handshake ---------------------------------------
SERVER_DROP_AFTER_ACCEPT = False  # server closes every new connection at once → client: "closed the connection"
SERVER_HELLO_DELAY_S = 0.0        # server holds HELLO_OK this long; over 5 → client: "did not answer in time"
CLIENT_WRONG_VERSION = False      # client says v=99 → server logs a version error and closes
CLIENT_SEND_GARBAGE = False       # client sends an HTTP request instead of HELLO → server rejects the length
CLIENT_SILENT = False             # client connects and says nothing → server closes it after 10 s

# --- Step 3: login + online table ------------------------------------------
CLIENT_WRONG_PASSWORD = False       # client adds "x" to the password → "Refused: wrong username or password"
CLIENT_SKIP_AUTH = False            # client sends LOGOUT instead of AUTH → AUTH_FAIL invalid_request
CLIENT_QUIT_WITHOUT_LOGOUT = False  # client closes without LOGOUT, like a crash → server still marks it offline
SERVER_AUTH_DELAY_S = 0.0           # server holds AUTH_OK this long; over 5 → client gives up, server cleans up
SERVER_KEEP_STALE_SESSION = False   # server forgets to remove users who leave → their next login: already_online

# --- Step 4: one thread per client ------------------------------------------
SERVER_SINGLE_THREADED = False   # serve clients one at a time, like step 3 → while alice is online, bob "did not answer in time"
SERVER_TABLE_RACE_GAP_S = 0.0    # online table loses its lock and waits this long inside add(); try 3, then log alice
                                 # in from two terminals within 3 s → both get in (a race condition)
SERVER_BUG_AFTER_LOGIN = False   # a bug (unexpected exception) in each client's thread → that client is cut off,
                                 # the server logs the traceback and everyone else carries on

# --- Step 5: UDP transport + chat routing ----------------------------------
# The UDP_* switches act on every packet this program sends (transport/faulty_socket.py).
UDP_LOSS_RATE = 0.0      # share of packets lost (0.3 = 30 %) → chat still arrives complete, in order, once
UDP_DUP_RATE = 0.0       # share of packets sent twice → the receiver drops the copy (pkt_num already seen)
UDP_CORRUPT_RATE = 0.0   # share of packets with one bit flipped → checksum fails, dropped, resent later
UDP_DELAY_S = 0.0        # extra delay for every packet
UDP_JITTER_S = 0.0       # plus a random 0..this per packet → later packets overtake earlier ones
SERVER_NO_ECHO = False   # server skips the sender's copy of CHAT → client: "no confirmation after 5 s"
ROUTER_DELAY_S = 0.0     # router waits this long per event → chat slows down, ACKs (other threads) don't

# --- Step 6: file transfer -------------------------------------------------
FILE_DAMAGE_ATTEMPTS = 0       # receiver damages one byte in its first N attempts → SHA-256 mismatch → sent
                               # again from zero; 3 → both sides get FILE_FAIL corrupted
CC_FIXED_WINDOW = 0            # 0 = CUBIC; e.g. 16 = a fixed window of 16 packets, to compare times under loss
SERVER_SKIP_FILE_PEER = False  # server never sends FILE_PEER → receiver ignores the sender's HANDSHAKE,
                               # the sender gives up after 10 s and the receiver gets FILE_FAIL no_answer

# --- Step 7: resilience ----------------------------------------------------
SHORT_TIMEOUTS = False             # idle timeout 3 s and PING every 0.5 s (the "fault demo" timers),
                                   # instead of 10 s and 2 s
NETWORK_SILENT_AFTER_S = 0         # this program's network (UDP and TCP) goes silent this many seconds after it
                                   # starts, like a pulled cable → the server marks it OFFLINE (timeout) after
                                   # 10 more seconds, and it says "lost the server"
NO_PING = False                    # this program never sends PING → an idle peer thinks it is dead after 10 s
CLIENT_SKIP_UDP_HANDSHAKE = False  # client never opens its UDP connection → the server ends the session after 30 s

# --- Step 8: security (option B: only what carries a secret is sealed) -----
CLIENT_WRONG_SHARED_KEY = False     # client uses a different shared.key → the server can't decrypt AUTH:
                                    # "could not decrypt ... (is shared.key the same ...?)", login fails
TAMPER_SEALED_TCP = False           # every sealed TCP frame this program sends gets one bit flipped →
                                    # the other side's AES-GCM check fails and it hangs up
REPLAY_SESSION_FRAMES = False       # every frame this program seals with S is sent twice, like an attacker
                                    # replaying a captured FILE_GO → "replayed ... (wrong counter)", hang up
SERVER_MISMATCHED_FILE_KEYS = False # server gives A and B different F → B can't decrypt A's packets:
                                    # A gives up (no_peer), B gets FILE_FAIL no_answer

# --- Step 9: the browser page (each client's HTTP bridge) -------------------
BRIDGE_DELAY_S = 0.0       # every answer from the bridge waits this long → the page lags (try 2)
BRIDGE_FAIL_POLLS = False  # the poll (/api/state) fails → page: "no answer from the client program,
                           # retrying"; it recovers by itself when the poll works again


def network_silent() -> bool:
    """NETWORK_SILENT_AFTER_S has passed: nothing this program sends or receives gets through."""
    return bool(NETWORK_SILENT_AFTER_S) and time.monotonic() - _STARTED > NETWORK_SILENT_AFTER_S
