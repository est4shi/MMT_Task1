"""Shared settings for the server and the client.

Every number the protocol spec (docs/PROTOCOL.md) mentions lives here, so the
code and the document never disagree. Later steps make each value
overridable from the command line; change the default here, not in the code.
Target platform: Windows 10/11.
"""

from pathlib import Path

# --- Files -----------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
USERS_FILE = PROJECT_ROOT / "data" / "users.json"  # server only: salted password hashes
DOWNLOADS_DIR = PROJECT_ROOT / "downloads"          # received files, one folder per user
SHARED_KEY_FILE = PROJECT_ROOT / "shared.key"       # the pre-shared key (step 8); made when first needed

# --- Addresses -------------------------------------------------------------
SERVER_HOST = "127.0.0.1"   # default server IP the client connects to first
SERVER_TCP_PORT = 9000      # control channel: login + all requests
SERVER_UDP_PORT = 9001      # chat, presence, keepalive
HTTP_PORT = 8080            # each client's HTTP bridge, on its own made-up 127.x.y.z

# --- Protocol --------------------------------------------------------------
PROTOCOL_VERSION = 1        # "v" in HELLO

# --- Logs: "14:03:07.120 INFO    server.tcp: 127.45.3.17:52311 connected" ----
LOG_FORMAT = "%(asctime)s.%(msecs)03d %(levelname)-7s %(name)s: %(message)s"
LOG_TIME_FORMAT = "%H:%M:%S"

# --- Sizes (bytes) ---------------------------------------------------------
MAX_FRAME_BODY = 64 * 1024  # one length-prefixed message (TCP, or UDP stream 0)
MAX_PACKET_SIZE = 1200      # one UDP packet, small enough that IP never fragments it

# --- Timers (seconds) ------------------------------------------------------
CONNECT_TIMEOUT_S = 5.0            # client gives up opening the TCP connection
REPLY_TIMEOUT_S = 5.0              # client gives up waiting for the server's answer (HELLO_OK ...)
ACCEPT_POLL_S = 0.5                # accept() wakes this often to notice stop() and Ctrl+C
LOGIN_TIMEOUT_S = 10.0             # server drops a TCP client that hasn't logged in
STOP_WAIT_S = 2.0                  # on shutdown, wait this long for client threads to finish
PENDING_SESSION_TIMEOUT_S = 30.0   # AUTH_OK sent, UDP HANDSHAKE still missing
PING_INTERVAL_S = 2.0              # send PING after this long with nothing else sent (the heartbeat)
IDLE_TIMEOUT_S = 10.0              # no valid packet this long → connection dead
SHORT_PING_INTERVAL_S = 0.5        # the same two with faults.SHORT_TIMEOUTS ("3 s in fault demos")
SHORT_IDLE_TIMEOUT_S = 3.0
FILE_ACCEPT_TIMEOUT_S = 30.0       # offer unanswered, or accepted but never started
FILE_DONE_MIN_WAIT_S = 5.0         # after FIN, wait max(this, 4 × RTO) for FILE_DONE
PARTIAL_KEEP_S = 600.0             # keep an interrupted .part file this long for resume
MAX_ACK_DELAY_S = 0.025            # receiver sends an ACK within this time (5–25 ms)
TICK_INTERVAL_S = 0.010            # timer thread period (5–10 ms; 20 ms if sleeps are coarse)

# --- Retransmission timeout: RTO = EstimatedRTT + 4·DevRTT (Ch3) --------------
RTT_ALPHA = 0.125           # weight of a new sample in EstimatedRTT
RTT_BETA = 0.25             # weight of a new sample in DevRTT
INITIAL_RTO_S = 1.0         # before the first RTT sample
MIN_RTO_S = 0.2             # at least 5–10 × the worst time.sleep() error measured
MAX_RTO_S = 3.0             # RTO doubles on each timeout but never goes above this

# --- UDP transport: Selective Repeat (Ch3) -----------------------------------
SR_WINDOW = 512             # most packets in flight (and buffered by a receiver); CUBIC decides below it
LOSS_THRESHOLD = 3          # a packet is lost once a packet sent 3 or more after it is ACKed,
LOSS_TIME_THRESHOLD = 9 / 8  # or once a later one is ACKed and 9/8 RTT have passed (RFC 9002),
LOSS_TIME_MIN_S = 0.025      # but at least this long: our timers tick every 10 ms and packets
                             # can arrive a few ms out of order (RFC 9002 "kGranularity")
ACK_EVERY = 2               # ACK at once after this many packets, else within MAX_ACK_DELAY_S
MAX_ACK_RANGES = 32         # (first, last) ranges in one ACK frame, newest first
MAX_KEPT_RANGES = 256       # received-packet ranges remembered to spot duplicates
UDP_RECV_SIZE = 65535       # recvfrom() buffer: any datagram fits, so none is cut short

# --- Congestion control: CUBIC (Ch3), in packets -----------------------------
INITIAL_CWND = 10           # packets in flight before the first ACK (as in RFC 6928)
MIN_CWND = 2
CUBIC_C = 0.4               # how fast the cubic curve grows
CUBIC_BETA = 0.7            # on a loss, cwnd = 0.7 · cwnd

# --- File transfer (step 6) --------------------------------------------------
MAX_FILE_SIZE = 200 * 1024 * 1024   # bytes in one offered file
FILE_BLOCK = 64 * 1024              # the sender reads the file this much at a time
FILE_BUFFER = 1024 * 1024           # at most this many unsent bytes queued (backpressure)
PEER_CONNECT_TIMEOUT_S = 10.0       # sender gives up if the receiver never answers HANDSHAKE
FILE_STALL_S = 30.0                 # no progress this long: the transfer fails (resume: step 7)

# --- Application limits ----------------------------------------------------
MAX_CLIENTS = 100           # open TCP connections (one thread each); more are closed at once
MAX_FILE_ATTEMPTS = 3       # hash mismatch → restart from zero, at most 3 tries in total
CHAT_HISTORY = 50           # messages sent to someone who logs in late
MAX_CHAT_TEXT = 4000        # characters in one chat message
CHAT_CONFIRM_S = 5.0        # client warns if its message has no echo from the server by then
MIN_USERNAME = 3            # characters in a username: letters, digits, _
MAX_USERNAME = 16
MIN_PASSWORD = 8            # characters, checked when an account is created
MAX_PASSWORD = 128

# --- Password hashing: scrypt(password, salt, n, r, p) -----------------------
# scrypt needs 128·n·r bytes of memory per hash (16 MiB here), which makes
# guessing on graphics cards expensive. Measured on the dev laptop: 0.02 s.
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
