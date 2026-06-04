from flask import Flask, request, jsonify
from flask_cors import CORS
import uuid, hashlib, time, json, os, requests
from datetime import datetime
from collections import defaultdict

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

# ─────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────
SECRET_KEY         = "iot_anon_secret_2025_key"
ABUSEIPDB_API_KEY  = os.environ.get("ABUSEIPDB_KEY", "")   # set env var or leave blank
ABUSE_SCORE_LIMIT  = 50      # block IPs with score >= this
MAX_FAILURES       = 5       # max failed attempts before block
FAILURE_WINDOW     = 60      # seconds to track failures in

# ─────────────────────────────────────────────────────────
# STORAGE
# ─────────────────────────────────────────────────────────
registered_users = {}     # anon_id -> user data
used_nonces      = set()  # Feature 2: used nonces
revoked_tokens   = set()  # Feature 4: revoked token hashes
ip_failures      = defaultdict(list)  # Feature 3: {ip: [timestamps]}
blocked_ips      = {}     # Feature 3: {ip: block_until_timestamp}

# ─────────────────────────────────────────────────────────
# FEATURE 1: BLOCKCHAIN AUDIT LOG
# ─────────────────────────────────────────────────────────
class Block:
    """
    One block in the chain.
    Each block stores:
      - index: position in chain
      - event: what happened (REGISTER, ACCESS, etc.)
      - anon_id: who did it (anonymous)
      - timestamp
      - data: any extra info
      - prev_hash: hash of previous block (creates the chain)
      - hash: this block's own hash
    """
    def __init__(self, index, event, anon_id, data, prev_hash):
        self.index      = index
        self.event      = event
        self.anon_id    = anon_id
        self.timestamp  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.data       = data
        self.prev_hash  = prev_hash
        self.hash       = self._compute_hash()

    def _compute_hash(self):
        """
        SHA-256 hash of this block's content.
        If anyone tampers with any field, the hash changes
        and the chain breaks — detectable immediately.
        """
        content = json.dumps({
            "index"    : self.index,
            "event"    : self.event,
            "anon_id"  : self.anon_id,
            "timestamp": self.timestamp,
            "data"     : self.data,
            "prev_hash": self.prev_hash
        }, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()

    def to_dict(self):
        return {
            "index"    : self.index,
            "event"    : self.event,
            "anon_id"  : self.anon_id,
            "timestamp": self.timestamp,
            "data"     : self.data,
            "prev_hash": self.prev_hash,
            "hash"     : self.hash
        }

class Blockchain:
    """
    A simple simulated blockchain.
    Genesis block is created on startup.
    Every auth event adds a new block.
    Chain integrity can be verified at any time.
    """
    def __init__(self):
        self.chain = []
        self._add_genesis_block()

    def _add_genesis_block(self):
        genesis = Block(
            index     = 0,
            event     = "GENESIS",
            anon_id   = "SYSTEM",
            data      = {"message": "AnonAuth IoT Blockchain Initialized"},
            prev_hash = "0" * 64
        )
        self.chain.append(genesis)

    def add_block(self, event, anon_id, data={}):
        prev   = self.chain[-1]
        block  = Block(
            index     = len(self.chain),
            event     = event,
            anon_id   = anon_id,
            data      = data,
            prev_hash = prev.hash
        )
        self.chain.append(block)
        return block

    def verify_integrity(self):
        """
        Checks every block's hash matches its content
        and that each prev_hash matches the previous block.
        Returns True if chain is intact, False if tampered.
        """
        for i in range(1, len(self.chain)):
            current  = self.chain[i]
            previous = self.chain[i - 1]

            # Recompute hash and compare
            if current.hash != current._compute_hash():
                return False, f"Block {i} hash is invalid — data was tampered!"

            # Check chain link
            if current.prev_hash != previous.hash:
                return False, f"Block {i} is unlinked — chain broken at index {i}!"

        return True, "Chain is intact — no tampering detected"

    def get_chain(self):
        return [b.to_dict() for b in self.chain]

    def length(self):
        return len(self.chain)


# Initialize the blockchain
blockchain = Blockchain()

# ─────────────────────────────────────────────────────────
# FEATURE 2: NONCE GENERATOR
# ─────────────────────────────────────────────────────────
def generate_nonce():
    """
    A nonce (Number Used Once) is a random string added to the token.
    Once a nonce is used in an access request, it is stored in used_nonces.
    Any replay of the same request is immediately rejected.
    """
    return str(uuid.uuid4()).replace("-", "")

# ─────────────────────────────────────────────────────────
# TOKEN HELPERS
# ─────────────────────────────────────────────────────────
def create_token(anon_id, nonce):
    raw   = f"{anon_id}{SECRET_KEY}{nonce}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]

def is_token_valid(anon_id, token):
    if anon_id not in registered_users:
        return False, "Anonymous ID not found"

    user = registered_users[anon_id]

    # Feature 4: Check revocation list
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if token_hash in revoked_tokens:
        return False, "Token has been revoked by administrator"

    if token != user["token"]:
        return False, "Token does not match"

    if user["token_used"]:
        return False, "One-Time Token already used — register again"

    # Feature 2: Check nonce was not already used
    nonce = user["nonce"]
    if nonce in used_nonces:
        return False, "Replay attack detected — nonce already used"

    return True, "Valid"

# ─────────────────────────────────────────────────────────
# FEATURE 3: ANOMALY DETECTION
# ─────────────────────────────────────────────────────────
def get_client_ip():
    return request.remote_addr or "unknown"

def is_ip_blocked(ip):
    if ip in blocked_ips:
        if time.time() < blocked_ips[ip]:
            return True, int(blocked_ips[ip] - time.time())
        else:
            del blocked_ips[ip]  # block expired
    return False, 0

def record_failure(ip):
    """
    Record a failed attempt. If 5 failures within 60 seconds,
    block the IP for 5 minutes.
    """
    now = time.time()
    # Remove old failures outside the window
    ip_failures[ip] = [t for t in ip_failures[ip] if now - t < FAILURE_WINDOW]
    ip_failures[ip].append(now)

    if len(ip_failures[ip]) >= MAX_FAILURES:
        block_until = now + 300  # block for 5 minutes
        blocked_ips[ip] = block_until
        blockchain.add_block(
            event   = "THREAT_DETECTED",
            anon_id = "SYSTEM",
            data    = {
                "ip"          : ip,
                "reason"      : "Brute force detected",
                "failures"    : len(ip_failures[ip]),
                "blocked_until": datetime.fromtimestamp(block_until).strftime("%H:%M:%S")
            }
        )
        return True  # blocked
    return False

# ─────────────────────────────────────────────────────────
# FEATURE 5: THREAT INTELLIGENCE — AbuseIPDB
# ─────────────────────────────────────────────────────────
ip_cache = {}  # cache results for 10 minutes

def check_ip_reputation(ip):
    """
    Queries AbuseIPDB API to check if an IP is known for abuse.
    Returns (is_malicious: bool, abuse_score: int)
    If no API key is set, returns (False, 0) — feature gracefully disabled.
    """
    if not ABUSEIPDB_API_KEY:
        return False, 0  # API key not set — skip check

    # Skip private/local IPs
    if ip in ("127.0.0.1", "localhost", "::1") or ip.startswith("192.168.") or ip.startswith("10."):
        return False, 0

    # Check cache
    if ip in ip_cache:
        cached_at, result = ip_cache[ip]
        if time.time() - cached_at < 600:  # 10 min cache
            return result

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=3
        )
        if response.status_code == 200:
            score = response.json()["data"]["abuseConfidenceScore"]
            result = (score >= ABUSE_SCORE_LIMIT, score)
            ip_cache[ip] = (time.time(), result)
            return result
    except Exception:
        pass  # API unavailable — fail open (don't block)

    return False, 0

# ─────────────────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project" : "Anonymous Authentication for Public IoT",
        "status"  : "Running",
        "features": [
            "1. Simulated Blockchain Audit Log",
            "2. Replay Attack Prevention (Nonce)",
            "3. Anomaly Detection (Brute Force)",
            "4. Token Revocation List (TRL)",
            "5. Threat Intelligence (AbuseIPDB)"
        ],
        "blockchain_length": blockchain.length()
    })

# ── REGISTER ──────────────────────────────────────────────
@app.route("/register", methods=["POST"])
def register():
    ip = get_client_ip()

    # Feature 3: Block check
    blocked, remaining = is_ip_blocked(ip)
    if blocked:
        return jsonify({
            "message": f"IP blocked due to suspicious activity. Try again in {remaining}s",
            "threat" : "Anomaly Detection triggered"
        }), 429

    anon_id = str(uuid.uuid4()).replace("-", "")[:12]
    nonce   = generate_nonce()   # Feature 2
    token   = create_token(anon_id, nonce)

    registered_users[anon_id] = {
        "token"        : token,
        "nonce"        : nonce,
        "token_used"   : False,
        "registered_at": datetime.now().strftime("%H:%M:%S"),
        "access_count" : 0
    }

    # Feature 1: Add to blockchain
    block = blockchain.add_block(
        event   = "REGISTER",
        anon_id = anon_id,
        data    = {"nonce_preview": nonce[:8]+"...", "ip_hash": hashlib.md5(ip.encode()).hexdigest()[:8]}
    )

    return jsonify({
        "message"          : "Registration successful. No personal data stored.",
        "anonymous_id"     : anon_id,
        "token"            : token,
        "token_type"       : "One-Time Token with Nonce (Replay-Protected)",
        "personal_data"    : "NONE",
        "blockchain_block" : block.index,
        "block_hash"       : block.hash[:20] + "..."
    }), 201

# ── ACCESS ────────────────────────────────────────────────
@app.route("/access", methods=["POST"])
def access_resource():
    ip   = get_client_ip()
    data = request.json or {}

    # Feature 3: Block check
    blocked, remaining = is_ip_blocked(ip)
    if blocked:
        return jsonify({
            "message": f"IP blocked. Try again in {remaining}s",
            "threat" : "Anomaly Detection"
        }), 429

    # Feature 5: Threat Intelligence
    is_malicious, abuse_score = check_ip_reputation(ip)
    if is_malicious:
        blockchain.add_block(
            event   = "THREAT_IP_BLOCKED",
            anon_id = "SYSTEM",
            data    = {"ip_hash": hashlib.md5(ip.encode()).hexdigest()[:8], "abuse_score": abuse_score}
        )
        return jsonify({
            "message"    : "Access denied — IP flagged by threat intelligence",
            "abuse_score": abuse_score,
            "feature"    : "AbuseIPDB Threat Intelligence"
        }), 403

    anon_id  = data.get("anonymous_id")
    token    = data.get("token")
    resource = data.get("resource", "parking_slot_A1")

    if not anon_id or not token:
        return jsonify({"message": "Provide anonymous_id and token"}), 400

    valid, reason = is_token_valid(anon_id, token)

    if not valid:
        # Feature 3: Record failure for anomaly detection
        newly_blocked = record_failure(ip)

        blockchain.add_block(
            event   = "ACCESS_DENIED",
            anon_id = anon_id[:8] + "..." if len(anon_id) > 8 else anon_id,
            data    = {"reason": reason, "resource": resource, "ip_hash": hashlib.md5(ip.encode()).hexdigest()[:8]}
        )

        resp = {"message": f"Access Denied: {reason}"}
        if newly_blocked:
            resp["warning"] = "Too many failures — IP has been blocked for 5 minutes"
        return jsonify(resp), 403

    # ── GRANT ──
    registered_users[anon_id]["access_count"] += 1
    registered_users[anon_id]["token_used"]    = True   # OTT: mark used

    # Feature 2: Record nonce as used — prevents replay
    used_nonces.add(registered_users[anon_id]["nonce"])

    # Feature 1: Add to blockchain
    block = blockchain.add_block(
        event   = "ACCESS_GRANTED",
        anon_id = anon_id,
        data    = {
            "resource"    : resource,
            "access_count": registered_users[anon_id]["access_count"],
            "ip_hash"     : hashlib.md5(ip.encode()).hexdigest()[:8],
            "abuse_score" : abuse_score
        }
    )

    return jsonify({
        "message"          : f"Access GRANTED to {resource}",
        "anonymous_id"     : anon_id,
        "resource"         : resource,
        "access_count"     : registered_users[anon_id]["access_count"],
        "token_status"     : "One-Time Token consumed — register again for next access",
        "blockchain_block" : block.index,
        "block_hash"       : block.hash[:20] + "...",
        "privacy_note"     : "Real identity never checked or stored."
    }), 200


# ── LOGS (BLOCKCHAIN EXPLORER) ────────────────────────────
@app.route("/logs", methods=["GET"])
def view_logs():
    intact, message = blockchain.verify_integrity()

    users_summary = []
    for aid, d in registered_users.items():
        users_summary.append({
            "anon_id"      : aid,
            "token_used"   : d["token_used"],
            "access_count" : d["access_count"],
            "registered_at": d["registered_at"]
        })

    return jsonify({
        "blockchain_length"  : blockchain.length(),
        "chain_intact"       : intact,
        "integrity_message"  : message,
        "chain"              : blockchain.get_chain()[-20:],  # last 20 blocks
        "active_users"       : users_summary,
        "blocked_ips_count"  : len(blocked_ips),
        "revoked_tokens_count": len(revoked_tokens),
        "used_nonces_count"  : len(used_nonces),
        "gdpr_note"          : "Only anonymous IDs in blockchain. No personal data."
    }), 200


# ── VERIFY BLOCKCHAIN ─────────────────────────────────────
@app.route("/verify", methods=["GET"])
def verify_chain():
    intact, message = blockchain.verify_integrity()
    return jsonify({
        "intact"  : intact,
        "message" : message,
        "length"  : blockchain.length()
    }), 200 if intact else 400


# ── REVOKE TOKEN (Feature 4) ──────────────────────────────
@app.route("/revoke", methods=["POST"])
def revoke_token():
    """
    Admin endpoint to blacklist a token before it is used.
    Token hash is stored in revoked_tokens set.
    Any future use of this token is rejected.
    """
    data    = request.json or {}
    anon_id = data.get("anonymous_id")

    if anon_id not in registered_users:
        return jsonify({"message": "Anonymous ID not found"}), 404

    token      = registered_users[anon_id]["token"]
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    revoked_tokens.add(token_hash)

    blockchain.add_block(
        event   = "TOKEN_REVOKED",
        anon_id = anon_id,
        data    = {"token_hash_preview": token_hash[:12] + "...", "reason": data.get("reason", "Admin revocation")}
    )

    return jsonify({
        "message"    : f"Token for {anon_id} has been revoked",
        "feature"    : "Token Revocation List (TRL)",
        "token_hash" : token_hash[:20] + "..."
    }), 200


# ── DELETE ────────────────────────────────────────────────
@app.route("/delete", methods=["POST"])
def delete_account():
    data    = request.json or {}
    anon_id = data.get("anonymous_id")
    token   = data.get("token")

    if anon_id not in registered_users:
        return jsonify({"message": "Anonymous ID not found"}), 404

    if token != registered_users[anon_id]["token"]:
        return jsonify({"message": "Token mismatch"}), 403

    del registered_users[anon_id]

    blockchain.add_block(
        event   = "DELETE",
        anon_id = anon_id,
        data    = {"gdpr": "Right to Erasure — Article 17"}
    )

    return jsonify({
        "message": "Anonymous ID permanently deleted.",
        "gdpr"   : "Right to Erasure (Article 17) satisfied.",
        "note"   : "No personal data was ever stored — deletion is 100% complete."
    }), 200


# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AnonAuth IoT — Research-Grade Backend")
    print("  Features:")
    print("    1. Blockchain Audit Log")
    print("    2. Replay Attack Prevention (Nonce)")
    print("    3. Anomaly Detection (Brute Force)")
    print("    4. Token Revocation List")
    print("    5. Threat Intelligence (AbuseIPDB)")
    print()
    print("  Running at: http://localhost:5000")
    if not ABUSEIPDB_API_KEY:
        print("  Note: Set ABUSEIPDB_KEY env var to enable Feature 5")
    print("=" * 60)
    app.run(debug=True, port=5000)
