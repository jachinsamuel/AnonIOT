# AnonAuth IoT — Anonymous Authentication for Public IoT

A research-grade prototype demonstrating an anonymous, privacy-focused authentication scheme tailored for public IoT devices (e.g., EV chargers, public parking spots, Wi-Fi hotspots). 

The system enforces privacy by guaranteeing that no personally identifiable information (PII) is ever checked, stored, or processed, while concurrently utilizing five layers of defense-in-depth security.

---

## 🔒 Layered Security Architecture

The application implements **5 core security features** to protect user privacy and secure device access:

1. **Simulated Blockchain Audit Log:** Every critical event (Registration, Access Granted, Access Denied, Token Revocation, Deletion) is serialized, hashed (SHA-256), and linked into a tamper-evident cryptographic blockchain.
2. **Replay Attack Prevention (Nonce + OTT):** Registrations issue a unique One-Time Token (OTT) combined with a cryptographically secure random Nonce. Once used, the nonce is permanently blacklisted, making replay attacks impossible.
3. **Anomaly Detection (Brute Force Protection):** Local rate-limiting monitors access attempts. Multiple authentication failures from a single IP address trigger an automatic 5-minute block.
4. **Token Revocation List (TRL):** Administrators can proactively invalidate an anonymous user's active token prior to usage. The revocation event is recorded transparently on the blockchain.
5. **Threat Intelligence Integration:** Supports real-time reputation analysis by querying the AbuseIPDB API to block malicious or flagged IP addresses.

---

## 📂 Project Structure

```text
AnonIOT/
│
├── app.py          # Flask backend server containing blockchain, cryptography, and logic
├── user.html       # User Portal for anonymous registration, access requests, and erasure
├── admin.html      # Admin Panel for blockchain audit explorer, stats, and token revocation
└── .gitignore      # Git exclusion patterns
```

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.7+ installed.

### 1. Install Dependencies
Install the required packages using `pip`:
```bash
pip install Flask flask-cors requests
```

### 2. Run the Backend Server
Start the Flask development server:
```bash
python app.py
```
The server will run on `http://localhost:5000`. If you start the frontend portals without running the server, they will automatically run in a fallback **Session Storage Demo Mode** so you can still preview their functionality in the browser.

### 3. Open the Frontend Portals
Since the frontend is built using standard, modern Vanilla HTML and CSS, you can open the files directly in any web browser:
- Double-click **[user.html](user.html)** to open the User Portal.
- Double-click **[admin.html](admin.html)** to open the Admin Panel.

---

## 🛠️ Configuration

### Threat Intelligence API Key (Optional)
To enable the **AbuseIPDB Threat Intelligence** integration (Feature 5), set the `ABUSEIPDB_KEY` environment variable prior to starting the server:

**On Windows (PowerShell):**
```powershell
$env:ABUSEIPDB_KEY="your_api_key_here"
python app.py
```

**On Linux/macOS:**
```bash
export ABUSEIPDB_KEY="your_api_key_here"
python app.py
```

---

## 🛡️ GDPR Compliance

- **Article 17 (Right to Erasure):** The "Delete Account" action permanently expunges the anonymous ID from the system memory. A receipt block is written to the blockchain containing only the anonymous ID, proving GDPR execution while remaining entirely free of personal identifier traces.
