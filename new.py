import asyncio
import json
import os
import time
import logging
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

# Configure logging
logging.basicConfig(filename='audit.log', level=logging.INFO, 
                    format='%(asctime)s - %(message)s')

# ===== 1. Generate RSA Key Pair and Mock Certificate =====
def generate_keys_and_cert():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    
    # Generate a self-signed certificate (mock CA for demo)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BankA")])
    cert = (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc).replace(year=datetime.now().year + 1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("banka.com")]), critical=False)
            .sign(private_key, hashes.SHA256()))
    
    with open("bank_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open("bank_cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open("bank_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

# ===== 2. User Challenge-Response Authentication =====
def authenticate_user():
    nonce = os.urandom(16).hex()
    # Simulate user signing nonce with their private key (mock)
    user_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    user_signature = user_private_key.sign(nonce.encode(), padding.PKCS1v15(), hashes.SHA256())
    user_public_key = user_private_key.public_key()
    try:
        user_public_key.verify(user_signature, nonce.encode(), padding.PKCS1v15(), hashes.SHA256())
        return {"user_id": "User123", "token": nonce}
    except Exception:
        logging.error("User authentication failed")
        return None

# ===== 3. Sign Transaction with User Token =====
def sign_transaction():
    user_auth = authenticate_user()
    if not user_auth:
        raise ValueError("User authentication failed")
    
    with open("bank_private.pem", "rb") as key_file:
        private_key = load_pem_private_key(key_file.read(), password=None)
    
    transaction = {
        "sender": "BankA",
        "receiver": "BankB",
        "amount": 1000,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "txn_id": "TXN123456",
        "user_token": user_auth["token"]
    }
    payload = json.dumps(transaction).encode()
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    
    with open("bank_cert.pem", "rb") as cert_file:
        certificate = cert_file.read()
    
    return payload, signature, certificate

# ===== 4. Validate Input and Timestamp =====
def validate_transaction(transaction):
    required_fields = ["sender", "receiver", "amount", "timestamp", "txn_id", "user_token"]
    if not all(field in transaction for field in required_fields) or transaction["amount"] <= 0:
        return False
    # Validate timestamp (within 5 minutes)
    txn_time = datetime.fromisoformat(transaction["timestamp"].replace('Z', '+00:00'))
    now = datetime.now(timezone.utc)
    return abs((now - txn_time).total_seconds()) <= 300

# ===== 5. Basic Fraud Detection =====
def detect_fraud(transaction, past_transactions):
    # Example: Flag transactions with amount > 5000 or duplicate txn_id
    if transaction["amount"] > 5000:
        logging.warning(f"Fraud alert: High amount {transaction['amount']} in {transaction['txn_id']}")
        return True
    if transaction["txn_id"] in past_transactions:
        logging.warning(f"Fraud alert: Duplicate txn_id {transaction['txn_id']}")
        return True
    return False

# ===== 6. Asynchronous Signature and Certificate Verification =====
async def verify_transaction(payload, signature, certificate, past_transactions):
    try:
        # Parse transaction
        transaction = json.loads(payload.decode())
        if not validate_transaction(transaction):
            logging.error(f"Invalid transaction format or timestamp: {transaction['txn_id']}")
            return False
        
        # Basic fraud detection
        if detect_fraud(transaction, past_transactions):
            return False
        
        # Load and verify certificate
        cert = x509.load_pem_x509_certificate(certificate)
        public_key = cert.public_key()
        
        # Verify signature
        public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        
        # Log success
        logging.info(f"Transaction {transaction['txn_id']}: Verified successfully")
        return True
    except Exception as e:
        logging.error(f"Verification failed for {transaction['txn_id']}: {str(e)}")
        return False

# ===== 7. Run 10,000 Concurrent Verifications =====
async def run_simulation_10000(payload, signature, certificate):
    past_transactions = set()  # Simulate transaction history
    tasks = [verify_transaction(payload, signature, certificate, past_transactions) for _ in range(10000)]
    start = time.time()
    results = await asyncio.gather(*tasks)
    end = time.time()
    success_count = sum(results)
    duration = end - start
    print(f"[SUCCESS] {success_count}/10000 transactions verified in {duration:.2f} seconds.")

# ===== 8. Run Everything =====
async def main():
    generate_keys_and_cert()
    payload, signature, certificate = sign_transaction()
    await run_simulation_10000(payload, signature, certificate)

if __name__ == "__main__":
    import nest_asyncio
    nest_asyncio.apply()
    asyncio.get_event_loop().run_until_complete(main())