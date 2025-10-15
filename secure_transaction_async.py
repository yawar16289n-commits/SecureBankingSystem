import asyncio
import json
import os
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

# ===== 1. Generate RSA Key Pair =====
def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open("bank_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    public_key = private_key.public_key()
    with open("bank_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

# ===== 2. Sign a Sample Transaction =====
def sign_transaction():
    with open("bank_private.pem", "rb") as key_file:
        private_key = load_pem_private_key(key_file.read(), password=None)

    transaction = {
        "sender": "BankA",
        "receiver": "BankB",
        "amount": 1000,
        "timestamp": "2025-06-15T12:00:00Z",
        "txn_id": "TXN123456"
    }
    payload = json.dumps(transaction).encode()
    signature = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    return payload, signature

# ===== 3. Asynchronous Signature Verification =====
async def verify_transaction(public_key, payload, signature):
    try:
        public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False

# ===== 4. Run 10,000 Concurrent Verifications =====
async def run_simulation_10000(payload, signature):
    with open("bank_public.pem", "rb") as pub_file:
        public_key = load_pem_public_key(pub_file.read())

    tasks = [verify_transaction(public_key, payload, signature) for _ in range(10000)]
    start = time.time()
    results = await asyncio.gather(*tasks)
    end = time.time()
    success_count = sum(results)
    duration = end - start
    print(f"[SUCCESS] {success_count}/10000 transactions verified in {duration:.2f} seconds.")


# ===== 5. Run Everything =====
async def main():
    generate_keys()
    payload, signature = sign_transaction()
    await run_simulation_10000(payload, signature)

# Run using compatible notebook-safe event loop
if __name__ == "__main__":
    import nest_asyncio
    nest_asyncio.apply()
    asyncio.get_event_loop().run_until_complete(main())
